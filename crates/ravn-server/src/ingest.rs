//! NATS ingestion: subscribe, validate against the shared schema, persist.

use std::sync::atomic::Ordering;

use futures_util::StreamExt;
use ravn_core::{Heartbeat, Message};
use serde::de::DeserializeOwned;
use uuid::Uuid;

use crate::db;
use crate::state::AppState;

/// Subject the agents publish messages to (`ravn.messages.<agent_id>`).
pub const SUBJECT: &str = "ravn.messages.*";
/// Subject the agents publish heartbeats to (`ravn.heartbeat.<agent_id>`).
pub const HEARTBEAT_SUBJECT: &str = "ravn.heartbeat.*";

/// Parse a NATS payload and bind it to its sender (#178): the last subject
/// token must be the payload's own `agent_id`.
fn decode<T: DeserializeOwned>(
    subject: &str,
    payload: &[u8],
    agent_id_of: impl Fn(&T) -> Uuid,
) -> anyhow::Result<T> {
    let value: T = serde_json::from_slice(payload)?;
    let token = subject.rsplit('.').next().unwrap_or_default();
    anyhow::ensure!(
        Uuid::parse_str(token).ok() == Some(agent_id_of(&value)),
        "subject does not carry the payload's agent_id"
    );
    Ok(value)
}

/// Run the ingestion loop until the subscription ends (e.g. on shutdown).
pub async fn run(state: AppState) {
    let mut sub = match state.nats.subscribe(SUBJECT).await {
        Ok(sub) => sub,
        Err(error) => {
            tracing::error!(%error, subject = SUBJECT, "failed to subscribe");
            return;
        }
    };

    // Ensure the SUBSCRIBE reaches the broker before we report ready, so we
    // don't miss messages published immediately after startup (core NATS has
    // no replay).
    if let Err(error) = state.nats.flush().await {
        tracing::error!(%error, subject = SUBJECT, "failed to flush the subscription");
        return;
    }
    state.tasks.ingest.store(true, Ordering::SeqCst);

    tracing::info!(subject = SUBJECT, "ingestion subscribed");

    while let Some(nats_msg) = sub.next().await {
        match decode::<Message>(&nats_msg.subject, &nats_msg.payload, |m| m.event.agent_id.0) {
            Ok(message) => {
                persist_message(&state, &message).await;
            }
            Err(error) => {
                // A malformed or misaddressed payload is dropped, not retried.
                state.metrics.ingest_errors.inc();
                tracing::warn!(%error, subject = %nats_msg.subject, "dropping message");
            }
        }
    }

    tracing::info!("ingestion loop ended");
}

/// Persist a validated [`Message`]: insert it, refresh the agent registry,
/// count it, and fan it out to live WebSocket subscribers. Shared by the NATS
/// loop and the authenticated HTTP endpoints (#57, #178). A repeated publish has
/// no side effects beyond attaching a late explanation (#190, #192). `false`
/// when the message was not stored.
pub async fn persist_message(state: &AppState, message: &Message) -> bool {
    let inserted = match db::insert_message(&state.pool, message).await {
        Ok(inserted) => inserted,
        Err(error) => {
            tracing::error!(%error, event_id = %message.event.id, "failed to persist message");
            state.metrics.ingest_errors.inc();
            return false;
        }
    };
    if !inserted {
        let Some(explanation) = &message.explanation else { return true };
        match db::update_explanation(&state.pool, &message.event, explanation).await {
            Ok(true) => {
                let _ = state.events_tx.send(db::message_to_stored(message));
            }
            Ok(false) => {}
            Err(error) => {
                tracing::error!(%error, event_id = %message.event.id, "failed to store explanation");
                state.metrics.ingest_errors.inc();
                return false;
            }
        }
        return true;
    }
    if let Err(error) =
        db::touch_agent(&state.pool, message.event.agent_id.0, &message.event.host).await
    {
        tracing::warn!(%error, "failed to update agent registry");
    }
    let severity = serde_json::to_value(message.event.severity)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default();
    state.metrics.events_ingested.with_label_values(&[&severity]).inc();
    // Fan out to live WebSocket subscribers (#29); ignored if none.
    let _ = state.events_tx.send(db::message_to_stored(message));

    // K8s events arrive detection-only; enrich them with an explanation
    // asynchronously, off this path (#58).
    maybe_explain(state, message);

    // Remediation Prepare (#115): best-effort — match a template and record a
    // proposal. Never fails ingestion; waits only for a free Prepare slot (#193).
    crate::remediation::prepare(state, message).await;
    true
}

/// Spawn an async explanation for a bare K8s event when inference is
/// configured. Off the detection path: a slow or failed call never blocks
/// ingestion, and the event keeps its deterministic title.
pub(crate) fn maybe_explain(state: &AppState, message: &Message) {
    use ravn_core::Source;

    let Some(inference) = state.inference.clone() else { return };
    if message.explanation.is_some() {
        return; // host-agent events already carry their own explanation
    }
    if !matches!(message.event.source(), Source::KubeWorkload | Source::KubeNode) {
        return;
    }
    // Never wait here: ingestion must not stall on the inference model (#193).
    let Ok(permit) = state.explain_slots.clone().try_acquire_owned() else {
        state.metrics.explanation_errors.inc();
        tracing::debug!(event_id = %message.event.id, "explanation skipped: too many in flight");
        return;
    };

    let event = message.event.clone();
    let pool = state.pool.clone();
    let events_tx = state.events_tx.clone();
    let metrics = state.metrics.clone();

    tokio::spawn(async move {
        let _permit = permit;
        let start = std::time::Instant::now();
        match inference.explain(&event).await {
            Ok(explanation) => {
                // #149: record inference latency for successful calls.
                let elapsed = start.elapsed().as_secs_f64();
                metrics.inference_latency_seconds.observe(elapsed);

                match db::update_explanation(&pool, &event, &explanation).await {
                    Ok(true) => {}
                    Ok(false) => return, // already explained
                    Err(error) => {
                        tracing::warn!(%error, event_id = %event.id, "failed to store explanation");
                        return;
                    }
                }
                metrics.explanations_generated.inc();
                // Re-broadcast the now-explained event to live subscribers.
                let enriched = Message { event, explanation: Some(explanation) };
                let _ = events_tx.send(db::message_to_stored(&enriched));
            }
            Err(error) => {
                metrics.explanation_errors.inc();
                // #149: classify timeouts separately so Grafana can distinguish
                // "inference is slow" from "inference is broken".
                let error_str = error.to_string();
                if error_str.contains("timed out") || error_str.contains("deadline") || error_str.contains("timeout") {
                    metrics.inference_timeouts.inc();
                }
                tracing::warn!(%error, event_id = %event.id, "K8s event explanation failed");
            }
        }
    });
}

/// Subscribe to heartbeats and refresh the agent registry (#20).
pub async fn run_heartbeats(state: AppState) {
    let mut sub = match state.nats.subscribe(HEARTBEAT_SUBJECT).await {
        Ok(sub) => sub,
        Err(error) => {
            tracing::error!(%error, subject = HEARTBEAT_SUBJECT, "failed to subscribe to heartbeats");
            return;
        }
    };
    if let Err(error) = state.nats.flush().await {
        tracing::error!(%error, subject = HEARTBEAT_SUBJECT, "failed to flush the heartbeat subscription");
        return;
    }
    state.tasks.heartbeats.store(true, Ordering::SeqCst);
    tracing::info!(subject = HEARTBEAT_SUBJECT, "heartbeat ingestion subscribed");

    while let Some(nats_msg) = sub.next().await {
        match decode::<Heartbeat>(&nats_msg.subject, &nats_msg.payload, |h| h.agent_id.0) {
            Ok(hb) => {
                state.metrics.heartbeats.inc();
                if let Err(error) = db::record_heartbeat(&state.pool, &hb).await {
                    tracing::warn!(%error, "failed to record heartbeat");
                }
            }
            Err(error) => {
                state.metrics.ingest_errors.inc();
                tracing::warn!(%error, subject = %nats_msg.subject, "dropping heartbeat");
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn message(agent_id: Uuid, host: &str) -> Message {
        let now = chrono::Utc::now();
        Message {
            event: ravn_core::Event {
                id: Uuid::now_v7(),
                occurred_at: now,
                observed_at: now,
                agent_id: ravn_core::AgentId(agent_id),
                host: host.into(),
                severity: ravn_core::Severity::Error,
                title: "nginx.service failed".into(),
                category_hints: vec![],
                payload: ravn_core::Payload::FailedUnit(ravn_core::FailedUnitPayload {
                    unit: "nginx.service".into(),
                    result: "exit-code".into(),
                    ..Default::default()
                }),
            },
            explanation: None,
        }
    }

    pub(crate) fn heartbeat(agent_id: Uuid, host: &str) -> Heartbeat {
        Heartbeat {
            agent_id: ravn_core::AgentId(agent_id),
            host: host.into(),
            sent_at: chrono::Utc::now(),
            uptime_secs: 1,
            last_detection: None,
            inference_enabled: false,
            events_published: 0,
        }
    }

    fn check<T: DeserializeOwned>(prefix: &str, id: Uuid, payload: &[u8], id_of: fn(&T) -> Uuid) {
        let decoded = |suffix: &str| decode(&format!("{prefix}.{suffix}"), payload, id_of);
        assert_eq!(id_of(&decoded(&id.to_string()).unwrap()), id);
        assert!(decoded(&Uuid::now_v7().to_string()).is_err(), "another agent's subject");
        assert!(decoded("not-a-uuid").is_err());
    }

    #[test]
    fn nats_subject_binds_messages() {
        let id = Uuid::now_v7();
        let payload = serde_json::to_vec(&message(id, "h")).unwrap();
        check::<Message>("ravn.messages", id, &payload, |m| m.event.agent_id.0);
    }

    #[test]
    fn nats_subject_binds_heartbeats() {
        let id = Uuid::now_v7();
        let payload = serde_json::to_vec(&heartbeat(id, "h")).unwrap();
        check::<Heartbeat>("ravn.heartbeat", id, &payload, |h| h.agent_id.0);
    }
}
