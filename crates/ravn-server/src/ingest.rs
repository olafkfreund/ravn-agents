//! NATS ingestion: subscribe, validate against the shared schema, persist.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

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

/// [`decode`], then refuse an enrolled agent's id (#246): NATS carries no
/// per-agent identity, so an enrolled agent publishes over HTTP with its own
/// token, unless the admin trusts its id on NATS (`RAVN_NATS_TRUSTED_IDS`).
pub(crate) async fn accept<T: DeserializeOwned>(
    state: &AppState,
    subject: &str,
    payload: &[u8],
    agent_id_of: impl Fn(&T) -> Uuid,
) -> anyhow::Result<T> {
    let value = decode(subject, payload, &agent_id_of)?;
    let id = agent_id_of(&value);
    if !state.nats_trusted_ids.contains(&id) {
        anyhow::ensure!(
            db::agent_token_hash_for(&state.pool, id).await?.is_none(),
            "agent {id} is enrolled: it publishes over HTTP, not NATS"
        );
    }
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
        match accept::<Message>(&state, &nats_msg.subject, &nats_msg.payload, |m| {
            m.event.agent_id.0
        })
        .await
        {
            Ok(message) => {
                persist_message(&state, &message).await;
            }
            Err(error) => {
                // A malformed, misaddressed or enrolled sender's payload is dropped, not retried.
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
    if message.event.source() == ravn_core::Source::Alert {
        tracing::warn!(
            event_id = %message.event.id,
            "dropping an alert published by an agent; alerts come only from the alert endpoints"
        );
        state.metrics.ingest_errors.inc();
        return true;
    }
    let (silenced, ticket_eligible) = silenced_by(state, &message.event).await;
    let inserted = match db::insert_message(&state.pool, message, silenced).await {
        Ok(inserted) => inserted,
        Err(error) => {
            tracing::error!(%error, event_id = %message.event.id, "failed to persist message");
            state.metrics.ingest_errors.inc();
            return false;
        }
    };
    if !inserted {
        let Some(explanation) = &message.explanation else {
            return true;
        };
        match db::update_explanation(&state.pool, &message.event, explanation).await {
            Ok(Some(_)) => {
                let _ = state.events_tx.send(db::message_to_stored(message));
            }
            Ok(None) => {}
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
    state
        .metrics
        .events_ingested
        .with_label_values(&[&severity])
        .inc();
    // Change-aware triage (#253): bounded, fail-open, new rows only.
    let changes = crate::triage::attach(state, &message.event).await;
    // Fan out to live WebSocket subscribers (#29); ignored if none.
    let _ = state.events_tx.send(db::StoredEvent {
        silenced_by: silenced,
        recent_changes: changes.as_ref().map(|c| serde_json::json!(c)),
        ..db::message_to_stored(message)
    });
    notify_tracked(state, &message.event, silenced, ticket_eligible).await;

    // K8s events arrive detection-only; enrich them with an explanation
    // asynchronously, off this path (#58).
    maybe_explain(state, message, changes);

    // Remediation Prepare (#115): best-effort — match a template and record a
    // proposal. Never fails ingestion; waits only for a free Prepare slot (#193).
    crate::remediation::prepare(state, message).await;
    true
}

/// Track a newly stored event on its incident (#252) and notify only when it
/// opened one (with its id) or no incident tracks it: once per incident.
async fn notify_tracked(
    state: &AppState,
    event: &ravn_core::Event,
    silenced: Option<Uuid>,
    ticket_eligible: bool,
) {
    // A silenced event still joins its incident (#252) but never notifies (#233).
    let track = crate::incidents::track(state, event, ticket_eligible).await;
    if silenced.is_some() {
        state.silenced();
    } else if track.notifies() {
        state.notify(|| {
            let n = crate::notify::Notification::event(event);
            match track.opened() {
                Some(id) => n.incident(id),
                None => n,
            }
        });
    }
}

/// Spawn an async explanation for a bare K8s event when inference is
/// configured. Off the detection path: a slow or failed call never blocks
/// ingestion, and the event keeps its deterministic title. `changes` (#253)
/// go to the model as context and stay on the re-broadcast event.
pub(crate) fn maybe_explain(
    state: &AppState,
    message: &Message,
    changes: Option<Vec<ravn_core::RecentChange>>,
) {
    use ravn_core::Source;

    let Some(inference) = state.inference.clone() else {
        return;
    };
    if message.explanation.is_some() {
        return; // host-agent events already carry their own explanation
    }
    if !matches!(
        message.event.source(),
        Source::KubeWorkload | Source::KubeNode | Source::Alert
    ) {
        return;
    }
    // Never wait here: ingestion must not stall on the inference model (#193).
    let Ok(permit) = state.explain_slots.clone().try_acquire_owned() else {
        state.metrics.explanation_errors.inc();
        tracing::debug!(event_id = %message.event.id, "explanation skipped: too many in flight");
        return;
    };

    let mut event = message.event.clone();
    let pool = state.pool.clone();
    let events_tx = state.events_tx.clone();
    let metrics = state.metrics.clone();

    tokio::spawn(async move {
        let _permit = permit;
        let start = std::time::Instant::now();
        match inference
            .explain(&event, changes.as_deref().unwrap_or_default())
            .await
        {
            Ok(explanation) => {
                // #149: record inference latency for successful calls.
                let elapsed = start.elapsed().as_secs_f64();
                metrics.inference_latency_seconds.observe(elapsed);

                match db::update_explanation(&pool, &event, &explanation).await {
                    // The stored title and payload: an alert may have resolved meanwhile.
                    Ok(Some((title, payload))) => (event.title, event.payload) = (title, payload.0),
                    Ok(None) => return, // already explained
                    Err(error) => {
                        tracing::warn!(%error, event_id = %event.id, "failed to store explanation");
                        return;
                    }
                }
                metrics.explanations_generated.inc();
                // Re-broadcast the now-explained event to live subscribers.
                let enriched = Message {
                    event,
                    explanation: Some(explanation),
                };
                let _ = events_tx.send(db::StoredEvent {
                    recent_changes: changes.map(|c| serde_json::json!(c)),
                    ..db::message_to_stored(&enriched)
                });
            }
            Err(error) => {
                metrics.explanation_errors.inc();
                // #149: classify timeouts separately so Grafana can distinguish
                // "inference is slow" from "inference is broken".
                let error_str = error.to_string();
                if error_str.contains("timed out")
                    || error_str.contains("deadline")
                    || error_str.contains("timeout")
                {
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
    tracing::info!(
        subject = HEARTBEAT_SUBJECT,
        "heartbeat ingestion subscribed"
    );

    while let Some(nats_msg) = sub.next().await {
        match accept::<Heartbeat>(&state, &nats_msg.subject, &nats_msg.payload, |h| {
            h.agent_id.0
        })
        .await
        {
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

/// The event for one silence change (#212): `error` when the agent went
/// silent, `notice` when it reported again.
fn silence_message(change: &db::SilenceChange, window: Duration, recovered: bool) -> Message {
    let now = chrono::Utc::now();
    let (severity, what) = if recovered {
        (ravn_core::Severity::Notice, "agent is back")
    } else {
        (ravn_core::Severity::Error, "agent went silent")
    };
    Message {
        event: ravn_core::Event {
            id: Uuid::now_v7(),
            occurred_at: now,
            observed_at: now,
            agent_id: ravn_core::AgentId(change.agent_id),
            host: change.host.clone(),
            severity,
            title: format!("{what}: {}", change.host),
            category_hints: vec!["ravn:self".into(), "agent-silence".into()],
            payload: ravn_core::Payload::AgentSilence(ravn_core::AgentSilencePayload {
                recovered,
                last_seen: change.last_seen,
                window_secs: window.as_secs(),
            }),
        },
        explanation: None,
    }
}

/// Store one event per agent that went silent (only when `raise`) or
/// reported again, with its mark, in one transaction (#212). Not through
/// [`persist_message`]: that would count as a sign of life from the silent
/// agent and start remediation Prepare.
pub async fn sweep_silence(
    state: &AppState,
    window: Duration,
    raise: bool,
) -> anyhow::Result<usize> {
    let mut tx = state.pool.begin().await?;
    let mut messages = Vec::new();
    if raise {
        for change in db::claim_silent(&mut *tx, window).await? {
            messages.push(silence_message(&change, window, false));
        }
    }
    for change in db::claim_recovered(&mut *tx).await? {
        messages.push(silence_message(&change, window, true));
    }
    let mut marks = Vec::with_capacity(messages.len());
    for message in &messages {
        let (silenced, ticket_eligible) = silenced_by(state, &message.event).await;
        db::insert_message(&mut *tx, message, silenced).await?;
        marks.push((silenced, ticket_eligible));
    }
    tx.commit().await?;
    // Live subscribers only see what is stored.
    for (message, (silenced, ticket_eligible)) in messages.iter().zip(marks) {
        let _ = state.events_tx.send(db::StoredEvent {
            silenced_by: silenced,
            ..db::message_to_stored(message)
        });
        notify_tracked(state, &message.event, silenced, ticket_eligible).await;
    }
    Ok(messages.len())
}

/// The silence that quiets a new event (#233). Fails open toward noise: when
/// the silences cannot be read, the event is stored unmarked and notified.
pub(crate) async fn silenced_by(
    state: &AppState,
    event: &ravn_core::Event,
) -> (Option<Uuid>, bool) {
    match crate::silence::check_event(state, event).await {
        Ok(mark) => (mark, mark.is_none()),
        Err(error) => {
            tracing::warn!(%error, "silences unreadable; event unmarked and ticket suppressed");
            (None, false)
        }
    }
}

/// The `event` notification of a stored event, unless a silence holds it.
const SILENCE_TICK: Duration = Duration::from_secs(15);

/// (since when this replica has heard heartbeats without a gap, whether it may
/// call an agent silent): only after a whole window, so that a restart or an
/// outage of ours never reads as a silent fleet.
fn silence_guard(
    since: Option<Instant>,
    listening: bool,
    now: Instant,
    window: Duration,
) -> (Option<Instant>, bool) {
    let since = listening.then(|| since.unwrap_or(now));
    (
        since,
        since.is_some_and(|s| now.duration_since(s) >= window),
    )
}

/// Raise one event when an agent stops reporting and one when it returns (#212).
pub async fn run_silence_watch(state: AppState, window: Duration) {
    let mut tick = tokio::time::interval(SILENCE_TICK);
    let mut since = None;
    loop {
        tick.tick().await;
        let listening = state.tasks.heartbeats.load(Ordering::SeqCst)
            && matches!(
                state.nats.connection_state(),
                async_nats::connection::State::Connected
            );
        let (listening_since, raise) = silence_guard(since, listening, Instant::now(), window);
        since = listening_since;
        if let Err(error) = sweep_silence(&state, window, raise).await {
            since = None; // heartbeats could not be stored either
            tracing::warn!(%error, "agent silence sweep failed");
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

    #[test]
    fn silence_guard_waits_a_full_window() {
        let window = Duration::from_secs(60);
        let t0 = Instant::now();
        // Listening starts the wait; raising is allowed a whole window later.
        assert_eq!(silence_guard(None, true, t0, window), (Some(t0), false));
        assert_eq!(
            silence_guard(Some(t0), true, t0 + Duration::from_secs(59), window),
            (Some(t0), false)
        );
        assert_eq!(
            silence_guard(Some(t0), true, t0 + window, window),
            (Some(t0), true)
        );
        // A gap starts it over.
        let t1 = t0 + Duration::from_secs(90);
        assert_eq!(silence_guard(Some(t0), false, t1, window), (None, false));
        assert_eq!(silence_guard(None, true, t1, window), (Some(t1), false));
    }

    fn check<T: DeserializeOwned>(prefix: &str, id: Uuid, payload: &[u8], id_of: fn(&T) -> Uuid) {
        let decoded = |suffix: &str| decode(&format!("{prefix}.{suffix}"), payload, id_of);
        assert_eq!(id_of(&decoded(&id.to_string()).unwrap()), id);
        assert!(
            decoded(&Uuid::now_v7().to_string()).is_err(),
            "another agent's subject"
        );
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
