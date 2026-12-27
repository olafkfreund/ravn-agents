//! The watch loop: a kube-rs informer over core/v1 Events, mapped to ravn
//! [`Message`]s and queued for the control plane.
//!
//! Events are watched (not polled) so signals surface promptly. The kubelet
//! re-records the same aggregated Event as a workload keeps failing, so we
//! de-duplicate on the Event UID and only re-emit when its `count` advances —
//! one signal per genuine new occurrence, not one per watch tick.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use futures_util::TryStreamExt;
use k8s_openapi::api::core::v1::Event as KubeEvent;
use kube::runtime::watcher::{self, Event as WatchEvent};
use kube::{Api, Client};
use ravn_core::{checks_for, AgentId, Message};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::evidence;
use crate::mapping::event_to_message;
use crate::publish::Publisher;

/// Evidence bundles collected at once (#251); a fault beyond that publishes bare.
const EVIDENCE_SLOTS: usize = 4;
/// Limit on one bundle; a late bundle publishes bare.
const EVIDENCE_TIMEOUT: Duration = Duration::from_secs(5);

/// Watch the cluster for workload signals until the stream ends.
pub async fn run(
    client: Client,
    namespace: Option<String>,
    agent_id: AgentId,
    host: String,
    publisher: std::sync::Arc<Publisher>,
) -> anyhow::Result<()> {
    let api: Api<KubeEvent> = match &namespace {
        Some(ns) => Api::namespaced(client.clone(), ns),
        None => Api::all(client.clone()),
    };
    let slots = Arc::new(Semaphore::new(EVIDENCE_SLOTS));

    // uid -> last emitted aggregated count.
    let mut seen: HashMap<String, i32> = HashMap::new();

    let stream = watcher::watcher(api, watcher::Config::default());
    futures_util::pin_mut!(stream);
    tracing::info!(?namespace, "watching Kubernetes events");

    while let Some(event) = stream.try_next().await.context("kube event watch stream")? {
        match event {
            // Seed dedup from the initial list snapshot without emitting the
            // backlog; only changes after init should fire as signals.
            WatchEvent::InitApply(ev) => remember(&mut seen, &ev),
            WatchEvent::Apply(ev) => {
                if !is_new_or_changed(&mut seen, &ev) {
                    continue;
                }
                if let Some(mut message) = event_to_message(&ev, agent_id, &host) {
                    tracing::info!(
                        reason = ev.reason.as_deref().unwrap_or(""),
                        severity = ?message.event.severity,
                        "queued kube workload signal"
                    );
                    // The watch loop never waits on evidence: collect in a task, publish once.
                    // shortcut: a fault reaches the outbox up to EVIDENCE_TIMEOUT late and can be
                    // lost if the controller dies meanwhile; add shutdown draining if that bites.
                    match evidence_slot(&slots, &message) {
                        Some(permit) => {
                            let (client, publisher) = (client.clone(), publisher.clone());
                            tokio::spawn(async move {
                                let _permit = permit;
                                let collect = evidence::attach(&client, &mut message);
                                if tokio::time::timeout(EVIDENCE_TIMEOUT, collect)
                                    .await
                                    .is_err()
                                {
                                    tracing::debug!("evidence timed out; publishing bare");
                                }
                                publisher.publish(&message).await;
                            });
                        }
                        None => publisher.publish(&message).await,
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// A slot when `message` gets evidence and one is free; `None` publishes it bare.
fn evidence_slot(slots: &Arc<Semaphore>, message: &Message) -> Option<OwnedSemaphorePermit> {
    if checks_for(&message.event.payload).is_empty() {
        return None;
    }
    slots.clone().try_acquire_owned().ok()
}

fn uid(ev: &KubeEvent) -> Option<String> {
    ev.metadata.uid.clone()
}

fn remember(seen: &mut HashMap<String, i32>, ev: &KubeEvent) {
    if let Some(k) = uid(ev) {
        seen.insert(k, ev.count.unwrap_or(0));
    }
}

/// Record the Event's current count and report whether it is new or advanced.
/// Events without a UID (rare) are always treated as new.
fn is_new_or_changed(seen: &mut HashMap<String, i32>, ev: &KubeEvent) -> bool {
    let Some(k) = uid(ev) else {
        return true;
    };
    let count = ev.count.unwrap_or(0);
    match seen.insert(k, count) {
        Some(prev) => prev != count,
        None => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ravn_core::{Event, KubeWorkloadPayload, Payload, Severity};
    use uuid::Uuid;

    fn message(object_kind: &str, reason: &str) -> Message {
        let now = chrono::Utc::now();
        Message::new(Event {
            id: Uuid::now_v7(),
            occurred_at: now,
            observed_at: now,
            agent_id: AgentId(Uuid::now_v7()),
            host: "ravn-e2e".into(),
            severity: Severity::Error,
            title: "t".into(),
            category_hints: Vec::new(),
            payload: Payload::KubeWorkload(KubeWorkloadPayload {
                namespace: "ravn-test".into(),
                object_kind: object_kind.into(),
                name: "crasher".into(),
                reason: reason.into(),
                ..Default::default()
            }),
        })
    }

    #[test]
    fn evidence_busy_slots_publish_bare() {
        let slots = Arc::new(Semaphore::new(1));
        let fault = message("Pod", "CrashLoopBackOff");
        let held = evidence_slot(&slots, &fault).expect("a free slot");
        assert!(
            evidence_slot(&slots, &fault).is_none(),
            "busy: publish bare"
        );
        drop(held);
        assert!(evidence_slot(&slots, &fault).is_some(), "the slot is back");
        // No checks for this fault: never takes a slot.
        assert!(evidence_slot(&slots, &message("Deployment", "CrashLoopBackOff")).is_none());
        assert_eq!(slots.available_permits(), 1);
    }
}
