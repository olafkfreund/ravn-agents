//! Pod evidence for a Kubernetes workload fault (#251): the fixed, read-only
//! checks that `ravn_core::checks_for` declares, read from the API server.
//!
//! The previous log needs `get` on `pods/log`, which is opt-in (Helm
//! `controller.podLogs=true` or `k8s/rbac/controller-pod-logs-rbac.yaml`).

use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::core::v1::{ContainerState, Event as KubeEvent, Pod};
use kube::api::{ListParams, LogParams};
use kube::{Api, Client};
use ravn_core::evidence::LOG_TAIL_LINES;
use ravn_core::{checks_for, EvidenceCheck, EvidenceItem, Message, Payload};

/// Bytes of the previous log read from the API server, before the item cap.
const LOG_LIMIT_BYTES: i64 = 16384;

/// Events listed in the pod status text.
const LAST_EVENTS: usize = 5;

const FORBIDDEN_LOGS: &str = "forbidden: the controller has no pods/log grant \
(Helm controller.podLogs=true or k8s/rbac/controller-pod-logs-rbac.yaml)";

/// Run the declared checks for `message` and store them in its payload. A
/// caller that drops this future (timeout) keeps the message bare.
pub async fn attach(client: &Client, message: &mut Message) {
    let checks = checks_for(&message.event.payload);
    let Payload::KubeWorkload(p) = &message.event.payload else {
        return;
    };
    if checks.is_empty() {
        return;
    }
    let (ns, name) = (p.namespace.clone(), p.name.clone());
    let pods: Api<Pod> = Api::namespaced(client.clone(), &ns);
    let pod = pods.get(&name).await;
    let mut items = Vec::new();
    for check in checks {
        let (ok, text) = match (&check, &pod) {
            (_, Err(error)) => (false, format!("could not read pod {ns}/{name}: {error}")),
            (EvidenceCheck::PodStatus { .. }, Ok(pod)) => {
                let events: Api<KubeEvent> = Api::namespaced(client.clone(), &ns);
                let params = ListParams::default().fields(&format!("involvedObject.name={name}"));
                match events.list(&params).await {
                    Ok(list) => (true, pod_status_text(pod, &list.items)),
                    // The status is still worth having without the events.
                    Err(error) => (
                        true,
                        format!(
                            "{}could not list events: {error}\n",
                            pod_status_text(pod, &[])
                        ),
                    ),
                }
            }
            (EvidenceCheck::PreviousLogs { container, .. }, Ok(pod)) => {
                let params = LogParams {
                    previous: true,
                    container: previous_container(pod, container.as_deref()),
                    tail_lines: Some(LOG_TAIL_LINES),
                    limit_bytes: Some(LOG_LIMIT_BYTES),
                    ..Default::default()
                };
                match pods.logs(&name, &params).await {
                    Ok(text) => (true, text),
                    Err(error) => log_error(&error),
                }
            }
            (EvidenceCheck::OwnerRollout { .. }, Ok(pod)) => match owner_deployment(pod) {
                None => (true, "no owning Deployment".to_string()),
                Some(deploy) => {
                    let api: Api<Deployment> = Api::namespaced(client.clone(), &ns);
                    match api.get(&deploy).await {
                        Ok(d) => (true, rollout_text(&d)),
                        Err(error) => (
                            false,
                            format!("could not read deployment {deploy}: {error}"),
                        ),
                    }
                }
            },
            _ => continue, // not a cluster check
        };
        items.push(EvidenceItem::new(check, ok, &text));
    }
    if let Payload::KubeWorkload(p) = &mut message.event.payload {
        p.evidence = items;
    }
}

/// A failed previous-log read; a 403 names the missing opt-in grant.
fn log_error(error: &kube::Error) -> (bool, String) {
    match error {
        kube::Error::Api(e) if e.code == 403 => (false, FORBIDDEN_LOGS.to_string()),
        other => (false, format!("could not read the previous log: {other}")),
    }
}

fn state_text(state: Option<&ContainerState>) -> String {
    let Some(s) = state else {
        return "none".into();
    };
    if let Some(w) = &s.waiting {
        format!("waiting {}", w.reason.as_deref().unwrap_or(""))
    } else if let Some(t) = &s.terminated {
        format!(
            "terminated {} exit {}",
            t.reason.as_deref().unwrap_or(""),
            t.exit_code
        )
    } else if s.running.is_some() {
        "running".into()
    } else {
        "none".into()
    }
}

/// Phase, conditions that are not `True`, per-container state, and the last events.
fn pod_status_text(pod: &Pod, events: &[KubeEvent]) -> String {
    let status = pod.status.clone().unwrap_or_default();
    let mut s = format!("phase {}\n", status.phase.as_deref().unwrap_or("unknown"));
    for c in status.conditions.iter().flatten() {
        if c.status != "True" {
            s.push_str(&format!(
                "condition {}={} ({}): {}\n",
                c.type_,
                c.status,
                c.reason.as_deref().unwrap_or(""),
                c.message.as_deref().unwrap_or("")
            ));
        }
    }
    for c in status.container_statuses.iter().flatten() {
        s.push_str(&format!(
            "container {}: ready {}, restarts {}, state {}, last state {}\n",
            c.name,
            c.ready,
            c.restart_count,
            state_text(c.state.as_ref()),
            state_text(c.last_state.as_ref()),
        ));
    }
    let when = |e: &KubeEvent| {
        e.last_timestamp
            .as_ref()
            .map(|t| t.0)
            .or(e.event_time.as_ref().map(|t| t.0))
            .or(e.metadata.creation_timestamp.as_ref().map(|t| t.0))
    };
    let mut events: Vec<&KubeEvent> = events.iter().collect();
    events.sort_by_key(|e| when(e));
    let skip = events.len().saturating_sub(LAST_EVENTS);
    for e in &events[skip..] {
        s.push_str(&format!(
            "event {} {} (x{}): {}\n",
            e.type_.as_deref().unwrap_or(""),
            e.reason.as_deref().unwrap_or(""),
            e.count.unwrap_or(1),
            e.message.as_deref().unwrap_or("")
        ));
    }
    s
}

/// The Deployment owning the pod: its `ReplicaSet` owner's name minus
/// `-<pod-template-hash>`. Needs no `replicasets` grant.
fn owner_deployment(pod: &Pod) -> Option<String> {
    let hash = pod.metadata.labels.as_ref()?.get("pod-template-hash")?;
    let owner = pod
        .metadata
        .owner_references
        .iter()
        .flatten()
        .find(|o| o.kind == "ReplicaSet")?;
    owner
        .name
        .strip_suffix(&format!("-{hash}"))
        .map(str::to_string)
}

/// Replica counts, generations and the `Progressing` and `Available` conditions.
fn rollout_text(d: &Deployment) -> String {
    let name = d.metadata.name.as_deref().unwrap_or("");
    let desired = d.spec.as_ref().and_then(|s| s.replicas).unwrap_or(1);
    let st = d.status.clone().unwrap_or_default();
    let mut s = format!(
        "deployment {name}: desired {desired}, updated {}, ready {}, available {}, unavailable {}; \
         generation {}, observed {}\n",
        st.updated_replicas.unwrap_or(0),
        st.ready_replicas.unwrap_or(0),
        st.available_replicas.unwrap_or(0),
        st.unavailable_replicas.unwrap_or(0),
        d.metadata.generation.unwrap_or(0),
        st.observed_generation.unwrap_or(0),
    );
    for c in st.conditions.iter().flatten() {
        if c.type_ == "Progressing" || c.type_ == "Available" {
            s.push_str(&format!(
                "{}={} ({}): {}\n",
                c.type_,
                c.status,
                c.reason.as_deref().unwrap_or(""),
                c.message.as_deref().unwrap_or("")
            ));
        }
    }
    s
}

/// The container whose previous log to read: the payload's, else the first
/// with restarts, else the first.
fn previous_container(pod: &Pod, payload: Option<&str>) -> Option<String> {
    if let Some(c) = payload {
        return Some(c.to_string());
    }
    let statuses = pod.status.as_ref()?.container_statuses.as_ref();
    statuses
        .and_then(|cs| cs.iter().find(|c| c.restart_count > 0))
        .map(|c| c.name.clone())
        .or_else(|| {
            pod.spec
                .as_ref()
                .and_then(|s| s.containers.first())
                .map(|c| c.name.clone())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn crasher() -> Pod {
        serde_json::from_value(serde_json::json!({
            "metadata": {
                "name": "heal-target-7d9f-abcde",
                "namespace": "ravn-test",
                "labels": {"pod-template-hash": "7d9f"},
                "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet",
                    "name": "heal-target-7d9f", "uid": "u1"}]
            },
            "spec": {"containers": [{"name": "side"}, {"name": "app"}]},
            "status": {
                "phase": "Running",
                "conditions": [{"type": "Ready", "status": "False", "reason": "ContainersNotReady"},
                               {"type": "Scheduled", "status": "True"}],
                "containerStatuses": [
                    {"name": "side", "ready": true, "restartCount": 0, "image": "i", "imageID": "",
                     "state": {"running": {}}},
                    {"name": "app", "ready": false, "restartCount": 4, "image": "i", "imageID": "",
                     "state": {"waiting": {"reason": "CrashLoopBackOff"}},
                     "lastState": {"terminated": {"exitCode": 1, "reason": "Error"}}}
                ]
            }
        }))
        .unwrap()
    }

    fn event(reason: &str, at: &str) -> KubeEvent {
        serde_json::from_value(serde_json::json!({
            "metadata": {"name": reason},
            "involvedObject": {},
            "type": "Warning",
            "reason": reason,
            "message": "m",
            "count": 2,
            "lastTimestamp": at
        }))
        .unwrap()
    }

    #[test]
    fn pod_status_text_names_state_restarts_and_last_state() {
        let mut events: Vec<KubeEvent> = (0..7)
            .map(|i| event(&format!("R{i}"), &format!("2026-12-25T10:00:0{i}Z")))
            .collect();
        events.reverse(); // the text sorts them by time
        let text = pod_status_text(&crasher(), &events);
        assert!(text.contains("phase Running"), "{text}");
        assert!(
            text.contains("condition Ready=False (ContainersNotReady)"),
            "{text}"
        );
        assert!(!text.contains("Scheduled"), "{text}");
        assert!(
            text.contains("container app: ready false, restarts 4, state waiting CrashLoopBackOff, last state terminated Error exit 1"),
            "{text}"
        );
        assert!(!text.contains("R0") && !text.contains("R1"), "{text}");
        let r2 = text.find("event Warning R2 (x2): m").unwrap();
        assert!(r2 < text.find("R6").unwrap(), "{text}");
    }

    #[test]
    fn owner_deployment_strips_the_template_hash() {
        assert_eq!(owner_deployment(&crasher()).as_deref(), Some("heal-target"));
        let bare: Pod =
            serde_json::from_value(serde_json::json!({"metadata": {"name": "p"}})).unwrap();
        assert_eq!(owner_deployment(&bare), None);
    }

    #[test]
    fn rollout_text_has_counts_and_conditions() {
        let d: Deployment = serde_json::from_value(serde_json::json!({
            "metadata": {"name": "heal-target", "generation": 2},
            "spec": {"replicas": 1, "selector": {}, "template": {}},
            "status": {"observedGeneration": 2, "updatedReplicas": 1, "unavailableReplicas": 1,
                "conditions": [
                    {"type": "Available", "status": "False", "reason": "MinimumReplicasUnavailable", "message": "a"},
                    {"type": "Progressing", "status": "True", "reason": "NewReplicaSetAvailable", "message": "p"},
                    {"type": "ReplicaFailure", "status": "True"}
                ]}
        }))
        .unwrap();
        let text = rollout_text(&d);
        assert!(text.starts_with("deployment heal-target: desired 1, updated 1, ready 0, available 0, unavailable 1; generation 2, observed 2"), "{text}");
        assert!(
            text.contains("Available=False (MinimumReplicasUnavailable): a"),
            "{text}"
        );
        assert!(
            text.contains("Progressing=True (NewReplicaSetAvailable): p"),
            "{text}"
        );
        assert!(!text.contains("ReplicaFailure"), "{text}");
    }

    #[test]
    fn previous_container_prefers_payload_then_restarts_then_first() {
        let pod = crasher();
        assert_eq!(
            previous_container(&pod, Some("side")).as_deref(),
            Some("side")
        );
        assert_eq!(previous_container(&pod, None).as_deref(), Some("app"));
        let mut calm = pod.clone();
        for c in calm
            .status
            .as_mut()
            .unwrap()
            .container_statuses
            .as_mut()
            .unwrap()
        {
            c.restart_count = 0;
        }
        assert_eq!(previous_container(&calm, None).as_deref(), Some("side"));
    }

    #[test]
    fn forbidden_is_reported() {
        let error = kube::Error::Api(kube::core::ErrorResponse {
            status: "Failure".into(),
            message: "pods \"crasher\" is forbidden".into(),
            reason: "Forbidden".into(),
            code: 403,
        });
        let (ok, text) = log_error(&error);
        assert!(!ok);
        assert!(text.contains("pods/log"), "{text}");
        let other = kube::Error::Api(kube::core::ErrorResponse {
            status: "Failure".into(),
            message: "previous terminated container not found".into(),
            reason: "BadRequest".into(),
            code: 400,
        });
        let (ok, text) = log_error(&other);
        assert!(!ok);
        assert!(text.contains("previous terminated container"), "{text}");
    }
}
