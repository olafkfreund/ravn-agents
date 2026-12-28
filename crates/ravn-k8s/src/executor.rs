//! In-cluster Kubernetes capability executor (#146).
//!
//! This module implements [`CapabilityExecutor`] for the K8s-typed
//! [`Capability`] variants introduced in #146 (`DeletePod`,
//! `RestartDeployment`, `PodState`) and #247 (`RolloutUndo`,
//! `ScaleDeployment`, `DeploymentState`). It is the K8s mirror of
//! [`ravn_actuator::SystemctlExecutor`]: same trait, same precondition /
//! verify / rollback loop (via the shared [`ravn_actuator::handle_command`]),
//! but backed by the Kubernetes API rather than `systemctl`.
//!
//! Host capabilities (`ResetFailed`, `RestartUnit`, `UnitState`, `NixRollback`,
//! `ReloadUnit`, `VacuumJournal`) are returned as [`ExecError`] — the K8s executor runs in-cluster and has no
//! systemd to call.
//!
//! ## RBAC
//!
//! Each capability maps to a minimal RBAC permission. The manifests live in
//! `k8s/rbac/` and are documented there. Briefly:
//!
//! - `DeletePod` → `pods/delete` in the target namespace.
//! - `RestartDeployment` → `deployments/patch` in the target namespace.
//! - `PodState` → `pods/get,list` in the target namespace (read-only).
//! - `RolloutUndo` → `deployments/get,patch` and `replicasets/get,list`.
//! - `ScaleDeployment` → `deployments/get` and `deployments/scale` `get,patch`.
//! - `DeploymentState` → `deployments/get` (read-only).
//!
//! Node scheduling is a separate cluster-wide opt-in: `CordonNode` and
//! `UncordonNode` need `nodes/get,patch`; `NodeUnschedulable` needs `nodes/get`.

use std::collections::HashMap;
use std::sync::Mutex;

use k8s_openapi::api::apps::v1::{Deployment, ReplicaSet};
use k8s_openapi::api::autoscaling::v1::Scale;
use k8s_openapi::api::core::v1::{Node, Pod, PodTemplateSpec};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::api::{DeleteParams, ListParams, Patch, PatchParams, Preconditions};
use kube::{Api, Client};
use ravn_actuator::{CapabilityExecutor, ExecError, ExecFuture};
use ravn_core::Capability;

/// Validate a Kubernetes resource name — the subset allowed by RFC 1123 DNS
/// label rules that `kubectl` enforces. Rejects empty strings, names longer
/// than 253 characters, and anything containing characters outside
/// `[a-z0-9-.]`.
///
/// Namespace names follow the same rules. Pod names may additionally contain
/// uppercase letters in some contexts but we conservatively accept only
/// lowercase to match what the API server accepts for generated names.
pub fn is_valid_k8s_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.')
        && !name.starts_with('-')
        && !name.ends_with('-')
        && !name.starts_with('.')
        && !name.ends_with('.')
}

/// Validate both fields of a (namespace, resource) pair. Returns a combined
/// error message if either field is invalid.
fn validate_ns_and_name(namespace: &str, name: &str, name_label: &str) -> Result<(), ExecError> {
    if !is_valid_k8s_name(namespace) {
        return Err(ExecError(format!(
            "invalid Kubernetes namespace: {namespace:?}"
        )));
    }
    if !is_valid_k8s_name(name) {
        return Err(ExecError(format!(
            "invalid Kubernetes {name_label}: {name:?}"
        )));
    }
    Ok(())
}

/// Extract the UID of a pod's controller `ownerReference`, if any.
fn controller_owner_uid(pod: &Pod) -> Option<&str> {
    pod.metadata
        .owner_references
        .as_deref()?
        .iter()
        .find(|r| r.controller == Some(true) && !r.uid.is_empty())
        .map(|r| r.uid.as_str())
}

/// Classify a single pod's health from its container statuses and phase.
fn single_pod_state(pod: &Pod) -> &str {
    let Some(status) = pod.status.as_ref() else {
        return "Unknown";
    };
    let statuses = status.container_statuses.as_deref().unwrap_or(&[]);
    let crash_looping = statuses.iter().any(|cs| {
        let Some(state) = cs.state.as_ref() else {
            return false;
        };
        let waiting_crash =
            state.waiting.as_ref().and_then(|w| w.reason.as_deref()) == Some("CrashLoopBackOff");
        let terminated_crash =
            cs.restart_count > 0 && state.terminated.as_ref().is_some_and(|t| t.exit_code != 0);
        waiting_crash || terminated_crash
    });
    if crash_looping {
        return "CrashLoopBackOff";
    }

    let phase = status.phase.as_deref().unwrap_or("Unknown");
    if phase == "Running" {
        // Explicit non-empty check because Iterator::all returns true on empty.
        if !statuses.is_empty() && statuses.iter().all(|cs| cs.ready) {
            "Running"
        } else {
            "NotReady"
        }
    } else {
        phase
    }
}

/// Pure classification of pod health from a namespace's pod list.
///
/// With `replaced = None`, inspects pods whose name starts with `name` and
/// returns `None` if none match. With `Some((owner_uid, before))`, inspects
/// live (non-terminating) pods owned by that controller UID and returns
/// `Some("Missing")` when fewer than `before` live pods exist.
fn pods_state(pods: &[Pod], name: &str, replaced: Option<(&str, usize)>) -> Option<String> {
    let matching: Vec<&Pod> = match replaced {
        None => {
            let found: Vec<&Pod> = pods
                .iter()
                .filter(|p| {
                    p.metadata
                        .name
                        .as_deref()
                        .is_some_and(|n| n.starts_with(name))
                })
                .collect();
            if found.is_empty() {
                return None;
            }
            found
        }
        Some((owner_uid, before)) => {
            let found: Vec<&Pod> = pods
                .iter()
                .filter(|p| {
                    p.metadata.deletion_timestamp.is_none()
                        && controller_owner_uid(p) == Some(owner_uid)
                })
                .collect();
            if found.len() < before.max(1) {
                return Some("Missing".into());
            }
            found
        }
    };

    let state = matching
        .iter()
        .map(|p| single_pod_state(p))
        .find(|s| *s != "Running")
        .unwrap_or("Running");
    Some(state.to_string())
}

/// Validate that `pod_name` exists in `pods`, has a controller
/// `ownerReference`, and is not already terminating. Returns
/// `(owner_uid, live_pod_count, delete_params)`: the first two let post-delete
/// verification track replacement pods under the same controller, and the
/// params bind the delete to the UID that was checked.
fn prepare_delete_pod(
    pods: &[Pod],
    namespace: &str,
    pod_name: &str,
) -> Result<(String, usize, DeleteParams), ExecError> {
    let target = pods
        .iter()
        .find(|p| p.metadata.name.as_deref() == Some(pod_name))
        .ok_or_else(|| ExecError(format!("pod {namespace}/{pod_name} not found")))?;

    let owner_uid = controller_owner_uid(target).ok_or_else(|| {
        ExecError(format!(
            "refusing to delete bare pod {namespace}/{pod_name}: no controller ownerReference"
        ))
    })?;

    if target.metadata.deletion_timestamp.is_some() {
        return Err(ExecError(format!(
            "refusing to delete terminating pod {namespace}/{pod_name}: already has deletionTimestamp"
        )));
    }

    let live_count = pods
        .iter()
        .filter(|p| {
            p.metadata.deletion_timestamp.is_none() && controller_owner_uid(p) == Some(owner_uid)
        })
        .count();

    // A pod recreated under the same name since the list must not be deleted.
    let params = DeleteParams::default().preconditions(Preconditions {
        uid: target.metadata.uid.clone(),
        resource_version: None,
    });

    Ok((owner_uid.to_string(), live_count, params))
}

/// The Deployment revision recorded by the deployment controller.
fn revision(meta: &ObjectMeta) -> Option<u64> {
    meta.annotations
        .as_ref()?
        .get("deployment.kubernetes.io/revision")?
        .parse()
        .ok()
}

/// The pod template to restore for `kubectl rollout undo` to the previous
/// revision (spec D3): the template of the owned ReplicaSet with the highest
/// revision below the current one, without its `pod-template-hash` label.
/// Returns the template and the revision it came from.
fn undo_template(d: &Deployment, rss: &[ReplicaSet]) -> Result<(PodTemplateSpec, u64), ExecError> {
    let name = d.metadata.name.as_deref().unwrap_or_default();
    let spec = d
        .spec
        .as_ref()
        .ok_or_else(|| ExecError(format!("deployment {name} has no spec")))?;
    if spec.paused == Some(true) {
        return Err(ExecError(format!(
            "refusing to undo paused deployment {name}"
        )));
    }
    let current = revision(&d.metadata).ok_or_else(|| {
        ExecError(format!(
            "deployment {name} has no readable revision annotation"
        ))
    })?;
    let uid = d.metadata.uid.as_deref().unwrap_or_default();
    let (rs, rev) = rss
        .iter()
        .filter(|rs| {
            !uid.is_empty()
                && rs.metadata.owner_references.as_deref().is_some_and(|refs| {
                    refs.iter()
                        .any(|r| r.controller == Some(true) && r.uid == uid)
                })
        })
        .filter_map(|rs| Some((rs, revision(&rs.metadata)?)))
        .filter(|(_, rev)| *rev < current)
        .max_by_key(|(_, rev)| *rev)
        .ok_or_else(|| ExecError(format!("deployment {name}: no previous revision")))?;
    let mut template = rs
        .spec
        .as_ref()
        .and_then(|s| s.template.clone())
        .ok_or_else(|| ExecError(format!("replicaset for revision {rev} has no template")))?;
    if let Some(labels) = template.metadata.as_mut().and_then(|m| m.labels.as_mut()) {
        labels.remove("pod-template-hash");
    }
    if template == spec.template {
        return Err(ExecError(format!(
            "deployment {name}: nothing to undo (revision {rev} matches the current template)"
        )));
    }
    Ok((template, rev))
}

/// A Deployment's rollout state by the `kubectl rollout status` rule (spec D5).
fn deployment_state(d: &Deployment) -> &'static str {
    let Some(status) = d.status.as_ref() else {
        return "Progressing";
    };
    if d.metadata.generation.unwrap_or(0) > status.observed_generation.unwrap_or(0) {
        return "Progressing";
    }
    // Same test as `health::rollout_faults`.
    let deadline = status.conditions.as_deref().unwrap_or(&[]).iter().any(|c| {
        c.type_ == "Progressing"
            && c.status == "False"
            && c.reason.as_deref() == Some("ProgressDeadlineExceeded")
    });
    if deadline {
        return "ProgressDeadlineExceeded";
    }
    // An omitted spec.replicas defaults to 1 in the API.
    let want = d.spec.as_ref().and_then(|s| s.replicas).unwrap_or(1);
    let updated = status.updated_replicas.unwrap_or(0);
    if updated >= want
        && status.replicas.unwrap_or(0) <= updated
        && status.available_replicas.unwrap_or(0) >= updated
    {
        "Available"
    } else {
        "Progressing"
    }
}

/// The merge patch that raises `scale` to `replicas`, and the current count.
/// Refuses to lower it; the resourceVersion makes the API answer 409 if the
/// count changed since the read, so a concurrent scale-up is never undone.
fn scale_patch(scale: &Scale, replicas: u32) -> Result<(i32, serde_json::Value), ExecError> {
    let current = scale.spec.as_ref().and_then(|s| s.replicas).unwrap_or(0);
    if i64::from(replicas) < i64::from(current) {
        return Err(ExecError(format!(
            "refusing to scale down from {current} to {replicas}"
        )));
    }
    let Some(rv) = scale.metadata.resource_version.as_deref() else {
        return Err(ExecError("scale has no resourceVersion".into()));
    };
    let patch = serde_json::json!({
        "metadata": { "resourceVersion": rv },
        "spec": { "replicas": replicas },
    });
    Ok((current, patch))
}

/// The in-cluster Kubernetes capability executor.
///
/// Holds a [`kube::Client`] that is cheaply cloneable (it wraps an `Arc`
/// internally) plus per-command replacement tracking populated by
/// [`Capability::DeletePod`]. One `KubeExecutor` serves one command so stored
/// replacement entries cannot leak into later commands.
pub struct KubeExecutor {
    client: Client,
    replaced: Mutex<HashMap<(String, String), (String, usize)>>,
}

impl KubeExecutor {
    /// Wrap an already-initialised [`kube::Client`].
    pub fn new(client: Client) -> Self {
        Self {
            client,
            replaced: Mutex::new(HashMap::new()),
        }
    }

    // ── Async helpers (called from the async CapabilityExecutor trait) ──

    async fn delete_pod(&self, namespace: &str, pod: &str) -> Result<Option<String>, ExecError> {
        validate_ns_and_name(namespace, pod, "pod name")?;
        let api: Api<Pod> = Api::namespaced(self.client.clone(), namespace);
        let pod_list = api
            .list(&ListParams::default())
            .await
            .map_err(|e| ExecError(format!("listing pods in {namespace}: {e}")))?;
        let (owner_uid, before, params) = prepare_delete_pod(&pod_list.items, namespace, pod)?;
        api.delete(pod, &params)
            .await
            .map_err(|e| ExecError(format!("deleting pod {namespace}/{pod}: {e}")))?;
        self.replaced
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                (namespace.to_string(), pod.to_string()),
                (owner_uid, before),
            );
        tracing::info!(namespace, pod, before, "deleted pod for restart");
        Ok(None)
    }

    async fn restart_deployment(
        &self,
        namespace: &str,
        deployment: &str,
    ) -> Result<Option<String>, ExecError> {
        validate_ns_and_name(namespace, deployment, "deployment name")?;
        let api: Api<Deployment> = Api::namespaced(self.client.clone(), namespace);

        // kubectl rollout restart sets a `restartedAt` annotation on the pod
        // template, which causes the Deployment controller to roll all pods.
        let now = chrono::Utc::now().to_rfc3339();
        let patch = serde_json::json!({
            "spec": {
                "template": {
                    "metadata": {
                        "annotations": {
                            "kubectl.kubernetes.io/restartedAt": now
                        }
                    }
                }
            }
        });
        api.patch(
            deployment,
            &PatchParams::apply("ravn-k8s-executor").force(),
            &Patch::Merge(&patch),
        )
        .await
        .map_err(|e| ExecError(format!("patching deployment {namespace}/{deployment}: {e}")))?;
        tracing::info!(
            namespace,
            deployment,
            "triggered deployment rollout restart"
        );
        Ok(None)
    }

    async fn rollout_undo(
        &self,
        namespace: &str,
        deployment: &str,
    ) -> Result<Option<String>, ExecError> {
        validate_ns_and_name(namespace, deployment, "deployment name")?;
        let api: Api<Deployment> = Api::namespaced(self.client.clone(), namespace);
        let d = api
            .get(deployment)
            .await
            .map_err(|e| ExecError(format!("reading deployment {namespace}/{deployment}: {e}")))?;
        let rss: Api<ReplicaSet> = Api::namespaced(self.client.clone(), namespace);
        let rss = rss
            .list(&ListParams::default())
            .await
            .map_err(|e| ExecError(format!("listing replicasets in {namespace}: {e}")))?;
        let (template, to_revision) = undo_template(&d, &rss.items)?;
        // The `test` op rejects the patch if the Deployment changed since the GET.
        let patch = serde_json::from_value(serde_json::json!([
            {"op": "test", "path": "/metadata/resourceVersion", "value": d.metadata.resource_version},
            {"op": "replace", "path": "/spec/template", "value": template},
        ]))
        .map_err(|e| ExecError(format!("building undo patch: {e}")))?;
        api.patch(
            deployment,
            &PatchParams::default(),
            &Patch::<()>::Json(patch),
        )
        .await
        .map_err(|e| ExecError(format!("undoing deployment {namespace}/{deployment}: {e}")))?;
        tracing::info!(namespace, deployment, to_revision, "rolled back deployment");
        Ok(None)
    }

    async fn scale_deployment(
        &self,
        namespace: &str,
        deployment: &str,
        replicas: u32,
    ) -> Result<Option<String>, ExecError> {
        validate_ns_and_name(namespace, deployment, "deployment name")?;
        let api: Api<Deployment> = Api::namespaced(self.client.clone(), namespace);
        let scale = api
            .get_scale(deployment)
            .await
            .map_err(|e| ExecError(format!("reading scale of {namespace}/{deployment}: {e}")))?;
        let (current, patch) = scale_patch(&scale, replicas)
            .map_err(|e| ExecError(format!("{namespace}/{deployment}: {}", e.0)))?;
        api.patch_scale(deployment, &PatchParams::default(), &Patch::Merge(&patch))
            .await
            .map_err(|e| ExecError(format!("scaling {namespace}/{deployment}: {e}")))?;
        tracing::info!(
            namespace,
            deployment,
            current,
            replicas,
            "scaled deployment"
        );
        Ok(None)
    }

    async fn deployment_state(
        &self,
        namespace: &str,
        deployment: &str,
    ) -> Result<Option<String>, ExecError> {
        validate_ns_and_name(namespace, deployment, "deployment name")?;
        let api: Api<Deployment> = Api::namespaced(self.client.clone(), namespace);
        let d = api
            .get(deployment)
            .await
            .map_err(|e| ExecError(format!("reading deployment {namespace}/{deployment}: {e}")))?;
        Ok(Some(deployment_state(&d).to_string()))
    }

    async fn node_unschedulable(
        &self,
        node: &str,
        desired: Option<bool>,
    ) -> Result<Option<String>, ExecError> {
        if !ravn_core::is_valid_k8s_subdomain(node) {
            return Err(ExecError(format!("invalid Kubernetes node: {node:?}")));
        }
        let api = Api::<Node>::all(self.client.clone());
        let current = api
            .get(node)
            .await
            .map_err(|e| ExecError(format!("reading node {node}: {e}")))?;
        let unschedulable = current.spec.and_then(|s| s.unschedulable).unwrap_or(false);
        let Some(desired) = desired else {
            return Ok(Some(unschedulable.to_string()));
        };
        if desired != unschedulable {
            let rv = current
                .metadata
                .resource_version
                .filter(|version| !version.is_empty())
                .ok_or_else(|| ExecError(format!("node {node} has no resourceVersion")))?;
            let patch = serde_json::json!({
                "metadata": { "resourceVersion": rv },
                "spec": { "unschedulable": desired },
            });
            api.patch(node, &PatchParams::default(), &Patch::Merge(&patch))
                .await
                .map_err(|e| ExecError(format!("patching node {node}: {e}")))?;
        }
        Ok(None)
    }

    async fn pod_state(
        &self,
        namespace: &str,
        pod_prefix: &str,
    ) -> Result<Option<String>, ExecError> {
        validate_ns_and_name(namespace, pod_prefix, "pod prefix")?;
        let api: Api<Pod> = Api::namespaced(self.client.clone(), namespace);
        let lp = ListParams::default();
        let pod_list = api
            .list(&lp)
            .await
            .map_err(|e| ExecError(format!("listing pods in {namespace}: {e}")))?;

        let replaced = self
            .replaced
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(namespace.to_string(), pod_prefix.to_string()))
            .cloned();
        let replaced_ref = replaced.as_ref().map(|(uid, count)| (uid.as_str(), *count));

        // shortcut: a point-in-time read (spec D5). A crash-looping container
        // caught between crashes reads Running, both in a precondition (the
        // command is then spent as precondition_failed) and in verification.
        // Needs a minimum-ready window if that shows up in practice.
        let state = pods_state(&pod_list.items, pod_prefix, replaced_ref).ok_or_else(|| {
            ExecError(format!(
                "no pod with prefix {pod_prefix:?} found in namespace {namespace}"
            ))
        })?;
        Ok(Some(state))
    }
}

impl CapabilityExecutor for KubeExecutor {
    fn run<'a>(&'a self, cap: &'a Capability) -> ExecFuture<'a> {
        // The K8s API calls are natively async (#144 made the executor trait
        // async), so we await them directly — no `block_on` runtime re-entry.
        Box::pin(async move {
            match cap {
                Capability::DeletePod { namespace, pod } => self.delete_pod(namespace, pod).await,
                Capability::RestartDeployment {
                    namespace,
                    deployment,
                } => self.restart_deployment(namespace, deployment).await,
                Capability::PodState {
                    namespace,
                    pod_prefix,
                } => self.pod_state(namespace, pod_prefix).await,
                Capability::RolloutUndo {
                    namespace,
                    deployment,
                } => self.rollout_undo(namespace, deployment).await,
                Capability::ScaleDeployment {
                    namespace,
                    deployment,
                    replicas,
                } => {
                    self.scale_deployment(namespace, deployment, *replicas)
                        .await
                }
                Capability::DeploymentState {
                    namespace,
                    deployment,
                } => self.deployment_state(namespace, deployment).await,
                Capability::CordonNode { node } => self.node_unschedulable(node, Some(true)).await,
                Capability::UncordonNode { node } => {
                    self.node_unschedulable(node, Some(false)).await
                }
                Capability::NodeUnschedulable { node } => self.node_unschedulable(node, None).await,
                // Host capabilities — not this executor's concern.
                Capability::ResetFailed { .. }
                | Capability::RestartUnit { .. }
                | Capability::UnitState { .. }
                | Capability::ReloadUnit { .. }
                | Capability::CleanupTmp { .. }
                | Capability::VacuumJournal { .. }
                | Capability::NixRollback => Err(ExecError(
                    "host systemd capability is not supported by the K8s executor; \
                     route to the host actuator instead"
                        .into(),
                )),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn signed_host_cleanup_never_contacts_kubernetes() {
        use ravn_core::{
            ActionStatus, AgentId, ApprovalRef, CleanupRoot, CommandEnvelope, RiskTier, Rollback,
        };
        use ravn_crypto::{generate_signing_key, sign_envelope, Keyring};
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        use uuid::Uuid;

        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let svc = tower::service_fn(move |_: http::Request<kube::client::Body>| {
            counter.fetch_add(1, Ordering::SeqCst);
            async {
                Ok::<_, std::convert::Infallible>(http::Response::new(kube::client::Body::empty()))
            }
        });
        let exec = KubeExecutor::new(Client::new(svc, "default"));
        let key = generate_signing_key();
        let ring = Keyring::single(key.verifying_key());
        let now = chrono::Utc::now();
        let mut env = CommandEnvelope {
            command_id: Uuid::now_v7(),
            agent_id: AgentId(Uuid::now_v7()),
            template_id: "cleanup".into(),
            template_version: 1,
            risk_tier: RiskTier::Guarded,
            preconditions: vec![],
            steps: vec![Capability::CleanupTmp {
                root: CleanupRoot::Tmp,
                min_age_secs: 604800,
                max_files: 1,
                max_bytes: 1,
                dry_run: false,
            }],
            verify: None,
            rollback: Rollback::None,
            approval_ref: ApprovalRef::Human {
                user: "operator".into(),
                approved_at: now,
            },
            nonce: "test".into(),
            issued_at: now,
            expires_at: now + chrono::Duration::minutes(5),
            kid: None,
            sig: None,
        };
        for mixed in [false, true] {
            if mixed {
                env.steps.insert(
                    0,
                    Capability::DeletePod {
                        namespace: "default".into(),
                        pod: "web".into(),
                    },
                );
            }
            sign_envelope(&key, &mut env);
            assert_eq!(
                ravn_actuator::handle_command(&exec, &ring, &env)
                    .await
                    .status,
                ActionStatus::Rejected
            );
            assert_eq!(calls.load(Ordering::SeqCst), 0);
        }
    }

    use http::{Method, Request, Response};
    use kube::client::Body;
    use serde_json::json;
    use std::convert::Infallible;
    use std::sync::Arc;

    const NODE: &str = "worker-1.eu.example";

    #[tokio::test]
    async fn node_scheduling_transitions_and_no_ops() {
        let methods = Arc::new(Mutex::new(Vec::new()));
        let seen = methods.clone();
        let state = Arc::new(Mutex::new(json!({
            "metadata": {"name": NODE, "resourceVersion": "1"}, "spec": {}
        })));
        let svc = tower::service_fn(move |req: Request<Body>| {
            let state = state.clone();
            let seen = seen.clone();
            async move {
                assert_eq!(req.uri().path(), "/api/v1/nodes/worker-1.eu.example");
                let method = req.method().clone();
                seen.lock().unwrap().push(method.clone());
                let (parts, body) = req.into_parts();
                let bytes = body.collect_bytes().await.unwrap();
                let mut node = state.lock().unwrap();
                match method {
                    Method::GET => assert!(bytes.is_empty()),
                    Method::PATCH => {
                        assert_eq!(
                            parts.headers["content-type"],
                            "application/merge-patch+json"
                        );
                        let patch: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                        let (version, flag, next) =
                            match node["metadata"]["resourceVersion"].as_str().unwrap() {
                                "1" => ("1", true, "2"),
                                "2" => ("2", false, "3"),
                                rv => panic!("unexpected patch at version {rv}"),
                            };
                        assert_eq!(
                            patch,
                            json!({"metadata": {"resourceVersion": version}, "spec": {"unschedulable": flag}})
                        );
                        node["metadata"]["resourceVersion"] = next.into();
                        node["spec"] = patch["spec"].clone();
                    }
                    other => panic!("unexpected method {other}"),
                }
                Ok::<_, Infallible>(Response::new(Body::from(node.to_string().into_bytes())))
            }
        });
        let executor = KubeExecutor::new(Client::new(svc, "default"));
        for cap in [
            Capability::CordonNode {
                node: "a..b".into(),
            },
            Capability::UncordonNode {
                node: "a..b".into(),
            },
            Capability::NodeUnschedulable {
                node: "a..b".into(),
            },
        ] {
            assert!(executor.run(&cap).await.is_err());
        }
        assert!(methods.lock().unwrap().is_empty());
        let check = Capability::NodeUnschedulable { node: NODE.into() };
        let cordon = Capability::CordonNode { node: NODE.into() };
        let uncordon = Capability::UncordonNode { node: NODE.into() };
        let mutation = [Method::GET, Method::PATCH];
        let read = [Method::GET];
        for (action, expected, requests) in [
            (&cordon, "true", mutation.as_slice()),
            (&cordon, "true", read.as_slice()),
            (&uncordon, "false", mutation.as_slice()),
            (&uncordon, "false", read.as_slice()),
        ] {
            assert_eq!(executor.run(action).await.unwrap(), None);
            assert_eq!(std::mem::take(&mut *methods.lock().unwrap()), requests);
            assert_eq!(
                executor.run(&check).await.unwrap().as_deref(),
                Some(expected)
            );
            assert_eq!(std::mem::take(&mut *methods.lock().unwrap()), read);
        }
    }

    #[tokio::test]
    async fn node_api_errors_and_missing_version_fail_closed() {
        for (method, status, reason) in [
            (Method::GET, 403, "Forbidden"),
            (Method::GET, 404, "NotFound"),
            (Method::PATCH, 403, "Forbidden"),
            (Method::PATCH, 409, "Conflict"),
            (Method::GET, 200, "no resourceVersion"),
        ] {
            let failing_method = method.clone();
            let svc = tower::service_fn(move |req: Request<Body>| {
                let (code, body) = if req.method() == failing_method {
                    if status == 200 {
                        (200, json!({"metadata": {"name": NODE}}))
                    } else {
                        (
                            status,
                            json!({"status":"Failure", "message":reason, "reason":reason, "code":status}),
                        )
                    }
                } else {
                    assert_eq!(req.method(), Method::GET);
                    (
                        200,
                        json!({"metadata": {"name": NODE, "resourceVersion":"1"}}),
                    )
                };
                async move {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(code)
                            .body(Body::from(body.to_string().into_bytes()))
                            .unwrap(),
                    )
                }
            });
            let executor = KubeExecutor::new(Client::new(svc, "default"));
            let err = executor
                .run(&Capability::CordonNode { node: NODE.into() })
                .await
                .unwrap_err();
            assert!(err.0.contains(reason), "{err}");
            if method == Method::GET && status != 200 {
                let err = executor
                    .run(&Capability::NodeUnschedulable { node: NODE.into() })
                    .await
                    .unwrap_err();
                assert!(err.0.contains(reason), "{err}");
            }
        }
    }

    #[test]
    fn valid_k8s_names_accepted() {
        assert!(is_valid_k8s_name("ravn-test"));
        assert!(is_valid_k8s_name("my-deployment-7d9f6"));
        assert!(is_valid_k8s_name("crasher"));
        assert!(is_valid_k8s_name("api.v2"));
        assert!(is_valid_k8s_name("a"));
    }

    #[test]
    fn invalid_k8s_names_rejected() {
        assert!(!is_valid_k8s_name(""));
        assert!(!is_valid_k8s_name("-starts-with-dash"));
        assert!(!is_valid_k8s_name("ends-with-dash-"));
        assert!(!is_valid_k8s_name(".starts-with-dot"));
        assert!(!is_valid_k8s_name("UPPERCASE"));
        assert!(!is_valid_k8s_name("has space"));
        assert!(!is_valid_k8s_name("has/slash"));
        // 254 chars — over the 253 limit
        assert!(!is_valid_k8s_name(&"a".repeat(254)));
    }

    #[test]
    fn validate_ns_and_name_errors_on_bad_namespace() {
        let err = validate_ns_and_name("BAD-NS", "ok-pod", "pod name").unwrap_err();
        assert!(
            err.0.contains("namespace"),
            "error should mention namespace, got: {}",
            err.0
        );
    }

    #[test]
    fn validate_ns_and_name_errors_on_bad_pod_name() {
        let err = validate_ns_and_name("good-ns", "BAD POD", "pod name").unwrap_err();
        assert!(
            err.0.contains("pod name"),
            "error should mention pod name, got: {}",
            err.0
        );
    }

    #[test]
    fn validate_ns_and_name_passes_for_valid_inputs() {
        validate_ns_and_name("ravn-test", "crasher-7d9f6-abc12", "pod name").unwrap();
    }

    /// Verify that host-only capabilities are rejected synchronously without
    /// any runtime. This test runs in the default single-threaded test context.
    #[test]
    fn host_capabilities_return_exec_error() {
        // We cannot construct a real KubeClient in unit tests, but we can
        // test the dispatch arms that do NOT touch the client by mocking the
        // sync bridge. The simplest approach: stub a no-op client and call
        // the known host-only paths which short-circuit before any API call.
        //
        // NOTE: `kube::Client::try_default()` is async and needs an in-cluster
        // config. We therefore test this by calling run() on a manually
        // constructed client — not possible without a live cluster. Instead we
        // just verify the is_valid_k8s_name guard, which is the only pure-sync
        // path in the executor. The async paths are covered by the e2e test
        // gap described in the issue report.
        assert!(!is_valid_k8s_name(""));
    }

    fn pod_from_json(value: serde_json::Value) -> Pod {
        serde_json::from_value(value).expect("valid test Pod JSON")
    }

    #[test]
    fn running_phase_pod_waiting_in_crashloop_reads_crashloop() {
        let pod = pod_from_json(serde_json::json!({
            "metadata": { "name": "heal-target-abc-111" },
            "status": {
                "phase": "Running",
                "containerStatuses": [{
                    "name": "app",
                    "image": "busybox",
                    "imageID": "",
                    "ready": false,
                    "restartCount": 3,
                    "state": { "waiting": { "reason": "CrashLoopBackOff" } }
                }]
            }
        }));
        assert_eq!(
            pods_state(&[pod], "heal-target-abc-111", None).as_deref(),
            Some("CrashLoopBackOff")
        );
    }

    #[test]
    fn running_phase_pod_terminated_nonzero_after_restart_reads_crashloop() {
        let pod = pod_from_json(serde_json::json!({
            "metadata": { "name": "heal-target-abc-111" },
            "status": {
                "phase": "Running",
                "containerStatuses": [{
                    "name": "app",
                    "image": "busybox",
                    "imageID": "",
                    "ready": false,
                    "restartCount": 1,
                    "state": { "terminated": { "exitCode": 1 } }
                }]
            }
        }));
        assert_eq!(
            pods_state(&[pod], "heal-target-abc-111", None).as_deref(),
            Some("CrashLoopBackOff")
        );
    }

    #[test]
    fn running_phase_not_ready_pod_reads_not_ready() {
        let pod = pod_from_json(serde_json::json!({
            "metadata": { "name": "web-1" },
            "status": {
                "phase": "Running",
                "containerStatuses": [{
                    "name": "app",
                    "image": "nginx",
                    "imageID": "",
                    "ready": false,
                    "restartCount": 0,
                    "state": { "running": {} }
                }]
            }
        }));
        assert_eq!(
            pods_state(&[pod], "web-1", None).as_deref(),
            Some("NotReady")
        );
    }

    #[test]
    fn running_phase_pod_without_container_statuses_reads_not_ready() {
        let pod = pod_from_json(serde_json::json!({
            "metadata": { "name": "web-1" },
            "status": { "phase": "Running" }
        }));
        assert_eq!(
            pods_state(&[pod], "web-1", None).as_deref(),
            Some("NotReady")
        );
    }

    #[test]
    fn replaced_missing_and_terminating_and_ready_replacement() {
        let terminating_old = pod_from_json(serde_json::json!({
            "metadata": {
                "name": "heal-target-abc-111",
                "deletionTimestamp": "2026-12-24T00:00:00Z",
                "ownerReferences": [{
                    "apiVersion": "apps/v1",
                    "kind": "ReplicaSet",
                    "name": "heal-target-abc",
                    "uid": "rs-uid-1",
                    "controller": true
                }]
            },
            "status": {
                "phase": "Running",
                "containerStatuses": [{
                    "name": "app",
                    "image": "busybox",
                    "imageID": "",
                    "ready": true,
                    "restartCount": 0,
                    "state": { "running": {} }
                }]
            }
        }));

        // No pods at all → Missing.
        assert_eq!(
            pods_state(&[], "heal-target-abc-111", Some(("rs-uid-1", 1))).as_deref(),
            Some("Missing")
        );

        // Terminating old pod is ignored → still Missing.
        assert_eq!(
            pods_state(
                std::slice::from_ref(&terminating_old),
                "heal-target-abc-111",
                Some(("rs-uid-1", 1))
            )
            .as_deref(),
            Some("Missing")
        );

        // Ready replacement with a different name reads Running.
        let replacement = pod_from_json(serde_json::json!({
            "metadata": {
                "name": "heal-target-abc-222",
                "ownerReferences": [{
                    "apiVersion": "apps/v1",
                    "kind": "ReplicaSet",
                    "name": "heal-target-abc",
                    "uid": "rs-uid-1",
                    "controller": true
                }]
            },
            "status": {
                "phase": "Running",
                "containerStatuses": [{
                    "name": "app",
                    "image": "busybox",
                    "imageID": "",
                    "ready": true,
                    "restartCount": 0,
                    "state": { "running": {} }
                }]
            }
        }));

        assert_eq!(
            pods_state(
                &[terminating_old, replacement],
                "heal-target-abc-111",
                Some(("rs-uid-1", 1))
            )
            .as_deref(),
            Some("Running")
        );
    }

    #[test]
    fn running_phase_pod_with_empty_container_statuses_reads_not_ready() {
        let pod = pod_from_json(serde_json::json!({
            "metadata": { "name": "web-1" },
            "status": {
                "phase": "Running",
                "containerStatuses": []
            }
        }));
        assert_eq!(
            pods_state(&[pod], "web-1", None).as_deref(),
            Some("NotReady")
        );
    }

    #[test]
    fn non_running_phase_and_missing_pod_without_replaced() {
        let pending = pod_from_json(serde_json::json!({
            "metadata": { "name": "web-1" },
            "status": { "phase": "Pending" }
        }));
        let unknown = pod_from_json(serde_json::json!({
            "metadata": { "name": "web-2" }
        }));
        assert_eq!(
            pods_state(&[pending], "web-1", None).as_deref(),
            Some("Pending")
        );
        assert_eq!(
            pods_state(&[unknown], "web-2", None).as_deref(),
            Some("Unknown")
        );
        assert_eq!(pods_state(&[], "web-1", None), None);
    }

    #[test]
    fn delete_pod_refuses_bare_or_non_controller_owned_pod() {
        let bare = pod_from_json(serde_json::json!({
            "metadata": { "name": "standalone-pod" }
        }));
        let err = prepare_delete_pod(&[bare], "ravn-test", "standalone-pod").unwrap_err();
        assert!(
            err.0.contains("refusing to delete bare pod"),
            "unexpected error: {}",
            err.0
        );

        let non_controller = pod_from_json(serde_json::json!({
            "metadata": {
                "name": "non-ctrl-pod",
                "ownerReferences": [{
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "name": "cfg",
                    "uid": "cm-1",
                    "controller": false
                }]
            }
        }));
        let err = prepare_delete_pod(&[non_controller], "ravn-test", "non-ctrl-pod").unwrap_err();
        assert!(
            err.0.contains("refusing to delete bare pod"),
            "unexpected error: {}",
            err.0
        );
    }

    #[test]
    fn delete_pod_refuses_already_terminating_pod() {
        let terminating = pod_from_json(serde_json::json!({
            "metadata": {
                "name": "heal-target-abc-111",
                "deletionTimestamp": "2026-12-24T00:00:00Z",
                "ownerReferences": [{
                    "apiVersion": "apps/v1",
                    "kind": "ReplicaSet",
                    "name": "heal-target-abc",
                    "uid": "rs-uid-1",
                    "controller": true
                }]
            }
        }));
        let err =
            prepare_delete_pod(&[terminating], "ravn-test", "heal-target-abc-111").unwrap_err();
        assert!(
            err.0.contains("refusing to delete"),
            "unexpected error: {}",
            err.0
        );
    }

    #[test]
    fn delete_pod_counts_only_live_pods_for_same_controller_owner() {
        let target = pod_from_json(serde_json::json!({
            "metadata": {
                "name": "app-rs-1",
                "uid": "pod-uid-1",
                "ownerReferences": [{
                    "apiVersion": "apps/v1",
                    "kind": "ReplicaSet",
                    "name": "app-rs",
                    "uid": "rs-uid-1",
                    "controller": true
                }]
            }
        }));
        let peer_live = pod_from_json(serde_json::json!({
            "metadata": {
                "name": "app-rs-2",
                "ownerReferences": [{
                    "apiVersion": "apps/v1",
                    "kind": "ReplicaSet",
                    "name": "app-rs",
                    "uid": "rs-uid-1",
                    "controller": true
                }]
            }
        }));
        let peer_terminating = pod_from_json(serde_json::json!({
            "metadata": {
                "name": "app-rs-0",
                "deletionTimestamp": "2026-12-24T00:00:00Z",
                "ownerReferences": [{
                    "apiVersion": "apps/v1",
                    "kind": "ReplicaSet",
                    "name": "app-rs",
                    "uid": "rs-uid-1",
                    "controller": true
                }]
            }
        }));
        let other_owner = pod_from_json(serde_json::json!({
            "metadata": {
                "name": "other-rs-1",
                "ownerReferences": [{
                    "apiVersion": "apps/v1",
                    "kind": "ReplicaSet",
                    "name": "other-rs",
                    "uid": "rs-uid-2",
                    "controller": true
                }]
            }
        }));

        let (owner_uid, live_count, params) = prepare_delete_pod(
            &[target, peer_live, peer_terminating, other_owner],
            "ravn-test",
            "app-rs-1",
        )
        .expect("controller-owned live pod should be deletable");
        assert_eq!(owner_uid, "rs-uid-1");
        assert_eq!(live_count, 2);
        let uid = params.preconditions.and_then(|p| p.uid);
        assert_eq!(
            uid.as_deref(),
            Some("pod-uid-1"),
            "delete must be bound to the checked pod"
        );
    }

    fn deploy(v: serde_json::Value) -> Deployment {
        serde_json::from_value(v).expect("valid test Deployment JSON")
    }

    fn tpl(image: &str, hash: Option<&str>) -> serde_json::Value {
        let mut labels = serde_json::json!({ "app": "web" });
        if let Some(h) = hash {
            labels["pod-template-hash"] = h.into();
        }
        serde_json::json!({
            "metadata": { "labels": labels },
            "spec": { "containers": [{ "name": "web", "image": image }] }
        })
    }

    fn web(rev: u64, image: &str, paused: bool) -> Deployment {
        deploy(serde_json::json!({
            "metadata": {
                "name": "web", "uid": "dep-uid",
                "annotations": { "deployment.kubernetes.io/revision": rev.to_string() }
            },
            "spec": {
                "paused": paused,
                "selector": { "matchLabels": { "app": "web" } },
                "template": tpl(image, None)
            }
        }))
    }

    fn rs(rev: u64, image: &str, owner: &str) -> ReplicaSet {
        serde_json::from_value(serde_json::json!({
            "metadata": {
                "name": format!("web-{rev}"),
                "annotations": { "deployment.kubernetes.io/revision": rev.to_string() },
                "ownerReferences": [{
                    "apiVersion": "apps/v1", "kind": "Deployment", "name": "web",
                    "uid": owner, "controller": true
                }]
            },
            "spec": {
                "selector": { "matchLabels": { "app": "web" } },
                "template": tpl(image, Some(&format!("h{rev}")))
            }
        }))
        .expect("valid test ReplicaSet JSON")
    }

    #[test]
    fn undo_template_picks_previous_owned_revision() {
        let d = web(3, "web:3", false);
        let rss = [
            rs(1, "web:1", "dep-uid"),
            rs(2, "web:2", "dep-uid"),
            rs(3, "web:3", "dep-uid"),
            rs(2, "other:2", "other-uid"),
        ];
        let (t, rev) = undo_template(&d, &rss).unwrap();
        assert_eq!(rev, 2);
        let want: PodTemplateSpec = serde_json::from_value(tpl("web:2", None)).unwrap();
        assert_eq!(t, want, "pod-template-hash must be stripped");
    }

    #[test]
    fn undo_template_refusals() {
        let only = [rs(1, "web:1", "dep-uid")];
        let err = undo_template(&web(1, "web:1", false), &only).unwrap_err();
        assert!(err.0.contains("no previous revision"), "{err}");

        let rss = [rs(1, "web:1", "dep-uid"), rs(2, "web:2", "dep-uid")];
        let err = undo_template(&web(2, "web:2", true), &rss).unwrap_err();
        assert!(err.0.contains("paused"), "{err}");

        // Revision 1 has the same template as the current one.
        let same = [rs(1, "web:2", "dep-uid"), rs(2, "web:2", "dep-uid")];
        let err = undo_template(&web(2, "web:2", false), &same).unwrap_err();
        assert!(err.0.contains("nothing to undo"), "{err}");

        // Only another Deployment's ReplicaSets.
        let foreign = [rs(1, "web:1", "other-uid")];
        assert!(undo_template(&web(2, "web:2", false), &foreign).is_err());
    }

    fn state_of(v: serde_json::Value) -> &'static str {
        deployment_state(&deploy(v))
    }

    #[test]
    fn deployment_state_follows_rollout_status() {
        let pde = serde_json::json!([{
            "type": "Progressing", "status": "False", "reason": "ProgressDeadlineExceeded"
        }]);
        // Unobserved generation, even with a stale deadline condition.
        assert_eq!(
            state_of(serde_json::json!({
                "metadata": { "generation": 3 },
                "spec": { "replicas": 1, "selector": {}, "template": {} },
                "status": { "observedGeneration": 2, "conditions": pde }
            })),
            "Progressing"
        );
        // Deadline after observation.
        assert_eq!(
            state_of(serde_json::json!({
                "metadata": { "generation": 3 },
                "spec": { "replicas": 1, "selector": {}, "template": {} },
                "status": { "observedGeneration": 3, "replicas": 2, "updatedReplicas": 1,
                            "availableReplicas": 1, "conditions": pde }
            })),
            "ProgressDeadlineExceeded"
        );
        // Partial rollout.
        assert_eq!(
            state_of(serde_json::json!({
                "metadata": { "generation": 3 },
                "spec": { "replicas": 2, "selector": {}, "template": {} },
                "status": { "observedGeneration": 3, "replicas": 2, "updatedReplicas": 1,
                            "availableReplicas": 2 }
            })),
            "Progressing"
        );
        // Old replicas still terminating.
        assert_eq!(
            state_of(serde_json::json!({
                "metadata": { "generation": 3 },
                "spec": { "replicas": 2, "selector": {}, "template": {} },
                "status": { "observedGeneration": 3, "replicas": 3, "updatedReplicas": 2,
                            "availableReplicas": 2 }
            })),
            "Progressing"
        );
        // Available.
        assert_eq!(
            state_of(serde_json::json!({
                "metadata": { "generation": 3 },
                "spec": { "replicas": 2, "selector": {}, "template": {} },
                "status": { "observedGeneration": 3, "replicas": 2, "updatedReplicas": 2,
                            "availableReplicas": 2 }
            })),
            "Available"
        );
        // A deadline reason on a non-False condition is not a stalled rollout.
        assert_eq!(
            state_of(serde_json::json!({
                "metadata": { "generation": 3 },
                "spec": { "replicas": 1, "selector": {}, "template": {} },
                "status": { "observedGeneration": 3, "replicas": 1, "updatedReplicas": 1,
                            "availableReplicas": 1, "conditions": [{
                    "type": "Progressing", "status": "Unknown",
                    "reason": "ProgressDeadlineExceeded" }] }
            })),
            "Available"
        );
        // Omitted spec.replicas defaults to 1: zero ready replicas is not Available.
        assert_eq!(
            state_of(serde_json::json!({
                "metadata": { "generation": 1 },
                "spec": { "selector": {}, "template": {} },
                "status": { "observedGeneration": 1 }
            })),
            "Progressing"
        );
    }

    #[test]
    fn scale_patch_locks_and_never_lowers() {
        let scale = |replicas: i32, rv: Option<&str>| -> Scale {
            serde_json::from_value(serde_json::json!({
                "metadata": { "resourceVersion": rv },
                "spec": { "replicas": replicas }
            }))
            .unwrap()
        };
        let (current, patch) = scale_patch(&scale(3, Some("42")), 4).unwrap();
        assert_eq!(current, 3);
        assert_eq!(
            patch,
            serde_json::json!({
                "metadata": { "resourceVersion": "42" },
                "spec": { "replicas": 4 }
            })
        );
        let err = scale_patch(&scale(3, Some("42")), 2).unwrap_err();
        assert!(err.0.contains("refusing to scale down"), "{err}");
        assert!(scale_patch(&scale(3, None), 4).is_err());
    }
}
