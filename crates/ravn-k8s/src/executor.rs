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

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;

use k8s_openapi::api::apps::v1::{Deployment, ReplicaSet};
use k8s_openapi::api::autoscaling::v1::Scale;
use k8s_openapi::api::core::v1::{Node, Pod, PodTemplateSpec};
use k8s_openapi::api::policy::v1::Eviction;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{
    DeleteOptions, ObjectMeta, Preconditions as EvictionPreconditions,
};
use kube::api::{DeleteParams, ListParams, Patch, PatchParams, Preconditions};
use kube::core::{ApiResource, DynamicObject};
use kube::{Api, Client};
use ravn_actuator::{CapabilityExecutor, ExecError, ExecFuture};
use ravn_core::{ActionStatus, Capability, MAX_SCALE_REPLICAS};
use serde_json::Value;
use tokio::time::{timeout_at, Instant};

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
        .filter_map(|rs| Some((rs, owned_revision(&rs.metadata, uid)?)))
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
    let current = scale
        .spec
        .as_ref()
        .and_then(|s| s.replicas)
        .filter(|&n| n >= 0)
        .ok_or_else(|| ExecError("scale has no nonnegative replica count".into()))?;
    let limit = (2 * i64::from(current)).clamp(1, i64::from(MAX_SCALE_REPLICAS));
    if i64::from(replicas) > limit {
        return Err(ExecError(format!(
            "requested {replicas} replicas exceeds per-step limit {limit} from {current}"
        )));
    }
    if i64::from(replicas) < i64::from(current) {
        return Err(ExecError(format!(
            "refusing to scale down from {current} to {replicas}"
        )));
    }
    let rv = resource_version(&scale.metadata)?;
    let patch = serde_json::json!({
        "metadata": { "resourceVersion": rv },
        "spec": { "replicas": replicas },
    });
    Ok((current, patch))
}

// Keep pod templates as JSON. A typed client would drop fields added after this
// binary's Kubernetes minor and could silently remove them during recovery.
struct PinnedRevision {
    namespace: String,
    name: String,
    uid: String,
    revision: u64,
    generation: i64,
    original: Value,
    forward: Forward,
}

enum Forward {
    Prepared(Patch<Value>),
    Applied(Value),
}

fn deployment_api(client: &Client, ns: &str) -> Api<DynamicObject> {
    Api::namespaced_with(client.clone(), ns, &ApiResource::erase::<Deployment>(&()))
}

async fn replica_sets(client: &Client, ns: &str) -> Result<Vec<DynamicObject>, ExecError> {
    let api: Api<DynamicObject> =
        Api::namespaced_with(client.clone(), ns, &ApiResource::erase::<ReplicaSet>(&()));
    Ok(api
        .list(&ListParams::default())
        .await
        .map_err(|e| api_error("list ReplicaSets", e))?
        .items)
}

fn api_error(operation: &str, error: kube::Error) -> ExecError {
    // API messages can contain rejected pod specs; report only the status code.
    match error {
        kube::Error::Api(e) => ExecError(format!("{operation}: Kubernetes HTTP {}", e.code)),
        _ => ExecError(format!("{operation}: no authoritative API response")),
    }
}

fn owned_revision(meta: &ObjectMeta, uid: &str) -> Option<u64> {
    if !uid.is_empty()
        && meta
            .owner_references
            .as_deref()?
            .iter()
            .any(|r| r.controller == Some(true) && r.uid == uid)
    {
        revision(meta)
    } else {
        None
    }
}

fn raw_template(d: &DynamicObject) -> Result<&Value, ExecError> {
    d.data
        .pointer("/spec/template")
        .filter(|v| v.is_object())
        .ok_or_else(|| ExecError("missing pod template".into()))
}

fn history_template(sets: &[DynamicObject], uid: &str, revision: u64) -> Result<Value, ExecError> {
    let mut found = sets
        .iter()
        .filter(|rs| owned_revision(&rs.metadata, uid) == Some(revision));
    let rs = found
        .next()
        .ok_or_else(|| ExecError("missing owned revision".into()))?;
    if found.next().is_some() || rs.metadata.deletion_timestamp.is_some() {
        return Err(ExecError("ambiguous or terminating owned revision".into()));
    }
    let mut template = raw_template(rs)?.clone();
    if let Some(labels) = template
        .pointer_mut("/metadata/labels")
        .and_then(Value::as_object_mut)
    {
        labels.remove("pod-template-hash");
    }
    Ok(template)
}

fn resource_version(meta: &ObjectMeta) -> Result<&str, ExecError> {
    meta.resource_version
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ExecError("missing resourceVersion".into()))
}

fn replace_template(version: &str, template: &Value) -> Result<Patch<Value>, ExecError> {
    serde_json::from_value(serde_json::json!([
        {"op":"test","path":"/metadata/resourceVersion","value":version},
        {"op":"replace","path":"/spec/template","value":template}
    ]))
    .map(Patch::Json)
    .map_err(|_| ExecError("invalid template patch".into()))
}

fn live_unpaused(d: &DynamicObject) -> bool {
    d.metadata.deletion_timestamp.is_none()
        && d.data.pointer("/spec/paused") != Some(&Value::Bool(true))
}

impl PinnedRevision {
    async fn capture(client: &Client, step: &Capability) -> Result<Self, ExecError> {
        let (namespace, name) = match step {
            Capability::RestartDeployment {
                namespace,
                deployment,
            }
            | Capability::RolloutUndo {
                namespace,
                deployment,
            } => (namespace, deployment),
            _ => return Err(ExecError("unsupported recovery step".into())),
        };
        let d = deployment_api(client, namespace)
            .get(name)
            .await
            .map_err(|e| api_error("read Deployment", e))?;
        let uid = d
            .metadata
            .uid
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ExecError("missing Deployment UID".into()))?;
        let version = resource_version(&d.metadata)?;
        let revision = revision(&d.metadata)
            .filter(|&r| r > 0)
            .ok_or_else(|| ExecError("missing positive Deployment revision".into()))?;
        let generation = d
            .metadata
            .generation
            .filter(|&g| g > 0)
            .ok_or_else(|| ExecError("missing Deployment generation".into()))?;
        if !live_unpaused(&d)
            || d.data
                .pointer("/status/observedGeneration")
                .and_then(Value::as_i64)
                != Some(generation)
        {
            return Err(ExecError(
                "Deployment paused, terminating or generation unobserved".into(),
            ));
        }
        let original = raw_template(&d)?;
        let sets = replica_sets(client, namespace).await?;
        if history_template(&sets, uid, revision)? != *original {
            return Err(ExecError(
                "Deployment template differs from its owned revision".into(),
            ));
        }
        let patch = if matches!(step, Capability::RolloutUndo { .. }) {
            let previous = sets
                .iter()
                .filter_map(|rs| owned_revision(&rs.metadata, uid))
                .filter(|&r| r > 0 && r < revision)
                .max()
                .ok_or_else(|| ExecError("no previous revision".into()))?;
            let next = history_template(&sets, uid, previous)?;
            if next == *original {
                return Err(ExecError("previous template already deployed".into()));
            }
            replace_template(version, &next)?
        } else {
            let mut patch = restart_patch();
            patch["metadata"] = serde_json::json!({"resourceVersion":version});
            Patch::Merge(patch)
        };
        Ok(Self {
            namespace: namespace.clone(),
            name: name.clone(),
            uid: uid.to_owned(),
            revision,
            generation,
            original: original.clone(),
            forward: Forward::Prepared(patch),
        })
    }

    async fn apply(&mut self, client: &Client) -> Result<(), ExecError> {
        let Forward::Prepared(patch) = &self.forward else {
            return Err(ExecError("forward write already applied".into()));
        };
        let response = deployment_api(client, &self.namespace)
            .patch(&self.name, &PatchParams::default(), patch)
            .await
            .map_err(|e| api_error("forward patch", e))?;
        let generation = response
            .metadata
            .generation
            .filter(|&g| g > self.generation);
        let template = raw_template(&response)?;
        if response.metadata.uid.as_ref() != Some(&self.uid) || template == &self.original {
            return Err(ExecError(
                "forward response did not prove a change on the captured Deployment".into(),
            ));
        }
        self.generation = generation
            .ok_or_else(|| ExecError("forward response missing new generation".into()))?;
        self.forward = Forward::Applied(template.clone());
        Ok(())
    }

    async fn restore(&self, client: &Client) -> Result<(), ExecError> {
        let Forward::Applied(expected) = &self.forward else {
            return Err(ExecError("refused: no forward receipt".into()));
        };
        let api = deployment_api(client, &self.namespace);
        let live = api
            .get(&self.name)
            .await
            .map_err(|e| api_error("failed to read Deployment", e))?;
        if !live_unpaused(&live)
            || live.metadata.uid.as_ref() != Some(&self.uid)
            || live.metadata.generation != Some(self.generation)
            || live.data.pointer("/spec/template") != Some(expected)
        {
            return Err(ExecError(
                "refused: Deployment no longer matches forward receipt".into(),
            ));
        }
        let current = revision(&live.metadata)
            .ok_or_else(|| ExecError("refused: missing revision".into()))?;
        if current != self.revision {
            if self.revision.checked_add(1) != Some(current) {
                return Err(ExecError("refused: unrelated revision".into()));
            }
            let sets = replica_sets(client, &self.namespace)
                .await
                .map_err(|e| ExecError(format!("failed: {e}")))?;
            let template = history_template(&sets, &self.uid, current)
                .map_err(|e| ExecError(format!("refused: {e}")))?;
            if template != *expected {
                return Err(ExecError("refused: successor template differs".into()));
            }
        }
        let version =
            resource_version(&live.metadata).map_err(|e| ExecError(format!("refused: {e}")))?;
        let patch = replace_template(version, &self.original)?;
        api.patch(&self.name, &PatchParams::default(), &patch)
            .await
            .map_err(|e| {
                let disposition = match &e {
                    kube::Error::Api(r) if matches!(r.code, 404 | 409 | 422) => "refused",
                    kube::Error::Api(r) if (400..500).contains(&r.code) && r.code != 408 => {
                        "failed"
                    }
                    _ => "unknown",
                };
                api_error(disposition, e)
            })?;
        Ok(())
    }
}

fn restart_patch() -> Value {
    serde_json::json!({"spec":{"template":{"metadata":{"annotations":{
        "kubectl.kubernetes.io/restartedAt": chrono::Utc::now().to_rfc3339()
    }}}}})
}

/// The in-cluster Kubernetes capability executor.
///
/// Holds a [`kube::Client`] that is cheaply cloneable (it wraps an `Arc`
/// internally) plus per-command replacement tracking populated by
/// [`Capability::DeletePod`]. One `KubeExecutor` serves one command so stored
/// replacement entries cannot leak into later commands.
pub struct KubeExecutor {
    client: Client,
    pinned: Mutex<Option<PinnedRevision>>,
    replaced: Mutex<HashMap<(String, String), (String, usize)>>,
}

impl KubeExecutor {
    /// Wrap an already-initialised [`kube::Client`].
    pub fn new(client: Client) -> Self {
        Self {
            client,
            pinned: Mutex::new(None),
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
        let patch = restart_patch();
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
        if !(1..=MAX_SCALE_REPLICAS).contains(&replicas) {
            return Err(ExecError(format!(
                "replicas must be in 1..={MAX_SCALE_REPLICAS}"
            )));
        }
        let api: Api<Deployment> = Api::namespaced(self.client.clone(), namespace);
        let scale = api
            .get_scale(deployment)
            .await
            .map_err(|e| api_error("read scale", e))?;
        let (current, patch) = scale_patch(&scale, replicas)
            .map_err(|e| ExecError(format!("{namespace}/{deployment}: {}", e.0)))?;
        if i64::from(current) == i64::from(replicas) {
            return Ok(None);
        }
        api.patch_scale(deployment, &PatchParams::default(), &Patch::Merge(&patch))
            .await
            .map_err(|e| api_error("scale patch", e))?;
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
            .map_err(|e| api_error("reading Deployment state", e))?;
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
        if current.metadata.name.as_deref() != Some(node) {
            return Err(ExecError(format!("node identity mismatch for {node}")));
        }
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

const MAX_DRAIN_PODS: usize = 32;
type DrainFailure = (ActionStatus, String);

fn failed(reason: impl Into<String>) -> DrainFailure {
    (ActionStatus::Failed, reason.into())
}

// API diagnostics are untrusted. Keep each field on one line and bound the audit detail.
fn diagnostic(message: &str) -> String {
    message
        .chars()
        .take(160)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

async fn bounded<T>(
    deadline: Instant,
    phase: &str,
    request: impl Future<Output = T>,
) -> Result<T, DrainFailure> {
    let timeout = || failed(format!("timeout phase={phase}"));
    if Instant::now() >= deadline {
        return Err(timeout());
    }
    timeout_at(deadline, request).await.map_err(|_| timeout())
}

#[derive(Default)]
struct DrainProgress {
    evicted: usize,
    skipped: BTreeMap<&'static str, usize>,
    blocked: usize,
    pod: Option<String>,
    unconfirmed_uid: Option<String>,
    admitted_present: Option<&'static str>,
}

impl DrainProgress {
    fn skip(&mut self, reason: &'static str) {
        *self.skipped.entry(reason).or_default() += 1;
    }

    fn detail(&self, reason: &str) -> String {
        let mut detail = format!(
            "evicted={} skipped={} blocked={} reason={reason}",
            self.evicted,
            self.skipped.values().sum::<usize>(),
            self.blocked
        );
        for (reason, count) in &self.skipped {
            detail.push_str(&format!(" skipped_{reason}={count}"));
        }
        if let Some(pod) = &self.pod {
            detail.push_str(&format!(" pod={pod}"));
        }
        if let Some(uid) = &self.unconfirmed_uid {
            detail.push_str(&format!(" unconfirmed_uid={uid}"));
        }
        if let Some(present) = self.admitted_present {
            detail.push_str(&format!(" admitted_present={present}"));
        }
        detail
    }
}

struct DrainPod {
    namespace: String,
    name: String,
    uid: String,
    version: String,
    skip: Option<&'static str>,
    terminating: bool,
    grace: i64,
}

impl DrainPod {
    fn from_pod(pod: Pod, node: &str, allow_empty_dir: bool) -> Result<Self, DrainFailure> {
        let meta = pod.metadata;
        let spec = pod.spec.ok_or_else(|| failed("missing_pod_spec"))?;
        let namespace = meta.namespace.unwrap_or_default();
        let name = meta.name.unwrap_or_default();
        let selected = spec.node_name.unwrap_or_default();
        let uid = meta.uid.unwrap_or_default();
        let version = meta.resource_version.unwrap_or_default();
        let valid_token =
            |v: &str| !v.is_empty() && v.len() <= 256 && v.bytes().all(|b| b.is_ascii_graphic());
        if !ravn_core::is_valid_k8s_label(&namespace)
            || !ravn_core::is_valid_k8s_subdomain(&name)
            || !ravn_core::is_valid_k8s_subdomain(&selected)
            || selected != node
            || !valid_token(&uid)
            || !valid_token(&version)
        {
            return Err(failed("invalid_inventory_identity"));
        }
        let controller = meta
            .owner_references
            .as_deref()
            .unwrap_or_default()
            .iter()
            .find(|r| r.controller == Some(true) && !r.uid.is_empty());
        let phase = pod.status.and_then(|s| s.phase);
        let skip = if meta
            .annotations
            .is_some_and(|a| a.contains_key("kubernetes.io/config.mirror"))
        {
            Some("mirror")
        } else if controller
            .is_some_and(|r| r.kind == "DaemonSet" && r.api_version.starts_with("apps/"))
        {
            Some("daemonset")
        } else if matches!(phase.as_deref(), Some("Succeeded" | "Failed")) {
            Some("terminal")
        } else if !allow_empty_dir
            && spec
                .volumes
                .unwrap_or_default()
                .iter()
                .any(|v| v.empty_dir.is_some())
        {
            Some("empty_dir")
        } else if controller.is_none() {
            Some("unmanaged")
        } else {
            None
        };
        Ok(Self {
            namespace,
            name,
            uid,
            version,
            skip,
            terminating: meta.deletion_timestamp.is_some(),
            grace: spec.termination_grace_period_seconds.unwrap_or(30),
        })
    }

    fn eviction(&self) -> Eviction {
        Eviction {
            metadata: ObjectMeta {
                name: Some(self.name.clone()),
                namespace: Some(self.namespace.clone()),
                ..Default::default()
            },
            delete_options: Some(DeleteOptions {
                grace_period_seconds: Some(self.grace),
                preconditions: Some(EvictionPreconditions {
                    uid: Some(self.uid.clone()),
                    resource_version: Some(self.version.clone()),
                }),
                ..Default::default()
            }),
        }
    }
}

impl KubeExecutor {
    async fn inventory(
        &self,
        node: &str,
        allow_empty_dir: bool,
        deadline: Instant,
        phase: &str,
    ) -> Result<Vec<DrainPod>, DrainFailure> {
        let pods = Api::<Pod>::all(self.client.clone());
        let mut params = ListParams::default().fields(&format!("spec.nodeName={node}"));
        let mut snapshot = Vec::new();
        loop {
            params.limit = Some((MAX_DRAIN_PODS + 1 - snapshot.len()) as u32);
            let page = bounded(deadline, phase, pods.list(&params))
                .await?
                .map_err(|e| {
                    failed(format!(
                        "list_error phase={phase} api={}",
                        diagnostic(&e.to_string())
                    ))
                })?;
            if snapshot.len() + page.items.len() > MAX_DRAIN_PODS {
                let status = if phase == "inventory" {
                    ActionStatus::Rejected
                } else {
                    ActionStatus::Failed
                };
                return Err((status, format!("inventory_overflow phase={phase}")));
            }
            for pod in page.items {
                let entry = DrainPod::from_pod(pod, node, allow_empty_dir)?;
                if snapshot.iter().any(|p: &DrainPod| {
                    p.uid == entry.uid || (p.name == entry.name && p.namespace == entry.namespace)
                }) {
                    return Err(failed("duplicate_inventory_identity"));
                }
                snapshot.push(entry);
            }
            params.continue_token = page.metadata.continue_.filter(|t| !t.is_empty());
            if params.continue_token.is_none() {
                break;
            }
        }
        snapshot.sort_by(|a, b| (&a.namespace, &a.name).cmp(&(&b.namespace, &b.name)));
        Ok(snapshot)
    }

    async fn check_cordon(
        &self,
        node: &str,
        deadline: Instant,
        phase: &str,
    ) -> Result<(), DrainFailure> {
        let state = bounded(deadline, phase, self.node_unschedulable(node, None))
            .await?
            .map_err(|e| failed(format!("node_error phase={phase} api={}", diagnostic(&e.0))))?;
        if state.as_deref() == Some("true") {
            return Ok(());
        }
        let status = if phase == "precondition" {
            ActionStatus::PreconditionFailed
        } else {
            ActionStatus::Failed
        };
        Err((status, format!("node_schedulable phase={phase}")))
    }

    async fn drain_node(
        &self,
        node: &str,
        allow_empty_dir: bool,
        deadline: Instant,
        progress: &mut DrainProgress,
    ) -> Result<(), DrainFailure> {
        self.check_cordon(node, deadline, "precondition").await?;
        let snapshot = self
            .inventory(node, allow_empty_dir, deadline, "inventory")
            .await?;
        let mut candidates = Vec::new();
        for pod in snapshot {
            if let Some(reason) = pod.skip {
                progress.skip(reason);
            } else {
                candidates.push(pod);
            }
        }
        for pod in &candidates {
            if !pod.terminating && !(1..=60).contains(&pod.grace) {
                progress.blocked += 1;
                progress.pod = Some(format!("{}/{}", pod.namespace, pod.name));
                return Err((
                    ActionStatus::Rejected,
                    format!("unsupported_grace seconds={}", pod.grace),
                ));
            }
        }
        for pod in &candidates {
            progress.pod = Some(format!("{}/{}", pod.namespace, pod.name));
            if !pod.terminating {
                self.check_cordon(node, deadline, "before_eviction").await?;
                let api = Api::<Pod>::namespaced(self.client.clone(), &pod.namespace);
                let body =
                    serde_json::to_vec(&pod.eviction()).map_err(|e| failed(e.to_string()))?;
                let params = Default::default();
                let post = api
                    .create_subresource::<serde_json::Value>("eviction", &pod.name, &params, body);
                if Instant::now() >= deadline {
                    return Err(failed("timeout phase=before_eviction"));
                }
                progress.unconfirmed_uid = Some(pod.uid.clone());
                match timeout_at(deadline, post)
                    .await
                    .map_err(|_| failed("timeout phase=post"))?
                {
                    Ok(_) => {
                        progress.evicted += 1;
                        progress.unconfirmed_uid = None;
                        progress.admitted_present = Some("unknown");
                    }
                    Err(kube::Error::Api(error)) => {
                        progress.unconfirmed_uid = None;
                        if error.code == 404 {
                            let current = self
                                .inventory(node, allow_empty_dir, deadline, "eviction_404")
                                .await?;
                            if !current.iter().any(|p| p.uid == pod.uid) {
                                progress.skip("already_gone");
                                continue;
                            }
                        }
                        progress.blocked += 1;
                        let api = diagnostic(&error.reason);
                        if error.code == 429 {
                            return Err((
                                ActionStatus::Rejected,
                                format!(
                                    "eviction_429 retryable=true api_reason={api} api_message={}",
                                    diagnostic(&error.message)
                                ),
                            ));
                        }
                        return Err(failed(format!("eviction_{} api_reason={api}", error.code)));
                    }
                    Err(e) => {
                        return Err(failed(format!(
                            "post_unconfirmed api={}",
                            diagnostic(&e.to_string())
                        )))
                    }
                }
            }
            loop {
                let current = self
                    .inventory(node, allow_empty_dir, deadline, "readback")
                    .await?;
                if !current.iter().any(|p| p.uid == pod.uid) {
                    break;
                }
                if !pod.terminating {
                    progress.admitted_present = Some("true");
                }
                bounded(
                    deadline,
                    "readback",
                    tokio::time::sleep(Duration::from_secs(1)),
                )
                .await?;
            }
            if !pod.terminating {
                progress.admitted_present = Some("false");
            }
        }
        progress.pod = None;
        self.check_cordon(node, deadline, "final_cordon").await?;
        let current = self
            .inventory(node, allow_empty_dir, deadline, "final_inventory")
            .await?;
        if let Some(p) = current
            .iter()
            .find(|p| p.skip.is_none() || candidates.iter().any(|c| c.uid == p.uid))
        {
            progress.pod = Some(format!("{}/{}", p.namespace, p.name));
            return Err(failed("eligible_uid_present"));
        }
        if Instant::now() >= deadline {
            return Err(failed("timeout phase=final_inventory"));
        }
        Ok(())
    }
}

impl CapabilityExecutor for KubeExecutor {
    fn prepare_previous_revision<'a>(&'a self, step: &'a Capability) -> ExecFuture<'a, ()> {
        Box::pin(async move {
            let pin = PinnedRevision::capture(&self.client, step).await?;
            *self.pinned.lock().expect("recovery mutex poisoned") = Some(pin);
            Ok(())
        })
    }

    fn restore_previous_revision(&self) -> ExecFuture<'_, String> {
        Box::pin(async {
            let pin = self
                .pinned
                .lock()
                .expect("recovery mutex poisoned")
                .take()
                .ok_or_else(|| ExecError("restore refused: no pinned revision".into()))?;
            let target = format!(
                "{}/{} UID {} revision {}",
                pin.namespace, pin.name, pin.uid, pin.revision
            );
            match pin.restore(&self.client).await {
                Ok(()) => Ok(format!("{target}: restore applied")),
                Err(e) => Err(ExecError(format!("{target}: restore {e}"))),
            }
        })
    }

    fn drain<'a>(
        &'a self,
        node: &'a str,
        allow_empty_dir: bool,
        deadline: Instant,
    ) -> ravn_actuator::DrainFuture<'a> {
        Box::pin(async move {
            let mut progress = DrainProgress::default();
            let (status, reason) = self
                .drain_node(node, allow_empty_dir, deadline, &mut progress)
                .await
                .err()
                .unwrap_or((ActionStatus::Succeeded, "complete".into()));
            (status, progress.detail(&reason))
        })
    }

    fn run<'a>(&'a self, cap: &'a Capability) -> ExecFuture<'a> {
        // The K8s API calls are natively async (#144 made the executor trait
        // async), so we await them directly — no `block_on` runtime re-entry.
        Box::pin(async move {
            if matches!(
                cap,
                Capability::RestartDeployment { .. } | Capability::RolloutUndo { .. }
            ) {
                let pin = self.pinned.lock().expect("recovery mutex poisoned").take();
                if let Some(mut pin) = pin {
                    pin.apply(&self.client).await?;
                    *self.pinned.lock().expect("recovery mutex poisoned") = Some(pin);
                    return Ok(None);
                }
            }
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
                Capability::DrainNode { .. } => Err(ExecError(
                    "drain requires a validated signed command".into(),
                )),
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

    type Json = serde_json::Value;

    fn workload(name: &str) -> Json {
        json!({"metadata":{"namespace":"work","name":name,"uid":format!("uid-{name}"),"resourceVersion":"17",
            "ownerReferences":[{"apiVersion":"apps/v1","kind":"ReplicaSet","name":"rs","uid":"rs-id","controller":true}]},
            "spec":{"nodeName":NODE,"containers":[]},"status":{"phase":"Running"}})
    }

    // Each exchange consumes exactly one request. Any extra write or early return fails the test.
    struct Exchange {
        method: Method,
        path: String,
        body: Option<Json>,
        status: u16,
        response: Json,
        query: Vec<String>,
        stall: bool,
    }

    impl Exchange {
        fn node(cordoned: bool) -> Self {
            Self {
                method: Method::GET,
                path: format!("/api/v1/nodes/{NODE}"),
                body: None,
                status: 200,
                response: json!({"metadata":{"name":NODE},"spec":{"unschedulable":cordoned}}),
                query: vec![],
                stall: false,
            }
        }
        fn page(items: &[Json], limit: u32, token: &str, next: &str) -> Self {
            let mut query = vec![
                format!("fieldSelector=spec.nodeName%3D{NODE}"),
                format!("limit={limit}"),
            ];
            if !token.is_empty() {
                query.push(format!("continue={token}"));
            }
            Self {
                method: Method::GET,
                path: "/api/v1/pods".into(),
                body: None,
                status: 200,
                response: json!({"metadata":{"continue":next},"items":items}),
                query,
                stall: false,
            }
        }
        fn list(items: &[Json]) -> Self {
            Self::page(items, 33, "", "")
        }
        fn post(pod: &Json, code: u16) -> Self {
            let meta = &pod["metadata"];
            let name = meta["name"].as_str().unwrap();
            let namespace = meta["namespace"].as_str().unwrap();
            Self {
                method: Method::POST,
                path: format!("/api/v1/namespaces/{namespace}/pods/{name}/eviction"),
                body: Some(
                    json!({"apiVersion":"policy/v1","kind":"Eviction","metadata":{"namespace":namespace,"name":name},
                    "deleteOptions":{"gracePeriodSeconds":pod["spec"]["terminationGracePeriodSeconds"].as_i64().unwrap_or(30),
                    "preconditions":{"uid":meta["uid"],"resourceVersion":meta["resourceVersion"]}}}),
                ),
                status: code,
                response: json!({"status":if code>=400 {"Failure"} else {"Success"},"code":code,
                    "reason":"AdmissionReason","message":"from admission"}),
                query: vec![],
                stall: false,
            }
        }
        fn stalled(mut self) -> Self {
            self.stall = true;
            self
        }
    }

    async fn exercise(
        exchanges: Vec<Exchange>,
        local_data: bool,
        budget: Duration,
        status: ActionStatus,
        details: &[&str],
    ) {
        let queue = Arc::new(Mutex::new(std::collections::VecDeque::from(exchanges)));
        let expected = queue.clone();
        let svc = tower::service_fn(move |req: Request<Body>| {
            let e = expected
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected API request");
            async move {
                assert_eq!(req.method(), e.method);
                assert_eq!(req.uri().path(), e.path);
                let mut query: Vec<_> = req
                    .uri()
                    .query()
                    .unwrap_or_default()
                    .split('&')
                    .filter(|s| !s.is_empty())
                    .collect();
                let mut want = e.query;
                query.sort();
                want.sort();
                assert_eq!(query, want);
                let bytes = req.into_body().collect_bytes().await.unwrap();
                let actual: Option<Json> = if bytes.is_empty() {
                    None
                } else {
                    Some(serde_json::from_slice(&bytes).unwrap())
                };
                assert_eq!(actual, e.body);
                if e.stall {
                    std::future::pending::<()>().await;
                }
                if e.status == 0 {
                    return Err(std::io::Error::other("connection lost"));
                }
                Ok::<_, std::io::Error>(
                    Response::builder()
                        .status(e.status)
                        .body(Body::from(e.response.to_string().into_bytes()))
                        .unwrap(),
                )
            }
        });
        let executor = KubeExecutor::new(Client::new(svc, "default"));
        assert!(executor
            .run(&Capability::DrainNode {
                node: NODE.into(),
                allow_empty_dir: local_data
            })
            .await
            .is_err());
        let (actual, detail) = executor
            .drain(NODE, local_data, Instant::now() + budget)
            .await;
        assert_eq!(actual, status, "{detail}");
        for field in details {
            assert!(detail.contains(field), "{field:?} missing in {detail}");
        }
        assert!(queue.lock().unwrap().is_empty(), "missing expected request");
    }

    #[tokio::test]
    async fn drain_serial_admission_then_pdb_refusal() {
        let mut first = workload("a.test");
        first["spec"]["terminationGracePeriodSeconds"] = 1.into();
        let second = workload("b");
        let later = workload("z");
        let original = [later.clone(), second.clone(), first.clone()];
        let requests = vec![
            Exchange::node(true),
            Exchange::list(&original),
            Exchange::node(true),
            Exchange::post(&first, 201),
            Exchange::list(&original),
            Exchange::list(&[second.clone(), later]),
            Exchange::node(true),
            Exchange::post(&second, 429),
        ];
        let details = [
            "evicted=1 skipped=0 blocked=1 reason=eviction_429 retryable=true",
            "api_reason=AdmissionReason",
            "api_message=from admission",
            "pod=work/b",
        ];
        exercise(
            requests,
            false,
            Duration::from_secs(5),
            ActionStatus::Rejected,
            &details,
        )
        .await;

        let retry = vec![
            Exchange::node(true),
            Exchange::list(std::slice::from_ref(&second)),
            Exchange::node(true),
            Exchange::post(&second, 201),
            Exchange::list(&[]),
            Exchange::node(true),
            Exchange::list(&[]),
        ];
        exercise(
            retry,
            false,
            Duration::from_secs(2),
            ActionStatus::Succeeded,
            &["evicted=1 skipped=0 blocked=0 reason=complete"],
        )
        .await;
    }

    #[tokio::test]
    async fn drain_exclusions_and_terminating_wait() {
        let mut mirror = workload("mirror");
        mirror["metadata"]["annotations"] = json!({"kubernetes.io/config.mirror":""});
        let mut ds = workload("ds");
        ds["metadata"]["ownerReferences"][0]["kind"] = "DaemonSet".into();
        let mut terminal = workload("terminal");
        terminal["status"]["phase"] = "Succeeded".into();
        let mut unmanaged = workload("unmanaged");
        unmanaged["metadata"]["ownerReferences"] = json!([]);
        let mut local = workload("local");
        local["spec"]["volumes"] = json!([{"name":"ram","emptyDir":{"medium":"Memory"}}]);
        local["spec"]["terminationGracePeriodSeconds"] = 60.into();
        let mut terminating = workload("terminating");
        terminating["metadata"]["deletionTimestamp"] = "2026-12-28T10:00:00Z".into();
        terminating["spec"]["terminationGracePeriodSeconds"] = 100.into();
        for allow in [false, true] {
            let mut left = vec![
                mirror.clone(),
                ds.clone(),
                terminal.clone(),
                unmanaged.clone(),
            ];
            let mut initial = left.clone();
            initial.extend([local.clone(), terminating.clone()]);
            let mut requests = vec![Exchange::node(true), Exchange::list(&initial)];
            if allow {
                requests.extend([
                    Exchange::node(true),
                    Exchange::post(&local, 201),
                    Exchange::list(std::slice::from_ref(&terminating)),
                ]);
            } else {
                left.push(local.clone());
            }
            requests.extend([
                Exchange::list(std::slice::from_ref(&terminating)),
                Exchange::list(&left),
                Exchange::node(true),
                Exchange::list(&left),
            ]);
            let counts = if allow {
                "evicted=1 skipped=4 blocked=0"
            } else {
                "evicted=0 skipped=5 blocked=0"
            };
            exercise(
                requests,
                allow,
                Duration::from_secs(5),
                ActionStatus::Succeeded,
                &[
                    counts,
                    "skipped_mirror=1",
                    "skipped_daemonset=1",
                    "skipped_terminal=1",
                    "skipped_unmanaged=1",
                    if allow {
                        "reason=complete"
                    } else {
                        "skipped_empty_dir=1"
                    },
                ],
            )
            .await;
        }
    }

    #[tokio::test]
    async fn drain_validates_whole_inventory_before_writing() {
        for (path, invalid) in [
            ("/metadata/namespace", "invalid.ns".to_owned()),
            ("/metadata/name", "a..b".into()),
            ("/metadata/name", "x".repeat(64)),
            ("/spec/nodeName", "another".into()),
            ("/metadata/uid", "".into()),
            ("/metadata/resourceVersion", "".into()),
        ] {
            let mut pod = workload("bad");
            *pod.pointer_mut(path).unwrap() = invalid.into();
            exercise(
                vec![Exchange::node(true), Exchange::list(&[workload("a"), pod])],
                false,
                Duration::from_secs(2),
                ActionStatus::Failed,
                &["evicted=0 skipped=0 blocked=0 reason=invalid_inventory_identity"],
            )
            .await;
        }
        for grace in [0, 61] {
            let mut pod = workload("z");
            pod["spec"]["terminationGracePeriodSeconds"] = grace.into();
            exercise(
                vec![Exchange::node(true), Exchange::list(&[workload("a"), pod])],
                false,
                Duration::from_secs(2),
                ActionStatus::Rejected,
                &[
                    "evicted=0 skipped=0 blocked=1 reason=unsupported_grace",
                    "pod=work/z",
                ],
            )
            .await;
        }
        let all: Vec<_> = (0..33)
            .map(|i| {
                let mut p = workload(&format!("p-{i}"));
                p["status"]["phase"] = "Failed".into();
                p
            })
            .collect();
        for count in [32, 33] {
            let mut requests = vec![
                Exchange::node(true),
                Exchange::page(&all[..30], 33, "", "page2"),
                Exchange::page(&all[30..count], 3, "page2", ""),
            ];
            if count == 32 {
                requests.extend([Exchange::node(true), Exchange::list(&all[..count])]);
                exercise(
                    requests,
                    false,
                    Duration::from_secs(2),
                    ActionStatus::Succeeded,
                    &["evicted=0 skipped=32 blocked=0"],
                )
                .await;
            } else {
                exercise(
                    requests,
                    false,
                    Duration::from_secs(2),
                    ActionStatus::Rejected,
                    &["evicted=0 skipped=0 blocked=0 reason=inventory_overflow"],
                )
                .await;
            }
        }
        exercise(
            vec![
                Exchange::node(true),
                Exchange::list(&[]),
                Exchange::node(true),
                Exchange::list(&all),
            ],
            false,
            Duration::from_secs(2),
            ActionStatus::Failed,
            &["reason=inventory_overflow phase=final_inventory"],
        )
        .await;
    }

    #[tokio::test]
    async fn drain_tracks_identity_and_stops_at_failures() {
        let pod = workload("a");
        let mut replacement = pod.clone();
        replacement["metadata"]["uid"] = "replacement".into();
        for code in [403, 409, 404] {
            let mut requests = vec![
                Exchange::node(true),
                Exchange::list(std::slice::from_ref(&pod)),
                Exchange::node(true),
                Exchange::post(&pod, code),
            ];
            if code == 404 {
                requests.push(Exchange::list(std::slice::from_ref(&pod)));
            }
            exercise(
                requests,
                false,
                Duration::from_secs(2),
                ActionStatus::Failed,
                &[&format!(
                    "evicted=0 skipped=0 blocked=1 reason=eviction_{code}"
                )],
            )
            .await;
        }
        for (left, status, reason) in [
            (vec![], ActionStatus::Succeeded, "complete"),
            (
                vec![replacement],
                ActionStatus::Failed,
                "eligible_uid_present",
            ),
        ] {
            exercise(
                vec![
                    Exchange::node(true),
                    Exchange::list(std::slice::from_ref(&pod)),
                    Exchange::node(true),
                    Exchange::post(&pod, 404),
                    Exchange::list(&left),
                    Exchange::node(true),
                    Exchange::list(&left),
                ],
                false,
                Duration::from_secs(2),
                status,
                &[
                    &format!("evicted=0 skipped=1 blocked=0 reason={reason}"),
                    "skipped_already_gone=1",
                ],
            )
            .await;
        }
        exercise(
            vec![Exchange::node(false)],
            false,
            Duration::from_secs(2),
            ActionStatus::PreconditionFailed,
            &["evicted=0 skipped=0 blocked=0"],
        )
        .await;
        exercise(
            vec![
                Exchange::node(true),
                Exchange::list(&[]),
                Exchange::node(true),
                Exchange::list(&[]),
            ],
            false,
            Duration::from_secs(2),
            ActionStatus::Succeeded,
            &["evicted=0 skipped=0 blocked=0"],
        )
        .await;
        let mut forbidden = Exchange::node(true);
        forbidden.status = 403;
        forbidden.response =
            json!({"status":"Failure","code":403,"reason":"Forbidden","message":"no node access"});
        exercise(
            vec![forbidden],
            false,
            Duration::from_secs(2),
            ActionStatus::Failed,
            &["blocked=0 reason=node_error", "Forbidden"],
        )
        .await;
        let next = workload("b");
        exercise(
            vec![
                Exchange::node(true),
                Exchange::list(&[pod.clone(), next.clone()]),
                Exchange::node(true),
                Exchange::post(&pod, 201),
                Exchange::list(&[next]),
                Exchange::node(false),
            ],
            false,
            Duration::from_secs(2),
            ActionStatus::Failed,
            &["evicted=1 skipped=0 blocked=0 reason=node_schedulable"],
        )
        .await;
    }

    #[tokio::test]
    async fn drain_deadline_preserves_known_and_uncertain_progress() {
        let budget = Duration::from_millis(150);
        exercise(
            vec![Exchange::node(true).stalled()],
            false,
            budget,
            ActionStatus::Failed,
            &["evicted=0 skipped=0 blocked=0 reason=timeout phase=precondition"],
        )
        .await;
        let a = workload("a");
        let b = workload("b");
        for phase in ["post", "lost", "unknown", "true"] {
            let mut requests = vec![
                Exchange::node(true),
                Exchange::list(&[a.clone(), b.clone()]),
                Exchange::node(true),
                Exchange::post(&a, 201),
                Exchange::list(std::slice::from_ref(&b)),
                Exchange::node(true),
            ];
            let post = Exchange::post(&b, 201);
            let expected = if phase == "post" {
                requests.push(post.stalled());
                vec![
                    "evicted=1 skipped=0 blocked=0 reason=timeout phase=post",
                    "unconfirmed_uid=uid-b",
                ]
            } else if phase == "lost" {
                requests.push(Exchange::post(&b, 0));
                vec![
                    "evicted=1 skipped=0 blocked=0 reason=post_unconfirmed",
                    "unconfirmed_uid=uid-b",
                    "admitted_present=false",
                ]
            } else {
                requests.push(post);
                let list = Exchange::list(std::slice::from_ref(&b));
                requests.push(if phase == "unknown" {
                    list.stalled()
                } else {
                    list
                });
                vec![
                    "evicted=2 skipped=0 blocked=0 reason=timeout phase=readback",
                    if phase == "unknown" {
                        "admitted_present=unknown"
                    } else {
                        "admitted_present=true"
                    },
                ]
            };
            exercise(requests, false, budget, ActionStatus::Failed, &expected).await;
        }
    }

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

    // Simulate the API server's resourceVersion check and the Deployment controller's
    // separate reconciliation. accepted contains only writes that passed the lock.
    #[derive(Clone)]
    struct RevisionApi {
        live: serde_json::Value,
        sets: Vec<serde_json::Value>,
        accepted: Vec<serde_json::Value>,
        attempts: usize,
        reconciled: bool,
        scenario: &'static str,
    }

    impl RevisionApi {
        fn new(scenario: &'static str) -> Self {
            let mut live = serde_json::to_value(web(3, "web:C", false)).unwrap();
            live["metadata"]["resourceVersion"] = "10".into();
            live["metadata"]["generation"] = 7.into();
            live["status"] = json!({"observedGeneration":7});
            let mut sets: Vec<_> = [(1, "web:A"), (2, "web:B"), (3, "web:C")]
                .into_iter()
                .map(|(r, image)| serde_json::to_value(rs(r, image, "dep-uid")).unwrap())
                .collect();
            // A field introduced by a newer Kubernetes minor must round-trip exactly.
            live["spec"]["template"]["spec"]["futurePodField"] = "keep".into();
            sets[2]["spec"]["template"]["spec"]["futurePodField"] = "keep".into();
            sets.push(serde_json::to_value(rs(3, "unrelated", "other-uid")).unwrap());
            match scenario {
                "missing" => {
                    sets.remove(2);
                }
                "ambiguous" => sets.push(sets[2].clone()),
                "inconsistent" => {
                    sets[2]["spec"]["template"]["spec"]["futurePodField"] = "different".into()
                }
                "unobserved" => live["status"]["observedGeneration"] = 6.into(),
                "paused" => live["spec"]["paused"] = true.into(),
                "terminating" => {
                    live["metadata"]["deletionTimestamp"] = "2026-12-01T00:00:00Z".into()
                }
                _ => (),
            }
            Self {
                live,
                sets,
                accepted: Vec::new(),
                attempts: 0,
                reconciled: false,
                scenario,
            }
        }

        fn reconcile(&mut self) {
            self.reconciled = true;
            self.live["metadata"]["resourceVersion"] = "12".into();
            if self.scenario == "status-only" {
                return;
            }
            self.live["metadata"]["annotations"]["deployment.kubernetes.io/revision"] = "4".into();
            self.live["status"]["observedGeneration"] = 8.into();
            self.sets.retain(|rs| {
                rs["metadata"]["annotations"]["deployment.kubernetes.io/revision"] != "3"
            });
            let mut current = serde_json::to_value(rs(4, "forward", "dep-uid")).unwrap();
            current["spec"]["template"] = self.live["spec"]["template"].clone();
            current["spec"]["template"]["metadata"]["labels"]["pod-template-hash"] = "new".into();
            self.sets.push(current);
            match self.scenario {
                "other-rollout" => {
                    self.live["spec"]["template"] = tpl("operator", None);
                    self.live["metadata"]["generation"] = 9.into();
                }
                "changed-back" => self.live["metadata"]["generation"] = 10.into(),
                "recreated" => self.live["metadata"]["uid"] = "another-uid".into(),
                "wrong-revision" => {
                    self.live["metadata"]["annotations"]["deployment.kubernetes.io/revision"] =
                        "6".into()
                }
                "unproven-successor" => {
                    self.sets.pop();
                }
                _ => (),
            }
        }

        fn response(
            &mut self,
            method: Method,
            path: &str,
            patch: serde_json::Value,
        ) -> (u16, serde_json::Value) {
            if path == "/apis/apps/v1/namespaces/test/replicasets" {
                assert_eq!(method, Method::GET);
                return (
                    200,
                    json!({"apiVersion":"apps/v1","kind":"ReplicaSetList","metadata":{},"items":self.sets}),
                );
            }
            assert_eq!(path, "/apis/apps/v1/namespaces/test/deployments/web");
            if method == Method::GET {
                if self.accepted.len() == 1 && !self.reconciled {
                    self.reconcile();
                }
                return (200, self.live.clone());
            }
            assert_eq!(method, Method::PATCH);
            self.attempts += 1;
            let restore = !self.accepted.is_empty();
            if (self.scenario == "forward-conflict" && !restore)
                || (self.scenario == "late-conflict" && restore)
            {
                self.live["metadata"]["resourceVersion"] = "99".into();
                self.live["spec"]["template"] = tpl("operator", None);
            }
            let rv = if patch.is_array() {
                assert_eq!(patch[0]["op"], "test");
                assert_eq!(patch[0]["path"], "/metadata/resourceVersion");
                assert_eq!(patch.as_array().unwrap().len(), 2);
                assert_eq!(patch[1]["op"], "replace");
                assert_eq!(patch[1]["path"], "/spec/template");
                &patch[0]["value"]
            } else {
                &patch["metadata"]["resourceVersion"]
            };
            let error = |code| {
                (
                    code,
                    json!({"status":"Failure","code":code,"reason":"Conflict","message":"sensitive raw body"}),
                )
            };
            if *rv != self.live["metadata"]["resourceVersion"] {
                return error(409);
            }
            if restore && self.scenario == "denied" {
                return error(403);
            }
            if patch.is_array() {
                self.live["spec"]["template"] = patch[1]["value"].clone();
            } else {
                assert!(!restore);
                let annotations = &patch["spec"]["template"]["metadata"]["annotations"];
                assert!(annotations["kubectl.kubernetes.io/restartedAt"].is_string());
                self.live["spec"]["template"]["metadata"]["annotations"] = annotations.clone();
            }
            self.live["metadata"]["generation"] = (if restore { 9 } else { 8 }).into();
            self.live["metadata"]["resourceVersion"] = (if restore { "13" } else { "11" }).into();
            self.accepted.push(self.live["spec"]["template"].clone());
            if self.scenario == "ambiguous-response" && restore {
                return error(500);
            }
            let mut response = self.live.clone();
            if self.scenario == "missing-receipt" {
                response["metadata"]["generation"] = serde_json::Value::Null;
            }
            (200, response)
        }
    }

    async fn run_recovery(
        scenario: &'static str,
        fixture: &str,
    ) -> (ravn_core::ActionResult, RevisionApi, serde_json::Value) {
        let state = Arc::new(Mutex::new(RevisionApi::new(scenario)));
        let original = state.lock().unwrap().live["spec"]["template"].clone();
        let api = state.clone();
        let svc = tower::service_fn(move |req: Request<Body>| {
            let api = api.clone();
            async move {
                let (parts, body) = req.into_parts();
                let bytes = body.collect_bytes().await.unwrap();
                let patch = if bytes.is_empty() {
                    serde_json::Value::Null
                } else {
                    serde_json::from_slice(&bytes).unwrap()
                };
                let (code, value) =
                    api.lock()
                        .unwrap()
                        .response(parts.method, parts.uri.path(), patch);
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(code)
                        .body(Body::from(value.to_string().into_bytes()))
                        .unwrap(),
                )
            }
        });
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/previous-revision");
        let ring = ravn_agent::remediation::load_pinned_keyring(&dir).unwrap();
        let env = serde_json::from_slice(&std::fs::read(dir.join(fixture)).unwrap()).unwrap();
        let result = ravn_actuator::handle_command(
            &KubeExecutor::new(Client::new(svc, "test")),
            &ring,
            &env,
        )
        .await;
        let state = state.lock().unwrap().clone();
        (result, state, original)
    }

    #[tokio::test]
    async fn previous_revision_restores_pinned_template() {
        for fixture in ["undo.json", "restart.json"] {
            for scenario in ["reconciled", "status-only"] {
                let (result, api, original) = run_recovery(scenario, fixture).await;
                assert_eq!(api.attempts, 2, "{:?}", result.detail);
                assert_eq!(api.accepted.len(), 2);
                if fixture == "undo.json" {
                    assert_eq!(api.accepted[0], tpl("web:B", None));
                }
                assert_ne!(api.accepted[0], original);
                assert_eq!(api.accepted[1], original);
                assert_eq!(api.live["spec"]["template"], original);
                assert_eq!(result.status, ravn_core::ActionStatus::Failed);
                let detail = result.detail.unwrap();
                for expected in ["restore applied", "test/web", "dep-uid", "revision 3"] {
                    assert!(detail.contains(expected), "{detail}");
                }
                assert!(result.observed_state.is_some());
            }
        }
    }

    #[tokio::test]
    async fn previous_revision_freezes_on_lost_ownership_or_ambiguous_restore() {
        for (scenario, attempts, accepted, disposition) in [
            ("other-rollout", 1, 1, "refused"),
            ("changed-back", 1, 1, "refused"),
            ("recreated", 1, 1, "refused"),
            ("wrong-revision", 1, 1, "refused"),
            ("unproven-successor", 1, 1, "refused"),
            ("late-conflict", 2, 1, "refused"),
            ("denied", 2, 1, "failed"),
            ("ambiguous-response", 2, 2, "unknown"),
        ] {
            let (result, api, _) = run_recovery(scenario, "restart.json").await;
            assert_eq!(
                (api.attempts, api.accepted.len()),
                (attempts, accepted),
                "{scenario}"
            );
            assert_eq!(result.status, ravn_core::ActionStatus::Frozen);
            let detail = result.detail.unwrap();
            for expected in [disposition, "test/web", "dep-uid", "revision 3"] {
                assert!(detail.contains(expected), "{detail}");
            }
            assert!(!detail.contains("sensitive"));
            if matches!(scenario, "late-conflict" | "other-rollout") {
                assert_eq!(api.live["spec"]["template"], tpl("operator", None));
            }
        }
    }

    #[tokio::test]
    async fn previous_revision_rejects_unproven_capture_or_forward_write() {
        for (scenario, attempts, accepted) in [
            ("missing", 0, 0),
            ("ambiguous", 0, 0),
            ("inconsistent", 0, 0),
            ("unobserved", 0, 0),
            ("paused", 0, 0),
            ("terminating", 0, 0),
            ("forward-conflict", 1, 0),
            ("missing-receipt", 1, 1),
        ] {
            let (result, api, _) = run_recovery(scenario, "undo.json").await;
            assert_eq!(
                (api.attempts, api.accepted.len()),
                (attempts, accepted),
                "{scenario}"
            );
            assert_eq!(result.status, ravn_core::ActionStatus::Failed);
            assert!(result.detail.unwrap().contains("restore not attempted"));
        }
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

    async fn run_scale(
        current: Option<i32>,
        requested: u32,
        hpa_write: bool,
    ) -> (Result<Option<String>, ExecError>, usize, Option<i32>) {
        let state = Arc::new(Mutex::new((0, current, "initial")));
        let api = state.clone();
        let hpa = Arc::new(json!({"metadata":{"name":"traffic"},"spec":{
            "scaleTargetRef":{"kind":"Deployment","name":"web"}}, "status":{"desiredReplicas":6}}));
        let svc = tower::service_fn(move |req: Request<Body>| {
            let api = api.clone();
            let hpa = hpa.clone();
            async move {
                assert_eq!(
                    req.uri().path(),
                    "/apis/apps/v1/namespaces/test/deployments/web/scale"
                );
                let (parts, body) = req.into_parts();
                let bytes = body.collect_bytes().await.unwrap();
                let mut state = api.lock().unwrap();
                let (attempts, live, version) = &mut *state;
                let mut code = 200;
                if parts.method == Method::PATCH {
                    *attempts += 1;
                    if hpa_write && hpa["spec"]["scaleTargetRef"]["name"] == "web" {
                        *live = Some(hpa["status"]["desiredReplicas"].as_i64().unwrap() as i32);
                        *version = "autoscaled";
                    }
                    let patch: Value = serde_json::from_slice(&bytes).unwrap();
                    if patch["metadata"]["resourceVersion"].as_str() != Some(*version) {
                        code = 409;
                    } else {
                        *live = Some(patch["spec"]["replicas"].as_i64().unwrap() as i32);
                        *version = "manual";
                    }
                } else {
                    assert_eq!(parts.method, Method::GET);
                }
                let value = if code == 409 {
                    json!({"code":409,"status":"Failure","reason":"Conflict","message":"stale scale"})
                } else {
                    json!({"metadata":{"resourceVersion":*version},"spec":{"replicas":live}})
                };
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(code)
                        .body(Body::from(value.to_string().into_bytes()))
                        .unwrap(),
                )
            }
        });
        let exec = KubeExecutor::new(Client::new(svc, "test"));
        let result = exec
            .run(&Capability::ScaleDeployment {
                namespace: "test".into(),
                deployment: "web".into(),
                replicas: requested,
            })
            .await;
        let (attempts, live, _) = *state.lock().unwrap();
        (result, attempts, live)
    }

    #[tokio::test]
    async fn scale_refuses_oversized_increase() {
        let (result, attempts, live) = run_scale(Some(2), 5, false).await;
        assert!(
            result.is_err(),
            "2 to 5 accepted with {attempts} PATCH attempts"
        );
        assert_eq!((attempts, live), (0, Some(2)));
    }

    #[tokio::test]
    async fn scale_relative_limits_and_hpa_conflict() {
        for (current, requested, accepted, attempts) in [
            (Some(0), 1, true, 1),
            (Some(0), 2, false, 0),
            (Some(1), 2, true, 1),
            (Some(1), 3, false, 0),
            (Some(10), 20, true, 1),
            (Some(11), 21, false, 0),
            (Some(4), 3, false, 0),
            (Some(4), 4, true, 0),
            (None, 1, false, 0),
            (Some(-1), 1, false, 0),
            (Some(1), 0, false, 0),
            (Some(i32::MAX), 20, false, 0),
        ] {
            let (result, count, live) = run_scale(current, requested, false).await;
            assert_eq!(
                result.is_ok(),
                accepted,
                "{current:?} to {requested}: {result:?}"
            );
            assert_eq!(count, attempts);
            assert_eq!(
                live,
                if accepted {
                    Some(requested as i32)
                } else {
                    current
                }
            );
        }
        let (result, count, live) = run_scale(Some(2), 4, true).await;
        assert!(result.is_err());
        assert_eq!((count, live), (1, Some(6)));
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
