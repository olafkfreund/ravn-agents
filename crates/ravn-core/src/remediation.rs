//! Remediation schema (#112): the action-side mirror of detection.
//!
//! See `plans/2026-06-05-ravn-self-healing-remediation-design.md`. Doctrine: the
//! LLM never appears in these types. They describe *pre-authored, deterministic*
//! remediations that a human or a signed policy approves; the actuator executes
//! only the typed [`Capability`] variants. A wrong model produces a bad
//! [`RemediationProposal`] — rejected upstream — never a bad action.
//!
//! Crypto deliberately lives elsewhere (#114): this module carries the
//! [`CommandEnvelope`] type and a deterministic [`CommandEnvelope::signing_payload`]
//! (the exact bytes to sign/verify), but no signing key handling, so the shared
//! core crate stays dependency-light.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::event::{AgentId, Source};

/// How dangerous a remediation is, ordered least-to-most. The ordering lets the
/// policy engine (#116) threshold on it (`Safe < Dangerous`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    /// Idempotent, no data loss (e.g. `reset_failed`, `restart_unit`).
    Safe,
    /// Requires human approval (e.g. a service reload or bounded file cleanup).
    Guarded,
    /// Potential data loss or wide blast radius. Never auto-executes.
    Dangerous,
}

/// A single typed, whitelisted operation. The actuator (#113) implements exactly
/// these and nothing else — there is no arbitrary-shell variant by design.
///
/// On the wire this is internally tagged by `capability`, e.g.
/// `{ "capability": "restart_unit", "unit": "nginx.service" }`.
///
/// The in-cluster Kubernetes executor handles pod, Deployment and node capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "capability", rename_all = "snake_case")]
pub enum Capability {
    // ── Host (systemd) capabilities ─────────────────────────────────────────
    /// Clear a unit's failed state.
    ResetFailed { unit: String },
    /// Restart a systemd unit.
    RestartUnit { unit: String },
    /// Read-only: report a unit's active state (used in checks).
    UnitState { unit: String },
    /// Roll the host back to its previous NixOS generation — the universal net
    /// used by [`Rollback::NixGeneration`]. Targets no unit.
    NixRollback,

    // ── In-cluster Kubernetes capabilities (#146) ────────────────────────────
    /// Delete (and thus restart) a named pod. The pod must be owned by a
    /// controller (Deployment / ReplicaSet / StatefulSet) so it is recreated.
    DeletePod {
        /// Kubernetes namespace of the pod.
        namespace: String,
        /// Pod name. May be a `{{param}}` placeholder.
        pod: String,
    },
    /// Trigger a rollout restart of a Deployment (equivalent to
    /// `kubectl rollout restart deployment/<name>`). Annotates
    /// `spec.template.metadata.annotations."kubectl.kubernetes.io/restartedAt"`.
    RestartDeployment {
        /// Kubernetes namespace of the Deployment.
        namespace: String,
        /// Deployment name. May be a `{{param}}` placeholder.
        deployment: String,
    },
    /// Read-only: return the phase of the **first** non-Running pod whose name
    /// starts with `pod_prefix` (or an exact pod name) in `namespace`. Returns
    /// `"Running"` when all matched pods are Running. Used in verify checks.
    PodState {
        /// Kubernetes namespace to query.
        namespace: String,
        /// Pod name or name-prefix to match. May be a `{{param}}` placeholder.
        pod_prefix: String,
    },
    /// Undo a Deployment's rollout to the previous revision (as
    /// `kubectl rollout undo`), with an optimistic lock on the read (#247).
    RolloutUndo {
        /// Kubernetes namespace of the Deployment.
        namespace: String,
        /// Deployment name. May be a `{{param}}` placeholder.
        deployment: String,
    },
    /// Raise a Deployment's replica count to `replicas` (1 to
    /// [`MAX_SCALE_REPLICAS`]). Never lowers it (#247).
    ScaleDeployment {
        /// Kubernetes namespace of the Deployment.
        namespace: String,
        /// Deployment name. May be a `{{param}}` placeholder.
        deployment: String,
        /// Target replica count; a TOML literal, never a placeholder.
        replicas: u32,
    },
    /// Read-only: a Deployment's rollout state as `kubectl rollout status`
    /// reads it: `Progressing`, `ProgressDeadlineExceeded` or `Available`.
    DeploymentState {
        /// Kubernetes namespace of the Deployment.
        namespace: String,
        /// Deployment name. May be a `{{param}}` placeholder.
        deployment: String,
    },

    /// Prevent new workload scheduling on the named node.
    CordonNode { node: String },
    /// Evict a bounded inventory from an already cordoned node.
    DrainNode {
        node: String,
        #[serde(default)]
        allow_empty_dir: bool,
    },
    /// Restore scheduling on the named node.
    UncordonNode { node: String },
    /// Read the named node's scheduling flag for a precondition or verification.
    NodeUnschedulable { node: String },

    // ── Host capabilities added in #247 ─────────────────────────────────────
    /// Reload a systemd unit (`systemctl reload`).
    ReloadUnit { unit: String },
    /// Vacuum archived journal files down to `max_size_mb` (at least
    /// [`MIN_JOURNAL_VACUUM_MB`]).
    VacuumJournal { max_size_mb: u32 },
    /// Inspect or delete bounded, old disposable files under one compiled root.
    CleanupTmp {
        root: CleanupRoot,
        min_age_secs: u32,
        max_files: u32,
        max_bytes: u32,
        dry_run: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum CleanupRoot {
    #[serde(rename = "/tmp/ravn-cleanup")]
    Tmp,
    #[serde(rename = "/var/tmp/ravn-cleanup")]
    VarTmp,
}

impl CleanupRoot {
    pub fn path(self) -> &'static str {
        match self {
            Self::Tmp => "/tmp/ravn-cleanup",
            Self::VarTmp => "/var/tmp/ravn-cleanup",
        }
    }
}

/// The most replicas `scale_deployment` may ask for (#247).
pub const MAX_SCALE_REPLICAS: u32 = 20;

/// The smallest journal size `vacuum_journal` may shrink to, in MB (#247).
pub const MIN_JOURNAL_VACUUM_MB: u32 = 256;

pub const MIN_CLEANUP_AGE_SECS: u32 = 604800;
pub const MAX_CLEANUP_FILES: u32 = 128;
pub const MAX_CLEANUP_BYTES: u32 = 67108864;

/// A cleanup budget covers the entire command. Checks and rollback cannot
/// accompany it. Return its root for the executor's local admission decision.
pub fn cleanup_root(
    preconditions: &[Condition],
    steps: &[Capability],
    verify: Option<&Verify>,
    rollback: &Rollback,
) -> Result<Option<CleanupRoot>, TemplateError> {
    if let ([], [Capability::CleanupTmp { root, .. }], None, Rollback::None) =
        (preconditions, steps, verify, rollback)
    {
        return Ok(Some(*root));
    }
    if preconditions
        .iter()
        .map(|p| &p.check)
        .chain(steps)
        .chain(verify.map(|v| &v.check))
        .any(|c| matches!(c, Capability::CleanupTmp { .. }))
    {
        return Err(TemplateError::CleanupShape);
    }
    Ok(None)
}

impl Capability {
    /// Whether this capability only observes (never mutates) host state. Used to
    /// constrain which capabilities may appear in pre/post-condition checks.
    pub fn is_read_only(&self) -> bool {
        matches!(
            self,
            Capability::UnitState { .. }
                | Capability::PodState { .. }
                | Capability::DeploymentState { .. }
                | Capability::NodeUnschedulable { .. }
        )
    }

    /// Reject a numeric field outside its bound (#247). Integers are TOML
    /// literals, so this runs at template load, at render and in the actuator.
    pub fn check_bounds(&self) -> Result<(), RenderError> {
        let out = |field: &str, value: u32| {
            Err(RenderError::OutOfBounds {
                field: field.into(),
                value: value.into(),
            })
        };
        match self {
            Capability::ScaleDeployment { replicas, .. }
                if !(1..=MAX_SCALE_REPLICAS).contains(replicas) =>
            {
                out("replicas", *replicas)
            }
            Capability::VacuumJournal { max_size_mb } if *max_size_mb < MIN_JOURNAL_VACUUM_MB => {
                out("max_size_mb", *max_size_mb)
            }
            Capability::CleanupTmp { min_age_secs, .. } if *min_age_secs < MIN_CLEANUP_AGE_SECS => {
                out("min_age_secs", *min_age_secs)
            }
            Capability::CleanupTmp { max_files, .. }
                if !(1..=MAX_CLEANUP_FILES).contains(max_files) =>
            {
                out("max_files", *max_files)
            }
            Capability::CleanupTmp { max_bytes, .. }
                if !(1..=MAX_CLEANUP_BYTES).contains(max_bytes) =>
            {
                out("max_bytes", *max_bytes)
            }
            _ => Ok(()),
        }
    }

    /// The lowest risk tier a template using this capability may declare
    /// (#247). Exhaustive, so a new variant must choose its floor.
    pub fn min_risk_tier(&self) -> RiskTier {
        match self {
            Capability::ResetFailed { .. }
            | Capability::RestartUnit { .. }
            | Capability::UnitState { .. }
            | Capability::NixRollback
            | Capability::DeletePod { .. }
            | Capability::RestartDeployment { .. }
            | Capability::PodState { .. }
            | Capability::DeploymentState { .. }
            | Capability::NodeUnschedulable { .. } => RiskTier::Safe,
            Capability::RolloutUndo { .. }
            | Capability::ScaleDeployment { .. }
            | Capability::CleanupTmp { .. }
            | Capability::ReloadUnit { .. }
            | Capability::CordonNode { .. }
            | Capability::UncordonNode { .. } => RiskTier::Guarded,
            Capability::DrainNode { .. } | Capability::VacuumJournal { .. } => RiskTier::Dangerous,
        }
    }

    /// Resolve `{{param}}` placeholders in this capability's string fields against
    /// `values`, returning a concrete capability with no placeholders left.
    pub fn resolve(&self, values: &BTreeMap<String, String>) -> Result<Capability, RenderError> {
        let resolve_node = |node: &str| {
            let node = resolve_str(node, values)?;
            if is_valid_k8s_subdomain(&node) {
                Ok(node)
            } else {
                Err(RenderError::InvalidKubeIdentifier("node".into(), node))
            }
        };
        let resolved = match self {
            Capability::DrainNode {
                node,
                allow_empty_dir,
            } => Capability::DrainNode {
                node: resolve_node(node)?,
                allow_empty_dir: *allow_empty_dir,
            },
            Capability::CordonNode { node } => Capability::CordonNode {
                node: resolve_node(node)?,
            },
            Capability::UncordonNode { node } => Capability::UncordonNode {
                node: resolve_node(node)?,
            },
            Capability::NodeUnschedulable { node } => Capability::NodeUnschedulable {
                node: resolve_node(node)?,
            },
            Capability::ResetFailed { unit } => Capability::ResetFailed {
                unit: resolve_str(unit, values)?,
            },
            Capability::RestartUnit { unit } => Capability::RestartUnit {
                unit: resolve_str(unit, values)?,
            },
            Capability::UnitState { unit } => Capability::UnitState {
                unit: resolve_str(unit, values)?,
            },
            // No string fields to resolve.
            Capability::NixRollback | Capability::CleanupTmp { .. } => self.clone(),
            // K8s identifiers are validated at resolve time (#145): a hostile or
            // malformed template parameter is rejected before any envelope is built.
            Capability::DeletePod { namespace, pod } => {
                let ns = resolve_str(namespace, values)?;
                let pd = resolve_str(pod, values)?;
                if !is_valid_k8s_label(&ns) {
                    return Err(RenderError::InvalidKubeIdentifier("namespace".into(), ns));
                }
                if !is_valid_k8s_label(&pd) {
                    return Err(RenderError::InvalidKubeIdentifier("pod".into(), pd));
                }
                Capability::DeletePod {
                    namespace: ns,
                    pod: pd,
                }
            }
            Capability::RestartDeployment {
                namespace,
                deployment,
            } => {
                let ns = resolve_str(namespace, values)?;
                let dep = resolve_str(deployment, values)?;
                if !is_valid_k8s_label(&ns) {
                    return Err(RenderError::InvalidKubeIdentifier("namespace".into(), ns));
                }
                if !is_valid_k8s_label(&dep) {
                    return Err(RenderError::InvalidKubeIdentifier("deployment".into(), dep));
                }
                Capability::RestartDeployment {
                    namespace: ns,
                    deployment: dep,
                }
            }
            Capability::PodState {
                namespace,
                pod_prefix,
            } => {
                let ns = resolve_str(namespace, values)?;
                let pp = resolve_str(pod_prefix, values)?;
                if !is_valid_k8s_label(&ns) {
                    return Err(RenderError::InvalidKubeIdentifier("namespace".into(), ns));
                }
                if !is_valid_k8s_label(&pp) {
                    return Err(RenderError::InvalidKubeIdentifier("pod_prefix".into(), pp));
                }
                Capability::PodState {
                    namespace: ns,
                    pod_prefix: pp,
                }
            }
            Capability::RolloutUndo {
                namespace,
                deployment,
            } => {
                let (namespace, deployment) = resolve_ns_deployment(namespace, deployment, values)?;
                Capability::RolloutUndo {
                    namespace,
                    deployment,
                }
            }
            Capability::ScaleDeployment {
                namespace,
                deployment,
                replicas,
            } => {
                let (namespace, deployment) = resolve_ns_deployment(namespace, deployment, values)?;
                Capability::ScaleDeployment {
                    namespace,
                    deployment,
                    replicas: *replicas,
                }
            }
            Capability::DeploymentState {
                namespace,
                deployment,
            } => {
                let (namespace, deployment) = resolve_ns_deployment(namespace, deployment, values)?;
                Capability::DeploymentState {
                    namespace,
                    deployment,
                }
            }
            Capability::ReloadUnit { unit } => {
                let unit = resolve_str(unit, values)?;
                if !is_valid_unit(&unit) {
                    return Err(RenderError::InvalidUnit(unit));
                }
                Capability::ReloadUnit { unit }
            }
            Capability::VacuumJournal { max_size_mb } => Capability::VacuumJournal {
                max_size_mb: *max_size_mb,
            },
        };
        resolved.check_bounds()?;
        Ok(resolved)
    }
}

/// Resolve and check a (namespace, deployment) pair, as `RestartDeployment` does.
fn resolve_ns_deployment(
    namespace: &str,
    deployment: &str,
    values: &BTreeMap<String, String>,
) -> Result<(String, String), RenderError> {
    let ns = resolve_str(namespace, values)?;
    let dep = resolve_str(deployment, values)?;
    if !is_valid_k8s_label(&ns) {
        return Err(RenderError::InvalidKubeIdentifier("namespace".into(), ns));
    }
    if !is_valid_k8s_label(&dep) {
        return Err(RenderError::InvalidKubeIdentifier("deployment".into(), dep));
    }
    Ok((ns, dep))
}

/// Validate a systemd unit name before it reaches a subprocess argument.
///
/// Even though arguments are passed directly (never through a shell), we accept
/// only the conservative character set systemd unit names use, so nothing
/// surprising can be smuggled through. Moved here from the actuator (#247) so
/// rendering can reject a bad `reload_unit` name too.
pub fn is_valid_unit(unit: &str) -> bool {
    !unit.is_empty()
        && unit.len() <= 256
        && unit
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | ':' | '\\'))
}

/// A read-only check plus the value it must equal — used for preconditions
/// (verified before acting) and verification (verified after).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Condition {
    /// The read-only capability to evaluate.
    pub check: Capability,
    /// The observed value the check must equal for the condition to hold.
    pub equals: String,
}

/// A post-condition with a bounded wait for the desired state to appear.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Verify {
    /// The read-only capability to evaluate after acting.
    pub check: Capability,
    /// The observed value that means the remediation succeeded.
    pub equals: String,
    /// How long to wait for the desired state, in seconds.
    #[serde(default = "default_verify_timeout")]
    pub timeout_s: u64,
}

fn default_verify_timeout() -> u64 {
    30
}

/// What to do if verification fails.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Rollback {
    /// No rollback (the remediation is idempotent/safe).
    #[default]
    None,
    /// Roll the host back to its previous NixOS generation — the universal net.
    NixGeneration,
    /// Restore the exact pre-write Deployment template on terminal verify failure.
    PreviousRevision {
        namespace: String,
        deployment: String,
    },
}

impl Rollback {
    pub fn resolve(&self, values: &BTreeMap<String, String>) -> Result<Self, RenderError> {
        if let Self::PreviousRevision {
            namespace,
            deployment,
        } = self
        {
            let (namespace, deployment) = resolve_ns_deployment(namespace, deployment, values)?;
            Ok(Self::PreviousRevision {
                namespace,
                deployment,
            })
        } else {
            Ok(self.clone())
        }
    }

    /// Validate the concrete authority at both signing and execution.
    pub fn validate(
        &self,
        tier: RiskTier,
        preconditions: &[Condition],
        steps: &[Capability],
        verify: Option<&Verify>,
    ) -> Result<(), RenderError> {
        if let Self::PreviousRevision {
            namespace,
            deployment,
        } = self
        {
            if !is_valid_k8s_label(namespace) || !is_valid_k8s_label(deployment) {
                return Err(RenderError::InvalidRollback);
            }
            self.check_scope(tier, preconditions, steps, verify, |a, b| a == b)?;
        }
        Ok(())
    }

    fn check_scope(
        &self,
        tier: RiskTier,
        preconditions: &[Condition],
        steps: &[Capability],
        verify: Option<&Verify>,
        matches: impl Fn(&str, &str) -> bool,
    ) -> Result<(), RenderError> {
        let Self::PreviousRevision {
            namespace,
            deployment,
        } = self
        else {
            return Ok(());
        };
        let target = |ns: &str, name: &str| matches(ns, namespace) && matches(name, deployment);
        let read = |c: &Capability| {
            matches!(c,
            Capability::DeploymentState { namespace, deployment } if target(namespace, deployment))
        };
        let mut writes = 0;
        for step in steps {
            match step {
                Capability::RestartDeployment {
                    namespace,
                    deployment,
                }
                | Capability::RolloutUndo {
                    namespace,
                    deployment,
                } if target(namespace, deployment) => writes += 1,
                other if read(other) => (),
                _ => return Err(RenderError::InvalidRollback),
            }
        }
        if tier < RiskTier::Guarded
            || writes != 1
            || !verify.is_some_and(|v| read(&v.check))
            || !preconditions.iter().all(|c| read(&c.check))
        {
            return Err(RenderError::InvalidRollback);
        }
        Ok(())
    }
}

/// The kind of a declared template parameter. Only strings exist in P1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ParamType {
    String,
}

/// A declared template parameter and where its value comes from on the
/// triggering event (e.g. `payload.unit`). Resolution lives in the orchestrator
/// (#115); this is just the declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ParameterSpec {
    #[serde(rename = "type")]
    pub ty: ParamType,
    /// Dotted path into the triggering event, e.g. `payload.unit`.
    pub from: String,
}

/// A string is an exact match; a table selects an operator.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum Matcher {
    Equals(String),
    Op(MatchOp),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MatchOp {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub one_of: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub glob: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gte: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lte: Option<f64>,
}

impl<'de> Deserialize<'de> for Matcher {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Matcher;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a string or matcher table")
            }
            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Matcher, E> {
                Ok(Matcher::Equals(s.to_owned()))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<Matcher, A::Error> {
                MatchOp::deserialize(serde::de::value::MapAccessDeserializer::new(map))
                    .map(Matcher::Op)
            }
        }
        d.deserialize_any(Visitor)
    }
}

impl Matcher {
    fn validate(&self, path: &str) -> Result<(), TemplateError> {
        let Self::Op(op) = self else { return Ok(()) };
        let reason = match (&op.one_of, &op.glob, op.gte, op.lte) {
            (Some(list), None, None, None) if !(1..=64).contains(&list.len()) => {
                "one_of requires 1 to 64 entries"
            }
            (Some(_), None, None, None) => return Ok(()),
            (None, Some(glob), None, None) if !(1..=128).contains(&glob.len()) => {
                "glob requires 1 to 128 bytes"
            }
            (None, Some(_), None, None) => return Ok(()),
            (None, None, lo, hi) if lo.is_some() || hi.is_some() => {
                if lo.into_iter().chain(hi).any(|n| !n.is_finite()) {
                    "bounds must be finite"
                } else if lo.zip(hi).is_some_and(|(a, b)| a > b) {
                    "gte exceeds lte"
                } else {
                    return Ok(());
                }
            }
            _ => "specify exactly one of one_of, glob, or numeric bounds",
        };
        Err(TemplateError::BadMatcher(format!(
            "condition '{path}': {reason}"
        )))
    }
}

/// The fault signature a template matches.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct TemplateMatch {
    /// The detection source this template responds to.
    pub source: Source,
    /// Extra conditions on the event (e.g. `active_state = "failed"`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub conditions: BTreeMap<String, Matcher>,
}

/// A pre-authored, deterministic remediation. Authored in git as TOML, reviewed
/// by humans; it composes [`Capability`] steps and never contains shell.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Template {
    pub id: String,
    pub version: u32,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runbook_url: Option<String>,
    pub risk_tier: RiskTier,
    /// The fault this template matches. `match` is a Rust keyword, hence the rename.
    #[serde(rename = "match")]
    pub match_: TemplateMatch,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub parameters: BTreeMap<String, ParameterSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preconditions: Vec<Condition>,
    /// The ordered capabilities to run.
    pub steps: Vec<Capability>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify: Option<Verify>,
    #[serde(default)]
    pub rollback: Rollback,
}

impl Template {
    /// Structurally validate the template: every `{{param}}` placeholder used in
    /// preconditions, steps, or verify must be a declared parameter, and every
    /// check capability must be read-only.
    pub fn validate(&self) -> Result<(), TemplateError> {
        cleanup_root(
            &self.preconditions,
            &self.steps,
            self.verify.as_ref(),
            &self.rollback,
        )?;
        for (path, matcher) in &self.match_.conditions {
            matcher.validate(path)?;
        }
        let declared: Vec<&str> = self.parameters.keys().map(String::as_str).collect();

        let check_placeholders = |cap: &Capability| -> Result<(), TemplateError> {
            for token in placeholders_in_capability(cap) {
                if !declared.contains(&token.as_str()) {
                    return Err(TemplateError::UndeclaredParameter(token));
                }
            }
            Ok(())
        };

        for cond in &self.preconditions {
            if !cond.check.is_read_only() {
                return Err(TemplateError::NonReadOnlyCheck);
            }
            check_placeholders(&cond.check)?;
        }
        for step in &self.steps {
            check_placeholders(step)?;
        }
        if let Some(verify) = &self.verify {
            if !verify.check.is_read_only() {
                return Err(TemplateError::NonReadOnlyCheck);
            }
            check_placeholders(&verify.check)?;
        }
        if self.steps.is_empty() {
            return Err(TemplateError::NoSteps);
        }
        for step in &self.steps {
            step.check_bounds()
                .map_err(|e| TemplateError::OutOfBounds(e.to_string()))?;
        }
        // Each capability has a floor (#247): a template cannot mark a
        // destructive step `safe` and so let a policy run it automatically.
        let floor = self
            .steps
            .iter()
            .map(Capability::min_risk_tier)
            .chain(
                matches!(self.rollback, Rollback::PreviousRevision { .. })
                    .then_some(RiskTier::Guarded),
            )
            .max()
            .unwrap_or(RiskTier::Safe);
        if self.risk_tier < floor {
            return Err(TemplateError::RiskTierBelowFloor {
                tier: self.risk_tier,
                floor,
            });
        }
        if let Rollback::PreviousRevision {
            namespace,
            deployment,
        } = &self.rollback
        {
            for token in placeholders_in_str(namespace)
                .into_iter()
                .chain(placeholders_in_str(deployment))
            {
                if !self.parameters.contains_key(&token) {
                    return Err(TemplateError::UndeclaredParameter(token));
                }
            }
            self.rollback
                .check_scope(
                    self.risk_tier,
                    &self.preconditions,
                    &self.steps,
                    self.verify.as_ref(),
                    |a, b| {
                        let parameterized = |s: &str| !placeholders_in_str(s).is_empty();
                        (is_valid_k8s_label(a) || parameterized(a))
                            && (is_valid_k8s_label(b) || parameterized(b))
                            && (a == b || parameterized(a) || parameterized(b))
                    },
                )
                .map_err(|_| TemplateError::InvalidRollback)?;
        }
        if let Some((node, _)) = drain_shape(
            self.risk_tier,
            &self.preconditions,
            &self.steps,
            self.verify.as_ref(),
            &self.rollback,
        )? {
            if placeholders_in_str(node).is_empty() && !is_valid_k8s_subdomain(node) {
                return Err(TemplateError::InvalidDrain);
            }
        }
        Ok(())
    }
}

fn drain_shape<'a>(
    tier: RiskTier,
    preconditions: &[Condition],
    steps: &'a [Capability],
    verify: Option<&Verify>,
    rollback: &Rollback,
) -> Result<Option<(&'a str, bool)>, TemplateError> {
    let drain = |cap: &Capability| matches!(cap, Capability::DrainNode { .. });
    if preconditions.iter().any(|c| drain(&c.check)) || verify.is_some_and(|v| drain(&v.check)) {
        return Err(TemplateError::NonReadOnlyCheck);
    }
    if !steps.iter().any(drain) {
        return Ok(None);
    }
    if let (
        [Capability::DrainNode {
            node,
            allow_empty_dir,
        }],
        [Condition {
            check: Capability::NodeUnschedulable { node: checked },
            equals,
        }],
    ) = (steps, preconditions)
    {
        if tier == RiskTier::Dangerous
            && node == checked
            && equals == "true"
            && verify.is_none()
            && rollback == &Rollback::None
        {
            return Ok(Some((node, *allow_empty_dir)));
        }
    }
    Err(TemplateError::InvalidDrain)
}

/// Why a [`Template`] failed validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateError {
    InvalidRollback,
    InvalidDrain,
    BadMatcher(String),
    CleanupShape,
    /// A `{{name}}` placeholder referenced a parameter the template didn't declare.
    UndeclaredParameter(String),
    /// A precondition or verify used a capability that mutates host state.
    NonReadOnlyCheck,
    /// The template declared no steps to run.
    NoSteps,
    /// A step's numeric field is outside its bound (#247).
    OutOfBounds(String),
    /// The template's tier is below the floor of one of its steps (#247).
    RiskTierBelowFloor {
        tier: RiskTier,
        floor: RiskTier,
    },
}

impl std::fmt::Display for TemplateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TemplateError::InvalidRollback => RenderError::InvalidRollback.fmt(f),
            TemplateError::InvalidDrain => f.write_str("drain requires a sole dangerous step, same-node cordon check, no verify and no rollback"),
            TemplateError::CleanupShape => {
                f.write_str("cleanup_tmp requires one step, no checks and no rollback")
            }
            TemplateError::BadMatcher(reason) => f.write_str(reason),
            TemplateError::UndeclaredParameter(p) => {
                write!(f, "template uses undeclared parameter {{{{{p}}}}}")
            }
            TemplateError::NonReadOnlyCheck => {
                write!(
                    f,
                    "preconditions and verify must use read-only check capabilities"
                )
            }
            TemplateError::NoSteps => write!(f, "template declares no steps"),
            TemplateError::OutOfBounds(e) => write!(f, "{e}"),
            TemplateError::RiskTierBelowFloor { tier, floor } => write!(
                f,
                "risk_tier {tier:?} is below the floor {floor:?} of a step's capability"
            ),
        }
    }
}

impl std::error::Error for TemplateError {}

/// Validate a Kubernetes DNS label (RFC 1123 §2.1 as applied by K8s).
///
/// Rules:
/// - 1–63 characters
/// - Only lowercase alphanumeric characters or `-`
/// - Must start and end with an alphanumeric character
///
/// Used for namespace names, pod names, deployment names, and all other
/// Kubernetes object identifiers passed as template parameters.
///
/// # Examples
///
/// ```
/// use ravn_core::is_valid_k8s_label;
/// assert!(is_valid_k8s_label("my-app"));
/// assert!(is_valid_k8s_label("payments"));
/// assert!(!is_valid_k8s_label("MyApp"));        // uppercase not allowed
/// assert!(!is_valid_k8s_label("-starts-dash"));  // must start alphanumeric
/// assert!(!is_valid_k8s_label("ends-dash-"));    // must end alphanumeric
/// assert!(!is_valid_k8s_label(""));              // empty not allowed
/// ```
pub fn is_valid_k8s_label(s: &str) -> bool {
    if s.is_empty() || s.len() > 63 {
        return false;
    }
    let mut chars = s.chars().peekable();
    // Must start with lowercase alphanumeric.
    if !chars
        .peek()
        .is_some_and(|c| matches!(c, 'a'..='z' | '0'..='9'))
    {
        return false;
    }
    let chars_vec: Vec<char> = s.chars().collect();
    // Must end with lowercase alphanumeric.
    if !matches!(chars_vec[chars_vec.len() - 1], 'a'..='z' | '0'..='9') {
        return false;
    }
    // Interior characters: lowercase alphanumeric or `-`.
    chars_vec
        .iter()
        .all(|c| matches!(c, 'a'..='z' | '0'..='9' | '-'))
}

/// Validate a Kubernetes DNS subdomain name (RFC 1123 §2.1 as applied by K8s).
///
/// A subdomain is a sequence of DNS labels joined by `.`, where each label
/// obeys [`is_valid_k8s_label`] rules. The total length must not exceed 253
/// characters.
///
/// K8s uses subdomain rules for resource names that can contain dots
/// (e.g. config map keys, some annotation values). Pod and namespace names
/// follow the stricter single-label rule; see [`is_valid_k8s_label`].
///
/// # Examples
///
/// ```
/// use ravn_core::is_valid_k8s_subdomain;
/// assert!(is_valid_k8s_subdomain("my-app"));
/// assert!(is_valid_k8s_subdomain("api.payments.svc"));
/// assert!(!is_valid_k8s_subdomain("My.App"));   // uppercase not allowed
/// assert!(!is_valid_k8s_subdomain(""));          // empty not allowed
/// ```
pub fn is_valid_k8s_subdomain(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    s.split('.').all(is_valid_k8s_label)
}

/// Failure resolving `{{param}}` placeholders against supplied values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenderError {
    InvalidRollback,
    /// A placeholder had no supplied value.
    MissingValue(String),
    /// A Kubernetes identifier failed RFC 1123 validation (DNS subdomain for nodes,
    /// single label for other fields). The tuple is `(field_name, invalid_value)`.
    InvalidKubeIdentifier(String, String),
    /// A numeric field is outside its bound (#247).
    OutOfBounds {
        field: String,
        value: u64,
    },
    /// A systemd unit name failed [`is_valid_unit`] (#247).
    InvalidUnit(String),
}

impl std::fmt::Display for RenderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RenderError::InvalidRollback => f.write_str("previous_revision requires a guarded restart or rollout undo and DeploymentState verification on a single valid Deployment target"),
            RenderError::MissingValue(p) => {
                write!(f, "no value supplied for parameter {{{{{p}}}}}")
            }
            RenderError::InvalidKubeIdentifier(field, val) if field == "node" => write!(
                f,
                "invalid Kubernetes identifier for node: {val:?} (must be an RFC 1123 DNS subdomain: 1–253 characters total, dot-separated labels of 1–63 characters each)"
            ),
            RenderError::InvalidKubeIdentifier(field, val) => write!(
                f,
                "invalid Kubernetes identifier for {field}: {val:?} \
                 (must be an RFC 1123 DNS label: 1–63 lowercase alphanumeric or '-' chars, \
                 start and end with alphanumeric)"
            ),
            RenderError::OutOfBounds { field, value } => write!(
                f,
                "{field} = {value} is out of bounds (replicas 1..={MAX_SCALE_REPLICAS}, \
                 max_size_mb >= {MIN_JOURNAL_VACUUM_MB}, min_age_secs >= {MIN_CLEANUP_AGE_SECS}, \
                 max_files 1..={MAX_CLEANUP_FILES}, max_bytes 1..={MAX_CLEANUP_BYTES})"
            ),
            RenderError::InvalidUnit(unit) => write!(f, "invalid systemd unit name: {unit:?}"),
        }
    }
}

impl std::error::Error for RenderError {}

/// Replace every `{{name}}` in `raw` with `values[name]`, erroring on any unknown
/// placeholder. Whitespace inside the braces is tolerated (`{{ name }}`).
pub fn resolve_str(raw: &str, values: &BTreeMap<String, String>) -> Result<String, RenderError> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            // No closing braces — treat the rest as literal.
            out.push_str(&rest[start..]);
            return Ok(out);
        };
        let name = after[..end].trim();
        let value = values
            .get(name)
            .ok_or_else(|| RenderError::MissingValue(name.to_string()))?;
        out.push_str(value);
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Collect the placeholder names referenced by a capability's string fields.
fn placeholders_in_capability(cap: &Capability) -> Vec<String> {
    match cap {
        Capability::ResetFailed { unit }
        | Capability::RestartUnit { unit }
        | Capability::UnitState { unit }
        | Capability::ReloadUnit { unit } => placeholders_in_str(unit),
        // No string fields, so no placeholders.
        Capability::NixRollback
        | Capability::VacuumJournal { .. }
        | Capability::CleanupTmp { .. } => Vec::new(),
        Capability::DrainNode { node, .. }
        | Capability::CordonNode { node }
        | Capability::UncordonNode { node }
        | Capability::NodeUnschedulable { node } => placeholders_in_str(node),
        // K8s capabilities — collect from all string fields.
        Capability::DeletePod { namespace, pod } => {
            let mut v = placeholders_in_str(namespace);
            v.extend(placeholders_in_str(pod));
            v
        }
        Capability::RestartDeployment {
            namespace,
            deployment,
        }
        | Capability::RolloutUndo {
            namespace,
            deployment,
        }
        | Capability::ScaleDeployment {
            namespace,
            deployment,
            ..
        }
        | Capability::DeploymentState {
            namespace,
            deployment,
        } => {
            let mut v = placeholders_in_str(namespace);
            v.extend(placeholders_in_str(deployment));
            v
        }
        Capability::PodState {
            namespace,
            pod_prefix,
        } => {
            let mut v = placeholders_in_str(namespace);
            v.extend(placeholders_in_str(pod_prefix));
            v
        }
    }
}

fn placeholders_in_str(raw: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut rest = raw;
    while let Some(start) = rest.find("{{") {
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else { break };
        names.push(after[..end].trim().to_string());
        rest = &after[end + 2..];
    }
    names
}

/// Who or what authorised an action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApprovalRef {
    /// Approved automatically by a signed policy (#116, P2).
    PolicyAuto,
    /// Approved by a named operator (the OIDC identity) at a time.
    Human {
        user: String,
        approved_at: DateTime<Utc>,
    },
}

/// A signed, ready-to-execute command pulled by the agent (#114 fills `sig`).
///
/// `steps` are fully resolved — no `{{placeholders}}` remain. The signed bytes
/// are exactly [`CommandEnvelope::signing_payload`], which excludes `sig` itself.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CommandEnvelope {
    pub command_id: Uuid,
    pub agent_id: AgentId,
    pub template_id: String,
    pub template_version: u32,
    pub risk_tier: RiskTier,
    /// Fully-resolved read-only checks the actuator evaluates *before* running
    /// `steps`; if any fails the command is not executed (#117). Defaulted for
    /// backward compatibility with envelopes minted before P3.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preconditions: Vec<Condition>,
    /// Ordered, fully-resolved capabilities to execute.
    pub steps: Vec<Capability>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify: Option<Verify>,
    /// What to do if `verify` fails (#117). Defaulted to [`Rollback::None`] for
    /// backward compatibility with envelopes minted before P3.
    #[serde(default)]
    pub rollback: Rollback,
    pub approval_ref: ApprovalRef,
    /// Random per-command nonce; with `expires_at` this defeats replay.
    pub nonce: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    /// Identifier of the signing key that produced `sig` (#150). Lets a verifier
    /// holding a *set* of trusted keys (a keyring) pick the right one, which is
    /// what makes zero-downtime key rotation possible: the control plane can
    /// start signing with a new `kid` while agents still trust the old one.
    /// `None` on envelopes minted before key rotation (#114/P1) — a verifier then
    /// falls back to the keyring's default (legacy single-pinned) key, so old
    /// envelopes keep verifying. Part of [`Self::signing_payload`], so it is
    /// covered by the signature and cannot be swapped to point at another key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    /// Base64 Ed25519 signature over [`Self::signing_payload`]. `None` until the
    /// control plane signs it (#114); the agent rejects an envelope whose `sig`
    /// is absent or invalid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
}

impl CommandEnvelope {
    /// Extract the sole permitted drain operation after verifying the command signature.
    pub fn validated_drain(&self) -> Result<Option<(&str, bool)>, TemplateError> {
        drain_shape(
            self.risk_tier,
            &self.preconditions,
            &self.steps,
            self.verify.as_ref(),
            &self.rollback,
        )
    }

    /// The exact, deterministic bytes that get signed and verified — every field
    /// except `sig`. Stable across runs: struct fields serialize in declaration
    /// order and the only maps involved are sorted `BTreeMap`s.
    pub fn signing_payload(&self) -> Vec<u8> {
        #[derive(Serialize)]
        struct Signable<'a> {
            command_id: &'a Uuid,
            agent_id: &'a AgentId,
            template_id: &'a str,
            template_version: u32,
            risk_tier: &'a RiskTier,
            preconditions: &'a [Condition],
            steps: &'a [Capability],
            verify: &'a Option<Verify>,
            rollback: &'a Rollback,
            approval_ref: &'a ApprovalRef,
            nonce: &'a str,
            issued_at: &'a DateTime<Utc>,
            expires_at: &'a DateTime<Utc>,
            // Bound by the signature so the `kid` an envelope advertises cannot be
            // swapped to point a verifier at a different trusted key (#150). Skipped
            // when `None` so envelopes minted before key rotation (no `kid`) produce
            // byte-identical payloads to before and stay verifiable.
            #[serde(skip_serializing_if = "Option::is_none")]
            kid: &'a Option<String>,
        }
        let signable = Signable {
            command_id: &self.command_id,
            agent_id: &self.agent_id,
            template_id: &self.template_id,
            template_version: self.template_version,
            risk_tier: &self.risk_tier,
            preconditions: &self.preconditions,
            steps: &self.steps,
            verify: &self.verify,
            rollback: &self.rollback,
            approval_ref: &self.approval_ref,
            nonce: &self.nonce,
            issued_at: &self.issued_at,
            expires_at: &self.expires_at,
            kid: &self.kid,
        };
        serde_json::to_vec(&signable).expect("CommandEnvelope signable fields always serialize")
    }
}

/// Outcome of executing a [`CommandEnvelope`], reported by the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ActionStatus {
    /// All steps ran and verification (if any) passed.
    Succeeded,
    /// A precondition did not hold, so no step ran (#117).
    PreconditionFailed,
    /// A step or verification failed.
    Failed,
    /// The agent or actuator refused the command (bad signature, expired, etc.).
    Rejected,
    /// Verification failed *and* the declared rollback also failed: the host is
    /// left in an unknown state, so upstream must stop auto-acting on this target
    /// and escalate to a human (#117).
    Frozen,
}

/// The agent's report on a command's execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ActionResult {
    pub command_id: Uuid,
    pub status: ActionStatus,
    /// Human-readable detail (error text, or a note).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// The observed post-state (e.g. the unit's active state), when relevant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_state: Option<String>,
    pub finished_at: DateTime<Utc>,
}

/// A proposed remediation awaiting a decision (the output of Prepare, #115).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RemediationProposal {
    pub id: Uuid,
    /// The triggering detection event.
    pub event_id: Uuid,
    pub agent_id: AgentId,
    pub host: String,
    pub template_id: String,
    pub template_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runbook_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_decision: Option<String>,
    pub risk_tier: RiskTier,
    /// Resolved parameter values for the chosen template.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, String>,
    /// Plain-language reason this remediation was proposed (templated in P1; LLM
    /// phrasing is a later enhancement).
    pub rationale: String,
    pub created_at: DateTime<Utc>,
}

/// The decision taken on a proposal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum Decision {
    /// Awaiting a human (or, later, a policy) decision.
    Pending,
    /// Approved for execution.
    Approved { by: ApprovalRef },
    /// Rejected; not executed.
    Rejected {
        by: String,
        at: DateTime<Utc>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Nobody decided within the server's proposal limit (#208). Never run.
    Expired { at: DateTime<Utc> },
}

/// Whether a succeeded remediation's fault stayed away (#234).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Effectiveness {
    /// Inside the soak window; the fault has not returned yet.
    Soaking,
    /// The soak window passed and the fault did not return.
    Effective,
    /// The same fault returned on the same host inside the soak window.
    Recurred,
}

/// The immutable audit trail of a remediation's whole lifecycle (#115).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RemediationRecord {
    pub proposal: RemediationProposal,
    pub decision: Decision,
    /// The signed command issued on approval, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_id: Option<Uuid>,
    /// The base64 signature of the issued command, recorded for audit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// The execution result, once reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<ActionResult>,
    /// Whether the fault stayed away after a `succeeded` result (#234).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effectiveness: Option<Effectiveness>,
    pub updated_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    #[test]
    fn drain_capability_wire_tag() {
        let cap: Capability =
            serde_json::from_str(r#"{"capability":"drain_node","node":"worker.test"}"#).unwrap();
        assert_eq!(serde_json::to_value(cap).unwrap()["allow_empty_dir"], false);
    }

    use super::*;

    #[test]
    fn previous_revision_wire_round_trip() {
        let wire = serde_json::json!({"previous_revision":{"namespace":"test","deployment":"web"}});
        let policy: Rollback = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(serde_json::to_value(policy).unwrap(), wire);
    }

    #[test]
    fn drain_template_requires_same_target_and_dangerous_shape() {
        let mut tpl = floor_template("dangerous", "capability='drain_node'\nnode='worker.test'");
        assert!(tpl.validate().is_err());
        tpl.preconditions.push(Condition {
            check: Capability::NodeUnschedulable {
                node: "worker.test".into(),
            },
            equals: "true".into(),
        });
        tpl.validate().unwrap();
        let drain = tpl.steps[0].clone();
        for change in 0..8 {
            let mut t = tpl.clone();
            match change {
                0 => t.risk_tier = RiskTier::Guarded,
                1 => t.preconditions[0].equals = "false".into(),
                2 => {
                    t.preconditions[0].check = Capability::NodeUnschedulable {
                        node: "other".into(),
                    }
                }
                3 => t.steps.push(drain.clone()),
                4 => {
                    t.verify = Some(Verify {
                        check: drain.clone(),
                        equals: "true".into(),
                        timeout_s: 1,
                    })
                }
                5 => t.rollback = Rollback::NixGeneration,
                6 => t.preconditions[0].check = drain.clone(),
                _ => t.preconditions.push(t.preconditions[0].clone()),
            }
            assert!(t.validate().is_err());
        }
    }

    #[test]
    fn node_capability_wire_tags() {
        for tag in ["cordon_node", "uncordon_node", "node_unschedulable"] {
            let wire = serde_json::json!({"capability": tag, "node": "worker-1.eu.example"});
            let cap: Capability = serde_json::from_value(wire.clone()).unwrap();
            assert_eq!(serde_json::to_value(cap).unwrap(), wire);
        }
    }

    // Regression: the Postgres audit store serializes a pending proposal's
    // `Decision` into a JSONB column and deserializes it on read. `Decision` is
    // internally tagged, so Pending is the object `{"decision":"pending"}` — NOT
    // a bare string. A hardcoded `'"pending"'` literal broke read-back (caught by
    // the remediation VM e2e). This pins the wire shape and the round-trip.
    #[test]
    fn decision_pending_wire_shape_round_trips() {
        let v = serde_json::to_value(Decision::Pending).unwrap();
        assert_eq!(v, serde_json::json!({ "decision": "pending" }));
        let back: Decision = serde_json::from_value(v).unwrap();
        assert_eq!(back, Decision::Pending);
    }

    #[test]
    fn record_effectiveness_wire_shape() {
        let v = serde_json::json!({
            "proposal": {
                "id": Uuid::nil(), "event_id": Uuid::nil(), "agent_id": Uuid::nil(),
                "host": "h", "template_id": "t", "template_version": 1,
                "risk_tier": "safe", "rationale": "r",
                "created_at": "2026-12-25T00:00:00Z"
            },
            "decision": { "decision": "pending" },
            "updated_at": "2026-12-25T00:00:00Z"
        });
        let mut record: RemediationRecord = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(record.effectiveness, None);
        assert_eq!(serde_json::to_value(&record).unwrap(), v);
        record.effectiveness = Some(Effectiveness::Recurred);
        let out = serde_json::to_value(&record).unwrap();
        assert_eq!(out["effectiveness"], "recurred");
    }

    #[test]
    fn decision_expired_wire_shape_round_trips() {
        let v = serde_json::json!({ "decision": "expired", "at": "2026-12-25T00:00:00Z" });
        let back: Decision = serde_json::from_value(v.clone()).unwrap();
        assert!(matches!(back, Decision::Expired { .. }));
        assert_eq!(serde_json::to_value(back).unwrap(), v);
    }

    const FAILED_UNIT_RESTART: &str = r#"
        id = "failed-unit-restart"
        version = 3
        title = "Restart a failed systemd unit"
        risk_tier = "safe"

        [match]
        source = "failed_unit"
        conditions = { "payload.result" = "exit-code" }

        [parameters]
        unit = { type = "string", from = "payload.unit" }

        [[preconditions]]
        equals = "failed"
        check = { capability = "unit_state", unit = "{{unit}}" }

        [[steps]]
        capability = "reset_failed"
        unit = "{{unit}}"

        [[steps]]
        capability = "restart_unit"
        unit = "{{unit}}"

        [verify]
        equals = "active"
        timeout_s = 30
        check = { capability = "unit_state", unit = "{{unit}}" }

        rollback = "none"
    "#;

    fn values(unit: &str) -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        m.insert("unit".to_string(), unit.to_string());
        m
    }

    #[test]
    fn matcher_forms_round_trip() {
        for form in [
            r#"{ one_of = ["a", "b"] }"#,
            r#""exit-code""#,
            r#"{ glob = "x*" }"#,
            "{ gte = 1 }",
            "{ lte = 2 }",
            "{ gte = 1, lte = 2 }",
        ] {
            let source = FAILED_UNIT_RESTART.replace(r#""exit-code""#, form);
            let t: Template = toml::from_str(&source).unwrap();
            t.validate().unwrap();
            assert_eq!(t, toml::from_str(&toml::to_string(&t).unwrap()).unwrap());
        }
    }

    #[test]
    fn matcher_rejects_invalid_operators() {
        let long_list = format!("{{ one_of = [{}] }}", vec![r#""a""#; 65].join(","));
        let long_glob = format!(r#"{{ glob = "{}" }}"#, "é".repeat(65));
        for form in [
            "{}",
            "{ one_of = [] }",
            &long_list,
            r#"{ glob = "" }"#,
            &long_glob,
            r#"{ glob = "*", one_of = ["a"] }"#,
            r#"{ glob = "*", lte = 1 }"#,
            r#"{ one_of = ["a"], gte = 1 }"#,
            "{ gte = nan }",
            "{ lte = inf }",
            "{ gte = 3, lte = 2 }",
        ] {
            let source = FAILED_UNIT_RESTART.replace(r#""exit-code""#, form);
            let err = toml::from_str::<Template>(&source)
                .unwrap()
                .validate()
                .unwrap_err();
            assert!(
                matches!(err, TemplateError::BadMatcher(ref s) if s.contains("payload.result")),
                "{err}"
            );
        }
        let source = FAILED_UNIT_RESTART.replace(r#""exit-code""#, r#"{ prefix = "a" }"#);
        let err = toml::from_str::<Template>(&source).unwrap_err();
        assert!(err.message().contains("prefix"), "{err}");
    }

    #[test]
    fn example_template_parses_and_validates() {
        let tpl: Template = toml::from_str(FAILED_UNIT_RESTART).expect("parse");
        assert_eq!(tpl.id, "failed-unit-restart");
        assert_eq!(tpl.version, 3);
        assert_eq!(tpl.risk_tier, RiskTier::Safe);
        assert_eq!(tpl.match_.source, Source::FailedUnit);
        assert_eq!(
            tpl.match_.conditions.get("payload.result"),
            Some(&Matcher::Equals("exit-code".into()))
        );
        assert_eq!(tpl.steps.len(), 2);
        assert_eq!(tpl.verify.as_ref().unwrap().timeout_s, 30);
        assert_eq!(tpl.rollback, Rollback::None);
        tpl.validate().expect("valid");
    }

    #[test]
    fn verify_timeout_defaults_to_30() {
        let toml_src = r#"
            id = "t"
            version = 1
            title = "t"
            risk_tier = "safe"
            [match]
            source = "failed_unit"
            [[steps]]
            capability = "restart_unit"
            unit = "x.service"
            [verify]
            equals = "active"
            check = { capability = "unit_state", unit = "x.service" }
        "#;
        let tpl: Template = toml::from_str(toml_src).unwrap();
        assert_eq!(tpl.verify.unwrap().timeout_s, 30);
    }

    #[test]
    fn validate_rejects_undeclared_parameter() {
        let toml_src = r#"
            id = "t"
            version = 1
            title = "t"
            risk_tier = "safe"
            [match]
            source = "failed_unit"
            [[steps]]
            capability = "restart_unit"
            unit = "{{missing}}"
        "#;
        let tpl: Template = toml::from_str(toml_src).unwrap();
        assert_eq!(
            tpl.validate().unwrap_err(),
            TemplateError::UndeclaredParameter("missing".to_string())
        );
    }

    #[test]
    fn validate_rejects_mutating_check() {
        let mut tpl: Template = toml::from_str(FAILED_UNIT_RESTART).unwrap();
        // Swap the verify check for a mutating capability.
        tpl.verify = Some(Verify {
            check: Capability::RestartUnit { unit: "x".into() },
            equals: "active".into(),
            timeout_s: 30,
        });
        assert_eq!(tpl.validate().unwrap_err(), TemplateError::NonReadOnlyCheck);
    }

    #[test]
    fn capability_resolves_placeholders() {
        let cap = Capability::RestartUnit {
            unit: "{{unit}}".into(),
        };
        let resolved = cap.resolve(&values("nginx.service")).unwrap();
        assert_eq!(
            resolved,
            Capability::RestartUnit {
                unit: "nginx.service".into()
            }
        );
    }

    #[test]
    fn resolve_str_errors_on_missing_value() {
        assert_eq!(
            resolve_str("{{nope}}", &values("x")).unwrap_err(),
            RenderError::MissingValue("nope".to_string())
        );
    }

    #[test]
    fn capability_is_internally_tagged() {
        let cap = Capability::RestartUnit {
            unit: "nginx.service".into(),
        };
        let json = serde_json::to_value(&cap).unwrap();
        assert_eq!(json["capability"], "restart_unit");
        assert_eq!(json["unit"], "nginx.service");
        let back: Capability = serde_json::from_value(json).unwrap();
        assert_eq!(back, cap);
    }

    #[test]
    fn signing_payload_excludes_sig_and_is_stable() {
        let now = Utc::now();
        let mut env = CommandEnvelope {
            command_id: Uuid::now_v7(),
            agent_id: AgentId(Uuid::now_v7()),
            template_id: "failed-unit-restart".into(),
            template_version: 3,
            risk_tier: RiskTier::Safe,
            preconditions: vec![],
            steps: vec![Capability::RestartUnit {
                unit: "nginx.service".into(),
            }],
            verify: None,
            rollback: Rollback::None,
            approval_ref: ApprovalRef::PolicyAuto,
            nonce: "abc123".into(),
            issued_at: now,
            expires_at: now,
            kid: None,
            sig: None,
        };
        let unsigned = env.signing_payload();
        env.sig = Some("signature-bytes".into());
        let signed = env.signing_payload();
        assert_eq!(unsigned, signed, "sig must not affect the signing payload");
        // Deterministic across calls.
        assert_eq!(env.signing_payload(), env.signing_payload());
    }

    #[test]
    fn envelope_round_trips() {
        let now = Utc::now();
        let env = CommandEnvelope {
            command_id: Uuid::now_v7(),
            agent_id: AgentId(Uuid::now_v7()),
            template_id: "t".into(),
            template_version: 1,
            risk_tier: RiskTier::Guarded,
            preconditions: vec![Condition {
                check: Capability::UnitState {
                    unit: "a.service".into(),
                },
                equals: "failed".into(),
            }],
            steps: vec![
                Capability::ResetFailed {
                    unit: "a.service".into(),
                },
                Capability::RestartUnit {
                    unit: "a.service".into(),
                },
            ],
            verify: Some(Verify {
                check: Capability::UnitState {
                    unit: "a.service".into(),
                },
                equals: "active".into(),
                timeout_s: 15,
            }),
            rollback: Rollback::NixGeneration,
            approval_ref: ApprovalRef::Human {
                user: "olaf".into(),
                approved_at: now,
            },
            nonce: "n".into(),
            issued_at: now,
            expires_at: now,
            kid: Some("AbCdEf0123456789".into()),
            sig: Some("sig".into()),
        };
        let json = serde_json::to_string(&env).unwrap();
        let back: CommandEnvelope = serde_json::from_str(&json).unwrap();
        assert_eq!(env, back);
    }

    #[test]
    fn legacy_envelope_without_p3_fields_still_deserializes() {
        // An envelope minted before #117 carries neither `preconditions` nor
        // `rollback`; both must default so older control planes stay compatible.
        let json = r#"{
            "command_id": "018f0000-0000-7000-8000-000000000000",
            "agent_id": "018f0000-0000-7000-8000-000000000001",
            "template_id": "failed-unit-restart",
            "template_version": 3,
            "risk_tier": "safe",
            "steps": [{ "capability": "restart_unit", "unit": "nginx.service" }],
            "approval_ref": { "kind": "policy_auto" },
            "nonce": "n",
            "issued_at": "2026-06-05T00:00:00Z",
            "expires_at": "2026-06-05T00:05:00Z"
        }"#;
        let env: CommandEnvelope = serde_json::from_str(json).unwrap();
        assert!(env.preconditions.is_empty());
        assert_eq!(env.rollback, Rollback::None);
        let canonical = r#"{"command_id":"018f0000-0000-7000-8000-000000000000","agent_id":"018f0000-0000-7000-8000-000000000001","template_id":"failed-unit-restart","template_version":3,"risk_tier":"safe","preconditions":[],"steps":[{"capability":"restart_unit","unit":"nginx.service"}],"verify":null,"rollback":"none","approval_ref":{"kind":"policy_auto"},"nonce":"n","issued_at":"2026-06-05T00:00:00Z","expires_at":"2026-06-05T00:05:00Z"}"#;
        assert_eq!(env.signing_payload(), canonical.as_bytes());
        let mut env = env;
        env.rollback = Rollback::NixGeneration;
        assert_eq!(
            env.signing_payload(),
            canonical
                .replace("\"none\"", "\"nix_generation\"")
                .as_bytes()
        );
    }

    #[test]
    fn nix_rollback_capability_is_mutating_and_resolves_to_itself() {
        let cap = Capability::NixRollback;
        assert!(!cap.is_read_only());
        assert_eq!(
            cap.resolve(&BTreeMap::new()).unwrap(),
            Capability::NixRollback
        );
        let json = serde_json::to_value(&cap).unwrap();
        assert_eq!(json["capability"], "nix_rollback");
    }

    #[test]
    fn schemas_generate_without_panicking() {
        let _ = schemars::schema_for!(Template);
        let _ = schemars::schema_for!(CommandEnvelope);
        let _ = schemars::schema_for!(RemediationRecord);
    }

    // ── K8s capability tests (#146) ──────────────────────────────────────────

    #[test]
    fn kube_capabilities_are_internally_tagged() {
        // delete_pod
        let cap = Capability::DeletePod {
            namespace: "ravn-test".into(),
            pod: "crasher-abc12".into(),
        };
        let json = serde_json::to_value(&cap).unwrap();
        assert_eq!(json["capability"], "delete_pod");
        assert_eq!(json["namespace"], "ravn-test");
        assert_eq!(json["pod"], "crasher-abc12");
        let back: Capability = serde_json::from_value(json).unwrap();
        assert_eq!(back, cap);

        // restart_deployment
        let cap2 = Capability::RestartDeployment {
            namespace: "ravn-test".into(),
            deployment: "api".into(),
        };
        let json2 = serde_json::to_value(&cap2).unwrap();
        assert_eq!(json2["capability"], "restart_deployment");
        let back2: Capability = serde_json::from_value(json2).unwrap();
        assert_eq!(back2, cap2);

        // pod_state
        let cap3 = Capability::PodState {
            namespace: "ravn-test".into(),
            pod_prefix: "crasher".into(),
        };
        let json3 = serde_json::to_value(&cap3).unwrap();
        assert_eq!(json3["capability"], "pod_state");
        let back3: Capability = serde_json::from_value(json3).unwrap();
        assert_eq!(back3, cap3);
    }

    #[test]
    fn kube_pod_state_is_read_only_others_are_not() {
        assert!(Capability::PodState {
            namespace: "ns".into(),
            pod_prefix: "p".into()
        }
        .is_read_only());
        assert!(!Capability::DeletePod {
            namespace: "ns".into(),
            pod: "p".into()
        }
        .is_read_only());
        assert!(!Capability::RestartDeployment {
            namespace: "ns".into(),
            deployment: "d".into()
        }
        .is_read_only());
    }

    #[test]
    fn kube_capabilities_resolve_placeholders() {
        let mut params = BTreeMap::new();
        params.insert("ns".to_string(), "ravn-test".to_string());
        params.insert("pod".to_string(), "crasher-abc".to_string());

        let cap = Capability::DeletePod {
            namespace: "{{ns}}".into(),
            pod: "{{pod}}".into(),
        };
        let resolved = cap.resolve(&params).unwrap();
        assert_eq!(
            resolved,
            Capability::DeletePod {
                namespace: "ravn-test".into(),
                pod: "crasher-abc".into()
            }
        );
    }

    #[test]
    fn kube_pod_state_can_be_used_as_verify_check() {
        // PodState is read-only, so it is valid in a Verify post-condition.
        let template_src = r#"
            id = "k8s-pod-restart"
            version = 1
            title = "Restart a CrashLooping pod"
            risk_tier = "safe"
            [match]
            source = "kube_workload"
            [parameters]
            namespace = { type = "string", from = "payload.namespace" }
            pod       = { type = "string", from = "payload.name" }
            [[steps]]
            capability = "delete_pod"
            namespace  = "{{namespace}}"
            pod        = "{{pod}}"
            [verify]
            equals    = "Running"
            timeout_s = 60
            check     = { capability = "pod_state", namespace = "{{namespace}}", pod_prefix = "{{pod}}" }
        "#;
        let tpl: Template = toml::from_str(template_src).expect("parse");
        tpl.validate().expect("template must be valid");
        assert_eq!(tpl.id, "k8s-pod-restart");
    }

    fn floor_template(tier: &str, step: &str) -> Template {
        let src = format!(
            r#"
            id = "floor"
            version = 1
            title = "floor"
            risk_tier = "{tier}"
            [match]
            source = "host_check"
            [[steps]]
            {step}
        "#
        );
        toml::from_str(&src).expect("parse")
    }

    #[test]
    fn cleanup_template_bounds_and_shape() {
        let step = r#"capability = "cleanup_tmp"
            root = "/var/tmp/ravn-cleanup"
            min_age_secs = 604800
            max_files = 128
            max_bytes = 67108864
            dry_run = true"#;
        for dry in ["true", "false"] {
            let literal = step.replace("true", dry);
            let mut t = floor_template("guarded", &literal);
            t.validate().unwrap();
            assert_eq!(t.steps[0].resolve(&BTreeMap::new()).unwrap(), t.steps[0]);
            assert!(floor_template("safe", &literal).validate().is_err());
            t.steps.push(Capability::NixRollback);
            assert!(t.validate().is_err());
        }
        for (from, to) in [
            ("604800", "604799"),
            ("128", "129"),
            ("128", "0"),
            ("67108864", "67108865"),
            ("67108864", "0"),
        ] {
            let t = floor_template("guarded", &step.replace(from, to));
            assert!(t.validate().is_err());
            assert!(t.steps[0].resolve(&BTreeMap::new()).is_err());
        }
        floor_template(
            "guarded",
            &step.replace("128", "1").replace("67108864", "1"),
        )
        .validate()
        .unwrap();
        let cap: serde_json::Value =
            serde_json::to_value(&floor_template("guarded", step).steps[0]).unwrap();
        for field in ["root", "min_age_secs", "max_files", "max_bytes", "dry_run"] {
            let mut missing = cap.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(serde_json::from_value::<Capability>(missing).is_err());
        }
        for root in [
            "/other",
            "../tmp/ravn-cleanup",
            "/tmp/ravn-cleanup.bak",
            "{{root}}",
            "/tmp/ravn-cleanup/",
        ] {
            let mut invalid = cap.clone();
            invalid["root"] = root.into();
            assert!(serde_json::from_value::<Capability>(invalid).is_err());
        }
    }

    #[test]
    fn risk_floor_rejects_safe_vacuum() {
        let tpl = floor_template(
            "safe",
            r#"capability = "vacuum_journal"
            max_size_mb = 512"#,
        );
        assert_eq!(
            tpl.validate(),
            Err(TemplateError::RiskTierBelowFloor {
                tier: RiskTier::Safe,
                floor: RiskTier::Dangerous
            })
        );
    }

    #[test]
    fn risk_floor_rollout_undo_needs_guarded() {
        let step = r#"capability = "rollout_undo"
            namespace = "ns"
            deployment = "web""#;
        assert!(matches!(
            floor_template("safe", step).validate(),
            Err(TemplateError::RiskTierBelowFloor { .. })
        ));
        floor_template("guarded", step).validate().unwrap();
        // Existing capabilities keep a `safe` floor.
        floor_template(
            "safe",
            r#"capability = "restart_unit"
            unit = "nginx.service""#,
        )
        .validate()
        .unwrap();
    }

    #[test]
    fn node_actions_require_guarded_and_cannot_verify() {
        for tag in ["cordon_node", "uncordon_node"] {
            let step = format!("capability = '{tag}'\nnode = 'worker-1.eu.example'");
            let mut tpl = floor_template("safe", &step);
            assert!(matches!(
                tpl.validate(),
                Err(TemplateError::RiskTierBelowFloor {
                    floor: RiskTier::Guarded,
                    ..
                })
            ));
            tpl.risk_tier = RiskTier::Guarded;
            tpl.validate().unwrap();
            tpl.verify = Some(Verify {
                check: tpl.steps[0].clone(),
                equals: "true".into(),
                timeout_s: 0,
            });
            assert_eq!(tpl.validate(), Err(TemplateError::NonReadOnlyCheck));
        }
    }

    #[test]
    fn node_targets_validate_placeholders_and_subdomains() {
        for tag in ["cordon_node", "uncordon_node", "node_unschedulable"] {
            let tpl = floor_template(
                "guarded",
                &format!("capability = '{tag}'\nnode = '{{{{node}}}}'"),
            );
            assert_eq!(
                tpl.validate(),
                Err(TemplateError::UndeclaredParameter("node".into()))
            );
            let cap = &tpl.steps[0];
            for name in ["a..b", "{{broken", "Bad.Node"] {
                let err = cap
                    .resolve(&BTreeMap::from([("node".into(), name.into())]))
                    .unwrap_err();
                assert!(err.to_string().contains("RFC 1123 DNS subdomain: 1–253 characters total, dot-separated labels of 1–63 characters each"));
            }
            let malformed = floor_template(
                "guarded",
                &format!("capability = '{tag}'\nnode = '{{{{node'"),
            );
            assert!(matches!(
                malformed.steps[0].resolve(&BTreeMap::new()),
                Err(RenderError::InvalidKubeIdentifier(..))
            ));
            let name = "worker-1.eu.example";
            let resolved = cap
                .resolve(&BTreeMap::from([("node".into(), name.into())]))
                .unwrap();
            assert_eq!(serde_json::to_value(resolved).unwrap()["node"], name);
        }
        let err = Capability::DeletePod {
            namespace: "a.b".into(),
            pod: "app".into(),
        }
        .resolve(&BTreeMap::new())
        .unwrap_err();
        assert!(err.to_string().contains("RFC 1123 DNS label: 1–63"));
    }

    #[test]
    fn new_capability_floors() {
        let (ns, dep) = (String::from("ns"), String::from("web"));
        for (cap, floor) in [
            (
                Capability::RolloutUndo {
                    namespace: ns.clone(),
                    deployment: dep.clone(),
                },
                RiskTier::Guarded,
            ),
            (
                Capability::ScaleDeployment {
                    namespace: ns.clone(),
                    deployment: dep.clone(),
                    replicas: 2,
                },
                RiskTier::Guarded,
            ),
            (
                Capability::ReloadUnit {
                    unit: "nginx.service".into(),
                },
                RiskTier::Guarded,
            ),
            (
                Capability::VacuumJournal { max_size_mb: 512 },
                RiskTier::Dangerous,
            ),
            // Read-only verify check.
            (
                Capability::DeploymentState {
                    namespace: ns.clone(),
                    deployment: dep.clone(),
                },
                RiskTier::Safe,
            ),
        ] {
            assert_eq!(cap.min_risk_tier(), floor, "{cap:?}");
        }
    }

    #[test]
    fn validate_rejects_out_of_bounds_literal() {
        let tpl = floor_template(
            "guarded",
            r#"capability = "scale_deployment"
            namespace = "ns"
            deployment = "web"
            replicas = 21"#,
        );
        assert!(matches!(tpl.validate(), Err(TemplateError::OutOfBounds(_))));
    }

    #[test]
    fn check_bounds_edges() {
        let scale = |replicas| Capability::ScaleDeployment {
            namespace: "ns".into(),
            deployment: "web".into(),
            replicas,
        };
        let vacuum = |max_size_mb| Capability::VacuumJournal { max_size_mb };
        for bad in [scale(0), scale(21), vacuum(255)] {
            assert!(
                matches!(bad.check_bounds(), Err(RenderError::OutOfBounds { .. })),
                "{bad:?}"
            );
            assert!(bad.resolve(&BTreeMap::new()).is_err(), "{bad:?}");
        }
        for ok in [scale(1), scale(20), vacuum(256)] {
            ok.check_bounds().unwrap();
        }
    }

    #[test]
    fn new_capabilities_round_trip_through_toml() {
        #[derive(Serialize, Deserialize)]
        struct W {
            c: Capability,
        }
        for c in [
            Capability::RolloutUndo {
                namespace: "ns".into(),
                deployment: "web".into(),
            },
            Capability::ScaleDeployment {
                namespace: "ns".into(),
                deployment: "web".into(),
                replicas: 3,
            },
            Capability::DeploymentState {
                namespace: "ns".into(),
                deployment: "web".into(),
            },
            Capability::ReloadUnit {
                unit: "nginx.service".into(),
            },
            Capability::VacuumJournal { max_size_mb: 512 },
        ] {
            let text = toml::to_string(&W { c: c.clone() }).unwrap();
            let back: W = toml::from_str(&text).unwrap();
            assert_eq!(back.c, c, "{text}");
        }
    }

    #[test]
    fn resolve_rejects_bad_deployment_and_unit_names() {
        let mut v = BTreeMap::new();
        v.insert("d".to_string(), "MyApp".to_string());
        v.insert("u".to_string(), "-x;rm".to_string());
        let undo = Capability::RolloutUndo {
            namespace: "ns".into(),
            deployment: "{{d}}".into(),
        };
        assert!(matches!(
            undo.resolve(&v),
            Err(RenderError::InvalidKubeIdentifier(..))
        ));
        let reload = Capability::ReloadUnit {
            unit: "{{u}}".into(),
        };
        assert_eq!(
            reload.resolve(&v),
            Err(RenderError::InvalidUnit("-x;rm".into()))
        );
        v.insert("u".to_string(), "nginx.service".to_string());
        assert_eq!(
            reload.resolve(&v).unwrap(),
            Capability::ReloadUnit {
                unit: "nginx.service".into()
            }
        );
    }

    #[test]
    fn deployment_state_is_read_only_new_actions_are_not() {
        assert!(Capability::DeploymentState {
            namespace: "ns".into(),
            deployment: "web".into()
        }
        .is_read_only());
        assert!(!Capability::ReloadUnit { unit: "a".into() }.is_read_only());
        assert!(!Capability::VacuumJournal { max_size_mb: 512 }.is_read_only());
    }

    #[test]
    fn envelope_with_kube_steps_round_trips() {
        let now = Utc::now();
        let env = CommandEnvelope {
            command_id: Uuid::now_v7(),
            agent_id: AgentId(Uuid::now_v7()),
            template_id: "k8s-pod-restart".into(),
            template_version: 1,
            risk_tier: RiskTier::Safe,
            preconditions: vec![Condition {
                check: Capability::PodState {
                    namespace: "ravn-test".into(),
                    pod_prefix: "crasher".into(),
                },
                equals: "CrashLoopBackOff".into(),
            }],
            steps: vec![Capability::DeletePod {
                namespace: "ravn-test".into(),
                pod: "crasher-abc12".into(),
            }],
            verify: Some(Verify {
                check: Capability::PodState {
                    namespace: "ravn-test".into(),
                    pod_prefix: "crasher".into(),
                },
                equals: "Running".into(),
                timeout_s: 60,
            }),
            rollback: Rollback::None,
            approval_ref: ApprovalRef::PolicyAuto,
            nonce: "kube-nonce-1".into(),
            issued_at: now,
            expires_at: now + chrono::Duration::minutes(5),
            kid: None,
            sig: None,
        };
        let json = serde_json::to_string(&env).unwrap();
        let back: CommandEnvelope = serde_json::from_str(&json).unwrap();
        assert_eq!(env, back);
        // Signing payload must be deterministic regardless of K8s fields.
        assert_eq!(env.signing_payload(), back.signing_payload());
    }
}
