//! Source-specific [`Payload`] data, one variant per detection tap (epic #1).
//!
//! Each variant carries the fields known for that tap plus a flattened `extra`
//! map, so a tap can attach additional data without a breaking change to the
//! shared schema.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::event::Source;
use crate::evidence::EvidenceItem;

/// Forward-compatibility bag for fields not (yet) modelled explicitly.
pub type Extra = BTreeMap<String, Value>;

/// Structured, source-specific event data, internally tagged by `kind`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Payload {
    Journald(JournaldPayload),
    FailedUnit(FailedUnitPayload),
    ConfigDrift(ConfigDriftPayload),
    Auth(AuthPayload),
    Update(UpdatePayload),
    KubeWorkload(KubeWorkloadPayload),
    KubeNode(KubeNodePayload),
    /// A self-observability event: the policy circuit breaker tripped (#149).
    /// Emitted by the control plane itself when an `auto` rule is downgraded to
    /// `approve` due to rate-limiting on a `(host, template)` pair.
    CircuitBreakerTrip(CircuitBreakerTripPayload),
    /// A registered agent stopped reporting, or reported again (#212). Raised
    /// by the control plane, never sent by an agent.
    AgentSilence(AgentSilencePayload),
    /// A host health check changed state (#249): disk, inodes, cert, clock or probe.
    HostCheck(HostCheckPayload),
    /// The kernel OOM killer killed a process (#249).
    OomKill(OomKillPayload),
    /// An alert from Alertmanager or the generic webhook (#232). Raised by the
    /// control plane's alert endpoints, never sent by an agent.
    Alert(AlertPayload),
}

impl Payload {
    /// The [`Source`] discriminant for this payload.
    pub fn source(&self) -> Source {
        match self {
            Payload::Journald(_) => Source::Journald,
            Payload::FailedUnit(_) => Source::FailedUnit,
            Payload::ConfigDrift(_) => Source::ConfigDrift,
            Payload::Auth(_) => Source::Auth,
            Payload::Update(_) => Source::Update,
            Payload::KubeWorkload(_) => Source::KubeWorkload,
            Payload::KubeNode(_) => Source::KubeNode,
            Payload::CircuitBreakerTrip(_) => Source::RavnInternal,
            Payload::AgentSilence(_) => Source::RavnInternal,
            Payload::HostCheck(_) => Source::HostCheck,
            Payload::OomKill(_) => Source::OomKill,
            Payload::Alert(_) => Source::Alert,
        }
    }

    /// The evidence bundle (#251); empty for payloads that carry none.
    pub fn evidence(&self) -> &[EvidenceItem] {
        match self {
            Payload::FailedUnit(p) => &p.evidence,
            Payload::KubeWorkload(p) => &p.evidence,
            _ => &[],
        }
    }
}

/// A structured entry from the systemd journal (#9).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
pub struct JournaldPayload {
    /// `_SYSTEMD_UNIT`, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// syslog priority (0–7), when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u8>,
    /// `MESSAGE` field.
    pub message: String,
    #[serde(flatten)]
    pub extra: Extra,
}

/// A systemd unit that entered a failed state, via D-Bus (#10).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
pub struct FailedUnitPayload {
    pub unit: String,
    /// systemd result string, e.g. `exit-code`, `timeout`, `oom-kill`.
    pub result: String,
    /// Recent journal lines for context.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_log: Vec<String>,
    /// Read-only checks run when the fault fired (#251).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<EvidenceItem>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// A watched config path whose contents changed (#11).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
pub struct ConfigDriftPayload {
    pub path: String,
    /// Content hash before the change, if a baseline existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_hash: Option<String>,
    /// Content hash after the change.
    pub new_hash: String,
    /// Unified diff, when the file is text and small enough to include.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// An authentication / SSH / audit event (#12).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
pub struct AuthPayload {
    /// What happened, e.g. `ssh_login`, `ssh_failed`, `sudo`, `new_session`.
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Remote address, when the event has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_addr: Option<String>,
    pub succeeded: bool,
    #[serde(flatten)]
    pub extra: Extra,
}

/// A system update / NixOS-generation change (#13).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
pub struct UpdatePayload {
    /// Update mechanism, e.g. `nixos`, `apt`, `dnf`.
    pub mechanism: String,
    /// Prior version/generation identifier, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// New version/generation identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    /// Human-readable list of changes (e.g. closure diff lines).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changes: Vec<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// A Kubernetes workload signal (#54), sourced by the controller from the
/// Events API and object status: `OOMKilled`, `CrashLoopBackOff`, `BackOff`,
/// `FailedScheduling`, `FailedMount`, `Unhealthy`, `ImagePullBackOff`,
/// evictions, and status transitions.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
pub struct KubeWorkloadPayload {
    /// Namespace of the involved object.
    pub namespace: String,
    /// Kind of the involved object, e.g. `Pod`, `Deployment`, `Job`. Named
    /// `object_kind` to avoid colliding with the `Payload` enum's `kind` tag.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub object_kind: String,
    /// Name of the involved object.
    pub name: String,
    /// Kubernetes event/condition reason, e.g. `OOMKilled`, `CrashLoopBackOff`.
    pub reason: String,
    /// Human-readable message from the event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// How many times the underlying event has fired (K8s `count`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u32>,
    /// Container the signal concerns, when narrower than the pod.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    /// Read-only checks run when the fault fired (#251).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<EvidenceItem>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// A Kubernetes node-level signal (#54), sourced by the DaemonSet node agent:
/// node conditions, kubelet errors, disk/memory pressure, node-level OOM.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
pub struct KubeNodePayload {
    /// Node the signal concerns.
    pub node: String,
    /// Node condition or reason, e.g. `MemoryPressure`, `DiskPressure`, `KubeletNotReady`.
    pub condition: String,
    /// Human-readable detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// Self-observability payload: emitted when the policy circuit breaker trips
/// (#149). Source is [`Source::RavnInternal`]; host is the affected fleet host.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
pub struct CircuitBreakerTripPayload {
    /// The fleet host that triggered the rate-limit.
    pub host: String,
    /// The remediation template that was being evaluated.
    pub template_id: String,
}

/// Self-observability payload: an agent went silent or reported again (#212).
/// Source is [`Source::RavnInternal`]; the event carries the agent's id and host.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
pub struct AgentSilencePayload {
    /// `false`: the agent went silent. `true`: it reported again.
    pub recovered: bool,
    /// The agent's last heartbeat or event when this was raised.
    pub last_seen: chrono::DateTime<chrono::Utc>,
    /// The window (seconds) without a report that counts as silent.
    pub window_secs: u64,
}

/// A host health check changed state (#249): disk, inodes, cert, clock or probe.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
pub struct HostCheckPayload {
    /// `disk`, `inodes`, `cert`, `clock` or `probe`.
    pub check: String,
    /// What was checked: a mount point, a cert file or `host:port`, `ntp`, a probe `host:port`.
    pub target: String,
    /// `false`: the check went bad (or changed how bad). `true`: it is healthy again.
    pub recovered: bool,
    /// Human-readable measurement, e.g. `93.1% used (threshold 90%)`.
    pub detail: String,
    /// The measured number when there is one: percent used, days left.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<f64>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// The kernel OOM killer killed a process (#249). From the journal's kernel transport.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
pub struct OomKillPayload {
    /// The killed process's name, as the kernel prints it (truncated to 15 bytes).
    pub process: String,
    /// The killed process's pid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// The kernel line.
    pub message: String,
    #[serde(flatten)]
    pub extra: Extra,
}

/// Whether an alert is firing or resolved (#232).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AlertStatus {
    #[default]
    Firing,
    Resolved,
}

/// An alert from Alertmanager or the generic webhook (#232).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
pub struct AlertPayload {
    /// The `alertname` label, or `alert` when there is none.
    pub alertname: String,
    pub status: AlertStatus,
    /// Alertmanager's fingerprint, or one derived from the labels.
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
    pub starts_at: chrono::DateTime<chrono::Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ends_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generator_url: Option<String>,
}

/// Deterministic severity for a Kubernetes event/condition reason (#54).
///
/// Mirrors the design's mapping so the controller and node agent (#55/#56)
/// classify consistently: hard failures escalate, transient/scheduling issues
/// warn, and status transitions are informational. Unknown reasons default to
/// [`Severity::Warning`] — visible but not alarming.
pub fn kube_severity_for_reason(reason: &str) -> crate::event::Severity {
    use crate::event::Severity::*;
    match reason {
        "OOMKilled" | "Evicted" | "NodeNotReady" | "SystemOOM" => Critical,
        "CrashLoopBackOff"
        | "BackOff"
        | "FailedMount"
        | "FailedCreatePodSandBox"
        | "ProgressDeadlineExceeded" => Error,
        "Unhealthy" | "MemoryPressure" | "DiskPressure" | "PIDPressure" => Error,
        "FailedScheduling" | "ImagePullBackOff" | "ErrImagePull" | "ProbeWarning" => Warning,
        "Created" | "Started" | "Pulled" | "Scheduled" | "SuccessfulCreate" => Info,
        _ => Warning,
    }
}
