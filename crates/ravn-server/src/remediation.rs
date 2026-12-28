//! Remediation orchestrator — the Prepare and approval half of the PARR loop (#115).
//!
//! On a detection event the control plane matches a curated [`Template`],
//! resolves its parameters, and records a [`RemediationProposal`]. A human
//! approves (P1 is manual-approval-only; the policy engine is #116), at which
//! point the proposal is turned into a fully-resolved, **signed**
//! [`CommandEnvelope`] and enqueued for the agent to pull. The agent's reported
//! [`ActionResult`] closes the record.
//!
//! The LLM is not involved here: matching is deterministic and the rationale is
//! templated. Records, queued commands, pending-fault claims and the append-only
//! transition history live in Postgres (#143, #169); see [`RemediationStore`].
//!
//! # Condition path validation (#151)
//!
//! Template `match.conditions` and `parameters[*].from` are dotted paths into a
//! serialized [`Event`]. Both are validated at load time against the set of paths
//! that the typed accessor [`event_field`] recognises. An unknown path causes
//! [`TemplateRegistry::load_dir`] to return an error, aborting server startup
//! with a clear message instead of silently never matching.

use std::collections::BTreeMap;
use std::path::Path;

use chrono::{Duration, Utc};
use ravn_core::{
    is_valid_k8s_label, ActionResult, ApprovalRef, CommandEnvelope, Event, Matcher, Payload,
    RemediationProposal, RemediationRecord, RiskTier, Template,
};
use sqlx::PgPool;
use uuid::Uuid;

use crate::command::CommandSigner;
use crate::db::{self, Decided, ResultOutcome, Transition};
use crate::notify::{Kind, Notification};
use crate::policy::{BlastLimits, Hold, PolicyDecision, Target};
use crate::silence::Subject;

// ---------------------------------------------------------------------------
// Typed field accessor (#151)
// ---------------------------------------------------------------------------

/// The label an alert carries to opt in to remediation (#232).
pub const ALERT_OPT_IN_LABEL: &str = "ravn_remediate";

/// An alert may start a template only when it opted in and maps to one agent (#232).
pub fn alert_opted_in(event: &Event) -> bool {
    matches!(&event.payload, Payload::Alert(p)
        if p.labels.get(ALERT_OPT_IN_LABEL).map(String::as_str) == Some("true"))
        && !event.agent_id.0.is_nil()
}

/// Walk a dotted path (e.g. `payload.unit`) through an [`Event`] and return
/// the string value at that leaf, without serialising the whole event to JSON.
///
/// Returns `None` when:
/// - the path is structurally valid but the field is absent for this payload
///   variant (e.g. `payload.unit` on a `ConfigDrift` event), or
/// - the path is not a recognised event field.
///
/// Use [`validate_event_path`] at load time to distinguish the two cases.
pub fn event_field<'e>(event: &'e Event, path: &str) -> Option<&'e str> {
    match path {
        "host" => Some(event.host.as_str()),
        "title" => Some(event.title.as_str()),
        "severity" => Some(severity_str(event.severity)),
        // payload.*
        "payload.kind" => Some(payload_kind_str(&event.payload)),
        "payload.unit" => match &event.payload {
            Payload::FailedUnit(p) => Some(p.unit.as_str()),
            Payload::Journald(p) => p.unit.as_deref(),
            _ => None,
        },
        "payload.result" => match &event.payload {
            Payload::FailedUnit(p) => Some(p.result.as_str()),
            _ => None,
        },
        "payload.message" => match &event.payload {
            Payload::Journald(p) => Some(p.message.as_str()),
            Payload::KubeWorkload(p) => p.message.as_deref(),
            Payload::KubeNode(p) => p.message.as_deref(),
            _ => None,
        },
        "payload.path" => match &event.payload {
            Payload::ConfigDrift(p) => Some(p.path.as_str()),
            _ => None,
        },
        "payload.new_hash" => match &event.payload {
            Payload::ConfigDrift(p) => Some(p.new_hash.as_str()),
            _ => None,
        },
        "payload.old_hash" => match &event.payload {
            Payload::ConfigDrift(p) => p.old_hash.as_deref(),
            _ => None,
        },
        "payload.diff" => match &event.payload {
            Payload::ConfigDrift(p) => p.diff.as_deref(),
            _ => None,
        },
        "payload.action" => match &event.payload {
            Payload::Auth(p) => Some(p.action.as_str()),
            _ => None,
        },
        "payload.user" => match &event.payload {
            Payload::Auth(p) => p.user.as_deref(),
            _ => None,
        },
        "payload.remote_addr" => match &event.payload {
            Payload::Auth(p) => p.remote_addr.as_deref(),
            _ => None,
        },
        "payload.mechanism" => match &event.payload {
            Payload::Update(p) => Some(p.mechanism.as_str()),
            _ => None,
        },
        "payload.from" => match &event.payload {
            Payload::Update(p) => p.from.as_deref(),
            _ => None,
        },
        "payload.to" => match &event.payload {
            Payload::Update(p) => p.to.as_deref(),
            _ => None,
        },
        "payload.namespace" => match &event.payload {
            Payload::KubeWorkload(p) => Some(p.namespace.as_str()),
            _ => None,
        },
        "payload.name" => match &event.payload {
            Payload::KubeWorkload(p) => Some(p.name.as_str()),
            _ => None,
        },
        "payload.object_kind" => match &event.payload {
            Payload::KubeWorkload(p) => Some(p.object_kind.as_str()),
            _ => None,
        },
        "payload.reason" => match &event.payload {
            Payload::KubeWorkload(p) => Some(p.reason.as_str()),
            _ => None,
        },
        "payload.container" => match &event.payload {
            Payload::KubeWorkload(p) => p.container.as_deref(),
            _ => None,
        },
        "payload.node" => match &event.payload {
            Payload::KubeNode(p) => Some(p.node.as_str()),
            _ => None,
        },
        "payload.condition" => match &event.payload {
            Payload::KubeNode(p) => Some(p.condition.as_str()),
            _ => None,
        },
        "payload.check" | "payload.target" | "payload.detail" | "payload.recovered" => {
            let Payload::HostCheck(p) = &event.payload else {
                return None;
            };
            Some(match path {
                "payload.check" => &p.check,
                "payload.target" => &p.target,
                "payload.detail" => &p.detail,
                _ if p.recovered => "true",
                _ => "false",
            })
        }
        _ if path.starts_with("payload.labels.") => match &event.payload {
            Payload::Alert(p) => p
                .labels
                .get(&path["payload.labels.".len()..])
                .map(String::as_str),
            _ => None,
        },
        _ => None,
    }
}

fn is_numeric_path(path: &str) -> bool {
    path == "payload.value"
}

fn event_number(event: &Event, path: &str) -> Option<f64> {
    match &event.payload {
        Payload::HostCheck(p) if is_numeric_path(path) => p.value,
        _ => None,
    }
}

const TEXT_PATHS: &[&str] = &[
    "host",
    "title",
    "severity",
    "payload.kind",
    "payload.unit",
    "payload.result",
    "payload.message",
    "payload.path",
    "payload.new_hash",
    "payload.old_hash",
    "payload.diff",
    "payload.action",
    "payload.user",
    "payload.remote_addr",
    "payload.mechanism",
    "payload.from",
    "payload.to",
    "payload.namespace",
    "payload.name",
    "payload.object_kind",
    "payload.reason",
    "payload.container",
    "payload.node",
    "payload.condition",
    "payload.check",
    "payload.target",
    "payload.detail",
    "payload.recovered",
];

/// Recognised text fields, including dynamic alert labels.
pub fn validate_event_path(path: &str) -> bool {
    TEXT_PATHS.contains(&path)
        || path
            .strip_prefix("payload.labels.")
            .is_some_and(is_label_name)
}

/// Prometheus' label name syntax, `[A-Za-z_][A-Za-z0-9_]*` (#232).
fn is_label_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub(crate) fn severity_str(s: ravn_core::Severity) -> &'static str {
    use ravn_core::Severity::*;
    match s {
        Info => "info",
        Notice => "notice",
        Warning => "warning",
        Error => "error",
        Critical => "critical",
    }
}

fn payload_kind_str(p: &Payload) -> &'static str {
    match p {
        Payload::Journald(_) => "journald",
        Payload::FailedUnit(_) => "failed_unit",
        Payload::ConfigDrift(_) => "config_drift",
        Payload::Auth(_) => "auth",
        Payload::Update(_) => "update",
        Payload::KubeWorkload(_) => "kube_workload",
        Payload::KubeNode(_) => "kube_node",
        // Self-observability event (#149) — never produced by an agent, so it
        // never reaches template matching, but the kind string is defined for
        // completeness.
        Payload::CircuitBreakerTrip(_) => "circuit_breaker_trip",
        Payload::AgentSilence(_) => "agent_silence",
        Payload::HostCheck(_) => "host_check",
        Payload::OomKill(_) => "oom_kill",
        Payload::Alert(_) => "alert",
    }
}

// ---------------------------------------------------------------------------
// Template registry
// ---------------------------------------------------------------------------

/// Curated templates loaded from a directory at startup.
#[derive(Default)]
pub struct TemplateRegistry {
    templates: Vec<Template>,
}

impl TemplateRegistry {
    /// Load and validate every `*.toml` template under `dir`. A missing
    /// directory yields an empty registry (remediation simply produces no
    /// proposals).
    ///
    /// # Startup validation (#151)
    ///
    /// Beyond the structural [`Template::validate`] already performed, this
    /// method additionally verifies that:
    ///
    /// - every `match.conditions` key is a recognised dotted [`Event`] path
    /// - every `parameters[*].from` value is a recognised dotted [`Event`] path
    ///
    /// An unrecognised path returns an `Err`, aborting server startup with a
    /// clear message rather than letting the template silently never match.
    ///
    /// # Signatures (#244)
    ///
    /// With `keys` set, each `<name>.toml` needs a `<name>.toml.sig` that a
    /// trusted key made over the exact bytes parsed; one bad file aborts the load.
    pub fn load_dir(dir: &Path, keys: Option<&ravn_crypto::Keyring>) -> anyhow::Result<Self> {
        Self::load_dir_with_mode(dir, keys, false)
    }

    pub(crate) fn load_dir_with_mode(
        dir: &Path,
        keys: Option<&ravn_crypto::Keyring>,
        strict: bool,
    ) -> anyhow::Result<Self> {
        let mut templates = Vec::new();
        let entries = match std::fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) if !strict && e.kind() == std::io::ErrorKind::NotFound => {
                tracing::info!(dir = %dir.display(), "no templates directory; remediation proposals disabled");
                return Ok(Self::default());
            }
            Err(e) => return Err(e.into()),
        };
        let mut paths = Vec::new();
        for entry in entries {
            let path = entry?.path();
            if path.extension().is_some_and(|e| e == "toml") {
                paths.push(path);
            }
        }
        paths.sort();
        for path in paths {
            let text = crate::command::verified_text(
                &path,
                std::fs::read(&path)?,
                ravn_crypto::TEMPLATE_SIG_DOMAIN,
                keys,
            )?;
            let mut template: Template = crate::rules::parse_file("template", &path, &text)?;
            if let Some(raw) = template.runbook_url.as_deref() {
                let url = reqwest::Url::parse(raw)?;
                let authority = raw
                    .split_once("://")
                    .filter(|(scheme, _)| scheme.eq_ignore_ascii_case(url.scheme()))
                    .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or_default());
                anyhow::ensure!(
                    raw == raw.trim()
                        && !raw.chars().any(char::is_control)
                        && !raw.contains('\\')
                        && matches!(url.scheme(), "http" | "https")
                        && url.has_host()
                        && authority.is_some_and(|a| !a.is_empty() && !a.contains('@')),
                    "invalid runbook_url for template {}",
                    template.id
                );
                template.runbook_url = Some(url.to_string());
            }
            template
                .validate()
                .map_err(|e| anyhow::anyhow!("invalid template {}: {e}", path.display()))?;
            // (#151) Validate condition paths against the event schema.
            validate_template_paths(&template)
                .map_err(|e| anyhow::anyhow!("invalid template {}: {e}", path.display()))?;
            templates.push(template);
        }
        tracing::info!(count = templates.len(), dir = %dir.display(), "loaded remediation templates");
        Ok(Self { templates })
    }

    /// The first template whose `match.source` equals the event's source AND
    /// whose `match.conditions` all hold against the event.
    ///
    /// Logs at `debug` level when a template's source matches but one of its
    /// conditions does not, naming the failing path and the expected value —
    /// this makes near-miss failures observable without adding noise to the
    /// normal ingestion path (#151).
    pub fn match_event(&self, event: &Event) -> Option<&Template> {
        let source = event.source();
        // Control-plane events report on Ravn itself; they are never a fault to remediate (#212).
        if source == ravn_core::Source::RavnInternal {
            return None;
        }
        // An alert starts a template only on opt-in (#232).
        if source == ravn_core::Source::Alert && !alert_opted_in(event) {
            return None;
        }
        for template in &self.templates {
            if template.match_.source != source {
                continue;
            }
            // Check every condition in the template.
            let mut all_match = true;
            for (path, expected) in &template.match_.conditions {
                let actual = event_field(event, path.as_str());
                let matched = match expected {
                    Matcher::Equals(s) => actual == Some(s.as_str()),
                    Matcher::Op(op) => {
                        if let Some(list) = &op.one_of {
                            actual.is_some_and(|s| list.iter().any(|v| v == s))
                        } else if let Some(pattern) = &op.glob {
                            actual.is_some_and(|s| crate::policy::glob_match(pattern, s))
                        } else {
                            event_number(event, path).is_some_and(|v| {
                                !v.is_nan()
                                    && op.gte.is_none_or(|lo| v >= lo)
                                    && op.lte.is_none_or(|hi| v <= hi)
                            })
                        }
                    }
                };
                if !matched {
                    tracing::debug!(
                        template = %template.id,
                        condition_path = %path,
                        ?expected,
                        actual = ?actual,
                        event_id = %event.id,
                        host = %event.host,
                        "event matched template source but failed condition"
                    );
                    all_match = false;
                    break;
                }
            }
            if all_match {
                return Some(template);
            }
        }
        None
    }

    pub fn iter(&self) -> std::slice::Iter<'_, Template> {
        self.templates.iter()
    }

    /// Look a template up by id.
    pub fn get(&self, id: &str) -> Option<&Template> {
        self.templates.iter().find(|t| t.id == id)
    }
}

/// Parameter names that carry Kubernetes identifiers and must conform to RFC 1123
/// DNS-label rules. Any template parameter whose name appears in this set will
/// be validated before the proposal is built — a hostile or malformed value
/// from a Kubernetes event is rejected here, before it can reach the K8s API.
const K8S_ID_PARAM_NAMES: &[&str] = &["namespace", "pod", "deployment", "name"];

/// Validate that every dotted path referenced in a template's conditions and
/// parameters is recognised by [`validate_event_path`]. Returns an error
/// naming the first bad path.
fn validate_template_paths(template: &Template) -> anyhow::Result<()> {
    for (path, matcher) in &template.match_.conditions {
        let numeric = matches!(matcher, Matcher::Op(op) if op.gte.is_some() || op.lte.is_some());
        if !is_numeric_path(path) && !validate_event_path(path) {
            anyhow::bail!("template '{}': condition path '{}' is not a recognised event field; valid paths: {}, payload.labels.<name>, payload.value", template.id, path, TEXT_PATHS.join(", "));
        }
        if numeric != is_numeric_path(path) {
            anyhow::bail!("template '{}': condition '{}': numeric bounds require payload.value and payload.value requires numeric bounds", template.id, path);
        }
    }
    for (param_name, spec) in &template.parameters {
        if is_numeric_path(&spec.from) {
            anyhow::bail!("template '{}': parameter '{param_name}': numeric path '{}' cannot be used as a string parameter", template.id, spec.from);
        }
        if !validate_event_path(&spec.from) {
            anyhow::bail!("template '{}': parameter '{param_name}' has unrecognised from-path '{}'; valid paths: {}, payload.labels.<name>", template.id, spec.from, TEXT_PATHS.join(", "));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Parameter resolution
// ---------------------------------------------------------------------------

/// Resolve a template's declared parameters against an event using the typed
/// [`event_field`] accessor (#151) — no JSON roundtrip. Parameter values whose
/// names are listed in [`K8S_ID_PARAM_NAMES`] are additionally validated against
/// RFC 1123 DNS-label rules (#145) before being accepted, guarding the K8s API
/// surface against injection-shaped values.
pub fn resolve_params(
    template: &Template,
    event: &Event,
) -> anyhow::Result<BTreeMap<String, String>> {
    let mut params = BTreeMap::new();
    for (name, spec) in &template.parameters {
        let value = event_field(event, spec.from.as_str()).ok_or_else(|| {
            anyhow::anyhow!("parameter {name}: no string value at '{}'", spec.from)
        })?;

        // Validate Kubernetes identifiers before they can reach any API call (#145).
        if K8S_ID_PARAM_NAMES.contains(&name.as_str()) && !is_valid_k8s_label(value) {
            anyhow::bail!(
                "parameter {name}: value {value:?} is not a valid Kubernetes identifier \
                 (RFC 1123 DNS label: 1–63 lowercase alphanumeric or '-' chars, \
                 must start and end with alphanumeric)"
            );
        }

        params.insert(name.clone(), value.to_string());
    }
    Ok(params)
}

/// Build a pending proposal from a matched template and event.
pub fn build_proposal(
    template: &Template,
    event: &Event,
    params: BTreeMap<String, String>,
) -> RemediationProposal {
    let detail = params.values().cloned().collect::<Vec<_>>().join(", ");
    let rationale = format!(
        "{} on {} matched template \"{}\" ({}). Proposed: {} [{}].",
        event.title,
        event.host,
        template.title,
        template.id,
        template.title,
        if detail.is_empty() {
            "no parameters".into()
        } else {
            detail
        },
    );
    RemediationProposal {
        id: Uuid::now_v7(),
        event_id: event.id,
        agent_id: event.agent_id,
        host: event.host.clone(),
        template_id: template.id.clone(),
        template_version: template.version,
        runbook_url: template.runbook_url.clone(),
        policy_decision: None,
        risk_tier: template.risk_tier,
        params,
        rationale,
        created_at: Utc::now(),
    }
}

/// Turn an approved proposal into a fully-resolved, signed command for the agent.
pub fn build_command(
    proposal: &RemediationProposal,
    template: &Template,
    signer: &CommandSigner,
    approval: ApprovalRef,
    ttl_secs: i64,
) -> anyhow::Result<CommandEnvelope> {
    let StepPreview {
        preconditions,
        steps,
        verify,
        rollback,
    } = preview_steps(template, &proposal.params)?;
    let now = Utc::now();
    let mut env = CommandEnvelope {
        command_id: Uuid::now_v7(),
        agent_id: proposal.agent_id,
        template_id: template.id.clone(),
        template_version: template.version,
        risk_tier: template.risk_tier,
        preconditions,
        steps,
        verify,
        rollback,
        approval_ref: approval,
        nonce: Uuid::now_v7().to_string(),
        issued_at: now,
        expires_at: now + Duration::seconds(ttl_secs.max(1)),
        kid: None, // stamped by `signer.sign` with the active key's id (#150)
        sig: None,
    };
    signer.sign(&mut env);
    Ok(env)
}

/// The resolved actions of a proposal, exactly as [`build_command`] would put
/// them in the signed envelope — shown before approval and by the dry-run CLI.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct StepPreview {
    pub preconditions: Vec<ravn_core::Condition>,
    pub steps: Vec<ravn_core::Capability>,
    pub verify: Option<ravn_core::Verify>,
    pub rollback: ravn_core::Rollback,
}

/// Resolve a template's actions against `params` for both preview and signing.
pub fn preview_steps(
    template: &Template,
    params: &BTreeMap<String, String>,
) -> anyhow::Result<StepPreview> {
    let steps = template
        .steps
        .iter()
        .map(|c| c.resolve(params))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("resolving steps: {e}"))?;
    let preconditions = template
        .preconditions
        .iter()
        .map(|c| {
            Ok(ravn_core::Condition {
                check: c.check.resolve(params)?,
                equals: c.equals.clone(),
            })
        })
        .collect::<Result<Vec<_>, ravn_core::RenderError>>()
        .map_err(|e| anyhow::anyhow!("resolving preconditions: {e}"))?;
    let verify = match &template.verify {
        Some(v) => Some(ravn_core::Verify {
            check: v
                .check
                .resolve(params)
                .map_err(|e| anyhow::anyhow!("resolving verify: {e}"))?,
            equals: v.equals.clone(),
            timeout_s: v.timeout_s,
        }),
        None => None,
    };
    let rollback = template.rollback.resolve(params)?;
    rollback.validate(template.risk_tier, &preconditions, &steps, verify.as_ref())?;
    Ok(StepPreview {
        preconditions,
        steps,
        verify,
        rollback,
    })
}

/// Compare the current template with every instruction that authorized this historical execution.
pub fn promotion_template_matches(template: &Template, row: &db::PromotionEvidence) -> bool {
    use ravn_core::{Capability, Source};
    use serde::Deserialize;

    if template.id != row.template_id
        || i64::from(template.version) != row.template_version
        || template.risk_tier != RiskTier::Safe
        || row.tier != "safe"
        || db::enum_str(&template.match_.source) != row.source
        || (template.match_.source == Source::KubeWorkload) != row.namespace.is_some()
        || template.validate().is_err()
    {
        return false;
    }
    let Ok(env) = CommandEnvelope::deserialize(&row.envelope) else {
        return false;
    };
    let Ok(params) = BTreeMap::<String, String>::deserialize(&row.params) else {
        return false;
    };
    if env.template_id != template.id
        || env.template_version != template.version
        || env.risk_tier != template.risk_tier
        || env.command_id != row.command_id
        || env.verify.is_none()
        || params.keys().ne(template.parameters.keys())
    {
        return false;
    }
    let Ok(preview) = preview_steps(template, &params) else {
        return false;
    };
    preview.steps == env.steps
        && preview.preconditions == env.preconditions
        && preview.verify == env.verify
        && preview.rollback == env.rollback
        && !preview.steps.iter().any(|step| {
            matches!(
                step,
                Capability::NixRollback | Capability::RolloutUndo { .. }
            )
        })
        && preview
            .steps
            .iter()
            .chain(preview.preconditions.iter().map(|c| &c.check))
            .chain(preview.verify.iter().map(|v| &v.check))
            .all(|cap| cap.min_risk_tier() == RiskTier::Safe)
}

// ── Dedup key ────────────────────────────────────────────────────────────────

/// Dedup identity of a pending proposal: `template_id|agent_id|params JSON`
/// (`params` is a `BTreeMap`, so its JSON is stable). Migration 0007 backfills
/// `pending_faults.dedup_key` with this exact encoding.
#[derive(Debug, PartialEq, Eq)]
struct DedupKey(String);

impl DedupKey {
    fn from_proposal(p: &RemediationProposal) -> Self {
        let params_json = serde_json::to_string(&p.params).unwrap_or_default();
        Self(format!("{}|{}|{params_json}", p.template_id, p.agent_id.0))
    }
}

// ── RemediationStore ─────────────────────────────────────────────────────────

/// Postgres-backed audit store for remediation lifecycle (#143).
///
/// The source of truth is Postgres, including which faults already await a
/// decision (`pending_faults`), so replicas agree and a failed transaction
/// leaves nothing stale behind (#169). Every write is one transaction that also
/// appends to `remediation_transitions`.
pub struct RemediationStore {
    pool: PgPool,
    proposal_ttl_secs: i64,
    soak_secs: i64,
    /// Least tier needing two different approvers (#245); `None`: one.
    second_approver: Option<RiskTier>,
}

/// Default of `RAVN_PROPOSAL_TTL_SECS`: one hour.
pub const DEFAULT_PROPOSAL_TTL_SECS: i64 = 3600;

/// Default of `RAVN_REMEDIATION_SOAK_SECS`: fifteen minutes (#234).
pub const DEFAULT_SOAK_SECS: i64 = 900;

impl RemediationStore {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            proposal_ttl_secs: DEFAULT_PROPOSAL_TTL_SECS,
            soak_secs: DEFAULT_SOAK_SECS,
            second_approver: None,
        }
    }

    /// Least tier whose approval needs a second, different approver (#245).
    pub fn with_second_approver(mut self, tier: Option<RiskTier>) -> Self {
        self.second_approver = tier;
        self
    }

    /// How long after a success the same fault counts as a recurrence (#234).
    pub fn with_soak_secs(mut self, secs: i64) -> Self {
        self.soak_secs = secs;
        self
    }

    /// How long a proposal may wait for a decision (#208).
    pub fn with_proposal_ttl(mut self, secs: i64) -> Self {
        self.proposal_ttl_secs = secs;
        self
    }

    /// Insert a new pending proposal. Returns the proposal id if inserted, or
    /// `None` if an identical pending proposal already exists (dedup).
    pub async fn insert(
        &self,
        proposal: RemediationProposal,
        fault_signature: String,
    ) -> Option<Uuid> {
        let key = DedupKey::from_proposal(&proposal);
        let id = proposal.id;
        match db::insert_remediation(&self.pool, &proposal, &key.0, &fault_signature).await {
            Ok(inserted) => inserted.then(|| {
                tracing::debug!(proposal = %id, "remediation inserted into Postgres");
                id
            }),
            Err(e) => {
                tracing::warn!(error = %e, proposal = %id, "failed to insert remediation into Postgres");
                None
            }
        }
    }

    /// Insert a policy-auto-approved record and queue its command, unless a
    /// blast-radius limit holds it for a human (#229).
    pub async fn insert_auto_approved(
        &self,
        proposal: RemediationProposal,
        envelope: &CommandEnvelope,
        fault_signature: String,
        limits: &BlastLimits,
        subject: &Subject<'_>,
    ) -> AutoOutcome {
        let key = DedupKey::from_proposal(&proposal);
        let id = proposal.id;
        match db::insert_auto_approved_remediation(
            &self.pool,
            &proposal,
            &key.0,
            envelope,
            &fault_signature,
            limits,
            subject,
        )
        .await
        {
            Ok(db::AutoApproval::Queued) => AutoOutcome::Queued(id),
            Ok(db::AutoApproval::Skipped) => AutoOutcome::Skipped,
            Ok(db::AutoApproval::Held(h)) => AutoOutcome::Held(h),
            Err(e) => {
                tracing::warn!(error = %e, proposal = %id, "failed to insert auto-approved remediation");
                AutoOutcome::Failed
            }
        }
    }

    /// One page of records, newest first (reads from Postgres).
    pub async fn list(
        &self,
        limit: i64,
        before: Option<Uuid>,
        pending: bool,
    ) -> anyhow::Result<Vec<RemediationRecord>> {
        db::list_remediation_records(&self.pool, limit, before, pending).await
    }

    /// The proposal of a record, decided or not.
    pub async fn proposal(&self, id: Uuid) -> anyhow::Result<Option<RemediationProposal>> {
        db::remediation_proposal(&self.pool, id).await
    }

    /// Record approval and queue the signed command, atomically.
    pub async fn approve(&self, id: Uuid, envelope: &CommandEnvelope) -> anyhow::Result<Decided> {
        db::approve_remediation(
            &self.pool,
            id,
            envelope,
            self.proposal_ttl_secs,
            self.second_approver,
        )
        .await
    }

    /// Record a rejection of a pending proposal.
    pub async fn reject(
        &self,
        id: Uuid,
        actor: &str,
        reason: Option<String>,
    ) -> anyhow::Result<Decided> {
        db::reject_remediation(&self.pool, id, actor, reason).await
    }

    /// Expire every pending proposal older than the limit. Returns how many.
    pub async fn expire_stale(&self) -> anyhow::Result<u64> {
        let mut conn = self.pool.acquire().await?;
        db::expire_proposals(&mut conn, self.proposal_ttl_secs, None).await
    }

    /// Why the proposal can no longer be decided, or `None` while it is
    /// pending; one past the limit is marked first.
    pub async fn closed(&self, id: Uuid) -> anyhow::Result<Option<Decided>> {
        db::proposal_closed(&self.pool, id, self.proposal_ttl_secs).await
    }

    /// Close the command only if it was issued to this agent.
    pub async fn record_result(
        &self,
        agent_id: Uuid,
        actor: &str,
        result: &ActionResult,
    ) -> anyhow::Result<ResultOutcome> {
        db::record_remediation_result(&self.pool, agent_id, actor, result, self.soak_secs).await
    }

    /// Mark a soaking fix of this event's fault on its host as `recurred` when
    /// the event occurred inside the soak window (#234). `None` on an error,
    /// which is logged.
    pub async fn mark_recurrence(&self, event: &Event, signature: &str) -> Option<u64> {
        db::mark_recurrence(
            &self.pool,
            &event.host,
            signature,
            event.id,
            event.occurred_at,
        )
        .await
        .inspect_err(|e| {
            tracing::warn!(error = %e, event = %event.id, "failed to check for a recurrence");
        })
        .ok()
    }

    /// The append-only history of one remediation.
    pub async fn transitions(&self, id: Uuid) -> anyhow::Result<Vec<Transition>> {
        db::list_transitions(&self.pool, id).await
    }
}

/// What became of a policy `auto` decision (#229).
#[derive(Debug, PartialEq, Eq)]
pub enum AutoOutcome {
    /// Recorded as approved and its command queued.
    Queued(Uuid),
    /// Nothing new was written (dedup, or a stale control snapshot).
    Skipped,
    /// A blast-radius limit held it as a pending proposal.
    Held(Hold),
    /// The limits could not be read: nothing was queued (fail closed).
    Failed,
}

// ── prepare ──────────────────────────────────────────────────────────────────

/// Prepare hook, called best-effort after a message is persisted (#115). Matches
/// a template and resolves parameters, then asks the policy engine (#116) what
/// to do: `auto` signs + enqueues the command immediately and records it as
/// approved-by-[`ApprovalRef::PolicyAuto`]; `approve` records a pending proposal
/// for a human (the default); `forbid` produces nothing. Never errors the
/// ingestion path. The policy sees the template id, the agent's labels and the
/// K8s namespace (#230).
///
/// The work runs in a spawned task, so ingestion is not delayed by its DB I/O.
/// At most [`PREPARE_CONCURRENCY`](crate::state::PREPARE_CONCURRENCY) tasks run
/// at once (#193): with every slot taken this waits for one before spawning.
///
/// Knowledge base (#118): on a *matched* fault the proposal's rationale is biased
/// with a deterministic recall note ("last N× this fired, template X succeeded");
/// on an *unmatched* fault a `gap` entry is written so operators can see which
/// faults still need a template.
///
/// **#149:** metrics are emitted for every policy decision and every closed
/// action result; a self-observability Ravn event is published when the circuit
/// breaker trips so the portal shows the alert.
pub async fn prepare(state: &crate::state::AppState, message: &ravn_core::Message) {
    let permit = state
        .prepare_slots
        .clone()
        .acquire_owned()
        .await
        .expect("prepare slots are never closed");
    let event = message.event.clone();
    let state = state.clone();
    tokio::spawn(async move {
        let _permit = permit;
        prepare_inner(&state, &event).await;
    });
}

async fn prepare_inner(state: &crate::state::AppState, event: &Event) {
    let rules = state.rules.snapshot();
    let signature = crate::knowledge::fault_signature(event);
    let Some(template) = rules.templates.match_event(event) else {
        // No template for this fault — record a gap so the catalog can grow.
        state.knowledge.record_gap(event);
        if state.ticket_routes().is_some()
            && crate::tickets::accelerate(&state.pool, event.id, "miss")
                .await
                .is_err()
        {
            tracing::warn!(event_id=%event.id,"could not advance incident ticket");
        }
        return;
    };
    let params = match resolve_params(template, event) {
        Ok(p) => p,
        Err(e) => {
            tracing::debug!(%e, template = %template.id, "could not resolve template parameters");
            return;
        }
    };
    // A soaking fix of this fault on this host did not hold (#234).
    let marked = state.remediations.mark_recurrence(event, &signature).await;
    if marked.is_some_and(|n| n > 0) {
        tracing::info!(host = %event.host, signature = %signature, "remediated fault recurred inside its soak window");
        state.knowledge.record_recurrence(&signature);
    }
    let template_id = template.id.clone();
    let mut proposal = build_proposal(template, event, params);
    // Deterministic recall: surface past resolutions of this exact fault (#118).
    if let Some(note) = state.knowledge.recall(&signature) {
        proposal.rationale = format!("{} {}", proposal.rationale, note);
    }
    // Advice only (#253): no decision below reads the changes; a read error skips the line.
    if let Ok(Some(changes)) = db::recent_changes_of(&state.pool, event.id, event.occurred_at).await
    {
        if let Some(latest) = changes.first() {
            let summary: String = (latest.summary.chars().take(120))
                .map(|ch| if ch.is_control() { ' ' } else { ch })
                .collect();
            proposal.rationale = format!(
                "{} Recent changes before this fault: {}; latest: {} {} at {} UTC.",
                proposal.rationale,
                changes.len(),
                latest.kind,
                summary,
                latest.at.format("%H:%M")
            );
        }
    }

    // Read fresh for each fault (#233, D6); an error holds `auto` below.
    let silences = db::active_silences(&state.pool).await;
    let silences_use_labels = silences
        .as_ref()
        .is_ok_and(|s| crate::silence::any_uses_labels(s));
    let labels = if rules.policy.uses_labels() || silences_use_labels {
        match db::agent_labels(&state.pool, event.agent_id.0).await {
            Ok(labels) => labels,
            Err(e) => {
                // Fail closed (#230): without labels a label-scoped rule could fall through to a broader `auto`.
                tracing::warn!(%e, template = %template_id, host = %event.host, "agent labels unreadable; remediation dropped");
                return;
            }
        }
    } else {
        BTreeMap::new()
    };
    let target = Target {
        host: &event.host,
        template_id: &template_id,
        namespace: event_field(event, "payload.namespace"),
        labels: &labels,
    };
    let source = db::enum_str(&event.source());
    let subject = Subject {
        host: &event.host,
        source: &source,
        template: Some(&template_id),
        namespace: target.namespace,
        labels: &labels,
    };
    let held = silences.map(|s| crate::silence::first_match(&s, &subject));
    let raw = state
        .policy
        .evaluate(&rules.policy, &target, template.risk_tier);
    proposal.policy_decision = match raw {
        PolicyDecision::Auto => Some("auto".into()),
        PolicyDecision::Approve => Some("approve".into()),
        PolicyDecision::Forbid => None,
    };
    let decision = hold_for_silence(raw, &held);
    // Some(id): a silence matched, so this remediation sends no notification.
    let silenced = held.as_ref().ok().copied().flatten();
    if let (PolicyDecision::Auto, Some(id)) = (raw, silenced) {
        proposal.rationale = format!("{} auto-execution held by silence {id}", proposal.rationale);
    }

    // An unmarked recurrence must not auto-run: fail closed, as for the limits (#234).
    let decision = if marked.is_none() && decision == PolicyDecision::Auto {
        state.metrics.circuit_breaker_overflow.inc();
        PolicyDecision::Approve
    } else {
        decision
    };
    match decision {
        PolicyDecision::Forbid => {
            tracing::info!(template = %template_id, host = %event.host, "remediation forbidden by policy");
            state.metrics.record_remediation_proposed("forbid");
        }
        PolicyDecision::Approve => {
            state.metrics.record_remediation_proposed("approve");
            if let Some(id) = state.remediations.insert(proposal, signature).await {
                tracing::info!(proposal = %id, template = %template_id, host = %event.host, "remediation proposed (awaiting approval)");
                if silenced.is_some() {
                    state.silenced();
                } else {
                    state.notify(|| {
                        Notification::remediation(Kind::Proposal, event, id, &template_id)
                    });
                }
            }
        }
        PolicyDecision::Auto => {
            if let Some(id) = auto_execute(
                state,
                template,
                proposal,
                &template_id,
                &event.host,
                signature,
                &subject,
            )
            .await
            {
                state.notify(|| Notification::remediation(Kind::Auto, event, id, &template_id));
            }
        }
    }
}

/// A silence holds a policy `auto` for a human (#233, D5); so do silences
/// that cannot be read (fail closed, D7). Every other decision passes.
fn hold_for_silence(
    decision: PolicyDecision,
    held: &anyhow::Result<Option<Uuid>>,
) -> PolicyDecision {
    match (decision, held) {
        (PolicyDecision::Auto, Ok(Some(_))) => PolicyDecision::Approve,
        (PolicyDecision::Auto, Err(e)) => {
            tracing::warn!(%e, "silences unreadable; auto held for approval");
            PolicyDecision::Approve
        }
        (d, _) => d,
    }
}

/// Emit a synthetic Ravn event that records a circuit-breaker trip as a
/// first-class fleet event (#149). Self-observability: Ravn alerts on itself.
/// Best-effort — never panics or blocks the ingestion path.
pub(crate) fn emit_breaker_trip_event(
    state: &crate::state::AppState,
    host: &str,
    template_id: &str,
    label: &str,
) {
    use ravn_core::{AgentId, Event, Payload, Severity};
    use uuid::Uuid;

    // A zero agent-id marks this as a synthetic control-plane event.
    let agent_id = AgentId(Uuid::nil());
    let now = Utc::now();
    let event = Event {
        id: Uuid::now_v7(),
        occurred_at: now,
        observed_at: now,
        agent_id,
        host: host.to_string(),
        severity: Severity::Warning,
        title: format!("{label}: auto→approve for template {template_id} on {host}"),
        category_hints: vec!["ravn:self".to_string(), "circuit-breaker".to_string()],
        payload: Payload::CircuitBreakerTrip(ravn_core::CircuitBreakerTripPayload {
            host: host.to_string(),
            template_id: template_id.to_string(),
        }),
    };
    // Fan the event to WebSocket subscribers immediately (no DB persist needed
    // for an in-memory self-observability ping).
    let stored = crate::db::synthetic_event_to_stored(&event);
    let _ = state.events_tx.send(stored);
    state.notify(|| Notification::event(&event));
    tracing::warn!(
        host,
        template = template_id,
        "circuit breaker tripped — emitting self-observability event"
    );
}

/// Sign, record and queue a policy-auto-approved remediation. Best-effort: a
/// build failure is logged and dropped (it must never disturb ingestion).
/// #149: build failures increment `ravn_command_channel_errors_total`.
/// The proposal id when it was recorded (#231 notifies on it).
async fn auto_execute(
    state: &crate::state::AppState,
    template: &Template,
    proposal: RemediationProposal,
    template_id: &str,
    host: &str,
    fault_signature: String,
    subject: &Subject<'_>,
) -> Option<Uuid> {
    let envelope = match build_command(
        &proposal,
        template,
        &state.command_signer,
        ApprovalRef::PolicyAuto,
        state.command_ttl_secs,
    ) {
        Ok(env) => env,
        Err(e) => {
            tracing::warn!(%e, template = %template_id, host, "could not build auto-remediation command");
            state.metrics.command_channel_errors.inc();
            return None;
        }
    };
    let command_id = envelope.command_id;
    let outcome = state
        .remediations
        .insert_auto_approved(
            proposal,
            &envelope,
            fault_signature,
            state.policy.limits(),
            subject,
        )
        .await;
    record_auto_outcome(state, outcome, command_id, template_id, host)
}

/// Count and report what became of an auto decision (#149, #229).
pub(crate) fn record_auto_outcome(
    state: &crate::state::AppState,
    outcome: AutoOutcome,
    command_id: Uuid,
    template_id: &str,
    host: &str,
) -> Option<Uuid> {
    match outcome {
        AutoOutcome::Queued(id) => {
            state.metrics.record_remediation_proposed("auto");
            tracing::info!(proposal = %id, %command_id, template = %template_id, host, "remediation auto-executed by policy");
            return Some(id);
        }
        AutoOutcome::Held(h) => {
            state.metrics.record_remediation_proposed("approve");
            state.metrics.circuit_breaker_trips.inc();
            emit_breaker_trip_event(state, host, template_id, h.label());
        }
        AutoOutcome::Skipped => {}
        AutoOutcome::Failed => state.metrics.circuit_breaker_overflow.inc(),
    }
    None
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ravn_core::{
        ActionStatus, AgentId, Capability, Decision, FailedUnitPayload, KubeWorkloadPayload,
        ParamType, ParameterSpec, Payload, RiskTier, Rollback, Severity, Source, Template,
        TemplateMatch,
    };
    use ravn_crypto::{verify_envelope, verifying_key_from_b64};

    /// #244: with a keyring, every template needs a valid signature.
    #[test]
    fn signed_templates_load_and_unsigned_fail() {
        use ravn_crypto::{sign_detached, POLICY_SIG_DOMAIN, TEMPLATE_SIG_DOMAIN};
        let key = ravn_crypto::generate_signing_key();
        let ring = ravn_crypto::Keyring::single(key.verifying_key());
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates");
        let tmp = tempfile::tempdir().unwrap();
        let sign = |p: &Path, domain: &[u8]| {
            let sig = sign_detached(&key, domain, &std::fs::read(p).unwrap());
            std::fs::write(format!("{}.sig", p.display()), sig).unwrap();
        };
        let mut one = None;
        for entry in std::fs::read_dir(&repo).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) == Some("toml") {
                let copy = tmp.path().join(path.file_name().unwrap());
                std::fs::copy(&path, &copy).unwrap();
                sign(&copy, TEMPLATE_SIG_DOMAIN);
                one = Some(copy);
            }
        }
        let one = one.expect("shipped templates");
        let name = one.file_name().unwrap().to_string_lossy().into_owned();
        let signed = TemplateRegistry::load_dir(tmp.path(), Some(&ring)).unwrap();
        let shipped = TemplateRegistry::load_dir(&repo, None).unwrap();
        assert_eq!(signed.templates.len(), shipped.templates.len());
        let err = |r: anyhow::Result<TemplateRegistry>| format!("{:#}", r.err().unwrap());

        let sig = format!("{}.sig", one.display());
        std::fs::rename(&sig, tmp.path().join("sig.bak")).unwrap();
        let e = err(TemplateRegistry::load_dir(tmp.path(), Some(&ring)));
        assert!(e.contains(&name) && e.contains("no signature file"), "{e}");
        std::fs::rename(tmp.path().join("sig.bak"), &sig).unwrap();

        let mut bytes = std::fs::read(&one).unwrap();
        bytes.push(b'\n');
        std::fs::write(&one, &bytes).unwrap();
        let e = err(TemplateRegistry::load_dir(tmp.path(), Some(&ring)));
        assert!(e.contains(&name) && e.contains("does not verify"), "{e}");

        sign(&one, POLICY_SIG_DOMAIN);
        let e = err(TemplateRegistry::load_dir(tmp.path(), Some(&ring)));
        assert!(e.contains(&name) && e.contains("does not verify"), "{e}");
    }

    fn failed_unit_event(unit: &str) -> Event {
        let now = Utc::now();
        Event {
            id: Uuid::now_v7(),
            occurred_at: now,
            observed_at: now,
            agent_id: AgentId(Uuid::now_v7()),
            host: "host-1".into(),
            severity: Severity::Error,
            title: format!("{unit} failed"),
            category_hints: vec![],
            payload: Payload::FailedUnit(FailedUnitPayload {
                unit: unit.into(),
                result: "exit-code".into(),
                ..Default::default()
            }),
        }
    }

    pub(crate) fn registry() -> TemplateRegistry {
        TemplateRegistry::load_dir(
            Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../templates")),
            None,
        )
        .expect("load templates")
    }

    /// O2 (#235): what the preview shows is what approval signs, for every
    /// shipped and example template.
    #[test]
    fn preview_matches_signed_command_for_every_template() {
        let signer = signer();
        let mut checked = 0;
        for dir in ["templates", "examples/remediation-templates"] {
            let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../..")
                .join(dir);
            let reg = TemplateRegistry::load_dir(&dir, None).expect("load templates");
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.extension().and_then(|e| e.to_str()) != Some("toml") {
                    continue;
                }
                let parsed: Template =
                    toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
                let tpl = reg.get(&parsed.id).expect("loaded");
                // A plain value, and one with spaces and shell metacharacters
                // (Kubernetes templates refuse it: both sides must fail alike).
                for value in ["x-1", "a b;$'\"\\`"] {
                    let params: Vec<(&str, &str)> =
                        tpl.parameters.keys().map(|k| (k.as_str(), value)).collect();
                    let p = proposal(&params);
                    let signed = build_command(&p, tpl, &signer, ApprovalRef::PolicyAuto, 600)
                        .map(|env| StepPreview {
                            preconditions: env.preconditions,
                            steps: env.steps,
                            verify: env.verify,
                            rollback: env.rollback,
                        })
                        .map_err(|e| e.to_string());
                    let preview = preview_steps(tpl, &p.params).map_err(|e| e.to_string());
                    assert_eq!(preview, signed, "{} with {value:?}", path.display());
                    if value == "x-1" {
                        assert!(preview.is_ok(), "{}", path.display());
                    }
                }
                checked += 1;
            }
        }
        assert!(
            checked >= 15,
            "found {checked} templates; expected the 5 shipped and 10 examples"
        );
    }

    #[test]
    fn loads_and_matches_the_failed_unit_template() {
        let reg = registry();
        let tpl = reg
            .match_event(&failed_unit_event("nginx.service"))
            .expect("match");
        assert_eq!(tpl.id, "failed-unit-restart");
        assert_eq!(tpl.match_.source, Source::FailedUnit);
    }

    // Regression (#121 VM e2e): the generic failed-unit template must heal a unit
    // that entered `failed` for ANY systemd result, not just "exit-code". A
    // SIGKILL reports result "signal"; a too-narrow condition silently skipped it.
    #[test]
    fn generic_template_matches_a_signal_killed_unit() {
        let mut event = failed_unit_event("dummy.service");
        if let Payload::FailedUnit(p) = &mut event.payload {
            p.result = "signal".into();
        }
        let reg = registry();
        let tpl = reg
            .match_event(&event)
            .expect("a signal-killed unit must still match");
        assert_eq!(tpl.id, "failed-unit-restart");
    }

    #[test]
    fn resolves_unit_param_from_payload() {
        let reg = registry();
        let event = failed_unit_event("nginx.service");
        let tpl = reg.match_event(&event).unwrap();
        let params = resolve_params(tpl, &event).unwrap();
        assert_eq!(
            params.get("unit").map(String::as_str),
            Some("nginx.service")
        );
    }

    #[test]
    fn runbook_urls_validate_and_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let source = include_str!("../../../templates/failed-unit-restart.toml");
        let file = dir.path().join("template.toml");
        let event = failed_unit_event("nginx.service");
        for raw in ["http://EXAMPLE.org", "https://EXAMPLE.org"] {
            std::fs::write(&file, format!("runbook_url = {raw:?}\n{source}")).unwrap();
            let reg = TemplateRegistry::load_dir(dir.path(), None).unwrap();
            let tpl = reg.match_event(&event).unwrap();
            let saved = serde_json::to_value(build_proposal(tpl, &event, BTreeMap::new())).unwrap();
            std::fs::write(&file, source).unwrap();
            let reloaded = TemplateRegistry::load_dir(dir.path(), None).unwrap();
            assert!(reloaded.match_event(&event).unwrap().runbook_url.is_none());
            let proposal: RemediationProposal = serde_json::from_value(saved).unwrap();
            assert_eq!(
                proposal.runbook_url.unwrap(),
                format!("{}/", raw.to_lowercase())
            );
        }
        for raw in [
            "relative",
            "ftp://host",
            "https://name@host",
            "https://@host",
            " https://host",
            "https://host ",
            "https://ho\nst",
            "http:example.org://other",
        ] {
            std::fs::write(&file, format!("runbook_url = {raw:?}\n{source}")).unwrap();
            assert!(
                TemplateRegistry::load_dir(dir.path(), None).is_err(),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn build_command_resolves_placeholders_and_signs() {
        let reg = registry();
        let event = failed_unit_event("nginx.service");
        let tpl = reg.match_event(&event).unwrap();
        let params = resolve_params(tpl, &event).unwrap();
        let proposal = build_proposal(tpl, &event, params);
        let signer = CommandSigner::load_or_generate(None).unwrap();

        let env = build_command(&proposal, tpl, &signer, ApprovalRef::PolicyAuto, 300).unwrap();
        // Steps resolved — no placeholders remain.
        assert_eq!(
            env.steps,
            vec![
                Capability::ResetFailed {
                    unit: "nginx.service".into()
                },
                Capability::RestartUnit {
                    unit: "nginx.service".into()
                },
            ]
        );
        // And it verifies against the signer's public key.
        let pk = verifying_key_from_b64(signer.pubkey_b64()).unwrap();
        verify_envelope(&pk, &env, Utc::now()).unwrap();
    }

    #[test]
    fn previous_revision_preview_and_signed_scope() {
        let mut tpl: Template = toml::from_str(
            r#"
id = "test-restart"
version = 1
title = "Restart"
risk_tier = "guarded"
rollback = { previous_revision = { namespace = "{{ns}}", deployment = "{{app}}" } }
[match]
source = "kube_workload"
[parameters]
ns = { type = "string", from = "payload.namespace" }
app = { type = "string", from = "payload.name" }
[[steps]]
capability = "restart_deployment"
namespace = "{{ns}}"
deployment = "{{app}}"
[verify]
check = { capability = "deployment_state", namespace = "{{ns}}", deployment = "{{app}}" }
equals = "Available"
"#,
        )
        .unwrap();
        tpl.validate().unwrap();
        let p = proposal(&[("ns", "payments"), ("app", "web")]);
        let signer = signer();
        let preview = preview_steps(&tpl, &p.params).unwrap();
        let mut env = build_command(&p, &tpl, &signer, ApprovalRef::PolicyAuto, 300).unwrap();
        assert_eq!(
            preview.rollback,
            Rollback::PreviousRevision {
                namespace: "payments".into(),
                deployment: "web".into()
            }
        );
        assert_eq!(preview.rollback, env.rollback);
        let pk = verifying_key_from_b64(signer.pubkey_b64()).unwrap();
        verify_envelope(&pk, &env, Utc::now()).unwrap();
        env.rollback = Rollback::PreviousRevision {
            namespace: "payments".into(),
            deployment: "other".into(),
        };
        assert!(verify_envelope(&pk, &env, Utc::now()).is_err());
        signer.sign(&mut env);
        verify_envelope(&pk, &env, Utc::now()).unwrap();
        assert!(env
            .rollback
            .validate(
                env.risk_tier,
                &env.preconditions,
                &env.steps,
                env.verify.as_ref()
            )
            .is_err());
        for bad in ["", "BAD/name"] {
            assert!(preview_steps(&tpl, &proposal(&[("ns", bad), ("app", "web")]).params).is_err());
        }
        tpl.verify = None;
        assert!(tpl.validate().is_err());
        assert!(build_command(&p, &tpl, &signer, ApprovalRef::PolicyAuto, 300).is_err());
    }

    // ── Unit tests for the pure helpers (no DB needed) ─────────────────────

    #[test]
    fn dedup_key_is_stable_across_proposals_for_same_fault() {
        let reg = registry();
        let event = failed_unit_event("nginx.service");
        let tpl = reg.match_event(&event).unwrap();
        let p1 = build_proposal(tpl, &event, resolve_params(tpl, &event).unwrap());
        let p2 = build_proposal(tpl, &event, resolve_params(tpl, &event).unwrap());
        // The two proposals have different UUIDs but must map to the same dedup key.
        assert_ne!(p1.id, p2.id, "proposals must have unique ids");
        assert_eq!(DedupKey::from_proposal(&p1), DedupKey::from_proposal(&p2));
    }

    // ── E2E test (requires a live Postgres) ───────────────────────────────
    //
    // This test documents the full lifecycle and the restart-durability contract.
    // It is marked `#[ignore]` so it is skipped in the hermetic Nix build. Run
    // it manually against a live database:
    //
    //   DATABASE_URL=postgres://ravn:ravn@localhost/ravn \
    //       cargo test -p ravn-server -- --ignored audit_trail_survives_restart
    //
    // What it verifies:
    //   1. Insert a proposal → row appears in Postgres.
    //   2. Approve it → row transitions to "approved".
    //   3. Drop the store (simulating a server restart), rebuild from DB.
    //   4. The record is still there and shows "approved".
    //   5. Record a result → row shows "approved" + result.
    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn audit_trail_survives_restart() {
        use ravn_core::ActionStatus;
        let url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set for this test");
        let pool = crate::db::connect(&url).await.expect("connect");
        crate::db::migrate(&pool).await.expect("migrate");

        let reg = registry();
        let event = failed_unit_event("postgres-e2e-unit.service");
        let tpl = reg.match_event(&event).unwrap();
        let proposal = build_proposal(tpl, &event, resolve_params(tpl, &event).unwrap());
        let proposal_id = proposal.id;

        // -- Step 1: create the store and insert a proposal.
        let store = RemediationStore::new(pool.clone());
        let inserted = store.insert(proposal.clone(), "e2e:sig".into()).await;
        assert!(inserted.is_some(), "proposal must be inserted");

        // -- Step 2: approve it.
        let env = envelope(
            &proposal,
            &signer(),
            ApprovalRef::Human {
                user: "user:e2e-test".into(),
                approved_at: Utc::now(),
            },
        );
        let command_id = env.command_id;
        assert_eq!(
            store.approve(proposal_id, &env).await.expect("approve"),
            Decided::Done
        );

        // -- Step 3: simulate restart by building a new store from the same DB.
        let store2 = RemediationStore::new(pool.clone());

        // -- Step 4: the approved record is visible in the new store.
        let records = store2.list(500, None, false).await.expect("list");
        let rec = records
            .iter()
            .find(|r| r.proposal.id == proposal_id)
            .expect("record must survive restart");
        assert!(
            matches!(rec.decision, Decision::Approved { .. }),
            "decision must be Approved after restart, got {:?}",
            rec.decision
        );
        assert_eq!(rec.command_id, Some(command_id));

        // -- Step 5: record a result.
        let result = ActionResult {
            command_id,
            status: ActionStatus::Succeeded,
            detail: None,
            observed_state: Some("active".into()),
            finished_at: Utc::now(),
        };
        let agent = rec.proposal.agent_id.0;
        let outcome = store2
            .record_result(agent, "insecure", &result)
            .await
            .unwrap();
        let ResultOutcome::Recorded(closed, _sig) = outcome else {
            panic!("result must be recorded");
        };
        assert_eq!(closed.result.unwrap().status, ActionStatus::Succeeded);
    }

    // ── K8s identifier validation in resolve_params (issue #145) ─────────

    /// Build a minimal K8s pod-restart template with `namespace` and `pod`
    /// parameters extracted from `payload.namespace` and `payload.name`.
    fn k8s_pod_restart_template() -> Template {
        let mut parameters = BTreeMap::new();
        parameters.insert(
            "namespace".to_string(),
            ParameterSpec {
                ty: ParamType::String,
                from: "payload.namespace".to_string(),
            },
        );
        parameters.insert(
            "pod".to_string(),
            ParameterSpec {
                ty: ParamType::String,
                from: "payload.name".to_string(),
            },
        );
        Template {
            id: "k8s-pod-restart".to_string(),
            version: 1,
            title: "Restart a crashed Kubernetes pod".to_string(),
            runbook_url: None,
            risk_tier: RiskTier::Guarded,
            match_: TemplateMatch {
                source: Source::KubeWorkload,
                conditions: BTreeMap::new(),
            },
            parameters,
            preconditions: vec![],
            steps: vec![Capability::DeletePod {
                namespace: "{{namespace}}".to_string(),
                pod: "{{pod}}".to_string(),
            }],
            verify: None,
            rollback: Rollback::None,
        }
    }

    fn kube_workload_event(namespace: &str, pod_name: &str) -> Event {
        let now = Utc::now();
        Event {
            id: uuid::Uuid::now_v7(),
            occurred_at: now,
            observed_at: now,
            agent_id: AgentId(uuid::Uuid::now_v7()),
            host: "k8s-controller".into(),
            severity: Severity::Error,
            title: format!("{pod_name} crashlooping"),
            category_hints: vec![],
            payload: Payload::KubeWorkload(KubeWorkloadPayload {
                namespace: namespace.into(),
                name: pod_name.into(),
                object_kind: "Pod".into(),
                reason: "CrashLoopBackOff".into(),
                ..Default::default()
            }),
        }
    }

    #[test]
    fn valid_k8s_params_resolve_successfully() {
        let tpl = k8s_pod_restart_template();
        let event = kube_workload_event("payments", "api-7d9f");
        let params = resolve_params(&tpl, &event).unwrap();
        assert_eq!(
            params.get("namespace").map(String::as_str),
            Some("payments")
        );
        assert_eq!(params.get("pod").map(String::as_str), Some("api-7d9f"));
    }

    #[test]
    fn uppercase_namespace_in_event_is_rejected_at_resolve() {
        let tpl = k8s_pod_restart_template();
        let event = kube_workload_event("Payments", "api-7d9f");
        let err = resolve_params(&tpl, &event).unwrap_err();
        assert!(
            err.to_string().contains("namespace"),
            "error must name the offending field"
        );
        assert!(
            err.to_string().contains("Payments"),
            "error must include the bad value"
        );
    }

    #[test]
    fn injection_pod_name_in_event_is_rejected_at_resolve() {
        let tpl = k8s_pod_restart_template();
        let event = kube_workload_event("payments", "api; curl evil.com");
        let err = resolve_params(&tpl, &event).unwrap_err();
        assert!(err.to_string().contains("pod"));
    }

    #[test]
    fn path_traversal_namespace_is_rejected_at_resolve() {
        let tpl = k8s_pod_restart_template();
        let event = kube_workload_event("../etc", "api");
        let err = resolve_params(&tpl, &event).unwrap_err();
        assert!(err.to_string().contains("namespace"));
    }

    #[test]
    fn empty_namespace_in_event_is_rejected_at_resolve() {
        let tpl = k8s_pod_restart_template();
        let event = kube_workload_event("", "api");
        let err = resolve_params(&tpl, &event).unwrap_err();
        assert!(err.to_string().contains("namespace"));
    }

    #[test]
    fn overly_long_pod_name_in_event_is_rejected_at_resolve() {
        let tpl = k8s_pod_restart_template();
        let long_name = "a".repeat(64);
        let event = kube_workload_event("payments", &long_name);
        let err = resolve_params(&tpl, &event).unwrap_err();
        assert!(err.to_string().contains("pod"));
    }

    #[test]
    fn whitespace_in_k8s_id_in_event_is_rejected_at_resolve() {
        let tpl = k8s_pod_restart_template();
        let event = kube_workload_event("pay ments", "api");
        let err = resolve_params(&tpl, &event).unwrap_err();
        assert!(err.to_string().contains("namespace"));
    }

    // ------------------------------------------------------------------
    // Issue #151: typed path resolution + startup validation
    // ------------------------------------------------------------------

    fn write_matcher(dir: &Path, id: &str, source: &str, conditions: &str) {
        let text = format!(
            r#"id = "{id}"
version = 1
title = "matcher"
risk_tier = "safe"
[match]
source = "{source}"
conditions = {{ {conditions} }}
[[steps]]
capability = "unit_state"
unit = "x.service"
"#
        );
        std::fs::write(dir.join(format!("{id}.toml")), text).unwrap();
    }

    #[test]
    fn load_dir_accepts_host_check_matchers() {
        let dir = tempfile::tempdir().unwrap();
        write_matcher(
            dir.path(),
            "disk",
            "host_check",
            r#""payload.check" = "disk""#,
        );
        TemplateRegistry::load_dir(dir.path(), None).unwrap();
    }

    #[test]
    fn matcher_host_check() {
        let dir = tempfile::tempdir().unwrap();
        write_matcher(
            dir.path(),
            "disk",
            "host_check",
            r#""payload.check" = { one_of = ["disk"] }, "payload.target" = { glob = "/v?r*" }, "payload.detail" = { glob = "*used*" }, "payload.recovered" = "false", "payload.value" = { gte = 90, lte = 100 }"#,
        );
        let registry = TemplateRegistry::load_dir(dir.path(), None).unwrap();
        let mut event = failed_unit_event("unused");
        for (value, recovered, expected) in [
            (Some(90.), false, true),
            (Some(100.), false, true),
            (Some(89.), false, false),
            (Some(101.), false, false),
            (Some(95.), true, false),
            (None, false, false),
            (Some(f64::NAN), false, false),
        ] {
            event.payload = Payload::HostCheck(ravn_core::HostCheckPayload {
                check: "disk".into(),
                target: "/var/log".into(),
                detail: "disk used 95%".into(),
                value,
                recovered,
                ..Default::default()
            });
            assert_eq!(
                registry.match_event(&event).is_some(),
                expected,
                "{value:?} {recovered}"
            );
        }
    }

    #[test]
    fn matcher_alert_label() {
        for condition in [
            r#""DiskFull""#,
            r#"{ one_of = ["DiskFull", "DiskLow"] }"#,
            r#"{ glob = "Disk?ull" }"#,
        ] {
            let dir = tempfile::tempdir().unwrap();
            write_matcher(
                dir.path(),
                "alert",
                "alert",
                &format!(r#""payload.labels.alertname" = {condition}"#),
            );
            let registry = TemplateRegistry::load_dir(dir.path(), None).unwrap();
            let opts = (ALERT_OPT_IN_LABEL, "true");
            for (labels, expected) in [
                (vec![opts, ("alertname", "DiskFull")], true),
                (vec![opts, ("alertname", "NetDown")], false),
                (vec![opts], false),
            ] {
                let event = alert_event(&labels, Uuid::now_v7());
                assert_eq!(
                    registry.match_event(&event).is_some(),
                    expected,
                    "{labels:?} {condition}"
                );
            }
        }
    }

    #[test]
    fn load_dir_rejects_invalid_matchers() {
        let long_list = format!("{{ one_of = [{}] }}", vec![r#""a""#; 65].join(","));
        let long_glob = format!(r#"{{ glob = "{}" }}"#, "x".repeat(129));
        for (path, form) in [
            ("host", "{}"),
            ("host", "{ one_of = [] }"),
            ("host", &long_list),
            ("host", r#"{ glob = "" }"#),
            ("host", &long_glob),
            ("host", r#"{ glob = "*", one_of = ["a"] }"#),
            ("host", r#"{ glob = "*", gte = 1 }"#),
            ("host", r#"{ one_of = ["a"], lte = 1 }"#),
            ("payload.value", "{ gte = nan }"),
            ("payload.value", "{ lte = inf }"),
            ("payload.value", "{ gte = 2, lte = 1 }"),
            ("payload.value", r#""95""#),
            ("payload.value", r#"{ one_of = ["95"] }"#),
            ("payload.value", r#"{ glob = "*" }"#),
            ("host", "{ gte = 1 }"),
            ("payload.check", r#"{ prefix = "a" }"#),
        ] {
            let dir = tempfile::tempdir().unwrap();
            write_matcher(
                dir.path(),
                "bad",
                "host_check",
                &format!(r#""{path}" = {form}"#),
            );
            let err = TemplateRegistry::load_dir(dir.path(), None)
                .err()
                .unwrap()
                .to_string();
            assert!(
                err.contains(dir.path().join("bad.toml").to_str().unwrap()) && err.contains(path),
                "{err}"
            );
        }
    }

    #[test]
    fn load_dir_rejects_numeric_parameter() {
        let dir = tempfile::tempdir().unwrap();
        write_matcher(dir.path(), "bad", "host_check", "");
        let path = dir.path().join("bad.toml");
        let src = std::fs::read_to_string(&path).unwrap();
        std::fs::write(
            &path,
            format!("{src}\n[parameters]\nn = {{ type = \"string\", from = \"payload.value\" }}"),
        )
        .unwrap();
        let err = TemplateRegistry::load_dir(dir.path(), None)
            .err()
            .unwrap()
            .to_string();
        assert!(
            err.contains(path.to_str().unwrap())
                && err
                    .contains("numeric path 'payload.value' cannot be used as a string parameter"),
            "{err}"
        );
    }

    #[test]
    fn load_dir_sorts_by_name() {
        let dir = tempfile::tempdir().unwrap();
        for id in ["b", "a"] {
            write_matcher(dir.path(), id, "failed_unit", "");
        }
        let registry = TemplateRegistry::load_dir(dir.path(), None).unwrap();
        assert_eq!(
            registry
                .match_event(&failed_unit_event("nginx"))
                .unwrap()
                .id,
            "a"
        );
    }

    /// A template with an unrecognised condition path must fail load_dir, not
    /// silently load and never match.
    #[test]
    fn load_dir_rejects_bad_condition_path() {
        let dir = tempfile::tempdir().unwrap();
        let bad_toml = r#"
            id = "bad-cond"
            version = 1
            title = "bad"
            risk_tier = "safe"
            [match]
            source = "failed_unit"
            conditions = { active_state = "failed" }
            [[steps]]
            capability = "restart_unit"
            unit = "x.service"
        "#;
        std::fs::write(dir.path().join("bad.toml"), bad_toml).unwrap();
        let result = TemplateRegistry::load_dir(dir.path(), None).map(|_| ());
        assert!(
            result.is_err(),
            "expected load_dir to fail with bad condition path"
        );
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("active_state"),
            "error message should name the bad path, got: {msg}"
        );
        assert!(
            msg.contains("bad.toml") || msg.contains("bad-cond"),
            "error should name the template or file, got: {msg}"
        );
    }

    /// A template with an unrecognised parameter `from` path must fail load_dir.
    #[test]
    fn load_dir_rejects_bad_parameter_from_path() {
        let dir = tempfile::tempdir().unwrap();
        let bad_toml = r#"
            id = "bad-param"
            version = 1
            title = "bad"
            risk_tier = "safe"
            [match]
            source = "failed_unit"
            [parameters]
            unit = { type = "string", from = "payload.typo_unit" }
            [[steps]]
            capability = "restart_unit"
            unit = "{{unit}}"
        "#;
        std::fs::write(dir.path().join("bad.toml"), bad_toml).unwrap();
        let result = TemplateRegistry::load_dir(dir.path(), None).map(|_| ());
        assert!(
            result.is_err(),
            "expected load_dir to fail with bad parameter from-path"
        );
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("payload.typo_unit"),
            "error message should name the bad path, got: {msg}"
        );
    }

    /// `match_event` must return `None` when the source matches but a condition
    /// fails (i.e. the field value does not equal the expected value).
    #[test]
    fn match_event_skips_template_when_condition_fails() {
        let dir = tempfile::tempdir().unwrap();
        // Template requires payload.result = "timeout", but the event has "exit-code".
        let toml_src = r#"
            id = "timeout-only"
            version = 1
            title = "timeout only"
            risk_tier = "safe"
            [match]
            source = "failed_unit"
            conditions = { "payload.result" = "timeout" }
            [parameters]
            unit = { type = "string", from = "payload.unit" }
            [[steps]]
            capability = "restart_unit"
            unit = "{{unit}}"
        "#;
        std::fs::write(dir.path().join("t.toml"), toml_src).unwrap();
        let reg = TemplateRegistry::load_dir(dir.path(), None).expect("valid template");
        // Event has result = "exit-code", not "timeout".
        let event = failed_unit_event("nginx.service");
        assert!(
            reg.match_event(&event).is_none(),
            "should not match when condition value differs"
        );
    }

    /// `match_event` returns the template when source AND all conditions match.
    #[test]
    fn match_event_returns_template_when_all_conditions_pass() {
        let dir = tempfile::tempdir().unwrap();
        let toml_src = r#"
            id = "exit-code-only"
            version = 1
            title = "exit-code only"
            risk_tier = "safe"
            [match]
            source = "failed_unit"
            conditions = { "payload.result" = "exit-code" }
            [parameters]
            unit = { type = "string", from = "payload.unit" }
            [[steps]]
            capability = "restart_unit"
            unit = "{{unit}}"
        "#;
        std::fs::write(dir.path().join("t.toml"), toml_src).unwrap();
        let reg = TemplateRegistry::load_dir(dir.path(), None).expect("valid template");
        let event = failed_unit_event("nginx.service"); // result = "exit-code"
        let tpl = reg.match_event(&event).expect("should match");
        assert_eq!(tpl.id, "exit-code-only");
    }

    /// Control-plane events never start a remediation, whoever published them (#212).
    #[test]
    fn internal_events_match_no_template() {
        let template = Template {
            id: "internal".to_string(),
            version: 1,
            title: "matches every ravn_internal event".to_string(),
            runbook_url: None,
            risk_tier: RiskTier::Guarded,
            match_: TemplateMatch {
                source: Source::RavnInternal,
                conditions: BTreeMap::new(),
            },
            parameters: BTreeMap::new(),
            preconditions: vec![],
            steps: vec![Capability::ResetFailed {
                unit: "ravnd.service".to_string(),
            }],
            verify: None,
            rollback: Rollback::None,
        };
        let registry = TemplateRegistry {
            templates: vec![template],
        };
        let mut event = failed_unit_event("ravnd.service");
        for payload in [
            Payload::AgentSilence(Default::default()),
            Payload::CircuitBreakerTrip(Default::default()),
        ] {
            event.payload = payload;
            assert_eq!(event.source(), Source::RavnInternal);
            assert!(
                registry.match_event(&event).is_none(),
                "{:?} matched a template",
                event.payload
            );
        }
    }

    /// An alert event (#232) with these labels, mapped to `agent`.
    pub(crate) fn alert_event(labels: &[(&str, &str)], agent: Uuid) -> Event {
        let mut event = failed_unit_event("unused.service");
        event.agent_id = AgentId(agent);
        event.payload = Payload::Alert(ravn_core::AlertPayload {
            alertname: "UnitFailed".into(),
            fingerprint: "fp".into(),
            labels: labels
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            starts_at: event.occurred_at,
            ..Default::default()
        });
        event
    }

    /// The alert template of the docs and the runtime check (#232).
    pub(crate) fn alert_template() -> Template {
        Template {
            id: "alert-unit-restart".to_string(),
            version: 1,
            title: "Restart the unit an alert names".to_string(),
            runbook_url: None,
            risk_tier: RiskTier::Safe,
            match_: TemplateMatch {
                source: Source::Alert,
                conditions: BTreeMap::new(),
            },
            parameters: [(
                "unit".to_string(),
                ParameterSpec {
                    ty: ParamType::String,
                    from: "payload.labels.name".to_string(),
                },
            )]
            .into(),
            preconditions: vec![],
            steps: vec![Capability::RestartUnit {
                unit: "{{unit}}".to_string(),
            }],
            verify: None,
            rollback: Rollback::None,
        }
    }

    /// A registry holding only [`alert_template`].
    pub(crate) fn alert_registry() -> TemplateRegistry {
        TemplateRegistry {
            templates: vec![alert_template()],
        }
    }

    /// An alert starts a template only with the label and one mapped agent (#232).
    #[test]
    fn alert_needs_opt_in_label_and_an_agent() {
        let registry = alert_registry();
        let name = ("name", "nginx.service");
        let agent = Uuid::now_v7();
        for (labels, agent, matches) in [
            (vec![name], agent, false),
            (vec![name, (ALERT_OPT_IN_LABEL, "true")], Uuid::nil(), false),
            (vec![name, (ALERT_OPT_IN_LABEL, "yes")], agent, false),
            (vec![name, (ALERT_OPT_IN_LABEL, "true")], agent, true),
        ] {
            let event = alert_event(&labels, agent);
            assert_eq!(
                registry.match_event(&event).map(|t| t.id.as_str()),
                matches.then_some("alert-unit-restart"),
                "{labels:?} {agent}"
            );
        }
    }

    #[test]
    fn alert_label_paths_resolve_and_validate() {
        for (path, valid) in [
            ("payload.labels.name", true),
            ("payload.labels._x9", true),
            ("payload.labels.", false),
            ("payload.labels.a.b", false),
            ("payload.labels.9x", false),
            ("payload.labels.a-b", false),
        ] {
            assert_eq!(validate_event_path(path), valid, "{path}");
        }
        let event = alert_event(&[("name", "nginx.service")], Uuid::now_v7());
        assert_eq!(
            event_field(&event, "payload.labels.name"),
            Some("nginx.service")
        );
        assert_eq!(event_field(&event, "payload.labels.other"), None);
        let params = resolve_params(&alert_template(), &event).unwrap();
        assert_eq!(
            params.get("unit").map(String::as_str),
            Some("nginx.service")
        );
        assert_eq!(
            event_field(&failed_unit_event("a.service"), "payload.labels.name"),
            None
        );
        assert!(validate_template_paths(&alert_template()).is_ok());
    }

    /// The typed accessor must return the right string for common paths.
    #[test]
    fn event_field_returns_typed_values() {
        let event = failed_unit_event("nginx.service");
        assert_eq!(event_field(&event, "host"), Some("host-1"));
        assert_eq!(event_field(&event, "severity"), Some("error"));
        assert_eq!(event_field(&event, "payload.kind"), Some("failed_unit"));
        assert_eq!(event_field(&event, "payload.unit"), Some("nginx.service"));
        assert_eq!(event_field(&event, "payload.result"), Some("exit-code"));
        // Wrong payload variant → None, not a panic.
        assert_eq!(event_field(&event, "payload.path"), None);
        // Completely unknown path → None.
        assert_eq!(event_field(&event, "nonexistent.field"), None);
    }

    /// `validate_event_path` accepts recognised paths and rejects unknown ones.
    #[test]
    fn validate_event_path_accepts_known_and_rejects_unknown() {
        assert!(validate_event_path("host"));
        assert!(validate_event_path("payload.unit"));
        assert!(validate_event_path("payload.condition"));
        assert!(!validate_event_path("active_state"));
        assert!(!validate_event_path("payload.typo_unit"));
        assert!(!validate_event_path(""));
    }

    /// `resolve_params` uses the typed accessor and resolves correctly.
    #[test]
    fn resolve_params_uses_typed_accessor() {
        let dir = tempfile::tempdir().unwrap();
        let toml_src = r#"
            id = "typed-params"
            version = 1
            title = "typed"
            risk_tier = "safe"
            [match]
            source = "failed_unit"
            [parameters]
            unit = { type = "string", from = "payload.unit" }
            host = { type = "string", from = "host" }
            [[steps]]
            capability = "restart_unit"
            unit = "{{unit}}"
        "#;
        std::fs::write(dir.path().join("t.toml"), toml_src).unwrap();
        let reg = TemplateRegistry::load_dir(dir.path(), None).expect("valid template");
        let event = failed_unit_event("sshd.service");
        let tpl = reg.match_event(&event).expect("match");
        let params = resolve_params(tpl, &event).expect("resolve");
        assert_eq!(params["unit"], "sshd.service");
        assert_eq!(params["host"], "host-1");
    }

    // ── Migration 0007 (#169) ───────────────────────────────────────────────

    /// A throwaway database, so the migration runs against history we seeded.
    async fn scratch_db() -> (PgPool, PgPool, String) {
        let url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set for this test");
        let admin = crate::db::connect(&url).await.expect("connect");
        let name = format!("ravn_mig_{}", Uuid::now_v7().simple());
        sqlx::query(&format!("CREATE DATABASE {name}"))
            .execute(&admin)
            .await
            .expect("create scratch database");
        let opts: sqlx::postgres::PgConnectOptions = url.parse().expect("parse DATABASE_URL");
        let pool = sqlx::PgPool::connect_with(opts.database(&name))
            .await
            .expect("connect scratch");

        // Everything before 0007: the schema an upgrading server starts from.
        let mut before = sqlx::migrate!("./migrations");
        before.migrations = before
            .migrations
            .iter()
            .filter(|m| m.version < 7)
            .cloned()
            .collect::<Vec<_>>()
            .into();
        before.run(&pool).await.expect("migrate up to 0006");

        (admin, pool, name)
    }

    pub(crate) async fn drop_scratch_db(admin: PgPool, pool: PgPool, name: String) {
        pool.close().await;
        sqlx::query(&format!("DROP DATABASE {name} WITH (FORCE)"))
            .execute(&admin)
            .await
            .expect("drop scratch database");
    }

    fn at(second: u32) -> chrono::DateTime<Utc> {
        chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 1, 1, 0, 0, second).unwrap()
    }

    fn proposal(params: &[(&str, &str)]) -> RemediationProposal {
        RemediationProposal {
            id: Uuid::now_v7(),
            event_id: Uuid::now_v7(),
            agent_id: AgentId(Uuid::now_v7()),
            host: "host-1".into(),
            template_id: "failed-unit-restart".into(),
            template_version: 1,
            runbook_url: None,
            policy_decision: None,
            risk_tier: RiskTier::Safe,
            params: params
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            rationale: "seeded".into(),
            created_at: at(0),
        }
    }

    /// A row as the pre-0007 server wrote it.
    async fn seed(
        pool: &PgPool,
        p: &RemediationProposal,
        decision: &Decision,
        result: Option<&ActionResult>,
        inserted_at: chrono::DateTime<Utc>,
        updated_at: chrono::DateTime<Utc>,
    ) {
        let state = match decision {
            Decision::Pending => "pending",
            Decision::Approved { .. } => "approved",
            Decision::Rejected { .. } => "rejected",
            Decision::Expired { .. } => "expired",
        };
        sqlx::query(
            "INSERT INTO remediation_records
                 (proposal_id, proposal_created_at, agent_id, host, template_id, risk_tier,
                  event_id, proposal, decision_state, decision_json, result_json,
                  inserted_at, updated_at)
             VALUES ($1,$2,$3,$4,$5,'safe',$6,$7,$8,$9,$10,$11,$12)",
        )
        .bind(p.id)
        .bind(p.created_at)
        .bind(p.agent_id.0)
        .bind(&p.host)
        .bind(&p.template_id)
        .bind(p.event_id)
        .bind(sqlx::types::Json(p))
        .bind(state)
        .bind(sqlx::types::Json(decision))
        .bind(result.map(sqlx::types::Json))
        .bind(inserted_at)
        .bind(updated_at)
        .execute(pool)
        .await
        .expect("seed row");
    }

    // ── Transactional store (#169) ──────────────────────────────────────────

    /// A scratch database at the current schema, for tests that change global state.
    pub(crate) async fn migrated_scratch_db() -> (PgPool, PgPool, String) {
        let (admin, pool, name) = scratch_db().await;
        crate::db::migrate(&pool).await.expect("migrate");
        (admin, pool, name)
    }

    pub(crate) fn signer() -> CommandSigner {
        CommandSigner::load_or_generate(None).unwrap()
    }

    pub(crate) fn envelope(
        p: &RemediationProposal,
        signer: &CommandSigner,
        by: ApprovalRef,
    ) -> CommandEnvelope {
        let reg = registry();
        build_command(p, reg.get(&p.template_id).unwrap(), signer, by, 600).unwrap()
    }

    pub(crate) fn fault() -> RemediationProposal {
        RemediationProposal {
            created_at: Utc::now(),
            ..proposal(&[("unit", "test.service")])
        }
    }

    async fn promotion_fixture(
        pool: &PgPool,
        p: &RemediationProposal,
        template: &Template,
        event: Option<Event>,
        by: ApprovalRef,
        status: ActionStatus,
        completed: chrono::DateTime<Utc>,
    ) -> (CommandEnvelope, ActionResult) {
        if let Some(event) = event {
            let message = ravn_core::Message {
                event: Event {
                    id: p.event_id,
                    agent_id: p.agent_id,
                    host: p.host.clone(),
                    ..event
                },
                explanation: None,
            };
            db::insert_message(pool, &message, None).await.unwrap();
        }
        let store = RemediationStore::new(pool.clone());
        let cmd = build_command(p, template, &signer(), by, 600).unwrap();
        if cmd.approval_ref == ApprovalRef::PolicyAuto {
            assert_eq!(
                store
                    .insert_auto_approved(
                        p.clone(),
                        &cmd,
                        p.id.to_string(),
                        &no_limits(),
                        &no_silence()
                    )
                    .await,
                AutoOutcome::Queued(p.id)
            );
        } else {
            assert!(store.insert(p.clone(), p.id.to_string()).await.is_some());
            assert_eq!(store.approve(p.id, &cmd).await.unwrap(), Decided::Done);
        }
        let result = ActionResult {
            command_id: cmd.command_id,
            status,
            detail: None,
            observed_state: Some(
                template
                    .verify
                    .as_ref()
                    .map_or("active", |v| &v.equals)
                    .into(),
            ),
            finished_at: completed - Duration::hours(1),
        };
        store
            .record_result(p.agent_id.0, "agent", &result)
            .await
            .unwrap();
        sqlx::query("UPDATE remediation_commands SET completed_at = $2 WHERE command_id = $1")
            .bind(cmd.command_id)
            .bind(completed)
            .execute(pool)
            .await
            .unwrap();
        (cmd, result)
    }

    pub(crate) async fn promotion_success(
        pool: &PgPool,
        host: &str,
        verify: bool,
        completed: chrono::DateTime<Utc>,
    ) -> (Uuid, Uuid) {
        let p = RemediationProposal {
            policy_decision: Some("approve".into()),
            host: host.into(),
            ..fault()
        };
        let mut template = registry().get(&p.template_id).unwrap().clone();
        if !verify {
            template.verify = None;
        }
        let (cmd, _) = promotion_fixture(
            pool,
            &p,
            &template,
            Some(failed_unit_event("test.service")),
            ApprovalRef::Human {
                user: "user:operator".into(),
                approved_at: Utc::now(),
            },
            ActionStatus::Succeeded,
            completed,
        )
        .await;
        (cmd.command_id, p.id)
    }

    #[tokio::test]
    #[ignore = "requires live Postgres"]
    async fn promotion_evidence_requires_issued_verify() {
        let (admin, pool, name) = migrated_scratch_db().await;
        let end = at(30);
        for i in 0..10 {
            promotion_success(&pool, "web", i != 9, at(10)).await;
        }
        let rows = db::promotion_between(&mut pool.acquire().await.unwrap(), at(0), end, 10)
            .await
            .unwrap();
        assert_eq!(rows.len(), 0, "one of ten commands lacked verify");
        drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres"]
    async fn promotion_evidence_threshold_boundaries_and_provenance() {
        let (admin, pool, name) = migrated_scratch_db().await;
        let mut expected = Vec::new();
        for i in 0..11 {
            expected.push(promotion_success(&pool, "web", true, at(i)).await);
        }
        for completed in [at(30), at(0) - Duration::microseconds(1)] {
            promotion_success(&pool, "web", true, completed).await;
        }
        let (cmd, proposal) = expected[0];
        let mut conn = pool.acquire().await.unwrap();
        for min in [9, 10, 11, 12] {
            let rows = db::promotion_between(&mut conn, at(0), at(30), min)
                .await
                .unwrap();
            let ids: Vec<_> = rows.iter().map(|r| (r.command_id, r.proposal_id)).collect();
            assert_eq!(ids, if min <= 11 { expected.clone() } else { vec![] });
        }
        // Each alteration independently removes exactly one vote.
        for edit in [
            "UPDATE remediation_records SET soak_until = '2026-01-01 00:00:30Z'",
            "UPDATE remediation_records SET fault_signature = ''",
            "UPDATE remediation_records SET result_json = result_json || '{\"observed_state\":\"wrong\"}'",
            "UPDATE remediation_records SET result_json = result_json - 'observed_state'",
            "UPDATE remediation_records SET decision_json = jsonb_set(decision_json,'{by,user}','\"user:other\"')",
            "UPDATE remediation_records SET proposal = proposal || '{\"policy_decision\":\"auto\"}'",
            "UPDATE remediation_records SET event_id = gen_random_uuid()",
        ] {
            use sqlx::Connection;
            let mut tx = conn.begin().await.unwrap();
            sqlx::query(&format!("{edit} WHERE proposal_id = $1")).bind(proposal).execute(&mut *tx).await.unwrap();
            let rows = db::promotion_between(&mut tx, at(0), at(30), 10).await.unwrap();
            assert_eq!(rows.iter().map(|r| (r.command_id, r.proposal_id)).collect::<Vec<_>>(), expected[1..], "{edit}");
            tx.rollback().await.unwrap();
        }
        let result: sqlx::types::Json<ActionResult> =
            sqlx::query_scalar("SELECT result_json FROM remediation_records WHERE command_id=$1")
                .bind(cmd)
                .fetch_one(&mut *conn)
                .await
                .unwrap();
        let row = db::portal_record(&pool, proposal).await.unwrap().unwrap();
        db::record_remediation_result(&pool, row.agent_id, "repeat", &result, DEFAULT_SOAK_SECS)
            .await
            .unwrap();
        assert_eq!(
            db::promotion_between(&mut conn, at(0), at(30), 11)
                .await
                .unwrap()
                .len(),
            11
        );
        drop(conn);
        drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres"]
    async fn promotion_evidence_scoped_vetoes_and_late_recurrence() {
        use sqlx::Connection;
        let (admin, pool, name) = migrated_scratch_db().await;
        // Use one fixed database time for the cohort; the actual recurrence transition
        // below is timestamped by the server after the older completion.
        let now: chrono::DateTime<Utc> = sqlx::query_scalar("SELECT now()")
            .fetch_one(&pool)
            .await
            .unwrap();
        let start = now - Duration::days(1);
        let end = now + Duration::minutes(1);
        let mut expected = Vec::new();
        let mut prior = None;
        for (host, ns, version, by) in [
            ("a", "blue", 2, "user:one"),
            ("a", "green", 2, "user:one"),
            ("b", "blue", 2, "user:two"),
            ("a", "blue", 1, "auto"),
            ("a", "blue", 1, "shared"),
            ("a", "blue", 1, "user:"),
        ] {
            let event = kube_workload_event(ns, "web");
            let mut tpl: Template = toml::from_str(
                &include_str!("../../../templates/k8s-pod-restart.toml")
                    .replace("{{namespace}}", "{{ns}}")
                    .replace("namespace = { type", "ns = { type"),
            )
            .unwrap();
            tpl.version = version;
            let p = RemediationProposal {
                host: host.into(),
                template_id: tpl.id.clone(),
                template_version: version,
                params: resolve_params(&tpl, &event).unwrap(),
                policy_decision: Some(if by == "auto" { "auto" } else { "approve" }.into()),
                ..fault()
            };
            let actor = if by == "auto" {
                ApprovalRef::PolicyAuto
            } else {
                ApprovalRef::Human {
                    user: by.into(),
                    approved_at: now,
                }
            };
            let (cmd, result) = promotion_fixture(
                &pool,
                &p,
                &tpl,
                Some(event),
                actor,
                ActionStatus::Succeeded,
                now,
            )
            .await;
            if by == "auto" {
                prior = Some((p, cmd, result));
            } else if version == 2 {
                expected.push(cmd.command_id);
            }
        }
        let (p, prior, result) = prior.unwrap();
        let mut conn = pool.acquire().await.unwrap();
        let ids = |rows: Vec<db::PromotionEvidence>| {
            rows.into_iter().map(|r| r.command_id).collect::<Vec<_>>()
        };
        assert_eq!(
            ids(db::promotion_between(&mut conn, start, end, 1)
                .await
                .unwrap()),
            expected
        );
        for status in [
            ActionStatus::Failed,
            ActionStatus::Frozen,
            ActionStatus::PreconditionFailed,
            ActionStatus::Rejected,
        ] {
            let mut negative = again(&p);
            let tpl = registry().get(&p.template_id).unwrap().clone();
            let event = kube_workload_event("blue", "web");
            negative.params = resolve_params(&tpl, &event).unwrap();
            let (cmd, _) = promotion_fixture(
                &pool,
                &negative,
                &tpl,
                Some(event),
                ApprovalRef::PolicyAuto,
                status,
                now,
            )
            .await;
            assert_eq!(
                ids(db::promotion_between(&mut conn, start, end, 1)
                    .await
                    .unwrap()),
                expected[1..],
                "{status:?}"
            );
            sqlx::query("UPDATE remediation_commands SET completed_at = $1 WHERE command_id = $2")
                .bind(start - Duration::seconds(1))
                .bind(cmd.command_id)
                .execute(&mut *conn)
                .await
                .unwrap();
        }
        for edit in [
            "outcome='unverifiable'",
            "outcome=NULL",
            r#"envelope=jsonb_set(envelope,'{steps}','[{"capability":"nix_rollback"}]')"#,
            r#"envelope=jsonb_set(envelope,'{steps}','[{"capability":"rollout_undo","namespace":"blue","deployment":"web"}]')"#,
        ] {
            let mut tx = conn.begin().await.unwrap();
            sqlx::query(&format!(
                "UPDATE remediation_commands SET {edit} WHERE command_id=$1"
            ))
            .bind(prior.command_id)
            .execute(&mut *tx)
            .await
            .unwrap();
            assert_eq!(
                ids(db::promotion_between(&mut tx, start, end, 1).await.unwrap()),
                expected[1..],
                "{edit}"
            );
            // Without the triggering event, either namespace on host a might be affected.
            sqlx::query("DELETE FROM events WHERE id=$1")
                .bind(p.event_id)
                .execute(&mut *tx)
                .await
                .unwrap();
            assert_eq!(
                ids(db::promotion_between(&mut tx, start, end, 1).await.unwrap()),
                expected[2..]
            );
            tx.rollback().await.unwrap();
        }
        assert_eq!(
            db::mark_recurrence(
                &pool,
                "a",
                &p.id.to_string(),
                Uuid::now_v7(),
                result.finished_at + Duration::seconds(DEFAULT_SOAK_SECS)
            )
            .await
            .unwrap(),
            1
        );
        assert_eq!(
            ids(db::promotion_between(&mut conn, start, end, 1)
                .await
                .unwrap()),
            expected[1..]
        );
        sqlx::query("UPDATE remediation_commands SET completed_at=$1 WHERE command_id=$2")
            .bind(start - Duration::seconds(1))
            .bind(prior.command_id)
            .execute(&mut *conn)
            .await
            .unwrap();
        assert_eq!(
            ids(db::promotion_between(&mut conn, start, end, 1)
                .await
                .unwrap()),
            expected[1..]
        );
        drop(conn);
        drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres"]
    async fn promotion_evidence_counts_only_final_approval_and_separates_versions() {
        let (admin, pool, name) = migrated_scratch_db().await;
        let store = RemediationStore::new(pool.clone()).with_second_approver(Some(RiskTier::Safe));
        let p = RemediationProposal {
            policy_decision: Some("approve".into()),
            ..fault()
        };
        let mut message = crate::ingest::tests::message(p.agent_id.0, &p.host);
        message.event.id = p.event_id;
        db::insert_message(&pool, &message, None).await.unwrap();
        store.insert(p.clone(), p.id.to_string()).await.unwrap();
        let cmd = approval(&p, RiskTier::Safe, "user:b");
        let start = Utc::now() - Duration::hours(1);
        let end = start + Duration::days(1);
        let mut conn = pool.acquire().await.unwrap();
        assert_eq!(
            store
                .approve(p.id, &approval(&p, RiskTier::Safe, "user:a"))
                .await
                .unwrap(),
            Decided::AwaitingSecond
        );
        assert!(db::promotion_between(&mut conn, start, end, 1)
            .await
            .unwrap()
            .is_empty());
        assert_eq!(store.approve(p.id, &cmd).await.unwrap(), Decided::Done);
        store
            .record_result(
                p.agent_id.0,
                "agent",
                &ActionResult {
                    command_id: cmd.command_id,
                    status: ActionStatus::Succeeded,
                    observed_state: Some("active".into()),
                    detail: None,
                    finished_at: Utc::now(),
                },
            )
            .await
            .unwrap();
        let mut v2 = again(&p);
        v2.template_version = 2;
        let mut tpl = registry().get(&p.template_id).unwrap().clone();
        tpl.version = 2;
        let (other, _) = promotion_fixture(
            &pool,
            &v2,
            &tpl,
            Some(failed_unit_event("test.service")),
            cmd.approval_ref.clone(),
            ActionStatus::Succeeded,
            Utc::now(),
        )
        .await;
        let rows = db::promotion_between(&mut conn, start, end, 1)
            .await
            .unwrap();
        assert_eq!(
            rows.iter().map(|r| r.command_id).collect::<Vec<_>>(),
            [cmd.command_id, other.command_id]
        );
        assert!(db::promotion_between(&mut conn, start, end, 2)
            .await
            .unwrap()
            .is_empty());
        message.event.occurred_at += Duration::seconds(1);
        db::insert_message(&pool, &message, None).await.unwrap();
        let rows = db::promotion_between(&mut conn, start, end, 1)
            .await
            .unwrap();
        assert_eq!(
            rows.iter().map(|r| r.command_id).collect::<Vec<_>>(),
            [other.command_id]
        );
        drop(conn);
        drop_scratch_db(admin, pool, name).await;
    }

    #[test]
    fn promotion_rule_requires_safe_current_template_and_exact_issued_instructions() {
        let p = fault();
        let tpl = registry().get(&p.template_id).unwrap().clone();
        let env = approval(&p, RiskTier::Safe, "user:one");
        let mut row = db::PromotionEvidence {
            template_id: p.template_id,
            template_version: 1,
            tier: "safe".into(),
            host: p.host,
            namespace: None,
            source: "failed_unit".into(),
            command_id: env.command_id,
            proposal_id: p.id,
            params: serde_json::to_value(&p.params).unwrap(),
            envelope: serde_json::to_value(env).unwrap(),
        };
        assert!(promotion_template_matches(&tpl, &row));
        for change in [
            "version",
            "guarded",
            "dangerous",
            "capability",
            "rollback",
            "step",
            "precondition",
            "verify",
            "source",
        ] {
            let mut changed = tpl.clone();
            match change {
                "version" => changed.version += 1,
                "guarded" => changed.risk_tier = RiskTier::Guarded,
                "dangerous" => changed.risk_tier = RiskTier::Dangerous,
                "capability" => {
                    changed.steps = vec![ravn_core::Capability::DrainNode {
                        node: "node".into(),
                        allow_empty_dir: false,
                    }]
                }
                "rollback" => changed.rollback = ravn_core::Rollback::NixGeneration,
                "step" => changed.steps.reverse(),
                "precondition" => changed.preconditions.clear(),
                "verify" => changed.verify.as_mut().unwrap().timeout_s += 1,
                _ => changed.match_.source = ravn_core::Source::KubeWorkload,
            }
            assert!(!promotion_template_matches(&changed, &row), "{change}");
        }
        // Even matching historical instructions cannot license direct rollback or a mis-tiered action.
        for step in [
            Capability::NixRollback,
            Capability::DrainNode {
                node: "node".into(),
                allow_empty_dir: false,
            },
        ] {
            let mut unsafe_template = tpl.clone();
            unsafe_template.steps = vec![step];
            row.envelope["steps"] = serde_json::to_value(&unsafe_template.steps).unwrap();
            assert!(!promotion_template_matches(&unsafe_template, &row));
        }
        row.envelope["steps"] =
            serde_json::to_value(preview_steps(&tpl, &p.params).unwrap().steps).unwrap();
        row.params = serde_json::json!({});
        assert!(!promotion_template_matches(&tpl, &row));
    }

    /// The same fault detected again, by a new event.
    fn again(p: &RemediationProposal) -> RemediationProposal {
        RemediationProposal {
            id: Uuid::now_v7(),
            event_id: Uuid::now_v7(),
            ..p.clone()
        }
    }

    async fn count(pool: &PgPool, table: &str, proposal: Uuid) -> i64 {
        sqlx::query_scalar(&format!(
            "SELECT count(*) FROM {table} WHERE proposal_id = $1"
        ))
        .bind(proposal)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    async fn live() -> PgPool {
        let url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set for this test");
        let pool = crate::db::connect(&url).await.expect("connect");
        crate::db::migrate(&pool).await.expect("migrate");
        pool
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn auto_retry_single_command() {
        let pool = live().await;
        let store = RemediationStore::new(pool.clone());
        let p = fault();
        let env = || envelope(&p, &signer(), ApprovalRef::PolicyAuto);
        assert_eq!(
            store
                .insert_auto_approved(
                    p.clone(),
                    &env(),
                    String::new(),
                    &no_limits(),
                    &no_silence()
                )
                .await,
            AutoOutcome::Queued(p.id)
        );
        assert_eq!(
            store
                .insert_auto_approved(
                    p.clone(),
                    &env(),
                    String::new(),
                    &no_limits(),
                    &no_silence()
                )
                .await,
            AutoOutcome::Skipped
        );
        assert_eq!(count(&pool, "remediation_commands", p.id).await, 1);
        let kinds: Vec<_> = store
            .transitions(p.id)
            .await
            .unwrap()
            .into_iter()
            .map(|t| (t.kind, t.actor))
            .collect();
        let want = ["proposed", "approved", "command_issued"]
            .map(|k| (k.to_string(), "policy:auto".to_string()));
        assert_eq!(kinds, want);
        // Another replica handling the same event runs nothing and asks nothing.
        let replica = RemediationProposal {
            id: Uuid::now_v7(),
            ..p.clone()
        };
        let env = envelope(&replica, &signer(), ApprovalRef::PolicyAuto);
        assert_eq!(
            store
                .insert_auto_approved(
                    replica.clone(),
                    &env,
                    String::new(),
                    &no_limits(),
                    &no_silence()
                )
                .await,
            AutoOutcome::Skipped
        );
        assert_eq!(store.insert(replica, String::new()).await, None);
        // The claim was released, so the next occurrence is not deduplicated.
        assert!(store.insert(again(&p), String::new()).await.is_some());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn auto_concurrent_replicas_run_one_command() {
        let pool = live().await;
        let p = fault();
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let store = RemediationStore::new(pool.clone());
                let p = RemediationProposal {
                    id: Uuid::now_v7(),
                    ..p.clone()
                };
                let env = envelope(&p, &signer(), ApprovalRef::PolicyAuto);
                tokio::spawn(async move {
                    store
                        .insert_auto_approved(p, &env, String::new(), &no_limits(), &no_silence())
                        .await
                })
            })
            .collect();
        let mut won = 0;
        for task in tasks {
            won += usize::from(matches!(task.await.unwrap(), AutoOutcome::Queued(_)));
        }
        assert_eq!(won, 1);
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn dedup_second_store_readmits_after_a_decision() {
        let (a, b) = (
            RemediationStore::new(live().await),
            RemediationStore::new(live().await),
        );
        let p = fault();
        assert!(a.insert(p.clone(), String::new()).await.is_some());
        assert!(b.insert(again(&p), String::new()).await.is_none());
        // A pending fault also holds back an automatic run of the same fix.
        let twin = again(&p);
        let env = envelope(&twin, &signer(), ApprovalRef::PolicyAuto);
        assert!(
            b.insert_auto_approved(twin, &env, String::new(), &no_limits(), &no_silence())
                .await
                == AutoOutcome::Skipped
        );

        let env = envelope(&p, &signer(), ApprovalRef::PolicyAuto);
        assert_eq!(a.approve(p.id, &env).await.unwrap(), Decided::Done);
        let next = again(&p);
        assert!(b.insert(next.clone(), String::new()).await.is_some());
        assert_eq!(
            a.reject(next.id, "insecure", None).await.unwrap(),
            Decided::Done
        );
        assert_eq!(
            a.reject(next.id, "insecure", None).await.unwrap(),
            Decided::NotPending
        );
        // The lookup behind `NotPending` must not need a second connection.
        let url = std::env::var("DATABASE_URL").unwrap();
        let one = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_secs(2))
            .connect(&url)
            .await
            .unwrap();
        let single = RemediationStore::new(one);
        assert_eq!(
            single.reject(next.id, "insecure", None).await.unwrap(),
            Decided::NotPending
        );
        assert_eq!(
            single
                .reject(Uuid::now_v7(), "insecure", None)
                .await
                .unwrap(),
            Decided::NotFound
        );
        assert!(b.insert(again(&p), String::new()).await.is_some());
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn portal_record_reads_historical_command_without_delivery() {
        let (admin, pool, name) = migrated_scratch_db().await;
        let store = RemediationStore::new(pool.clone());
        let mut p = fault();
        p.runbook_url = Some("https://example.org/runbook".into());
        p.policy_decision = Some("approve".into());
        let read = || crate::db::portal_record(&pool, p.id);
        assert!(read().await.unwrap().is_none());
        assert!(store.insert(p.clone(), "fault".into()).await.is_some());
        let initial = read().await.unwrap().unwrap();
        assert_eq!(initial.decision, "pending");
        assert_eq!(initial.event_id, p.event_id);
        assert!(initial.event.is_none() && initial.issued_steps.is_none());
        assert_eq!(initial.runbook_url, p.runbook_url);
        assert_eq!(initial.policy_decision, p.policy_decision);
        let mut message = crate::ingest::tests::message(p.agent_id.0, &p.host);
        message.event.id = p.event_id;
        crate::db::insert_message(&pool, &message, None)
            .await
            .unwrap();
        let mut historical = registry().get(&p.template_id).unwrap().clone();
        historical.steps.reverse();
        let cmd = build_command(
            &p,
            &historical,
            &signer(),
            ApprovalRef::Human {
                user: "reader-test".into(),
                approved_at: Utc::now(),
            },
            600,
        )
        .unwrap();
        assert_eq!(store.approve(p.id, &cmd).await.unwrap(), Decided::Done);
        let issued = read().await.unwrap().unwrap();
        assert_eq!(issued.command_state.as_deref(), Some("queued"));
        assert_eq!(issued.actor.as_deref(), Some("reader-test"));
        assert_eq!(issued.event.unwrap().title, message.event.title);
        assert_eq!(
            serde_json::to_value(issued.issued_steps).unwrap(),
            serde_json::to_value(&cmd.steps).unwrap()
        );
        let result = ActionResult {
            command_id: cmd.command_id,
            status: ActionStatus::Succeeded,
            detail: Some("restarted".into()),
            observed_state: Some("active".into()),
            finished_at: Utc::now(),
        };
        store
            .record_result(p.agent_id.0, "agent", &result)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE remediation_records SET effectiveness = 'recurred' WHERE proposal_id = $1",
        )
        .bind(p.id)
        .execute(&pool)
        .await
        .unwrap();
        let done = read().await.unwrap().unwrap();
        assert_eq!(done.result_status.as_deref(), Some("succeeded"));
        assert_eq!(done.detail, result.detail);
        assert_eq!(done.observed_state, result.observed_state);
        assert_eq!(done.effectiveness.as_deref(), Some("recurred"));
        let count: i32 = sqlx::query_scalar(
            "SELECT delivery_count FROM remediation_commands WHERE command_id = $1",
        )
        .bind(cmd.command_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(count, 0);
        sqlx::query("DELETE FROM remediation_commands WHERE command_id = $1")
            .bind(cmd.command_id)
            .execute(&pool)
            .await
            .unwrap();
        let old = read().await.unwrap().unwrap();
        assert_eq!(old.command_id, Some(cmd.command_id));
        assert!(old.issued_steps.is_none() && old.command_state.is_none());
        assert_eq!(old.result_status.as_deref(), Some("succeeded"));

        let waiting = pending(&store).await;
        let expired = approval(&waiting, RiskTier::Safe, "reader-test");
        store.approve(waiting.id, &expired).await.unwrap();
        sqlx::query("UPDATE remediation_commands SET expires_at = now() WHERE command_id = $1")
            .bind(expired.command_id)
            .execute(&pool)
            .await
            .unwrap();
        let terminal = db::portal_record(&pool, waiting.id).await.unwrap().unwrap();
        assert_eq!(terminal.command_state.as_deref(), Some("expired"));
        assert!(terminal.result_status.is_none());
        drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn portal_outcomes_counts_results_and_known_nonnegative_durations() {
        let (admin, pool, name) = migrated_scratch_db().await;
        let start = at(0);
        let end = start + Duration::days(1);
        use ActionStatus::{Failed, Rejected, Succeeded};
        for (template, created, outcome) in [
            ("A", start, Some((Succeeded, 10))),
            ("A", start, Some((Succeeded, 30))),
            ("A", start, Some((Failed, 5))),
            ("B", start, Some((Rejected, 5))),
            ("pending", start, None),
            ("rejected", start, None),
            ("outside", start - Duration::seconds(1), Some((Failed, 10))),
            ("skew", end, Some((Succeeded, -1))),
        ] {
            let p = RemediationProposal {
                template_id: template.into(),
                created_at: created,
                ..fault()
            };
            let result = outcome.map(|(status, seconds)| ActionResult {
                command_id: Uuid::now_v7(),
                status,
                detail: None,
                observed_state: None,
                finished_at: created + Duration::seconds(seconds),
            });
            let decision = match template {
                "pending" => Decision::Pending,
                "rejected" => Decision::Rejected {
                    by: "test".into(),
                    at: created,
                    reason: None,
                },
                _ => Decision::Approved {
                    by: ApprovalRef::PolicyAuto,
                },
            };
            seed(&pool, &p, &decision, result.as_ref(), created, created).await;
        }
        let mut conn = pool.acquire().await.unwrap();
        let window = db::outcomes_between(&mut conn, start, end).await.unwrap();
        let metrics = |r: &db::OutcomeCounts| {
            (
                r.succeeded,
                r.total,
                r.success_fraction,
                r.duration_samples,
                r.mean_seconds,
            )
        };
        assert_eq!((window.start, window.end), (start, end));
        assert_eq!(metrics(&window.overall), (2, 4, Some(0.5), 2, Some(20.)));
        assert_eq!(window.templates.len(), 2);
        assert_eq!(window.templates[0].template_id.as_deref(), Some("A"));
        assert_eq!(
            metrics(&window.templates[0]),
            (2, 3, Some(2. / 3.), 2, Some(20.))
        );
        assert_eq!(metrics(&window.templates[1]), (0, 1, Some(0.), 0, None));
        let skew = db::outcomes_between(&mut conn, end, end + Duration::days(1))
            .await
            .unwrap();
        assert_eq!(metrics(&skew.overall), (1, 1, Some(1.), 0, None));
        let empty = db::outcomes_between(&mut conn, end, end).await.unwrap();
        assert!(empty.templates.is_empty());
        assert_eq!(metrics(&empty.overall), (0, 0, None, 0, None));
        drop(conn);
        drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn portal_timeline_pages_mixed_streams_once() {
        let (admin, pool, name) = migrated_scratch_db().await;
        let when = at(0);
        let uuid = Uuid::from_u128;
        for (host, source, id, time) in [
            ("exact", "config_drift", 2, when),
            ("exact", "update", 3, when),
            ("exact", "failed_unit", 1, when - Duration::seconds(1)),
            ("exact-other", "update", 4, when),
        ] {
            sqlx::query("INSERT INTO events (id, occurred_at, observed_at, agent_id, host, severity, source, title, payload, recent_changes)
                VALUES ($1, $2, $2, gen_random_uuid(), $3, 'info', $4, $4, '{}', '[{\"kind\":\"update\"}]')")
                .bind(uuid(id)).bind(time).bind(host).bind(source).execute(&pool).await.unwrap();
        }
        for (host, id) in [("exact", 3), ("exact", 4), ("exact-other", 6)] {
            let p = RemediationProposal {
                id: uuid(id),
                created_at: when,
                host: host.into(),
                ..fault()
            };
            seed(&pool, &p, &Decision::Pending, None, when, when).await;
        }
        let mut cursor = None;
        for (index, (kind, id, title)) in [
            ("change", 3, "update"),
            ("change", 2, "config_drift"),
            ("proposal", 4, "failed-unit-restart"),
            ("proposal", 3, "failed-unit-restart"),
            ("event", 1, "failed_unit"),
        ]
        .into_iter()
        .enumerate()
        {
            let page = db::host_timeline(&pool, "exact", 1, cursor).await.unwrap();
            assert_eq!(page.rows.len(), 1);
            let r = &page.rows[0];
            assert_eq!(
                (r.kind.as_str(), r.id, r.title.as_str()),
                (kind, uuid(id), title)
            );
            assert_eq!(
                r.decision.as_deref(),
                (kind == "proposal").then_some("pending")
            );
            cursor = page.next;
            assert_eq!(cursor.is_some(), index < 4);
        }
        let empty = db::host_timeline(&pool, "missing", 1, None).await.unwrap();
        assert!(empty.rows.is_empty() && empty.next.is_none());
        drop_scratch_db(admin, pool, name).await;
    }

    async fn pending(store: &RemediationStore) -> RemediationProposal {
        let p = fault();
        assert!(store.insert(p.clone(), String::new()).await.is_some());
        p
    }

    /// `user`'s approval of `p` at `tier`. No shipped template is guarded, and
    /// the store does not re-verify the signature, so the tier is set here.
    fn approval(p: &RemediationProposal, tier: RiskTier, user: &str) -> CommandEnvelope {
        let by = ApprovalRef::Human {
            user: user.into(),
            approved_at: Utc::now(),
        };
        CommandEnvelope {
            risk_tier: tier,
            ..envelope(p, &signer(), by)
        }
    }

    async fn approvers(pool: &PgPool, p: &RemediationProposal) -> Vec<(String, String)> {
        sqlx::query_as(
            "SELECT kind, actor FROM remediation_transitions
             WHERE proposal_id = $1 AND kind IN ('first_approval', 'approved') ORDER BY id",
        )
        .bind(p.id)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    /// #245 O3/O4: at or above the tier, two different identities must approve.
    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn second_approver_must_differ() {
        let (admin, pool, name) = migrated_scratch_db().await;
        let store =
            RemediationStore::new(pool.clone()).with_second_approver(Some(RiskTier::Guarded));
        let p = pending(&store).await;
        let approve = |user: &str| {
            let env = approval(&p, RiskTier::Guarded, user);
            let store = &store;
            async move { store.approve(p.id, &env).await }
        };
        // A shared credential counts as neither approver: its holder may be either.
        let shared = ["token:admin-token", "insecure"];
        for actor in shared {
            assert_eq!(
                approve(actor).await.unwrap(),
                Decided::NamedApproverRequired
            );
        }
        assert_eq!(approve("user:a").await.unwrap(), Decided::AwaitingSecond);
        assert_eq!(decision_state(&pool, &p).await, "pending");
        assert_eq!(count(&pool, "remediation_commands", p.id).await, 0);
        for actor in shared {
            assert_eq!(
                approve(actor).await.unwrap(),
                Decided::NamedApproverRequired
            );
        }
        assert_eq!(count(&pool, "remediation_commands", p.id).await, 0);
        assert_eq!(approve("user:a").await.unwrap(), Decided::SameApprover);
        assert_eq!(count(&pool, "remediation_commands", p.id).await, 0);
        assert_eq!(approve("user:b").await.unwrap(), Decided::Done);
        assert_eq!(decision_state(&pool, &p).await, "approved");
        assert_eq!(count(&pool, "remediation_commands", p.id).await, 1);
        assert_eq!(
            approvers(&pool, &p).await,
            [
                ("first_approval".to_string(), "user:a".to_string()),
                ("approved".to_string(), "user:b".to_string())
            ]
        );
        // Below the tier one approval is enough.
        let safe = pending(&store).await;
        assert_eq!(
            store
                .approve(safe.id, &approval(&safe, RiskTier::Safe, "user:a"))
                .await
                .unwrap(),
            Decided::Done
        );
        drop_scratch_db(admin, pool, name).await;
    }

    /// #245 O3: the row lock lets exactly one of concurrent approvals queue.
    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn concurrent_approvals_queue_one() {
        let (admin, pool, name) = migrated_scratch_db().await;
        let store =
            RemediationStore::new(pool.clone()).with_second_approver(Some(RiskTier::Guarded));
        let guarded = |p: &RemediationProposal, user: &str| approval(p, RiskTier::Guarded, user);
        // Open the connections up front so both approvals' transactions really
        // overlap; otherwise the second is still connecting while the first commits.
        let warm = tokio::try_join!(pool.acquire(), pool.acquire(), pool.acquire()).unwrap();
        drop(warm);

        // (a) Two first approvals at once: one records, the other completes.
        // Repeated: one overlap can miss the race.
        for _ in 0..5 {
            let p = pending(&store).await;
            let (ea, eb) = (guarded(&p, "user:a"), guarded(&p, "user:b"));
            let (a, b) = tokio::join!(store.approve(p.id, &ea), store.approve(p.id, &eb));
            let mut got = [a.unwrap(), b.unwrap()];
            got.sort_by_key(|d| *d == Decided::Done);
            assert_eq!(got, [Decided::AwaitingSecond, Decided::Done]);
            assert_eq!(count(&pool, "remediation_commands", p.id).await, 1);
            let kinds: Vec<String> = approvers(&pool, &p)
                .await
                .into_iter()
                .map(|r| r.0)
                .collect();
            assert_eq!(kinds, ["first_approval", "approved"]);
        }

        // (b) Two second approvals at once: one queues, the other is refused.
        let p = pending(&store).await;
        assert_eq!(
            store.approve(p.id, &guarded(&p, "user:a")).await.unwrap(),
            Decided::AwaitingSecond
        );
        let (eb, ec) = (guarded(&p, "user:b"), guarded(&p, "user:c"));
        let (b, c) = tokio::join!(store.approve(p.id, &eb), store.approve(p.id, &ec));
        let mut got = [b.unwrap(), c.unwrap()];
        got.sort_by_key(|d| *d == Decided::Done);
        assert_eq!(got, [Decided::NotPending, Decided::Done]);
        assert_eq!(count(&pool, "remediation_commands", p.id).await, 1);
        let approved = approvers(&pool, &p)
            .await
            .into_iter()
            .filter(|r| r.0 == "approved")
            .count();
        assert_eq!(approved, 1);
        drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn dedup_concurrent_stores_make_one_proposal() {
        let pool = live().await;
        let p = fault();
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let (store, p) = (RemediationStore::new(pool.clone()), again(&p));
                tokio::spawn(async move { store.insert(p, String::new()).await })
            })
            .collect();
        let mut won = 0;
        for task in tasks {
            won += usize::from(task.await.unwrap().is_some());
        }
        assert_eq!(won, 1);
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn dedup_rolled_back_approval_keeps_the_claim() {
        let (admin, pool, name) = migrated_scratch_db().await;
        let store = RemediationStore::new(pool.clone());
        let p = fault();
        store.insert(p.clone(), String::new()).await.unwrap();
        // Fail the last statement of the approval transaction.
        for sql in [
            "CREATE FUNCTION boom() RETURNS trigger LANGUAGE plpgsql AS
                 $$ BEGIN RAISE EXCEPTION 'boom'; END $$",
            "CREATE TRIGGER boom BEFORE INSERT ON remediation_transitions
                 FOR EACH ROW WHEN (NEW.kind IN ('command_issued', 'rejected'))
                 EXECUTE FUNCTION boom()",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        let env = envelope(&p, &signer(), ApprovalRef::PolicyAuto);
        assert!(store.approve(p.id, &env).await.is_err());
        assert!(store.reject(p.id, "insecure", None).await.is_err());
        assert_eq!(count(&pool, "pending_faults", p.id).await, 1);
        assert_eq!(count(&pool, "remediation_commands", p.id).await, 0);
        assert_eq!(count(&pool, "remediation_transitions", p.id).await, 1);
        assert!(matches!(
            store.list(500, None, false).await.expect("list")[0].decision,
            Decision::Pending
        ));
        drop_scratch_db(admin, pool, name).await;
    }

    /// The auto transaction re-reads the silences under the lock, labels
    /// included, so a silence written after prepare still holds (#233, D6).
    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn silence_checked_inside_the_auto_transaction() {
        let (admin, pool, name) = migrated_scratch_db().await;
        let store = RemediationStore::new(pool.clone());
        let sig = signer();
        let silence = |matchers: serde_json::Value| crate::silence::SilenceSpec {
            kind: crate::silence::Kind::Silence,
            matchers: serde_json::from_value(matchers).unwrap(),
            starts_at: None,
            ends_at: Utc::now() + Duration::hours(1),
            reason: "patching".into(),
        };
        crate::db::create_silence(&pool, "t", &silence(serde_json::json!({"host": "h"})))
            .await
            .unwrap();
        let on = |host: &str| RemediationProposal {
            host: host.into(),
            agent_id: AgentId(Uuid::now_v7()),
            ..fault()
        };
        // Prepare saw no label silence, so it passes no labels.
        let none = BTreeMap::new();
        let auto = |p: RemediationProposal| {
            let env = envelope(&p, &sig, ApprovalRef::PolicyAuto);
            let store = &store;
            let none = &none;
            async move {
                let subject = Subject {
                    host: &p.host,
                    source: "failed_unit",
                    template: Some(&p.template_id),
                    namespace: None,
                    labels: none,
                };
                let id = p.id;
                let out = store
                    .insert_auto_approved(p.clone(), &env, String::new(), &no_limits(), &subject)
                    .await;
                (out, id)
            }
        };

        let (out, id) = auto(on("h")).await;
        assert_eq!(out, AutoOutcome::Skipped);
        assert_eq!(count(&pool, "remediation_commands", id).await, 0);
        assert_eq!(store.list(10, None, true).await.unwrap().len(), 1);

        let g = on("g");
        let (out, id) = auto(g.clone()).await;
        assert_eq!(out, AutoOutcome::Queued(id));

        crate::db::record_heartbeat(&pool, &crate::ingest::tests::heartbeat(g.agent_id.0, "g"))
            .await
            .unwrap();
        sqlx::query("INSERT INTO agent_labels (agent_id, key, value) VALUES ($1, 'env', 'prod')")
            .bind(g.agent_id.0)
            .execute(&pool)
            .await
            .unwrap();
        crate::db::create_silence(
            &pool,
            "t",
            &silence(serde_json::json!({"labels": {"env": "prod"}})),
        )
        .await
        .unwrap();
        let next = RemediationProposal {
            params: [("unit".to_string(), "other.service".to_string())].into(),
            ..again(&g)
        };
        let (out, id) = auto(next).await;
        assert_eq!(out, AutoOutcome::Skipped);
        assert_eq!(count(&pool, "remediation_commands", id).await, 0);
        drop_scratch_db(admin, pool, name).await;
    }

    #[test]
    fn unreadable_silences_hold_auto() {
        use PolicyDecision::*;
        let unreadable = || Err(anyhow::anyhow!("db down"));
        assert_eq!(hold_for_silence(Auto, &unreadable()), Approve);
        assert_eq!(hold_for_silence(Auto, &Ok(Some(Uuid::nil()))), Approve);
        assert_eq!(hold_for_silence(Auto, &Ok(None)), Auto);
        assert_eq!(hold_for_silence(Approve, &unreadable()), Approve);
        assert_eq!(hold_for_silence(Forbid, &Ok(Some(Uuid::nil()))), Forbid);
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn unverifiable_on_key_change() {
        let (admin, pool, name) = migrated_scratch_db().await;
        let store = RemediationStore::new(pool.clone());
        let (old, new) = (signer(), signer());
        let p = fault();
        let env = envelope(&p, &old, ApprovalRef::PolicyAuto);
        assert!(matches!(
            store
                .insert_auto_approved(p.clone(), &env, String::new(), &no_limits(), &no_silence())
                .await,
            AutoOutcome::Queued(_)
        ));

        assert_eq!(
            crate::db::expire_unverifiable(&pool, old.kids())
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            crate::db::expire_unverifiable(&pool, new.kids())
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            crate::db::expire_unverifiable(&pool, new.kids())
                .await
                .unwrap(),
            0
        );
        assert!(crate::db::pending_commands_for(&pool, p.agent_id.0)
            .await
            .unwrap()
            .is_empty());
        let last = store.transitions(p.id).await.unwrap().pop().unwrap();
        assert_eq!(
            (last.kind.as_str(), last.actor.as_str()),
            ("unverifiable", "system")
        );
        drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn frozen_fleet_refuses_approval_and_holds_commands() {
        let (admin, pool, name) = migrated_scratch_db().await;
        let store = RemediationStore::new(pool.clone());
        let (waiting, queued) = (fault(), fault());
        store.insert(waiting.clone(), String::new()).await.unwrap();
        let env = envelope(&queued, &signer(), ApprovalRef::PolicyAuto);
        assert!(matches!(
            store
                .insert_auto_approved(
                    queued.clone(),
                    &env,
                    String::new(),
                    &no_limits(),
                    &no_silence()
                )
                .await,
            AutoOutcome::Queued(_)
        ));
        sqlx::query(
            r#"INSERT INTO control_state (id, auto_remediation, "freeze", version, updated_by)
                       VALUES (1, false, true, 1, 'test')"#,
        )
        .execute(&pool)
        .await
        .unwrap();

        let env = envelope(&waiting, &signer(), ApprovalRef::PolicyAuto);
        assert_eq!(
            store.approve(waiting.id, &env).await.unwrap(),
            Decided::Frozen
        );
        assert_eq!(count(&pool, "pending_faults", waiting.id).await, 1);
        // A replica whose snapshot is stale: the fault is left for a human.
        for controls in [
            "auto_remediation = true",
            r#"auto_remediation = false, "freeze" = false"#,
        ] {
            sqlx::query(&format!("UPDATE control_state SET {controls}"))
                .execute(&pool)
                .await
                .unwrap();
            let held = fault();
            let held = RemediationProposal {
                params: [("unit".into(), format!("{}.service", held.id))].into(),
                ..held
            };
            let env = envelope(&held, &signer(), ApprovalRef::PolicyAuto);
            assert_eq!(
                store
                    .insert_auto_approved(
                        held.clone(),
                        &env,
                        String::new(),
                        &no_limits(),
                        &no_silence()
                    )
                    .await,
                AutoOutcome::Skipped
            );
            assert_eq!(count(&pool, "remediation_commands", held.id).await, 0);
            assert_eq!(count(&pool, "pending_faults", held.id).await, 1);
        }
        sqlx::query(r#"UPDATE control_state SET "freeze" = true"#)
            .execute(&pool)
            .await
            .unwrap();
        let agent = queued.agent_id.0;
        assert!(crate::db::pending_commands_for(&pool, agent)
            .await
            .unwrap()
            .is_empty());
        sqlx::query(r#"UPDATE control_state SET "freeze" = false"#)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            crate::db::pending_commands_for(&pool, agent)
                .await
                .unwrap()
                .len(),
            1
        );
        drop_scratch_db(admin, pool, name).await;
    }

    /// `fault()` for `unit`, proposed two hours ago: past the default limit.
    fn stale_fault(unit: &str) -> RemediationProposal {
        RemediationProposal {
            created_at: Utc::now() - chrono::Duration::hours(2),
            ..proposal(&[("unit", unit)])
        }
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn expire_stale_marks_only_old_pending_proposals() {
        let (admin, pool, name) = migrated_scratch_db().await;
        let store = RemediationStore::new(pool.clone());
        let (stale, decided, young) = (stale_fault("a.service"), stale_fault("b.service"), fault());
        for p in [&stale, &decided, &young] {
            store.insert(p.clone(), String::new()).await.unwrap();
        }
        assert_eq!(
            store.reject(decided.id, "insecure", None).await.unwrap(),
            Decided::Done
        );

        assert_eq!(store.expire_stale().await.unwrap(), 1);
        assert_eq!(store.expire_stale().await.unwrap(), 0);
        let records = store.list(500, None, false).await.expect("list");
        let decision = |id| {
            records
                .iter()
                .find(|r| r.proposal.id == id)
                .unwrap()
                .decision
                .clone()
        };
        assert!(matches!(decision(stale.id), Decision::Expired { .. }));
        assert!(matches!(decision(decided.id), Decision::Rejected { .. }));
        assert!(matches!(decision(young.id), Decision::Pending));
        assert_eq!(count(&pool, "pending_faults", stale.id).await, 0);
        assert_eq!(count(&pool, "pending_faults", young.id).await, 1);
        assert_eq!(count(&pool, "remediation_transitions", stale.id).await, 2);
        let last = store.transitions(stale.id).await.unwrap().pop().unwrap();
        assert_eq!(
            (last.kind.as_str(), last.actor.as_str()),
            ("expired", "system")
        );
        assert_eq!(last.detail, Some(serde_json::json!({ "ttl_secs": 3600 })));
        // A longer limit keeps a two-hour-old proposal.
        let patient = RemediationStore::new(pool.clone()).with_proposal_ttl(3 * 3600);
        patient
            .insert(stale_fault("c.service"), String::new())
            .await
            .unwrap();
        assert_eq!(patient.expire_stale().await.unwrap(), 0);
        drop_scratch_db(admin, pool, name).await;
    }

    /// Wait, at most 5 s, until `n` sessions of database `db` wait for a lock.
    pub(crate) async fn lock_waiters(admin: &PgPool, db: &str, n: i64) {
        for _ in 0..250 {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = $1 AND wait_event_type = 'Lock'",
            )
            .bind(db)
            .fetch_one(admin)
            .await
            .unwrap();
            if waiting >= n {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        // The race this sets up did not happen: fail here, not in a later assertion (#294).
        panic!("fewer than {n} sessions waited for a lock within 5 s");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn stale_approval_and_sweep_agree() {
        let (admin, pool, name) = migrated_scratch_db().await;
        let store = RemediationStore::new(pool.clone());
        let stale: Vec<_> = (0..8).map(|_| stale_fault("test.service")).collect();
        for p in &stale {
            store.insert(p.clone(), String::new()).await.unwrap();
        }
        // Hold every row until the sweep, then the approvals, wait on it: the sweep is
        // first in line, and each row is expired once, by the sweep or an approval.
        let mut held = pool.begin().await.unwrap();
        sqlx::query("SELECT FROM remediation_records FOR UPDATE")
            .execute(&mut *held)
            .await
            .unwrap();
        let sweep = tokio::spawn(async move { store.expire_stale().await.unwrap() });
        lock_waiters(&admin, &name, 1).await;
        let approvals: Vec<_> = stale
            .iter()
            .map(|p| {
                let (store, p) = (RemediationStore::new(pool.clone()), p.clone());
                let env = envelope(&p, &signer(), ApprovalRef::PolicyAuto);
                tokio::spawn(async move { store.approve(p.id, &env).await.unwrap() })
            })
            .collect();
        lock_waiters(&admin, &name, 9).await;
        held.commit().await.unwrap();
        for approval in approvals {
            assert_eq!(approval.await.unwrap(), Decided::Expired);
        }
        let swept = sweep.await.unwrap();
        // First in line, the sweep expires at least one row; on a busy host it may take all (#294).
        assert!(
            (1..=8).contains(&swept),
            "the sweep expires 1 to 8 rows: {swept}"
        );
        for p in &stale {
            assert_eq!(count(&pool, "remediation_commands", p.id).await, 0);
            assert_eq!(count(&pool, "pending_faults", p.id).await, 0);
            assert_eq!(count(&pool, "remediation_transitions", p.id).await, 2);
        }
        drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn migration_0007_backfill() {
        use ravn_core::{ActionStatus, ApprovalRef};
        let (admin, pool, name) = scratch_db().await;

        // Escapes, control and non-ASCII characters, and keys whose byte order
        // differs from a locale collation: SQL must encode them as serde does.
        let pending = proposal(&[
            (
                "unit",
                "a \"b\" \\ c\n\t\u{8}\u{c}\r\u{1}\u{1f}\u{7f} é 🐦 | /",
            ),
            ("B", "2"),
            ("a", "1"),
            ("_x", ""),
        ]);
        let no_params = proposal(&[]);
        // Same fault as `pending`, proposed later: the older one keeps the claim.
        let duplicate = RemediationProposal {
            id: Uuid::now_v7(),
            ..pending.clone()
        };
        let approved = proposal(&[("unit", "approved.service")]);
        let rejected = proposal(&[("unit", "rejected.service")]);
        let auto = proposal(&[("unit", "auto.service")]);

        let human = Decision::Approved {
            by: ApprovalRef::Human {
                user: "alice".into(),
                approved_at: at(1),
            },
        };
        let result = ActionResult {
            command_id: Uuid::now_v7(),
            status: ActionStatus::Succeeded,
            detail: None,
            observed_state: None,
            finished_at: at(2),
        };
        seed(&pool, &duplicate, &Decision::Pending, None, at(5), at(5)).await;
        seed(&pool, &pending, &Decision::Pending, None, at(0), at(0)).await;
        seed(&pool, &no_params, &Decision::Pending, None, at(0), at(0)).await;
        // `updated_at` was overwritten by the result, so it is not the approval time.
        seed(&pool, &approved, &human, Some(&result), at(0), at(3)).await;
        let no = Decision::Rejected {
            by: "bob".into(),
            at: at(1),
            reason: None,
        };
        seed(&pool, &rejected, &no, None, at(0), at(1)).await;
        let policy = Decision::Approved {
            by: ApprovalRef::PolicyAuto,
        };
        seed(&pool, &auto, &policy, None, at(0), at(0)).await;

        crate::db::migrate(&pool).await.expect("migrate 0007");

        for (p, want) in [
            (&pending, vec![("proposed", at(0))]),
            (
                &approved,
                vec![("proposed", at(0)), ("approved", at(1)), ("result", at(2))],
            ),
            (&rejected, vec![("proposed", at(0)), ("rejected", at(1))]),
            (&auto, vec![("proposed", at(0)), ("approved", at(0))]),
        ] {
            let got: Vec<(String, chrono::DateTime<Utc>, String, chrono::DateTime<Utc>)> =
                sqlx::query_as(
                    "SELECT kind, at, actor, proposal_created_at FROM remediation_transitions
                     WHERE proposal_id = $1 ORDER BY id",
                )
                .bind(p.id)
                .fetch_all(&pool)
                .await
                .expect("transitions");
            let want: Vec<_> = want
                .into_iter()
                .map(|(k, t)| (k.to_string(), t, "backfill".to_string(), p.created_at))
                .collect();
            assert_eq!(got, want, "{:?}", p.params);
        }

        let claims: std::collections::BTreeMap<String, Uuid> =
            sqlx::query_as("SELECT dedup_key, proposal_id FROM pending_faults")
                .fetch_all(&pool)
                .await
                .expect("pending_faults")
                .into_iter()
                .collect();
        let want = [&pending, &no_params]
            .map(|p| (DedupKey::from_proposal(p).0, p.id))
            .into_iter()
            .collect();
        assert_eq!(claims, want);

        sqlx::query("INSERT INTO control_state_audit (actor, old, new) VALUES ('t', '{}', '{}')")
            .execute(&pool)
            .await
            .expect("audit insert");
        for sql in [
            "UPDATE remediation_transitions SET actor = 'x'",
            "DELETE FROM remediation_transitions",
            "TRUNCATE remediation_transitions",
            "UPDATE control_state_audit SET actor = 'x'",
            "DELETE FROM control_state_audit",
            "TRUNCATE control_state_audit",
        ] {
            let err = sqlx::query(sql).execute(&pool).await.expect_err(sql);
            assert!(err.to_string().contains("append-only"), "{sql}: {err}");
        }

        // One command per proposal; control_state is seeded by the server, not here.
        let insert = "INSERT INTO remediation_commands
             (command_id, proposal_id, proposal_created_at, agent_id, envelope, expires_at)
             VALUES ($1, $2, now(), $2, '{}', now())";
        sqlx::query(insert)
            .bind(Uuid::now_v7())
            .bind(approved.id)
            .execute(&pool)
            .await
            .expect("command insert");
        sqlx::query(insert)
            .bind(Uuid::now_v7())
            .bind(approved.id)
            .execute(&pool)
            .await
            .expect_err("second command for one proposal");
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM control_state")
            .fetch_one(&pool)
            .await
            .expect("control_state");
        assert_eq!(rows, 0);

        drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn migration_0007_backfill_refuses_duplicate_proposal_id() {
        let (admin, pool, name) = scratch_db().await;
        let first = proposal(&[]);
        let second = RemediationProposal {
            created_at: at(9),
            ..first.clone()
        };
        seed(&pool, &first, &Decision::Pending, None, at(0), at(0)).await;
        seed(&pool, &second, &Decision::Pending, None, at(9), at(9)).await;

        let err = crate::db::migrate(&pool)
            .await
            .expect_err("0007 must abort");
        assert!(
            format!("{err:#}").contains("duplicated proposal_id"),
            "{err:#}"
        );
        let created: Option<String> =
            sqlx::query_scalar("SELECT to_regclass('remediation_transitions')::text")
                .fetch_one(&pool)
                .await
                .expect("regclass");
        assert_eq!(created, None, "an aborted migration leaves nothing behind");

        drop_scratch_db(admin, pool, name).await;
    }

    // ── Blast-radius limits (#229) ──────────────────────────────────────────

    /// A subject that no test silence matches; the tests that use it write none.
    pub(crate) fn no_silence() -> Subject<'static> {
        static NO_LABELS: BTreeMap<String, String> = BTreeMap::new();
        Subject {
            host: "",
            source: "",
            template: None,
            namespace: None,
            labels: &NO_LABELS,
        }
    }

    /// Limits no test on the shared database can reach.
    pub(crate) fn no_limits() -> BlastLimits {
        BlastLimits {
            max_auto: u32::MAX,
            window: std::time::Duration::from_secs(300),
            max_hosts: u32::MAX,
            max_percent: 100,
            group_label: None,
            max_recurred: u32::MAX,
        }
    }

    /// Queue `p` for `signature` as a policy approval; its command id.
    async fn queue(
        store: &RemediationStore,
        p: &RemediationProposal,
        signature: &str,
        limits: &BlastLimits,
    ) -> Uuid {
        let env = envelope(p, &signer(), ApprovalRef::PolicyAuto);
        let out = store
            .insert_auto_approved(p.clone(), &env, signature.into(), limits, &no_silence())
            .await;
        assert_eq!(out, AutoOutcome::Queued(p.id));
        env.command_id
    }

    /// The agent reports `status` for `command_id`, finished at `finished_at`.
    async fn report(
        store: &RemediationStore,
        p: &RemediationProposal,
        command_id: Uuid,
        status: ActionStatus,
        finished_at: chrono::DateTime<Utc>,
    ) -> ResultOutcome {
        let result = ActionResult {
            command_id,
            status,
            detail: None,
            observed_state: None,
            finished_at,
        };
        store
            .record_result(p.agent_id.0, "agent", &result)
            .await
            .unwrap()
    }

    async fn effectiveness(
        store: &RemediationStore,
        p: &RemediationProposal,
    ) -> Option<ravn_core::Effectiveness> {
        let records = store.list(500, None, false).await.unwrap();
        records
            .into_iter()
            .find(|r| r.proposal.id == p.id)
            .unwrap()
            .effectiveness
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn success_opens_a_soak_window() {
        use ravn_core::Effectiveness::*;
        let pool = blast_pool().await;
        let store = RemediationStore::new(pool.clone());
        let a = agent(&pool, None, false).await;
        let (ok, bad) = (on(a, "ok.service"), on(a, "bad.service"));
        let ok_cmd = queue(&store, &ok, "sig-ok", &no_limits()).await;
        let bad_cmd = queue(&store, &bad, "sig-bad", &no_limits()).await;
        let now = Utc::now();
        report(&store, &ok, ok_cmd, ActionStatus::Succeeded, now).await;
        report(&store, &bad, bad_cmd, ActionStatus::Failed, now).await;
        assert_eq!(effectiveness(&store, &ok).await, Some(Soaking));
        assert_eq!(effectiveness(&store, &bad).await, None);

        sqlx::query(
            "UPDATE remediation_records SET soak_until = now() - interval '1 second'
             WHERE proposal_id = $1",
        )
        .bind(ok.id)
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(effectiveness(&store, &ok).await, Some(Effective));
        // A duplicate result does not reopen the window.
        assert!(matches!(
            report(&store, &ok, ok_cmd, ActionStatus::Succeeded, Utc::now()).await,
            ResultOutcome::Duplicate
        ));
        assert_eq!(effectiveness(&store, &ok).await, Some(Effective));
    }

    /// A fault event of `host` that occurred at `at`.
    fn event_at(host: &str, at: chrono::DateTime<Utc>) -> Event {
        Event {
            host: host.into(),
            occurred_at: at,
            ..failed_unit_event("a.service")
        }
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn recurrence_marks_the_soaking_record_once() {
        use ravn_core::Effectiveness::*;
        let pool = blast_pool().await;
        let store = RemediationStore::new(pool.clone());
        let a = agent(&pool, None, false).await;
        let p = on(a, "a.service");
        let sig = "FailedUnit:a.service:failed";
        let cmd = queue(&store, &p, sig, &no_limits()).await;
        let finished = Utc::now() - chrono::Duration::seconds(60);
        report(&store, &p, cmd, ActionStatus::Succeeded, finished).await;

        let soak = chrono::Duration::seconds(DEFAULT_SOAK_SECS);
        for ev in [
            event_at("another-host", Utc::now()),
            event_at(&p.host, finished - chrono::Duration::seconds(1)),
            event_at(&p.host, finished + soak + chrono::Duration::seconds(1)),
        ] {
            assert_eq!(store.mark_recurrence(&ev, sig).await, Some(0));
        }
        assert_eq!(effectiveness(&store, &p).await, Some(Soaking));

        // Two replicas see the same event at the same time: one marks it.
        let other = PgPool::connect_with((*pool.connect_options()).clone())
            .await
            .unwrap();
        let replica = RemediationStore::new(other);
        let ev = event_at(&p.host, Utc::now());
        let (one, two) = tokio::join!(
            store.mark_recurrence(&ev, sig),
            replica.mark_recurrence(&ev, sig)
        );
        assert_eq!(one.unwrap() + two.unwrap(), 1);
        assert_eq!(effectiveness(&store, &p).await, Some(Recurred));
        assert_eq!(replica.mark_recurrence(&ev, sig).await, Some(0));

        let recurred: Vec<_> = store
            .transitions(p.id)
            .await
            .unwrap()
            .into_iter()
            .filter(|t| t.kind == "recurred")
            .collect();
        assert_eq!(recurred.len(), 1);
        assert_eq!(recurred[0].actor, "system");
        let detail = recurred[0].detail.as_ref().unwrap();
        assert_eq!(detail["event_id"], ev.id.to_string());
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn recurred_fault_falls_back_to_approve() {
        let pool = blast_pool().await;
        let store = RemediationStore::new(pool.clone());
        let limits = BlastLimits {
            max_recurred: 1,
            ..no_limits()
        };
        let a = agent(&pool, None, false).await;
        let sig = "FailedUnit:a.service:failed";
        let first = on(a, "a.service");
        let cmd = queue(&store, &first, sig, &limits).await;
        let finished = Utc::now() - chrono::Duration::seconds(60);
        report(&store, &first, cmd, ActionStatus::Succeeded, finished).await;
        assert_eq!(
            store
                .mark_recurrence(&event_at(&first.host, Utc::now()), sig)
                .await,
            Some(1)
        );

        // The fault came back: the next auto decision for it waits for a human.
        let held = again(&first);
        let env = envelope(&held, &signer(), ApprovalRef::PolicyAuto);
        assert_eq!(
            store
                .insert_auto_approved(held.clone(), &env, sig.into(), &limits, &no_silence())
                .await,
            AutoOutcome::Held(Hold::Ineffective)
        );
        assert_eq!(decision_state(&pool, &held).await, "pending");
        // Another fault on the same host still auto-runs.
        queue(
            &store,
            &on(a, "b.service"),
            "FailedUnit:b.service:failed",
            &limits,
        )
        .await;

        // A human approves it, it succeeds and soaks clean: auto is back.
        let human = envelope(
            &held,
            &signer(),
            ApprovalRef::Human {
                user: "alice".into(),
                approved_at: Utc::now(),
            },
        );
        assert_eq!(store.approve(held.id, &human).await.unwrap(), Decided::Done);
        report(
            &store,
            &held,
            human.command_id,
            ActionStatus::Succeeded,
            Utc::now(),
        )
        .await;
        sqlx::query(
            "UPDATE remediation_records SET soak_until = now() - interval '1 second'
             WHERE proposal_id = $1",
        )
        .bind(held.id)
        .execute(&pool)
        .await
        .unwrap();
        queue(&store, &again(&first), sig, &limits).await;
    }

    /// A migrated pool on a schema of its own, so no other test's commands count.
    async fn blast_pool() -> PgPool {
        let pool = crate::db::tests::own_schema().await;
        crate::db::migrate(&pool).await.expect("migrate");
        pool
    }

    /// A reporting agent, optionally labelled and optionally silent.
    async fn agent(pool: &PgPool, label: Option<(&str, &str)>, silent: bool) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO agents (agent_id, host, silent_since)
             VALUES ($1, $2, CASE WHEN $3 THEN now() END)",
        )
        .bind(id)
        .bind(format!("h-{id}"))
        .bind(silent)
        .execute(pool)
        .await
        .unwrap();
        if let Some((key, value)) = label {
            sqlx::query("INSERT INTO agent_labels (agent_id, key, value) VALUES ($1, $2, $3)")
                .bind(id)
                .bind(key)
                .bind(value)
                .execute(pool)
                .await
                .unwrap();
        }
        id
    }

    /// A fault of `unit` on `agent`, detected now.
    fn on(agent: Uuid, unit: &str) -> RemediationProposal {
        RemediationProposal {
            created_at: Utc::now(),
            agent_id: AgentId(agent),
            host: format!("h-{agent}"),
            ..proposal(&[("unit", unit)])
        }
    }

    async fn auto(
        store: &RemediationStore,
        p: &RemediationProposal,
        limits: &BlastLimits,
    ) -> AutoOutcome {
        let env = envelope(p, &signer(), ApprovalRef::PolicyAuto);
        store
            .insert_auto_approved(p.clone(), &env, String::new(), limits, &no_silence())
            .await
    }

    async fn decision_state(pool: &PgPool, p: &RemediationProposal) -> String {
        sqlx::query_scalar("SELECT decision_state FROM remediation_records WHERE proposal_id = $1")
            .bind(p.id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    /// The same event handled by another replica: a new proposal id.
    fn replayed(p: &RemediationProposal) -> RemediationProposal {
        RemediationProposal {
            id: Uuid::now_v7(),
            ..p.clone()
        }
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn breaker_survives_a_restart() {
        let pool = blast_pool().await;
        let limits = BlastLimits {
            max_auto: 2,
            ..no_limits()
        };
        let a = agent(&pool, None, false).await;
        // Only policy approvals count: a human approval and a pending proposal do not.
        let human = Decision::Approved {
            by: ApprovalRef::Human {
                user: "alice".into(),
                approved_at: Utc::now(),
            },
        };
        seed(
            &pool,
            &on(a, "human.service"),
            &human,
            None,
            Utc::now(),
            Utc::now(),
        )
        .await;
        let waiting = on(a, "waiting.service");
        seed(
            &pool,
            &waiting,
            &Decision::Pending,
            None,
            Utc::now(),
            Utc::now(),
        )
        .await;
        let store = RemediationStore::new(pool.clone());
        let first = on(a, "one.service");
        let second = on(a, "two.service");
        assert!(matches!(
            auto(&store, &first, &limits).await,
            AutoOutcome::Queued(_)
        ));
        assert!(matches!(
            auto(&store, &second, &limits).await,
            AutoOutcome::Queued(_)
        ));

        // A restart, or another replica: a new pool and store.
        let other = PgPool::connect_with((*pool.connect_options()).clone())
            .await
            .unwrap();
        let store = RemediationStore::new(other.clone());
        let third = on(a, "three.service");
        assert_eq!(
            auto(&store, &third, &limits).await,
            AutoOutcome::Held(Hold::Breaker)
        );
        assert_eq!(decision_state(&pool, &third).await, "pending");
        // The second event again, as another replica builds it: nothing new.
        assert_eq!(
            auto(&store, &replayed(&second), &limits).await,
            AutoOutcome::Skipped
        );

        sqlx::query("UPDATE remediation_records SET inserted_at = now() - interval '1 hour'")
            .execute(&pool)
            .await
            .unwrap();
        assert!(matches!(
            auto(&store, &on(a, "four.service"), &limits).await,
            AutoOutcome::Queued(_)
        ));
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn fleet_cap_holds_extra_hosts() {
        let pool = blast_pool().await;
        let limits = BlastLimits {
            max_hosts: 2,
            ..no_limits()
        };
        let store = RemediationStore::new(pool.clone());
        let (a, b, c) = (
            agent(&pool, None, false).await,
            agent(&pool, None, false).await,
            agent(&pool, None, false).await,
        );
        assert!(matches!(
            auto(&store, &on(a, "x.service"), &limits).await,
            AutoOutcome::Queued(_)
        ));
        assert!(matches!(
            auto(&store, &on(b, "x.service"), &limits).await,
            AutoOutcome::Queued(_)
        ));
        let held = on(c, "x.service");
        assert_eq!(
            auto(&store, &held, &limits).await,
            AutoOutcome::Held(Hold::FleetCap)
        );
        assert_eq!(decision_state(&pool, &held).await, "pending");
        // The fault already waits for a human: nothing new.
        assert_eq!(
            auto(&store, &replayed(&held), &limits).await,
            AutoOutcome::Skipped
        );

        sqlx::query("UPDATE remediation_commands SET completed_at = now() WHERE agent_id = $1")
            .bind(a)
            .execute(&pool)
            .await
            .unwrap();
        assert!(matches!(
            auto(&store, &on(c, "y.service"), &limits).await,
            AutoOutcome::Queued(_)
        ));
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn group_cap_follows_the_label() {
        let pool = blast_pool().await;
        let limits = BlastLimits {
            max_percent: 50,
            group_label: Some("role".into()),
            ..no_limits()
        };
        let store = RemediationStore::new(pool.clone());
        let web = Some(("role", "web"));
        let w1 = agent(&pool, web, false).await;
        let w2 = agent(&pool, web, false).await;
        agent(&pool, web, true).await;
        agent(&pool, web, true).await;
        let d1 = agent(&pool, Some(("role", "db")), false).await;
        let u1 = agent(&pool, None, false).await;
        let u2 = agent(&pool, None, false).await;
        // Two reporting web hosts at 50 %: one under remediation at a time.
        assert!(matches!(
            auto(&store, &on(w1, "x.service"), &limits).await,
            AutoOutcome::Queued(_)
        ));
        assert_eq!(
            auto(&store, &on(w2, "x.service"), &limits).await,
            AutoOutcome::Held(Hold::GroupCap)
        );
        assert!(matches!(
            auto(&store, &on(d1, "x.service"), &limits).await,
            AutoOutcome::Queued(_)
        ));
        // Hosts without the label form one group.
        assert!(matches!(
            auto(&store, &on(u1, "x.service"), &limits).await,
            AutoOutcome::Queued(_)
        ));
        assert_eq!(
            auto(&store, &on(u2, "x.service"), &limits).await,
            AutoOutcome::Held(Hold::GroupCap)
        );
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn auto_approvals_wait_for_the_lock() {
        let pool = blast_pool().await;
        let limits = BlastLimits {
            max_hosts: 1,
            ..no_limits()
        };
        let (a, b) = (
            agent(&pool, None, false).await,
            agent(&pool, None, false).await,
        );
        // Another replica holds the lock while it queues a command for b.
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(229, hashtext(current_schema()))")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO remediation_commands
                 (command_id, proposal_id, proposal_created_at, agent_id, envelope, expires_at)
             VALUES (gen_random_uuid(), gen_random_uuid(), now(), $1, '{}', now() + interval '10 minutes')",
        )
        .bind(b)
        .execute(&mut *tx)
        .await
        .unwrap();

        let store = RemediationStore::new(pool.clone());
        let mut call =
            tokio::spawn(async move { auto(&store, &on(a, "x.service"), &limits).await });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(300), &mut call)
                .await
                .is_err(),
            "the auto-approval must wait for the lock"
        );
        tx.commit().await.unwrap();
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(5), call)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(outcome, AutoOutcome::Held(Hold::FleetCap));
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn a_stalled_lock_holder_fails_closed() {
        let pool = blast_pool().await;
        let a = agent(&pool, None, false).await;
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(229, hashtext(current_schema()))")
            .execute(&mut *tx)
            .await
            .unwrap();
        let store = RemediationStore::new(pool.clone());
        let p = on(a, "x.service");
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            auto(&store, &p, &no_limits()),
        )
        .await
        .expect("the lock wait must time out");
        assert_eq!(outcome, AutoOutcome::Failed);
        tx.rollback().await.unwrap();
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM remediation_records")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(rows, 0, "nothing is recorded or queued");
    }
}
