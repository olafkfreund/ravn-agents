//! Declarative, default-deny remediation policy engine (#116).
//!
//! Prepare (in `remediation.rs`) matches a curated [`Template`] to a fault; this
//! module decides *what happens next* without the LLM ever touching the choice.
//! A per-environment policy file (`RAVN_POLICY_FILE`, optional) maps
//! `{risk_tier × scope}` to one of [`PolicyDecision::Auto`],
//! [`PolicyDecision::Approve`], or [`PolicyDecision::Forbid`]:
//!
//! - `auto` → the control plane immediately signs and enqueues the command and
//!   records the action as approved-by-[`ApprovalRef::PolicyAuto`];
//! - `approve` → the manual-approval path (a pending proposal — the P1 default);
//! - `forbid` → no proposal is produced at all.
//!
//! **Default-deny:** anything not explicitly matched by an `auto` rule requires
//! approval. With no policy file set, every match is `approve` — P1 behaviour is
//! exactly preserved. Three hard guardrails sit on top of the rules:
//!
//! 1. **Kill switch and freeze** (#169): auto-remediation off, or the fleet
//!    frozen, forces every decision to `approve`, fleet-wide. Both live in the
//!    `control_state` row (seeded from `RAVN_REMEDIATION_AUTO`, default off),
//!    mirrored here as a [`ControlSnapshot`].
//! 2. **Only `safe` auto-executes** — an `auto` rule for `guarded` or
//!    `dangerous` is downgraded to `approve` and warned about at load (#169).
//! 3. **Blast-radius limits** (#229): a per-`(host, template)` circuit breaker
//!    on auto-executions within a sliding window, a fleet cap on hosts under
//!    remediation and a cap per label group. They are checked in Postgres when
//!    the command is queued (`db::insert_auto_approved_remediation`), so they
//!    hold across restarts and replicas; a reached limit leaves the decision
//!    pending for a human. Checked first: a fault whose remediation on this
//!    host recurred inside its soak window since the last effective one (#234).
//!
//! Policy-file *signing* (so a tampered policy cannot silently widen
//! auto-execution) is a follow-up; this PR covers evaluation, the auto path, the
//! circuit breaker, and the kill switch.

use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use ravn_core::RiskTier;
use serde::Deserialize;

/// What policy decides should happen to a matched remediation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDecision {
    /// Sign and enqueue the command immediately (approved by `policy:auto`).
    Auto,
    /// Record a pending proposal for a human to approve (the default).
    Approve,
    /// Produce nothing — this remediation is not permitted in this environment.
    Forbid,
}

/// One declarative policy rule: a `{tier × scope}` match mapped to a decision.
/// Scope is deliberately simple — an optional host glob plus the tier. A rule
/// with no `host` matches every host.
#[derive(Debug, Clone, Deserialize)]
pub struct PolicyRule {
    /// Optional host glob (e.g. `web-*`, `*.prod`). Absent → matches any host.
    #[serde(default)]
    pub host: Option<String>,
    /// The risk tier this rule applies to.
    pub tier: RiskTier,
    /// The decision to take when the rule matches.
    pub decision: PolicyDecision,
}

impl PolicyRule {
    /// Whether this rule applies to `(host, tier)`.
    fn matches(&self, host: &str, tier: RiskTier) -> bool {
        self.tier == tier
            && self
                .host
                .as_deref()
                .map(|g| glob_match(g, host))
                .unwrap_or(true)
    }
}

/// The declarative policy: an ordered list of rules. The **first** matching rule
/// wins; an unmatched `{host, tier}` defaults to [`PolicyDecision::Approve`]
/// (default-deny — nothing auto-executes unless a rule says so).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Policy {
    #[serde(default, rename = "rule")]
    rules: Vec<PolicyRule>,
}

impl Policy {
    /// Load and parse a policy TOML file. A missing file yields the default
    /// (empty) policy — every match becomes `approve`, exactly P1 behaviour.
    pub fn load_file(path: &Path) -> anyhow::Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => {
                let policy: Policy = toml::from_str(&text)
                    .map_err(|e| anyhow::anyhow!("parsing policy {}: {e}", path.display()))?;
                for rule in &policy.rules {
                    if rule.decision == PolicyDecision::Auto && rule.tier != RiskTier::Safe {
                        tracing::warn!(
                            tier = ?rule.tier,
                            host = rule.host.as_deref().unwrap_or("*"),
                            "policy rule auto-approves a non-safe tier; it has no effect (only `safe` auto-executes)"
                        );
                    }
                }
                tracing::info!(
                    count = policy.rules.len(),
                    path = %path.display(),
                    "loaded remediation policy"
                );
                Ok(policy)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                tracing::info!(
                    path = %path.display(),
                    "no policy file; all remediations require approval (default-deny)"
                );
                Ok(Self::default())
            }
            Err(e) => Err(e.into()),
        }
    }

    /// The raw rule decision for `(host, tier)` before any guardrail is applied.
    /// First matching rule wins; no match → `approve` (default-deny).
    fn decide(&self, host: &str, tier: RiskTier) -> PolicyDecision {
        self.rules
            .iter()
            .find(|r| r.matches(host, tier))
            .map(|r| r.decision)
            .unwrap_or(PolicyDecision::Approve)
    }
}

/// The runtime controls as last read from the database (#169).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlSnapshot {
    pub auto_remediation: bool,
    pub freeze: bool,
    /// Bumped by every change; orders concurrent refreshes and writes.
    pub version: i64,
}

/// The blast-radius limits on auto-execution, checked in Postgres when the
/// command is queued (#229). The derived default is zero everywhere, which
/// holds every auto decision: fail closed.
#[derive(Debug, Clone, Default)]
pub struct BlastLimits {
    /// Most policy auto-approvals per `(host, template)` within `window`.
    pub max_auto: u32,
    pub window: Duration,
    /// Most other hosts with an outstanding command.
    pub max_hosts: u32,
    /// Most other members of the label group under remediation, in percent of
    /// its reporting members (at least one); `100` turns the cap off.
    pub max_percent: u32,
    /// The agent label key that forms groups; `None` = the whole fleet.
    pub group_label: Option<String>,
    /// Most recurred remediations of one fault on one host since its last
    /// effective one (#234).
    pub max_recurred: u32,
}

/// What Postgres counted for one auto-approval (#229).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BlastCounts {
    /// Policy auto-approvals for this `(host, template)` within the window.
    pub host_hits: i64,
    /// Other agents with an outstanding command.
    pub fleet_busy: i64,
    /// Reporting (non-silent) agents in the target's label group.
    pub group_size: i64,
    /// Other members of that group with an outstanding command.
    pub group_busy: i64,
    /// Recurred remediations of this fault since its last effective one (#234).
    pub recurred: i64,
}

/// Why an auto decision was held for a human (#229).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hold {
    /// The fault came back after its remediation (#234).
    Ineffective,
    Breaker,
    FleetCap,
    GroupCap,
}

impl Hold {
    /// The trip event's title prefix.
    pub fn label(self) -> &'static str {
        match self {
            Hold::Ineffective => "Remediation ineffective",
            Hold::Breaker => "Circuit breaker tripped",
            Hold::FleetCap => "Fleet blast-radius cap reached",
            Hold::GroupCap => "Group blast-radius cap reached",
        }
    }
}

impl BlastLimits {
    /// The first limit `c` reaches: an ineffective fix, then breaker, then
    /// fleet cap, then group cap.
    pub fn hold(&self, c: BlastCounts) -> Option<Hold> {
        if c.recurred >= i64::from(self.max_recurred) {
            return Some(Hold::Ineffective);
        }
        if c.host_hits >= i64::from(self.max_auto) {
            return Some(Hold::Breaker);
        }
        if c.fleet_busy >= i64::from(self.max_hosts) {
            return Some(Hold::FleetCap);
        }
        let group_cap = (c.group_size * i64::from(self.max_percent) / 100).max(1);
        if self.max_percent < 100 && c.group_busy >= group_cap {
            return Some(Hold::GroupCap);
        }
        None
    }
}

/// The full policy engine: the declarative [`Policy`], the runtime controls,
/// and the blast-radius limits the database checks. Shared via `Arc` in
/// `AppState`; [`Self::evaluate`] is the single decision entry point.
pub struct PolicyEngine {
    policy: Policy,
    control: Mutex<ControlSnapshot>,
    limits: BlastLimits,
}

impl PolicyEngine {
    /// Build the engine from a policy, the auto setting and the limits.
    /// `auto_enabled` holds until the stored control state is applied.
    pub fn new(policy: Policy, auto_enabled: bool, limits: BlastLimits) -> Self {
        let control = ControlSnapshot {
            auto_remediation: auto_enabled,
            freeze: false,
            version: 0,
        };
        Self {
            policy,
            control: Mutex::new(control),
            limits,
        }
    }

    /// The blast-radius limits the database checks on every auto-approval.
    pub fn limits(&self) -> &BlastLimits {
        &self.limits
    }

    /// The controls currently in force.
    pub fn control(&self) -> ControlSnapshot {
        *self.control.lock().expect("control state poisoned")
    }

    /// Adopt `next` unless a newer or equal version is already in force, so a
    /// slow refresh can never undo a later change.
    pub fn apply_if_newer(&self, next: ControlSnapshot) {
        let mut control = self.control.lock().expect("control state poisoned");
        if next.version > control.version {
            *control = next;
        }
    }

    /// Decide what to do with a matched remediation, applying the in-process
    /// guardrails: kill switch → safe-only auto → policy rule. The blast-radius
    /// limits are checked in Postgres when an `auto` command is queued (#229).
    pub fn evaluate(&self, host: &str, tier: RiskTier, template_id: &str) -> PolicyDecision {
        // Kill switch and freeze force everything to manual approval.
        let control = self.control();
        if !control.auto_remediation || control.freeze {
            return match self.policy.decide(host, tier) {
                PolicyDecision::Forbid => PolicyDecision::Forbid,
                _ => PolicyDecision::Approve,
            };
        }

        let mut decision = self.policy.decide(host, tier);

        // Only `safe` auto-executes (#169): `guarded` and `dangerous` always
        // wait for a human, regardless of the rule.
        if decision == PolicyDecision::Auto && tier != RiskTier::Safe {
            tracing::warn!(
                host,
                template = template_id,
                ?tier,
                "policy auto for non-safe tier downgraded to approve"
            );
            decision = PolicyDecision::Approve;
        }

        decision
    }
}

/// Minimal glob match supporting `*` (any run, including empty) and `?` (one
/// char) — enough for host scopes like `web-*` or `*.prod` without pulling in a
/// glob dependency. Matching is over bytes; hostnames are ASCII.
pub(crate) fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    // Classic two-pointer wildcard match with backtracking on `*`.
    let (mut pi, mut ti) = (0, 0);
    let (mut star, mut star_ti) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine(toml_src: &str, auto_enabled: bool, max_auto: u32) -> PolicyEngine {
        let policy: Policy = toml::from_str(toml_src).expect("parse policy");
        PolicyEngine::new(
            policy,
            auto_enabled,
            BlastLimits {
                max_auto,
                window: Duration::from_secs(60),
                ..Default::default()
            },
        )
    }

    /// Shorthand for [`PolicyEngine::evaluate`].
    fn decide(eng: &PolicyEngine, host: &str, tier: RiskTier, tmpl: &str) -> PolicyDecision {
        eng.evaluate(host, tier, tmpl)
    }

    #[test]
    fn blast_limits_hold_in_order() {
        let limits = BlastLimits {
            max_auto: 2,
            max_hosts: 3,
            max_percent: 25,
            max_recurred: 1,
            ..Default::default()
        };
        let c = |host_hits, fleet_busy, group_size, group_busy| BlastCounts {
            host_hits,
            fleet_busy,
            group_size,
            group_busy,
            recurred: 0,
        };
        assert_eq!(limits.hold(c(0, 0, 0, 0)), None);
        assert_eq!(limits.hold(c(2, 0, 0, 0)), Some(Hold::Breaker));
        assert_eq!(limits.hold(c(2, 9, 0, 0)), Some(Hold::Breaker));
        assert_eq!(limits.hold(c(0, 3, 0, 0)), Some(Hold::FleetCap));
        assert_eq!(limits.hold(c(0, 0, 8, 1)), None);
        assert_eq!(limits.hold(c(0, 0, 8, 2)), Some(Hold::GroupCap));
        assert_eq!(limits.hold(c(0, 0, 1, 0)), None);
        // At least one: a group of one is capped at one other busy member.
        assert_eq!(limits.hold(c(0, 0, 1, 1)), Some(Hold::GroupCap));
        let off = BlastLimits {
            max_percent: 100,
            ..limits.clone()
        };
        assert_eq!(off.hold(c(0, 0, 1, 5)), None);
        // An ineffective fix holds first (#234).
        let recurred = BlastCounts {
            recurred: 1,
            ..c(0, 0, 0, 0)
        };
        assert_eq!(limits.hold(recurred), Some(Hold::Ineffective));
        let both = BlastCounts {
            recurred: 1,
            ..c(2, 0, 0, 0)
        };
        assert_eq!(limits.hold(both), Some(Hold::Ineffective));
        // The derived default holds everything: fail closed.
        assert_eq!(
            BlastLimits::default().hold(BlastCounts::default()),
            Some(Hold::Ineffective)
        );
    }

    #[test]
    fn example_policy_file_loads_and_behaves() {
        let path = std::path::Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../policy/example.toml"
        ));
        let policy = Policy::load_file(path).expect("load example policy");
        let eng = PolicyEngine::new(
            policy,
            true,
            BlastLimits {
                max_auto: 5,
                window: Duration::from_secs(60),
                ..Default::default()
            },
        );
        // web-* safe → auto; db-* dangerous → forbid; guarded → approve.
        assert_eq!(
            decide(&eng, "web-1", RiskTier::Safe, "t"),
            PolicyDecision::Auto
        );
        assert_eq!(
            decide(&eng, "db-1", RiskTier::Dangerous, "t"),
            PolicyDecision::Forbid
        );
        assert_eq!(
            decide(&eng, "any-host", RiskTier::Guarded, "t"),
            PolicyDecision::Approve
        );
        // A missing file is the default-deny policy: everything approves.
        let missing = Policy::load_file(std::path::Path::new("/no/such/policy.toml")).unwrap();
        let eng = PolicyEngine::new(
            missing,
            true,
            BlastLimits {
                max_auto: 5,
                window: Duration::from_secs(60),
                ..Default::default()
            },
        );
        assert_eq!(
            decide(&eng, "web-1", RiskTier::Safe, "t"),
            PolicyDecision::Approve
        );
    }

    #[test]
    fn glob_matches_host_scopes() {
        assert!(glob_match("*", "anything"));
        assert!(glob_match("web-*", "web-1"));
        assert!(glob_match("*.prod", "db.prod"));
        assert!(glob_match("host-?", "host-1"));
        assert!(!glob_match("web-*", "db-1"));
        assert!(!glob_match("host-?", "host-12"));
        assert!(glob_match("exact", "exact"));
        assert!(!glob_match("exact", "exacts"));
    }

    #[test]
    fn default_deny_with_no_rules_is_approve() {
        let eng = engine("", true, 5);
        assert_eq!(
            decide(&eng, "host-1", RiskTier::Safe, "t"),
            PolicyDecision::Approve
        );
    }

    #[test]
    fn auto_rule_auto_executes() {
        let eng = engine(
            r#"[[rule]]
               tier = "safe"
               decision = "auto""#,
            true,
            5,
        );
        assert_eq!(
            decide(&eng, "host-1", RiskTier::Safe, "t"),
            PolicyDecision::Auto
        );
    }

    #[test]
    fn forbid_rule_produces_forbid() {
        let eng = engine(
            r#"[[rule]]
               tier = "guarded"
               decision = "forbid""#,
            true,
            5,
        );
        assert_eq!(
            decide(&eng, "host-1", RiskTier::Guarded, "t"),
            PolicyDecision::Forbid
        );
    }

    #[test]
    fn host_glob_scopes_a_rule() {
        let eng = engine(
            r#"[[rule]]
               host = "web-*"
               tier = "safe"
               decision = "auto""#,
            true,
            5,
        );
        assert_eq!(
            decide(&eng, "web-1", RiskTier::Safe, "t"),
            PolicyDecision::Auto
        );
        // Different host falls through to default-deny (approve).
        assert_eq!(
            decide(&eng, "db-1", RiskTier::Safe, "t"),
            PolicyDecision::Approve
        );
    }

    #[test]
    fn first_matching_rule_wins() {
        let eng = engine(
            r#"[[rule]]
               host = "web-1"
               tier = "safe"
               decision = "forbid"
               [[rule]]
               tier = "safe"
               decision = "auto""#,
            true,
            5,
        );
        assert_eq!(
            decide(&eng, "web-1", RiskTier::Safe, "t"),
            PolicyDecision::Forbid
        );
        assert_eq!(
            decide(&eng, "web-2", RiskTier::Safe, "t"),
            PolicyDecision::Auto
        );
    }

    #[test]
    fn dangerous_never_auto_executes() {
        let eng = engine(
            r#"[[rule]]
               tier = "dangerous"
               decision = "auto""#,
            true,
            5,
        );
        // Even an explicit `auto` rule is downgraded for the dangerous tier.
        assert_eq!(
            decide(&eng, "host-1", RiskTier::Dangerous, "t"),
            PolicyDecision::Approve
        );
    }

    #[test]
    fn guarded_never_auto_executes() {
        let eng = engine(
            r#"[[rule]]
               tier = "guarded"
               decision = "auto"
               [[rule]]
               tier = "safe"
               decision = "auto""#,
            true,
            5,
        );
        // Only `safe` may auto-execute (#169 O6); guarded waits for a human.
        assert_eq!(
            decide(&eng, "host-1", RiskTier::Guarded, "t"),
            PolicyDecision::Approve
        );
        assert_eq!(
            decide(&eng, "host-1", RiskTier::Safe, "t"),
            PolicyDecision::Auto
        );
    }

    #[test]
    fn kill_switch_forces_approve_but_keeps_forbid() {
        let eng = engine(
            r#"[[rule]]
               tier = "safe"
               decision = "auto"
               [[rule]]
               tier = "guarded"
               decision = "forbid""#,
            false, // kill switch: auto disabled
            5,
        );
        // `auto` is forced to `approve` …
        assert_eq!(
            decide(&eng, "host-1", RiskTier::Safe, "t"),
            PolicyDecision::Approve
        );
        // … but `forbid` still forbids (kill switch never widens execution).
        assert_eq!(
            decide(&eng, "host-1", RiskTier::Guarded, "t"),
            PolicyDecision::Forbid
        );
    }

    #[test]
    fn control_snapshot_ignores_older_version() {
        let eng = engine(
            r#"[[rule]]
               tier = "safe"
               decision = "auto""#,
            false,
            5,
        );
        let snap = |auto_remediation, freeze, version| ControlSnapshot {
            auto_remediation,
            freeze,
            version,
        };
        let safe = || decide(&eng, "host-1", RiskTier::Safe, "t");

        eng.apply_if_newer(snap(true, false, 2));
        assert_eq!(safe(), PolicyDecision::Auto);
        eng.apply_if_newer(snap(true, true, 3));
        assert_eq!(safe(), PolicyDecision::Approve, "frozen");
        // A refresh that read before the freeze arrives late.
        eng.apply_if_newer(snap(true, false, 2));
        eng.apply_if_newer(snap(true, false, 3));
        assert_eq!(eng.control(), snap(true, true, 3));
    }
}
