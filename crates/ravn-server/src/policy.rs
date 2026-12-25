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
//! 3. **Circuit breaker / rate limit**: a per-`(host, template)` cap on
//!    auto-executions within a sliding window. Once exceeded, further `auto`
//!    decisions for that pair are downgraded to `approve` (escalated to a human)
//!    until the window drains — this kills restart storms and flapping.
//!
//! Policy-file *signing* (so a tampered policy cannot silently widen
//! auto-execution) is a follow-up; this PR covers evaluation, the auto path, the
//! circuit breaker, and the kill switch.
//!
//! **#149:** `evaluate` now returns [`EvaluateResult`] which also carries the
//! `breaker_tripped` flag so the call site can increment the metric and emit a
//! self-observability Ravn event without the engine needing its own I/O.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Utc};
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

/// The result of [`PolicyEngine::evaluate`].
///
/// The decision is final. `breaker_tripped` is `true` when the circuit
/// breaker was the reason an `auto` rule was downgraded to `approve`; the
/// call site should increment the metric and emit a self-observability event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluateResult {
    pub decision: PolicyDecision,
    /// Set when the circuit breaker fired on this call.
    pub breaker_tripped: bool,
    /// Set when the breaker could not track this key (table full or host too
    /// long), so `auto` was downgraded to `approve` without a trip (#193).
    pub breaker_full: bool,
}

/// The runtime controls as last read from the database (#169).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlSnapshot {
    pub auto_remediation: bool,
    pub freeze: bool,
    /// Bumped by every change; orders concurrent refreshes and writes.
    pub version: i64,
}

/// The full policy engine: the declarative [`Policy`], the runtime controls,
/// and the per-`(host, template)` circuit breaker. Shared via `Arc` in
/// `AppState`; [`Self::evaluate`] is the single decision entry point.
pub struct PolicyEngine {
    policy: Policy,
    control: Mutex<ControlSnapshot>,
    breaker: CircuitBreaker,
}

impl PolicyEngine {
    /// Build the engine from a policy and the auto/circuit-breaker settings.
    /// `auto_enabled` holds until the stored control state is applied.
    pub fn new(policy: Policy, auto_enabled: bool, max_auto: u32, window: Duration) -> Self {
        let control = ControlSnapshot {
            auto_remediation: auto_enabled,
            freeze: false,
            version: 0,
        };
        Self {
            policy,
            control: Mutex::new(control),
            breaker: CircuitBreaker::new(max_auto, window),
        }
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

    /// Decide what to do with a matched remediation, applying every guardrail:
    /// kill switch → safe-only auto → policy rule → circuit breaker.
    ///
    /// The returned [`EvaluateResult`] is final. `breaker_tripped` is `true`
    /// when the circuit breaker downgraded `auto` → `approve` on this call so
    /// the caller can emit a self-observability metric and Ravn event (#149).
    pub fn evaluate(
        &self,
        host: &str,
        tier: RiskTier,
        template_id: &str,
        now: DateTime<Utc>,
    ) -> EvaluateResult {
        // Kill switch and freeze force everything to manual approval.
        let control = self.control();
        if !control.auto_remediation || control.freeze {
            let decision = match self.policy.decide(host, tier) {
                PolicyDecision::Forbid => PolicyDecision::Forbid,
                _ => PolicyDecision::Approve,
            };
            return EvaluateResult {
                decision,
                breaker_tripped: false,
                breaker_full: false,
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

        // Circuit breaker: too many recent auto-executions for this
        // (host, template) → escalate to a human instead.
        let mut breaker_tripped = false;
        let mut breaker_full = false;
        if decision == PolicyDecision::Auto {
            match self.breaker.admit(host, template_id, now) {
                Admission::Ok => {}
                Admission::Tripped => {
                    tracing::warn!(
                        host,
                        template = template_id,
                        "circuit breaker tripped; auto downgraded to approve"
                    );
                    decision = PolicyDecision::Approve;
                    breaker_tripped = true;
                }
                // The call site logs and counts this one.
                Admission::Full => {
                    decision = PolicyDecision::Approve;
                    breaker_full = true;
                }
            }
        }

        EvaluateResult {
            decision,
            breaker_tripped,
            breaker_full,
        }
    }
}

/// `(host, template_id)` → recent auto-execution timestamps within the window.
type HitLog = HashMap<(String, String), Vec<DateTime<Utc>>>;

/// Most `(host, template)` pairs the breaker tracks at once (#193).
const MAX_BREAKER_KEYS: usize = 10_000;
/// Longest host the breaker stores: the DNS name limit.
const MAX_BREAKER_HOST_LEN: usize = 253;

/// The breaker's answer to one auto-execution request.
enum Admission {
    /// Allowed, and recorded.
    Ok,
    /// The key is at its cap.
    Tripped,
    /// The key cannot be tracked, so it cannot be limited.
    Full,
}

/// A per-`(host, template)` sliding-window rate limiter. It permits at most
/// `max_auto` auto-executions within `window`; beyond that it trips, downgrading
/// further auto decisions to approval until older executions age out.
struct CircuitBreaker {
    max_auto: u32,
    window: Duration,
    hits: Mutex<HitLog>,
}

impl CircuitBreaker {
    fn new(max_auto: u32, window: Duration) -> Self {
        Self {
            max_auto,
            window,
            hits: Mutex::new(HashMap::new()),
        }
    }

    /// Check the cap for `(host, template)` and record the execution at `now`
    /// if it fits, under one lock. A live key is never evicted to make room.
    fn admit(&self, host: &str, template_id: &str, now: DateTime<Utc>) -> Admission {
        if host.len() > MAX_BREAKER_HOST_LEN {
            return Admission::Full;
        }
        if self.max_auto == 0 {
            return Admission::Tripped;
        }
        let cutoff = now
            - chrono::Duration::from_std(self.window).unwrap_or_else(|_| chrono::Duration::zero());
        let key = (host.to_string(), template_id.to_string());
        let mut hits = self.hits.lock().expect("circuit breaker poisoned");
        if !hits.contains_key(&key) && hits.len() >= MAX_BREAKER_KEYS {
            // shortcut: this scan is O(keys) per new key while the table is
            // full (a host-name flood); index by age if that shows in profiles.
            hits.retain(|_, times| times.iter().any(|t| *t > cutoff));
            if hits.len() >= MAX_BREAKER_KEYS {
                return Admission::Full;
            }
        }
        let entry = hits.entry(key).or_default();
        entry.retain(|t| *t > cutoff);
        if entry.len() as u32 >= self.max_auto {
            return Admission::Tripped;
        }
        entry.push(now);
        Admission::Ok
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
        PolicyEngine::new(policy, auto_enabled, max_auto, Duration::from_secs(60))
    }

    /// Shorthand: extract just the decision from the result.
    fn decide(
        eng: &PolicyEngine,
        host: &str,
        tier: RiskTier,
        tmpl: &str,
        now: DateTime<Utc>,
    ) -> PolicyDecision {
        eng.evaluate(host, tier, tmpl, now).decision
    }

    #[test]
    fn example_policy_file_loads_and_behaves() {
        let path = std::path::Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../policy/example.toml"
        ));
        let policy = Policy::load_file(path).expect("load example policy");
        let eng = PolicyEngine::new(policy, true, 5, Duration::from_secs(60));
        let now = Utc::now();
        // web-* safe → auto; db-* dangerous → forbid; guarded → approve.
        assert_eq!(
            decide(&eng, "web-1", RiskTier::Safe, "t", now),
            PolicyDecision::Auto
        );
        assert_eq!(
            decide(&eng, "db-1", RiskTier::Dangerous, "t", now),
            PolicyDecision::Forbid
        );
        assert_eq!(
            decide(&eng, "any-host", RiskTier::Guarded, "t", now),
            PolicyDecision::Approve
        );
        // A missing file is the default-deny policy: everything approves.
        let missing = Policy::load_file(std::path::Path::new("/no/such/policy.toml")).unwrap();
        let eng = PolicyEngine::new(missing, true, 5, Duration::from_secs(60));
        assert_eq!(
            decide(&eng, "web-1", RiskTier::Safe, "t", now),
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
            decide(&eng, "host-1", RiskTier::Safe, "t", Utc::now()),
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
            decide(&eng, "host-1", RiskTier::Safe, "t", Utc::now()),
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
            decide(&eng, "host-1", RiskTier::Guarded, "t", Utc::now()),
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
        let now = Utc::now();
        assert_eq!(
            decide(&eng, "web-1", RiskTier::Safe, "t", now),
            PolicyDecision::Auto
        );
        // Different host falls through to default-deny (approve).
        assert_eq!(
            decide(&eng, "db-1", RiskTier::Safe, "t", now),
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
        let now = Utc::now();
        assert_eq!(
            decide(&eng, "web-1", RiskTier::Safe, "t", now),
            PolicyDecision::Forbid
        );
        assert_eq!(
            decide(&eng, "web-2", RiskTier::Safe, "t", now),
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
            decide(&eng, "host-1", RiskTier::Dangerous, "t", Utc::now()),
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
        let now = Utc::now();
        // Only `safe` may auto-execute (#169 O6); guarded waits for a human.
        assert_eq!(
            decide(&eng, "host-1", RiskTier::Guarded, "t", now),
            PolicyDecision::Approve
        );
        assert_eq!(
            decide(&eng, "host-1", RiskTier::Safe, "t", now),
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
        let now = Utc::now();
        // `auto` is forced to `approve` …
        assert_eq!(
            decide(&eng, "host-1", RiskTier::Safe, "t", now),
            PolicyDecision::Approve
        );
        // … but `forbid` still forbids (kill switch never widens execution).
        assert_eq!(
            decide(&eng, "host-1", RiskTier::Guarded, "t", now),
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
        let safe = || decide(&eng, "host-1", RiskTier::Safe, "t", Utc::now());

        eng.apply_if_newer(snap(true, false, 2));
        assert_eq!(safe(), PolicyDecision::Auto);
        eng.apply_if_newer(snap(true, true, 3));
        assert_eq!(safe(), PolicyDecision::Approve, "frozen");
        // A refresh that read before the freeze arrives late.
        eng.apply_if_newer(snap(true, false, 2));
        eng.apply_if_newer(snap(true, false, 3));
        assert_eq!(eng.control(), snap(true, true, 3));
    }

    #[test]
    fn circuit_breaker_downgrades_after_cap() {
        let eng = engine(
            r#"[[rule]]
               tier = "safe"
               decision = "auto""#,
            true,
            2, // cap of 2 auto-executions in the window
        );
        let now = Utc::now();
        // First two auto-executions pass.
        assert_eq!(
            decide(&eng, "host-1", RiskTier::Safe, "t", now),
            PolicyDecision::Auto
        );
        assert_eq!(
            decide(&eng, "host-1", RiskTier::Safe, "t", now),
            PolicyDecision::Auto
        );
        // The third trips the breaker and escalates to a human.
        let result = eng.evaluate("host-1", RiskTier::Safe, "t", now);
        assert_eq!(result.decision, PolicyDecision::Approve);
        assert!(
            result.breaker_tripped,
            "breaker_tripped must be set on the third call"
        );
        // A different (host, template) pair has its own independent budget.
        assert_eq!(
            decide(&eng, "host-2", RiskTier::Safe, "t", now),
            PolicyDecision::Auto
        );
        assert_eq!(
            decide(&eng, "host-1", RiskTier::Safe, "other", now),
            PolicyDecision::Auto
        );
    }

    #[test]
    fn circuit_breaker_recovers_after_window() {
        let policy: Policy = toml::from_str(
            r#"[[rule]]
               tier = "safe"
               decision = "auto""#,
        )
        .unwrap();
        // A tiny 10ms window so aged-out hits clear quickly.
        let eng = PolicyEngine::new(policy, true, 1, Duration::from_millis(10));
        let t0 = Utc::now();
        assert_eq!(
            decide(&eng, "host-1", RiskTier::Safe, "t", t0),
            PolicyDecision::Auto
        );
        // Immediately again → tripped.
        let result = eng.evaluate("host-1", RiskTier::Safe, "t", t0);
        assert_eq!(result.decision, PolicyDecision::Approve);
        assert!(result.breaker_tripped);
        // After the window elapses, the old hit ages out and auto resumes.
        let later = t0 + chrono::Duration::milliseconds(50);
        assert_eq!(
            decide(&eng, "host-1", RiskTier::Safe, "t", later),
            PolicyDecision::Auto
        );
    }

    const SAFE_AUTO: &str = r#"[[rule]]
        tier = "safe"
        decision = "auto""#;

    #[test]
    fn breaker_table_is_capped_and_fails_closed() {
        let eng = engine(SAFE_AUTO, true, 2);
        let now = Utc::now();
        for i in 0..10_000 {
            assert_eq!(
                decide(&eng, &format!("host-{i}"), RiskTier::Safe, "t", now),
                PolicyDecision::Auto
            );
        }
        // The table is full of live keys: a new one needs approval, without a trip.
        let result = eng.evaluate("one-more", RiskTier::Safe, "t", now);
        assert_eq!(result.decision, PolicyDecision::Approve);
        assert!(result.breaker_full && !result.breaker_tripped);
        // A tracked host kept its count and still trips at `max_auto`.
        assert_eq!(
            decide(&eng, "host-0", RiskTier::Safe, "t", now),
            PolicyDecision::Auto
        );
        assert!(
            eng.evaluate("host-0", RiskTier::Safe, "t", now)
                .breaker_tripped
        );
        // Once the window passes, stale keys make room.
        let later = now + chrono::Duration::seconds(61);
        assert_eq!(
            decide(&eng, "one-more", RiskTier::Safe, "t", later),
            PolicyDecision::Auto
        );
    }

    #[test]
    fn breaker_refuses_oversized_host() {
        let eng = engine(SAFE_AUTO, true, 2);
        let now = Utc::now();
        assert_eq!(
            decide(&eng, &"h".repeat(253), RiskTier::Safe, "t", now),
            PolicyDecision::Auto
        );
        let result = eng.evaluate(&"h".repeat(254), RiskTier::Safe, "t", now);
        assert_eq!(result.decision, PolicyDecision::Approve);
        assert!(result.breaker_full);
    }
}
