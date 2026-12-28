//! Declarative, default-deny remediation policy engine (#116).
//!
//! Prepare (in `remediation.rs`) matches a curated [`Template`] to a fault; this
//! module decides *what happens next* without the LLM ever touching the choice.
//! A per-environment policy file (`RAVN_POLICY_FILE`, optional) maps
//! `{risk_tier × scope}` (scope: host, template, agent labels and K8s
//! namespace, #230) to one of [`PolicyDecision::Auto`],
//! [`PolicyDecision::Approve`], or [`PolicyDecision::Forbid`]:
//!
//! - `auto` → the control plane immediately signs and enqueues the command and
//!   records the action as approved-by-[`ApprovalRef::PolicyAuto`];
//! - `approve` → the manual-approval path (a pending proposal — the P1 default);
//! - `forbid` → no proposal is produced at all.
//!
//! **Default-deny:** anything not explicitly matched by an `auto` rule requires
//! approval. With no policy file set, every match is `approve` — P1 behaviour is
//! exactly preserved. Four hard guardrails sit on top of the rules:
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
//! 4. **Silences and maintenance windows** (#233): an operator silence that
//!    matches holds an `auto` for approval, in `remediation::prepare` and again
//!    inside the auto-approval transaction (`crate::silence`).
//!
//! With `RAVN_TEMPLATE_KEYS_DIR` set, the policy file and the templates are
//! signature-checked at load, so a tampered policy cannot silently widen
//! auto-execution (#244); unset, they are loaded as-is.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use ravn_core::RiskTier;
use serde::{Deserialize, Serialize};

/// What policy decides should happen to a matched remediation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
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
/// Scope is a host glob, a template glob, label selectors and a namespace glob
/// (#230), ANDed with the tier; an absent key matches anything.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRule {
    /// Optional host glob (e.g. `web-*`, `*.prod`). Absent → matches any host.
    #[serde(default)]
    pub host: Option<String>,
    /// Optional template-id glob (e.g. `nginx-*`). Absent → any template.
    #[serde(default)]
    pub template: Option<String>,
    /// Agent labels that must all be present with these exact values.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// Optional K8s namespace glob; never matches an event without a namespace.
    #[serde(default)]
    pub namespace: Option<String>,
    /// The risk tier this rule applies to.
    pub tier: RiskTier,
    /// The decision to take when the rule matches.
    pub decision: PolicyDecision,
}

/// What one policy decision is about: the matched remediation's target.
#[derive(Debug, Clone, Copy)]
pub struct Target<'a> {
    pub host: &'a str,
    pub template_id: &'a str,
    pub namespace: Option<&'a str>,
    pub labels: &'a BTreeMap<String, String>,
}

impl PolicyRule {
    /// Whether this rule applies to `(target, tier)`.
    fn matches(&self, t: &Target<'_>, tier: RiskTier) -> bool {
        self.tier == tier
            && self
                .host
                .as_deref()
                .map(|g| glob_match(g, t.host))
                .unwrap_or(true)
            && self
                .template
                .as_deref()
                .map(|g| glob_match(g, t.template_id))
                .unwrap_or(true)
            && self
                .namespace
                .as_deref()
                .map(|g| t.namespace.is_some_and(|ns| glob_match(g, ns)))
                .unwrap_or(true)
            && self.labels.iter().all(|(k, v)| t.labels.get(k) == Some(v))
    }
}

/// The declarative policy: an ordered list of rules. The **first** matching rule
/// wins, so put narrower rules first; an unmatched target defaults to
/// [`PolicyDecision::Approve`] (default-deny — nothing auto-executes unless a
/// rule says so). Unknown keys are refused, so a typo cannot widen a rule.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default, rename = "rule")]
    rules: Vec<PolicyRule>,
}

impl Policy {
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Whether any rule selects on labels; prepare reads labels only then.
    pub fn uses_labels(&self) -> bool {
        self.rules.iter().any(|r| !r.labels.is_empty())
    }

    /// Load and parse a policy TOML file. A missing file yields the default
    /// (empty) policy — every match becomes `approve`, exactly P1 behaviour.
    /// With `keys` set, the file needs a valid `<path>.sig` (#244).
    pub fn load_file(path: &Path, keys: Option<&ravn_crypto::Keyring>) -> anyhow::Result<Self> {
        Self::load_file_with_mode(path, keys, false)
    }

    pub(crate) fn load_file_with_mode(
        path: &Path,
        keys: Option<&ravn_crypto::Keyring>,
        strict: bool,
    ) -> anyhow::Result<Self> {
        match std::fs::read(path) {
            Ok(bytes) => {
                let text = crate::command::verified_text(
                    path,
                    bytes,
                    ravn_crypto::POLICY_SIG_DOMAIN,
                    keys,
                )?;
                let policy: Policy = crate::rules::parse_file("policy", path, &text)?;
                for rule in &policy.rules {
                    if rule.decision == PolicyDecision::Auto && rule.tier != RiskTier::Safe {
                        tracing::warn!(
                            tier = ?rule.tier,
                            host = rule.host.as_deref().unwrap_or("*"),
                            template = rule.template.as_deref().unwrap_or("*"),
                            labels = ?rule.labels,
                            namespace = rule.namespace.as_deref().unwrap_or("*"),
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
            Err(e) if !strict && e.kind() == std::io::ErrorKind::NotFound => {
                tracing::info!(
                    path = %path.display(),
                    "no policy file; all remediations require approval (default-deny)"
                );
                Ok(Self::default())
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Locate the raw first match without guessing historical labels or applying runtime controls.
    pub fn promotion_rule(
        &self,
        host: &str,
        template: &str,
        namespace: Option<&str>,
    ) -> Option<(String, Option<usize>)> {
        if [Some(host), Some(template), namespace]
            .into_iter()
            .flatten()
            .any(|s| s.trim().is_empty() || s.contains(['*', '?']))
        {
            return None;
        }
        let mut before = None;
        for (index, rule) in self.rules.iter().enumerate() {
            // Satisfy this rule's labels hypothetically to ask if its other selectors overlap.
            let target = Target {
                host,
                template_id: template,
                namespace,
                labels: &rule.labels,
            };
            if rule.matches(&target, RiskTier::Safe) {
                if !rule.labels.is_empty() || rule.decision != PolicyDecision::Approve {
                    return None;
                }
                before = Some(index + 1);
                break;
            }
        }
        #[derive(Serialize)]
        struct LiteralRule<'a> {
            host: &'a str,
            template: &'a str,
            namespace: Option<&'a str>,
            tier: RiskTier,
            decision: PolicyDecision,
        }
        #[derive(Serialize)]
        struct Fragment<'a> {
            rule: [LiteralRule<'a>; 1],
        }
        let fragment = Fragment {
            rule: [LiteralRule {
                host,
                template,
                namespace,
                tier: RiskTier::Safe,
                decision: PolicyDecision::Auto,
            }],
        };
        Some((toml::to_string(&fragment).ok()?, before))
    }

    /// The raw rule decision for `(target, tier)` before any guardrail is applied.
    /// First matching rule wins; no match → `approve` (default-deny).
    fn decide(&self, t: &Target<'_>, tier: RiskTier) -> PolicyDecision {
        self.rules
            .iter()
            .find(|r| r.matches(t, tier))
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

/// The runtime controls
/// and the blast-radius limits the database checks. Shared via `Arc` in
/// `AppState`; [`Self::evaluate`] is the single decision entry point.
pub struct PolicyEngine {
    control: Mutex<ControlSnapshot>,
    limits: BlastLimits,
}

impl PolicyEngine {
    /// Build the engine from the auto setting and the limits.
    /// `auto_enabled` holds until the stored control state is applied.
    pub fn new(auto_enabled: bool, limits: BlastLimits) -> Self {
        let control = ControlSnapshot {
            auto_remediation: auto_enabled,
            freeze: false,
            version: 0,
        };
        Self {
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
    pub fn evaluate(&self, policy: &Policy, t: &Target<'_>, tier: RiskTier) -> PolicyDecision {
        // Kill switch and freeze force everything to manual approval.
        let control = self.control();
        if !control.auto_remediation || control.freeze {
            return match policy.decide(t, tier) {
                PolicyDecision::Forbid => PolicyDecision::Forbid,
                _ => PolicyDecision::Approve,
            };
        }

        let mut decision = policy.decide(t, tier);

        // Only `safe` auto-executes (#169): `guarded` and `dangerous` always
        // wait for a human, regardless of the rule.
        if decision == PolicyDecision::Auto && tier != RiskTier::Safe {
            tracing::warn!(
                host = t.host,
                template = t.template_id,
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

    #[test]
    fn promotion_rule_rejects_nonliteral_scope() {
        let policy = Policy::default();
        for (host, template, ns) in [
            ("web-*", "t", None),
            ("web", "t?", None),
            ("web", "t", Some("ns*")),
            ("", "t", None),
            ("web", "", None),
            ("web", "t", Some("")),
        ] {
            assert!(
                policy.promotion_rule(host, template, ns).is_none(),
                "unsafe scope {host}/{template}/{ns:?}"
            );
        }
    }

    #[test]
    fn promotion_rule_places_literal_before_first_provable_approve() {
        let rules = r#"
            [[rule]]
            host = "other-*"
            labels = { env = "prod" }
            tier = "safe"
            decision = "forbid"
            [[rule]]
            namespace = "ops"
            tier = "safe"
            decision = "forbid"
            [[rule]]
            host = "web*"
            tier = "safe"
            decision = "approve"
        "#;
        let mut policy: Policy = toml::from_str(rules).unwrap();
        let host = "web\"01";
        let (fragment, before) = policy
            .promotion_rule(host, "restart", Some("blue"))
            .unwrap();
        assert_eq!(before, Some(3));
        assert!(!fragment.contains("labels"));
        let rendered: Policy = toml::from_str(&fragment).unwrap();
        policy
            .rules
            .insert(before.unwrap() - 1, rendered.rules[0].clone());
        let labels = BTreeMap::new();
        let target = Target {
            host,
            template_id: "restart",
            namespace: Some("blue"),
            labels: &labels,
        };
        assert_eq!(policy.decide(&target, RiskTier::Safe), PolicyDecision::Auto);
        let disabled = PolicyEngine::new(false, BlastLimits::default());
        assert_eq!(
            disabled.evaluate(&policy, &target, RiskTier::Safe),
            PolicyDecision::Approve
        );
        for other in [
            Target {
                host: "web02",
                ..target
            },
            Target {
                template_id: "other",
                ..target
            },
            Target {
                namespace: Some("green"),
                ..target
            },
            Target {
                namespace: None,
                ..target
            },
        ] {
            assert_eq!(
                policy.decide(&other, RiskTier::Safe),
                PolicyDecision::Approve
            );
        }
        assert_eq!(
            policy.decide(
                &Target {
                    namespace: Some("ops"),
                    ..target
                },
                RiskTier::Safe
            ),
            PolicyDecision::Forbid
        );
        assert!(policy
            .promotion_rule(host, "restart", Some("ops"))
            .is_none());
        assert!(policy.promotion_rule("other-01", "restart", None).is_none());
        assert!(policy
            .promotion_rule(host, "restart", Some("blue"))
            .is_none());
        let (append, before) = policy
            .promotion_rule("standalone", "restart", None)
            .unwrap();
        assert_eq!(before, None);
        assert!(!append.contains("namespace"));
    }

    /// #244: a signed policy loads as before; a changed one fails.
    #[test]
    fn signed_policy_loads_and_tampered_fails() {
        use ravn_crypto::{sign_detached, POLICY_SIG_DOMAIN};
        let key = ravn_crypto::generate_signing_key();
        let ring = ravn_crypto::Keyring::single(key.verifying_key());
        let original = std::path::Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../policy/example.toml"
        ));
        let tmp = tempfile::tempdir().unwrap();
        let copy = tmp.path().join("policy.toml");
        std::fs::copy(original, &copy).unwrap();
        let sig = sign_detached(&key, POLICY_SIG_DOMAIN, &std::fs::read(&copy).unwrap());
        std::fs::write(tmp.path().join("policy.toml.sig"), sig).unwrap();
        assert_eq!(
            format!("{:?}", Policy::load_file(&copy, Some(&ring)).unwrap()),
            format!("{:?}", Policy::load_file(original, None).unwrap())
        );
        let mut bytes = std::fs::read(&copy).unwrap();
        bytes.extend_from_slice(b"# x\n");
        std::fs::write(&copy, bytes).unwrap();
        let e = format!("{:#}", Policy::load_file(&copy, Some(&ring)).unwrap_err());
        assert!(
            e.contains("policy.toml") && e.contains("does not verify"),
            "{e}"
        );
        let missing = Policy::load_file(&tmp.path().join("none.toml"), Some(&ring)).unwrap();
        assert!(missing.rules.is_empty());
    }

    fn engine(toml_src: &str, auto_enabled: bool, max_auto: u32) -> (PolicyEngine, Policy) {
        let policy: Policy = toml::from_str(toml_src).expect("parse policy");
        (
            PolicyEngine::new(
                auto_enabled,
                BlastLimits {
                    max_auto,
                    window: Duration::from_secs(60),
                    ..Default::default()
                },
            ),
            policy,
        )
    }

    /// Shorthand for [`PolicyEngine::evaluate`].
    fn decide(
        eng: &PolicyEngine,
        policy: &Policy,
        host: &str,
        tier: RiskTier,
        tmpl: &str,
    ) -> PolicyDecision {
        let target = Target {
            host,
            template_id: tmpl,
            namespace: None,
            labels: &BTreeMap::new(),
        };
        eng.evaluate(policy, &target, tier)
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
        let policy = Policy::load_file(path, None).expect("load example policy");
        let eng = PolicyEngine::new(
            true,
            BlastLimits {
                max_auto: 5,
                window: Duration::from_secs(60),
                ..Default::default()
            },
        );
        // web-* safe → auto; db-* dangerous → forbid; guarded → approve.
        assert_eq!(
            decide(&eng, &policy, "web-1", RiskTier::Safe, "t"),
            PolicyDecision::Auto
        );
        assert_eq!(
            decide(&eng, &policy, "db-1", RiskTier::Dangerous, "t"),
            PolicyDecision::Forbid
        );
        assert_eq!(
            decide(&eng, &policy, "any-host", RiskTier::Guarded, "t"),
            PolicyDecision::Approve
        );
        // #230: PostgreSQL asks even on the web fleet; shop pods on staging auto-run.
        assert_eq!(
            decide(&eng, &policy, "web-1", RiskTier::Safe, "postgresql-restart"),
            PolicyDecision::Approve
        );
        let staging = BTreeMap::from([("env".to_string(), "staging".to_string())]);
        let pod = |labels| Target {
            host: "k8s",
            template_id: "k8s-pod-restart",
            namespace: Some("shop"),
            labels,
        };
        assert_eq!(
            eng.evaluate(&policy, &pod(&staging), RiskTier::Safe),
            PolicyDecision::Auto
        );
        assert_eq!(
            eng.evaluate(&policy, &pod(&BTreeMap::new()), RiskTier::Safe),
            PolicyDecision::Approve
        );
        // A missing file is the default-deny policy: everything approves.
        let missing =
            Policy::load_file(std::path::Path::new("/no/such/policy.toml"), None).unwrap();
        assert_eq!(
            decide(&eng, &missing, "web-1", RiskTier::Safe, "t"),
            PolicyDecision::Approve
        );
    }

    #[test]
    fn unknown_rule_key_is_rejected() {
        let src = r#"[[rule]]
                     hots = "web-*"
                     tier = "safe"
                     decision = "auto""#;
        assert!(toml::from_str::<Policy>(src).is_err());
    }

    #[test]
    fn unknown_top_level_key_is_rejected() {
        let src = r#"[[rules]]
                     tier = "safe"
                     decision = "auto""#;
        assert!(toml::from_str::<Policy>(src).is_err());
    }

    fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn scope_keys_narrow_a_rule() {
        let (eng, policy) = engine(
            r#"[[rule]]
               template = "postgresql-*"
               tier = "safe"
               decision = "approve"
               [[rule]]
               labels = { role = "web", env = "prod" }
               tier = "safe"
               decision = "auto"
               [[rule]]
               namespace = "shop*"
               tier = "safe"
               decision = "forbid""#,
            true,
            5,
        );
        let eval = |tmpl: &str, l: &BTreeMap<String, String>, ns: Option<&str>| {
            let t = Target {
                host: "host-1",
                template_id: tmpl,
                namespace: ns,
                labels: l,
            };
            eng.evaluate(&policy, &t, RiskTier::Safe)
        };
        let web_prod = labels(&[("role", "web"), ("env", "prod")]);
        let none = BTreeMap::new();
        use PolicyDecision::*;
        assert_eq!(eval("postgresql-restart", &web_prod, None), Approve);
        assert_eq!(eval("nginx-restart", &web_prod, None), Auto);
        assert_eq!(
            eval("nginx-restart", &labels(&[("role", "web")]), None),
            Approve
        );
        assert_eq!(
            eval(
                "nginx-restart",
                &labels(&[("role", "db"), ("env", "prod")]),
                None
            ),
            Approve
        );
        assert_eq!(eval("nginx-restart", &none, Some("shop-eu")), Forbid);
        assert_eq!(eval("nginx-restart", &none, Some("other")), Approve);
        assert_eq!(eval("nginx-restart", &none, None), Approve);
    }

    /// The rules of `policy/example.toml` before #230 (comments dropped).
    const PRE_230_EXAMPLE: &str = r#"
[[rule]]
host = "web-*"
tier = "safe"
decision = "auto"

[[rule]]
tier = "guarded"
decision = "approve"

[[rule]]
host = "db-*"
tier = "dangerous"
decision = "forbid"
"#;

    fn dev_policy() -> Policy {
        let path = std::path::Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../policy/dev.toml"
        ));
        Policy::load_file(path, None).expect("load dev policy")
    }

    #[test]
    fn pre_230_policy_keeps_its_decisions() {
        use PolicyDecision::*;
        let example = toml::from_str::<Policy>(PRE_230_EXAMPLE).expect("parse example");
        let web = labels(&[("role", "web")]);
        let none = BTreeMap::new();
        let contexts: [(&BTreeMap<String, String>, Option<&str>); 2] =
            [(&none, None), (&web, Some("shop"))];
        let limits = || BlastLimits {
            max_auto: 5,
            window: Duration::from_secs(60),
            ..Default::default()
        };
        let engine = PolicyEngine::new(true, limits());
        let dev = dev_policy();
        for host in ["web-1", "db-1", "other"] {
            for tier in [RiskTier::Safe, RiskTier::Guarded, RiskTier::Dangerous] {
                for tmpl in ["t", "postgresql-restart"] {
                    for (l, ns) in contexts {
                        let t = Target {
                            host,
                            template_id: tmpl,
                            namespace: ns,
                            labels: l,
                        };
                        let want = match (host, tier) {
                            ("web-1", RiskTier::Safe) => Auto,
                            ("db-1", RiskTier::Dangerous) => Forbid,
                            _ => Approve,
                        };
                        assert_eq!(
                            engine.evaluate(&example, &t, tier),
                            want,
                            "{host} {tier:?} {tmpl}"
                        );
                        let want = if tier == RiskTier::Safe {
                            Auto
                        } else {
                            Approve
                        };
                        assert_eq!(
                            engine.evaluate(&dev, &t, tier),
                            want,
                            "dev {host} {tier:?} {tmpl}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn uses_labels_only_with_label_rules() {
        // Pre-#230 files have no label rules; the current example has one.
        let uses = |p: Policy| p.uses_labels();
        assert!(!uses(toml::from_str(PRE_230_EXAMPLE).unwrap()));
        assert!(!uses(dev_policy()));
        let example = Policy::load_file(
            std::path::Path::new(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../policy/example.toml"
            )),
            None,
        )
        .expect("load example policy");
        assert!(uses(example));
        let rule =
            |l: &str| format!("[[rule]]\nlabels = {l}\ntier = \"safe\"\ndecision = \"auto\"");
        assert!(uses(toml::from_str(&rule(r#"{ role = "web" }"#)).unwrap()));
        assert!(!uses(toml::from_str(&rule("{}")).unwrap()));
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
        let (eng, policy) = engine("", true, 5);
        assert_eq!(
            decide(&eng, &policy, "host-1", RiskTier::Safe, "t"),
            PolicyDecision::Approve
        );
    }

    #[test]
    fn auto_rule_auto_executes() {
        let (eng, policy) = engine(
            r#"[[rule]]
               tier = "safe"
               decision = "auto""#,
            true,
            5,
        );
        assert_eq!(
            decide(&eng, &policy, "host-1", RiskTier::Safe, "t"),
            PolicyDecision::Auto
        );
    }

    #[test]
    fn forbid_rule_produces_forbid() {
        let (eng, policy) = engine(
            r#"[[rule]]
               tier = "guarded"
               decision = "forbid""#,
            true,
            5,
        );
        assert_eq!(
            decide(&eng, &policy, "host-1", RiskTier::Guarded, "t"),
            PolicyDecision::Forbid
        );
    }

    #[test]
    fn host_glob_scopes_a_rule() {
        let (eng, policy) = engine(
            r#"[[rule]]
               host = "web-*"
               tier = "safe"
               decision = "auto""#,
            true,
            5,
        );
        assert_eq!(
            decide(&eng, &policy, "web-1", RiskTier::Safe, "t"),
            PolicyDecision::Auto
        );
        // Different host falls through to default-deny (approve).
        assert_eq!(
            decide(&eng, &policy, "db-1", RiskTier::Safe, "t"),
            PolicyDecision::Approve
        );
    }

    #[test]
    fn first_matching_rule_wins() {
        let (eng, policy) = engine(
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
            decide(&eng, &policy, "web-1", RiskTier::Safe, "t"),
            PolicyDecision::Forbid
        );
        assert_eq!(
            decide(&eng, &policy, "web-2", RiskTier::Safe, "t"),
            PolicyDecision::Auto
        );
    }

    #[test]
    fn dangerous_never_auto_executes() {
        let (eng, policy) = engine(
            r#"[[rule]]
               tier = "dangerous"
               decision = "auto""#,
            true,
            5,
        );
        // Even an explicit `auto` rule is downgraded for the dangerous tier.
        assert_eq!(
            decide(&eng, &policy, "host-1", RiskTier::Dangerous, "t"),
            PolicyDecision::Approve
        );
    }

    #[test]
    fn guarded_never_auto_executes() {
        let (eng, policy) = engine(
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
            decide(&eng, &policy, "host-1", RiskTier::Guarded, "t"),
            PolicyDecision::Approve
        );
        assert_eq!(
            decide(&eng, &policy, "host-1", RiskTier::Safe, "t"),
            PolicyDecision::Auto
        );
    }

    #[test]
    fn kill_switch_forces_approve_but_keeps_forbid() {
        let (eng, policy) = engine(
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
            decide(&eng, &policy, "host-1", RiskTier::Safe, "t"),
            PolicyDecision::Approve
        );
        // … but `forbid` still forbids (kill switch never widens execution).
        assert_eq!(
            decide(&eng, &policy, "host-1", RiskTier::Guarded, "t"),
            PolicyDecision::Forbid
        );
    }

    #[test]
    fn control_snapshot_ignores_older_version() {
        let (eng, policy) = engine(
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
        let safe = || decide(&eng, &policy, "host-1", RiskTier::Safe, "t");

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
