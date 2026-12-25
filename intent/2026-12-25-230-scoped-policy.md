---
status: approved
issue: 230
author: olafkfreund
---

# Intent: policy rules scoped by template, host labels and namespace

Covers #230 (Wave B item B2, gap G11, review item D3). The owner pre-approved
the Wave B artifacts on 2026-12-25 and delegated open decisions to the
manager. Those decisions are recorded in the spec.

## Problem

A policy rule can only scope by host glob and risk tier. `PolicyRule` has
exactly `host`, `tier` and `decision` (`crates/ravn-server/src/policy.rs:57-66`).
So "auto-restart nginx on web hosts, but ask before restarting postgres"
cannot be written. Neither can "auto-restart pods in the `shop` namespace only
on staging clusters". The field already scopes per action and per resource.
Datadog Bits guardrails do Allow, Ask and Deny per action and per resource
tag, and kagent sets approval per tool.

Writing such a rule today is worse than impossible, because the rule widens
instead. `PolicyRule` does not set `deny_unknown_fields`, so serde drops any
key it does not know. This was proven on the base commit (`ae98ca2`) with a
throwaway scratch crate (since removed). The crate pulls in the real
`crates/ravn-server/src/policy.rs` through `#[path]`, depends on `ravn-core`,
`serde` and `toml`, and was run with `cargo run --offline`. It parsed this
rule with `toml::from_str::<Policy>`:

```toml
[[rule]]
template = "nginx-*"
labels = { role = "web" }
namespace = "shop"
tier = "safe"
decision = "auto"
```

and called `PolicyEngine::new(policy, true, BlastLimits::default()).evaluate(..)`, which printed:

```
parse scoped rule: Ok (scope keys silently ignored)
evaluate(db-1, safe, postgresql-restart) = Auto
evaluate(web-1, safe, nginx-restart) = Auto
```

An operator who writes a scoped rule, or misspells `host`, gets a rule that
auto-executes every `safe` template on every host.

## Proposed outcome

- **O1.** A rule with `template = "<glob>"` applies only to remediations whose template id matches the glob, so "auto-restart nginx on web hosts, ask for postgres" can be written and behaves as written.
- **O2.** A rule with `labels = { key = "value", ... }` applies only to events from an agent that carries every listed label with that exact value, as stored in `agent_labels` when the decision is made.
- **O3.** A rule with `namespace = "<glob>"` applies only to Kubernetes workload events whose namespace matches the glob, and never to events that have no namespace.
- **O4.** A policy file written before #230 loads unchanged and gives the same decision for every host, tier, template, label set and namespace. A policy with no `labels` rule makes no extra database read.
- **O5.** The existing guarantees still hold. Default-deny and first-match-wins are unchanged. The kill switch, the freeze, the safe-only rule and the #229 blast-radius limits still apply after the rule decision. A policy file with an unknown key is refused at start. If labels cannot be read, nothing is proposed or executed for that event.
- **O6.** `docs/upgrading.md` and `policy/example.toml` describe the new keys, the rule order, who can change labels, and the rollback caveat for older binaries.

## Affected users and systems

- `ravn-server`: `policy.rs` (rule matching and `evaluate`), `remediation.rs`
  (the prepare path supplies labels and namespace) and `db.rs` (one label
  read).
- Operators who keep a `RAVN_POLICY_FILE`. Existing files keep their
  decisions. A file with a misspelled or unknown key now stops `ravn-server`
  from starting instead of being widened silently.
- Admins who edit agent labels (`PUT /api/agents/{id}/labels`, admin only).
  Once a policy uses `labels`, editing labels can change what auto-runs.
- No change to agents, the K8s controller, the portal, the wire format or
  the schema. No migration and no new dependency.

## Constraints

- Keep Ravn's guarantees: the model never picks or runs an action,
  default-deny policy, signed at-most-once commands, fail closed.
- The new keys may only narrow a rule. An absent key matches anything, as
  `host` does today.
- Old policy files must load unchanged and give the same decisions.
- #229's blast-radius limits and the kill switch stay where they are. They
  apply after the rule decision.

## Open questions

None. The manager's decisions are in the spec: capability scoping is
deferred, unknown keys are refused, labels unreadable means fail closed, and
namespaces match as globs.
