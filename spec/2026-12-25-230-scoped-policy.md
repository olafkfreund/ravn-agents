---
status: approved
issue: 230
author: olafkfreund
intent: intent/2026-12-25-230-scoped-policy.md
---

# Spec: policy rules scoped by template, host labels and namespace

## Design

Three optional keys on `PolicyRule` narrow a rule. All rule keys are ANDed.
An absent key matches anything. The rest of the engine stays as it is.

- **D1. New rule keys** (`crates/ravn-server/src/policy.rs:57-66`):
  - `template: Option<String>` is a glob over the template id. It uses the
    existing `glob_match` (`*`, `?`).
  - `labels: BTreeMap<String, String>` (`#[serde(default)]`) is a set of
    `key = "value"` selectors written as a TOML inline table. Every pair must
    equal the agent's label exactly. An empty or absent table matches every
    agent.
  - `namespace: Option<String>` is a glob over the Kubernetes namespace. A rule
    that sets it matches only events that carry a namespace, which today means
    `Payload::KubeWorkload`. Glob rather than exact match, for consistency
    with `host`.

  Example:

  ```toml
  [[rule]]
  template = "postgresql-*"
  tier = "safe"
  decision = "approve"

  [[rule]]
  host = "web-*"
  tier = "safe"
  decision = "auto"

  [[rule]]
  namespace = "shop"
  labels = { env = "staging" }
  tier = "safe"
  decision = "auto"
  ```

- **D2. Precedence is unchanged.** Rules are read top to bottom and the first
  match wins. No match gives `approve` (default-deny). The docs tell
  operators to put narrower rules above broader ones. No priorities and no
  most-specific-wins, because both would change how old files behave.
- **D3. Unknown keys are refused.** `Policy` and `PolicyRule` get
  `#[serde(deny_unknown_fields)]`, as `notify.rs` already does for its file.
  The proof in the intent shows the need: today a scoped rule or a typo
  parses and auto-runs every `safe` template. The existing `.context("loading
  remediation policy")?` in `main.rs:229-231` turns a refused file into a
  failed start, so the server fails closed. Existing files use only `rule`,
  `host`, `tier` and `decision` (`policy/example.toml`, `policy/dev.toml`, the
  tests), so they load unchanged.
- **D4. The decision context.** A new `pub struct Target<'a> { pub host: &'a
  str, pub template_id: &'a str, pub namespace: Option<&'a str>, pub labels:
  &'a BTreeMap<String, String> }` replaces the positional arguments:
  `PolicyEngine::evaluate(&self, target: &Target<'_>, tier: RiskTier) ->
  PolicyDecision`, and `Policy::decide(&self, target, tier)` and
  `PolicyRule::matches(&self, target, tier)` take the same pair. The kill
  switch, the freeze and the safe-only downgrade inside `evaluate` do not
  change. `remediation.rs:707-709` is the only caller.
- **D5. Where labels come from.** `prepare_inner`
  (`crates/ravn-server/src/remediation.rs:686-738`) reads the labels of
  `event.agent_id` with a new `db::agent_labels(pool, id) ->
  anyhow::Result<BTreeMap<String, String>>`. `db::get_agent` reuses it
  (`db.rs:564-570`). The read happens only when `PolicyEngine::uses_labels()`
  is true, meaning some rule has a non-empty `labels`. A policy without label
  rules therefore makes no new query and behaves exactly as before. Labels
  are read for each event and never cached, so an edit applies to the next
  event. For Kubernetes events the agent is the controller that reported
  them, so its labels describe the cluster (for example `env = "staging"`).
- **D6. Labels unreadable means fail closed.** If `db::agent_labels` errors,
  `prepare_inner` logs a warning and returns. It makes no proposal and no
  command, just as it does when parameters cannot be resolved
  (`remediation.rs:693-699`). Falling back to empty labels is rejected
  because it can widen: a label-scoped `forbid` or `approve` above a broad
  `auto` would stop matching, and the broad rule would auto-run.
- **D7. Where the namespace comes from.** It is
  `event_field(event, "payload.namespace")` (`remediation.rs:51`, already used
  by template parameters). No new parsing.
- **D8. Guardrails after the decision are unchanged.** Kill switch and freeze
  (forbid stays forbid), safe-only auto, then on `auto`, #229's blast-radius
  limits in `db::insert_auto_approved_remediation`. None of these move.
- **D9. Capability scoping is deferred.** The issue says "template or
  capability". This spec scopes by template id only, because capability
  scoping has no safe obvious meaning. A template runs several steps
  (`failed-unit-restart` runs `reset_failed` and then `restart_unit`) and a
  rollback. "Any step matches" widens `auto`, and "every step matches"
  narrows `forbid`. Templates are reviewed in git, so a template glob already
  pins the exact capabilities, and it is enough for the motivating case. A
  follow-up issue can add `capability` once that meaning is settled.

## Alternatives rejected

- **OPA/Rego (as Kubernaut uses).** It brings a new dependency and a policy
  language far larger than three keys. It is out of scope for M effort.
- **Most-specific-wins or numeric priorities.** Neither fits the existing
  first-match semantics, and either changes how operators read a file. D2
  keeps one rule.
- **Ignoring unknown keys (today's behaviour).** The intent proves that it
  widens auto-execution.
- **Falling back to empty labels when the read fails.** It can widen (D6).
- **Caching labels in memory.** A cache can go stale after a label edit and
  adds code. One indexed read per prepared event is small, and
  `PREPARE_CONCURRENCY` bounds it.
- **Label globs, negative selectors, or labels reported by the agent itself.**
  Nobody asked for them. Agent-reported labels would also let a compromised
  host pick its own policy, whereas today only admins write labels
  (`api.rs:1064`).
- **Capability selectors now.** See D9.

## Risks

- **Labels now steer auto-execution.** An admin who relabels an agent can
  widen what auto-runs on it. Label writes are already admin-only
  (`PUT /api/agents/{id}/labels`, `api.rs:1062-1064`). Agent tokens have no
  role and cannot reach that route (`api.rs:1087-1100`). Insecure dev mode
  makes every caller admin, as it already does for `PUT /api/control`. This
  is documented, and the #229 limits still cap the effect.
- **Downgrade widens.** A binary from before #230 ignores the new keys, as
  proven, so a scoped `auto` rule becomes a broad one there. Rollback
  therefore first removes rules that use `template`, `labels` or
  `namespace`, or turns auto off (`PUT /api/control`), before starting the
  older binary.
- **Strict parsing blocks start.** A deployed file with a stray key that was
  ignored until now will stop `ravn-server` from starting. This is
  intentional (fail closed) and called out in `docs/upgrading.md`.
- **One extra query** per prepared event, but only when a policy uses
  `labels`. If the database is down, those events produce nothing (D6). The
  insert would fail in that case anyway.
- No change to agents, hosts, the schema or deploy units.

## Verification

- O1: `policy.rs` unit test `scope_keys_narrow_a_rule` (template glob), and
  the example policy test (`postgresql-restart` on `web-1` → `approve`,
  other templates on `web-1` → `auto`).
- O2: `scope_keys_narrow_a_rule` (labels, including a partial match that
  does not match). A live test, `label_scoped_rule_follows_agent_labels`,
  runs `prepare` against Postgres: the labelled agent's fault is queued as a
  command and an unlabelled agent's fault stays pending.
- O3: `scope_keys_narrow_a_rule` (namespace present, absent, mismatched),
  plus a hermetic `prepare_scopes_by_kube_namespace` where a `shop` forbid
  rule forbids a `shop` pod restart.
- O4: `pre_230_policy_keeps_its_decisions` loads the old
  `policy/example.toml` text and `policy/dev.toml` and asserts the same
  decision for every host × tier with and without labels and namespace. The
  existing policy tests pass with their bodies unchanged.
  `prepare_fails_closed_when_the_limits_cannot_be_read` (a policy without
  labels on an unreachable database) still reaches the auto path, which
  shows no label read happens.
- O5: `unknown_rule_key_is_rejected` and `unknown_top_level_key_is_rejected`;
  `prepare_fails_closed_when_labels_cannot_be_read` (a label-scoped forbid
  above a broad auto, unreachable database: no proposal counted, overflow
  0); the existing kill-switch, safe-only and #229 tests pass.
- O6: greps of `docs/upgrading.md` and `policy/example.toml`; the example
  file loads in its test; `scripts/techdocs-sync.sh` drift is limited to
  `upgrading.md`.
