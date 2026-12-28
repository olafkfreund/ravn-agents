---
status: approved
issue: 319
intent: intent/2026-12-28-319-autonomy-promotion.md
---

# Evidence for promotion from approve to auto

[Predecessor intent](../intent/2026-12-28-319-autonomy-promotion.md)

## Design

**Count the commands that actually verified the fix.** Take one PostgreSQL read snapshot and its UTC time. Use the server's recorded command completion time (`remediation_commands.completed_at`) in the half-open interval `[as_of - window, as_of)`. A proposal created earlier can complete inside the window. Default `RAVN_PROMOTION_MIN_SUCCESSES=10` and `RAVN_PROMOTION_WINDOW_DAYS=30`. Parse on startup, accept 1–1000 and 1–90 respectively, and reject explicit invalid values. The read endpoint uses the server's thresholds. A caller cannot lower them.

Group by template ID and version, tier, exact host and, for a `kube_workload` triggering event, exact namespace. Read scope from the retained event as Prepare does (`payload.namespace` for that source), never from a parameter named by the template or from today's agent labels. Join the proposal to its event using event ID, agent and host and require an unambiguous match. Use the complete proposal key for transitions and the issued command ID for results. A lost or ambiguous event cannot establish a positive scope. If such a row could contain a veto, suppress all possibly affected namespaces of that host/template.

Count one distinct command ID only when all of the following are true:

- The stored proposal has `policy_decision = "approve"`. The final stored decision is approved by a named human (`ApprovalRef::Human`, nonempty `user:<subject>`, as for #245), and the issued envelope agrees. Shared credentials, chat callbacks and `policy_auto` supply no human evidence.
- Proposal, issued envelope, result and completed command agree on identity and outcome. The envelope has a verify check, the result is `succeeded`, and its present `observed_state` equals the check's expected value. Use the first accepted result. Retries, duplicate-result transitions and first-of-two approvals add no votes.
- The stored fault signature is nonempty and #234 reports effective: stored `effectiveness = 'soaking'` with `soak_until < as_of`. The equality boundary is still soaking. Missing verify, result, scope, signature or effectiveness, and pending soak, contribute no votes. Do not infer effectiveness from elapsed time since proposal creation.

**Look for contrary evidence before filtering for successes.** In the same snapshot veto a candidate for any matching completion with a failed, frozen, precondition-failed or rejected command, an unverifiable completion, or an explicit rollback operation. A declared fallback alone does not mean it ran. Today successful recovery after a failed verify ends in `failed`, unsuccessful recovery in `frozen` (actuator `perform_rollback`). A directly issued `nix_rollback` or `rollout_undo` step is itself a rollback even if it succeeds. Use structured statuses and capabilities, never result-detail text. Veto recurred records completed in the window and a `recurred` transition recorded in the window even if its command completed earlier. Include automated and shared-credential executions and previous versions when checking vetoes: a policy rule cannot select a version. Incomplete or inconsistent terminal data which could mask a veto suppresses the affected scope. A proposal rejected before dispatch has no command outcome. Fleet freeze is a separate control from an individual `frozen` result.

**Only publish an actionable rule.** All counts, vetoes and evidence IDs come from PostgreSQL. At presentation, use one existing `LiveRules::snapshot()` solely to discard stale or unsafe candidates and determine the insertion point. Boot-time policy is file-backed and reload audit summaries alone cannot establish the current generation. Use the loaded template at the evidenced version. Check its source and tier, resolve its steps, checks and rollback with the recorded params via `preview_steps`, and compare with the issued envelopes. Any discrepancy suppresses the candidate. Apply the existing `Capability::min_risk_tier` and template validation across checks, steps and recovery. Exclude dangerous capabilities even if history claims a lower tier. Exclude direct rollback steps. Only `safe` can actually auto-execute under #169. Guarded therefore produces no suggestion, as does every higher tier. Fleet freeze suppresses advice while active. The global auto switch remains a separate operator control.

Use #230's existing policy grammar. Emit a TOML-serialized `[[rule]]` with literal template, host, optional exact workload namespace, `tier = "safe"` and `decision = "auto"`. Reject empty selectors and literal values containing the glob operators `*` or `?`. Omit namespace only for an evidenced non-workload template. A rule applies to all parameters of the named template in that scope. The text cannot pin the version or fault signature. Show the evidenced version alongside it.

Walk the loaded rules in declaration order using the existing tier/glob semantics. Skip disjoint rules. If the next potentially matching rule needs labels whose historical values were never recorded, abstain. Otherwise require its decision to be `approve` and propose insertion immediately before that rule (one-based ordinal). For implicit default approval, append. Abstain for `auto` or `forbid` even when a runtime control would turn auto into manual approval. Never prepend above a prior exception or synthesize label selectors. For example, on host web-01 the following entry goes immediately before a first matching broad safe approve rule:

```toml
[[rule]]
template = "failed-unit-restart"
host = "web-01"
tier = "safe"
decision = "auto"
```

**Read and adoption.** Add `GET /api/remediations/promotion-suggestions` under the human read roles of `/api/remediations/outcomes`. Return UTC start/end, configured minimum and days, and an ordered list of suggestions. Each includes template ID/version, tier, host/namespace, success count, all counted `{command_id, proposal_id}` pairs, literal rule text and placement (one-based `before_rule`, null to append). Sort groups by their key and evidence by command ID. Empty results are HTTP 200 with an empty list. Read errors use the existing API error response. Return neither command envelopes nor raw event payloads. The portal renders the same text and links each command ID to `/remediations/<proposal_id>`. Distinguish loading, read failure and no qualifying scopes.

A policy owner rechecks the suggestion against the current files and representative events with #235's `ravn-server templates test`, edits the policy at the indicated position, and signs the entire file offline with `ravn-server templates sign-policy offline.key policy.toml`. Deliver the file and its adjacent `.sig` through the existing configuration workflow. Template signatures use `templates sign` and a separate signing domain. Verification is opt-in in today's server via `RAVN_TEMPLATE_KEYS_DIR`. Use that trusted public key directory for adoption and keep the offline private key separate from `RAVN_COMMAND_KEY`. On SIGHUP, `rules.rs` checks both sources, records the control audit entry, then swaps the snapshot. A rejected reload retains the previous rules. Viewing a suggestion never triggers any of those operations. [Signing and reload procedures](../docs/upgrading.md)

## Alternatives rejected

The execution-outcomes summary, metrics and filesystem knowledge base do not establish who approved a command or whether its verified postcondition held. An advisory table, promotion job and apply button would add state or authority that a read does not need. The optional MCP tool is deferred. Existing read-only tools in `ravn-mcp/src/tools.rs` call control-plane GETs via `client.rs`; the API is the shared source if a client is added later.

## Risks

Event retention can reduce coverage. Empty or legacy fields must suppress unsupported claims. A late recurrence or a rule reload can invalidate yesterday's suggestion, so show the observation time and require a fresh review before signing. Template upgrades still require independent review because the policy matcher uses the ID. The read reuses the outcomes query's bounded timeout and reports an error on timeout.

## Verification

- O1: Live PostgreSQL at a fixed database time, including 9/10/11 commands, altered thresholds, time boundaries, duplicate reports, verified vs unchecked success, open vs elapsed soak and isolation across scopes/versions.
- O2: Live vetoes from independent commands and late recurrence, plus policy round-trip tests for ordering, wildcards, label ambiguity, disabled auto, forbidden scopes, guarded/dangerous tiers and dangerous capabilities.
- O3: Authenticated GET and portal smoke check. Parse the returned TOML and compare the entire command-ID set with the seeded records. Follow a command ID to its proposal timeline.
- O4: Repeat the GET and compare the queue, policy generation, controls and heads of all three append-only chains. Verify the human-only signed-file workflow against the existing signed reload tests.
