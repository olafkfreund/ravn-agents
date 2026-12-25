---
status: approved
issue: 253
author: olafkfreund
---

# Intent: change-aware triage, a fault linked to the recent changes Ravn already sees (#253)

## Problem

When a fault arrives, the first useful question for a human is "what changed
just before this?". Ravn already records several kinds of change: config drift
and update events from the host taps, remediation commands it dispatched, and
changes to its own controls. Nothing joins a fault to those changes. The
operator has to search the event list by hand, and the explainer model never
sees them.

Proven on `90b5051` (main, the base of `feat/253-change-triage`):

- `grep -rnE "recent_changes|RecentChange" crates portal/src | wc -l` → `0`.
  The three hits of `grep -rniE "recent changes|change.?window|what changed"`
  are doc comments in `update.rs:6`, `config_drift.rs:5` and the agent's
  digest prompt (`ravn-agent/src/inference.rs:127`). None of them is a join.
- Both explainer prompts take the event alone:
  `crates/ravn-server/src/inference.rs:117` `fn build_user_prompt(event: &Event)`
  and `crates/ravn-agent/src/inference.rs:154`
  `pub fn build_user_prompt(event: &Event)`. The agent calls
  `client.explain(&message.event)` (`ravn-agent/src/main.rs:355`).
- On the server, `ingest::persist_message` (`ingest.rs:77-141`) and the alert
  path (`alert.rs:194-219`) insert, broadcast, explain (K8s and alerts only,
  `ingest.rs:146-214`) and prepare a remediation. None of them reads other
  events.
- The stored change data exists: `events` rows with `source` `config_drift` or
  `update` (`update.rs:79-168` builds them; #250 added apt and dnf),
  `remediation_records` joined to `remediation_commands` on `command_id`
  (migrations 0005 and 0007), and `control_state_audit` (old and new
  `auto_remediation` and `freeze`, `db.rs:1736-1775`). The #236 index
  `events_host_occurred_id_idx` on `(host, occurred_at DESC, id DESC)` serves a
  per-host time window.
- Ravn does not see Kubernetes rollouts: `ravn-k8s/src/mapping.rs:24-27` drops
  every `Normal` event below `Error`, so `ScalingReplicaSet` never arrives
  (`grep -rn ScalingReplicaSet crates | wc -l` → `0`). The policy file is read
  once at start (`policy.rs:130`, no reload), so policy changes leave no record.

## Proposed outcome

- **O1.** A fault event (severity warning or worse, not itself a change) is
  stored with the changes Ravn saw in the hour before it: config drift and
  update events on the same host, remediation commands dispatched to that host,
  and changes to the controls. Newest first, at most 10.
- **O2.** Changes outside that hour, on another host, or (for a namespaced
  Kubernetes fault) a remediation in another namespace are not attached. A
  fault with no change stores an empty list; a non-fault event stores none.
- **O3.** A failing or slow change lookup never blocks or fails ingestion: the
  event is stored and broadcast without changes.
- **O4.** The explainer prompt, on the server and on the agent, lists the
  recent changes as context only, after redaction (#213). Without changes the
  prompt is unchanged.
- **O5.** The agent passes its own recent config drift and update events to its
  explainer when it explains a fault.
- **O6.** A remediation proposal's rationale names the recent changes next to
  the knowledge-base recall note. Template matching, policy and the `auto`
  decision do not read them.
- **O7.** `GET /api/events` and `GET /api/events/{id}` return the stored
  changes; the MCP `get_event` tool relays them marked untrusted; the portal
  event drawer shows them.
- **O8.** The architecture and upgrade docs describe the lookup and the
  migration.

## Affected users and systems

- `ravn-server`: a new `events` column (migration), ingest and alert paths,
  inference prompt, remediation rationale, read API.
- `ravn-agent` (`ravnd`): the detection pump and the explainer prompt.
- `ravn-core`: a shared change type and its prompt block.
- `ravn-mcp`: the untrusted-key list.
- Portal: the event drawer and the generated API types.
- Operators reading events in the portal or through MCP; any LLM endpoint the
  explainer calls.

## Constraints

- Deterministic lookup only. The model may mention the changes; nothing acts on
  them: no remediation, policy, silence or notification decision reads them.
- Redaction (#213) still applies to everything sent to a model; a change
  summary (an event title can hold a secret) is redacted before it is cut.
- No new collection: only data Ravn already stores. Kubernetes rollout
  tracking and policy-change auditing are separate work.
- Ingestion must not wait long or fail because of the lookup (#193).
- Reuse the #236 event query and indexes; never edit an applied migration.
- Air-gapped: no external service.

## Open questions

None. The owner delegated the open decisions to the manager; the spec records
each as the safest small option (window, cap, sources, storage, failure mode,
Kubernetes scope).
