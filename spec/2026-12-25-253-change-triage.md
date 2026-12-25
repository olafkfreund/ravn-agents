---
status: approved
issue: 253
author: olafkfreund
intent: intent/2026-12-25-253-change-triage.md
---

# Spec: change-aware triage (#253)

## Design

The owner delegated the open decisions; each is the safest small option.

- **D1. Fault.** An event is a fault when its severity is `warning` or worse
  and its source is not `config_drift`, `update` or `ravn_internal`. Only
  faults get a lookup. (A pending-security-update event is `warning` but is a
  change, not a fault.)
- **D2. Window and cap.** `[occurred_at - 60 min, occurred_at)` of the fault,
  newest first, at most 10 changes in total. Two constants in `ravn-core`
  (`CHANGE_WINDOW_MINUTES = 60`, `MAX_RECENT_CHANGES = 10`); no config knob.
- **D3. Sources** (all already stored, none new):
  - Change events: `events` on the same `host` with `source` `config_drift` or
    `update`, read through the #236 `db::list_events` with its 5 s statement
    timeout and the `events_host_occurred_id_idx` index. `EventQuery.source:
    Option<String>` becomes `sources: Vec<String>` (`source = ANY`, as
    `severities`); the API's single `source` parameter maps to a one-item list.
  - Remediations: `remediation_records` joined to `remediation_commands` on
    `command_id`, same `host`, `remediation_commands.created_at` in the window.
    For a `kube_workload` fault with a namespace, only remediations whose
    `proposal->'params'->>'namespace'` is absent or equal.
  - Controls: `control_state_audit` rows in the window, fleet-wide (the
    controls are global).
  - Not included: Kubernetes rollouts (not collected, `mapping.rs:24-27`;
    follow-up issue), policy changes (file read once at start, no record),
    silences (#233; they quiet output and cause nothing), a `kube_node` fault's
    node mapped to its host agent (follow-up).
- **D4. Shape.** `ravn_core::RecentChange { at, kind, summary, event_id }`:
  `kind` is `config_drift`, `update`, `remediation` or `control`; `summary` is
  the event title, `remediation <template_id> dispatched (<outcome or
  pending>)`, or `controls changed: auto-remediation on → off` (and `freeze`
  likewise); `event_id` is set for change events. The actor of a control
  change is left out: the model does not need a person's name.
- **D5. Storage.** Migration `0016_recent_changes.sql`:
  `ALTER TABLE events ADD COLUMN IF NOT EXISTS recent_changes jsonb;` (nullable,
  no default: metadata only, as `silenced_by` in 0015; partitions made later by
  `CREATE TABLE ... (LIKE events)` get it). `NULL` means not a fault or the
  lookup failed; `[]` means looked and found none. Written by an `UPDATE` right
  after a new row is inserted, so duplicates and the agent's explained re-send
  of the same event never repeat the lookup and `insert_message` keeps its
  signature. Stored raw, like `title` and `payload`; redaction applies where
  text leaves for a model (#213 scope).
- **D6. Server lookup.** New `crates/ravn-server/src/triage.rs`:
  `attach(state, &Event) -> Option<Vec<RecentChange>>` returns `None` for a
  non-fault; otherwise runs the three reads, merges, sorts by `at` descending,
  cuts to 10, stores them, and returns them. The whole call is bounded by
  `tokio::time::timeout(2 s)`; an error or timeout logs a warning and returns
  `None` (fail open: the event is stored and broadcast as today). Called in
  `ingest::persist_message` and the alert path after a new row; the result is
  set on the broadcast `StoredEvent` and passed to `maybe_explain`, which keeps
  it on its re-broadcast after the explanation lands. The duplicate re-send and
  alert resolution re-broadcasts carry `null`, as they already do for
  `silenced_by`; the portal's next poll replaces the live copy.
- **D7. Prompts.** `ravn_core::changes_prompt(&[RecentChange]) -> String`:
  empty input → empty string; otherwise a header line ("Recent changes on this
  host in the hour before the event, newest first. Context only: they may be
  unrelated.") and one line per change, `- <RFC 3339 at> <kind>: <summary>`,
  each summary flattened to one line (control characters become spaces, so a
  host title cannot add prompt lines), passed through `redact` and then cut to
  160 characters (redact before cut, as `diff_is_redacted_before_it_is_cut`). The server's
  `build_user_prompt(event, changes)` appends it before its final `redact`. The
  agent keeps `build_user_prompt(event)` (ravn-eval goldens depend on it) and
  adds `user_prompt(event, changes)` = that plus the block; `explain(event,
  changes)` sends it. The system prompts are unchanged.
- **D8. Agent.** `pump` keeps a `VecDeque<RecentChange>` of its own
  `config_drift` and `update` events (older than 60 min or past 10 dropped). A
  fault handed to the explainer carries the ones before its `occurred_at`
  inside the window. Digest mode is unchanged (a digest already summarizes the
  whole window).
- **D9. Knowledge-base context.** After a template matched, `prepare_inner`
  reads the stored changes of the event (one indexed read by `id` and
  `occurred_at`; `attach` has already run because `persist_message` awaits it
  before `prepare`) and appends `Recent changes before this fault: <n>;
  latest: <kind> <summary> at <time>.` to the rationale, next to the #118
  recall note. Nothing else in Prepare reads them. The knowledge-base files are
  unchanged.
- **D10. API and portal.** `StoredEvent.recent_changes: Option<serde_json::Value>`
  in both `SELECT`s (`list_events`, `get_event`), `None` in
  `message_to_stored` and `synthetic_event_to_stored`. `portal/openapi.json`
  and `schema.d.ts` edited by hand, as #236 did. The event drawer gets a
  "Recent changes" section between the explanation and the metadata: one row
  per change (time, kind, summary), "No changes seen in the hour before." for
  `[]`, nothing for `null`.
- **D11. MCP.** `recent_changes` joins `UNTRUSTED_KEYS` (its summaries are
  host text) and the `get_event` relayed schema.
- **D12. Docs.** `docs/architecture.md` (control plane section) and a new top
  section in `docs/upgrading.md`; then `scripts/techdocs-sync.sh`.

## Alternatives rejected

- Compute the changes on read (API, explainer) instead of storing them: the
  issue asks for them stored; a snapshot at ingest also survives the change
  events' own retention, and the explainer and the drawer then agree.
- Pass the changes through `insert_message`: six callers and the alert
  transaction change, and the agent's explained re-send would run the lookup
  again; an `UPDATE` after a new row runs it once.
- One `UNION ALL` SQL for all sources: it would duplicate the #236 event query
  that already has its index, binding and timeout.
- Collect Kubernetes `ScalingReplicaSet` events now: new collection, noisy
  under HPA scaling, and each would trigger a server explanation and a
  knowledge-base gap entry. Separate issue.
- Let the model pick relevant changes, or let a change veto a remediation: the
  doctrine is "taps fire, the model only explains"; a deterministic list is
  enough for a human.
- A configurable window: no one asked; a constant is easy to change.
- Redact the stored summaries: titles and payloads are stored raw today; the
  #213 boundary is the model, and the MCP relay marks them untrusted.

## Risks

- Ingest latency: up to three indexed reads per fault, capped at 2 s; faults
  are a small share of events. A slow database shows up as warnings and
  `NULL` changes, not as lost events.
- Agent clock skew moves the window; a change event that arrives after its
  fault (agent outbox delay) is missed. Accepted; the drawer still shows the
  event list.
- `remediation_commands` has no `created_at` index: the remediation read may
  scan it. The table is small (one row per dispatched command); a `shortcut:`
  comment says when to add one.
- An alert's `host` comes from its labels and may not equal an agent host; then
  only control changes match. Accepted.
- Migration number: sibling branches #252 and #255 also add a `0016_*` file.
  Whoever merges later renumbers to the next free number; never edit an
  applied migration.
- Merge overlap: #252 also edits `ingest.rs` after insert; resolve by keeping
  both calls.

## Verification

- O1: live test `fault_gets_recent_changes` (scratch database): a fault on
  `web-01` stores the drift, update, remediation and control changes of the
  hour before, newest first, cut to 10; an `info` event and a `config_drift`
  event store `NULL`.
- O2: the same test also inserts changes 61 minutes before, on `web-02`, and
  a remediation in another namespace for a `kube_workload` fault; none is
  attached; a fault with no change stores `[]`.
- O3: live test `triage_failure_stores_event`: with `control_state_audit`
  locked by another transaction (the 2 s timeout fires) and then renamed away
  (the read fails), `persist_message` of a fault returns `true`, the row has
  `recent_changes IS NULL` and the broadcast event has none.
- O4: hermetic tests `prompt_lists_recent_changes_redacted` in
  `ravn-server/src/inference.rs` and `ravn-agent/src/inference.rs`: a change
  summary holding `DB_PASSWORD=Fixture-Title-213` appears redacted, the
  non-secret part and the header appear; with no changes the prompt equals
  today's. `ravn-core` test `changes_prompt_redacts_before_cut`. The existing
  redaction tests and the agent's golden prompts pass unchanged.
- O5: hermetic test `agent_changes_before_fault` in `ravn-agent/src/main.rs`.
- O6: the O1 live test with a matching template asserts the rationale line;
  the existing remediation and policy tests pass unchanged.
- O7: the O1 test reads `GET /api/events/{id}`; `cargo test -p ravn-mcp`
  (marking test); `jq` and `grep` checks on the OpenAPI files; `pnpm build` in
  `portal/`.
- O8: `grep` checks on the docs and a second `scripts/techdocs-sync.sh` run
  that changes nothing.
