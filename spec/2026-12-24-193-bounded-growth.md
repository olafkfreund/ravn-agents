---
status: approved
issue: 193
author: olafkfreund
intent: intent/2026-12-24-193-bounded-growth.md
---

# Spec: bounded memory and bounded queries in the control plane (#193)

## Design

### O1, O2: paged remediation list

`GET /api/remediations` takes three optional query parameters:

| Parameter | Meaning |
|---|---|
| `limit` | records to return, default 100, clamped to 1-500 |
| `before` | id of the last proposal already seen; returns older records |
| `pending` | `true` returns only proposals awaiting a decision |

The body stays an array of `RemediationRecord`, newest first, ordered by
`(proposal_created_at, proposal_id)`. The next page is
`before=<last record's proposal.id>`. The cursor is the id and the server looks
up its `(created_at, id)`, so no timestamp crosses the wire (the JSON has
nanoseconds, the column microseconds). An unknown id gives an empty page.

Migration `0008_remediation_list_index.sql` adds an index on
`(proposal_created_at DESC, proposal_id DESC)`: today no index serves the
unfiltered order, so `LIMIT` alone would still sort the whole table.

`pending` is needed because of the limit: without it a pending proposal older
than the newest 100 records would vanish from the portal, and MCP approval
(which looks the proposal up in the list) would refuse it.

- Portal: one query for pending (`pending=true&limit=500`), one paged query for
  history with a "Load older" button, shown whenever an older page exists, even
  if the loaded history is empty. History counts show `+` while more exists.
- MCP: `list_remediation_proposals` accepts `limit` and `before` and asks for
  `pending=true` by default. It clamps `limit` to 1-500 and rejects a
  non-integer `limit` or non-string `before`, like `list_recent_events`. The
  approval check reads pending pages until it finds the id or runs out (also
  stopping on a malformed page or a cursor that does not move); the match
  condition does not change.

### O3: capped circuit breaker

`CircuitBreaker::tripped` and `record` become one `admit` call under one lock,
which also closes the gap where two concurrent events both pass the check.

- At most 10,000 (host, template) keys.
- When a new key arrives and the table is full, keys with no hit inside the
  window are removed. If it is still full, the new key is refused: the decision
  is `approve` (a human decides) and `ravn_circuit_breaker_overflow_total`
  increments.
- A host longer than 253 bytes (the DNS name limit) is refused the same way, so
  10,000 keys is also a bound in bytes.

Live entries are never evicted: evicting one would reset that host's limit, so
a flood of invented host names could switch the breaker off. This changes the
recommended "eviction metric" into an overflow metric, which is the event an
operator has to act on. There is no periodic sweep: the cap already bounds the
memory, and expired keys are removed when the room is needed.

### O4: bounded per-event tasks

Two semaphores in `AppState`:

- Prepare, 8 permits (the database pool has 10). `prepare` waits for a permit
  before spawning, so a slow database slows ingestion instead of piling up
  tasks. No proposal is skipped. Meanwhile messages wait in the NATS client's
  subscription buffer, which is bounded.
- Explain, 4 permits. `maybe_explain` uses `try_acquire`: with none free the
  explanation is skipped, counted in `ravn_explanation_errors_total` and logged.
  The event keeps its deterministic title, which is already what happens when
  the model fails. Ingestion never waits for the model.

## Alternatives rejected

- A `{items, next}` envelope: breaks the portal, MCP, e2e and demo scripts.
- Offset paging: rows shift as new proposals arrive.
- A timestamp cursor: precision mismatch and URL encoding for no gain.
- `limit` without `pending`: hides old pending proposals (see above).
- Evicting the oldest breaker key at the cap: a breaker bypass.
- A bounded channel with a worker pool: more code than a semaphore.
- `try_acquire` for prepare: silently drops remediations.
- Awaiting prepare inline: one at a time, so one slow insert stalls everything.
- Environment variables for the four limits: nobody asked.

## Risks

- Behaviour change: a client that expects the whole history now gets 100
  records. `scripts/e2e-k8s.sh` and the demo script look for the newest ones,
  so they keep working. Documented in `docs/upgrading.md`.
- Under sustained overload the NATS client drops messages once its subscription
  buffer is full (slow consumer). Before, memory grew until the process died.
- A fleet with more than 10,000 active (host, template) pairs in one window gets
  manual approval for the rest; the metric shows it.
- The portal refetches every loaded history page every 5 seconds; the cost
  grows only with the pages a user asks for.
- The index is built at startup and blocks writes to `remediation_records`
  while it builds; the table is small.
- Other open branches (#190) may touch `ingest.rs` or take migration number
  0008: rebase and renumber.

## Verification

- O1: live-database router test `remediation_list_pages` (limit, `before`,
  equal timestamps).
- O2: the same test for `pending=true`; `cargo test -p ravn-mcp` for the pass
  through and the paged approval check; `pnpm build` for the portal.
- O3: unit tests `breaker_table_is_capped_and_fails_closed` and
  `breaker_refuses_oversized_host`.
- O4: tests `prepare_waits_for_a_free_slot` and
  `explain_is_skipped_when_saturated`, each with zero permits (waits or skips)
  and with one (the task holds it and returns it).
