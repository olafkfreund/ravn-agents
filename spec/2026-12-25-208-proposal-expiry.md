---
status: approved
issue: 208
author: olafkfreund
intent: intent/2026-12-25-208-proposal-expiry.md
---

# Spec: expire pending proposals and refuse a stale approval

## Root cause (proven)

`approve_remediation` in `crates/ravn-server/src/db.rs:902-950` updates the
record `WHERE proposal_id = $1 AND decision_state = 'pending'` and nothing
else: no age, no template. The handler in `crates/ravn-server/src/api.rs:544-578`
takes the template with `state.templates.get(&proposal.template_id)` and never
compares its `version` with `proposal.template_version`. Nothing in the server
ever moves a proposal out of `pending` on its own, and `release_fault`
(`db.rs:755`) is called only from the approve, reject and auto-approve paths,
so the `pending_faults` claim lives as long as the proposal.

Evidence, all against `main` at `fbbc052` with a throwaway Postgres 18:

- A scratch test that inserts a 30-day-old pending proposal, lets the same
  fault fire again, then approves the old one through the handler printed
  `RED208 reproposed=false approve_status=200 OK commands_queued=1`.
- The two tests of plan step 2, run before any change
  (`cargo test -p ravn-server -- --ignored stale_proposal_expires changed_template_is_refused`):
  `a proposal older than the TTL was approved  left: 200  right: 409` and
  `approved with a template other than the proposed one  left: 200  right: 409`;
  `test result: FAILED. 0 passed; 2 failed`.
- The sweeper check of plan step 3 against the current binary, 75 s after
  seeding a 2-hour-old pending proposal:
  `sweep: old=pending young=pending claims=1 history=none api=decision:pending decision:pending`,
  exit 1.
- `decision_state` is free text: `pg_constraint` lists only `NOT NULL`
  constraints and the primary key on `remediation_records`, and
  `decision_json` is `jsonb`. A new decision value needs no schema change.
- The expiry statement of D3 was run on seeded rows in a rolled-back
  transaction: a 2-hour-old row became `expired` with no claim and the history
  `expired:system:{"ttl_secs": 3600}`; a second run changed nothing; a row
  exactly at the limit and a new row stayed `pending`. Its plan is an index
  scan on `(decision_state, proposal_created_at)`.
- What already protects: all three shipped templates and all five example
  templates declare a precondition (`grep -c preconditions templates/*.toml
  examples/remediation-templates/*.toml`), and the actuator checks it before
  any step (`crates/ravn-actuator/src/lib.rs:200-217`, test
  `failed_precondition_skips_all_steps`).

## Design

### D1. A fourth decision, `expired` (O1, O2)

`ravn_core::Decision` gains `Expired { at: DateTime<Utc> }`, serialized as
`{"decision":"expired","at":"..."}`. `decision_state` holds `expired`. The
history entry has kind `expired`, actor `system` and detail
`{"ttl_secs": <limit>}`. No migration: see the root cause.

### D2. The limit (O1)

`RAVN_PROPOSAL_TTL_SECS`, default 3600, floor 60, parsed like
`RAVN_COMMAND_TTL_SECS` (an unparsable value means the default). Age is
`now() - proposal_created_at` on the database clock, so replicas agree. The
limit is one value per server, not stored per proposal: changing it applies to
proposals that are still pending.

1 hour is the safest small default: it fails closed. It is the decision most
worth a second look, because a fault that fires once (a failed unit) is not
proposed again after its proposal expires; the operator restarts the unit by
hand or lets it fail again.

### D3. One statement expires (O1, O2)

`db::expire_proposals(conn, ttl_secs, only: Option<Uuid>)`:

```sql
WITH gone AS (
    UPDATE remediation_records
    SET    decision_state = 'expired', decision_json = $1, updated_at = now()
    WHERE  decision_state = 'pending'
      AND  proposal_created_at < now() - make_interval(secs => $2)
      AND  ($3::uuid IS NULL OR proposal_id = $3)
    RETURNING proposal_id, proposal_created_at
), released AS (
    DELETE FROM pending_faults WHERE proposal_id IN (SELECT proposal_id FROM gone)
)
INSERT INTO remediation_transitions
    (proposal_id, proposal_created_at, kind, actor, detail)
SELECT proposal_id, proposal_created_at, 'expired', 'system',
       jsonb_build_object('ttl_secs', $2::bigint)
FROM gone
```

The decision, the released claim and the history entry are one statement, so
they commit or fail together, and the history entry exists only for a row this
statement changed. Against a concurrent approval, rejection or second expiry of
the same row, the row lock decides: the later statement re-reads
`decision_state`, finds it is no longer `pending`, and changes nothing.

### D4. Approval expires first (O2)

`db::approve_remediation` runs D3 for its one proposal inside the approval
transaction, after the freeze check. If it expired the row, the transaction
commits and the answer is the new `Decided::Expired`. `now()` is the
transaction's start time in Postgres, so the expiry check and the approving
`UPDATE` see the same instant: there is no gap between them. When the approving
`UPDATE` matches no row, a lookup of `decision_state` tells `Expired` from
`NotPending` (and `NotFound`); `reject_remediation` uses the same lookup in
place of its own. The API answers `Expired` with 409 and
`this proposal expired before it was decided; nothing was run. A new one is proposed when the fault fires again`.

Rejecting a proposal that is past the limit but not yet marked is still
allowed: it runs nothing and releases the claim.

Expiry is said first. The handler refuses for the template's sake (D6, or a
template that is no longer loaded) before the approval transaction starts, so
on that path it first runs D3 for the proposal and answers `Expired` when the
proposal is expired, just now or earlier. Otherwise an approver would be told
to reject a proposal that can no longer be rejected.

### D5. The background expiry (O1)

A supervised task in `ravn-server` runs D3 for all proposals at start and then
every 60 seconds, and logs how many it expired. It is not part of `/ready`:
D4 refuses a stale approval whether or not this task runs; the task only
releases claims and updates what the list shows. Every replica runs it; D3
makes that harmless.

### D6. The approval is bound to the template version (O3)

In the handler, after the template lookup: if `template.version` differs from
`proposal.template_version`, answer 409 with
`template <id> changed since this was proposed (version <a> then, <b> now); reject it and wait for a new proposal`.
Nothing is signed, and a proposal within the limit is not written to: it
stays pending and expires by D5. A proposal past the limit is expired and
answered as in D4.
This is the smallest way to make "the proposal's preconditions" mean the ones
the approver saw; it goes one step beyond the issue's Expected and can be
struck before approval without touching the rest.

### D7. The host check stays with the agent (O4)

The server has no way to ask a host for its state: agents pull commands, and
no event says that a fault is gone. So "the fault is still open" is enforced
in two places: on the server by age (D4) and template version (D6); on the
host by the precondition the signed command carries, which the actuator
evaluates before any step, at most one command TTL (300 s) after the approval.
A false precondition is reported as `precondition_failed` with the observed
value and the portal already shows it. No code changes for this; the existing
tests are run again.

### D8. Portal and `ravn-mcp` (O5)

- Portal: the `Decision` type gains `expired`; the history shows an `Expired`
  badge and a line saying nothing was run, with the time. Today any unknown
  decision is drawn as `Pending`. The refusal text needs no change: the portal
  already shows the body of a 409.
- `ravn-mcp`: it builds against `ravn-core`, so it reads the new value once
  rebuilt. `approve_remediation` already refuses an id that is not pending
  before it posts, and relays the body of a 409. The change is one sentence in
  the tool description and three test cases, one of them for that relay.

### D9. Docs (O6)

A section at the top of `docs/upgrading.md`, one clause in the
`approve_remediation` row of `docs/mcp-server.md`, one sentence under
"Prepare" in `docs/architecture.md`; `scripts/techdocs-sync.sh` regenerates
`docs-techdocs/`.

## Alternatives rejected

- **A read-only probe before signing** (the server asks the agent to evaluate
  the preconditions, then approves): needs a new signed command type and an
  approval that waits for an agent poll. Large, and the actuator already makes
  the same check a few seconds later.
- **An `expires_at` column per proposal:** a migration and a backfill for a
  value that is the same for every row. The limit is server configuration.
- **Expiry only at approval time, no background task:** the claim of a
  forgotten proposal would never be released and the list would show `pending`
  for ever.
- **Expiry only in the background task:** an approval within a minute after
  the limit, or with the task stopped, would still go through.
- **Recording expiry as `rejected` by `system`:** needs no new value, but the
  issue asks for the status `expired`, and a rejection by nobody misleads the
  audit trail. It is the form the rollback uses.
- **410 Gone for the refusal:** the portal and the upgrade notes treat 409 as
  "cannot be decided" and show its text; 410 would need client changes.
- **Hashing the template instead of comparing versions:** catches an edit that
  kept the version number, at the cost of a stored hash per proposal and a
  migration. Out of scope; the version is the operator's contract.
- **Refusing to approve a template without preconditions:** no shipped or
  example template lacks one; it would reject legitimate read-only templates.
- **A metric, a history filter for expired, a module option, a "time left"
  column:** not asked for. The history entry and one log line are the audit.

## Risks

- **First start after the upgrade** expires every pending proposal older than
  the limit, on every installation. The upgrade notes say so and how to keep
  them (set a larger limit first).
- **A fault that fires once and stays** has no proposal after expiry until it
  fires again. Stated in the notes and in the portal's expired line.
- **Older binaries cannot read `expired`:** a server from before this change
  fails `GET /api/remediations` with 500 once an expired record exists. All
  replicas are upgraded together, and a rollback first rewrites expired
  records as rejected by `system:expiry` (SQL in the plan). An older portal
  draws an expired record as `Pending` in the history; an older `ravn-mcp` is
  unaffected, because it parses only the pending list.
- **A template edited without a version bump** is not noticed by D6.
- **Tests share one database:** the background expiry must not run against the
  shared test database, where other tests keep old pending rows. Its tests use
  a scratch database.
- **Clock:** proposals are stamped by the server and compared on the database
  clock; skew of seconds is irrelevant against a limit of at least a minute.

## Verification

- O1: `cargo test -p ravn-server -- --include-ignored expire_stale` (state,
  claim, history, a second run changes nothing, decided and young rows
  untouched), and the sweeper check of the plan against a running server:
  `sweep: old=expired young=pending claims=0 history=expired:system api=decision:expired decision:pending`.
  The default and the floor of the limit: `cargo test -p ravn-server proposal_ttl`.
- O2: `cargo test -p ravn-server -- --include-ignored stale_proposal_expires`
  (409, the word `expired`, no command, one history entry, the fault free
  again, a young proposal still approved, and a stale proposal whose template
  also changed answered as expired) and `stale_approval_and_sweep_agree`
  (8 stale proposals, approval and expiry concurrently: every approval is
  refused, no command, one `expired` entry each).
- O3: `cargo test -p ravn-server -- --include-ignored changed_template_is_refused`
  (409, both version numbers in the body, no command, the record still pending).
- O4: `cargo test -p ravn-actuator precondition` passes unchanged.
- O5: `pnpm build && pnpm test` in `portal/`, and
  `grep -c 'decision === "expired"' src/pages/Remediations.tsx` printing 2
  (the type check does not notice a missing branch); `cargo test -p ravn-mcp`
  (an expired record is not approvable and parses as `Decision::Expired`; the
  body of a 409 reaches the caller).
- O6: the greps of the docs step and `scripts/techdocs-sync.sh` leaving
  `git status --porcelain docs-techdocs` equal to the copied docs.
