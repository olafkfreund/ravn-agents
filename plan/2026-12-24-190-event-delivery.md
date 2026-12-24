---
status: approved
issue: 190
spec: spec/2026-12-24-190-event-delivery.md
coders:
  5: agy   # independent: docs only, written from this plan, passes its own check
tiers:
  1: "heavy — data integrity and a cross-agent write; a repeat re-runs remediation policy and its circuit breaker"
  2: "heavy — the outbox is the only copy of an alert; concurrent replace and delete"
  3: "heavy — changes the only delivery path; concurrency"
  4: "heavy — concurrency between the alert and its explanation"
  5: "light — two docs and their generated copies, existing sync check"
reviewers:
  - agy   # plan review (owner asked for agy)
  - claude   # diff review by Fable (owner asked)
files:
  - crates/ravn-server/src/db.rs
  - crates/ravn-server/src/ingest.rs
  - crates/ravn-server/src/api.rs   # one live test, one test call site
  - crates/ravn-agent/src/buffer.rs
  - crates/ravn-agent/src/main.rs
  - docs/architecture.md
  - docs/upgrading.md
  - docs-techdocs/architecture.md
  - docs-techdocs/upgrading.md
  - intent/2026-12-24-190-event-delivery.md
  - spec/2026-12-24-190-event-delivery.md
  - plan/2026-12-24-190-event-delivery.md
dependencies: []
---

# Plan: Outbox-first delivery, alert before explanation (#190, #192)

The host agent writes every event to its SQLite outbox, then a drain task
publishes it and removes it only on success. The model runs after the alert is
queued, and its explanation is re-published as the same message (same id and
`occurred_at`). The server makes a repeated publish safe and attaches the
explanation.

Decisions:

- HTTP already answers 503 on a failed insert (#178, #179). No change.
- `nats://` and `ws://` stay at-most-once. No NATS ack, no JetStream.
- A failed entry is skipped until the next 10 s tick; it never blocks the queue.
- "Metric" for a full outbox is a warn log with a running total (`ravnd` has no
  metrics endpoint; a heartbeat field would need a migration).
- `ravn-k8s` publishers get no outbox. `Message`, the schema and the transports
  (`transport.rs`) are unchanged.

## Done when

| Outcome | Proven by | When |
|---|---|---|
| O1 A failed insert over HTTP is answered 503 | `cargo test -p ravn-server agent_publish_is_bound_to_the_token_and_host` (existing) | pre-merge |
| O2 Every event is on disk before publish and leaves only on success | step 3 tests | pre-merge |
| O3 A refused entry does not block newer events | step 3 test `refused_entry_does_not_block` | pre-merge |
| O4 A full outbox drops the oldest and logs the total | step 2 test `prunes_beyond_cap` | pre-merge |
| O5 A hung model does not delay an alert | step 4 test `hung_model_does_not_delay_alert` | pre-merge |
| O6 The explanation attaches once, by the same agent, with no repeated side effects | step 1 test `retried_event_is_acted_on_once` and step 2 tests | pre-merge |
| O7 Docs state at-most-once paths and server-first upgrade | step 5 check | pre-merge |

## Steps

1. Server, repeated publish is safe.
   - `crates/ravn-server/src/db.rs:69-97`: `insert_message` returns
     `anyhow::Result<bool>`, `rows_affected() == 1`.
   - `db.rs:99-116`: `update_explanation(pool, event: &Event, explanation) ->
     anyhow::Result<bool>` with `WHERE id = .. AND occurred_at = .. AND
     agent_id = .. AND explanation IS NULL`.
   - `crates/ravn-server/src/ingest.rs:65-96` `persist_message`: when not
     inserted, run none of `touch_agent`, metrics, broadcast, `maybe_explain`,
     `remediation::prepare`. If the message has an explanation, call
     `update_explanation`; on `Ok(true)` send `db::message_to_stored(message)`
     on `events_tx`; on `Err` log, count `ingest_errors`, return `false`.
     Return `true` otherwise. In `maybe_explain` (`ingest.rs:125-134`) pass
     `&event` to `update_explanation`; count `explanations_generated` and
     re-broadcast only on `Ok(true)` (`Ok(false)`: already explained, do
     neither).
   - `crates/ravn-server/src/api.rs` tests (near `live_pool`, ~line 1924): add
     `#[ignore]` test `retried_event_is_acted_on_once`: publish bare, bare
     again, explained with another `agent_id` (same id and `occurred_at`),
     explained by the owner twice. Expect exactly two broadcasts, the owner's
     explanation stored, `events_ingested` 1. Use a `FailedUnit` event with
     the shipped templates loaded (as `pending_remediation` does) and assert
     `remediation_proposed{decision="approve"}` is 1 (`prepare` is spawned, so
     wait briefly first; the metric counts every call, a proposal row count
     would be deduped anyway). Write it first and see it fail (today the second
     publish broadcasts again).
   → verify by the live test command in Tests, `-- --ignored retried_event`
   Deps: none
   Traps: the live tests are `#[ignore]` and not in CI, so run them by hand;
   `api.rs:1911` calls `insert_message`; `test_state`'s broadcast channel holds
   1, so the test sets a larger `events_tx`; never add a duplicate side effect.
   Skills: none
2. `crates/ravn-agent/src/buffer.rs:25-110`:
   - `enqueue`: `ON CONFLICT(event_id) DO UPDATE SET message =
     excluded.message`; add the pruned row count to an `AtomicU64` and
     `warn!(dropped, dropped_total, "outbox full; dropped oldest")`; add
     `dropped()`.
   - `drain_batch(skip, n)`: `LIMIT ?1 OFFSET ?2`, returns
     `(event_id, stored_json, Message)`.
   - `delete(event_id, stored_json)`: `WHERE event_id = ?1 AND message = ?2`.
   - Adjust the existing caller `main.rs:217-222` and the existing tests.
   - Tests: re-enqueue with an explanation replaces the body (write it first:
     today `INSERT OR IGNORE` keeps the bare one); `delete` with the old body
     keeps the new one; `skip` returns the second entry; `prunes_beyond_cap`
     also asserts `dropped() == 2`.
   → verify by `cargo test -p ravn-agent buffer`
   Deps: none
   Traps: the schema is unchanged, so an existing `outbox.db` still opens.
   Skills: none
3. `crates/ravn-agent/src/main.rs`, one delivery path:
   - `:88-111`: open the buffer before `Transport::connect`; on error warn and
     use `Buffer::open(":memory:", max)?`. No `Option<Buffer>` afterwards.
   - Add `queue(buffer, wake: &Notify, transport, &Message)`: `enqueue` then
     `wake.notify_one()`; if `enqueue` fails, log an error and `tokio::spawn`
     one direct `publish`.
   - Replace `spawn_flush` (`:211-233`) with `drain(buffer, skip: &mut usize,
     publish: FnMut(Message) -> Future) -> bool` and its task. `drain` loops
     over `drain_batch(*skip, 100)`: success → `delete`; publish error →
     `*skip += 1`, warn, return `false`; `delete` error → return `false`
     (no resend loop); empty batch → return `true`. Task: on `true`,
     `select!` on `wake.notified()` or a 10 s `interval` tick (the tick sets
     `skip = 0`); on `false`, sleep 1 s. Set the interval to
     `MissedTickBehavior::Delay`, so ticks missed during an outage do not fire
     back to back and retry a refused entry every second.
   - `:113-137`: queue the startup message; always spawn the drain task.
   - `:305-393`: move the receive loop into `async fn pump(rx, ...)` so it can
     be tested; it queues every message (inline inference stays for now) and
     sets `health.published` / `last_detection` there.
   - `:397-438` `spawn_digest`: queue the digest.
   - Tests: `drain` keeps an entry on failure and removes it on success;
     `refused_entry_does_not_block`; `pump` leaves a sent message in the outbox.
     Write `refused_entry_does_not_block` first, against a `drain` that keeps
     today's stop-at-the-head behaviour, see it fail, then add `skip`.
   → verify by `cargo test -p ravn-agent`
   Deps: 2
   Traps: keep the HTTP-without-token exit (#178); `transport.rs` unchanged.
   Skills: none
4. `crates/ravn-agent/src/main.rs` `pump`, publish first:
   - Write test `hung_model_does_not_delay_alert` first: `InferenceClient`
     with a 30 s timeout against a `TcpListener` that accepts and never
     answers; send one event; within 1 s the outbox holds it. It fails on
     step 3's code.
   - Then: one explainer task fed by `mpsc::channel::<Message>(256)`. `pump`
     queues the bare message, then `try_send`s it (only if it has no
     explanation, not in digest mode; full → `debug!`). The task sets
     `explanation` from `client.explain` and, if `Some`, calls `queue` with the
     same message. Update the comment at `:308-310`.
   → verify by `cargo test -p ravn-agent hung_model`
   Deps: 3 (step 1 only matters at deploy)
   Traps: never `.await` the model or a full channel in `pump`.
   Skills: none
5. `docs/architecture.md:33-34,37,58-63` and `docs/upgrading.md` (new entry beside
   the #178 notes): outbox-first; HTTP is acknowledged after storage and
   retried; `nats://` and `ws://` are at-most-once (the flush, or the socket
   write, is the only signal, and a failed insert drops the event);
   `ravn-k8s` publishers do not retry; upgrade the server before the agents
   (an old server ignores the follow-up and repeats side effects); oldest
   entries are dropped past `RAVN_BUFFER_MAX` (10000) with a warning; alerts
   are sent before the explanation (reactive mode at `:33-34` no longer says
   "inline, before publish").
   Then run `scripts/techdocs-sync.sh`; do not hand-edit `docs-techdocs/`.
   → verify by `grep -l at-most-once docs/architecture.md docs/upgrading.md docs-techdocs/architecture.md docs-techdocs/upgrading.md`
   (all four listed), and `git status --short docs-techdocs` shows only those
   two files
   Deps: none
   Traps: claim nothing this plan does not list.
   Skills: none

Order: 1, 2 and 5 are independent; 3 then 4 stay in the manager's session
(same file).

## Post-merge

1. Upgrade the control plane first, then the agents.
2. On one HTTP agent, stop the server, trigger an event, start the server and
   confirm the event arrives.

## Tests

From the worktree root. The live test needs a throwaway Postgres:

```sh
d=$(mktemp -d)
initdb -D "$d/db" -U ravn --auth=trust >/dev/null
pg_ctl -D "$d/db" -l "$d/log" -o "-p 55190 -k $d -c listen_addresses=127.0.0.1" -w start
DATABASE_URL=postgres://ravn@127.0.0.1:55190/postgres \
  cargo test -p ravn-server retried_event -- --ignored
pg_ctl -D "$d/db" stop
```

Then:

- `cargo test -p ravn-server -p ravn-agent` → all pass.
- `cargo clippy --all-targets -- --deny warnings` → clean.
- `nix flake check -L` → passes (what CI runs).

## Rollback

Revert the PR. No schema or config change; an old agent reads the same
`outbox.db`. Roll back agents before the server.

## Deviations

From the diff review (`claude-diff r1`):

- Step 3: when `enqueue` fails, `queue` awaits the direct publish instead of
  spawning it, so a failing outbox cannot pile up tasks. `queue` is now async.
- Step 3: a failed `delete` also does `skip += 1`, so the entry is not
  published again until the next tick.
- Step 3: the drain task's loop is `drain_loop` (publish closure and retry
  interval as arguments) so the retry tick can be tested.
- F3 pacing (owner-delegated): step 3 slept 1 s after each refused entry; a drain pass now continues past an entry the server refused (`transport::Refused`, an HTTP status answer, 503 included) and `drain_loop` sleeps 1 s only when a whole pass delivered nothing. A transport failure (no HTTP response, a gateway 502 or 504, and any NATS or WebSocket error) still ends the pass, so an outage costs one attempt per pass.

## Evidence

- 1: `cargo test -p ravn-server retried_event -- --ignored` (live Postgres 17) → `test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 128 filtered out`
- 1 red: `cargo test -p ravn-server retried_event -- --ignored` before the change → `the new event and its first explanation  left: 5  right: 2`
- 2: `cargo test -p ravn-agent buffer` → `test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 37 filtered out`
- 2 red: `cargo test -p ravn-agent buffer` with `INSERT OR IGNORE` → `enqueue_replaces_the_body ... FAILED`, `assertion failed: batch[0].1.explanation.is_some()`
- 3: `cargo test -p ravn-agent` → `test result: ok. 55 passed` (lib), `ok. 46 passed` (ravnd)
- 3 red: `cargo test -p ravn-agent refused_entry` with a stop-at-the-head `drain` → `refused_entry_does_not_block ... FAILED`, `left: []  right: [<next event id>]`
- 4: `cargo test -p ravn-agent hung_model` → `test tests::hung_model_does_not_delay_alert ... ok`
- 4 red: `cargo test -p ravn-agent hung_model` on step 3's code → `the alert waits for the model: Elapsed(())`
- 5: `grep -l at-most-once docs/architecture.md docs/upgrading.md docs-techdocs/architecture.md docs-techdocs/upgrading.md` → all four listed; `git status --short docs-techdocs` → `M architecture.md`, `M upgrading.md` only (agy run 3b66efe2-5302-4492-a825-cd5005da5cfb, rechecked by the lead)
- all: `cargo clippy --workspace --all-targets -- -D warnings` → `Finished` with no warnings; `cargo test --workspace` → every `test result: ok`, 0 failed; `cargo test -p ravn-server -- --ignored` (live) → `ok. 23 passed; 0 failed`
- O1: `cargo test -p ravn-server agent_publish_is_bound_to_the_token_and_host` → `test api::tests::agent_publish_is_bound_to_the_token_and_host ... ok`
- O2: `cargo test -p ravn-agent` → `drain_keeps_an_entry_until_it_is_published`, `pump_leaves_a_sent_message_in_the_outbox` in `ok. 47 passed`
- O3: `cargo test -p ravn-agent` → `refused_entry_does_not_block` in `ok. 47 passed`
- O4: `cargo test -p ravn-agent buffer` → `buffer::tests::prunes_beyond_cap ... ok`
- O5: `cargo test -p ravn-agent hung_model` → `hung_model_does_not_delay_alert ... ok`
- O6: `cargo test -p ravn-server retried_event -- --ignored` → `ok. 1 passed`; `cargo test -p ravn-agent buffer` → `ok. 6 passed`
- O7: `scripts/techdocs-sync.sh` then the step 5 grep → no further drift; all four files listed
- review fixes: `cargo test -p ravn-agent` → `ok. 55 passed` (lib), `ok. 51 passed` (ravnd)
- review fixes red (each fix removed in turn) → `drain_loop_retries_a_skipped_entry`, `explanation_is_queued_as_the_same_message`, `failed_delete_does_not_resend_in_the_same_pass`, `failed_outbox_write_holds_the_caller_until_published` each `FAILED`
- review fixes, all: `cargo clippy --workspace --all-targets -- -D warnings` → `Finished` with no warnings; `cargo test --workspace` → 408 passed, 0 failed; `cargo test -p ravn-server -- --ignored` (live Postgres 17) → `ok. 23 passed; 0 failed`
- D2 red: `cargo test -p ravn-agent refused_entries_do_not_pace_delivery` → `refused entries delay the deliverable one: Elapsed(())`; `test result: FAILED. 0 passed; 1 failed`
- D2: `cargo test -p ravn-agent refused_entries_do_not_pace_delivery` → `test result: ok. 1 passed; 0 failed`
- D3 red: `cargo test -p ravn-agent transport_failure_ends_the_pass` → `assertion left == right failed: left: 3, right: 1`; `test result: FAILED. 0 passed; 1 failed`
- D3: `cargo test -p ravn-agent transport_failure_ends_the_pass` → `test result: ok. 1 passed; 0 failed`
- D3 red: `cargo test -p ravn-agent gateway_error_ends_the_pass` → `assertion left == right failed: left: 3, right: 1`; `test result: FAILED. 0 passed; 1 failed`
- D3: `cargo test -p ravn-agent gateway_error_ends_the_pass` → `test result: ok. 1 passed; 0 failed`

## Review triage

- agy-plan r1: 5 findings
- agy-plan r1 F1 `docs/architecture.md:33` still says "explain inline, before publish" => fixed (plan step 5, spec Docs)
- agy-plan r1 F2 `maybe_explain` handling of `Ok(false)` unspecified => fixed (plan step 1, spec server design)
- agy-plan r1 F3 drain interval replays missed ticks after an outage => fixed (plan step 3, spec drain design)
- agy-plan r1 F4 step 1 test does not prove "no repeated remediation" => fixed (plan step 1, spec Verification O6); asserted on the `remediation_proposed` metric because proposal rows are already deduped per event
- agy-plan r1 F5 inference comment is at `main.rs:305-307`, not `:308-310` => rejected: it is at `:308-310`; `:305-307` is the `drop(tx)` comment and `let inference` starts at `:311`
- claude-diff r1: 5 findings
- claude-diff r1 F1 the drain task's retry tick has no test => fixed (crates/ravn-agent/src/main.rs, `drain_loop_retries_a_skipped_entry`)
- claude-diff r1 F2 nothing tests that an explanation is queued => fixed (crates/ravn-agent/src/main.rs, `explanation_is_queued_as_the_same_message`)
- claude-diff r1 F3 each refused entry costs 1 s per retry pass and never expires => fixed (crates/ravn-agent/src/main.rs)
- claude-diff r1 F4 a failing `delete` resends the same entry every second => fixed (crates/ravn-agent/src/main.rs, `failed_delete_does_not_resend_in_the_same_pass`)
- claude-diff r1 F5 direct-publish fallback spawns unbounded tasks => fixed (crates/ravn-agent/src/main.rs, `failed_outbox_write_holds_the_caller_until_published`)
