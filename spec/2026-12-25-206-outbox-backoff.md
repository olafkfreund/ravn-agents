---
status: approved
issue: 206
author: olafkfreund
intent: intent/2026-12-25-206-outbox-backoff.md
---

# Spec: agents back off when the control plane answers 429 or 503

## Design

All of it is in `crates/ravn-agent/src/buffer.rs`, the outbox and drain that
`ravnd` and `ravn-k8s` share. No other product file changes: `drain_loop` and
`spawn_drain` keep their signatures, so `crates/ravn-agent/src/main.rs:196` and
`crates/ravn-k8s/src/publish.rs:60` stay as they are.

The design was built once as a throwaway prototype on fbbc052 and removed
again: `cargo test -p ravn-agent` (65 and 52 passed), `cargo test -p ravn-k8s`
(outbox: 6 passed) and `cargo clippy --workspace --all-targets -- -D warnings`
were green with it.

- **D1. A third kind of answer.** `ack` (`buffer.rs:36-56`) returns a new error,
  `Overloaded(String, Option<Duration>)`, for 429 and 503. The second field is
  the answer's `Retry-After`. The answers stay as they are otherwise: 202
  stored; 400, 413 and 422 with `x-ravn-publish` dropped; 502 and 504 not
  reached; everything else `Refused`. A 429 or 503 counts whoever sent it,
  the server or a proxy, with or without `x-ravn-publish`: either way more
  requests do not help.
- **D2. It ends the pass.** `drain` stops at the first `Overloaded` answer, as
  it does today when the server is not reached. The entry stays in the outbox.
- **D3. The wait.** `Retry-After`, when it is a whole number of seconds;
  otherwise 2 s doubled with each further overloaded answer (2, 4, 8, 16, 32,
  60), of which a random part between half and all is taken. Either way the
  wait is limited to between 1 s and 60 s. The random part keeps a fleet that
  was turned away at the same moment from coming back at the same moment; it
  uses `rand`, which `ravn-agent` already depends on
  (`crates/ravn-agent/src/remediation.rs:268`). A `Retry-After` is taken as it
  is, because the server chose it.
- **D4. One limit, 60 s.** It applies to the computed wait and to
  `Retry-After`. It is the longest an alarm can sit in the outbox after the
  server has recovered, and it keeps a wrong or hostile header from parking
  an agent. At 60 s a fleet of 1000 agents sends about 22 requests per second
  to an overloaded server (one each per 30 to 60 s); today each of them sends
  its whole outbox every 10 s.
- **D5. A delivery resets the count.** The doubling counts overloaded answers
  since the last stored entry. Under the per-sender rate limit (100 requests,
  10 per second) a pass therefore delivers what the bucket allows, meets one
  429, waits 1 to 2 s and goes on: the backlog drains at the server's own rate
  with one refused request per pass.
- **D6. The answered entry is passed over.** Like a refused entry, it is
  skipped until the retry tick sets the position back (10 s, `buffer.rs:261`).
  The server answers 503 for any failed insert
  (`crates/ravn-server/src/ingest.rs:77-83`), which can be about one payload
  alone and repeat forever. If the drain started every pass at that entry,
  nothing behind it would ever be sent; #190 ruled that out. Order was already
  not guaranteed after an outage (`docs/architecture.md:76-77`).
- **D7. A new event does not cut the wait short.** It is written to the outbox
  as always and sent when the wait ends. This is what the loop already does
  after a pass that did not reach the server (`buffer.rs:264`).
- **D8. State and signature.** `drain` takes `&mut Cursor` in place of
  `&mut usize` and returns `Option<Duration>` in place of `bool`: `None` is
  the old `true` (wait for a wake-up or the tick), `Some(wait)` is the old
  `false` with the time to wait. `Cursor` holds the skip position (public: the
  tick and the tests set it) and the count of D5 (private). `drain_loop`
  sleeps for the returned time.
- **D9. One log line** per overloaded pass, at warning level:
  `control plane overloaded; backing off` with `retry_in_secs`. The existing
  `publish failed; kept in outbox` line stays.
- **D10. Docs.** `docs/architecture.md` (transport section) and a section in
  `docs/upgrading.md`; the generated copies in `docs-techdocs/`.
- **D11. Not in this change.** `ravn-server` (it sends no `Retry-After`
  today); heartbeats (their own timer, `crates/ravn-agent/src/main.rs:134-158`;
  a failed one is only logged); the 1 s retry when the server is not reached
  or answers 502 or 504; a setting for the limits.

## Alternatives rejected

- **Treat 429 and 503 like 502 and 504** (a one-line change in `ack`): the
  pass ends, but the retry is a flat 1 s, which is one request per second per
  agent for as long as the overload lasts, and `Retry-After` is ignored. The
  issue asks for a back-off.
- **A fixed wait** (10 s, say): fewer lines, but an overload that lasts keeps
  getting the same load from the fleet, and a rate-limited backlog would drain
  at a tenth of the allowed rate.
- **Retry the same entry first after the wait** (do not pass it over): keeps
  the order, but one entry that is always answered 503 blocks the queue until
  the outbox overflows and alarms are dropped.
- **Let a new event end the wait:** an event storm on the hosts would then
  reach the overloaded server at once, which is the case the wait is for.
- **A larger limit for `Retry-After`** (5 minutes): only a proxy would ask
  for it, the load saved below one request per minute per agent is nothing,
  and alarms would wait five minutes after recovery.
- **`ravn-server` sends `Retry-After`** on its 429: useful, but a server
  change with its own tests and upgrade order, and the agents work without
  it. Left for a follow-up issue if wanted.
- **A change of `drain`'s return type only, with the count kept in
  `drain_loop`:** the loop cannot see whether a pass delivered anything, so it
  cannot reset the count (D5) without a second return value. One small struct
  passed to `drain` is less.
- **tokio's paused clock for the tests:** needs the `test-util` feature in the
  workspace `Cargo.toml`. The waits are returned by `drain`, so the unit tests
  need no clock at all; only the two end-to-end tests run in real time.

## Risks

- **One entry that is always answered 503, on a quiet agent.** Nothing is
  delivered in between, so the count is not reset and the wait for that entry
  grows to 30 to 60 s. An alarm raised during such a wait is sent when it
  ends, up to 60 s late. Today it is sent at once, and the stuck entry is
  resent every 10 s. The limit of D4 bounds the delay; the real fix is for
  the server not to answer 503 for a payload it can never store, which is
  outside this change.
- **Slower drain after an outage, by design.** A backlog larger than the rate
  limit drains at the server's refill rate (10 per second by default), as it
  effectively does today, but without the refused requests in between.
- **Timing in tests.** tokio's `test-util` is not enabled, so the two
  end-to-end tests run in real time (about 5 s and up to 12 s). They count
  requests after 2 s: at most two are possible by then (the third comes at 3 s
  at the earliest), which leaves 1 s for a slow machine.
- **API of the shared library.** `drain`'s signature changes. Its only callers
  are `drain_loop` and tests in `crates/ravn-agent/src/main.rs`.
- **Hosts.** No deployment in this change. Agents pick it up with their next
  release; order against the server does not matter.

## Verification

- O1: `cargo test -p ravn-agent --bin ravnd overloaded_server_is_not_hammered`
  (`ravnd`'s HTTP transport, stub answering 503, three entries: one or two
  requests in 2 s; six today) and
  `cargo test -p ravn-k8s --test outbox overloaded_control_plane_is_not_hammered`
  (`Publisher` over HTTP ingest, five entries: one or two requests in 2 s; ten
  today). Both fail before the change. `cargo test -p ravn-agent --bin ravnd
  http_transport_backs_off_on_429_and_503` shows that 429 and 503 both give
  `Overloaded`.
- O2: `cargo test -p ravn-agent --lib overloaded_answer_ends_the_pass_and_the_wait_grows`
  (seven passes, one request each, waits within half to all of 2, 4, 8, 16,
  32, 60, 60 s) and `retry_after_is_honoured_within_bounds` (7 gives 7 s, 3600
  gives 60 s, 0 gives 1 s); the transport test above reads `Retry-After: 7`
  from a real answer and gets no wait from one given as an HTTP-date.
- O3: the second half of both end-to-end tests (the stub starts answering 202;
  every queued event is stored) and
  `overloaded_entry_does_not_block_and_a_delivery_resets_the_wait`.
- O4: `overloaded_entry_does_not_block_and_a_delivery_resets_the_wait`; the
  existing `refused_entry_does_not_block`, `refused_entries_do_not_pace_delivery`,
  `transport_failure_ends_the_pass`, `gateway_error_ends_the_pass`,
  `http_transport_retries_on_403` (renamed from `..._on_503_and_403`) and the
  Kubernetes `refused_entry_does_not_block_the_next` still pass.
- O5: `grep` for `#206`, `Retry-After` and the log line in the two pages;
  `scripts/techdocs-sync.sh` leaves only their two copies changed.
