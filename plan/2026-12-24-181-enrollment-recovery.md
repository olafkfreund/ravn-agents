---
status: approved
issue: 181
author: olafkfreund
spec: spec/2026-12-24-181-enrollment-recovery.md
coders:        # handed-off steps only; if agy is unavailable the manager does the step and the PR says so
  1: agy       # independent: only auth.rs, passes its own unit tests
  2: agy       # independent: separate crate (ravn-agent), passes its own tests
  6: agy       # independent: docs only, written from this plan
tiers:
  1: "heavy - security: throttle for unauthenticated traffic, shared state, memory bound"
  2: "heavy - security: the agent creates and persists a credential"
  3: "heavy - security: who may rotate an agent token, inside the locked transaction"
  4: "heavy - security: static token comparison and accepted credential locations"
  5: "heavy - security and concurrency: auth middleware path for every protected request"
  6: "light - one documentation file with a grep check"
reviewers:
  - agy   # plan review (owner asked for agy)
  - claude   # diff review by Fable (owner asked)
files:
  - intent/2026-12-24-181-enrollment-recovery.md
  - spec/2026-12-24-181-enrollment-recovery.md
  - plan/2026-12-24-181-enrollment-recovery.md
  - crates/ravn-server/src/auth.rs
  - crates/ravn-server/src/api.rs
  - crates/ravn-server/src/state.rs
  - crates/ravn-server/src/main.rs
  - crates/ravn-agent/src/enrollment.rs
  - docs/upgrading.md
dependencies: []
---

# Plan: enrollment recovery and bearer auth hardening (#181, #174)

Approved decisions, complete enough to implement from this file:

- **Recovery.** Before `POST /enroll` the agent stores a next token in
  `<cred_dir>/agent-token.next` (0600) and sends it as
  `X-Ravn-Next-Agent-Token`. `X-Ravn-Agent-Token` (current token) is unchanged.
  When the agent row already has a hash, the server accepts if either header
  matches it, then stores the hash of the next token (server-generated when the
  header is absent) and returns that token. Malformed next header (not 64 hex
  characters): 400. A retry sends the same next token, so it is idempotent.
  The bootstrap token alone still never replaces an existing hash. No schema
  change, no retry loop in the agent. A malformed next header includes
  non-ASCII bytes and is rejected before the transaction starts. The agent
  removes `.next` after every successful response (token or not), after all
  credential files are written; while `.next` exists it re-enrolls even with
  complete credentials and a token (when endpoint and bootstrap token are
  configured). A failed re-enrollment leaves the on-disk token in use.
- **Throttle.** Per source address (IPv4-mapped IPv6 converted to IPv4 first,
  then IPv6 by /64), burst 20, refill 1/s,
  guarding only the agent-token database lookup: take before the lookup, refund
  on a match, 429 when empty. At most 4096 entries, arbitrary eviction. No
  configuration.
- **Warnings.** "agent request denied" at most once per agent ID per 60 s and
  at most 256 IDs per window; a full table logs nothing new.
- **Static tokens** compared with `constant_time_eq`.
- **`?access_token=`** accepted only on `/ws/events` (a WebSocket, not SSE; the
  portal live feed uses it).

## Done when

| Outcome | Proven by | When |
|---|---|---|
| O1 an agent whose enrollment response was lost recovers at its next start | live `cargo test -p ravn-server agent_tokens -- --ignored` + `cargo test -p ravn-agent lost_response` | pre-merge |
| O2 the bootstrap token alone cannot take over an agent that holds a token | live `agent_tokens_retry_after_lost_response` and `agent_tokens_enroll` | pre-merge |
| O3 invalid bearers from one source cause bounded lookups then 429; others unaffected | `cargo test -p ravn-server throttle` | pre-merge |
| O4 denied agent requests log a bounded number of warnings | `cargo test -p ravn-server throttle` | pre-merge |
| O5 static tokens are compared in constant time | `cargo test -p ravn-server` (`role_for` assertions) + diff review | pre-merge |
| O6 `?access_token=` works only on `/ws/events` | `cargo test -p ravn-server query_token_only_on_event_stream` | pre-merge |

## Steps

1. `crates/ravn-server/src/auth.rs` (before `#[cfg(test)]`, line 247, plus tests
   in that module): add `#[derive(Default)] pub struct AuthThrottle` with two
   private maps, `lookups: HashMap<IpAddr, crate::state::TokenBucket>` and
   `denied: HashMap<Uuid, Instant>`, and:
   - `take(&mut self, ip: IpAddr) -> bool`: apply `ip.to_canonical()`, then
     mask IPv6 to /64 (one private helper, shared with `refund`); if the key is
     absent and the map holds 4096 entries, remove one arbitrary entry (comment
     `shortcut:` with that limit); get or insert `TokenBucket::new(20.0, 1.0)`;
     return `consume(1.0)`.
   - `refund(&mut self, ip: IpAddr)`: same masking; `consume(-1.0)` on the
     existing bucket (the next call clamps to capacity). Do not edit
     `state.rs` for this.
   - `warn_denied(&mut self, agent_id: Uuid) -> bool`: false if the ID was
     logged under 60 s ago; drop entries older than 60 s; false if 256 remain;
     else insert and return true.
   Tests: `throttle_blocks_after_burst_per_address` (20 true, then false;
   another address still true), `throttle_refund_keeps_valid_clients` (100
   take+refund, all true), `throttle_groups_ipv6_by_64`,
   `throttle_ipv4_mapped_addresses_stay_distinct` (drain `::ffff:10.0.0.1`;
   `::ffff:10.0.0.2` is still true and `10.0.0.1` is false),
   `throttle_map_is_bounded` (5000 addresses, len at most 4096),
   `throttle_warn_once_per_id_and_capped` (same ID true then false; 300 new IDs
   give at most 256 true). Red first: write the tests against stubs that always
   return true, run them, record the failure, then implement.
   → verify by `cargo test -p ravn-server throttle`
   Deps: none
   Traps: do not edit `api.rs`, `state.rs` or `main.rs` (step 5). The type is
   unused until step 5, so `dead_code` warnings here are expected.
   Skills: none

2. `crates/ravn-agent/src/enrollment.rs:58-145`: in the reuse condition
   (`:61-65`), reuse when `(existing_token.is_some() &&
   !cred_dir/agent-token.next.exists())` or enrollment is not configured. After the
   `enrollment not configured` return and before the POST, move
   `create_dir_all(&config.cred_dir)` up (from `:107-108`); read
   `cred_dir/agent-token.next`, trimmed, and use it if it is 64 hex characters,
   else `write_private` a fresh `ravn_crypto::new_agent_token()` there. Send it
   as `X-Ravn-Next-Agent-Token` next to the existing `X-Ravn-Agent-Token`
   (`:96-98`). After the last credential write (`:135`), on every successful
   response, with or without `agent_token`, remove the `.next` file (ignore the
   error). Keep storing the token the server returns,
   not the local one. Never log either token.
   Test `lost_response_retry_resends_next_token` with `spawn_enroll_server`
   (`:278`): first response 500, second 200; assert the first call errors and
   leaves `agent-token.next`, both requests carried the same
   `x-ravn-next-agent-token` of 64 characters, and after success `agent-token`
   exists and `.next` is gone. It fails before the change (no header, no file).
   Test `lost_response_pending_next_reenrolls`: complete cert files,
   `agent-token` holding an old token and a 64-hex `agent-token.next`; assert
   one request carrying both headers, the new token stored and `.next` gone. It
   fails before the change (no request). In the existing old-server test (no
   token in the response) also assert `.next` does not exist.
   → verify by `cargo test -p ravn-agent enrollment`
   Deps: none
   Traps: `write_private` (`:165-180`) for the file; `ravn-crypto` is already a
   dependency, add none. Enrollment failure must still not stop detection
   (`main.rs:66-72`).
   Skills: none

3. `crates/ravn-server/src/api.rs:346-393` (`enroll_agent`) and its doc comment
   `:327-329`: read the `X-Ravn-Next-Agent-Token` header before
   `pool.begin()`; if present and not 64 ASCII hex characters, return 400. A
   value `to_str()` rejects is also 400, never treated as absent. In the check at `:357-364`, accept when
   either `X-Ravn-Agent-Token` or the next header hashes to the stored hash
   (`constant_time_eq`). At `:377` use the next header as `agent_token` when
   present, else `new_agent_token()`.
   Test `agent_tokens_retry_after_lost_response` beside `agent_tokens_enroll`
   (`:1234-1262`), `#[ignore]` like it: next=N with no current header → 200 and
   token N; same again → 200 and N; no headers → 401; next=M alone → 401;
   current=N + next=M → 200 and M; same again (lost rotation response) → 200;
   next=`abc` → 400. Run it before the fix and record the red. Leave
   `agent_tokens_enroll` unchanged and passing.
   → verify by `cargo test -p ravn-server agent_tokens -- --ignored` with
   `DATABASE_URL` set (see Tests)
   Deps: none
   Traps: keep the check inside the existing transaction, after `touch_agent`
   has locked the row (`:355-357`). Lane W4 edits the ingest and rate-limit
   paths in `api.rs`: touch only enrollment here.
   Skills: none

4. `crates/ravn-server/src/api.rs`: `role_for` (`:695-704`) compares each
   configured token with `constant_time_eq` (`:607-612`). In `authenticate`
   (`:746-754`) fall back to `query_param(.., "access_token")` only when
   `uri.path() == "/ws/events"`; update the comment to say so.
   Test `query_token_only_on_event_stream`: with `test_state`,
   `GET /api/me?access_token=test-admin` → 401 and
   `GET /ws/events?access_token=test-admin` → not 401. It fails before the fix
   (`/api/me` returns 200); record the red.
   → verify by `cargo test -p ravn-server` (includes the `role_for` assertions
   near `:1305`)
   Deps: none
   Traps: `portal/src/lib/useEventStream.ts:19-20` depends on the query token on
   `/ws/events` (lane W6); do not rename the route or the parameter.
   Skills: none

5. Wire the throttle.
   - `crates/ravn-server/src/state.rs:38-94`: add
     `pub auth_throttle: Arc<std::sync::Mutex<crate::auth::AuthThrottle>>`.
   - `crates/ravn-server/src/main.rs:234` area: `auth_throttle: Default::default()`;
     `:266`: serve
     `api::router(app_state).into_make_service_with_connect_info::<std::net::SocketAddr>()`.
   - `api.rs` `test_state` (`:1064-1088`): the new field.
   - `api.rs:712-772`: `auth_mw` takes the peer IP from
     `req.extensions().get::<axum::extract::ConnectInfo<SocketAddr>>()`
     (unspecified address when absent) and passes it to `authenticate`. Around
     the lookup at `:766-770`: `take(ip)` or return
     `StatusCode::TOO_MANY_REQUESTS`; on `Some(id)` call `refund(ip)`. Hold the
     lock only for those calls, never across the await. At `:734-738` log only
     if `warn_denied(agent_id)`.
   Test `failed_auth_is_throttled`: an `agent_lookup` that counts calls in a
   `static AtomicUsize` and finds nothing; 30 requests with a bad bearer end in
   429 and at most 21 lookups; `/api/me` with the admin token is still 200; a
   bad-bearer `GET /agents/{id}/commands` with `ConnectInfo` of another address
   gets 401 (not the drained address: 429 is not logged), after which
   `warn_denied(id)` is false. It fails before
   the wiring (all 401, 30 lookups); record the red.
   → verify by `cargo test -p ravn-server throttle`
   Deps: 1, 4
   Traps: insecure mode returns before any of this (`:743-745`). Static and
   OIDC credentials stay ahead of the throttle. Do not touch
   `ingest_rate_limiter` (lane W4).
   Skills: none

6. `docs/upgrading.md:53-72`: re-enrolling needs the current or the pending next
   token; replace the "A token can be lost in transit" bullet (`:67-72`) with:
   new agents keep `agent-token.next` and recover at their next start; agents
   locked out before the upgrade, or older binaries, still need
   `DELETE /api/agents/{id}`. Add short notes: invalid bearer tokens are
   limited per source address (429; clients behind one proxy or NAT share the
   limit), denied-request warnings are rate-limited, and `?access_token=` is
   accepted only on `/ws/events`.
   → verify by `grep -nE "agent-token.next|429|/ws/events" docs/upgrading.md`
   Deps: none
   Traps: plain docs, no new page.
   Skills: none

## Post-merge

1. Nothing to deploy from this task. Confirm CI on main is green and #181 and
   #174 are closed by the PR.

## Tests

From the worktree root. Live tests need a throwaway Postgres (no shared
database, no secrets):

```sh
d=$(mktemp -d)
initdb -D "$d/db" -U ravn --auth=trust >/dev/null
pg_ctl -D "$d/db" -l "$d/log" -o "-p 55181 -k $d -c listen_addresses=127.0.0.1" -w start
DATABASE_URL=postgres://ravn@127.0.0.1:55181/postgres \
  cargo test -p ravn-server agent_tokens -- --ignored
pg_ctl -D "$d/db" stop
```

Then:

- `cargo test -p ravn-server -p ravn-agent` → all pass.
- `cargo clippy --all-targets -- --deny warnings` → clean.
- `nix flake check -L` → passes (what CI runs).

Order: hand off steps 1 and 2 first (different files, can run together); the
manager does 3, 4, then 5; step 6 can run at any time.

## Rollback

Revert the PR. There is no schema or config change. An old server ignores
`X-Ravn-Next-Agent-Token`, and a leftover `agent-token.next` file is unused.

## Deviations

From the diff review (claude r1):

- `crates/ravn-agent/src/remediation.rs` (not in `files:`): `Bearer::send` also
  falls back to `RAVN_API_TOKEN` on 429, not only 401. The same file gets the
  fix for a start-up race in `send_to_actuator_round_trips_over_socket`.
- `warn_denied` takes a `has_bearer` flag: requests without a bearer may fill
  only 128 of the 256 table slots.
- `docs/upgrading.md` says the failed-auth limit is shared behind a proxy.

## Evidence

- 1: `cargo test -p ravn-server throttle` → test result: ok. 6 passed; 0 failed (at step 1; 7 passed after step 5)
- 1 red: `cargo test -p ravn-server throttle` (`take` and `warn_denied` stubbed to true) → test result: FAILED. 1 passed; 5 failed
- 2: `cargo test -p ravn-agent enrollment` → test result: ok. 10 passed; 0 failed
- 2 red: `cargo test -p ravn-agent lost_response` (new tests on the old production code) → FAILED. 0 passed; 2 failed: "pending agent-token.next must trigger re-enrollment (left: 0, right: 1)", "failed enrollment must leave agent-token.next on disk"
- 3: `cargo test -p ravn-server agent_tokens -- --ignored` (throwaway Postgres 17) → test result: ok. 3 passed; 0 failed
- 3 red: same command before the fix → `agent_tokens_retry_after_lost_response` FAILED, the server returned its own token instead of the next one; test result: FAILED. 2 passed; 1 failed
- 4: `cargo test -p ravn-server` → test result: ok. 92 passed; 0 failed; 18 ignored
- 4 red: `cargo test -p ravn-server query_token_only_on_event_stream` before the fix → FAILED, left: 200, right: 401
- 5: `cargo test -p ravn-server throttle` → test result: ok. 7 passed; 0 failed
- 5 red: same command before the wiring → `failed_auth_is_throttled` FAILED, left: 401, right: 429
- 6: `grep -nE "agent-token.next|429|/ws/events" docs/upgrading.md` → matches in the two new bullets
- O1: `cargo test -p ravn-server -- --ignored` → test result: ok. 18 passed; 0 failed; `cargo test -p ravn-agent lost_response` → ok. 2 passed; 0 failed
- O2: `cargo test -p ravn-server -- --ignored` (includes `agent_tokens_retry_after_lost_response`, `agent_tokens_enroll`) → test result: ok. 18 passed; 0 failed
- O3: `cargo test -p ravn-server throttle` → test result: ok. 7 passed; 0 failed
- O4: `cargo test -p ravn-server throttle` → test result: ok. 7 passed; 0 failed
- O5: `cargo test -p ravn-server` → test result: ok. 93 passed; 0 failed; 18 ignored (diff review still to do)
- O6: `cargo test -p ravn-server query_token_only_on_event_stream` → test result: ok. 1 passed; 0 failed
- final: `cargo clippy --workspace --all-targets -- -D warnings` → Finished, no warnings; `cargo test --workspace` → every suite ok, 0 failed
- r1 fixes: `cargo clippy --workspace --all-targets -- -D warnings` → Finished, no warnings; `cargo test --workspace` → every suite ok, 0 failed (ravn-server 95 passed, 18 ignored); `cargo test -p ravn-server -- --ignored` (throwaway Postgres 17) → 18 passed; 0 failed
- r1 red: refund line removed → `matched_agent_lookups_are_refunded` FAILED, left: 429, right: 403; 429 fallback removed → `bearer_429_with_agent_token_retries_with_api_token` hangs waiting for the retry

## Review triage

- agy-plan r1: 5 findings
- agy-plan r1 F1 [blocker] IPv4-mapped IPv6 peers all collapse into one /64 bucket => fixed (/mnt/code/Source-home/GitHub/ravn-agents-wt/181/plan/2026-12-24-181-enrollment-recovery.md)
- agy-plan r1 F2 crash before agent-token is written leaves the agent stuck on the old token => fixed (/mnt/code/Source-home/GitHub/ravn-agents-wt/181/plan/2026-12-24-181-enrollment-recovery.md)
- agy-plan r1 F3 stale agent-token.next after a response without a token => fixed (/mnt/code/Source-home/GitHub/ravn-agents-wt/181/plan/2026-12-24-181-enrollment-recovery.md)
- agy-plan r1 F4 non-ASCII next header and validation before the transaction => fixed (/mnt/code/Source-home/GitHub/ravn-agents-wt/181/plan/2026-12-24-181-enrollment-recovery.md)
- agy-plan r1 F5 throttle test must check warn_denied with a 401, not a 429 => fixed (/mnt/code/Source-home/GitHub/ravn-agents-wt/181/plan/2026-12-24-181-enrollment-recovery.md)
- claude-diff r1: 7 findings
- claude-diff r1 F1 one throttle bucket for all clients behind a reverse proxy => fixed (docs/upgrading.md; the shared limit itself is the risk the spec accepts)
- claude-diff r1 F2 [blocker] no test fails if the refund is removed => fixed (crates/ravn-server/src/api.rs)
- claude-diff r1 F3 a 429 skips the agent's RAVN_API_TOKEN fallback => fixed (crates/ravn-agent/src/remediation.rs)
- claude-diff r1 F4 requests without a bearer can keep the warning table full => fixed (crates/ravn-server/src/auth.rs, crates/ravn-server/src/api.rs)
- claude-diff r1 F5 lookup error returns 500 without a refund => rejected: intended; refunding errors would let one client make unlimited lookups and error log lines during a database outage, and agents back off on 429 as on 500
- claude-diff r1 F6 the 60 s warning expiry is untested => fixed (crates/ravn-server/src/auth.rs)
- claude-diff r1 F7 send_to_actuator_round_trips_over_socket relies on a 50 ms sleep => fixed (crates/ravn-agent/src/remediation.rs)
