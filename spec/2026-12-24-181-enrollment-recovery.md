---
status: approved
issue: 181
author: olafkfreund
intent: intent/2026-12-24-181-enrollment-recovery.md
---

# Spec: enrollment recovery and bearer auth hardening

## Design

### Lost enrollment response (O1, O2)

Today `enroll_agent` (`crates/ravn-server/src/api.rs:346-393`) commits the new
hash (`:377-380`) and `ensure_enrolled`
(`crates/ravn-agent/src/enrollment.rs:99-121`) stores the token afterwards.

The agent now chooses the next token and stores it before it asks:

1. Before the POST, the agent reads `<cred_dir>/agent-token.next`. If it is
   missing or malformed, it writes a fresh `ravn_crypto::new_agent_token()`
   there (mode 0600).
2. It sends that value as `X-Ravn-Next-Agent-Token`, and the current token, if
   any, as `X-Ravn-Agent-Token` (unchanged).
3. Inside the existing locked transaction, when the agent already has a hash,
   the server accepts the request if **either** header matches it. It then
   stores the hash of the next token (or of a server-generated one when the
   header is absent) and returns that token.
4. After every successful enrollment response, once all credential files are
   written, the agent removes `agent-token.next`. This includes a response with
   no token (older server).

A leftover `agent-token.next` marks an unfinished enrollment: the agent
re-enrolls even when its certificate files and `agent-token` are all present,
if the endpoint and bootstrap token are configured. Without this, a failed
rotation (credentials incomplete, old `agent-token` still on disk) that stops
after `ca.crt` and before `agent-token` would leave the agent on a revoked
token for ever. If that re-enrollment fails, the agent still uses the token on
disk (`main.rs:73-75`).

A retry after a lost response sends the same next token, which already matches
the stored hash: the result is the same token again, so the retry is
idempotent. The server accepts no new kind of credential: every accepted
request still proves knowledge of the token whose hash is stored. The
bootstrap token is still required (`api.rs:339`).

The next-token header must be 64 hex characters (the format of
`new_agent_token`); anything else, including a value that is not visible
ASCII, is 400. The check runs before the database transaction starts.

"A retry" means the next agent start: `ravnd` enrolls only at startup
(`crates/ravn-agent/src/main.rs:66-72`). No retry loop is added.

Compatibility:

| Agent | Server | Result |
|---|---|---|
| new | new | recovers from a lost response |
| new | old | the header is ignored; the agent stores the server's token as today |
| old | new | no next header; the server generates the token as today |

No schema change.

### Failed-auth throttle (O3)

`authenticate` (`api.rs:742-772`) tries the static tokens, then OIDC, then one
database lookup. A new `AuthThrottle` in `crates/ravn-server/src/auth.rs`
guards only the lookup:

- one `TokenBucket` (`state.rs:96-128`, unchanged) per source address, burst
  20, refill 1 per second; IPv4-mapped IPv6 addresses are first converted to
  IPv4 (`IpAddr::to_canonical`, or a dual-stack listener would put every IPv4
  client in one bucket), then IPv6 addresses are grouped by /64;
- a token is taken **before** the lookup and returned when the lookup finds an
  agent, so only failures drain it and concurrent requests cannot overshoot;
- empty bucket: 429 without touching the database;
- at most 4096 entries; when full, one arbitrary entry is evicted.

The source address is the TCP peer: `main.rs:266` serves with
`into_make_service_with_connect_info::<SocketAddr>()`. When the address is
absent (router tests), all requests share the unspecified address. Static and
OIDC credentials are checked first and are never throttled.

### Denied-request warnings (O4)

`auth_mw` (`api.rs:734-738`) warns only when
`AuthThrottle::warn_denied(agent_id)` says so: once per agent ID per 60
seconds, with at most 256 IDs per window. When the table is full, further IDs
are not logged, so random UUIDs cannot raise the rate above 256 per minute.

### Constant-time static tokens and query tokens (O5, O6)

- `role_for` (`api.rs:695-704`) uses the existing `constant_time_eq`
  (`api.rs:607-612`). It returns early on a length mismatch, which reveals
  only the length.
- `authenticate` reads `?access_token=` only when the path is `/ws/events`,
  the WebSocket the portal opens (`portal/src/lib/useEventStream.ts:19-20`).
  The issues call it SSE; it is a WebSocket.

## Alternatives rejected

- **Re-issue on the bootstrap token alone for the same `agent_id`.** The
  bootstrap token is shared by the fleet and agent IDs are visible to viewers,
  so anyone holding it could take over any enrolled agent. That undoes #169.
- **Keep the previous hash valid until the new token is used.** It does not
  help the main case: on a first enrollment there is no previous token. It
  also needs a migration and keeps a rotated token alive, for ever when
  remediation is off and the token is never used.
- **Identify the agent by its CSR key** (keep `agent.key` across retries, store
  the public key). Sound, since `ca.sign` verifies the CSR signature, but it
  needs a migration (0007 is already planned by #169 PR C) and more code.
- **Server-side confirm step.** A new route and a pending state for the same
  result.
- **One global failed-auth bucket, or reusing `ingest_rate_limiter`.** One
  client would block every agent, and the second is another lane's code path.
- **Charge the bucket only after a failed lookup.** A concurrent burst would
  all pass the check.
- **`X-Forwarded-For`.** Spoofable without a trusted-proxy setting.
- **A rate-limit crate.** `TokenBucket` already exists.
- **An uncapped per-ID warning map, like `legacy_warnings`.** The ID comes from
  the path, so a client controls its size.

## Risks

- **Shared source address** (NAT, reverse proxy, ingress): a flood of bad
  tokens from that address also gets the agents behind it 429 until it stops.
  The command poll already backs off on errors. Valid requests do not drain
  the bucket.
- More than 20 agent lookups in flight at once from one address would get 429;
  lookups take milliseconds.
- An attacker with more than 4096 source addresses can cycle past the per-IP
  limit. Accepted: this is load relief, not a defence against a large botnet.
- A full warning table hides warnings for new IDs for up to 60 seconds.
- The next token is chosen by the client. A custom client that picks a weak one
  weakens only an agent it can already enroll; the format is checked.
- An agent locked out before this change, or running an old binary, still needs
  an admin delete.
- While a re-enrollment keeps being rejected (say the bootstrap token was
  rotated), a leftover `agent-token.next` makes the agent retry at every start.
  It keeps its on-disk token.
- `agent-token.next` is not fsynced (neither is `agent-token`): a power cut at
  that moment can still need an admin delete.
- A client that relied on `?access_token=` outside `/ws/events` now gets 401.

## Verification

- O1: live Postgres test `agent_tokens_retry_after_lost_response` (same next
  header twice returns the same token, for first enrollment and rotation) and
  agent tests `lost_response_retry_resends_next_token` and
  `lost_response_pending_next_reenrolls`.
- O2: the same live test (no header, or a different next token, gets 401) and
  the existing `agent_tokens_enroll`, unchanged.
- O3: router test `failed_auth_is_throttled` (429 after the burst, lookup count
  bounded, other address and admin token unaffected) and the `throttle_` unit
  tests.
- O4: unit test `throttle_warn_once_per_id_and_capped`; the router test checks
  that `auth_mw` goes through the throttle.
- O5: existing `role_for` assertions plus diff review of `role_for`.
- O6: router test `query_token_only_on_event_stream`.
