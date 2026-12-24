---
status: approved
issue: 181
author: olafkfreund
---

# Intent: recover from a lost enrollment response and harden bearer auth

Covers #181 (primary) and #174.

## Problem

- The control plane commits a new per-agent token before the agent has stored
  it. If the response is lost (timeout, crash, write failure), every later
  enrollment gets 401 until an admin deletes the agent (#181).
- With API auth on, any unknown bearer token causes one database lookup, and
  every denied agent request logs a warning. Both are unthrottled, so an
  unauthenticated client can drive database load and log noise (#174).
- The static admin and viewer tokens are compared with `==`.
- A bearer in `?access_token=` is accepted on every route, although only the
  live event feed needs it. Query strings end up in proxy logs.

## Proposed outcome

- **O1.** An agent whose enrollment response was lost recovers at its next
  start with its normal enrollment config, with no admin action.
- **O2.** The bootstrap token alone still cannot take over an agent that
  already holds a token.
- **O3.** A flood of invalid bearer tokens from one source address causes a
  bounded number of database lookups and then gets 429, while other sources
  and the static and user credentials keep working.
- **O4.** Denied agent requests log a bounded number of warnings, however many
  requests or agent IDs a client uses.
- **O5.** The static admin and viewer tokens are compared in constant time.
- **O6.** `?access_token=` is accepted only on `/ws/events`; the portal live
  feed still works.

## Affected users and systems

- `ravn-server` (enrollment and API auth) and `ravn-agent` (enrollment client).
- Operators who run agent fleets; the upgrade notes change.
- Portal users: no visible change.
- Any external client that sends `?access_token=` to a route other than
  `/ws/events` must move to the `Authorization` header. The repo has none.

## Constraints

- Must not weaken the #169 rule that re-enrolling an agent needs a secret only
  that agent holds.
- New and old agents and servers must keep working together.
- All new in-memory state is bounded.
- Another lane edits the ingest and rate-limit paths in `api.rs`: change only
  the auth helpers and enrollment there.
- No new dependency and no schema migration.

## Open questions

None. Decisions taken on the owner's "use your recommendations":

1. Recovery uses a next token that the agent generates and stores before it
   asks (see the spec for why neither suggested option is used as stated).
2. Failed auth is throttled per source address, with no configuration option.
3. The issues call the event feed an SSE route. In the code it is a WebSocket,
   `GET /ws/events`; that is the route that keeps `?access_token=`.
