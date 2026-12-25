---
status: approved
issue: 206
author: olafkfreund
---

# Intent: agents back off when the control plane answers 429 or 503

Covers #206, the follow-up to #190 and #202. Branch `fix/206-outbox-backoff`,
based on `main` (fbbc052).

## Problem

`ravnd` and the Kubernetes agents deliver events from a local outbox with one
shared drain (`crates/ravn-agent/src/buffer.rs`). The drain treats every answer
that is not 202, 502 or 504 as a refusal of that one entry: it keeps the entry,
goes on to the next one, and tries the whole outbox again on the next pass.
429 (rate limited) and 503 (overloaded) are handled the same way
(`buffer.rs:49-55`, `buffer.rs:226-235`).

So while the server says it is overloaded, every agent sends it its whole
outbox again and again, with no growing wait. Proven on fbbc052 with a
throwaway test: three queued entries, a stub that answers 503, the production
drain (`spawn_drain`, 10 s tick), 32 s:

```
$ cargo test -p ravn-agent --bin ravnd tmp_proof_206 -- --nocapture
one pass, 3 entries, 503: attempts=3 returned=false skip=3
drain started at 0.0 s; request times (s): ["0.0", "0.0", "0.0", "1.0", "1.0",
  "1.0", "11.0", "11.0", "11.0", "21.0", "21.0", "21.0", "31.0", "31.0", "31.0"]
outbox still holds 3
```

Every pass sends all three entries, the passes come every 10 s for as long as
the answers last, and the interval never grows. The outbox holds up to
`RAVN_BUFFER_MAX` entries (default 10000), so one agent with a full outbox
sends 10000 requests per pass.

The same shows through the real HTTP publishers, with the tests this change
adds (they fail today):

```
$ cargo test -p ravn-agent --bin ravnd overloaded_server_is_not_hammered
panicked: 6 requests in 2 s of 503 answers        (3 entries queued)
$ cargo test -p ravn-k8s --test outbox overloaded_control_plane_is_not_hammered
panicked: 10 requests in 2 s of 503 answers       (5 entries queued)
```

Where the server gives these answers (`crates/ravn-server/src/api.rs`):

| Route | 429 | 503 |
|---|---|---|
| `/agents/{id}/events` (`ravnd`) | per-agent rate limit (`:749-751`); unknown-token throttle (`:998-999`) | the insert failed (`:770-771`) |
| `/ingest` (Kubernetes agents) | per-ServiceAccount rate limit (`:694-695`); TokenReview limit (`:673-674`) | the enrolment check or the insert failed (`:713-720`) |

- None of them sets `Retry-After`:
  `grep -rn -i 'retry.after' crates/ravn-server` finds only a test name.
- The rate limit is 100 requests, refilled at 10 per second, per sender
  (`crates/ravn-server/src/config.rs:347-355`). An agent that comes back from an
  outage with more than 100 queued events is therefore rate limited on its
  first pass, and from then on almost every request of every pass is a 429.
- A 429 is not free for the server: the agent's token is looked up in the
  database before the rate limit is checked (`api.rs:1001`, then `:749`), and a
  ServiceAccount token is verified first (`api.rs:670-680`).

## Proposed outcome

- **O1.** While the control plane answers 429 or 503, `ravnd` and the Kubernetes agents send one request per wait, not the whole outbox per pass.
- **O2.** The wait is 1 to 2 s after the first such answer and doubles with each further one up to 60 s; a `Retry-After` given in seconds is used instead, limited to between 1 and 60 s.
- **O3.** Once the control plane accepts events again, everything queued is delivered without a restart, and after a delivery the next wait starts small again.
- **O4.** An entry that keeps being answered 503 does not hold back the entries behind it; other refusals (401, 403, a proxy's 400) stay per entry and do not slow delivery; no answer, 502 and 504 are handled as before.
- **O5.** The architecture page and the upgrade notes describe the back-off, its 60 s limit and the new log line.

## Affected users and systems

- `ravnd` (HTTP transport) and `ravn-controller` and `ravn-node-agent` (HTTP
  ingest): all three use the one drain. NATS and WebSocket transports never
  see an HTTP status and do not change.
- `ravn-server`: receives fewer requests when it is overloaded or rate
  limiting. Its code does not change.
- Operators: a new warning in the agent log; an event raised while the server
  is overloaded can reach it up to 60 s after the server has recovered.

## Constraints

- One change in the shared drain; no copy for the Kubernetes agents.
- An event is never dropped because of a 429 or 503. It stays in the outbox,
  which is bounded as before (`RAVN_BUFFER_MAX`, oldest dropped with a warning).
- An entry that is always answered 503 must not block the queue (#190).
- A wrong or hostile `Retry-After` must not park an agent: the wait has a hard
  upper limit.
- Agents and server can be upgraded in any order.
- No new dependency and no new setting.
- Smallest correct change.

## Open questions

None open. The owner delegated these to the manager; the spec gives the
reasons.

1. The upper limit of the wait, computed or from `Retry-After`: 60 s.
2. The server does not start sending `Retry-After` in this change.
3. A 429 or 503 from a proxy counts like one from the server.
4. The entry that was answered 429 or 503 is passed over until the next retry
   tick, like a refused one.
5. Heartbeats and the 1 s retry for an unreachable server stay as they are.
