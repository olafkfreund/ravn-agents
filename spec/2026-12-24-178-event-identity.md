---
status: approved
issue: 178
author: olafkfreund
intent: intent/2026-12-24-178-event-identity.md
---

# Spec: event identity binding and authenticated publishing

## Design

Three publishers, three identities. Each is bound where it enters.

| Publisher | Transport | Identity | Bound to |
|---|---|---|---|
| Host agent (`ravnd`) | HTTP(S), new | per-agent token (#169) | its `agent_id` and registered `host` |
| K8s controller, node-agent | `/ingest` | ServiceAccount `sub` | allowed hosts; never an enrolled agent id |
| Trusted components | NATS | NATS password | subject suffix equals `agent_id` |

### D1. NATS subject binding

Both loops in `crates/ravn-server/src/ingest.rs` (`run`, `run_heartbeats`) parse
the last subject token as a UUID and drop the message unless it equals the
payload's `agent_id`. Drops are logged and counted in `ingest_errors`.

NATS is then a trusted bus: the check stops mistakes, and it enforces identity
only where an operator also gives each NATS user its own publish permission.
Host agents outside the trust boundary do not get the NATS password.

### D2. Host agents publish over HTTP

Two new routes beside the command routes in `api.rs`:
`POST /agents/{id}/events` (body `Message`) and
`POST /agents/{id}/heartbeat` (body `Heartbeat`).

- Accepted callers: the agent whose token matches `{id}`. `Insecure` mode (no
  auth configured, development) is accepted too. Admin, viewer, user tokens and
  the `legacy_agent_auth` fallback get 403: these routes have no legacy clients.
- The body's `agent_id` must equal `{id}`; for an agent caller the body's `host`
  must equal `agents.host`. The credential lookup returns the host, so this
  costs no extra query.
- 202 when stored, 503 when the database write fails, so the agent buffers
  instead of losing the alarm.

`ravnd` gains a third transport for `http://` and `https://` server URLs
(`crates/ravn-agent/src/transport.rs`). It stamps its own `agent_id` and `host`
on everything it sends, so messages buffered before the upgrade are not refused.
400, 413 and 422 drop the message with an error log (it can never succeed); any
other failure keeps it buffered.

The issue analysis suggested the "authenticated WS/HTTP transport". The server
has no WebSocket ingest endpoint (`/ws/events` only sends), so HTTP is what gets
built. The dead `ws://` variant is left alone.

### D3. `/ingest` ServiceAccount binding

New server setting, required whenever ingest auth is configured (the server
refuses to start without it):

```
RAVN_INGEST_ALLOW="system:serviceaccount:ravn-system:ravn-controller=prod;system:serviceaccount:ravn-system:ravn-node-agent=*"
```

`;` separates entries, the first `=` splits `sub` from a `,` list of hosts, `*`
means any host. An event is refused with 403 when the `sub` or host is not
listed, when `agent_id` is nil, or when `agent_id` belongs to an enrolled agent
(it has a token hash).

The allowlist names hosts, not agent ids: K8s components pick a random id at
each start (`crates/ravn-k8s/src/config.rs:40-45`). The node-agent reports node
names as hosts, so it normally needs `*`.

### D4. NATS password

Server and K8s components read `NATS_USER` and `NATS_PASSWORD` or
`NATS_PASSWORD_FILE`; both or neither. NixOS control plane:
`services.ravn.controlPlane.nats.user` and `.passwordFile`, delivered as a
systemd credential.

`ravnd` gets no NATS password option (a change from the suggested decision):
one shared password on a host agent would let it publish as any agent, which
defeats O1 and O2.

The quickstart compose file stops publishing 4222 and the monitoring port and
starts NATS with `--user` and `--pass`. The root `docker-compose.yml` (a
development stack that publishes no NATS port) is unchanged. A local NixOS NATS
stays loopback-only and unauthenticated by default; operators who want a
password set `services.nats.settings.authorization` (bcrypt hash) and
`nats.passwordFile`.

### D5. Rate limit after authentication, per sender

The ingest limiter becomes a map of token buckets keyed `sa:<sub>` or
`agent:<id>`, consumed after authentication, with today's capacity and refill
settings. Keys are authenticated senders only, so the map stays small. The
TokenReview fallback is a network call an anonymous caller can trigger, so it
keeps one global bucket in front of it.

### D6. Stable agent id

`config.agent_id` is random per start without `RAVN_AGENT_ID`
(`crates/ravn-agent/src/config.rs:193-196`) while the stored token belongs to
the id used at enrollment. Enrollment now writes `<cred_dir>/agent-id`; `ravnd`
uses it when `RAVN_AGENT_ID` is unset. A stored identity is reused only when
that file matches the current id; otherwise, if a bootstrap token is
configured, the agent enrolls again. Agents enrolled before this change
therefore re-enroll once. The HTTP transport uses only the token returned by a
successful enrollment or reuse, and startup fails without one.

## Alternatives rejected

- NATS nkey/JWT operator, auth callout or mTLS with the enrollment CA: true
  per-agent identity on NATS, but it needs operator setup, key distribution and
  revocation. The per-agent token already exists and needs only two routes.
- One shared NATS password for host agents: any agent could publish as another.
- Accepting agent tokens on `/ingest`: two identity kinds in one handler; the
  `/agents/{id}/...` routes already carry per-agent authentication.
- Allowlisting agent ids for ServiceAccounts: the ids change at every start.
- Deriving the agent id from the certificate CN: needs an X.509 parser.
- Rate limit by client IP: wrong behind a proxy, and not an identity.
- An optional (fail-open) allowlist: leaves the hole open after upgrade.

## Risks

- Upgrade breaks, on purpose: a server with `/ingest` auth and no
  `RAVN_INGEST_ALLOW` does not start; quickstart host agents must change
  `server.url` to `http(s)://` with a new `ravnd` (old binaries reject the
  scheme). Upgrade the server first, then the agents.
- An upgraded agent without `RAVN_AGENT_ID` enrolls under a new id and leaves a
  stale registry entry. If its bootstrap token was removed it cannot, and HTTP
  publishing gets 403 (events stay buffered).
- A host agent that changes hostname gets 403 until `<cred_dir>/agent-id` is
  removed and it re-enrolls.
- Over plain `http://` the token is readable on the network, as the bootstrap
  token already is at enrollment. Docs recommend a TLS proxy.
- Holders of the NATS password can still publish as anyone. So can local
  processes on a NixOS control-plane host with the default loopback NATS.
- A compromised K8s ServiceAccount can still invent non-enrolled agent ids for
  its allowed hosts; no host agent receives commands for them.
- All node-agent pods share one ServiceAccount and therefore one bucket.

## Verification

- O1: unit test of the NATS decode helper with a mismatched subject.
- O2: router tests for own id, other id, other host and non-agent callers; agent
  transport test against a stub HTTP server.
- O3: router tests with a signed test ServiceAccount token; an ignored live
  Postgres test for the enrolled-id refusal.
- O4: `docker compose config` shows no NATS ports and the `--user`/`--pass`
  flags; quickstart docs use `http://`.
- O5: config parsing tests in `ravn-server` and `ravn-k8s`; `nix eval` of the new
  module option.
- O6: router test with two senders and a capacity of one; a second invalid token
  hits the TokenReview bucket (429) while a JWKS-valid sender still passes.
- O7: enrollment tests for id resolution (environment, stored file, generated),
  reuse with a matching id and re-enrollment without.
