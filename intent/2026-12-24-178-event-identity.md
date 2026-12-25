---
status: approved
issue: 178
author: olafkfreund
---

# Intent: bind every published event to the identity of its sender

Covers #178 (primary) and #175.

## Problem

The control plane believes whatever an event says about who sent it.

- A NATS message on any subject may carry any `agent_id` and `host`.
- `/ingest` accepts any ServiceAccount token with the right audience, for any
  `agent_id` and `host`.
- The control plane can then sign a `safe` remediation command for the agent
  named in the forged event.
- The quickstart compose file publishes NATS on 4222 with no credentials, so
  anyone who reaches the port can do this.
- The `/ingest` rate limiter is one bucket for everyone, consumed before
  authentication, so an anonymous caller can starve real agents.

Found while checking the code: host agents have no authenticated way to
publish (the `ws://` transport has no server endpoint), and an agent without
`RAVN_AGENT_ID` picks a new id at every start, so it no longer matches the
token it was issued.

## Proposed outcome

- **O1.** A NATS event or heartbeat whose subject suffix differs from its `agent_id` is dropped: nothing is stored and no remediation is prepared.
- **O2.** An enrolled host agent publishes events and heartbeats over HTTP(S) with its own token, and the server refuses one that names another agent id or a host other than the registered one.
- **O3.** `/ingest` accepts an event only for a host the ServiceAccount is allowed in server config, and never for an enrolled agent's id or the nil id.
- **O4.** The quickstart stack publishes no NATS port, its NATS requires a password, and its documented host agent reports over HTTP.
- **O5.** The server and the K8s components can connect to a password-protected NATS with the password read from the environment or a file, and the NixOS control-plane module has options for it.
- **O6.** A sender that uses up its ingest rate limit does not cause 429 for another sender, and unauthenticated requests use no sender's budget.
- **O7.** An enrolled agent keeps the same agent id across restarts, so its events and command polls match its token.

## Affected users and systems

`ravn-server`, `ravnd`, the K8s controller, node-agent and executor, the NixOS
modules, the quickstart compose file, and their docs. Every operator of an
existing deployment with remote host agents or `/ingest` must change config on
upgrade.

## Constraints

- Smallest correct change; no NATS JWT/operator setup.
- A host agent never holds a credential that lets it speak for another agent.
- Server config is fail-closed.
- Another lane (#181, #174) edits the auth helpers in `api.rs`; keep changes to
  the ingest and agent paths.

## Open questions

None. The manager's recommended decisions are recorded in the spec.
