---
layout: page
title: Upgrading
permalink: /upgrading/
---

Changes that need action when you upgrade. Newest first.

## Trust-chain hardening ([#169](https://github.com/olafkfreund/ravn-agents/issues/169))

### The API refuses to start without authentication on a public address

`ravn-server` now exits at startup when it binds a non-loopback address
(for example `RAVN_BIND=0.0.0.0:8080`) and no authentication is configured.
Before, anyone who could reach the port could approve a remediation.

Fix it with one of:

- an admin and/or viewer token: `RAVN_ADMIN_TOKEN` / `RAVN_VIEWER_TOKEN`, or
  the file variants `RAVN_ADMIN_TOKEN_FILE` / `RAVN_VIEWER_TOKEN_FILE`
  (NixOS: `services.ravn.controlPlane.adminTokenFile` / `viewerTokenFile`,
  delivered as systemd credentials);
- portal user OIDC (`RAVN_OIDC_ISSUER` and a JWKS source);
- binding to loopback (`127.0.0.1` or `[::1]`) behind a reverse proxy;
- for a development stack only, `RAVN_INSECURE_NO_AUTH=1`
  (NixOS: `insecureNoAuth = true`). The server logs a warning at startup and
  every 10 minutes while it is set.

Clients must then send the token as `Authorization: Bearer <token>`:
`ravn-mcp` and scripts. Agents use their own token (next section). The portal signs in only through OIDC today, so a token-only
deployment needs OIDC configured for the portal, or API access with the
token until portal token sign-in lands.

The NixOS module asserts the same rule at evaluation time. The quickstart
compose file now requires `RAVN_ADMIN_TOKEN` in the environment; the dev and
air-gapped demo compose files set `RAVN_INSECURE_NO_AUTH=1`.

### Agents use their own API token

Enrollment now also issues each agent its own API token. `ravnd` stores it as
`agent-token` (mode 0600) next to its certificate and presents it on the
command routes: `GET /agents/{id}/commands`, `POST
/agents/{id}/commands/{cmd}/result` and `GET /command-keys`. On an
authenticated server those command routes accept only the matching agent's
token. The admin and viewer tokens and portal users get 403 there.
`/command-keys` stays readable by every authenticated caller.

- **Agents must enroll to receive commands from an authenticated server.**
  Configure the server's enrollment CA and bootstrap token (`RAVN_CA_CERT`,
  `RAVN_CA_KEY`, `RAVN_ENROLL_TOKEN_FILE`) and the agent's enrollment
  endpoint and bootstrap token. A server without auth (loopback or
  `RAVN_INSECURE_NO_AUTH=1`) keeps accepting any caller.
- **Re-enrolling an agent needs its current token.** `/enroll` for an agent
  ID that already has a token also requires the `X-Ravn-Agent-Token` header;
  `ravnd` sends it. Each enrollment rotates the token.
- **Lost token.** Delete the agent (`DELETE /api/agents/{id}` with the admin
  token). That clears its token; the agent then enrolls again
  with the bootstrap token.
- **Limit.** The bootstrap token alone enrolls any agent ID that has no token
  yet: a new ID, an agent known only from its events, every agent before it
  first enrolls on the new server, and an agent deleted to recover a lost
  token. Agent IDs are visible to viewers. Whoever enrolls such an ID first
  gets its commands, and the real agent is then refused (401) until an admin
  deletes the agent. Keep the bootstrap token secret, enroll the fleet
  promptly after the upgrade, and rotate the bootstrap token once it has
  enrolled.
- **A token can be lost in transit.** The server stores the new token before
  the agent has saved it. If the response is lost, the token file cannot be
  written, or an agent older than this release enrolls against the new server
  (it ignores the token), that agent's later re-enrolls get 401. Recover as
  for a lost token, and upgrade agents before they re-enroll.

**Upgrade order** for a fleet whose agents use `RAVN_API_TOKEN`:

1. Upgrade the server with `RAVN_LEGACY_AGENT_AUTH=1`. The admin token keeps
   working on the command routes, with a warning per agent per hour.
2. Upgrade the agents and give them enrollment config. An agent that has a
   certificate but no token enrolls once at startup to get one.
3. Remove `RAVN_LEGACY_AGENT_AUTH` once the warnings stop.

An agent whose token is refused with 401 (for example after a server
rollback) retries that call once with `RAVN_API_TOKEN` and logs a warning.

### Only `safe` templates auto-execute

A policy rule with `decision = "auto"` now takes effect only for the `safe`
tier. An `auto` rule for `guarded` or `dangerous` is downgraded to `approve`
(a human must approve) and the server logs a warning for it at policy load.
This matches the documented behaviour; a policy that relied on auto-approving
`guarded` templates will now queue them for approval.

### Integration secrets are no longer returned by the API

`GET /api/settings` returns `__redacted__` in place of stored Backstage,
Confluence and Notion tokens; sending `__redacted__` back on `PUT` keeps the
stored value. `settings.json` is rewritten atomically with mode `0600`. The
unused `auto_remediation` and `risk_tier` settings fields were removed; old
files still load. An existing `settings.json` keeps its old mode until the next save:
run `chmod 600 settings.json` (or save the settings once) after upgrading.
