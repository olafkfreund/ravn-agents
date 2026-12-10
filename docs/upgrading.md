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
`ravnd` (set `RAVN_API_TOKEN` until per-agent tokens land), `ravn-mcp`, and
scripts. The portal signs in only through OIDC today, so a token-only
deployment needs OIDC configured for the portal, or API access with the
token until portal token sign-in lands.

The NixOS module asserts the same rule at evaluation time. The quickstart
compose file now requires `RAVN_ADMIN_TOKEN` in the environment; the dev and
air-gapped demo compose files set `RAVN_INSECURE_NO_AUTH=1`.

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
