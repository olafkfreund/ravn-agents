---
status: approved
issue: 171
author: olafkfreund
---

# Intent: portal sign-in with a static API token when OIDC is not configured

## Problem

Since #169 PR A the API requires authentication. A control plane that uses
only `RAVN_ADMIN_TOKEN` / `RAVN_VIEWER_TOKEN` (the quickstart) still tells the
portal that sign-in is off (`/auth/config` returns `enabled: false`,
`crates/ravn-server/src/api.rs:644`). The portal therefore sends no bearer
(`portal/src/lib/AuthContext.tsx:47-52`) and every API call gets 401. The
quickstart portal cannot be used; the docs tell operators to use `curl`.

Two related faults stop the fix from reaching a compose deployment:

- The portal's nginx does not proxy `/auth/config` (`docker/nginx.conf:11-26`),
  so it answers with the single-page app and the portal reads that as
  "sign-in off". The Vite dev proxy has the same gap
  (`portal/vite.config.ts:17-23`).
- nginx proxies to the host name `control-plane` (`docker/nginx.conf:13`), but
  the quickstart compose file names the service `ravn-server`
  (`dist/docker-compose/docker-compose.quickstart.yml:43,90`), so the
  quickstart portal cannot resolve its upstream.

## Proposed outcome

- **O1.** On a token-only control plane, the portal asks for an API token and,
  with a valid admin or viewer token, shows the fleet, the remediations and the
  live event feed.
- **O2.** `/auth/config` says that a token is required without revealing any
  secret; OIDC and no-auth deployments behave as before.
- **O3.** The token lives only in the browser tab's session storage; sign-out
  removes it, and a rejected token returns the user to the sign-in screen.
- **O4.** Both compose portals (demo and quickstart) start and receive JSON
  from `/auth/config`.
- **O5.** The token does not appear in the portal proxy's access log.
- **O6.** The docs describe token sign-in instead of the `curl` workaround.

## Affected users and systems

Operators of token-only control planes; the portal SPA; `ravn-server`
(`/auth/config` only); the portal nginx image and both compose files.

## Constraints

- No secret in `/auth/config`, in logs or in `localStorage`.
- OIDC sign-in and the insecure development stack keep working.
- Stacked on `fix/169-pr-c-transactional-store` (#169 PR C), which changes the
  portal Settings and Remediations pages; this task stays in auth, sign-in and
  fetch code.
- The server's query-token rule is changed by another task (lane W7); this one
  only names the route it needs: `GET /ws/events?access_token=`.
- No new dependency.

## Open questions

None. The owner asked for the manager's recommendations; they are recorded as
decisions in the spec.
