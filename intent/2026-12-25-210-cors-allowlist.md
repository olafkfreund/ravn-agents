---
status: approved
issue: 210
author: olafkfreund
---

# Intent: ravn-server answers cross-origin requests only for listed origins

Covers #210, from the gap research of 2026-12-25 (plan wave A).

## Problem

`ravn-server` tells every browser that any website may call it.

- `crates/ravn-server/src/api.rs:1061` wraps the whole router in
  `CorsLayer::permissive()`, with the comment "tighten before production".
  `SECURITY.md:58` lists it as a known gap.
- Every response carries `Access-Control-Allow-Origin: *`, and every `OPTIONS`
  request is answered `200` with `Access-Control-Allow-Methods: *` and
  `Access-Control-Allow-Headers: *`. Proven against the built binary with
  `Origin: https://evil.example`; the output is in the spec.
- The control plane has privileged endpoints: approving a remediation signs
  and dispatches a command to a host, and `PUT /api/control` is the kill
  switch and freeze.
- Where the API runs without authentication (`RAVN_INSECURE_NO_AUTH=1`, which
  `docker-compose.yml` and the air-gapped demo set), any web page open in a
  browser that can reach the API can read the events and the remediation list
  and can approve, reject, freeze or unfreeze. Proven: a `PUT /api/control`
  sent with `Origin: https://evil.example` set the freeze.
- Where authentication is on, a foreign page has no token, but it can still
  read the paths that need none (`/metrics`, `/api/system/health`,
  `/auth/config`, `/ready`, `/health`, `/openapi.json`) from an internal
  network through the operator's browser, and the browser puts no limit on
  which page may present a token.
- Nothing shipped needs the header. The portal calls the API with relative
  URLs only: nginx (`docker/nginx.conf`) and the Vite dev server
  (`portal/vite.config.ts`) proxy `/api`, `/auth/config` and `/ws` on the
  portal's own origin.

## Proposed outcome

- **O1.** With `RAVN_CORS_ORIGINS` unset, no response of `ravn-server` carries an `Access-Control-*` header, a preflight included, and the shipped portal works unchanged.
- **O2.** With `RAVN_CORS_ORIGINS` set to a list of origins, a request from a listed origin is answered with `Access-Control-Allow-Origin` equal to that origin, and a request from any other origin gets no `Access-Control-Allow-Origin`.
- **O3.** No response ever carries `Access-Control-Allow-Origin: *` or `Access-Control-Allow-Credentials`, and a `RAVN_CORS_ORIGINS` holding a wildcard or anything that is not an exact origin stops the server at startup with an error naming the entry.
- **O4.** `SECURITY.md`, the architecture page and the upgrade notes describe the default, the variable and what an operator who serves the portal from another origin must set; the known gap is no longer listed.

## Affected users and systems

- Operators of `ravn-server`, any install: the `Access-Control-*` headers
  disappear from every response.
- The shipped portal (compose nginx, quickstart compose, Vite dev server): no
  change, it is same-origin.
- Anyone who calls the API from a browser page on another origin (a portal
  build served elsewhere, a custom dashboard): it stops working until
  `RAVN_CORS_ORIGINS` names that origin.
- Agents, the Kubernetes components, `curl`, the MCP server: no change, they
  are not browsers.
- CI: `nix flake check` runs the new tests; the TechDocs drift check covers
  the regenerated copies.

## Constraints

- The default is closed: no header unless an origin is listed.
- Never a wildcard origin, and never credentials: the portal sends a bearer
  header, not cookies.
- A bad value fails at startup; it is never ignored or widened.
- Smallest correct change: no new dependency (`tower-http` with `cors` is
  already used), one new environment variable, no change to the portal, the
  API schema, the compose files, the NixOS module or the Helm chart.
- No host service is restarted or deployed by this task.

## Open questions

None. The owner delegated the open decisions to the manager; they are
recorded in the spec with the reason for each.
