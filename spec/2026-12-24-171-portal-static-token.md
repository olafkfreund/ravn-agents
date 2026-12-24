---
status: approved
issue: 171
intent: intent/2026-12-24-171-portal-static-token.md
author: olafkfreund
---

# Spec: portal sign-in with a static API token

## Design

**Server.** `auth_config` (`crates/ravn-server/src/api.rs:635-646`) adds one
boolean to the OIDC-off answer, next to the existing camelCase fields:
`{"enabled": false, "tokenRequired": <admin_token or viewer_token set>}`. The
OIDC-on answer does not change. This mirrors the condition in `authenticate`
(`api.rs:743`): `user_auth` is set exactly when `oidc_public` is
(`main.rs:126-141`). The route is already public (`api.rs:618`); a boolean
tells an anonymous caller nothing that a 401 does not.

**Portal.** The static token is stored under the existing sessionStorage key
(`ravn_access_token`, `portal/src/lib/auth.ts`). Every API call already reads
it: the openapi-fetch middleware (`api.ts:22-32`), `getMe` (`api.ts:38-46`),
`remediationFetch` (`api.ts:175`), `getSystemHealth` and the live feed
(`useEventStream.ts:18-20`). So no call site changes.

- `auth.ts`: `AuthConfig.tokenRequired?`; `authRequired(cfg)` =
  `enabled || tokenRequired`; `setToken`; `dropToken`. `clearToken` (the 401
  path, `api.ts:29,191`) drops a present token and reloads the page, so the
  app shows the sign-in screen; with no token it does nothing, so it cannot
  loop.
- `AuthContext.tsx`: use `authRequired`; expose `oidc`; a static token shows
  as the user "API token"; a token rejected by `/api/me` at start (401, or 403
  for an agent token or a user with no role) is dropped and the reason shown.
  The OIDC code exchange runs only when `enabled` is true.
- `LoginScreen.tsx`: with `oidc` the SSO button as today; without it a
  password field (blank input refused) and a submit button. Submit stores the token and reloads;
  the normal start-up path then checks it with `/api/me`.
- When OIDC and static tokens are both configured, the portal offers SSO only,
  as today.

**Live feed.** The stream is a WebSocket, not SSE: `GET /ws/events`
(`api.rs:791`), already sent with `?access_token=`. The server reads the query
value raw, without percent-decoding (`api.rs:599-604`), while the portal
encodes it with `encodeURIComponent`, so a base64 token (`+ / =`) would fail on
the live feed only. The portal switches to `encodeURI`, which leaves those
characters alone. Tokens containing `& # %` or spaces are documented as
unsupported.

**Note for lane W7** (server-side restriction of query tokens): the portal needs
query tokens on exactly `GET /ws/events`, parameter `access_token`, and nowhere
else. If W7 changes the parser to percent-decode, it must not turn `+` into a
space.

**Proxies.** `docker/nginx.conf` gets `location = /auth/config` (exact match,
so `/auth/callback` stays with the SPA) and `access_log off;` in
`location /ws/`, because that URL carries the token. `portal/vite.config.ts`
gets the same `/auth/config` proxy. The quickstart compose file gives
`ravn-server` the network alias `control-plane`.

**Test runner.** The portal has none. `node --test` with Node's built-in type
stripping runs a test of `auth.ts` with no new dependency. The portal has no
lint script; `tsc --noEmit` (part of `pnpm build`) is the static check.

## Alternatives rejected

- Probe `/api/me` for 401 instead of a config field: no server change, but it
  mixes "auth required" with outages, and the issue asks `/auth/config` to say
  it.
- `localStorage`: the token would outlive the tab.
- A server login endpoint with a session cookie: new server state and CSRF
  surface for no need.
- A separate storage key for the static token: every fetch path would change.
- Token in a WebSocket subprotocol header, or percent-decoding on the server:
  both change the server's auth code, which lane W7 owns.
- Templating the nginx upstream name from an environment variable: more moving
  parts than one compose alias.

## Risks

- A script injected into the portal could read the token from sessionStorage.
  The OIDC token has the same exposure; no new mitigation.
- The quickstart serves plain HTTP, so the token crosses the network in clear,
  as the current `curl` instructions already do. The docs say to put TLS in
  front.
- The token is in the `/ws/events` URL. `access_log off` covers the bundled
  nginx and the server logs only the path (`api.rs:813`); an operator's own
  reverse proxy may log it. The docs say so. nginx's error log can still name
  the URL when the upstream is down (accepted).
- An operator's own reverse proxy must forward `/auth/config`, otherwise the
  portal stays in "sign-in off" mode, as today.
- The reload on 401 also applies to OIDC users whose token expired: they now
  land on the sign-in screen instead of a page of errors.
- Settings still uses a bare `fetch` on `origin/main`
  (`portal/src/pages/Settings.tsx:60,138`); #169 PR C step 10 replaces it. This
  task must not merge before PR C.

## Verification

- O1: after merge, a browser check on a token-only stack with an admin and a
  viewer token (events, remediations, live feed, including a base64 token).
- O2: `cargo test -p ravn-server auth_config` (token set, unset, OIDC; body
  holds no token).
- O3: `node --test` on `portal/src/lib/auth.test.ts` (required-ness, 401
  clearing and reload, sign-out).
- O4: `scripts/e2e-smoke.sh` asserts JSON from the demo portal's
  `/auth/config`; the quickstart stack is started with throwaway secrets and
  its portal answers `/auth/config` with `tokenRequired: true`.
- O5: request `/ws/events?access_token=<marker>` through the portal and find no
  marker in its logs.
- O6: `grep` finds no "token sign-in lands" text in `docs/` or
  `docs-techdocs/`.
