---
status: approved
issue: 210
author: olafkfreund
intent: intent/2026-12-25-210-cors-allowlist.md
---

# Spec: no CORS headers by default, an exact allow-list in `RAVN_CORS_ORIGINS`

## Root cause (proven)

`crates/ravn-server/src/api.rs:1058-1061` (commit `fbbc052`):

```rust
system_router()
    .merge(stateful)
    // Permissive CORS for the M0 dev portal (tighten before production).
    .layer(CorsLayer::permissive())
```

`CorsLayer::permissive()` in the locked `tower-http` 0.6.11
(`src/cors/mod.rs:134`) is `allow_headers(Any)`, `allow_methods(Any)`,
`allow_origin(Any)`, `expose_headers(Any)`. Its service answers every
`OPTIONS` request itself, before the router and before `auth_mw`
(`src/cors/mod.rs:678`).

Evidence: `cargo build -p ravn-server` at `fbbc052`, run on
`127.0.0.1:38210` against a throwaway Postgres 17 and NATS 2 (containers
`ravn210-pg`, `ravn210-nats`, removed afterwards), probed with `curl`.

Without authentication (`RAVN_INSECURE_NO_AUTH=1`, as in `docker-compose.yml`):

```text
$ curl -si -H 'Origin: https://evil.example' http://127.0.0.1:38210/api/control
HTTP/1.1 200 OK
vary: origin, access-control-request-method, access-control-request-headers
access-control-allow-origin: *
access-control-expose-headers: *
{"auto_remediation":false,"freeze":false,"version":1,...,"updated_by":"system"}

$ curl -si -X OPTIONS -H 'Origin: https://evil.example' \
    -H 'Access-Control-Request-Method: PUT' \
    -H 'Access-Control-Request-Headers: authorization,content-type' \
    http://127.0.0.1:38210/api/control
HTTP/1.1 200 OK
access-control-allow-methods: *
access-control-allow-headers: *
access-control-allow-origin: *

$ curl -si -X PUT -H 'Origin: https://evil.example' \
    -H 'content-type: application/json' -d '{"freeze":true}' \
    http://127.0.0.1:38210/api/control
HTTP/1.1 200 OK
access-control-allow-origin: *
{"auto_remediation":false,"freeze":true,"version":2,...,"updated_by":"insecure"}
```

With `RAVN_ADMIN_TOKEN` set (a throwaway value), same origin header:

| Request | Answer |
|---|---|
| preflight for `PUT /api/control` with `authorization,content-type` | `200`, `access-control-allow-origin: *`, methods `*`, headers `*` |
| `GET /metrics` (needs no token) | `200`, `access-control-allow-origin: *`, 2535 bytes readable |
| `GET /api/control` without a token | `401`, `access-control-allow-origin: *` |
| `PUT /api/control` with the admin bearer | `200`, `access-control-allow-origin: *` |
| `OPTIONS /api/control` with no `Origin` at all | `200`, `access-control-allow-origin: *` |

The check script of the plan (`## Tests`) prints, for today's binary:

```text
unset origin=https://evil.example get=* preflight=* credentials=-
list origin=https://portal.example get=* preflight=* credentials=-
list origin=https://evil.example get=* preflight=* credentials=-
wildcard: server started
```

What a browser does with that:

- No authentication configured: a page on any origin reads every `GET` and
  passes the preflight for `PUT`, `DELETE` and JSON `POST`. It can list the
  remediations and approve them, which signs and dispatches commands.
- Authentication configured: the page has no token (the portal keeps it in
  `sessionStorage` of its own origin, `portal/src/lib/auth.ts:15-31`; the
  server sets no cookie), so the privileged routes answer `401`. The paths in
  `is_public` (`api.rs:818`) and the system routes stay readable cross-origin.

Nothing shipped depends on the header: every request of the portal is
relative (`portal/src/lib/api.ts:18` `baseUrl: ""`, `auth.ts:42`,
`useEventStream.ts:21` builds the WebSocket URL from `window.location.host`),
and `docker/nginx.conf` and `portal/vite.config.ts` proxy `/api`,
`/auth/config`, `/openapi.json` and `/ws` on the portal's origin. The other
`fetch` calls of the portal go to the OIDC issuer, not to `ravn-server`.

## Design

### D1. No CORS layer unless origins are configured (O1)

`router()` adds a CORS layer only when the allow-list is not empty. With the
variable unset there is no layer: no `Access-Control-*` header, no `Vary`
from the layer, and an `OPTIONS` request reaches the router and `auth_mw`
like any other request instead of being answered `200` by the layer. A
browser then blocks every cross-origin read, and every request that needs a
preflight, on its own.

### D2. `RAVN_CORS_ORIGINS`: a comma-separated list of exact origins (O2, O3)

Parsed in `crates/ravn-server/src/config.rs` into
`Config::cors_origins: Vec<HeaderValue>`, carried in `AppState::cors_origins`
(the router is built from the state, so `router(state)` and its callers in
the tests keep their signature). Unset or empty means the empty list.

An entry is accepted when it is `http://` or `https://` followed by `host` or
`host:port`. The host is a name made only of lower-case ASCII letters, digits,
`.` and `-`, or an IPv6 address in brackets without upper-case letters. The
port is a decimal number from 1 to 65535, written without a sign or a leading
zero. Whitespace around an entry is trimmed and empty entries are skipped.
Everything else is an error at startup that names the entry: `*`,
`https://*.example.com`, a trailing `/` or a path, an upper-case letter, a
missing scheme, `null`, `user@host`, an empty host (`https://:`), an empty,
non-numeric or zero port (`https://host:`, `https://host:abc`,
`https://host:0`) and an unclosed or invalid IPv6 literal (`http://[::1`).
The check is hand-written with the standard library (`rsplit_once`,
`Ipv6Addr`, `u16`): `axum::http::Uri` was tried on paper and is too lenient
here, it accepts `a[b]` and `[zz]` as hosts and upper case.

- `tower-http` compares the request's `Origin` with the list byte for byte
  (`src/cors/allow_origin.rs:124`), and a browser sends the origin in lower
  case without a trailing slash. An entry that could never match is refused
  at startup, so a typo is not a silently closed door.
- `http://` is accepted: a development portal on `http://localhost:5173` is
  the expected use.
- Not caught: an explicit default port (`https://host:443`), which a browser
  omits; a name that is not a DNS name (`https://-`, `https://a..b`); an IPv6
  address not in the short form a browser sends (`http://[0:0:0:0:0:0:0:1]`).
  Such an entry never matches, so it fails closed; the docs say to write the
  origin exactly as the browser's address bar shows it.

### D3. The layer (O2, O3)

```rust
CorsLayer::new()
    .allow_origin(AllowOrigin::list(origins))
    .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
    .allow_headers([AUTHORIZATION, CONTENT_TYPE])
```

- A listed origin gets `Access-Control-Allow-Origin: <that origin>`; any
  other origin gets none. `AllowOrigin::list` panics on `*`
  (`allow_origin.rs:60`), a second guard behind D2.
- `allow_credentials` is never called, so `Access-Control-Allow-Credentials`
  is never sent. The portal authenticates with a bearer header; the server
  sets no cookie. This is stricter than "no credentials with a wildcard".
- Methods and headers are the ones the API and the portal use (`api.rs`
  routes; `Authorization` and `Content-Type` in `portal/src/lib/api.ts`). No
  response header is exposed and no `max-age` is set: nothing reads one, and
  the browser default (5 s) keeps a revoked origin short-lived.
- The layer wraps the whole router as today, the agent routes included: an
  origin the operator listed is trusted for the API, and what it may do is
  still decided by `auth_mw`.
- With the layer on, a preflight from an origin that is not listed is still
  answered `200` with the method and header lists but without
  `Access-Control-Allow-Origin`, which is what makes the browser refuse.

### D4. Startup log (O2)

When the list is not empty, `main.rs` logs one `info` line with the origins,
next to the "API auth enabled" line, so an operator sees what is open.

### D5. Docs (O4)

- `SECURITY.md`: the known-gap line goes; "Least privilege & network" gains
  one bullet: no CORS headers by default, exact origins in
  `RAVN_CORS_ORIGINS`, never a wildcard or credentials.
- `docs/architecture.md`, the control-plane authentication list: one bullet
  with the same content.
- `docs/upgrading.md`, new section at the top for #210: the headers are gone;
  who is affected (a browser client on another origin); how to set the
  variable, with an example, the exact-match rule, and
  `systemd.services.ravn-server.environment.RAVN_CORS_ORIGINS` for NixOS.
- `dist/systemd/ravn-server.service`: one commented example line in the
  optional variables.
- `docs-techdocs/**` regenerated by `scripts/techdocs-sync.sh`.

### Decisions the owner delegated

| Question | Decision | Reason |
|---|---|---|
| Keep a development default that allows `localhost` origins? | No. Unset means no header. | The Vite dev server already proxies; a default that opens anything is the bug. |
| Invalid entry: ignore, warn or fail? | Fail at startup. | Fail closed, as `RAVN_INGEST_ALLOW` and the auth settings do. |
| Allow credentials for listed origins? | Never. | No cookie exists; the header would only widen the surface. |
| Wildcard subdomains (`https://*.example.com`)? | No. | Exact match only; nobody asked for it. |
| Check `Origin` on the `/ws/events` upgrade too? | Not in this task; follow-up issue. | See Risks. Behind the shipped proxies the upgrade's `Host` differs from the browser's origin, so a check needs its own design. |
| A NixOS option or a Helm value for the variable? | No. | NixOS takes `systemd.services.ravn-server.environment`; the chart does not deploy the server. |

## Alternatives rejected

- **Delete the layer and add no variable.** The smallest change (two lines),
  and enough for everything shipped today, since the portal has no setting
  for another API origin. Rejected because the issue asks for the allow-list;
  D2 to D4 cost about 30 lines and one test more.
- **Keep `permissive()` when no authentication is configured** (a development
  convenience). That is exactly the mode in which the header is exploitable.
- **A predicate that allows the request's own `Host`.** Same-origin requests
  need no CORS, and `Host` is rewritten by both shipped proxies.
- **A reverse proxy strips or sets the headers.** Leaves the server open by
  default and moves the policy out of the tested code.
- **The allow-list in the settings table, editable in the portal.** A new API
  surface for a value that changes with the deployment, not at run time.

## Risks

- A browser client on another origin stops working after the upgrade until
  the variable is set. None is shipped; the upgrade notes say so.
- CORS is enforced by browsers, not by the server. A request from a refused
  origin is still executed; only reading the answer, and any request that
  needs a preflight, is blocked. In the no-authentication mode a page can
  therefore still send a blind "simple" request: `POST
  /api/remediations/{id}/approve` and `/reject` take no body and need no
  header. It would need a remediation id, which it can no longer read.
  That mode is the documented insecure development mode; closing it is CSRF
  protection, not CORS, and is not part of this task.
- WebSockets are not covered by CORS: a page on any origin may open
  `/ws/events`. With authentication it needs the token in the query string;
  without, it reads the live feed. Recorded for a follow-up issue (an
  `Origin` check on the upgrade against the same allow-list).
- A typo in the variable stops the server at startup. Intended; the error
  names the entry.
- No host is touched: the change ships with the next release of the binary.

## Verification

- O1: the test `cors_is_off_by_default` (`api.rs`): a `GET` with a bearer and
  a preflight for `PUT /api/control`, both with `Origin:
  https://evil.example`, return no header whose name starts with
  `access-control-`. The check script prints `unset origin=https://evil.example
  get=- preflight=- credentials=-`. The portal is unchanged: `git diff --stat
  main -- portal docker docker-compose.yml dist/docker-compose` is empty.
- O2: the test `cors_allows_only_listed_origins`: with
  `https://portal.example` listed, that origin gets itself back on a `GET`
  and on a preflight (methods include `PUT`, headers include
  `authorization`); `https://evil.example` gets no
  `access-control-allow-origin` on either. The check script prints the two
  `list` lines of the plan.
- O3: the same test asserts no `access-control-allow-credentials` and no `*`;
  the test `cors_origins_are_validated` (`config.rs`) accepts the valid
  forms and rejects each bad one; the check script prints `wildcard: refused
  to start`.
- O4: the greps of the docs step and a clean `scripts/techdocs-sync.sh` run.
