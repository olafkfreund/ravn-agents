---
status: approved
issue: 231
intent: intent/2026-12-25-231-notifications.md
---

# Spec: outbound notifications with routing rules, first slice (#231)

## Design

One new module, `crates/ravn-server/src/notify.rs`, fed by explicit calls at
the places that store a new event or decide a remediation. No new crate
dependency: `reqwest` 0.12 (rustls), `toml`, `serde` and `tokio` are already
in `crates/ravn-server/Cargo.toml`.

- **D1. Configuration file.** `RAVN_NOTIFY_FILE` names a TOML file, read
  once at start, like `RAVN_POLICY_FILE` (`policy.rs:96-126`):

  ```toml
  [[sink]]
  name = "ops"                 # unique; the only sink detail ever logged
  kind = "webhook"             # webhook | ntfy
  url = "https://hooks.example.org/ravn"
  token_file = "/run/credentials/ravn-server.service/notify-ops"   # optional

  [[route]]
  sink = "ops"                 # a sink name from this file
  min_severity = "error"       # optional; default: every severity
  kinds = ["event", "proposal", "auto"]   # optional; default: every kind
  host = "web-*"               # optional host glob; default: every host
  ```

  `deny_unknown_fields` on every table, so a typo (`min_severty`) is an
  error, not a route that matches everything. Unset variable: notifications
  are off, one `info` line says so, nothing else changes. Set but missing,
  unreadable or invalid: the server refuses to start (the policy file treats
  a missing file as the empty policy because empty is the safe default
  there; here a missing file would silently mean "no alerts", so it fails
  closed). Load-time checks, each a start error that names the sink or route
  by its name or index, never by URL:
  - the URL parses (`reqwest::Url`) and its scheme is `http` or `https`;
  - sink names are unique; every route names an existing sink;
  - `token_file` is readable, not empty after trimming, and the token makes
    a valid HTTP header value (no control characters);
  - `kinds`, when given, is not empty (`kinds = []` would otherwise match
    nothing or, as a serde default, everything);
  - a token on an `http://` URL is refused (it would cross the wire in
    clear), unless the host is `localhost` or a loopback address (a sidecar
    or local relay; the bytes never leave the machine);
  - at least one route, else a `warn` line that nothing will be sent.
  A TOML syntax or type error is reported as the parser's message and the
  line number only: `toml::de::Error`'s `Display` quotes the offending
  source line, which can hold a URL.

- **D2. Kinds.** `event`: every newly stored event, from the three places
  that create one: `ingest::persist_message` on first insert (`ingest.rs:118`),
  `ingest::sweep_silence` after commit (`ingest.rs:290-292`), and
  `remediation::emit_breaker_trip_event` (`remediation.rs:757-760`).
  `proposal`: a remediation recorded as waiting for approval
  (`remediation.rs:712-714`). `auto`: a remediation auto-executed by policy
  (`remediation.rs:794-800`; `auto_execute` returns the id it logs so
  `prepare_inner`, which holds the event, sends it). Both fire only when the
  insert returns `Some(id)`, so a deduplicated proposal does not repeat. Not notified: a replayed message
  (`inserted == false`), a late explanation (`ingest.rs:90-93`,
  `ingest.rs:178-183`), a `forbid` decision, an action result. Action results
  and approvals from chat are follow-ups (review item F3).

- **D3. "Host label" is the host glob.** Ravn has no host labels: an event
  carries only `host` (`ravn-core/src/event.rs:73`), and the policy scopes
  rules by host glob (`policy.rs:58-81`). Routes reuse `policy::glob_match`
  (`policy.rs:345`, made `pub(crate)`), so operators write the same patterns
  in both files. Real labels would need an agent and schema change; not
  filed until someone asks.

- **D4. Routing at enqueue time.** The caller builds a `Notification` and
  calls `AppState::notify`. Matching is synchronous and does no I/O: a route
  matches when `severity >= min_severity` (the `Severity` order, `event.rs:16-30`),
  the kind is in `kinds`, and the host matches `host`; each absent field
  matches all. Every matching route counts; a sink named by several matching
  routes gets one copy. No match: nothing is queued.

- **D5. Queue and delivery.** A bounded `tokio::sync::mpsc` channel of 256
  `(sink index, Notification)` items. `notify` uses `try_send`: a full or
  closed channel drops the item, counts it as `dropped`, and logs at `debug`
  (one line per drop would flood under an event storm; the metric carries
  it). One worker drains the channel under `state::supervise("notify", ...)`,
  with the receiver behind an `Arc<tokio::sync::Mutex<_>>` so a restarted
  worker takes it over. Delivery is serial, one request per item, one
  shared `reqwest::Client` with a 10 s timeout and `redirect::Policy::none()`
  (a redirect could carry the token to another host). No retry: at most once,
  like the command channel. A 2xx response counts as `sent`; anything else,
  including a timeout, counts as `failed` and logs one `warn` line. The worker
  is not a `/ready` check.

- **D6. What is sent.** The `Notification` is built from the event and
  passes `title` and `host` through `ravn_core::redact` in its constructor,
  so no code after it sees raw text. Only the title is sent: no payload, no
  log lines, no explanation, no proposal rationale or parameters. Titles:
  - `event`: the event title;
  - `proposal`: `approval needed: <template> on <host>: <event title>`;
  - `auto`: `auto-executed: <template> on <host>: <event title>`.

  Webhook: `POST <url>`, `Content-Type: application/json`, body
  `{"source":"ravn","kind":..,"severity":..,"host":..,"title":..,"event_id":..,"proposal_id":..|null,"occurred_at":..}`.
  ntfy: `POST <url>` (the topic URL), body `<host>: <title>`, headers
  `Title: Ravn <kind> <severity>` (fixed ASCII words, never the host: a
  header value cannot hold every byte a host string can), `Priority`
  `1..5` for `info..critical`, `Tags: ravn,<kind>`. Both send
  `Authorization: Bearer <token>` when the sink has a token (ntfy access
  tokens use Bearer).

- **D7. Secrets.** Tokens come only from `token_file` (systemd credentials,
  agenix and Kubernetes secret mounts all produce files; the environment is
  readable through `/proc/<pid>/environ`). The sink type has no `Debug` or
  `Display`, so it cannot be logged by accident. Log lines name the sink and
  its kind, the HTTP status, and the transport error after
  `reqwest::Error::without_url()`: `reqwest` 0.12.28 prints
  ` for url (<url>)` in its `Display` (`src/error.rs:267-268`), and a webhook
  URL or ntfy topic can itself be the secret. The load line logs the number
  of sinks and routes and the sink names.

- **D8. Metric.** `ravn_notifications_total{outcome="sent|failed|dropped"}`,
  an `IntCounterVec` registered like `ravn_events_ingested_total`
  (`metrics.rs:74-80`).

- **D9. Docs.** `examples/notify.toml` (commented, like `policy/example.toml`);
  a section in `docs/upgrading.md`; `docs/architecture.md` "Output /
  alerting" (`:195-200`); `docs/roadmap.md` M7 (`:147-149`);
  `docs/feature-gap-review.md` F2 (`:64`); the portal card
  (`portal/src/pages/Settings.tsx:421-433`) says webhook and ntfy are
  configured by `RAVN_NOTIFY_FILE` and links #239/#240; TechDocs copies by
  `scripts/techdocs-sync.sh`. No NixOS option (the module has none for the
  policy file either; an operator sets the variable and a `LoadCredential=`
  in an override).

## Alternatives rejected

- **Subscribe to `events_tx`.** One place, but it re-sends an event when its
  explanation arrives (`ingest.rs:92`, `:183`), so it needs a dedupe set; a
  lagging receiver loses items without a count; and proposals are never on
  it. Explicit calls are five lines and exact.
- **A database outbox with retries.** At-least-once and survives a restart,
  but needs a migration, a claim protocol across replicas and a retry
  policy. Too heavy for a first slice; reconsider if drops show up in the
  metric.
- **Configuration in environment variables only.** Routes are a list of
  records; encoding them in variables is worse than TOML, and the policy
  already uses a TOML file.
- **`token_env` (token in an environment variable).** The environment leaks
  through `/proc` and crash reports; files match how every other Ravn secret
  arrives (`*_FILE`, `config.rs:314-329`).
- **Routing in the worker.** An event storm of unrouted `info` events would
  fill the queue and drop the one `critical` that mattered.
- **Sending the payload or the explanation.** More detail for the reader, but
  more text to leak if `redact` misses a shape. The portal link is enough.
- **Per-sink workers or concurrent delivery.** Avoids one slow sink delaying
  another, at the cost of more code. The 10 s timeout and the bounded queue
  cap the damage; `shortcut:` comment in the worker.
- **External tools (Apprise, Keep).** A new runtime dependency for two HTTP
  POSTs.

## Risks

- **`redact` misses a secret shape in a title.** Titles are short
  deterministic summaries written by the taps, and only the title leaves.
  A new shape is fixed in `ravn_core::redact` for every path at once.
- **Event storm.** Matching events beyond the queue's 256 are dropped and
  counted; ingestion is not slowed. An operator who routes `info` everywhere
  sees `dropped` rise.
- **A slow sink delays the others** by up to 10 s per item; the queue absorbs
  bursts and drops the rest.
- **Breaker trips are per replica** (in-memory, `policy.rs`), so with several
  replicas each may notify its own trip. Events, silences and proposals are
  claimed by exactly one replica (unique insert, `claim_*` statements), so
  they notify once.
- **Egress blocked** by a firewall or a Kubernetes NetworkPolicy: every
  delivery fails, a `warn` line and `failed` show it; nothing else breaks.
  The systemd unit allows `AF_INET`/`AF_INET6`
  (`nixos/modules/control-plane.nix:252`) and has no `IPAddressDeny=`.
- **A route that matches nothing** looks like a working setup. The load line
  prints the route count and the docs show a test command.

## Verification

- O1: a unit test posts to a local listener (an axum router on
  `127.0.0.1:0`) through a `webhook` sink and checks the method, the JSON
  fields and `Authorization: Bearer <token>`; the runtime check with
  `nc -l` shows the same request on the wire.
- O2: the same with an `ntfy` sink: body `<host>: <title>`, `Title`,
  `Priority` and `Tags` headers.
- O3: a database test runs `remediation::prepare` for a matching template
  with an `approve` and an `auto` policy and finds one `proposal` and one
  `auto` notification in the queue.
- O4: unit tests of the route matcher: severity threshold, kind list, host
  glob, no route, two routes to one sink give one copy.
- O5: unit tests: a title with `password=Fixture-Pw-231` arrives as
  `[REDACTED]`; a failed delivery's error text and every configuration
  error (a malformed `url` line included) contain neither the URL nor the
  token; the runtime check greps the
  server log for the port, the URL path and the token and finds none.
- O6: a unit test fills the queue and sees `try_send` drop and count without
  waiting; the database test stores one message twice and adds a late
  explanation and finds one notification; the runtime check's `nc` never
  answers and a second routed event published while the first delivery
  hangs is stored at once (`/api/events` counts it before the 10 s timeout).
- O7: unit tests of `load_file` for unset, missing, unknown field, unknown
  sink, duplicate name, bad scheme, token on `http`, empty token file,
  token that is not a header value, empty `kinds`; the
  existing test suite passes with no `RAVN_NOTIFY_FILE`.
- O8: `grep` checks of the docs, `npm run build` in `portal/`,
  `scripts/techdocs-sync.sh` leaves no diff, and `gh issue view 239` and
  `240` exist.
