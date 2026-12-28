---
layout: page
title: Architecture
permalink: /architecture/
---

# Ravn — Architecture

Ravn is a three-plane system — **edge agents**, a **control plane**, and a
**portal** — that watches Linux/NixOS **hosts** and **Kubernetes** clusters,
explains what it finds in plain language, and (with your approval) heals it.

## Guiding principle

The LLM is never in the detection hot path. Deterministic tooling decides whether
something is wrong and fires the alarm; the small model only turns a pre-filtered
event into a human-readable explanation and a suggested check. A slow or wrong model
degrades the *wording*, never the *alerting* — a safe failure mode.

## Edge — `ravnd` (Rust)

- **Detection taps (deterministic):**
  - journald reader (`journalctl --follow --output=json`)
  - failed-unit state over D-Bus (`zbus`)
  - config drift via inotify (`notify`) + content hashing/diff
  - SSH/auth + audit events from the journal
  - update detection: NixOS generation changes, with a
    `nix store diff-closures`; on Debian/Ubuntu, pending security updates from
    `apt-get -s dist-upgrade` and a pending reboot from `/run/reboot-required`;
    on Fedora/RHEL, `dnf updateinfo list --security` from the cache and core
    packages installed since boot. The apt and dnf checks are read-only and
    run hourly.
  - disk and inode usage per filesystem (`statfs`, threshold with 5-point
    hysteresis) as `host_check` events (#249)
  - TLS certificate expiry of PEM files and HTTPS endpoints (`host_check`)
  - clock sync from timedated's `NTPSynchronized` over D-Bus (`host_check`)
  - DNS/TCP reachability probes of `host:port` targets (`host_check`)
  - kernel OOM kills from the journal's kernel transport (`oom_kill`)
- **Normalization:** every signal becomes a typed `Event` (defined in `ravn-core`),
  with severity, source, host and timestamp.
- **Local inference:** an OpenAI-compatible endpoint (llama.cpp's `llama-server`
  or Ollama). Default model Qwen3 1.7B (~1.4 GB) — comfortable on CPU, and the
  demo runs it on a GPU (AMD ROCm / NVIDIA) for near-instant explanations. Two
  modes: *reactive* (queue the bare alert first, then explain asynchronously and
  re-publish the same message with the explanation attached) and
  *periodic digest* (batched summary; hides latency, batches compute). Secrets
  in event text are replaced by `[REDACTED]` before a prompt is sent, on the
  agent and on the control plane (see `SECURITY.md`).
- **Remediation client:** when enabled, pulls **signed** commands from the control
  plane and relays them to a privileged actuator (see *Supervised self-healing*).
- **Buffering:** outbox-first local SQLite queue for offline operation,
  deduplicated by event id; oldest entries are dropped past `RAVN_BUFFER_MAX`
  (10000) with a warning. There is no rate limiting.
- **Resource control:** `llama-server` runs in its own systemd slice with
  `CPUQuota`, `MemoryMax`, `Nice`/`IOSchedulingPriority`. Idle cost is near-zero;
  spikes are short and bounded.

## Edge — Kubernetes (`ravn-k8s`)

Ravn watches clusters the same detection-only way it watches hosts — no sidecars,
no mutation:

- **Controller** — one read-only Deployment watching the cluster Events API,
  mapping reasons (`CrashLoopBackOff`, `OOMKilled`, `ImagePullBackOff`, …) to typed
  `KubeWorkload`/`KubeNode` events with a fixed severity table.
- **Node-agent** — a DaemonSet, one pod per node, watching node status conditions.
- **Least privilege** — read-only RBAC (get/list/watch). Ingest is authenticated
  with a projected ServiceAccount token validated against the cluster's OIDC JWKS,
  with a Kubernetes TokenReview fallback.
- **Buffering** — both pods queue events to a local SQLite outbox on a
  `128Mi` `emptyDir` volume (`/var/lib/ravn/outbox.db`, `RAVN_BUFFER_MAX`
  10000) and drain asynchronously.

The same `ravn-core` `Event` type carries host and cluster signals, so they read
identically in the portal and group together in the topology.

## Transport — NATS

Agents connect **outbound only** (firewall-friendly) and publish to subjects like
`ravn.messages.<agent_id>` (heartbeats: `ravn.heartbeat.<agent_id>`). NATS request/reply leaves a clean path for later push-commands
(re-run digest, mute). Alternatives considered: gRPC streaming (no broker, more
boilerplate) and plain HTTPS+WebSocket (simplest, used as the M0 fallback).

- **HTTP:** acknowledged after storage and retried from the outbox on failure.
- **`nats://` and `ws://`:** at-most-once — the flush, or the socket write, is
  the only signal, and a failed insert drops the event.
- **`ravn-k8s` publishers:** queue every event to a pod-local SQLite outbox
  and retry from it (HTTP is acknowledged after storage; NATS remains
  at-most-once: the flush is the only signal). Events queued during an outage
  can arrive out of order. The queue is lost when the pod is deleted or
  rescheduled.

## Control plane — `ravn-server` (Rust + Axum)

- Subscribes to NATS, validates, persists to **PostgreSQL** (SQLx); messages in a
  table range-partitioned by day on `occurred_at`. An hourly task creates the
  next days' partitions and drops whole partitions older than
  `RAVN_EVENT_RETENTION_DAYS` (`0` keeps events forever)
  ([#211](https://github.com/olafkfreund/ravn-agents/issues/211)).
- Domain: **Agents** (registry, last-seen, health), **Events/Messages**,
  **Categories** (user-defined tags + a chosen grouping dimension for the diagram),
  **Remediations** (proposals, decisions, signed commands, results).
- **K8s-event explanations:** asynchronously, off the ingest path, the control
  plane asks the inference endpoint to explain bare cluster events and attaches the
  result when it returns. Host events are explained on the agent; cluster events
  here — same model, consistent wording.
- **Recent changes:** a new fault (warning or worse, not itself a change) is
  stored with the changes Ravn saw in the hour before it: config drift and
  update events on its host, remediations dispatched to that host, and
  changes to the controls; newest first, at most 10
  ([#253](https://github.com/olafkfreund/ravn-agents/issues/253)). The lookup
  is capped at 2 s and fails open. The portal drawer shows the list, and the
  explainer gets it as context, redacted. No decision reads it.
- **Agent silence:** one stored event when a heartbeating agent stops reporting
  and one when it returns ([#212](https://github.com/olafkfreund/ravn-agents/issues/212)); see
  [Upgrading](upgrading.md).
- API: REST, a WebSocket (`/ws/events`) for the live feed, and an OpenAPI spec at
  `/openapi.json`.
- Auth: three publisher identities, each bound where it enters (#178):
  - **Host agents (`ravnd`)** publish over HTTP(S) (`POST /agents/{id}/events`
    and `/heartbeat`) with their per-agent bearer token, bound to their
    `agent_id` and registered `host` (use a TLS proxy in production; plain
    `http://` exposes tokens on the network).
  - **Kubernetes controller and node-agent** publish to `/ingest` with a
    projected ServiceAccount token (`sub`), bound to allowed hosts via
    `RAVN_INGEST_ALLOW` and allowed to use an enrolled `agent_id` only when an `id:<uuid>` element in that
    entry names it (the cluster id, when the executor is deployed).
    All node-agent pods share one ServiceAccount rate-limit bucket, and a
    compromised ServiceAccount can still invent non-enrolled agent IDs for its
    allowed hosts.
  - **Trusted components** publish over NATS with `NATS_USER`/`NATS_PASSWORD`
    and a subject suffix matching `agent_id`; holders of the NATS password (or
    local processes on a NixOS control plane with default loopback NATS) can
    still publish as any agent.
  - **Users** authenticate via OIDC (Authelia/Keycloak), whose admin,
    operator and viewer groups map to roles, or static admin and viewer bearer
    tokens. Operators may approve and reject remediations; only admins change
    settings, control and agents. `RAVN_SECOND_APPROVER_TIER` makes proposals
    at or above a tier need two different approvers
    (see `SECURITY.md`). The API refuses to start on a non-loopback
    address with no authentication configured, unless `RAVN_INSECURE_NO_AUTH=1`
    is set for development (#169). The JWKS is loaded once at startup; runtime
    refresh is planned ([#215](https://github.com/olafkfreund/ravn-agents/issues/215)).
  - **Browsers** get no CORS headers by default (the portal is same-origin
    behind its proxy). `RAVN_CORS_ORIGINS` is a comma-separated list of exact
    origins allowed to call the API from another origin; never a wildcard,
    never credentials (#210).
- Audit: every remediation state change is appended, with its actor, to a history
  table that the database protects from update, delete and truncate; changes to
  the kill switch and freeze are audited the same way. Approval, the signed
  command and the history entry commit in one transaction (#169).

## Supervised self-healing (PARR)

Detection closes the loop, under human control by default. The cycle is
**Prepare → Act → Reflect → Review**:

- **Prepare.** A detected fault is matched against a curated, typed **remediation
  template** (TOML); the control plane emits a *proposal* with a risk tier.
  A proposal nobody decides expires after `RAVN_PROPOSAL_TTL_SECS` (default 1 hour)
  and is never run (#208).
- **Act.** On approval the control plane mints an **Ed25519-signed** `CommandEnvelope`.
  The agent pulls it, verifies the signature against a pinned key, and hands it to a
  **privileged actuator** running under privilege separation. The actuator executes
  exactly the typed capability (e.g. restart a unit) — never arbitrary shell.
- **Reflect.** The actuator verifies the new state and reports a result; the agent
  records it in an **at-most-once** idempotency ledger so a command never runs twice.
  After a success the server watches a soak window for the same fault on the same
  host: a fault that returns marks the record `recurred`, and further auto runs of
  that fix wait for a human until one soaks clean.
- **Review.** A **default-deny** policy engine plus blast-radius limits kept in
  Postgres (a per-`(host, template)` circuit breaker and fleet and label-group
  caps on concurrent auto-remediation) gate what may run; an optional policy can
  auto-approve low-risk actions, and a kill switch stops auto-approval at
  runtime; a fleet freeze also blocks approvals and command delivery.
  Operator [silences and maintenance windows](silences.md) quiet the
  notifications of what they match and hold its auto-approvals for a human.
  Retrospectives feed a per-environment **knowledge
  base** (markdown with deterministic recall).

The detection path is unchanged: the model still never decides whether something is
wrong, and a remediation only ever runs because a deterministic fault matched a
template *and* the gate allowed it. The proposal itself is deterministic too — the
LLM is never in the propose/act path (it explains, it never decides).

**Scope today:** execution is shipped for **Linux/NixOS hosts** and the
**in-cluster Kubernetes executor** ([#146](https://github.com/olafkfreund/ravn-agents/issues/146),
[#179](https://github.com/olafkfreund/ravn-agents/issues/179)): it enrolls and
pulls signed commands over HTTP, re-verifies the envelope in-cluster, and runs
the typed `delete_pod` / `restart_deployment` / `pod_state` capabilities, and
since [#247](https://github.com/olafkfreund/ravn-agents/issues/247)
`rollout_undo` (previous revision only) / `scale_deployment` (up only, at most
20) / `deployment_state`, under verb-limited RBAC (cluster-wide with the Helm
chart; see `SECURITY.md`), driven by the same `k8s-pod-restart.toml` /
`k8s-pod-log-restart.toml` / `k8s-deployment-rollout-undo.toml` templates and
verified end-to-end on k3d. Each capability has a minimum risk tier, and a
template that declares a lower tier than one of its steps fails to load. The
audit trail is now **durable in Postgres** ([#143](https://github.com/olafkfreund/ravn-agents/issues/143)): every
state transition is written to an append-only table that survives a restart.

## Portal (React + TypeScript)

Vite + Tailwind + TanStack Query, WebSocket for live updates.

- **Fleet inventory** — agents, status, health; filter by status, search by host
  or label.
- **Live message feed** — severity-coded, detail drawer showing raw event + LLM
  explanation + suggested check.
- **Agent drawer** — status, editable labels, and up to 15 of the agent's recent
  events. There is no timeline or config-drift view.
- **Topology showcase** — React Flow (`@xyflow/react`), nodes = agents grouped by a
  chosen label into containers, with a per-*kind* icon (☸ cluster, ❄ NixOS, 🖥 host),
  colour-coded by worst live severity, filterable.
- **Remediations** — pending proposals to approve (which signs + dispatches the
  command) and a history of past actions and their results.
- **Labels** are edited per agent in the drawer; the topology groups by them.
  **Settings** — the auto-remediation kill switch and the fleet freeze. The
  knowledge-source card stores its values on the server, where
  `scripts/knowledge-mcp.py` reads them. There is no enrollment-token or user management in the
  portal. Alert routing is configured on the server with `RAVN_NOTIFY_FILE`;
  the card says so — see "Output / alerting" below.

Full-Rust alternative (Leptos/Dioxus) is viable but React Flow's maturity wins for
the topology view.

## Output / alerting

The control plane fans messages to the **in-app live feed** and the metrics
endpoint, and, when `RAVN_NOTIFY_FILE` names a routing file, to outbound **webhook,
ntfy, email and Slack sinks** (#231, #239, #240). Routes select by minimum severity, kind (`event` for a newly
stored event that opens an [incident](incidents.md) or that no incident tracks, `proposal` for a remediation awaiting approval, `auto` for an
auto-executed one) and host glob. The server redacts hosts and titles. Delivery is
at most once from a bounded queue, counted in `ravn_notifications_total`. The format
is in [`examples/notify.toml`](https://github.com/olafkfreund/ravn-agents/blob/main/examples/notify.toml) and the
[upgrade notes](upgrading.md). Email uses authenticated SMTP over verified TLS.
Operators edit routes on the server.

Slack reads its incoming-webhook URL from `url_file` at startup. Each post contains
redacted text and a link built from the public `portal_url` origin. Operators follow
the link to review proposals in the portal.

To enable chat decisions (#254), set the routing file’s top-level `chat_callback_url`
and add an `approver` to each webhook or ntfy sink allowed to decide. A proposal sent to a mapped sink carries single-use approve
and reject tokens that expire after 15 minutes. Anyone who can read that sink
can POST a token in the body to `/chat/callback` and act as `chat:<approver>`.
Use a private ntfy topic with `token_file` or restrict access to the webhook
receiver. The route returns 404 while disabled. When enabled, it checks the token’s
digest, expiry and proposal binding, then consumes it before applying the portal’s
decision checks. A refused decision still consumes the token. Chat can reject at any tier and cannot supply either approval where
`RAVN_SECOND_APPROVER_TIER` requires two named users.

## Cross-cutting

- Cargo workspace; shared `ravn-core` types across agent and server.
- `tracing` logs and Prometheus metrics (Ravn can watch its own control plane);
  OpenTelemetry export is planned and not yet wired.
- Nix flake with `services.ravn.agent` and `services.ravn.controlPlane` modules; OCI
  images + docker-compose for non-Nix hosts.
- Model-eval harness (tokens/sec + quality on target CPUs) and prompt-regression tests
  against golden log fixtures.
