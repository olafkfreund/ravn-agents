---
layout: page
title: Roadmap
permalink: /roadmap/
---

This is the public plan. Timings are **indicative for a part-time, open-source pace**
and will move as people get involved — treat them as sequencing, not promises. Each
milestone maps to one or more [epics](https://github.com/olafkfreund/ravn-agents/labels/epic).

| Milestone | Theme | Status |
|-----------|-------|--------|
| M0 | Walking skeleton (end-to-end thread) | ✅ Shipped |
| M1 | Detection + local inference | ✅ Shipped |
| M2 | Portal: inventory + live feed | ✅ Shipped |
| M3 | Topology view + categories | ✅ Shipped |
| M4 | Packaging (NixOS, OCI) + auth hardening | ✅ Shipped |
| M5 | Kubernetes plane (controller + node-agent) | ✅ Shipped |
| M6 | Supervised self-healing (PARR) | ✅ Shipped (hosts and Kubernetes) |
| M6.5 | Trust-chain hardening (review P0) | ✅ Shipped; follow-ups below |
| Wave A | Operational hardening | ✅ Shipped |
| M7 | Alert ingest, routing, incidents, silences | ✅ Core features shipped. Email and Slack sinks and ChatOps approvals remain open. |

## ✅ M0–M3 — Skeleton, detection, portal, topology

The foundation is in place and verified end to end: the Cargo workspace
(`ravn-core`, `ravn-agent`, `ravn-server`), deterministic detection taps (journald,
failed-unit over D-Bus, config drift, auth/SSH, NixOS generations), local LLM
explanations, NATS transport with a SQLite offline buffer, and the React portal —
fleet inventory, a live severity-coded event feed with a detail drawer, and the
**topology view** that groups the fleet by a label of your choosing (now with a
per-*kind* icon, so a cluster and a host read differently at a glance).

## ✅ M4 — Packaging + auth hardening

Deployable and safe by default: a Nix flake with `services.ravn.agent` and
`services.ravn.controlPlane` modules, OCI images + docker-compose, hardened
enrollment (a bootstrap token → a per-agent API token; a client certificate is
issued too, but nothing uses it yet, so there is no mTLS), portal user
**OIDC + RBAC**, and
systemd-sandboxed inference.

## ✅ M5 — Kubernetes plane

Ravn watches Kubernetes the same way it watches hosts, detection-only: a read-only
**controller** Deployment over the Events API and a node **DaemonSet** agent, with
OIDC / TokenReview ingest auth, control-plane **inference for K8s events**, deploy
manifests + a Helm chart, and a k3d end-to-end test in CI. Cluster signals and host
signals share one `ravn-core` type system and read alike in the portal.

## ✅ M6 — Supervised self-healing (PARR), on hosts and Kubernetes

The big one. Detection closes the loop — under human control by default. Shipped
for **Linux/NixOS hosts** and, through the in-cluster executor, for **Kubernetes**
(see P5 below).
The loop runs through five phases; here is the honest per-phase status.

- ✅ **P1 — Prepare / Act / Reflect / Review (PARR), manual-approval-only.** A
  detected fault is matched against a curated, typed **remediation template**;
  the control plane *proposes* a fix. On approval it issues an **Ed25519-signed**
  command; the agent pulls it and a **privileged actuator** (privsep) carries it
  out. Matching is **deterministic** — the LLM is never in the propose/act path
  (it explains, it never decides; *no LLM-generated commands, ever*).
- ✅ **P2 — Autonomy.** Default-deny policy engine + risk tiers, circuit breaker,
  and a kill switch. An optional policy can auto-approve low-risk actions.
- ✅ **P3 — Safety net.** Verify and rollback (including NixOS generation rollback)
  and an **at-most-once** idempotency ledger.
- ✅ **P4 — Knowledge base.** Retrospectives accumulate into per-environment
  markdown with deterministic recall, so the fleet gets better at explaining
  itself over time.
- ✅ **P5 — Breadth & K8s execution.** The **in-cluster Kubernetes executor**
  ([#146](https://github.com/olafkfreund/ravn-agents/issues/146),
  [#179](https://github.com/olafkfreund/ravn-agents/issues/179)) enrolls and
  pulls signed `CommandEnvelope`s over HTTP, re-verifies the Ed25519 signature
  in-cluster, and runs the typed `delete_pod` / `restart_deployment` /
  `pod_state` capabilities under verb-limited RBAC (cluster-wide with the Helm
  chart; see `SECURITY.md`), with the same
  precondition/verify/rollback loop as the host actuator. The full **k3d
  end-to-end** heal (detect → propose → approve → execute → verify) runs in CI.
  ChatOps approvals are in review ([#254](https://github.com/olafkfreund/ravn-agents/issues/254), [PR #295](https://github.com/olafkfreund/ravn-agents/pull/295)).

> **Durability.** The remediation audit trail is now persisted to Postgres
> ([#143](https://github.com/olafkfreund/ravn-agents/issues/143)) — every state
> transition (proposal → decision → command → result) is written to an append-only
> `remediation_records` table, so the audit history survives a control-plane
> restart. (The restart-survival E2E test runs against a live Postgres.)

The host loop runs on one machine via the [demo](https://github.com/olafkfreund/ravn-agents/blob/main/demo/README.md):
a NixOS host, a k3d cluster (detection-only), **GPU-accelerated** local explanations
(AMD ROCm / NVIDIA / CPU), and a live `kill → propose → approve → heal` loop on the host.

## ✅ M6.5 — Trust-chain hardening

The [December 2026 feature-gap review](feature-gap-review.md) found holes in the
claims Ravn made about itself. These came before new features: auth-required by
default, agent-scoped command queues, approve + durable command in one
transaction, redacted settings secrets, recipient-checked at-most-once execution
in the actuator, keyring rotation across the privilege boundary, a truly
append-only audit with the real approver, a runtime kill switch, and wiring the
Kubernetes executor's transport. Items S1–S10 and R1–R3 in the review, which now
carries a status column.

Done: auth required off loopback, redacted settings secrets, `safe`-only
auto-execution, per-agent API tokens and agent-scoped command routes, approval
and its command in one transaction, append-only history with the real actor,
runtime kill switch and freeze ([#169](https://github.com/olafkfreund/ravn-agents/issues/169)); signed keyring rotation ([#177](https://github.com/olafkfreund/ravn-agents/issues/177));
ingest bound to the sender ([#178](https://github.com/olafkfreund/ravn-agents/issues/178)); the Kubernetes executor's transport and
the k3d heal ([#179](https://github.com/olafkfreund/ravn-agents/issues/179)); agent-bound envelopes and an actuator replay ledger
([#180](https://github.com/olafkfreund/ravn-agents/issues/180)); enrollment that survives a lost response ([#181](https://github.com/olafkfreund/ravn-agents/issues/181)); honest event
delivery ([#190](https://github.com/olafkfreund/ravn-agents/issues/190), [#202](https://github.com/olafkfreund/ravn-agents/issues/202)), readiness ([#191](https://github.com/olafkfreund/ravn-agents/issues/191)), alerts that do not wait for
the model ([#192](https://github.com/olafkfreund/ravn-agents/issues/192)) and bounded growth ([#193](https://github.com/olafkfreund/ravn-agents/issues/193)).
One shared bootstrap token and agent-to-server mTLS remain open. The actuator
keyring file still needs manual configuration on NixOS, and OTLP export
remains open. See the [key-rotation runbook](key-rotation-runbook.md).

## ✅ Wave A — operational hardening

- [#205](https://github.com/olafkfreund/ravn-agents/issues/205) Report when failed-unit detection recovers.
- [#206](https://github.com/olafkfreund/ravn-agents/issues/206) Back off the outbox on HTTP 429 and 503.
- [#207](https://github.com/olafkfreund/ravn-agents/issues/207) Correct the server’s systemd resource syscall filter.
- [#208](https://github.com/olafkfreund/ravn-agents/issues/208) Expire pending proposals and re-check the fault at approval time.
- [#210](https://github.com/olafkfreund/ravn-agents/issues/210) Send CORS headers only for origins on the configured allow-list.
- [#211](https://github.com/olafkfreund/ravn-agents/issues/211) Prune old events by dropping daily partitions.
- [#212](https://github.com/olafkfreund/ravn-agents/issues/212) Raise an event when heartbeats stop.
- [#213](https://github.com/olafkfreund/ravn-agents/issues/213) Redact secrets before inference and remove unused Settings cards.
- [#214](https://github.com/olafkfreund/ravn-agents/issues/214) Document and test Postgres and signing-key [backup and restore](operations-backup.md).
- [#215](https://github.com/olafkfreund/ravn-agents/issues/215) Refresh OIDC JWKS at runtime.

See [Upgrading](upgrading.md) for settings and rollout notes.

## Epic #158 proofs

| Proof | Proven by | State |
|---|---|---|
| Audit record survives a simulated control-plane restart (the remediation store is rebuilt from Postgres) | CI `server-postgres` | ✅ ([run](https://github.com/olafkfreund/ravn-agents/actions/runs/51632468985)) |
| A CrashLooping pod is healed on k3d | CI `e2e (k3d controller)` | ✅ |
| Fresh-Ubuntu host quickstart, up to the detected event | CI `quickstart` | ✅ ([run](https://github.com/olafkfreund/ravn-agents/actions/runs/51632468985)) |
| Heal with outbound networking blocked | VM test `airgapped-e2e` | ✅ |
| Live `ravn-eval` against a real `llama-server` | manual, owner-only on p510, see `crates/ravn-eval/README.md` | open |
| Scheduled offline `ravn-eval` (recorded runs, job summary) | CI `eval` workflow, weekly | added; first run pending |
| Portal build and visual check | CI `portal`; visual check manual | build ✅ ([run](https://github.com/olafkfreund/ravn-agents/actions/runs/51632468985)); visual check open |

## M7 — Alert ingest, routing, incidents, silences

- **Ingest.** [Alertmanager and generic webhooks](alert-ingest.md) can create
  events and trigger templates when opted in ([#232](https://github.com/olafkfreund/ravn-agents/issues/232)).
- **Routing.** Webhook and ntfy sinks use rules configured on the server via
  `RAVN_NOTIFY_FILE` ([#231](https://github.com/olafkfreund/ravn-agents/issues/231)). Email ([#239](https://github.com/olafkfreund/ravn-agents/issues/239)) and Slack
  ([#240](https://github.com/olafkfreund/ravn-agents/issues/240)) sinks are open. ChatOps approvals are in review
  ([#254](https://github.com/olafkfreund/ravn-agents/issues/254), [PR #295](https://github.com/olafkfreund/ravn-agents/pull/295)).
- **Incidents.** [Incidents](incidents.md) group warning-or-worse events for
  the same fault on the same host, deduplicate notifications, and link
  remediations in the portal ([#252](https://github.com/olafkfreund/ravn-agents/issues/252)).
- **Silences.** [Silences and maintenance windows](silences.md) suppress
  matching notifications and hold automatic remediations for approval
  ([#233](https://github.com/olafkfreund/ravn-agents/issues/233)).
- **Event search.** Server-side filtering and pagination shipped ([#236](https://github.com/olafkfreund/ravn-agents/issues/236)).

<<<<<<< HEAD
The separate `ravn-eval` track has a scored comparison harness ([#157](https://github.com/olafkfreund/ravn-agents/issues/157)),
an expanded fixture corpus, recorded results, and a weekly offline workflow
([#256](https://github.com/olafkfreund/ravn-agents/issues/256)). The live run on p510 remains open.
=======
**How.** Alertmanager / webhook ingest in: done in
[#232](https://github.com/olafkfreund/ravn-agents/issues/232), see
[Alert Ingest](alert-ingest.md). External alert sinks with routing rules by
severity, kind and host — webhook and ntfy sinks shipped (#231, `RAVN_NOTIFY_FILE`);
email (#239) and Slack (#240) remain, and routes are configured on the server, not in
the portal. Plus richer portal
dashboards, incident grouping, silences and maintenance windows (shipped, #233,
[docs](silences.md)), and ChatOps approvals (shipped for ntfy and webhook, #254).
Slack buttons follow the Slack sink (#240). Beyond this: more detection taps, more remediation templates, more models.
>>>>>>> origin/main

## Gap list, 2026-12-25

Status checked on GitHub on 2026-12-27. The table includes the merged PRs
whose numbers fall in the issue range.

| Issue or PR | Status | Work |
|---|---|---|
| [#229](https://github.com/olafkfreund/ravn-agents/issues/229) | Shipped | Fleet and label-group limits for auto-remediation, with breaker state in Postgres |
| [#230](https://github.com/olafkfreund/ravn-agents/issues/230) | Shipped | Policy scopes by template, label, and namespace |
| [#231](https://github.com/olafkfreund/ravn-agents/issues/231) | Shipped | Server-side notification routing for webhook and ntfy |
| [#232](https://github.com/olafkfreund/ravn-agents/issues/232) | Shipped | Alertmanager and generic webhook ingest, with opt-in for triggering templates |
| [#233](https://github.com/olafkfreund/ravn-agents/issues/233) | Shipped | Silences and maintenance windows for notifications and auto-remediation |
| [#234](https://github.com/olafkfreund/ravn-agents/issues/234) | Shipped | Post-remediation soak window, recurrence checks, and effectiveness status |
| [#235](https://github.com/olafkfreund/ravn-agents/issues/235) | Shipped | Fixture-driven template test CLI and exact-step approval preview |
| [#236](https://github.com/olafkfreund/ravn-agents/issues/236) | Shipped | Server-side event search and pagination |
| [#237](https://github.com/olafkfreund/ravn-agents/issues/237) | Shipped | Workspace formatting and a CI format check |
| [PR #238](https://github.com/olafkfreund/ravn-agents/pull/238) | Merged PR | Formatting for [#237](https://github.com/olafkfreund/ravn-agents/issues/237) |
| [#239](https://github.com/olafkfreund/ravn-agents/issues/239) | Open | Email notification sink |
| [#240](https://github.com/olafkfreund/ravn-agents/issues/240) | Open | Slack notification sink |
| [PR #241](https://github.com/olafkfreund/ravn-agents/pull/241) | Merged PR | Event search and pagination for [#236](https://github.com/olafkfreund/ravn-agents/issues/236) |
| [PR #242](https://github.com/olafkfreund/ravn-agents/pull/242) | Merged PR | Webhook and ntfy routing for [#231](https://github.com/olafkfreund/ravn-agents/issues/231) |
| [#243](https://github.com/olafkfreund/ravn-agents/issues/243) | Shipped | Release workflow for SBOM, signatures, provenance, and an offline bundle ([PR #262](https://github.com/olafkfreund/ravn-agents/pull/262)). The first `v*` tag remains open. |
| [#244](https://github.com/olafkfreund/ravn-agents/issues/244) | Shipped | Opt-in signature verification for templates and policy at load |
| [#245](https://github.com/olafkfreund/ravn-agents/issues/245) | Shipped | OIDC operator role and optional two-person approval |
| [#246](https://github.com/olafkfreund/ravn-agents/issues/246) | Shipped | Shared NATS ingest rejects enrolled agent IDs unless explicitly trusted. Enrolled host agents use HTTP. |
| [#247](https://github.com/olafkfreund/ravn-agents/issues/247) | Shipped | Explicit Kubernetes rollout undo and bounded scale-up, plus unit reload and journal vacuum |
| [#248](https://github.com/olafkfreund/ravn-agents/issues/248) | Shipped | Kubernetes checks for stuck rollouts, pending PVCs, HPA at maximum, and opt-in TLS Secret expiry ([PR #276](https://github.com/olafkfreund/ravn-agents/pull/276)). The live cluster check remains open. |
| [#249](https://github.com/olafkfreund/ravn-agents/issues/249) | Shipped | Host checks for disk and inode usage, TLS expiry, clock sync, DNS/TCP probes, and structured kernel OOM events |
| [#250](https://github.com/olafkfreund/ravn-agents/issues/250) | Shipped | Security update and reboot reporting for apt and dnf hosts |
| [#251](https://github.com/olafkfreund/ravn-agents/issues/251) | In review ([PR #287](https://github.com/olafkfreund/ravn-agents/pull/287)) | Deterministic fault evidence |
| [#252](https://github.com/olafkfreund/ravn-agents/issues/252) | Shipped | Deterministic incident grouping and notification deduplication |
| [#253](https://github.com/olafkfreund/ravn-agents/issues/253) | Shipped | Recent same-host changes in fault triage |
| [#254](https://github.com/olafkfreund/ravn-agents/issues/254) | In review ([PR #295](https://github.com/olafkfreund/ravn-agents/pull/295)) | ChatOps approvals |
| [#255](https://github.com/olafkfreund/ravn-agents/issues/255) | Shipped | Hash-chained remediation and control audit records with JSONL and CSV export |
| [#256](https://github.com/olafkfreund/ravn-agents/issues/256) | Shipped | Expanded eval corpus, recorded results, and scheduled offline eval |
| [#257](https://github.com/olafkfreund/ravn-agents/issues/257) | Shipped | Scoped MCP over HTTP with search, template preview, and health tools |
| [#258](https://github.com/olafkfreund/ravn-agents/issues/258) | In review ([PR #297](https://github.com/olafkfreund/ravn-agents/pull/297)) | Portal remediation and outcome views, knowledge base, and per-host timeline |
| [#259](https://github.com/olafkfreund/ravn-agents/issues/259) | Shipped | Whole-product Helm chart, control-plane Grafana dashboard, and Prometheus alert rules |
| [#260](https://github.com/olafkfreund/ravn-agents/issues/260) | In review ([PR #296](https://github.com/olafkfreund/ravn-agents/pull/296)) | Richer template matchers and template/policy hot reload |

## Still open

- Delivery and Helm follow-ups: publish container images ([#269](https://github.com/olafkfreund/ravn-agents/issues/269)),
  validate Helm in CI ([#270](https://github.com/olafkfreund/ravn-agents/issues/270)), add optional Ingress and NetworkPolicy
  ([#271](https://github.com/olafkfreund/ravn-agents/issues/271)), expose Kubernetes agent metrics ([#272](https://github.com/olafkfreund/ravn-agents/issues/272)), re-read
  rotated TokenReview tokens ([#273](https://github.com/olafkfreund/ravn-agents/issues/273)), and mount template-signing
  keys ([#279](https://github.com/olafkfreund/ravn-agents/issues/279)).
- Chain and export the silence audit log ([#282](https://github.com/olafkfreund/ravn-agents/issues/282)) and fix the flaky
  stale-approval live test ([#294](https://github.com/olafkfreund/ravn-agents/issues/294)).
- Remediation follow-ups: cordon and uncordon ([#288](https://github.com/olafkfreund/ravn-agents/issues/288)), drain with
  disruption budgets ([#289](https://github.com/olafkfreund/ravn-agents/issues/289)), allow-listed disk and tmp cleanup
  ([#290](https://github.com/olafkfreund/ravn-agents/issues/290)), and automatic Kubernetes rollback plus safer scaling ([#291](https://github.com/olafkfreund/ravn-agents/issues/291)).
- Email ([#239](https://github.com/olafkfreund/ravn-agents/issues/239)) and Slack ([#240](https://github.com/olafkfreund/ravn-agents/issues/240)) notification sinks.
- In review: deterministic fault evidence ([#251](https://github.com/olafkfreund/ravn-agents/issues/251), [PR #287](https://github.com/olafkfreund/ravn-agents/pull/287)),
  ChatOps approvals ([#254](https://github.com/olafkfreund/ravn-agents/issues/254), [PR #295](https://github.com/olafkfreund/ravn-agents/pull/295)), portal remediation and
  timeline views ([#258](https://github.com/olafkfreund/ravn-agents/issues/258), [PR #297](https://github.com/olafkfreund/ravn-agents/pull/297)), and richer template matchers
  and hot reload ([#260](https://github.com/olafkfreund/ravn-agents/issues/260), [PR #296](https://github.com/olafkfreund/ravn-agents/pull/296)).
- Agent-to-server mTLS, the first `v*` release tag ([#243](https://github.com/olafkfreund/ravn-agents/issues/243)), the live
  cluster check for Kubernetes health detection ([#248](https://github.com/olafkfreund/ravn-agents/issues/248)), and the
  owner-run live model eval on p510 ([#256](https://github.com/olafkfreund/ravn-agents/issues/256)).
