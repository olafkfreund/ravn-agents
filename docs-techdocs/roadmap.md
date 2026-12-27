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
| Wave A | Operational hardening (#208, #210–#215) | Planned; #210, #211, #212, #213 and #214 done |
| M7 | Alert ingest, routing, incidents, silences | Planned; alert ingest done ([#232](https://github.com/olafkfreund/ravn-agents/issues/232)) |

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
  Approval via alert sinks (Slack/ntfy actionable buttons) remains future work.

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
the model ([#192](https://github.com/olafkfreund/ravn-agents/issues/192)) and bounded growth ([#193](https://github.com/olafkfreund/ravn-agents/issues/193)). Still open: one shared
bootstrap token and no mTLS; no NixOS option for the actuator's keyring file
(set it by hand, see the [key-rotation runbook](key-rotation-runbook.md));
OpenTelemetry export; recovery reporting for the failed-unit tap ([#205](https://github.com/olafkfreund/ravn-agents/issues/205));
outbox back-off ([#206](https://github.com/olafkfreund/ravn-agents/issues/206)).
See [Upgrading](upgrading.md).

## Wave A — operational hardening (planned)

From the 2026-12-25 gap research. #210, #211, #212 and #213 are done (see
[Upgrading](upgrading.md)) and #214 is done (see
[Backup and Restore](operations-backup.md)); none of the rest is implemented yet.

- [#208](https://github.com/olafkfreund/ravn-agents/issues/208) Expire pending remediation proposals and re-check the fault at approval time
- [#210](https://github.com/olafkfreund/ravn-agents/issues/210) No CORS headers from ravn-server by default; `RAVN_CORS_ORIGINS` is an exact allow-list (done)
- [#211](https://github.com/olafkfreund/ravn-agents/issues/211) Event retention: daily partitions, whole partitions older than `RAVN_EVENT_RETENTION_DAYS` are dropped (done)
- [#212](https://github.com/olafkfreund/ravn-agents/issues/212) Raise an 'agent went silent' event when heartbeats stop (done)
- [#213](https://github.com/olafkfreund/ravn-agents/issues/213) Secrets redacted from event text before inference; the two Settings cards nothing read are removed (done)
- [#214](https://github.com/olafkfreund/ravn-agents/issues/214) Documented, tested backup and restore for Postgres and signing keys
- [#215](https://github.com/olafkfreund/ravn-agents/issues/215) Refresh OIDC JWKS at runtime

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

**What.** Production polish.

**How.** Alertmanager / webhook ingest in: done in
[#232](https://github.com/olafkfreund/ravn-agents/issues/232), see
[Alert Ingest](alert-ingest.md). External alert sinks with routing rules by
severity, kind and host — webhook and ntfy sinks shipped (#231, `RAVN_NOTIFY_FILE`);
email (#239) and Slack (#240) remain, and routes are configured on the server, not in
the portal. Plus richer portal
dashboards, incident grouping, silences and maintenance windows (shipped, #233,
[docs](silences.md)), and ChatOps approvals (shipped for ntfy and webhook, #254).
Slack buttons follow the Slack sink (#240). Beyond this: more detection taps, more remediation templates, more models.

The model-eval harness (`ravn-eval`) is a separate track and now produces a
reproducible **scored comparison table** across several small models from a
committed **fixture corpus** (failed units, OOMKills, auth anomalies, drift, host faults) with
reference explanations, scoring faithfulness + actionability + latency/RAM — runnable
in the Nix sandbox with no model via recorded backends
([#157](https://github.com/olafkfreund/ravn-agents/issues/157)). Remaining: publishing
the results as a site page and capturing live (non-recorded) numbers.
