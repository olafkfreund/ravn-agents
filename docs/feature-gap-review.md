---
layout: page
title: Feature-gap review (2026-12)
permalink: /feature-gap-review/
---

A whole-codebase review of Ravn at `2c855c4`, compared against tools in the same
space. Three independent reviewers: Codex (`gpt-6.2-astra`, trust chain and
reliability), agy (`gemini-4-neon-high`, product gaps), Claude (`opus`, synthesis,
competitor research, spot-checks). Findings marked ✔ were re-verified in source
by a second reviewer; the rest are single-reviewer and need a check before work
starts. Each item becomes an issue and goes through intent → spec → plan.

> **Status, 2026-12-25.** The findings are the review as written at `2c855c4`.
> The `Status` column of the P0 table and the notes marked *(update)* give the
> state of `main` at `fbbc052`.

## Where Ravn stands

| | Ravn | Kubernaut | Robusta / HolmesGPT | k8sgpt | Keep | StackStorm / Rundeck | Kestra |
|---|---|---|---|---|---|---|---|
| Linux / NixOS hosts | ✅ native | via Ansible/AWX | ❌ | ❌ | alerts only | ✅ | via SSH/Ansible |
| Kubernetes | ✅ | ✅ | ✅ | ✅ | alerts only | packs | ✅ |
| LLM role | explains only | **selects** workflow | investigates (ReAct) | explains | enrichment | none | none |
| Signed commands + privsep actuator | ✅ unique | ❌ | ❌ | n/a | ❌ | ❌ | ❌ |
| Approval gates | policy + human | OPA/Rego + CRD | manual | n/a | — | RBAC | pause/resume |
| Verify after action | ✅ | ✅ 4-dim score | ❌ | n/a | ❌ | partial | health check |
| Alertmanager / webhook ingest | ❌ | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ |
| Alert sinks / ChatOps | ❌ | Slack | Slack | ❌ | ✅ many | ✅ ChatOps | Slack |
| Incidents / dedup / grouping | ❌ | ❌ | dedup via playbook | ❌ | ✅ | ❌ | Cases |
| Air-gapped, local model | ✅ | ✅ | partial | ✅ | ❌ | ✅ | ✅ |

**Keep:** the trust chain (no LLM in the decision path, signed envelopes, privsep,
hosts *and* clusters, air-gapped) is the differentiator. No competitor has all of it.

**Missing:** the plumbing operators expect before they adopt anything: alerts in
from Prometheus, notifications and approvals out to chat, incident grouping,
silences, and enough detection taps to catch the common outages. And the trust
chain had holes that undermined the main claim (P0 below; see its Status column).

## P0 — Trust-chain and correctness fixes (before any new feature)

| ID | Gap | Evidence | Size | Status |
|---|---|---|---|---|
| S1 ✔ | Auth is a no-op when unconfigured and the default bind is `0.0.0.0:8080`, so anyone on the network can approve remediations. Fail startup on a non-loopback bind without auth. | `ravn-server/src/config.rs:181`, `api.rs:649` | S | fixed ([#169](https://github.com/olafkfreund/ravn-agents/issues/169)) |
| S2 ✔ | A **viewer** can drain any agent's command queue: `GET /agents/{id}/commands` is a "safe" method and `take_for` removes the commands. Result POST ignores the path IDs. Agents need their own principal scoped to their own queue. | `api.rs:398-409`, `api.rs:641`, `command.rs:192` | M | fixed ([#169](https://github.com/olafkfreund/ravn-agents/issues/169)) |
| S3 ✔ | Approval enqueues the signed command **before** the guarded DB update and ignores its result. A double-approve issues two commands. The queue is in memory and lost on restart. Make approve + durable command one transaction, with leased delivery. Overlaps #163. | `api.rs:487`, `command.rs:175` | M | fixed ([#169](https://github.com/olafkfreund/ravn-agents/issues/169), [#163](https://github.com/olafkfreund/ravn-agents/issues/163)) |
| S4 ✔ | `GET /api/settings` returns Backstage/Confluence/Notion tokens to viewers; PUT writes them to plaintext JSON. Redact on read, store as secret refs. | `api.rs:743-767`, `api.rs:822` | S | partly — redacted on read ([#169](https://github.com/olafkfreund/ravn-agents/issues/169)); the tokens are still stored in `settings.json`, for `scripts/knowledge-mcp.py` ([#213](https://github.com/olafkfreund/ravn-agents/issues/213)) |
| S5 | Actuator does not check the recipient agent or keep its own at-most-once claim. The ledger lives in `ravnd` (no fsync) and the K8s ledger is in memory, so a valid unexpired envelope can replay. | `ravn-actuator/src/lib.rs:147,175`, `ravn-k8s/src/command_loop.rs:71` | M | fixed ([#180](https://github.com/olafkfreund/ravn-agents/issues/180)) |
| S6 | Key rotation breaks at the privilege boundary: the NixOS actuator gets one static key while `ravnd` refreshes its keyring. | `nixos/modules/agent.nix:609`, `actuator/lib.rs:445` | M | fixed ([#177](https://github.com/olafkfreund/ravn-agents/issues/177)); the actuator reloads a root-owned keyring file, set by hand on NixOS |
| S7 | Enrollment: one shared bootstrap token, a UUID the caller picks, and a new UUID on restart unless one is configured. HTTP ingest trusts the agent ID inside the event. No cert renewal or revocation. | `api.rs:338,561`, `agent/enrollment.rs:37` | M | partly — ingest bound to the sender and a stable id ([#178](https://github.com/olafkfreund/ravn-agents/issues/178)), per-agent token ([#169](https://github.com/olafkfreund/ravn-agents/issues/169)), lost-response recovery ([#181](https://github.com/olafkfreund/ravn-agents/issues/181)); open: one shared bootstrap token, certificates unused, no renewal or revocation |
| S8 | Policy can auto-approve `guarded` templates (only `dangerous` is barred), which contradicts the README. The kill switch is an env var and still allows manual dispatch, so flipping it means a restart. Make it a runtime API toggle that stops dispatch. | `policy.rs:72,91,165` | S | fixed ([#169](https://github.com/olafkfreund/ravn-agents/issues/169)) |
| S9 | The "append-only" audit can be overwritten: reject updates approved rows, repeated results replace earlier ones, and approver is stored as the role string `admin`, not the OIDC subject. | `db.rs:719,746`, `api.rs:470` | M | fixed ([#169](https://github.com/olafkfreund/ravn-agents/issues/169)) |
| S10 ✔ | K8s execution loop is not connected: the server enqueues for HTTP pull, but the executor subscribes over NATS. The Helm binary name and key env var don't match the shipped binary. | `remediation.rs:832`, `ravn-k8s/src/command_loop.rs:58`, `deploy/helm/ravn/templates/executor.yaml:76` | M | fixed ([#179](https://github.com/olafkfreund/ravn-agents/issues/179)) |
| R1 | Event loss hidden as success: ingest returns 202 after a failed insert, core NATS flush ≠ durable, and the agent connects before the SQLite buffer starts. | `ingest.rs:24,49`, `agent/transport.rs:93,143` | M | fixed for HTTP ([#190](https://github.com/olafkfreund/ravn-agents/issues/190)); `nats://` and `ws://` stay at-most-once, as `architecture.md` says |
| R2 | `/ready` returns 200 when dependencies fail; subscribers are not supervised; OTel is documented but not wired. | `api.rs:68`, `main.rs:315`, `docs/architecture.md:143` | S | fixed ([#191](https://github.com/olafkfreund/ravn-agents/issues/191)); OTel is still not wired and the docs now say so |
| R3 | Host inference is awaited before publishing, so a slow model delays the alert (contradicts the README). | `agent/main.rs:342` | S | fixed ([#192](https://github.com/olafkfreund/ravn-agents/issues/192)) |

## P1 — Production adoption (M7, widened)

| ID | Feature | Why / who has it | Evidence | Size |
|---|---|---|---|---|
| F1 | **Alertmanager + generic webhook ingest** → events that can trigger templates (label-opt-in, as Kestra does) | Kubernaut, Robusta, Keep, Kestra, StackStorm | `/ingest` takes only `ravn_core::Message`; closed `Source` enum `ravn-core/src/event.rs:39` | M |
| F2 | **Alert sinks with routing rules** (ntfy, webhook, Slack, email, PagerDuty) by severity/category/label | Keep, Grafana OnCall, Robusta | webhook + ntfy with routes (#231); email, Slack open | M |
| F3 | **ChatOps approve/reject** (Slack/ntfy action buttons, signed callback) | Kubernaut, StackStorm, Komodor | none | M |
| F4 | **Incidents**: group/dedup events into `open/ack/resolved` incidents, linking proposals and outcomes | Keep, Robusta, Grafana OnCall | events are flat rows, `db.rs:65` | L |
| F5 | **Silences + maintenance windows** (suppress alerts *and* auto-remediation per host/label/time) | Alertmanager, Keep, Komodor | `policy.rs:60` has none *(update: done, [#233](https://github.com/olafkfreund/ravn-agents/issues/233), [docs](silences.md))* | M |
| F6 | **Host taps for common outages**: disk/inode full, TLS cert expiry, NTP skew, DNS/endpoint probe, container runtime down, structured kernel OOM | Netdata, Robusta | 5 taps only, `detection/mod.rs` | L (split per tap, each S) |
| F7 | **Server-side event search + pagination** (time range, host, source, severity, label, text), plus a bound on `/api/remediations` *(update: `/api/remediations` is bounded, [#193](https://github.com/olafkfreund/ravn-agents/issues/193))* | Komodor, Keep, Netdata | `api.rs:83`, `db.rs:157,774` | M |
| F8 | **Event retention / pruning** policy *(update: planned, [#211](https://github.com/olafkfreund/ravn-agents/issues/211))* | all | no prune path in `ravn-server` | S |

## P2 — Differentiators

| ID | Feature | Why | Evidence | Size |
|---|---|---|---|---|
| D1 | More typed capabilities: `reload_unit`, journal/nix-store GC, `cordon`/`drain`/`scale`/`rollout_undo`, IP block for auth anomalies | Robusta, Kubernaut | 7 capabilities, `ravn-core/src/remediation.rs:49` | L (each S–M) |
| D2 | Template **dry-run / test CLI** against fixture events, regex/threshold matchers, hot-reload, `/api/templates` | StackStorm, Rundeck, Kestra | exact-string match `remediation.rs:238`; loaded once at startup | M |
| D3 | Policy scoped by template ID, labels, namespace (not only host glob + tier); consider OPA/Rego like Kubernaut | Kubernaut | `policy.rs:60` | M |
| D4 | **Effectiveness score** after verify (alert cleared, no recurrence in N min) fed into the knowledge base | Kubernaut | verify is pass/fail | M |
| D5 | Unified per-host/workload **timeline**: changes + events + remediations | Komodor | split across drawers; topology `edges={[]}` | M |
| D6 | Cross-host correlation in explanations (LLM still explains, never decides) | HolmesGPT, Komodor | per-event / per-host digest only | L |
| D7 | MCP: filtered search, templates + dry-run, KB gaps, health, reject reason, HTTP transport | HolmesGPT | 7 stdio tools, `ravn-mcp/src/tools.rs:24` | S |
| D8 | Scoped RBAC (per env/namespace) + audit export (CSV/JSON/syslog-SIEM) | Rundeck, Kestra | global Admin/Viewer only, `auth.rs:22` | M |

## P3 — Ecosystem

| ID | Feature | Size |
|---|---|---|
| E1 | GitOps PR remediation (flake / Argo / Flux), so a fix survives reconcile | L |
| E2 | Ticketing (GitHub Issues, Jira, ServiceNow) from incidents and KB gaps | M |
| E3 | SMART, CVE/package posture, apt/dnf update tap for non-NixOS hosts | M |
| E4 | OTLP export of the detect → approve → execute trace | S |
| E5 | Multi-tenancy; wire or remove stubbed Settings connectors (Backstage/Confluence/Notion, missing `scripts/ravn_mcp_server.py`) *(update: the stale MCP snippet is gone, [#194](https://github.com/olafkfreund/ravn-agents/issues/194); [#213](https://github.com/olafkfreund/ravn-agents/issues/213) removed the two cards nothing read; the Backstage, Confluence and Notion fields are read by `scripts/knowledge-mcp.py`)* | M |
| E6 | HA control plane: shared breaker state and atomic fault claims across replicas; tested backup/restore of Postgres + signing keys *(update: backup and restore is [#214](https://github.com/olafkfreund/ravn-agents/issues/214))* | L |

## Suggested order

```mermaid
flowchart LR
  A[P0 S1–S4, S8<br/>small security fixes] --> B[P0 S3/S5/S9<br/>durable command + audit]
  B --> C[S10 K8s loop<br/>+ k3d E2E]
  B --> D[F1 Alertmanager in<br/>F2 sinks out]
  D --> E[F3 ChatOps approvals]
  D --> F[F4 incidents<br/>F5 silences]
  C --> G[F6 host taps]
  F --> H[P2 differentiators]
```

## Sources

- [Kubernaut market comparison](https://jordigilh.github.io/kubernaut-docs/v1.1/getting-started/market-comparison)
- [CNCF: auto-diagnosing K8s alerts with HolmesGPT](https://www.cncf.io/blog/2026/04/21/auto-diagnosing-kubernetes-alerts-with-holmesgpt-and-cncf-tools/)
- [Kestra: self-healing infrastructure](https://kestra.io/resources/infrastructure/self-healing-infrastructure)
- [Keep README](https://github.com/keephq/keep)
- [HolmesGPT vs K8sGPT (2026)](https://arvoai.ca/blog/holmesgpt-vs-k8sgpt)
- [Komodor self-healing](https://komodor.com/blog/autonomous-self-healing-capabilities-for-cloud-native-infrastructure-and-operations/)
- [StackStorm vs Rundeck](https://stackshare.io/stackups/stackstorm-vs-rundeck)
