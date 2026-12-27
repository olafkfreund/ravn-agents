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

> **Status, 2026-12-27.** The comparison and findings reflect the review
> at `2c855c4`. The status columns and follow-up notes reflect the work
> merged since the review.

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
| R2 | `/ready` returns 200 when dependencies fail; subscribers are not supervised; OTel is documented but not wired. | `api.rs:68`, `main.rs:315`, `docs/architecture.md:143` | S | fixed ([#191](https://github.com/olafkfreund/ravn-agents/issues/191)); OTLP export remains open (E4 below) |
| R3 | Host inference is awaited before publishing, so a slow model delays the alert (contradicts the README). | `agent/main.rs:342` | S | fixed ([#192](https://github.com/olafkfreund/ravn-agents/issues/192)) |

## P1 — Production adoption (M7, widened)

| ID | Feature | Why / who has it | Evidence | Size | Status |
|---|---|---|---|---|---|
| F1 | **Alertmanager + generic webhook ingest** → events that can trigger templates (label-opt-in, as Kestra does) | Kubernaut, Robusta, Keep, Kestra, StackStorm | `/ingest` takes only `ravn_core::Message`; closed `Source` enum `ravn-core/src/event.rs:39` | M | Done ([#232](https://github.com/olafkfreund/ravn-agents/issues/232)). See [Alert Ingest](alert-ingest.md). |
| F2 | **Alert sinks with routing rules** (ntfy, webhook, Slack, email, PagerDuty) by severity/category/label | Keep, Grafana OnCall, Robusta | Notification routing was absent at the review baseline | M | Done for webhook and ntfy routing ([#231](https://github.com/olafkfreund/ravn-agents/issues/231)). Email ([#239](https://github.com/olafkfreund/ravn-agents/issues/239)), Slack ([#240](https://github.com/olafkfreund/ravn-agents/issues/240)), and PagerDuty remain open. |
| F3 | **ChatOps approve/reject** (Slack/ntfy action buttons, signed callback) | Kubernaut, StackStorm, Komodor | none | M | Done ([#254](https://github.com/olafkfreund/ravn-agents/issues/254), [PR #295](https://github.com/olafkfreund/ravn-agents/pull/295)). |
| F4 | **Incidents**: group/dedup events into `open/ack/resolved` incidents, linking proposals and outcomes | Keep, Robusta, Grafana OnCall | events are flat rows, `db.rs:65` | L | Done for same-host, same-fault grouping, notification deduplication, and linked remediations ([#252](https://github.com/olafkfreund/ravn-agents/issues/252)). See [Incidents](incidents.md). |
| F5 | **Silences + maintenance windows** (suppress alerts *and* auto-remediation per host/label/time) | Alertmanager, Keep, Komodor | `policy.rs:60` had no silences | M | Done ([#233](https://github.com/olafkfreund/ravn-agents/issues/233)). Matching silences hold automatic actions for approval. See [Silences](silences.md). |
| F6 | **Host taps for common outages**: disk/inode full, TLS cert expiry, NTP skew, DNS/endpoint probe, container runtime down, structured kernel OOM | Netdata, Robusta | 5 taps only, `detection/mod.rs` | L (split per tap, each S) | Done for disk/inode, TLS expiry, clock sync, DNS/TCP probes, and structured kernel OOM ([#249](https://github.com/olafkfreund/ravn-agents/issues/249)). Silent agents are detected from heartbeats ([#212](https://github.com/olafkfreund/ravn-agents/issues/212)). Container runtime detection remains open. |
| F7 | **Server-side event search + pagination** (time range, host, source, severity, label, text), plus a bound on `/api/remediations` | Komodor, Keep, Netdata | `api.rs:83`, `db.rs:157,774` | M | Done for server-side event search and pagination ([#236](https://github.com/olafkfreund/ravn-agents/issues/236)). Remediation listing is bounded ([#193](https://github.com/olafkfreund/ravn-agents/issues/193)). Label filtering remains open. |
| F8 | **Event retention / pruning** policy | all | no prune path in `ravn-server` | S | Done. Old event partitions are pruned by retention age ([#211](https://github.com/olafkfreund/ravn-agents/issues/211)). |

## P2 — Differentiators

| ID | Feature | Why | Evidence | Size | Status |
|---|---|---|---|---|---|
| D1 | More typed capabilities: `reload_unit`, journal/nix-store GC, `cordon`/`drain`/`scale`/`rollout_undo`, IP block for auth anomalies | Robusta, Kubernaut | 7 capabilities, `ravn-core/src/remediation.rs:49` | L (each S–M) | Done for unit reload, journal vacuum, Kubernetes rollout undo, and bounded scale-up ([#247](https://github.com/olafkfreund/ravn-agents/issues/247)). See [Still open](#still-open) for remaining action work. |
| D2 | Template **dry-run / test CLI** against fixture events, regex/threshold matchers, hot-reload, `/api/templates` | StackStorm, Rundeck, Kestra | exact-string match `remediation.rs:238`; loaded once at startup | M | Done for the fixture test CLI and approval preview ([#235](https://github.com/olafkfreund/ravn-agents/issues/235)). Richer matchers and hot reload are done ([#260](https://github.com/olafkfreund/ravn-agents/issues/260), [PR #296](https://github.com/olafkfreund/ravn-agents/pull/296)). A template inventory API remains open. |
| D3 | Policy scoped by template ID, labels, namespace (not only host glob + tier); consider OPA/Rego like Kubernaut | Kubernaut | `policy.rs:60` | M | Done for template, label, and namespace scopes ([#230](https://github.com/olafkfreund/ravn-agents/issues/230)). |
| D4 | **Effectiveness score** after verify (alert cleared, no recurrence in N min) fed into the knowledge base | Kubernaut | verify is pass/fail | M | Done. A soak window tracks recurrence and reports effectiveness after verification ([#234](https://github.com/olafkfreund/ravn-agents/issues/234)). |
| D5 | Unified per-host/workload **timeline**: changes + events + remediations | Komodor | split across drawers; topology `edges={[]}` | M | Done ([#258](https://github.com/olafkfreund/ravn-agents/issues/258), [PR #297](https://github.com/olafkfreund/ravn-agents/pull/297)). |
| D6 | Cross-host correlation in explanations (LLM still explains, never decides) | HolmesGPT, Komodor | per-event / per-host digest only | L | Done for recent same-host changes in explanations and fault triage ([#253](https://github.com/olafkfreund/ravn-agents/issues/253)). Cross-host correlation remains open. |
| D7 | MCP: filtered search, templates + dry-run, KB gaps, health, reject reason, HTTP transport | HolmesGPT | 7 stdio tools, `ravn-mcp/src/tools.rs:24` | S | Done for scoped HTTP transport, search, health, and template preview ([#257](https://github.com/olafkfreund/ravn-agents/issues/257), [#235](https://github.com/olafkfreund/ravn-agents/issues/235)). Remaining tool gaps include KB gaps and reject reasons. |
| D8 | Scoped RBAC (per env/namespace) + audit export (CSV/JSON/syslog-SIEM) | Rundeck, Kestra | global Admin/Viewer only, `auth.rs:22` | M | Done for the OIDC operator role and two-person approval ([#245](https://github.com/olafkfreund/ravn-agents/issues/245)), and for JSONL/CSV export of remediation and control audit records ([#255](https://github.com/olafkfreund/ravn-agents/issues/255)). Per-environment/namespace RBAC and syslog export remain open. |

## P3 — Ecosystem

| ID | Feature | Size | Status |
|---|---|---|---|
| E1 | GitOps PR remediation (flake / Argo / Flux), so a fix survives reconcile | L | Open. |
| E2 | Ticketing (GitHub Issues, Jira, ServiceNow) from incidents and KB gaps | M | Open. |
| E3 | SMART, CVE/package posture, apt/dnf update tap for non-NixOS hosts | M | Done for apt/dnf security update and reboot reporting ([#250](https://github.com/olafkfreund/ravn-agents/issues/250)). SMART and broader CVE/package posture remain open. |
| E4 | OTLP export of the detect → approve → execute trace | S | Open. Audit export in [#255](https://github.com/olafkfreund/ravn-agents/issues/255) shipped as JSONL and CSV. |
| E5 | Multi-tenancy; wire or remove stubbed Settings connectors (Backstage/Confluence/Notion, missing `scripts/ravn_mcp_server.py`) | M | Done for removing the stale MCP snippet ([#194](https://github.com/olafkfreund/ravn-agents/issues/194)) and unused Settings cards ([#213](https://github.com/olafkfreund/ravn-agents/issues/213)). The remaining connectors are read by `scripts/knowledge-mcp.py`. Multi-tenancy remains open. |
| E6 | HA control plane: shared breaker state and atomic fault claims across replicas; tested backup/restore of Postgres + signing keys | L | Done for tested backup/restore ([#214](https://github.com/olafkfreund/ravn-agents/issues/214)), shared breaker state, and atomic auto-approval limits across replicas ([#229](https://github.com/olafkfreund/ravn-agents/issues/229)). Broader control-plane HA remains open. |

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

## Other gaps from the December 25 waves

- **Done:** Failed-unit recovery ([#205](https://github.com/olafkfreund/ravn-agents/issues/205)), outbox backoff ([#206](https://github.com/olafkfreund/ravn-agents/issues/206)),
  the server syscall filter ([#207](https://github.com/olafkfreund/ravn-agents/issues/207)), proposal expiry and re-checks
  ([#208](https://github.com/olafkfreund/ravn-agents/issues/208)), CORS allow-list ([#210](https://github.com/olafkfreund/ravn-agents/issues/210)), and runtime JWKS refresh ([#215](https://github.com/olafkfreund/ravn-agents/issues/215)).
- **Done:** Event text is redacted before inference ([#213](https://github.com/olafkfreund/ravn-agents/issues/213)).
- **Done:** Workspace formatting and its CI check ([#237](https://github.com/olafkfreund/ravn-agents/issues/237)).
- **Done:** Release workflow for the SBOM, signatures, provenance, and offline
  bundle ([#243](https://github.com/olafkfreund/ravn-agents/issues/243), [PR #262](https://github.com/olafkfreund/ravn-agents/pull/262)). The first release tag remains open.
- **Done:** Opt-in signature verification for templates and policy ([#244](https://github.com/olafkfreund/ravn-agents/issues/244)),
  and shared NATS ingest rejects enrolled IDs by default ([#246](https://github.com/olafkfreund/ravn-agents/issues/246)).
- **Done:** Kubernetes workload health checks ([#248](https://github.com/olafkfreund/ravn-agents/issues/248), [PR #276](https://github.com/olafkfreund/ravn-agents/pull/276)).
  The live cluster check remains open.
- **Done:** Expanded eval fixtures, recorded results, and an offline eval
  schedule ([#256](https://github.com/olafkfreund/ravn-agents/issues/256)). The live p510 run remains open.
- **Done:** Whole-product Helm chart, control-plane dashboard, and alert
  rules ([#259](https://github.com/olafkfreund/ravn-agents/issues/259)). Chart and metrics follow-ups remain open.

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
- Shipped last (2026-12-27): deterministic fault evidence ([#251](https://github.com/olafkfreund/ravn-agents/issues/251), [PR #287](https://github.com/olafkfreund/ravn-agents/pull/287)),
  ChatOps approvals ([#254](https://github.com/olafkfreund/ravn-agents/issues/254), [PR #295](https://github.com/olafkfreund/ravn-agents/pull/295)), portal remediation and
  timeline views ([#258](https://github.com/olafkfreund/ravn-agents/issues/258), [PR #297](https://github.com/olafkfreund/ravn-agents/pull/297)), and richer template matchers
  and hot reload ([#260](https://github.com/olafkfreund/ravn-agents/issues/260), [PR #296](https://github.com/olafkfreund/ravn-agents/pull/296)).
- Agent-to-server mTLS, the first `v*` release tag ([#243](https://github.com/olafkfreund/ravn-agents/issues/243)), the live
  cluster check for Kubernetes health detection ([#248](https://github.com/olafkfreund/ravn-agents/issues/248)), and the
  owner-run live model eval on p510 ([#256](https://github.com/olafkfreund/ravn-agents/issues/256)).

## Sources

- [Kubernaut market comparison](https://jordigilh.github.io/kubernaut-docs/v1.1/getting-started/market-comparison)
- [CNCF: auto-diagnosing K8s alerts with HolmesGPT](https://www.cncf.io/blog/2026/04/21/auto-diagnosing-kubernetes-alerts-with-holmesgpt-and-cncf-tools/)
- [Kestra: self-healing infrastructure](https://kestra.io/resources/infrastructure/self-healing-infrastructure)
- [Keep README](https://github.com/keephq/keep)
- [HolmesGPT vs K8sGPT (2026)](https://arvoai.ca/blog/holmesgpt-vs-k8sgpt)
- [Komodor self-healing](https://komodor.com/blog/autonomous-self-healing-capabilities-for-cloud-native-infrastructure-and-operations/)
- [StackStorm vs Rundeck](https://stackshare.io/stackups/stackstorm-vs-rundeck)
