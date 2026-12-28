---
status: approved
issue: 271
author: olafkfreund
spec: spec/2026-12-28-271-helm-ingress-netpol.md
tiers:
  1: "heavy — TLS termination and public API routing change the exposure boundary"
  2: "heavy — NetworkPolicy is a security boundary and a wrong policy cuts required traffic"
  3: "standard — structured render assertions cover feature combinations, peer selectors and ports"
  4: "heavy — a live cluster is required to prove policy enforcement and detect traffic loss"
  5: "light — install guide and generated copy, checked by rendering the documented example"
coders:
  1: codex # independent Ingress template and values section with its own render check
  2: codex # policy template has its own render check once step 1 supplies ingress values
reviewers:
  - agy (plan) # review public routes and the peer/port matrix
  - agy (diff) # verify the resulting manifests and live acceptance evidence
files:
  - intent/2026-12-28-271-helm-ingress-netpol.md
  - spec/2026-12-28-271-helm-ingress-netpol.md
  - plan/2026-12-28-271-helm-ingress-netpol.md
  - deploy/helm/ravn/Chart.yaml
  - deploy/helm/ravn/values.yaml
  - deploy/helm/ravn/templates/ingress.yaml
  - deploy/helm/ravn/templates/networkpolicy.yaml
  - deploy/helm/ravn/templates/_helpers.tpl
  - scripts/test-helm-networking.sh
  - scripts/e2e-k8s.sh
  - .github/workflows/*.yml # only extend #270's chart validation if present
  - deploy/README.md
  - docs/kubernetes-install.md
  - docs-techdocs/kubernetes-install.md
dependencies: []
---

# Plan: TLS Ingress and release-scoped NetworkPolicies (#271)

Carries forward the [approved spec](../spec/2026-12-28-271-helm-ingress-netpol.md). At base `03179ae` there are two ClusterIP Services on TCP 8080, an optional loopback NATS sidecar, and zero chart-managed network boundaries. The chart already puts chart name, instance and component on its workload pods. The raw agent manifests and the current k3d harness use different labels.

## Done when

| Outcome | Proven by | When |
|---|---|---|
| O1 Existing releases keep their network behavior and both switches are independent | Default, whole-product and single-switch Helm render assertions | pre-merge |
| O2 Browser paths work on the configured TLS host | Exact class, hosts, Secret and backends in YAML plus verified HTTPS, protected API and WebSocket checks | pre-merge |
| O3 Release pods exchange required traffic and unrelated pods cannot reach the server | Bidirectional policy assertions, Ready workloads, real ingest and positive/negative pod probes on enforcing k3d | pre-merge |
| O4 Operators can scope each infrastructure peer and optional integration | Rendered selector and port matrix with custom cross-namespace peers, external endpoints, optional omissions and invalid inputs | pre-merge |
| O5 Maintainers can repeat checks and operators can install and roll back | Render script, k3d result, kubeconform where #270 exists, and verified install guide with synchronized copy | pre-merge |

## Steps

1. Add the opt-in Ingress in `deploy/helm/ravn/templates/ingress.yaml` and its own `ingress` section in `values.yaml`. Bump `Chart.yaml` from 0.3.0 to 0.4.0. Default `enabled` to false, `ingressClassName` and `tls.secretName` to empty strings and `hosts` to an empty list. When enabled, require the portal, explicit class, concrete hostnames and an existing Secret name. Emit one v1 Ingress in the release namespace, using the same hosts for rules and TLS. Route Prefix `/` to `ravn-portal:http`. Route Prefix `/api` to `ravn-server:http` only with the local server and default `portal.upstream=http://ravn-server:8080`. Otherwise send it to the portal proxy. Preserve the request paths. The portal still proxies `/auth/config`, `/openapi.json` and `/ws/`. → verify by rendering the full stack with two hosts, class `traefik` and Secret `portal-tls`; inspect both backends and TLS hosts, repeat with an external upstream, then omit each required input and expect Helm to fail.
   Pre-change red: `set -o pipefail; helm template check deploy/helm/ravn --set 'portal.enabled=true,portal.upstream=http://external:8080,ingress.enabled=true,ingress.ingressClassName=traefik,ingress.hosts[0]=portal.example.test,ingress.tls.secretName=portal-tls' | awk '/^kind: Ingress$/ {n++} END {print n+0; exit (n != 1)}'` must report 0 and fail before step 1.
   Deps: none
   Traps: Use the Service port name `http`. No server catch-all, rewrite annotation, generated certificate, change to CORS, or public routing for metrics, health, ingest or enrollment. Protect WebSocket query tokens at the controller log too.
   Skills: none

2. Add `networkPolicy.enabled: false` and peer values in a separate `values.yaml` section. Implement release and component policies in `templates/networkpolicy.yaml`, reusing selectors in `_helpers.tpl`. Use the table below as the rule list. The release deny selects `ravn.selectorLabels` and sets both policy types with empty rule lists. Internal peers use `ravn.componentSelectorLabels`. Add both ingress and egress for an allowed pair of isolated chart pods. Select enabled workloads only for exceptions. → verify by rendering policy-only and full-stack variants, comparing each rule to this table, and checking a namespace neighbour and a different release do not match the deny or internal peers.

   | Source | Destination and condition | Port |
   |---|---|---|
   | Ingress controller peers | Enabled portal, plus server when the chart's Ingress routes API directly | TCP 8080 |
   | Portal | Local upstream server, or explicit external upstream | TCP 8080 or configured |
   | Controller and node agent | In-release server ingest, or configured external ingest/broker according to transport | TCP 8080, HTTPS usually 443, NATS usually 4222 |
   | Executor | In-release server for enroll/poll/result only under the URL condition below, or external control plane via `executorExtraEgress` | TCP 8080 or configured |
   | Extra agent peers and selected Prometheus pods | Enabled server for agent API or scrape | TCP 8080 |
   | Each enabled Kubernetes agent and executor, also server when `ravn.inClusterIngest` is true | Kubernetes API for watches/actions/TokenReview | Service TCP 443 and/or actual endpoint such as TCP 6443 |
   | Server | Operator's Postgres, plus external NATS only when used | TCP 5432, TCP 4222 or actual port |
   | All chart pods | Configured resolver | UDP and TCP 53 |
   | Server | Remote OIDC/ingest JWKS, HTTPS notifications, SMTP and other configured upstreams | Typically TCP 443, 587 or 465, or explicit port |

   For fixed ports take lists of peers in `ingressControllerPeers`, `prometheusPeers`, `extraAgentPeers`, and `dnsPeers` under `networkPolicy`. Only DNS gets a shipped peer (namespace `kube-system` and pod label `k8s-app=kube-dns` together). Require controller peers when both switches are on. Support a user-managed Ingress reaching the portal when the chart's Ingress is off. For variable destinations take native `to` + `ports` rules in `kubeApiEgress`, `postgresEgress`, and component-specific `serverExtraEgress`, `controllerExtraEgress`, `nodeAgentExtraEgress`, `executorExtraEgress`, `portalExtraEgress`, all initially empty. Require the Kubernetes API list for every API consumer and the DB list for a policy-isolated server. Omit optional empty lists. Reject empty/unrestricted peers, unbounded CIDRs and rules lacking explicit destinations, protocols/ports as applicable, or a numeric port. A narrower pod or namespace selector in the same peer can bound an otherwise empty selector. Cross-namespace examples must match both namespace and pod. Emit only the specific enabled internal flows, and keep optional external destinations with their named consumers.

   With NetworkPolicy on, emit executor egress to the server and matching server ingress from the executor on TCP 8080 only when both workloads are enabled and `executor.controlPlaneUrl` equals `http://ravn-server:8080` or `http://ravn-server.<release-namespace>.svc:8080` (substitute `.Release.Namespace`). Other URLs require explicit `executorExtraEgress`; document the two supported internal forms in step 5. When `networkPolicy.enabled=true`, `server.enabled=true` and `nats.enabled=false`, fail the render unless `networkPolicy.serverExtraEgress` is non-empty. Operators must include the external broker peer and port in this list.

   Pre-change red: `set -o pipefail; helm template check deploy/helm/ravn --set 'networkPolicy.enabled=true,controller.enabled=false,nodeAgent.enabled=false,portal.enabled=true,portal.upstream=http://external:8080' | awk '/^kind: NetworkPolicy$/ {n++} END {print n+0; exit (n == 0)}'` must report 0 and fail before step 2.
   Deps: 1
   Traps: NATS in the server pod binds 127.0.0.1:4222. Give it no inbound exception. The chart sets HTTP ingest by default. Permit only configured NATS publishers to reach the external broker. The executor uses HTTP. Postgres never initiates a connection to the server. The API server may have a host endpoint, independent of pod labels. Preserve RBAC and Secret handling. A scraper admitted to TCP 8080 can reach other paths on that port.
   Skills: none

3. Add repeatable structured assertions in `scripts/test-helm-networking.sh` using `helm template` and a YAML reader. Check default, both switches off on a full stack, Ingress only, policy only (including agents-only), both on, external upstream/NATS, executor enabled, and alternate release/namespace. Use the full-stack fixture values `server.enabled=true,server.database.existingSecret=db,server.auth.existingSecret=auth,portal.enabled=true`. Supply scoped API/DB rules for policy cases. Cover two hosts and malformed Ingress inputs, the exact backends, and every rule in step 2. Check the ordinary HTTP/sidecar case has zero broker permissions. Override DNS, add a second controller/agent peer, a cross-namespace scraper, distinct JWKS, webhook and SMTP destinations, and a nonstandard DB port. Assert port and peer in the same rule, ANDed pod/namespace selectors in one peer, both directions for chart-to-chart links, and absence of all-peer or all-port grants. Render with every component disabled in turn to catch dangling exceptions. → verify by running `helm lint deploy/helm/ravn` and `bash scripts/test-helm-networking.sh`; compare default and disabled whole-product renders with the base revision after removing only the chart-version label.
   With both executor and server enabled and a valid `clusterAgentId`, render each supported internal URL and require both TCP 8080 rules. Switch only the URL and its scoped `executorExtraEgress` to an external HTTPS endpoint. Require both internal rules to be absent and only the executor to receive that endpoint/port grant.

   From otherwise valid fixtures, change one input per render and require Helm to fail for each:
   - An empty peer `{}`, an unrestricted `podSelector: {}` or `namespaceSelector: {}` alone, or both empty in the same peer.
   - An `ipBlock.cidr` of `0.0.0.0/0` or `::/0`.
   - An egress rule with missing or empty `to` or `ports`, or a port entry with missing protocol, missing port or a named port instead of a number.
   - Empty `kubeApiEgress` with an API consumer, empty `postgresEgress` with an isolated server, or empty `ingressControllerPeers` with both switches on.
   - Empty `serverExtraEgress` with policy and server enabled, sidecar disabled and a valid `nats.url`. Restore the scoped broker rule and require the render to pass with the broker peer and port in the same server egress rule.

   Deps: 1, 2
   Traps: Record each heavy step's actual red output before implementing it. If #270's Helm/kubeconform job is present on the implementation base, add the enabled fixture to its existing strict validation and run its command. It is absent here. Do not create a parallel schema job or treat schema acceptance as enforcement.
   Skills: none

4. Extend `scripts/e2e-k8s.sh` with a chart acceptance phase using its disposable k3d cluster and a separate namespace/release. Reuse the already built server and agent images, build/import the portal image, and provision a labelled test Postgres and throwaway DB/auth/TLS Secrets. Use distinct release-scoped RBAC names. Read the test API Service IP and endpoint address/port and actual CoreDNS/Traefik pod labels. Configure only those peers and the test DB. Start with the chart installed and both switches off to prove a probe pod can reach the server, then enable both with the test hostname, scoped scraper and TLS Secret. → verify by running `bash scripts/e2e-k8s.sh` and recording the following results from the chart namespace.

   - Verify TLS hostname and trust using a test CA and SNI against the **controller** (forward its HTTPS Service port if needed). Require portal HTML, JSON from `/auth/config` and `/openapi.json`, 401 then 200 from `/api/events` without/with a test token, and 101 on an authenticated `/ws/events` upgrade. Avoid printing the token or handshake URI.
   - Wait for portal/server readiness, then generate a uniquely named workload event after policy enablement and find it in the chart server's API. This exercises the Kubernetes watch, agent HTTP publish, server TokenReview and database path on fresh traffic. Check `/metrics` returns metric text from the selected scraper. Check portal-to-server TCP 8080 from the portal network namespace, e.g. by requesting its proxied `/auth/config`.
   - From the original unrelated pod, open a **new** connection to the same healthy server IP:8080. Require connection failure after policy convergence, including a same-namespace probe. Any HTTP status (even 401) is a failed denial check. For egress, use an independently reachable test listener on an unlisted destination/port and require a fresh connection from a chart-selected test pod to fail. Bound retries and pair each negative with a contemporaneous positive control. Never use port-forward to a target pod as evidence of NetworkPolicy enforcement.

   Pre-change red: `rg -n 'helm (install|upgrade) .*deploy/helm/ravn' scripts/e2e-k8s.sh` must exit 1 before step 4 because the harness never installs the chart. The completed phase must pass the live checks above.
   Deps: 1, 2, 3
   Traps: The existing e2e deploys raw manifests and routes its controller through Compose NATS. Keep those assertions intact. k3s's embedded kube-router network policy controller and Traefik are on in the current cluster creation command. If enforcement is disabled, accepted objects alone cannot pass this check. Use the cluster's temporary credentials and cleanup path. [K3s networking services](https://docs.k3s.io/networking/networking-services/)
   Skills: none

5. Update `deploy/README.md`, `docs/kubernetes-install.md` and the stale portal comment in `values.yaml`. Give one minimal TLS + policy example with both selectors on each cross-namespace peer, API endpoint and DNS discovery, DB and optional broker, remote JWKS/notification and scraper examples. Explain agent-only external endpoints, operator-owned policy on isolated peers, controller TLS/logging requirements, layered policies, node traffic and limitations of CNIs that ignore NetworkPolicy. Regenerate `docs-techdocs/kubernetes-install.md`. → verify by rendering the documented values, running `scripts/techdocs-sync.sh` twice and checking the second run produces no additional changes.
   Deps: 1, 2
   Traps: Use placeholders for existing Secret names and endpoint addresses, keep credentials out of values. Plain HTTP remains inside the release. Removing a policy can widen access. Do not edit the raw manifests or GitOps examples.
   Skills: none

## Post-merge

No cluster rollout is required to close the chart change. Operators can opt in per release after mapping their own traffic.

## Tests

Run steps 3 and 4 on the implementation. Preserve actual render failures, passing assertions and live connection results under Evidence. The existing raw-manifest e2e alone cannot close O3.

## Rollback

To withdraw public access, turn off `ingress.enabled` and upgrade the release. To recover a blocked dependency, correct its peer/port and upgrade. If urgent, restore the last working Helm revision or explicitly disable `networkPolicy.enabled`, accounting for the wider access when its rules are removed. Check server readiness, ingest and authenticated portal access after recovery. The TLS Secret and database remain operator-owned.

## Deviations

Step 1: #279 already set Chart.yaml to the approved target version 0.4.0. Kept that version and its templateKeysConfigMap support.

Step 3: #270 exists on the implementation base. Extended its existing workflow with the enabled networking fixture and pinned strict schema, keeping scripts/helm-ci.sh intact.

Step 4: Per handoff, runtime verification is reserved for the manager. Run `bash scripts/e2e-k8s.sh` in this worktree and record the results for O2, O3 and O5.

## Evidence

Baseline at `03179ae`: default render 9 objects, whole-product render 16, each with zero Ingress and zero NetworkPolicies. The combined implementation base is 3052f3a.

- 1 red: `set -o pipefail; helm template check deploy/helm/ravn --set 'portal.enabled=true,portal.upstream=http://external:8080,ingress.enabled=true,ingress.ingressClassName=traefik,ingress.hosts[0]=portal.example.test,ingress.tls.secretName=portal-tls' | awk '/^kind: Ingress$/ {n++} END {print n+0; exit (n != 1)}'` → 0 (exit 1)

- 1: `helm template check deploy/helm/ravn --show-only templates/ingress.yaml --set 'server.enabled=true,server.database.existingSecret=db,server.auth.existingSecret=auth,portal.enabled=true,ingress.enabled=true,ingress.ingressClassName=traefik,ingress.hosts[0]=portal.example.test,ingress.hosts[1]=alternate.test,ingress.tls.secretName=portal-tls'` → both hosts use portal-tls, /api uses ravn-server:http and / uses ravn-portal:http. The external upstream used the portal for both. Missing portal, class, secret or concrete host each failed.
- 2 red: `set -o pipefail; helm template check deploy/helm/ravn --set 'networkPolicy.enabled=true,controller.enabled=false,nodeAgent.enabled=false,portal.enabled=true,portal.upstream=http://external:8080' | awk '/^kind: NetworkPolicy$/ {n++} END {print n+0; exit (n == 0)}'` → 0 (exit 1)

- 2: `helm template check deploy/helm/ravn --set 'networkPolicy.enabled=true,controller.enabled=false,nodeAgent.enabled=false,portal.enabled=true,portal.upstream=http://external:8080' --show-only templates/networkpolicy.yaml` → release deny and scoped DNS only. The full-stack render added component-specific rules for API, Postgres and both ends of the HTTP flows.

- 3: `bash scripts/test-helm-networking.sh` → PASS Helm networking routes, policy matrix and rejected values.
- 3: `helm lint deploy/helm/ravn` → 1 chart linted, 0 failed.
- 3: `bash scripts/test-helm-template-keys.sh` → all four #279 server/template/key cases passed.
- 3: `scripts/helm-ci.sh` → strict kubeconform validated 9 default and 25 full resources with zero skips. promtool passed all 12 rules.
- 3: `kubeconform -strict -summary -kubernetes-version 1.34.0 -schema-location 'https://raw.githubusercontent.com/yannh/kubernetes-json-schema/9e592d889a893482d023f542e28d6e24e3d7303f/{{.NormalizedKubernetesVersion}}-standalone{{.StrictSuffix}}/{{.ResourceKind}}{{.KindSuffix}}.json' "$fixture"` → 29 enabled objects valid, 0 invalid, errors or skipped.
- O1: `bash scripts/test-helm-networking.sh` → defaults, full product and independent switches passed. Compared renders to both 03179ae and merged base 3052f3a with only chart labels filtered: all 9 default and 16 whole-product objects matched.
- O2: `bash scripts/test-helm-networking.sh` → verified both TLS hosts, class, Secret and exact local/external backends. Live browser checks pending.
- O3: `bash scripts/test-helm-networking.sh` → both isolation directions and internal traffic assertions passed. Enforcement and fresh ingest pending.
- O4: `bash scripts/test-helm-networking.sh` → scoped selectors, port matrix, disabled workloads, internal/external executor, broker, DNS, scraper and invalid values passed.
- 4 red: `rg -n 'helm (install|upgrade) .*deploy/helm/ravn' scripts/e2e-k8s.sh` → no matches (exit 1).

- 4: `bash -n scripts/e2e-k8s.sh && shellcheck scripts/e2e-k8s.sh` → both passed. The manager owns the live run and its evidence. The generated leaf also passed offline strict CA and hostname verification.

- 5: `helm template ravn deploy/helm/ravn -n ravn-system -f values-prod.yaml -f networking.yaml` → the values extracted from the install guide rendered 23 resources, including Ingress and policies. Applying its optional peers fragment also rendered 23.
- 5: `scripts/techdocs-sync.sh` → copied 23 generated files each run. The second run reproduced the first diff byte-for-byte.
- O5: `cmp docs/kubernetes-install.md docs-techdocs/kubernetes-install.md` → synchronized guide with install, peer examples and rollback. Chart CI and render scripts passed. The live k3d result is pending.

## Review triage

- agy-plan r1: 6 findings
- agy-plan r1 F1 Executor/server rule condition and internal/external assertions => fixed (plan step 2)
- agy-plan r1 F2 Pre-change red commands for heavy steps 1, 2 and 4 => fixed (plan step 4)
- agy-plan r1 F3 Policy work depends on Ingress values => fixed (plan step 2)
- agy-plan r1 F4 Concrete failing NetworkPolicy renders => fixed (plan step 3)
- agy-plan r1 F5 Required server egress for external NATS => fixed (plan step 2)
- agy-plan r1 F6 Approved spec wording in the introduction => fixed (plan step 1)
- agy-diff r1: 0 findings
