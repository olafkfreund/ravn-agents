---
status: approved
issue: 271
author: olafkfreund
intent: intent/2026-12-28-271-helm-ingress-netpol.md
---

# Spec: TLS Ingress and release-scoped NetworkPolicies

Implements the outcomes in the [#271 intent](../intent/2026-12-28-271-helm-ingress-netpol.md).

## Need (proven)

At `03179ae`, `helm template probe deploy/helm/ravn` produces nine objects. Adding `server.enabled=true,server.database.existingSecret=db,server.auth.existingSecret=auth,portal.enabled=true` produces sixteen. Both renders contain zero Ingress and zero NetworkPolicy objects. Chart 0.3.0 already labels every workload pod with chart name, release instance and component through the templates and their shared selectors.

The actual ports come from the pods and their configured destinations. Both Services target named port `http` at TCP 8080. The GitOps examples in `deploy/k8s/gitops/` use a separate upstream on 18080. The host agent's development NATS default is 14222. Neither is a port to open on a chart pod. See `deploy/helm/ravn/templates/portal.yaml`, `server.yaml` and `_helpers.tpl` for the Services and ingest wiring, `crates/ravn-{agent,k8s,server}/src/config.rs`, `crates/ravn-k8s/src/publish.rs`, `deploy/README.md` and `docs/kubernetes-install.md`.

## Design

**D1. Independent switches.** Add `ingress.enabled: false` and `networkPolicy.enabled: false`. Bump chart version 0.3.0 to 0.4.0 and keep appVersion. Reuse the release namespace, standard object labels, `ravn.selectorLabels` and `ravn.componentSelectorLabels`.

**D2. One TLS host rule per hostname.** When Ingress is enabled, require `portal.enabled`, a nonempty `ingress.ingressClassName`, a nonempty list of concrete DNS names in `ingress.hosts`, and `ingress.tls.secretName`. Render one `networking.k8s.io/v1` Ingress with those hosts in both its rules and its TLS entry. The existing `kubernetes.io/tls` Secret belongs to the release namespace and its certificate covers every hostname. TLS terminates at the selected controller on 443. The operator configures HTTP redirect or disables plain HTTP at that controller if required. [Kubernetes Ingress](https://kubernetes.io/docs/concepts/services-networking/ingress/)

| Path | Backend for the chart's default upstream | Reason |
|---|---|---|
| `/api` (Prefix) | `ravn-server:http` | Preserve the full URI for requests such as `/api/events`. |
| `/` (Prefix) | `ravn-portal:http` | Static assets and SPA routes. nginx already forwards exact `/auth/config`, exact `/openapi.json` and `/ws/` with WebSocket upgrade and its existing log suppression. |

When the server is absent **or** `portal.upstream` differs from its chart default, route both paths through the portal. This preserves nginx's chosen upstream and avoids dangling Service references. Keep server health, metrics, ingest and enrollment off the public routing table. A request to an unknown path may receive the portal's SPA HTML. Use controller access-log settings that omit WebSocket query strings, since the browser authenticates `/ws/events` with a query token.

**D3. Default-deny the release.** Select chart name **and** release instance in the release namespace. Emit a deny baseline with `policyTypes: [Ingress, Egress]` and empty ingress/egress lists. Add component-scoped rules only for enabled workloads. Scope internal peers with the existing component selector in the same namespace. Allow both ends when both pods are isolated. Return traffic is implicit. The controller, node agent and executor do not need inbound listeners. Leave peer-owned ingress/egress policies to the peer's owner. [Kubernetes Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)

**D4. Traffic contract.** Numbers below are destination ports. Each allowed external connection needs the matching peer. Installations with a different target port supply it explicitly.

| Source | Destination | Allowance |
|---|---|---|
| Selected Ingress controller pods | Portal, and server when `/api` routes directly | TCP 8080. Require controller peers when both features are enabled. With chart Ingress off, an operator-managed Ingress may use the same peers for portal access. |
| Portal | Local server | TCP 8080 for nginx. For an overridden upstream supply only its endpoint and port. |
| Controller and node agent | Local server | TCP 8080 for projected-token `/ingest`. An agent-only install supplies its external ingest endpoint and port (often HTTPS 443). |
| Executor | Configured control plane | TCP 8080 for the in-release server, otherwise its explicit endpoint/port. Enrollment, command polling and results all originate at the executor. |
| Explicit additional agent peers | Server | TCP 8080 for operators running agents outside this release. Existing application auth applies. |
| Controller, node agent, executor | Kubernetes API | HTTPS for watches and executor actions. Allow the cluster Service IP:443 and/or actual API endpoint IP and port (often 6443) as seen at enforcement. |
| Server with in-cluster ingest | Kubernetes API | Same scoped rules for TokenReview, conditional on `ravn.inClusterIngest`. |
| Server | Postgres | TCP 5432 by convention, or the configured DB port. Postgres is operator-owned. The server initiates the connection. |
| Server using external NATS, or controller/node agent explicitly publishing to NATS | Configured broker | TCP 4222 by convention. In the server pod the bundled sidecar binds `127.0.0.1:4222` and needs no Service or policy hole. Kubernetes publishers use NATS only when `RAVN_INGEST_URL` is absent/empty. Changing `nats.enabled` affects the server only. |
| All release pods | Cluster DNS | UDP **and** TCP 53 to the configured resolver. |
| Server | OIDC/JWKS and notification destinations | Explicit egress for remote portal/ingest JWKS and HTTPS notification receivers (normally TCP 443), SMTP submission (587 STARTTLS or 465 implicit TLS), or a configured custom port. Local JWKS files need no rule. Use the same per-server extension for configured inference or knowledge endpoints. |
| Selected Prometheus pods | Server | TCP 8080 for `/metrics`. Match the scraping pods, independently of ServiceMonitor creation. NetworkPolicy grants access to the port and cannot filter HTTP paths. |

**D5. Values for installed infrastructure.** Under `networkPolicy`, expose `ingressControllerPeers`, `prometheusPeers`, `extraAgentPeers` and `dnsPeers` as lists of Kubernetes NetworkPolicyPeer objects. DNS defaults to CoreDNS (`kube-system` namespace **and** pod label `k8s-app=kube-dns` in one peer). The other three default to empty. Override DNS for NodeLocal DNS or a different resolver. For cross-namespace pods put both selectors in the **same** peer object so both must match. A pod selector alone matches only in the release namespace.

Expose `kubeApiEgress` and `postgresEgress` as lists of native egress rules with explicit destinations and ports. Require API rules for any enabled Kubernetes agent/executor or server doing TokenReview, and DB rules whenever server policy is enabled. Endpoints cannot be derived by reading the DB Secret or guessing cluster addresses. Five optional lists, `serverExtraEgress`, `controllerExtraEgress`, `nodeAgentExtraEgress`, `executorExtraEgress` and `portalExtraEgress`, accept the same rule shape. All egress lists default empty. Use these lists for the external destinations in D4, including nonstandard ports. Empty lists emit zero allow rules. Never turn a missing list into `to: []`, `from: []` or a port-only allow. Reject unrestricted entries (empty peers, selectors matching everything without another constraint, missing/empty destinations or ports, ports without a port number, catch-all CIDRs). For example, a database rule can pair namespace `data` and pod label `app=postgres` in one destination with TCP 5432. An off-cluster service can use an explicit `ipBlock` CIDR and port. Standard NetworkPolicy cannot select a Service or public hostname. Operators with rotating IPs can use a stable egress proxy or their own CNI-specific FQDN policy.

## Alternatives rejected

A public catch-all route to the server would expose extra server endpoints. A namespace-wide deny would interfere with co-located services. A blanket HTTPS or NATS allowance would grant access to unrelated systems. A CNI-specific CRD would tie the chart to one implementation.

## Risks

A wrong peer, port or Service translation assumption can break startup, ingest, authentication, monitoring or notifications. Verify the cluster DNS path, API endpoints and actual ingress-controller source before rollout. Other policies are additive. Pod labels depend on namespace access controls. Node-originated/host-network traffic can have different treatment. CNIs that ignore NetworkPolicy without another enforcing controller provide **no isolation**. Requiring an actual refused connection on an otherwise reachable port detects that failure. [Kubernetes Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)

## Verification

- O1: Render defaults, full stack with both switches off, and the two switches individually. Count kinds and compare the disabled renders with their baseline, ignoring only chart version labels.
- O2: Assert exact hosts, class, TLS Secret, API and root backends for local and overridden upstreams. Check HTTPS UI, auth config, OpenAPI JSON, 401/200 on the protected API and authenticated WebSocket upgrade 101.
- O3: Assert both deny directions, matching release/component labels and every allowed endpoint. In k3d, prove controller ingest reaches Postgres and portal/server stay Ready. An unrelated pod must fail to connect to the same server port a permitted client reaches.
- O4: Exercise cross-namespace selector overrides, custom ports, external NATS, DNS over both protocols, JWKS, notification and scrape peers. Check optional rules disappear when omitted and unbounded entries fail rendering.
- O5: Run Helm assertions and the enabled render through #270's kubeconform job if present. CI at this revision has no such job. The existing k3d e2e uses raw manifests plus Compose and does not exercise Helm labels. Add a distinct chart release in a separate namespace for runtime verification. Default k3s includes Traefik and an embedded kube-router policy controller. [K3s networking services](https://docs.k3s.io/networking/networking-services/)
