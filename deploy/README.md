# Deploying Ravn to Kubernetes

Manifests and a Helm chart for Ravn on Kubernetes. By default the chart
deploys the in-cluster agents — the workload **controller** (a Deployment)
and the **node-agent** (a DaemonSet). Both are
detection-only with read-only RBAC; they publish to the control plane over the
authenticated HTTP ingest endpoint using an audience-bound projected
ServiceAccount token.

An opt-in **executor** component (`executor.enabled=true`) is also present for
supervised pod healing.

The control plane runs **outside** the constrained cluster by default (design
decision D2). The Helm chart can also run the whole product in one release:
see [Whole product](#whole-product-server-portal-and-agents).

See the full end-to-end walkthrough at
[kubernetes-install](https://olafkfreund.github.io/ravn-agents/kubernetes-install/).

---

## Image

After the first successful `v*` tag release with image publishing, the GitHub
Release lists four signed linux/amd64 images under `ghcr.io/olafkfreund/`:
`ravn-k8s` (controller, node-agent and executor), `ravn-server`, `ravn-portal`
and `ravn-agent` (the host agent). A Git tag such as `v0.2.0` publishes image
tags `0.2.0` and `sha-<full git commit>`. The **Container images** section
records the exact `repository@sha256:<digest>` references.

The chart uses its appVersion as the default tag for every Ravn workload.
For a mirror, set `image.repository` for the shared Kubernetes image and
`server.image.repository` and `portal.image.repository` for their components.
Each has a corresponding `tag` override. The executor inherits the shared
repository and tag unless overridden with `executor.image.repository` or
`executor.image.tag`.

To pin a digest in a Helm values file, put the version and digest together
in `tag`. Replace the example digest with the one in the release notes.

```yaml
image:
  repository: ghcr.io/olafkfreund/ravn-k8s
  tag: "0.2.0@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
```

This renders `ghcr.io/olafkfreund/ravn-k8s:0.2.0@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef`.

### Verify container images

Run these commands in Bash for each image listed in the release.

```bash
read -rp 'Image digest reference from the release (ghcr.io/...@sha256:...): ' image
read -rp 'Git release tag (including v): ' tag
trust=(--certificate-oidc-issuer https://token.actions.githubusercontent.com
       --certificate-identity "https://github.com/olafkfreund/ravn-agents/.github/workflows/release-images.yml@refs/tags/${tag}")
cosign verify "${trust[@]}" "$image"
cosign verify-attestation "${trust[@]}" --type spdxjson "$image"
cosign verify-attestation "${trust[@]}" --type https://slsa.dev/provenance/v1 "$image"
```

### Local development image

For a local k3d cluster, build and import the shared image:

```sh
nix build .#ravn-k8s-image
docker load < result            # or: result is a tarball path
# Import into k3d:
k3d image import ravn-k8s:latest -c ravn-dev
```

---

## Helm (recommended)

### Quick-start

```sh
helm install ravn deploy/helm/ravn \
  --namespace ravn-system --create-namespace \
  --set controlPlane.ingestUrl=https://ravn-control-plane.example.com/ingest \
  --set cluster=prod-eu
```

### Whole product: server, portal and agents

`server.enabled=true` adds `ravn-server` (with a NATS sidecar listening on
loopback only) and points the controller and node-agent at it. The chart
wires ingest auth itself: Kubernetes TokenReview through a ClusterRoleBinding
to `system:auth-delegator`, and an allowlist naming the agents'
ServiceAccounts. API auth is always on, and the chart never creates a
credential, so make the two Secrets first:

```sh
kubectl create namespace ravn-system
kubectl -n ravn-system create secret generic ravn-db \
  --from-literal=DATABASE_URL=postgres://ravn:<password>@<postgres-host>:5432/ravn
kubectl -n ravn-system create secret generic ravn-auth \
  --from-literal=admin-token=$(openssl rand -hex 32)

helm install ravn deploy/helm/ravn --namespace ravn-system \
  --set server.enabled=true \
  --set server.database.existingSecret=ravn-db \
  --set server.auth.existingSecret=ravn-auth \
  --set portal.enabled=true \
  --set cluster=prod-eu
```

Rendering fails without `server.auth.existingSecret` (or `server.oidc.issuer`)
or without `server.database.existingSecret`. Reach the UI with
`kubectl -n ravn-system port-forward svc/ravn-portal 8080` or your own
Ingress; the chart ships none.

For an external NATS, set `nats.enabled=false` and `nats.url` (and optionally
`nats.auth.existingSecret` with keys `user` and `password`).

Monitoring, each off by default: `metrics.serviceMonitor.enabled` and
`metrics.prometheusRule.enabled` (Prometheus Operator CRDs), and
`metrics.grafanaDashboard.enabled` (a ConfigMap labelled
`grafana_dashboard: "1"` for the Grafana sidecar). The dashboard
(`deploy/helm/ravn/dashboards/ravn-control-plane.json`) and the alert rules
(`deploy/helm/ravn/rules/ravn-alerts.yaml`) also work on their own; both
expect the scrape job `ravn-server`.

### Upgrade

```sh
helm upgrade ravn deploy/helm/ravn \
  --namespace ravn-system \
  --values values-prod.yaml
```

### Key values (`deploy/helm/ravn/values.yaml`)

| Value | Purpose | Default |
|-------|---------|---------|
| `image.repository` / `image.tag` | Agent image | `ghcr.io/olafkfreund/ravn-k8s` / chart appVersion |
| `controlPlane.ingestUrl` | Authenticated `/ingest` endpoint | example placeholder |
| `controlPlane.tokenAudience` | Projected-token audience (matches server `RAVN_INGEST_AUDIENCE`) | `ravn` |
| `cluster` | Cluster identity recorded on every event | `default` |
| `controller.enabled` | Deploy the cluster-wide Events controller | `true` |
| `controller.watchNamespace` | Restrict the Events watch to one namespace | `""` (all) |
| `nodeAgent.enabled` | Deploy the per-node DaemonSet | `true` |
| `executor.enabled` | Deploy pod-healing executor | `false` |
| `namespace.create` | Have the chart manage the Namespace (GitOps) | `false` |
| `server.enabled` | Run `ravn-server`; the agents then use it | `false` |
| `server.database.existingSecret` | Secret with the Postgres URL (key `DATABASE_URL`) | `""` (required with the server) |
| `server.auth.existingSecret` | Secret with the admin token (key `admin-token`) | `""` (this or `server.oidc.issuer` required) |
| `portal.enabled` | Run the web portal | `false` |
| `nats.enabled` / `nats.url` | Loopback NATS sidecar, or the external NATS URL when `false` | `true` / `""` |
| `metrics.serviceMonitor.enabled` / `metrics.prometheusRule.enabled` / `metrics.grafanaDashboard.enabled` | Monitoring objects | `false` |

### Executor

The control plane must have enrollment enabled (`RAVN_ENROLL_TOKEN`,
`RAVN_CA_CERT`, `RAVN_CA_KEY`). Bare pods without a controller owner are never
deleted.

```yaml
clusterAgentId: "<cluster-uuid>"
executor:
  enabled: true
  controlPlaneUrl: "https://ravn.example.com"
```

Create the enrollment Secret before enabling (it can be deleted once enrolled;
if the PVC is lost or `clusterAgentId` changes, delete the agent in the portal
or recreate the PVC):
```sh
kubectl create secret generic ravn-executor-enroll \
  --from-literal=token=<RAVN_ENROLL_TOKEN> \
  -n ravn-system
```

---

## Raw manifests (kubectl apply)

```sh
# Edit RAVN_INGEST_URL in 20-controller.yaml / 30-node-agent.yaml first.
kubectl apply -f deploy/k8s/
```

---

## GitOps Deployment (ArgoCD & FluxCD)

Declarative templates for deploying Ravn via GitOps tools are provided under `deploy/k8s/gitops/`. These pull the Helm chart directly from the source repository.

### ArgoCD Setup
Apply the example Application manifest:
```sh
kubectl apply -f deploy/k8s/gitops/argocd-application.yaml
```

### FluxCD Setup
Apply the example GitRepository and HelmRelease manifests:
```sh
kubectl apply -f deploy/k8s/gitops/flux-helmrelease.yaml
```

---

## Local Development Database Seeding

To quickly populate the local PostgreSQL database with mock SRE agents, event logs, and historical/pending remediations for dashboard testing:
1. Ensure your devenv background services are running: `devenv up`
2. Run the following command in your development shell:
```sh
db-seed
```

---

## Security posture

- **Read-only RBAC** — `get/list/watch` on `events`/`pods`/`namespaces` and,
  for the health checks (#248), `deployments`/`persistentvolumeclaims`/
  `horizontalpodautoscalers` (controller), and `nodes` (node-agent). The opt-in
  `controller.healthChecks.tlsSecrets` adds `list` on `secrets`. The opt-in
  `controller.podLogs` adds `get` on `pods/log` for the previous-log evidence
  on a pod fault (#251); it also lets the log scraper work, which then emits
  log-line events. No write verbs, no cluster-admin.
- **Tight securityContext** — `runAsNonRoot`, `readOnlyRootFilesystem`,
  `allowPrivilegeEscalation: false`, all capabilities dropped, seccomp
  `RuntimeDefault`.
- **No hostPath / no privileged access** by default.
- **Audience-bound token** — projected with audience `ravn`, re-read per
  publish so kubelet rotation is transparent.

---

## Validation

- `helm lint` — passes (0 chart(s) failed).
- `helm template … | kubectl apply --dry-run=client` — all objects accepted.
- `kubectl apply --dry-run=client -f deploy/k8s/` — passes.
- Real k3d e2e: covered by the dev cluster in `k8s/README.md` (`k3d-up`).
