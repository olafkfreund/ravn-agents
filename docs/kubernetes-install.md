---
layout: page
title: Kubernetes Install
permalink: /kubernetes-install/
---

# Kubernetes Install Path

Ravn watches Kubernetes clusters with the same detection-only philosophy as
standalone hosts — no sidecars, no mutation, no cluster-admin. This page
covers everything from a fresh k3d cluster to events flowing in the portal.

## What gets deployed

| Component | Kind | Purpose |
|-----------|------|---------|
| `ravn-controller` | Deployment (1 replica) | Watches cluster-wide Events API; maps `CrashLoopBackOff`, `OOMKilled`, `ImagePullBackOff`, `FailedScheduling`, probe `Unhealthy`, evictions to typed `KubeWorkload` signals |
| `ravn-node-agent` | DaemonSet (1 pod/node) | Watches each node's `.status.conditions`; emits `KubeNode` signals on memory/disk/PID pressure and `NodeNotReady` |
| RBAC | ClusterRole + ClusterRoleBinding | Read-only (`get/list/watch`) on events, pods, namespaces (controller) and nodes (node-agent). No write verbs |
| ServiceAccounts | ServiceAccount × 2 | One per component with projected audience-bound tokens |

Both agents authenticate to the control plane with a projected Kubernetes
ServiceAccount token (audience `ravn`). The control plane validates the token
against the cluster's OIDC JWKS, with a Kubernetes TokenReview fallback for
environments where the JWKS endpoint is not reachable externally.

Both pods also mount an `emptyDir` volume (`outbox`, `sizeLimit: 128Mi`) at
`/var/lib/ravn` and set `RAVN_BUFFER_PATH=/var/lib/ravn/outbox.db` so events
raised during a control-plane outage or container restart are queued locally
and retried. The queue is lost if the pod is deleted or rescheduled.

## Prerequisites

- Kubernetes 1.21+ (projected ServiceAccount token API stable from 1.21)
- `kubectl` configured for your target cluster
- `helm` v3.x (install via your package manager or `brew install helm`)
- A running Ravn control plane (see [Standalone install]({{ '/standalone-install/' | relative_url }}) or `docker-compose.yml`)
- The `ravn-k8s` container image accessible to the cluster

## Quick-start (k3d local cluster)

The fastest way to see the full flow is with the included k3d dev cluster.
The dev shell (`direnv allow` or `devenv shell`) provides `k3d`, `kubectl`,
`k9s`, and `helm`.

```sh
# 1. Start the dev cluster (writes a project-local kubeconfig at
#    .devenv/state/kubeconfig — never touches your ~/.kube/config).
k3d-up

# 2. Apply the test workloads (healthy pod + crasher in CrashLoopBackOff).
kubectl apply -f k8s/test-workloads.yaml

# 3. Build and import the agent image.
nix build .#ravn-k8s-image
k3d image import ravn-k8s:latest -c ravn-dev

# 4. Install the chart.
helm install ravn deploy/helm/ravn \
  --namespace ravn-system --create-namespace \
  --set image.repository=ravn-k8s \
  --set image.tag=latest \
  --set controlPlane.ingestUrl=http://host.k3d.internal:8080/ingest \
  --set cluster=ravn-dev

# 5. Confirm the pods are Running.
kubectl get pods -n ravn-system

# 6. Watch events from the crasher.
kubectl get events -n ravn-test --field-selector involvedObject.name=crasher
```

Within a few seconds the `CrashLoopBackOff` / `BackOff` events from the
crasher pod will appear in the portal at `http://localhost:5173` as `KubeWorkload`
signals, severity `Error`.

## Production install (Helm)

### 1. Add the image to your registry

```sh
# Build with Nix (reproducible, no Docker daemon required).
nix build .#ravn-k8s-image
skopeo copy oci-archive:result \
  docker://ghcr.io/YOUR_ORG/ravn-k8s:0.2.0
```

Or use Docker:

```sh
docker build -t ghcr.io/YOUR_ORG/ravn-k8s:0.2.0 -f Dockerfile .
docker push ghcr.io/YOUR_ORG/ravn-k8s:0.2.0
```

### 2. Configure values

Create a `values-prod.yaml` (do not commit secrets into this file — use
`--set` or a Sealed Secret / External Secret Operator for anything sensitive):

```yaml
# values-prod.yaml
image:
  repository: ghcr.io/YOUR_ORG/ravn-k8s
  tag: "0.2.0"

# Point at your control plane. With server.enabled=true (the control
# plane in this release) the agents use it and ingestUrl is ignored.
controlPlane:
  ingestUrl: "https://ravn-cp.YOUR_DOMAIN/ingest"
  tokenAudience: "ravn"   # must match RAVN_INGEST_AUDIENCE on the server

cluster: "prod-eu"
logLevel: "info"

controller:
  watchNamespace: ""   # "" = all namespaces (recommended for production)
  resources:
    requests: { cpu: 10m, memory: 32Mi }
    limits:   { cpu: 200m, memory: 128Mi }

nodeAgent:
  tolerations:
    - operator: Exists   # run on every node, including control-plane nodes
```

### 3. Install

```sh
helm install ravn deploy/helm/ravn \
  --namespace ravn-system \
  --create-namespace \
  --values values-prod.yaml
```

Upgrade later:

```sh
helm upgrade ravn deploy/helm/ravn \
  --namespace ravn-system \
  --values values-prod.yaml
```

### 4. Verify

```sh
# Agents running?
kubectl get pods -n ravn-system

# Controller logging events?
kubectl logs -n ravn-system deploy/ravn-controller --tail=50

# Node agent running on every node?
kubectl get pods -n ravn-system -l app.kubernetes.io/component=node-agent -o wide

# Simulated fault: CrashLoopBackOff appears in portal within ~10 s.
kubectl apply -f k8s/test-workloads.yaml
kubectl get events -n ravn-test
```

## TLS Ingress and NetworkPolicy

Both features default to disabled. For a full release, point your DNS record at
the installed Ingress controller and create a `kubernetes.io/tls` Secret in the
release namespace with a certificate covering every configured host. The
controller terminates TLS on 443 and forwards plain HTTP to port 8080. Configure
HTTP-to-HTTPS redirect or disable HTTP there. Suppress query strings in
controller access and error logs for `/ws/`, where the browser sends its access
token. [Kubernetes Ingress](https://kubernetes.io/docs/concepts/services-networking/ingress/).

Identify the peers before enabling isolation. Check the resolver from a pod's
`/etc/resolv.conf` and inspect the Services, EndpointSlices and backing pod labels.
Service address translation and NodeLocal DNS can change which destination an
enforcing CNI sees.

```sh
kubectl -n default get svc kubernetes -o wide
kubectl -n default get endpointslice -l kubernetes.io/service-name=kubernetes -o yaml
kubectl -n kube-system get svc kube-dns -o yaml
kubectl -n kube-system get pods --show-labels
kubectl get ingressclass
```

Save the following as `networking.yaml`. Replace the example names, API
addresses and selectors with values from your cluster. The two API rules cover
the Service and its backing endpoint. The default DNS peer selects CoreDNS pods
labelled `k8s-app=kube-dns` in `kube-system` on UDP and TCP 53. Set
`networkPolicy.dnsPeers` to override it.

```yaml
server:
  enabled: true
  database: {existingSecret: ravn-db}
  auth: {existingSecret: ravn-auth}
portal: {enabled: true}
ingress:
  enabled: true
  ingressClassName: traefik
  hosts: [portal.example.test]
  tls: {secretName: portal-tls}
networkPolicy:
  enabled: true
  ingressControllerPeers:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: kube-system}}
      podSelector: {matchLabels: {app.kubernetes.io/name: traefik}}
  kubeApiEgress:
    - to: [{ipBlock: {cidr: 10.43.0.1/32}}]
      ports: [{protocol: TCP, port: 443}]
    - to: [{ipBlock: {cidr: 192.0.2.10/32}}]
      ports: [{protocol: TCP, port: 6443}]
  postgresEgress:
    - to:
        - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: data}}
          podSelector: {matchLabels: {app: postgres}}
      ports: [{protocol: TCP, port: 5432}]
```

```sh
helm template ravn deploy/helm/ravn -n ravn-system -f values-prod.yaml -f networking.yaml
helm upgrade --install ravn deploy/helm/ravn -n ravn-system -f values-prod.yaml -f networking.yaml
```

The root path serves the portal. With the chart server and the default
`portal.upstream`, the controller sends the `/api` prefix directly to the
server. An overridden upstream sends both paths through the portal. nginx proxies
`/auth/config`, `/openapi.json` and WebSocket upgrades at `/ws/`. When using
your own Ingress, leave `ingress.enabled` off and set `ingressControllerPeers`
to reach the portal.

### Optional peers

Add only the rules for integrations you use. This fragment adds a scraper and
shows independent server destinations for an external NATS broker, remote JWKS,
HTTPS notifications and SMTP submission. For external NATS, also set
`nats.enabled=false` and `nats.url`. The default loopback sidecar requires zero
broker rules.

```yaml
networkPolicy:
  prometheusPeers:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: monitoring}}
      podSelector: {matchLabels: {app: prometheus}}
  serverExtraEgress:
    - to:
        - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: messaging}}
          podSelector: {matchLabels: {app: nats}}
      ports: [{protocol: TCP, port: 4222}]
    - to: [{ipBlock: {cidr: 192.0.2.11/32}}] # JWKS
      ports: [{protocol: TCP, port: 443}]
    - to: [{ipBlock: {cidr: 192.0.2.12/32}}] # webhook
      ports: [{protocol: TCP, port: 443}]
    - to: [{ipBlock: {cidr: 192.0.2.13/32}}] # SMTP
      ports: [{protocol: TCP, port: 587}]
```

- An agents-only release needs API rules for watches plus
  `controllerExtraEgress` and `nodeAgentExtraEgress` rules for the actual
  external ingest endpoint. HTTP publishers normally need TCP 443. A publisher
  configured with an empty `RAVN_INGEST_URL` uses NATS and needs its broker peer
  and port. For agents outside the release, add their peers to `extraAgentPeers`
  on the server and configure ingest authentication.
- An executor gets a bidirectional allowance to the enabled local server when
  `executor.controlPlaneUrl` is `http://ravn-server:8080` or
  `http://ravn-server.<release-namespace>.svc:8080`. Substitute the release
  namespace in the second form. Other URLs require `executorExtraEgress`.
  Use `portalExtraEgress` for an overridden portal upstream. For rotating
  external IPs, use a stable egress proxy or a CNI-specific FQDN policy.
- Keep the namespace selector and pod selector together in a single peer to
  require both. The peer owner must also allow the corresponding direction on
  any isolated controller, scraper, database or broker. NetworkPolicies are
  additive. An existing allow can widen access. TCP 8080 grants the scraper
  access to all server routes on that port, subject to application auth.
  Node and host-network traffic can receive special treatment. Clusters without
  NetworkPolicy enforcement provide no isolation from these objects.
  [Kubernetes NetworkPolicies](https://kubernetes.io/docs/concepts/services-networking/network-policies/).

After upgrade, verify HTTPS, an authenticated API request and a fresh event at
the server. Check that a selected scraper can fetch metrics and that a new
connection from an unrelated pod to the same server port fails. To withdraw
public access, disable the chart Ingress and upgrade. To recover a blocked
dependency, correct its peer and port or use
`helm rollback ravn <working-revision> -n ravn-system`. Disabling NetworkPolicy
can widen access. Recheck readiness, ingest and portal authentication after
rollback. The database and TLS Secret are operator-owned.

## Key values reference

| Value | Purpose | Default |
|-------|---------|---------|
| `image.repository` | Agent image repository | `ghcr.io/olafkfreund/ravn-k8s` |
| `image.tag` | Image tag | `0.2.0` |
| `controlPlane.ingestUrl` | Authenticated `/ingest` endpoint | *(required)* |
| `controlPlane.tokenAudience` | Projected-token audience (must match server) | `ravn` |
| `controlPlane.tokenMount` | Mount path for the projected token | `/var/run/secrets/ravn` |
| `cluster` | Cluster identity recorded on every event | `default` |
| `logLevel` | RAVN_LOG filter (`info`, `debug`, `warn`) | `info` |
| `controller.enabled` | Deploy the cluster-wide Events controller | `true` |
| `controller.watchNamespace` | Restrict the Events watch to one namespace | `""` (all) |
| `controller.replicaCount` | Controller replicas (single-leader design) | `1` |
| `nodeAgent.enabled` | Deploy the per-node DaemonSet | `true` |
| `nodeAgent.tolerations` | DaemonSet tolerations | tolerate all taints |
| `controller.podLogs` | Grant `get` on `pods/log`: previous-log evidence, and the log scraper starts emitting log-line events | `false` |
| `executor.enabled` | Deploy the supervised remediation executor | `false` |
| `executor.nodeDrain` | Grant cluster-wide pod inventory and eviction through admission | `false` |
| `executor.nodeCordon` | Grant the executor cluster-wide `get` and `patch` on Nodes | `false` |
| `namespace.create` | Have the chart manage the Namespace object | `false` |
| `imagePullSecrets` | Image pull secrets | `[]` |

## Authentication: in-cluster vs external control plane

### External control plane (default — design D2)

The control plane runs **outside** the monitored cluster. Agents authenticate
using a projected ServiceAccount token with audience `ravn`:

```
k8s cluster                         External network
┌─────────────────────┐             ┌──────────────────┐
│ ravn-controller     │──HTTPS/443─▶│ ravn-server      │
│ (projected SA token)│             │ /ingest          │
└─────────────────────┘             └──────────────────┘
```

The server validates the token against the cluster's OIDC JWKS endpoint:

```sh
# On the ravn-server side:
RAVN_INGEST_OIDC_ISSUER=https://kubernetes.default.svc   # your cluster issuer
RAVN_INGEST_OIDC_JWKS_URL=https://CLUSTER_IP/openid/v1/jwks
RAVN_INGEST_AUDIENCE=ravn
RAVN_INGEST_ALLOW="system:serviceaccount:ravn-system:ravn-controller=prod-eu;system:serviceaccount:ravn-system:ravn-node-agent=*"
```

The server reads the JWKS when it starts, every five minutes, and when a token
names a signing key it does not know, so a key rotation in the cluster needs
no restart of `ravn-server`. If the endpoint cannot be reached later, the keys
read last stay in use.

If the JWKS endpoint is not reachable from the external control plane, enable
the TokenReview fallback:

```sh
RAVN_INGEST_TOKENREVIEW_URL=https://CLUSTER_API_SERVER
RAVN_INGEST_TOKENREVIEW_TOKEN=<credential with system:auth-delegator>
RAVN_INGEST_AUDIENCE=ravn
RAVN_INGEST_ALLOW="system:serviceaccount:ravn-system:ravn-controller=prod-eu;system:serviceaccount:ravn-system:ravn-node-agent=*"
```

When `ravn-k8s-executor` is deployed it enrolls under the cluster id that the
controller publishes with (`RAVN_CONTROLLER_ID`, Helm `clusterAgentId`). The
server refuses `/ingest` events for an enrolled id unless the controller's entry
lists it (`*` does not):

```sh
RAVN_INGEST_ALLOW="system:serviceaccount:ravn-system:ravn-controller=prod-eu,id:<cluster-uuid>;system:serviceaccount:ravn-system:ravn-node-agent=*"
```

### In-cluster control plane

Set `server.enabled=true` to run `ravn-server` in the same release as the
agents (the whole-product install in `deploy/README.md`). The chart then
wires ingest for you; set nothing by hand:

- The agents send to `http://ravn-server.<namespace>.svc:8080/ingest`. This
  is plain HTTP inside the cluster: the audience-bound, one-hour agent token
  crosses the pod network unencrypted, so use a service mesh if that matters.
- The server validates agent tokens with the TokenReview API at
  `https://kubernetes.default.svc`, using its own ServiceAccount token,
  projected into the `server` container only (the `nats` sidecar gets none). A ClusterRoleBinding `<release>-server-auth-delegator` grants
  `ravn-server` the built-in `system:auth-delegator` ClusterRole, its only
  RBAC.
- `RAVN_INGEST_AUDIENCE` comes from `controlPlane.tokenAudience`, and
  `RAVN_INGEST_ALLOW` is computed from the enabled agents:
  `system:serviceaccount:<namespace>:ravn-controller=<cluster>` (plus
  `,id:<clusterAgentId>` when the executor runs) and
  `system:serviceaccount:<namespace>:ravn-node-agent=*`.

The chart sets `RAVN_INGEST_ALLOW` and `RAVN_INGEST_AUDIENCE` itself, so
agents in other clusters cannot be added through `server.extraEnv`: an entry
with the same name replaces the chart's, and the in-cluster agents lose
access. To take events from other clusters as well, install the server in a
release with the agents off and every ingest variable in `server.extraEnv`,
and this cluster's agents in a second release that points at it, as for an
external control plane.

The portal's Settings page is saved to `settings.json` in `/var/lib/ravn`.
By default that is an `emptyDir`, lost whenever the pod is replaced; set
`server.persistence.existingClaim` to a PersistentVolumeClaim to keep it.

#### Verify signed remediation templates

Use a server image that supports `RAVN_TEMPLATE_KEYS_DIR` (#244) and the
matching `ravn-server` CLI. On the offline signing host, sign the final bytes
of `templates/failed-unit-restart.toml`. For a new signer, run these commands
in a directory containing a copy of that file:

```sh
ravn-server templates keygen offline.key > release.pub
ravn-server templates sign offline.key failed-unit-restart.toml
```

Keep `offline.key` on the signing host. Transfer only the public key, the
TOML file and its signature. From the directory containing those three files,
create the ConfigMaps in the release namespace:

```sh
kubectl -n ravn-system create configmap ravn-template-keys --from-file=release.pub
kubectl -n ravn-system create configmap ravn-templates \
  --from-file=failed-unit-restart.toml --from-file=failed-unit-restart.toml.sig
```

Grant template publishers write access only to `ravn-templates`. Anyone who
can change `ravn-template-keys` can authorize a signer. If you keep keys in
a mixed Secret, export only its base64 Ed25519 public keys to the dedicated
ConfigMap, one per entry.

Add the two names to the enabled server's Helm values:

```yaml
server:
  templatesConfigMap: ravn-templates
  templateKeysConfigMap: ravn-template-keys
```

The chart sets `RAVN_TEMPLATE_KEYS_DIR` for the server. Remove any duplicate
entry from `server.extraEnv`. If you configure a policy file, sign it with
`ravn-server templates sign-policy offline.key <policy-file>` and mount
`<policy-file>.sig` beside it. A missing or invalid signature stops startup.
After changing the trusted keys, run
`kubectl -n ravn-system rollout restart deployment/ravn-server` so the
server loads the new keyring.

## Security posture

- **Read-only RBAC** — `get/list/watch` only. The controller touches `events`,
  `pods`, `namespaces`; the node-agent touches `nodes`. No write verbs, no
  cluster-admin, no `secrets` access.
- **Tight securityContext** — `runAsNonRoot`, `readOnlyRootFilesystem`,
  `allowPrivilegeEscalation: false`, all capabilities dropped, seccomp
  `RuntimeDefault`. The only writable path is the `outbox` `emptyDir` volume
  (`sizeLimit: 128Mi`) mounted at `/var/lib/ravn`.
- **No hostPath / no privileged access** by default. The optional journald /
  container-stdout taps described in the design (#56) are intentionally absent;
  they would add a tightly-scoped read-only hostPath and are left for a future
  opt-in values flag.
- **Token rotation** — the projected ServiceAccount token has a 1-hour TTY and
  is re-read on every publish cycle, so kubelet rotation is picked up
  transparently.
- **Audience binding** — the projected token is scoped to audience `ravn`; it
  cannot be presented to any other relying party.
- **Evidence (#251)** — on a pod fault (warning or worse) the controller
  attaches read-only evidence to the event: the pod's status and recent
  events, the owning Deployment's rollout, and the previous container's last
  50 log lines. At most 4 bundles are collected at once, 5 s each, off the
  watch loop; a busy or slow one is published without evidence. Output is
  redacted (best effort) and cut to 4 KiB per item. The previous log needs
  `get` on `pods/log`, which is opt-in: `controller.podLogs=true`, or
  `k8s/rbac/controller-pod-logs-rbac.yaml` with the raw manifests. Without it
  that item says the grant is missing. The grant also lets the existing log
  scraper read logs, so it starts sending log-line events.

## Executor (supervised pod healing)

The chart includes an opt-in `ravn-k8s-executor` Deployment (`executor.enabled=true`).
When enabled, it enrolls with the control plane over HTTP, polls for approved
remediation proposals, verifies each Ed25519-signed `CommandEnvelope` against the
pinned keyring, and runs typed pod-healing operations (`delete_pod`,
`restart_deployment`, `pod_state`, and since #247 `rollout_undo`,
`scale_deployment` and `deployment_state`) under verb-limited RBAC (cluster-wide
with this chart; see `SECURITY.md`). Bare pods without a controller owner are
never deleted. The executor's RBAC: `get`, `list`, `delete` on pods; `get`,
`patch` on deployments; `get`, `list` on replicasets (to find the previous
revision for `rollout_undo`); `get`, `patch` on `deployments/scale`
(`scale_deployment`, which never lowers the count). Node access requires the
separate grant below.

Prerequisites:

- The control plane must have enrollment enabled (`RAVN_ENROLL_TOKEN`,
  `RAVN_CA_CERT`, and `RAVN_CA_KEY`).
- Choose a cluster UUID (`clusterAgentId`), which is passed to both the
  controller (`RAVN_CONTROLLER_ID`) and the executor (`RAVN_EXECUTOR_ID`).

To activate:

1. Create the enrollment Secret with the control plane's `RAVN_ENROLL_TOKEN`:
   ```sh
   kubectl create secret generic ravn-executor-enroll \
     --from-literal=token=<RAVN_ENROLL_TOKEN> \
     -n ravn-system
   ```

2. Enable in your values:
   ```yaml
   clusterAgentId: "<cluster-uuid>"
   executor:
     enabled: true
     controlPlaneUrl: "https://ravn.example.com"
   ```

3. Upgrade the release:
   ```sh
   helm upgrade ravn deploy/helm/ravn --namespace ravn-system --values values-prod.yaml
   ```

Credentials and the command ledger are stored on a PersistentVolumeClaim
(`/var/lib/ravn-executor`). Once the executor has enrolled, you can delete the
`ravn-executor-enroll` Secret. If the PVC is lost or `clusterAgentId` changes,
delete the old agent in the portal (or recreate the PVC) so it can re-enroll.

### Pinned Deployment recovery

To authorize a rollback after failed verification, put the following declaration
at the root of a template, before its first TOML table. Declare both parameters
and use their resolved namespace and Deployment throughout the template.

```toml
risk_tier = "guarded"
rollback = { previous_revision = { namespace = "{{namespace}}", deployment = "{{deployment}}" } }
```

Use exactly one `restart_deployment` or explicit `rollout_undo` write and a
`deployment_state` verify. Preconditions and read-only steps may only check
that same Deployment with `deployment_state`. The portal shows the target
before approval. After preconditions pass, the executor pins the live
Deployment's template and revision before writing, including for an explicit
undo. It attempts one conditional restore only on terminal verification failure.

`Failed` with **restore applied** means Kubernetes accepted the saved template.
Check rollout health separately. `Frozen` means recovery was refused, failed
or had an unknown outcome. Inspect the reported UID, pinned revision and live
template before intervening. Keep the executor's credential PVC across restarts
so redelivery cannot repeat a write.

The raw `ravn-executor-deployment-restarter` Role alone lacks ReplicaSet reads.
Bind `ravn-executor-rollout-undoer` in every target namespace for its existing
ReplicaSet `get,list` and Deployment `get,patch` grants, including for a restart
with recovery. The full raw manifest already binds it in `ravn-test`. The
Helm executor already has these permissions.

A `scale_deployment` step uses `get,patch` on `deployments/scale`. Each increase
can at most double the current desired replicas, up to 20. Zero can grow to
one. An equal in-range target succeeds without a write. Scale-downs and stale
writes fail. The same bounds apply to HPA-managed workloads regardless of the
HPA name. The executor needs no HPA permissions, and the HPA may reconcile an
accepted change. Scale steps cannot authorize pod-template recovery.

### Enable cordon and uncordon

Upgrade the in-cluster executor first so it understands the signed node
capabilities. Then enable the grant and load the two alert templates on a
control plane that supports them. Older executors reject these commands.

- **Helm** — With `executor.enabled=true` and `serviceAccount.create=true`,
  set `executor.nodeCordon=true` on upgrade. The chart binds the additional
  ClusterRole to `ravn-executor` in the release namespace. Set the flag to
  `false` on upgrade to revoke the grant. With externally managed RBAC,
  supply the equivalent grant explicitly.
- **Raw manifests** — Run `kubectl apply -f k8s/rbac/optional/executor-node-cordon.yaml`
  to grant access to `ravn-system/ravn-k8s-executor`. Revoke it with
  `kubectl delete -f k8s/rbac/optional/executor-node-cordon.yaml`.

The grant permits GET and PATCH on every Node in the cluster. Kubernetes
RBAC cannot limit PATCH to a single field. The executor sets only
`spec.unschedulable` and requires the version it just read.

For either alert, check that its host maps to the intended cluster executor.
Compare the node in the proposed step **and** verify check with the
maintenance request. Inspect that exact node in the intended cluster:

```sh
kubectl --context "$context" get node "$node" -o 'custom-columns=NAME:.metadata.name,UNSCHEDULABLE:.spec.unschedulable'
```

An omitted flag means scheduling is enabled. Cordon prevents new scheduling
and leaves existing pods running. When the maintenance owner confirms that
scheduling may resume, request and approve the companion uncordon on the
same node. Each direction requires its own approval under default policy.
Revoking RBAC leaves any existing cordon in place.

### Enable node drain

Upgrade the in-cluster executor first. Then enable node GET (the cordon grant
above or a separately managed reader) and the independent drain grant. It
permits listing core Pods and creating `pods/eviction` across **all namespaces**.

- With Helm, set `executor.enabled=true`, `serviceAccount.create=true` and
  `executor.nodeDrain=true` on upgrade. The release-prefixed binding grants
  `ravn-executor` in the release namespace access. Set `executor.nodeDrain=false`
  on upgrade to revoke it.
- With raw manifests, run `kubectl apply -f k8s/rbac/optional/executor-node-drain.yaml`.
  The binding grants access to `ravn-system/ravn-k8s-executor`. Revoke it
  with `kubectl delete -f k8s/rbac/optional/executor-node-drain.yaml`.

Load the optional `alert-node-drain.toml` example. Cordon the intended node
first. Send a `NodeDrainRequested` alert with `ravn_remediate="true"`, a
`host` mapped to the enrolled executor and the exact `node` name. Compare
the precondition and drain target with the maintenance request. Each drain
requires human approval, including when automatic remediation is enabled.

The executor freezes one inventory of at most 32 pods, including exclusions.
It skips mirror pods, DaemonSet pods, terminal pods, pods with emptyDir
(including memory-backed volumes) and pods without a controller. An explicitly
approved template with the literal `allow_empty_dir=true` permits losing that
data. Already-terminating eligible pods are observed until their UID leaves.
Every other eligible pod must have 1–60 seconds native termination grace
(default 30). Inventory overflow or unsupported grace stops the command before
the first eviction. Each admission uses the observed UID and resource version.

One deadline covers all reads, evictions and waits, up to 120 seconds and
ending at least one second before signed expiry. The executor rechecks cordon
before each eviction and at completion. A 429 stops immediately. Inspect the
API reason, recover capacity or wait for throttling to clear, then request and
approve a fresh command. A timeout or transport error can leave one
`unconfirmed_uid`. Inspect that pod before retrying, as admission may already
have happened.

Read `evicted` as acknowledged evictions, including on failure. `skipped`
counts original exclusions and candidates confirmed already gone after a 404.
`blocked` counts individual refusals. Unattempted work, terminating waits and
uncertain writes add nothing to these counts. Success requires a final check
that all original eligible UIDs have gone and no new eligible pod is present.
Inspect skipped workloads and local data before taking the node down. A
separately approved uncordon resumes scheduling. Evicted pods and lost data
cannot be restored by uncordon or by revoking the grant.

## Raw manifests (kubectl apply)

If you prefer to manage manifests without Helm:

```sh
# Edit RAVN_INGEST_URL in 20-controller.yaml and 30-node-agent.yaml first.
kubectl apply -f deploy/k8s/
```

The raw manifests in `deploy/k8s/` are always kept in sync with the Helm chart
and validated by `kubectl apply --dry-run=client` in CI.

## GitOps (ArgoCD / FluxCD)

Declarative templates for deploying Ravn via popular GitOps engines are provided under `deploy/k8s/gitops/`. These templates deploy the Helm chart directly from the source repository, keeping values versioned in your GitOps configuration.

### ArgoCD Application
Deploy the pre-built ArgoCD Application manifest:
```sh
kubectl apply -f deploy/k8s/gitops/argocd-application.yaml
```
*The manifest specifies `createNamespace: true` and overrides parameters like `cluster` and `controlPlane.ingestUrl` inside the `helm.values` block.*

### FluxCD HelmRelease
Deploy the FluxCD GitRepository and HelmRelease manifests:
```sh
kubectl apply -f deploy/k8s/gitops/flux-helmrelease.yaml
```
*This configures a Flux source controller to track the main branch of `ravn-agents` and executes the Helm controller using the custom values block.*

## Troubleshooting

**Agents not appearing in the portal:**
- Check `kubectl logs -n ravn-system deploy/ravn-controller` for `401` errors
  (OIDC misconfiguration) or connection errors (wrong `ingestUrl`).
- Confirm the token audience matches: `kubectl create token ravn-controller -n ravn-system --audience=ravn` should return a valid JWT.

**No events from the crasher workload:**
- Confirm the controller is running: `kubectl get pods -n ravn-system`.
- The controller filters `Normal` lifecycle events; only `Warning` events and
  reasons rated `Error`+ surface. Check that the crasher is actually in
  `CrashLoopBackOff`: `kubectl get pods -n ravn-test`.

**DaemonSet pod not scheduled on control-plane nodes:**
- The default `tolerations: [{operator: Exists}]` tolerates all taints. If
  you overrode tolerations, add `effect: NoSchedule, key: node-role.kubernetes.io/control-plane`.

**TokenReview 401 from control plane:**
- Verify the credential used for `RAVN_INGEST_TOKENREVIEW_TOKEN` has
  `system:auth-delegator` RBAC. Check with:
  `kubectl auth can-i create tokenreviews --as=system:serviceaccount:ravn-system:ravn-controller`.

**`outbox unavailable; using memory` in agent logs:**
- The agent could not open `RAVN_BUFFER_PATH` (for example, the `outbox`
  `emptyDir` volume is missing on a `readOnlyRootFilesystem` pod) and fell back
  to an in-memory queue. Queued events will not survive a container restart.

**`outbox full; dropped oldest` in agent logs:**
- The outbox reached `RAVN_BUFFER_MAX` (default `10000`) while the control
  plane was unreachable, so the oldest queued entries were evicted to make
  room for new ones. The `outbox` volume is fixed at `128Mi`: 10000 entries of
  2 KB take about 42 MB. A much higher `RAVN_BUFFER_MAX` can fill it; the
  kubelet then evicts the pod and the queue is lost. The in-memory fall-back
  counts against the container's memory limit instead.

## See also

- [Standalone install]({{ '/standalone-install/' | relative_url }}) — NixOS module or Docker Compose for the control plane
- [Air-gapped install]({{ '/airgapped-install/' | relative_url }}) — fully offline, no external image registry
- [Architecture]({{ '/architecture/' | relative_url }}) — the three planes explained
- [`deploy/helm/ravn/values.yaml`](https://github.com/olafkfreund/ravn-agents/blob/main/deploy/helm/ravn/values.yaml) — full annotated values reference
- [`deploy/k8s/`](https://github.com/olafkfreund/ravn-agents/tree/main/deploy/k8s/) — raw Kubernetes manifests
