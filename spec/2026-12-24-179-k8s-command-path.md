---
status: approved
issue: 179
author: olafkfreund
intent: intent/2026-12-24-179-k8s-command-path.md
---

# Spec: Connect the Kubernetes command path

## Design

### D1. The executor pulls over HTTP, like the host agent

The executor uses the same routes as `ravnd`: `POST /enroll`,
`GET /agents/{id}/commands`, `POST /agents/{id}/commands/{cmd}/result` and
`GET /command-keys` (`crates/ravn-server/src/api.rs:793-797`). The NATS
subscription (`crates/ravn-k8s/src/command_loop.rs`) is deleted. NATS stays
for the controller's detection events.

This reuses the durable queue of #169 PR C (delivery repeats until a result or
expiry, the freeze filter, agent binding, result recording). The server needs
no change.

### D2. Shared pull client, not a copy

`ravn-agent`'s `enrollment` and `remediation` modules move into its library
(`crates/ravn-agent/src/lib.rs`), and `ravn-k8s` depends on it. Two changes
make them reusable:

- `ensure_enrolled` takes a small `EnrollParams` struct instead of the
  binary-private `Config` (`enrollment.rs:57`).
- The pull loop takes an async dispatch function instead of an actuator socket
  path (`remediation.rs:339-473`). `ravnd` passes the socket call; the executor
  passes `ravn_actuator::handle_command` with `KubeExecutor`.

The executor gets the on-disk at-most-once ledger, the backoff and the keyring
refresh for free, and a later fix to keyring trust (#177) covers both.

### D3. One agent ID per cluster

Proposals carry the detection event's agent ID
(`crates/ravn-server/src/remediation.rs:404`), which is the controller's
`RAVN_CONTROLLER_ID` (`crates/ravn-k8s/src/config.rs:40-45`). The operator
picks one UUID per cluster and gives it to both: the controller as
`RAVN_CONTROLLER_ID`, the executor as `RAVN_EXECUTOR_ID` (now required; a
random ID can never receive a command). Helm does this from one value,
`clusterAgentId`. One executor replica per cluster.

### D4. Trust and credentials

The executor enrolls with the bootstrap token and gets its per-agent token and
command keyring, exactly as a host does. `RAVN_VERIFYING_KEY` and
`RAVN_VERIFYING_KEY_FILE` are removed. It has no `RAVN_API_TOKEN` fallback.
Credentials and the ledger live on a small PersistentVolumeClaim, because a
second enrollment without the stored token is refused (`api.rs:357-364`).

### D5. Pod state and delete safety

All in `crates/ravn-k8s/src/executor.rs`; templates are unchanged.

- State of a pod: `CrashLoopBackOff` when a container waits with that reason,
  or has terminated non-zero after at least one restart. Otherwise `Running`
  only when the phase is `Running` and every container is ready; `NotReady`
  when running but not ready (a pod with no container status is not ready);
  else the phase.
- `delete_pod` refuses a pod with no controller `ownerReference` (deleting it
  would destroy it for good) and a pod that is already terminating. It records
  the owner's UID and how many live pods that owner had.
- After a delete, `pod_state` looks at the owner's live pods (not the old name,
  which a Deployment replacement does not keep): `Missing` while there are
  fewer than before, else the first state that is not `Running`, else
  `Running`. `Missing` is a value, not an error, so verification keeps polling.
- A new `KubeExecutor` is built for each command, so this record cannot leak
  into a later command.

### D6. Packaging

The runtime image ships `ravn-k8s-executor`. The raw manifest and the Helm
template run that binary with the D3/D4 settings, a PVC and an enrollment
Secret. Both use the `ravn-k8s` image (no separate executor image exists) and
reference the bootstrap token with `optional: true`, so the Secret can be
deleted after enrollment and restarts still work. The Helm ClusterRole is cut
to what the code calls: pods `get,list,delete`, deployments `get,patch`.

### D7. Proof in CI

`scripts/e2e-k8s.sh` runs the control plane with API auth and enrollment on
(a compose override that also clears `RAVN_INSECURE_NO_AUTH`, and a throwaway
CA), deploys the controller and executor,
and creates a Deployment whose pod crash-loops until it is recreated: an init
container copies a ConfigMap value into an `emptyDir` once, and the app exits
non-zero while that copy says `broken`. After the pod is crash-looping the
script sets the ConfigMap to `ok` (the old pod keeps crashing), approves the
proposal, and requires `succeeded` plus a ready replacement pod. This is #158
proof 2, so no post-merge-only check is needed.

## Alternatives rejected

- **The server publishes commands on NATS and consumes results:** a second
  delivery path needing its own auth, durability, freeze and binding, while
  NATS has no authentication yet (#175).
- **Copy the pull loop into `ravn-k8s`:** about 200 lines of credential and
  verification code kept twice.
- **Keep the operator-supplied verifying key:** a second trust mechanism that
  does not rotate (#150) and a manual step. One mechanism, shared with hosts.
- **Map controller ID to executor ID in the server:** new server state and
  routing for what one shared setting does.
- **Credentials in `emptyDir`:** every pod restart would be locked out.
  **In a Kubernetes Secret:** the executor would need to write Secrets.
- **Change the templates instead of `pod_state`:** template parameters cannot
  name the replacement pod.
- **Guess the replacement by trimming the pod name suffix:** wrong for
  StatefulSets and DaemonSets; the owner UID is exact.

## Risks

- The bootstrap token sits in a cluster Secret. Whoever reads it can enroll any
  agent ID that has no token yet. Restrict access to `ravn-system`.
- A lost PVC locks the executor out until an admin deletes the agent (#181).
  Changing `clusterAgentId` also needs the PVC deleted.
- Controller and executor share an agent ID. #178 (binding event identity)
  must still let the controller publish for that ID.
- Keyring refresh trust is unchanged here (#177); the shared code means its fix
  applies to the executor too.
- Verification is a point-in-time read: a replacement that crashes seconds
  after becoming ready can be recorded `succeeded`, as for host unit checks.
- If posting a result fails, the ledger stops a re-run and the command stays
  pending until it expires, as on hosts.
- `restart_deployment` looks broken (`executor.rs:96-127` sets `force` on a
  merge patch). No shipped template uses it. Not fixed here; file an issue.
- The k3d CI job gets longer.

## Verification

- O1: the k3d job approves a proposal and reads `result.status` on the record;
  a `ravn-agent` test drives the pull loop against a mock control plane.
- O2: `scripts/e2e-k8s.sh` requires `succeeded` and a new ready pod.
- O3: the same test and job send only the agent token; the job also expects
  401 on an unauthenticated command pull; `rg` finds no `ravn.commands`.
- O4: `ravn-k8s` unit tests for pod state, the replacement count and the
  bare-pod refusal.
- O5: the k3d job deploys the shipped raw manifest from the built image;
  `helm lint` and `helm template` checks cover the chart.
