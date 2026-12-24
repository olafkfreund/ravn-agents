---
status: approved
issue: 179
author: olafkfreund
---

# Intent: Connect the Kubernetes command path

## Problem

Ravn can detect a CrashLooping pod, propose a fix and record a human's
approval, but the fix never reaches the cluster.

- The control plane only queues signed commands for agents to pull over HTTP.
  The in-cluster executor listens on a NATS subject instead
  (`crates/ravn-k8s/src/command_loop.rs:58-63`), and nothing publishes there
  or reads its results.
- The shipped manifests cannot start the executor: the runtime image does not
  contain its binary (`Dockerfile:14-17`), and the Helm template calls a binary
  and an environment variable that do not exist
  (`deploy/helm/ravn/templates/executor.yaml`).
- Even with the transport fixed, the heal would not work. Commands are queued
  for the agent ID on the detection event, which is the controller's ID, not
  the executor's. The executor reports a pod's phase, which is `Running` for a
  crash-looping pod, while the templates require `CrashLoopBackOff`
  (`crates/ravn-k8s/src/executor.rs:129-178`, `templates/k8s-pod-restart.toml`).
- Nothing stops it from deleting a pod that no controller would recreate.
- CI checks detection only (`scripts/e2e-k8s.sh`), so none of this showed.

So #146 is not done in practice, and the #158 cluster heal proof is blocked.

## Proposed outcome

- **O1.** An approved Kubernetes remediation is carried out by the in-cluster executor, and its result appears on the remediation record.
- **O2.** In CI, on a real (k3d) cluster, a CrashLooping pod is healed after a human approval and the record reads `succeeded`.
- **O3.** The executor fetches and reports commands only with its own per-agent token; it needs no operator-copied signing key and takes no commands from NATS.
- **O4.** The executor never deletes a pod that nothing would recreate, and does not report success while the replacement is missing or crash-looping.
- **O5.** The shipped runtime image, Helm chart and raw manifests start the executor as the docs describe.

## Affected users and systems

- Operators who run the executor in a cluster. No working install exists
  today, so changing its settings breaks nobody's working setup.
- `ravn-k8s` (executor binary), `ravn-agent` (shares its pull client), the
  deploy manifests, CI's k3d job and the Kubernetes docs.
- The `ravnd` host agent must behave exactly as before.

## Constraints

- Builds on #169 PR C (the durable command queue), so the branch is stacked on
  `fix/169-pr-c-transactional-store`.
- No new way for the control plane to deliver commands, and no weaker
  authentication than the host agent has.
- The executor stays opt-in and disabled by default in the Helm chart.
- The server code is not changed.

## Open questions

None. The owner pre-approved the recommended decisions, recorded in the spec.
