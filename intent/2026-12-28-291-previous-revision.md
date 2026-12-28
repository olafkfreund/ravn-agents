---
status: approved
issue: 291
author: olafkfreund
predecessor: plan/2026-12-25-247-k8s-rollback.md
---

# Intent for #291 — restore the Deployment revision a failed command displaced

## Problem

An operator can approve a `rollout_undo` step today. It selects the highest owned ReplicaSet revision below the Deployment's current revision. Calling that step again after a verify failure could undo somebody else's rollout. The only automatic recovery in `handle_command` today restores a NixOS generation. Separately, one Kubernetes scale step can take a workload from one replica to twenty, even while an autoscaler is active. [Issue #291](https://github.com/olafkfreund/ravn-agents/issues/291) follows [#247 design D1](../spec/2026-12-25-247-k8s-rollback.md#d1-scope).

## Proposed outcome

- **O1.** Approval shows and signs an explicit recovery policy for one named Deployment. The executor rejects a mismatched target or ineligible command before a write. Existing signed policies still verify.
- **O2.** A terminal verify failure can restore the exact pod template serving as the command's starting revision at most once. Failed admission, preconditions or steps, successful verification and redelivery produce zero recovery writes.
- **O3.** An intervening rollout, recreated Deployment or conflicting patch leaves the other writer's change intact. The action result and its audit transition identify the pinned revision, the verify failure and whether the restore was applied, refused or failed.
- **O4.** Each scale-up is bounded against the live replica count, including on autoscaled workloads, and stays within the absolute cap of 20. Checking a stale count cannot lower capacity.
- **O5.** A stateful Kubernetes API test demonstrates the write counts and races. The manager can reproduce a signed failure and restore, and a scale refusal with an HPA present, on a disposable k3d cluster using the shipped executor permissions.

## Affected users and systems

Template authors, approvers and incident responders use the preview and result history. The control plane signs the policy, the in-cluster executor holds the short-lived recovery target, and the Deployment controller reconciles the restored template. Operators scaling small workloads will see some previously accepted increases refused.

## Constraints

Recovery is opt-in. The approval covers the namespace, Deployment and kind of recovery. The executor must capture the target before its first mutation, verify it still owns the change before restoring, and keep pod templates out of audit detail. Reuse the existing Deployment patch, ReplicaSet reads and scale subresource permissions. Keep host rollback and the existing guarded approval policy compatible.

## Open questions

None required for the relative-bound design. HPA discovery by target would require a separate RBAC decision described in the spec.
