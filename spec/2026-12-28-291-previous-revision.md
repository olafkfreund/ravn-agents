---
status: approved
issue: 291
author: olafkfreund
intent: intent/2026-12-28-291-previous-revision.md
---

# Specification for #291 — automatic Deployment recovery and bounded scale

## Design

### D1. What approval authorizes

Extend `ravn_core::Rollback` with `PreviousRevision { namespace, deployment }`. Use Serde's externally tagged form, e.g. `{"previous_revision":{"namespace":"payments","deployment":"web"}}`. The template can set this at the TOML root as `rollback = { previous_revision = { namespace = "{{ns}}", deployment = "{{app}}" } }` **before** opening any TOML table. Keep the two legacy string forms, their signing bytes and the missing-field default. The existing `CommandEnvelope::signing_payload` already includes `rollback`. Remove `Copy` and resolve and validate target parameters for both preview and signing. Display the target in the portal. Signing does not require cluster credentials.

For this policy require exactly one pod-template mutation, either `restart_deployment` or an explicit `rollout_undo`, on the signed target. Require a `deployment_state` verify and limit any precondition or read-only step to `deployment_state` on that target. Check declared placeholders and structure at template load, resolved Kubernetes identifiers and equality at render, and all of those concrete constraints again at execution after signature verification. Require at least `guarded` at both boundaries, including for a restart. Reject missing verify, multiple mutations, host/pod/node targets and scale-only commands. Restoring a pod template cannot undo a replica count. Host admission must recognize the rollback policy itself as Kubernetes-only.

### D2. Capture before mutation and identify the executor's write

After preconditions pass, the per-command `KubeExecutor` reads the named Deployment and lists its ReplicaSets. Require an unpaused live object with UID, resourceVersion, generation and positive revision R. Find exactly one controller-owned ReplicaSet at R whose pod template matches the Deployment after removing the controller's `pod-template-hash` label from the RS. Reject an unobserved generation, missing or ambiguous history, or inconsistent revision/template before writing. Save R and the Deployment's exact pre-write template in memory. This is the revision currently deployed at capture, even when the forward step is itself an explicit undo.

Condition the forward PATCH on the captured resourceVersion, including restart's current merge patch. Explicit undo may use #247's selection for its forward write but must use the captured Deployment, or prove its read has the same resourceVersion. Save the UID, generation and actual template from the successful PATCH response before polling verify. Require proof that the intended template changed under the same UID. Never derive that proof from a later GET. Any missing proof or uncertain forward-write response ends the step as failed and suppresses recovery.

### D3. When recovery may write

Keep one verify loop in `ravn_actuator::handle_command`. Its two terminal edges are a mismatch at the deadline and a read error. Both enter `perform_rollback`. Intermediate polling, admission or precondition refusal, failed steps and verify success bypass it. Add narrowly scoped executor operations for preparation and restoration, with an unsupported default for host executors. Consume the per-command snapshot once on the terminal path. The pull loop already records command IDs before dispatch, but its append-only ledger does not fsync and ignores read errors at startup. For this new policy, reuse the actuator's durable `ReplayLedger::claim` before dispatch in the Kubernetes binary, in a distinct subdirectory of its existing PVC (the ledger formats differ). One instance serves the shipped single executor process. A failed durable claim fails closed. Never resume compensation on redelivery or retry an ambiguous PATCH.

Read the Deployment again immediately before a restore. Require the captured UID, the generation and exact template acknowledged by the forward PATCH, and an unpaused live object. For the revision check, accept the source annotation R while the Deployment controller is catching up, or the expected successor R+1 with a unique owned RS at that revision matching the acknowledged template. Refuse any other revision, missing proof or a change away and back (generation advances). Allow status-only resourceVersion churn since the forward write. JSON Patch must test the resourceVersion from **this checked GET** and replace only `/spec/template` with the in-memory original. A modification between that read and PATCH makes the test fail. Never recalculate the recovery template from current history. Kubernetes assigns its own revision number when the saved template is restored.

### D4. Result and audit

Follow the existing `NixGeneration` convention. A successful restore PATCH yields `Failed` because the requested action failed verification. Report “restore applied” when the API accepts the patch. Workload health requires a separate observation. Refusal due to contention, a denied patch or an indeterminate response yields `Frozen` for human review. Preserve verify detail and observed state when available. Include namespace/name, UID, pinned R, disposition (applied/refused/failed/unknown) and a bounded reason in `ActionResult.detail`. Exclude pod specs, raw API bodies and credentials. Early refusals identify their phase and that recovery never ran. `db::record_remediation_result` already writes the complete result to `result_json` and the append-only `result` transition in one transaction. Test their equality and duplicate-report behavior without a new status, table or migration.

### D5. Relative scale bounds with the existing RBAC ceiling

Choose the relative-bound option from #247 D1. From a fresh `get_scale`, let C be the nonnegative desired replica count and N the requested count. Accept only `1 <= N <= MAX_SCALE_REPLICAS` (20), `N >= C` and `N <= max(1, 2*C)`, using widened arithmetic. Zero may bootstrap to one. Equality within the absolute cap succeeds without a PATCH. Missing or negative counts fail closed. For an increase, retain the read's resourceVersion in the scale patch. A conflict fails the step without retry. These limits apply equally when a differently named HPA targets the Deployment. A concurrent HPA scale invalidates the stale write.

This option does not discover HPAs or enforce their min/max. An in-bound manual change can be reconciled away by an HPA. A named HPA GET, including a 404, cannot establish whether any HPA targets the Deployment. The HPA points to its workload through `spec.scaleTargetRef` and can have any name. Complete namespace discovery would require the RBAC verb `list`. Choose a universal relative limit within the stated read ceiling and grant no HPA verb. Reuse #247's ReplicaSet `get,list`, Deployment `get,patch` and `deployments/scale` `get,patch` in raw and Helm installs. [Kubernetes HPA targeting](https://kubernetes.io/docs/concepts/workloads/autoscaling/horizontal-pod-autoscale/) · [Kubernetes API request verbs](https://kubernetes.io/docs/reference/access-authn-authz/authorization/#determine-the-request-verb)

## Alternatives rejected

- Looking up the “previous” ReplicaSet during recovery can select another operator's rollout. A fresh resourceVersion alone only guards the interval between that lookup and the write.
- Pinning at signing would require the control plane to read workload state. Command-local capture keeps the read and the guarded mutation at the same privileged boundary.
- Requiring the forward PATCH's resourceVersion at verify timeout would spuriously freeze deployments during normal status updates. UID, generation and template identify the change throughout verification.
- An HPA GET by guessed name gives a false negative for differently named autoscalers. Reading every HPA would expand executor RBAC, especially under the chart's ClusterRoleBinding. The relative limit needs only the scale read already made.

## Risks

A failed verify can restore an already unhealthy starting revision. If proof of ownership is lost, the operator sees `Frozen` and can inspect the workload. A crash after API acceptance but before reporting can leave the outcome unknown. Redelivery must never repeat the write. Scale limits apply per requested step and independently of the HPA's reconciliation interval. Upgrade executors and preview consumers before enabling a template with the new policy. Enable recovery only on templates whose authors declare it.

## Verification

- O1: Round-trip old and new wire forms and signing payloads, compare the rendered preview to a signed envelope, then alter the rollback target and confirm rejection. Validly signed cross-target, unsafe-tier and scale-only policies must also fail before any API write.
- O2: Drive a signed command through the real handler against a stateful mock API. Assert the exact saved template, target and one restore patch on terminal failure. Assert zero on nonterminal polling, success, precondition or step failure and replay.
- O3: Interleave another rollout during polling, object recreation and a conflict after the final GET. Verify its template survives, the result freezes and audit round-trips the pinned revision and reason. A status-only update may still restore.
- O4: Exercise the bounds, no-op and stale-version conflict against the mock scale resource. Place a differently named HPA on the workload, refuse an oversized increase, and race a valid increase with an HPA write. Check the executor's effective RBAC.
- O5: Extend the existing disposable k3d check. Have the manager run it through approval, the executor ServiceAccount, the API and Postgres before merge, recording the result and cleanup.
