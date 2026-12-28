---
status: approved
issue: 291
author: olafkfreund
spec: spec/2026-12-28-291-previous-revision.md
tiers:
  1: "heavy — signed authority for an automatic write and compatibility with issued commands"
  2: "heavy — command admission, replay and the verify failure boundary"
  3: "heavy — compare-and-swap across concurrent Deployment rollouts"
  4: "heavy — enforce live scale limits despite concurrent autoscaler writes"
  5: "standard — approval preview, stored audit detail and operator documentation"
  6: "heavy — test the privileged command path and real RBAC on a disposable cluster"
coders:
  1: codex # Signed model, renderer and compatibility cases can be checked together.
  2: codex # Check admission and rollback dispatch independently of a live cluster.
  3: codex # Isolate and test the concurrent write cases against a stateful API.
  4: codex # Independent scale subresource changes with their own stateful checks.
  5: codex # Independent portal and audit checks once the wire format is available.
  6: codex # Implement the e2e extension. The manager runs the live check.
reviewers:
  - agy (plan) # Check the signed scope, revision ownership and sufficiency of the RBAC.
  - agy (diff) # Compare actual writes, recovery outcomes and evidence with this plan.
files:
  - intent/2026-12-28-291-previous-revision.md
  - spec/2026-12-28-291-previous-revision.md
  - plan/2026-12-28-291-previous-revision.md
  - crates/ravn-core/src/remediation.rs
  - crates/ravn-actuator/src/lib.rs
  - crates/ravn-server/src/remediation.rs
  - crates/ravn-server/src/api.rs
  - crates/ravn-k8s/src/executor.rs
  - crates/ravn-k8s/src/bin/ravn-k8s-executor.rs
  - crates/ravn-k8s/tests/fixtures/previous-revision/*.json
  - portal/src/lib/api.ts
  - portal/src/lib/api.test.ts
  - portal/src/pages/RemediationRecord.tsx
  - examples/remediation-templates/alert-deployment-scale-up.toml
  - docs/kubernetes-install.md
  - docs/upgrading.md
  - docs-techdocs/kubernetes-install.md
  - docs-techdocs/upgrading.md
  - scripts/e2e-k8s.sh
  - scripts/e2e-k8s.compose.yml
dependencies: []
---

# Implementation plan for #291 — pinned Deployment rollback and bounded scale

Use the signed policy to select one Deployment and capture its current revision at execution time. A verify failure authorizes one conditional template replacement. The command remains failed even when Kubernetes accepts that patch. Bound scale requests separately at the scale subresource.

## Done when

| Outcome | Proven by | When |
|---|---|---|
| O1 Approval signs the displayed Deployment recovery target and invalid combinations are rejected before writes | Legacy signing-byte fixtures, preview equality, signature tamper and validly signed target-mismatch tests | pre-merge |
| O2 Terminal verify failure restores exactly the saved template at most once | Signed stateful API sequence, write counts for each exit path and replay after reopening the ledger | pre-merge |
| O3 A concurrent rollout survives and the action result and audit describe the actual recovery disposition | UID, generation, revision and late-patch conflict tests plus PostgreSQL result and transition comparison | pre-merge |
| O4 All scale increases obey the live relative bound, absolute cap and optimistic lock, including with an HPA present | Stateful autoscaler interleaving, boundary and no-op tests in step 4 | pre-merge |
| O5 The manager reproduces pinned restore and scale refusal with shipped RBAC on k3d | Extended authenticated e2e, effective-permissions checks, API history and cleanup evidence | pre-merge |

## Steps

1. `crates/ravn-core/src/remediation.rs:381`, `crates/ravn-server/src/remediation.rs:531` and `crates/ravn-actuator/src/lib.rs:183`. Add the externally tagged `Rollback::PreviousRevision { namespace, deployment }`. Preserve the exact bytes for `"none"`, `"nix_generation"` and the existing default. Remove `Copy`, resolve declared placeholders in rollback for both preview and signing, and include the rollback in the guarded risk floor. Validate the template shape and rendered addresses. Require one mutating restart or explicit rollout undo, a DeploymentState verify, and only DeploymentState reads on the same target, including preconditions. Reject a scale, another write, mixed targets or an empty/invalid Kubernetes identifier. Put the shared resolved-policy check on the already exported `Rollback` type and return the existing `RenderError`. Call it from the renderer and, in step 2, from the executor. Keep the workspace buildable by initially rejecting the new policy at handler entry before writes until step 2 supplies its guarded path → verify by `cargo test --locked -p ravn-core -p ravn-server -p ravn-actuator`. Include canonical legacy signing bytes, tamper after signing, cross-target re-sign, missing verify and preview-to-envelope equality with actual parameter values.
   Red check: Add `previous_revision_wire_round_trip` using a literal JSON object and the existing `Rollback` type. Run `cargo test --locked -p ravn-core --lib previous_revision_wire_round_trip` before adding the variant. Deserializing a valid target must fail with an unknown variant before the fix and round-trip unchanged afterward.
   Deps: none
   Traps: The server copies `template.rollback` in two paths. Rust's externally tagged struct variant must coexist with legacy string variants. Put the example rollback declaration at the root of TOML, before any tables.
   Skills: none

2. `crates/ravn-actuator/src/lib.rs:65,183,311` and `crates/ravn-k8s/src/bin/ravn-k8s-executor.rs` at the dispatch closure. Revalidate the signed policy, tier, read-only checks, all names and target equality after signature/expiry checks. Host socket admission also recognizes the rollback variant as Kubernetes-only. Add executor preparation after all preconditions and before the first write, and a single consuming restore operation at the two existing terminal verify branches. Default unsupported preparation rejects before a step. The binary uses one command-local KubeExecutor and, for this policy, claims the command ID and expiry with the existing durable `ReplayLedger` on its credential PVC after identity/signature admission. Create a separate subdirectory under `cred_dir` with `create_dir_all`, sync its parent directory, and open one shared ledger before starting the pull loop. Run the blocking setup and each fsync-backed claim via `tokio::task::spawn_blocking`. Only `Ok(true)` enters the handler. For `Ok(false)` return `Frozen` with a bounded “already claimed or expired; prior outcome unknown” detail. A claim I/O or task error returns a dispatch error, which `process_command` reports as `Failed` before any Kubernetes write. Preserve legacy handling. Distinguish an unapplied step from a verify failure, and preserve observed state. Map accepted compensation to `Failed` and a conflicted, failed or ambiguous restore to `Frozen`. Include pinned revision, namespace/name, UID and disposition with bounded diagnostic text → verify by `cargo test --locked -p ravn-agent -p ravn-actuator -p ravn-k8s`. Cover signature/expiry, wrong agent, invalid target, precondition refusal/error, preparation or step error, transient verify mismatch, success, terminal timeout and terminal read error. Reopen the durable ledger and replay the same command ID. A failed ledger write must produce zero mutations.
   Red check: Add a signed, valid PreviousRevision command with a successful forward step and terminal verify mismatch against a recording executor that can prepare and restore. Run `cargo test --locked -p ravn-actuator --lib previous_revision_restores_on_terminal_mismatch`. Step 1 rejects the command at entry. Require `Failed`, the verify observation and one restore call. Also assert the status and zero additional writes for both durable claim refusals above.
   Deps: 1
   Traps: The agent's existing ledger appends UUIDs without fsync. The actuator ledger atomically persists UUID plus expiry. Never open one at the other's path. Never call the existing generic RolloutUndo capability as the verify-failure handler. Keep the NixGeneration tests green.
   Skills: none

3. `crates/ravn-k8s/src/executor.rs:211,323,363,400`. Capture a live unpaused Deployment and a unique controller-owned ReplicaSet at its current positive revision R. Require UID, resourceVersion, observed generation and equal templates after removing only the RS hash label. Fail before the forward write on inconsistent or ambiguous capture. Hold the Deployment's original template in command-local memory. Guard the restart or explicit undo PATCH with that captured version. Take the authoritative UID, new generation and changed template from the successful write response. Missing proof fails the step. On terminal verify failure consume the snapshot. Compare live UID, generation and exact template to that receipt. Require a live unpaused Deployment and revision R or the reconciled R+1 backed by the matching owned RS. Refuse unrelated revision changes. JSON Patch tests the version of that last checked GET and replaces only `/spec/template` with the saved original. Do not retry a refused, conflicted or ambiguous write → verify by `cargo test --locked -p ravn-k8s --lib previous_revision` against a stateful `tower::service_fn` patterned on `node_scheduling_transitions_and_no_ops`. Drive the real handler using pre-signed test-only envelopes for both RestartDeployment and RolloutUndo and a public keyring fixture read through the existing keyring loader. Sign the fixtures with `expires_at = 9999-12-31T00:00:00Z` and `verify.timeout_s = 0` for an immediate terminal mismatch. Keep transient polling coverage in step 2. The mock must apply patch preconditions, update generation, revision and resourceVersion, and count attempted and accepted writes.
   Red check: Run `cargo test --locked -p ravn-k8s --lib previous_revision_restores_pinned_template` with the step 2 handler and the C→B scenario below. Default unsupported preparation produces zero writes. Require one accepted forward PATCH and one restore PATCH returning the exact template C.
   Deps: 2
   Traps: In a history A, B, C, start at C and explicitly undo to B. After the controller acknowledges the forward write, prune the starting ReplicaSet from the mock history. Make verify fail and assert the exact saved template C is restored once. A fresh history lookup would now pick a different template. Cover unrelated RS owners, missing/ambiguous history, capture-to-write conflict, status-only churn, changed revision, same-name replacement, change away and back, and a race between final GET and PATCH. An API error after possible acceptance must freeze without a second attempt. Store only public verification material with the tests.
   Skills: none

4. `crates/ravn-k8s/src/executor.rs:302,434` and the scale example. Validate absolute bounds before dispatch and at the execution entry. Read Scale.spec.replicas and its resourceVersion. For observed C and requested N enforce `1 <= N <= min(20, max(1, 2*C))` and `N >= C`. Use the existing `MAX_SCALE_REPLICAS` constant and widened arithmetic. Treat zero to one explicitly. Reject missing/negative counts, skip the PATCH on equality, retain the version on increases, and surface conflicts without retry. Document this per-step limit in the example → verify by `cargo test --locked -p ravn-k8s --lib scale`. Test 0→1, 0→2, 1→2, 1→3, 10→20, 11→21, scale-down and equality. Use a stateful mock with an HPA named `traffic` targeting `web`. Refuse 2→5 with zero scale PATCHes. For a valid 2→4 request, let the HPA raise the live count to 6 between GET and PATCH and assert that the version conflict preserves 6.
   Red check: Add `scale_refuses_oversized_increase` and run `cargo test --locked -p ravn-k8s --lib scale_refuses_oversized_increase`. With C=2 and N=5 the current executor sends a scale PATCH. Require a refusal and zero PATCH attempts.
   Deps: none
   Traps: A named HPA GET cannot discover arbitrary targets. This design chooses relative bounds regardless of HPA presence. An HPA may subsequently reconcile an accepted increase. Do not expand raw or Helm RBAC, or allow a scale-only command to use pod-template recovery.
   Skills: none

5. `portal/src/lib/api.ts:365`, `portal/src/pages/RemediationRecord.tsx:81`, and `crates/ravn-server/src/api.rs:5773`. Render the legacy strings or a plain-language rollback target with namespace/name. Exercise the new form in the portal tests. Extend the existing first-result audit test with applied, refused and failed rollback results. Compare command ID, status, verify observation and detail in the stored result and its append-only transition. A duplicate report must preserve the first result. Document supported template combinations, status semantics, relative scale limits, current RBAC, executor/portal-first upgrade and downgrade order in the install and upgrade guides. In the install guide explain that the raw `ravn-executor-deployment-restarter` Role alone lacks ReplicaSet reads. For `restart_deployment` with `previous_revision`, bind `ravn-executor-rollout-undoer` in each target namespace for its existing ReplicaSet `get,list` and Deployment `get,patch` permissions. The full manifest already binds it. Sync the TechDocs copies → verify by `pnpm --dir portal test`, `pnpm --dir portal build`, `cargo test --locked -p ravn-server transitions_keep_the_first_result -- --ignored` against disposable PostgreSQL with DATABASE_URL set, and `scripts/techdocs-sync.sh`.
   Deps: 1, 2, 4
   Traps: Rendering the new JSON object directly as a React child breaks preview. The server's result transaction already serializes the full ActionResult into both records. Do not log pod templates or raw Kubernetes error bodies.
   Skills: none

6. `scripts/e2e-k8s.sh` and its compose override. Extend the existing authenticated control-plane/k3d/executor run with test-only templates in the temporary mounted templates directory. Drive the signed command through proposal, preview, approval, pull and result reporting. Seed a healthy Deployment in ravn-test, wait for its owned RS, and record its UID, revision and complete template. Restart it with PreviousRevision and an intentionally unsatisfied DeploymentState verify. Allow time for reconciliation. Assert the restore was applied, the original template returns exactly, and the API reports Failed with one matching result transition. In a second run insert another rollout during verify, wait for Frozen and confirm the other template survives. Exercise a relative-bound refusal on a distinct HPA-managed Deployment, with a stable HPA range so it cannot change the observed count during this case. Record the effective RBAC under the executor identity → verify by `bash -n scripts/e2e-k8s.sh` and the manager-run command under Tests.
   Red check (manager): In a disposable copy of the step 1 source tree, overlay only the two extended e2e harness files from step 6. Run `E2E_CLUSTER=ravn291-red E2E_PROJECT=ravn291red E2E_IMAGE=ravn291-k8s:red bash scripts/e2e-k8s.sh` there so Docker builds the step 1 binaries. Confirm the signed restart was approved and rejected by the temporary handler guard and the restore-applied assertion fails. An infrastructure failure does not count. Run the same harness against the completed implementation under Tests for green.
   Deps: 3, 4, 5
   Traps: Scope triggers to the test workloads. Set an isolated kubeconfig before cluster creation. Use bounded polling, record the observed forward write before injecting the competing rollout, and keep cluster/Compose cleanup on the existing EXIT trap, including assertion failures.
   Skills: none

## Tests

For each heavy step record the failing regression against the preceding behavior and the passing result after implementation. Run the named focused checks, then `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings` and `cargo test --workspace --locked`. The live PostgreSQL test runs explicitly because the workspace suite skips ignored tests.

The manager runs `E2E_CLUSTER=ravn291-e2e E2E_PROJECT=ravn291 E2E_IMAGE=ravn291-k8s:e2e bash scripts/e2e-k8s.sh` on a disposable Docker/k3d host with those names free. Verify the exact restored template and audit by command ID. Record forward and recovered template identities, pinned revision, disposition, scale result and cleanup. On the raw executor ServiceAccount check deployments get/patch, replicasets get/list and deployments/scale get/patch in ravn-test. Confirm denial of HPA writes, ReplicaSet writes and Deployment update/delete. Inspect `helm template` with executor enabled for the same verbs and no new HPA reads. The cluster check is pre-merge and belongs to the manager.

## Rollback

Disable affected templates first and let in-flight commands finish or expire before downgrading readers. Then revert executor and server changes. Keep the PVC replay ledgers and recorded result/audit history. Reverting the binaries does not reverse any already accepted Kubernetes patch. Inspect the recorded UID and live template before any operator recovery.

## Post-merge

No production deployment or live command is required to close this issue.

## Deviations

None recorded.

## Evidence

- 1 red: `cargo test --locked -p ravn-core --lib previous_revision_wire_round_trip` → unknown variant `previous_revision`, expected `none` or `nix_generation`.
- 1: `cargo test --locked -p ravn-core -p ravn-server -p ravn-actuator` → passed, including legacy signing bytes, policy rendering and signature tampering.
- O1: `cargo test --locked -p ravn-core -p ravn-server -p ravn-actuator` → concrete preview matched the signed target, altered signatures and invalid scopes were rejected.
- 2 red: `cargo test --locked -p ravn-actuator --lib previous_revision_restores_on_terminal_mismatch` → left: Rejected ("previous_revision unsupported"), right: Failed.
- 2: `cargo test --locked -p ravn-agent -p ravn-actuator -p ravn-k8s` → passed, including signature, target, precondition, terminal verify, durable claim refusal and failed claim checks.
- 3 red: `cargo test --locked -p ravn-k8s --lib previous_revision_restores_pinned_template` → preparation failed: previous_revision unsupported; attempted patches 0, expected 2.
- 3: `cargo test --locked -p ravn-k8s --lib previous_revision` → all three signed stateful suites passed, including C→B→C after pruning C, conflicts, lost receipts and ambiguous acceptance.
- O2: `cargo test --locked -p ravn-k8s --lib previous_revision` → one accepted forward patch and one exact restore for restart and undo. The step 2 durable ledger test dispatched once across reopen.
- 4 red: `cargo test --locked -p ravn-k8s --lib scale_refuses_oversized_increase` → 2 to 5 accepted with 1 PATCH attempts.
- 4: `cargo test --locked -p ravn-k8s --lib scale` → 3 passed, covering bounds, missing and negative counts, no-op and stale resourceVersion.
- O4: `cargo test --locked -p ravn-k8s --lib scale` → 2→5 refused without a patch and the traffic HPA retained 6 replicas after the conflicting 2→4 request.
- 5: `pnpm --dir portal test` → 17 passed, including the plain-language rollback target and legacy strings.
- 5: `pnpm --dir portal build` → production build passed.
- 5: `scripts/techdocs-sync.sh` → both updated guides match their canonical copies.
- 5: `cargo test --locked -p ravn-server transitions_keep_the_first_result --no-run` → PostgreSQL audit test compiled.
- O3: `cargo test --locked -p ravn-k8s --lib previous_revision` → signed contention and ambiguous-write cases passed, including preservation of the competing template. Live result and transition comparison: see the manager k3d line for step 6.
- 6: `bash -n scripts/e2e-k8s.sh && shellcheck scripts/e2e-k8s.sh` → passed.
- 6: `helm lint deploy/helm/ravn && bash scripts/test-helm-networking.sh && bash scripts/test-helm-template-keys.sh` → passed. The rendered executor ClusterRole has exactly the four existing pod, Deployment, ReplicaSet and scale rules.
- 6: `ravn-server templates test` → each of the three generated templates matched its scoped fixture event, rendered the expected target and required approval.
- O5: `bash -n scripts/e2e-k8s.sh` → harness syntax passed. Live red and green: see the manager k3d lines for step 6.

Workspace checks passed with `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings` and `cargo test --workspace --locked` (742 passed, 115 ignored).

**Manager runs.** Run the following from this worktree. Set `DATABASE_URL` to the disposable PostgreSQL database. The red source copy under `target/` contains the approved base, step 1 implementation and the final two e2e harness files.

```bash
export CARGO_TARGET_DIR="$PWD/target" CARGO_BUILD_JOBS=4
nice -n 19 cargo test --locked -p ravn-server transitions_keep_the_first_result -- --ignored
(cd target/291-step1-red && E2E_CLUSTER=ravn291-red E2E_PROJECT=ravn291red E2E_IMAGE=ravn291-k8s:red bash scripts/e2e-k8s.sh)
E2E_CLUSTER=ravn291-e2e E2E_PROJECT=ravn291 E2E_IMAGE=ravn291-k8s:e2e bash scripts/e2e-k8s.sh
```

The expected red reaches approval and reports the step 1 rejection before failing the restore-applied assertion. Record the observed failure as the step 6 red evidence when it runs. The green harness prints the command IDs, template digests, pinned revisions, dispositions, effective permissions and cleanup.
- 6 red: `(cd target/291-step1-red && E2E_CLUSTER=ravn291-red E2E_PROJECT=ravn291red E2E_IMAGE=ravn291-k8s:red bash scripts/e2e-k8s.sh)` → exit 1, `{"result_status":"rejected","detail":"previous_revision unsupported"}` then `FAIL: ... expected failed with restore applied` (manager, k3d)
- 6: `E2E_CLUSTER=ravn291-e2e E2E_PROJECT=ravn291 E2E_IMAGE=ravn291-k8s:e2e bash scripts/e2e-k8s.sh` → exit 0. recovery-applied: `failed`, verify failed and the final template hash equals the pinned original (`1e2dd0af…`). recovery-competing: `frozen`, the competing rollout is kept (final `3d0530fd…`, not the original `8047041f…`). relative-scale: `requested 5 replicas exceeds per-step limit 4 from 2`. Chart acceptance PASS (manager, k3d)
- 5: `DATABASE_URL=<disposable Postgres 17> cargo test --locked -p ravn-server transitions_keep_the_first_result -- --ignored` → 1 passed; `cargo test -p ravn-server -- --ignored` → 113 passed (manager)
- 6: after merging main (#290 cleanup_tmp; `cleanup_root` now takes `&Rollback` because #291 made `Rollback` non-Copy), `cargo test --workspace` → 753 passed, 0 failed; `cargo test -p ravn-server -- --ignored` on Postgres 17 → 113 passed (manager)
- 6: after merging main (#289 drain; Codex resolved the 12 hunks keeping both features, manager-verified), `E2E_DRAIN=1 bash scripts/e2e-k8s.sh` → exit 0: recovery-applied `failed` and restored, recovery-competing `frozen`, relative-scale refused (5 > limit 4 from 2), drain blocked by PDB then succeeded (`evicted=1 skipped=2`), uncordon succeeded, `PASS: real PDB refusal, freshly approved drain, separate uncordon and grant revocation`; `cargo test --workspace` → 762 passed (manager, k3d)

## Review triage


- agy-plan r1: 5 findings
- agy-plan r1 F1 Concrete red checks for heavy steps 1, 2, 3, 4 and 6, including a baseline for the live test => fixed (plan step 6)
- agy-plan r1 F2 Public entry point for shared policy validation => fixed (plan step 1)
- agy-plan r1 F3 Durable ledger directory, blocking I/O and admission outcomes => fixed (plan step 2)
- agy-plan r1 F4 Expiry and verify deadlines for signed restart and undo fixtures => fixed (plan step 3)
- agy-plan r1 F5 ReplicaSet read permissions for restart with recovery => fixed (plan step 5)
- agy-diff r1: 1 finding
- agy-diff r1 F1 stale "pending" wording on the O3 and O5 evidence lines and the triage note => fixed (they point to the manager's k3d red/green and Postgres lines)
