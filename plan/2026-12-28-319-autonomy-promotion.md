---
status: approved
issue: 319
spec: spec/2026-12-28-319-autonomy-promotion.md
tiers:
  1: "heavy — historical evidence and negative outcomes determine eligibility"
  2: "heavy — policy ordering, scope and capabilities bound the authority a human may sign"
  3: "heavy — protected API and the read-only boundary need live enforcement tests"
  4: "standard — generated client, portal evidence view and operator workflow"
coders:
  1: codex # Independently testable PostgreSQL evidence query.
  2: codex # Independent policy and template tests with an in-memory rules fixture.
  3: codex # Integrate completed evidence and policy steps, with an independent HTTP check.
  4: codex # Independently checkable portal work against the finished GET contract.
reviewers:
  - agy (plan) # Check evidence provenance, write boundaries and scope against existing policy.
  - agy (diff) # Verify the implementation, PostgreSQL counterexamples and signed-policy handoff.
files:
  - intent/2026-12-28-319-autonomy-promotion.md
  - spec/2026-12-28-319-autonomy-promotion.md
  - plan/2026-12-28-319-autonomy-promotion.md
  - crates/ravn-server/src/db.rs
  - crates/ravn-server/src/config.rs
  - crates/ravn-server/src/policy.rs
  - crates/ravn-server/src/remediation.rs
  - crates/ravn-server/src/state.rs
  - crates/ravn-server/src/main.rs
  - crates/ravn-server/src/api.rs
  - portal/openapi.json
  - portal/src/api/schema.d.ts
  - portal/src/lib/api.ts
  - portal/src/lib/api.test.ts
  - portal/src/App.tsx
  - portal/src/pages/Remediations.tsx
  - portal/src/pages/PromotionSuggestions.tsx
  - docs/upgrading.md
  - docs-techdocs/upgrading.md
dependencies: []
---

# Suggest a scoped auto rule from verified remediation history

[Predecessor spec](../spec/2026-12-28-319-autonomy-promotion.md)

## Done when

| Outcome | Proven by | When |
|---|---|---|
| O1 Configured N distinct named-human approvals verified and effective in one window and scope qualify. | Fixed-clock live PostgreSQL fixtures and startup threshold tests in step 1. | pre-merge |
| O2 Failures, freezes, rollbacks, recurrence, policy conflicts and unsafe actions suppress advice. | Live veto matrix in step 1, policy round-trip tests in step 2 and integration in step 3. | pre-merge |
| O3 A viewer gets the exact rule, placement, time window and traceable command IDs through the API and portal. | Typed HTTP contract and a seeded portal drill in steps 3 and 4. | pre-merge |
| O4 Reading advice leaves execution, policy, controls and audit intact. Adoption requires a human-signed policy file. | Live GET under read-only database permissions, before/after checks, signed-reload regression and operator walkthrough. | pre-merge |

## Steps

1. **Select evidence and vetoes from PostgreSQL.** In `crates/ravn-server/src/config.rs` near `soak_secs` and `Config::from_env`, parse `RAVN_PROMOTION_MIN_SUCCESSES` (default 10, range 1–1000) and `RAVN_PROMOTION_WINDOW_DAYS` (default 30, range 1–90). Invalid explicit settings fail startup. Beside `db.rs::portal_outcomes` and `outcomes_between` implement a read-only query with bound parameters, one database UTC end time, a five-second statement timeout and a consistent snapshot across all reads. Read the fleet freeze in this snapshot with `SELECT EXISTS (SELECT 1 FROM control_state WHERE id = 1 AND "freeze")`, matching command polling when the control row is absent. Propagate query errors. Return the interval, threshold, ordered eligible groups, counted command/proposal IDs and just the internal fields needed for the step 2 checks.
   - Join `remediation_records`, `remediation_commands`, triggering `events` and `remediation_transitions`. Use the composite proposal key where available. Determine a single event by event ID, agent and host. Pin the exact workload namespace from its payload. Non-workload events have no policy namespace. Never substitute current labels or infer the namespace from the template's choice of parameter names.
   - Positive cohort: command `completed_at` in UTC `[start,end)`, recorded policy `approve`, approved decision and matching signed envelope with the same named-human identity (`user:<nonempty subject>`), matching command, agent, template/version, tier and successful outcome. Require an issued verify check and a present observed state equal to its expected value, nonempty fault signature, and stored `soaking` with `soak_until < end`. Group by template/version, tier, literal host and namespace. Count distinct command IDs. Pending, soaking, old incomplete positives, preliminary approvals, duplicate reports and shared/auto approvals earn zero.
   - Veto at host/template/namespace scope across **all** approvers and versions before applying the threshold. Match any completion in the interval with `failed`, `frozen`, `precondition_failed`, `rejected`, `unverifiable`, or direct `nix_rollback` / `rollout_undo` steps. Failed verification with recovery returns failed/frozen, regardless of the detail text. Include `recurred` on an in-window completion or a `recurred` transition with server timestamp `at` in the interval on an older completion. Ambiguous terminal outcomes veto all potentially matching scopes. Unexecuted proposals are never counted as command results.
   - In live tests reuse `remediation::tests::migrated_scratch_db`, production approval/result and `mark_recurrence` paths where applicable, and fixed time bounds. Seed 9/10/11, two hosts, two workload namespaces, two versions, a missing event, first/second approval and duplicate delivery. Cover both interval endpoints, soak equality, empty fault signature, a succeeded command with no verify, mismatched observed state and a prior-version automated failure. Independently add each veto to an otherwise qualifying group, including a successful direct rollback, a returned fault on the last soak instant and a late recurrence of an older command. Check exact UUID sets and that an unrelated scope still qualifies.
   - → verify by `cargo test -p ravn-server promotion_config` and `cargo test -p ravn-server promotion_evidence -- --ignored` on Postgres 17. Capture red with ten otherwise qualifying commands, one lacking verify, before implementing the verified-count predicate.
   - Deps: none.
   - Traps: `effective` is derived; see `db.rs::EFFECTIVENESS_SQL`, `record_remediation_result` and `mark_recurrence`. Server completion/transition times determine window membership. The agent's finish time anchors #234's existing soak. Do not filter to human successes before looking for vetoes or use an inner event join that silently drops adverse history.
   - Skills: none.

2. **Prove a narrow rule would change the declarative decision.** In `policy.rs` beside `PolicyRule::matches` and `Policy::decide`, render a TOML `[[rule]]` via the existing serializer. Serialize only literal host, template, optional workload namespace, safe tier and auto decision in the suggestion. Use a suggestion-local representation so the shared `PolicyRule` serialization stays compatible. Reject empty identifiers and glob metacharacters `*` and `?`. Derive the one-based insertion point from the ordered policy using the existing matcher semantics. Skip disjoint rules. Abstain when a possibly matching label selector prevents proving the decision. The first remaining match must be approve; insert immediately before it. Append on implicit default approval. Suppress raw auto and forbid, including auto temporarily downgraded by runtime controls.
   - In `remediation.rs` beside `preview_steps`, validate the current template's ID, version, source, tier, steps, checks and recovery against each counted envelope using the stored parameters. Suppress on missing template, different issued instructions or incomplete evidence. Use template validation and `Capability::min_risk_tier` on all capability positions, regardless of the claimed tier. Exclude direct rollback steps. Only safe is auto-executable. Guarded and dangerous never produce advice. Keep runtime evaluation, second-approver controls and blast limits on their existing paths.
   - → verify by `cargo test -p ravn-server promotion_rule`. Capture red for a wildcard-bearing identifier or earlier forbid before implementing the rejection. Check that the rendered rule omits the `labels` key, including an empty labels table. Parse the rendered fragment back as a real `Policy`; insert it into an ordered policy fixture and check that only the intended target changes. Cover default append, broad approve, earlier label/namespace exceptions, disjoint rules, quoted strings, already auto with the switch off, two versions, mismatched instructions, guarded templates and a dangerous capability in a mis-tiered fixture.
   - Deps: none. Use real rule, envelope and template types and synthetic target values for this pure check.
   - Traps: `policy_decision` on a proposal is an evaluated decision. The active policy's raw first match determines placement. #230 scopes on host, template, labels, namespace and tier. Neither template version nor absence of a namespace is a policy selector. Scope without namespace is valid only for the non-workload template source. #235 provides the existing dry run.
   - Skills: none.

3. **Serve a protected GET.** Wire validated thresholds through `main.rs`, `state.rs::AppState` and `api.rs::tests::test_state`. Beside `api.rs::get_outcomes`, add `GET /api/remediations/promotion-suggestions`, its utoipa schema/registration, router entry and coverage in both `PORTAL_PATHS` and the concrete path list in `portal_routes_enforce_auth_and_serve_reads`. Exercise the latter with its unseeded control table. Take one loaded `state.rules.snapshot()` to check applicability and placement. The database supplies all historical evidence. Suppress while fleet freeze is active. No client-supplied thresholds. Use the normal API error for read failure or timeout.
   - Response: UTC `start`, `end`, `min_successes`, `window_days`, `suggestions`. Each entry has template ID/version, exact scope, tier, total successes, all counted `{command_id, proposal_id}` pairs, `rule_toml` and nullable one-based `before_rule`. Order by group key, then command ID. Return an empty list for a healthy read with no candidates. Never expose envelope contents, approver identities or result detail.
   - Test the real router against seeded live data. Compare the count, UUIDs, placement and parsed rule. Confirm viewer/operator/admin read access, unauthenticated 401, agent 403, admin POST 405, and a database error distinguishable from empty evidence. After seeding, use a read-only database session/pool for the GET; repeat the call and compare record, command and control contents, audit counts and end hashes for all three tables in `audit.rs::TABLES`, and the active rules snapshot. Include a reload changing the policy to forbid between requests and a full window with the fleet currently frozen.
   - Regenerate `portal/openapi.json` and `portal/src/api/schema.d.ts` from this server with `pnpm --dir portal fetch:openapi` and `pnpm --dir portal gen:api` (`VITE_API_PROXY` points at the local fixture server).
   - → verify by `cargo test -p ravn-server promotion_api -- --ignored`, `cargo test -p ravn-server portal_routes -- --include-ignored`, `cargo test -p ravn-server rbac_by_route` and `cargo test -p ravn-server reload_signed_rules_fail_closed_and_audit_before_swap -- --ignored`. Capture red by requiring viewer GET 200 on a populated fixture before registering the route.
   - Deps: 1, 2.
   - Traps: A read cannot enqueue, approve, write an audit row, sign files, or call `rules::reload`. Chain heads already track human decisions and rule reloads. Preserve the existing admin-only audit export boundary. Signing keys live outside this read handler.
   - Skills: none.

4. **Show the evidence and document adoption.** Add `PromotionSuggestions.tsx` beside `Outcomes.tsx`, expose `/remediations/promotion-suggestions` in `App.tsx`, link from `Remediations.tsx`, and call the generated GET from `lib/api.ts`. In `portal/src/lib/api.test.ts`, use `mockRead` to check the authenticated GET path, an empty suggestions response and rejection on read failure. Display eligibility threshold, observed UTC interval, template/version and exact scope, the complete rule as escaped selectable text, insertion point, count and all command IDs linked to their proposal detail pages. Render loading, error and empty states separately. Use the existing record page and its transition timeline for verification.
   - In `docs/upgrading.md` document threshold ranges/defaults, vetoes, scope, version limitations, rule order and the following manual adoption check. Refresh the evidence and review the full versioned template. In a local copy insert the exact fragment, inspect the diff, dry-run representative matching and neighboring events, then have the policy owner sign the full policy with `ravn-server templates sign-policy offline.key policy.toml`. Check the signed files with `ravn-server templates test <dir> <event.json> --policy policy.toml --auto --keys <trusted-public-dir>`. Deliver the policy and adjacent signature via the normal configuration workflow and reload according to the deployment. #244 uses separate template and policy domains, an offline key, and opt-in verification via `RAVN_TEMPLATE_KEYS_DIR`. Sync `docs-techdocs/upgrading.md` with `scripts/techdocs-sync.sh`.
   - → verify by `pnpm --dir portal test`, `pnpm --dir portal build`, and `cmp docs/upgrading.md docs-techdocs/upgrading.md`. With a viewer on the seeded fixture, compare the rendered TOML and ID set with the GET, follow a command link to its record, and check the empty and unavailable states. Exercise the documented signed dry run using disposable files. Record the intended auto target and a neighboring approve/forbid result.
   - Deps: 3.
   - Traps: Record routes use proposal IDs. Reading advice offers no mutation control. Defer the optional MCP read tool; the current preview and proposal tools remain separate from approve/reject.
   - Skills: none.

## Post-merge

Operators may review suggestions through the portal once the feature is available. Each actual policy adoption follows its own review and signing workflow.

## Tests

Use an isolated PostgreSQL 17 instance with a scratch-database creation role and set `DATABASE_URL` for the live tests. Require each named filter to run tests. Finish with the same command as the repository's PostgreSQL CI job, `cargo test -p ravn-server -- --include-ignored`, plus `cargo fmt --all -- --check`, portal tests and the production build. Record actual results and heavy-step red checks during implementation.

## Rollback

Revert the feature and regenerate the client contract. The read needs no schema migration or persisted suggestion cleanup. A policy already adopted by a human remains active until an owner restores the previous policy and its valid signature through the existing release process.

## Deviations

None.

## Evidence

- 1 red: `nice -n 19 cargo test -p ravn-server promotion_evidence_requires_issued_verify -- --ignored` → assertion failed: one of ten commands lacked verify, left 10, right 0 (PostgreSQL 17.12).
- 1: `nice -n 19 cargo test -p ravn-server promotion_config` → startup defaults, bounds and invalid settings passed.
- 1: `nice -n 19 cargo test -p ravn-server promotion_evidence -- --ignored` → four PostgreSQL tests passed, including exact ID sets, verified-count boundaries, isolated vetoes and late recurrence.
- 2 red: `nice -n 19 cargo test -p ravn-server promotion_ -- --include-ignored` → promotion_rule_rejects_nonliteral_scope failed: unsafe scope web-*/t/None.
- 2: `nice -n 19 cargo test -p ravn-server promotion_rule` → 3 passed.
- 3 red: `nice -n 19 cargo test -p ravn-server promotion_api -- --ignored` → viewer GET on populated fixture returned 400, expected 200.
- 3: `nice -n 19 cargo test -p ravn-server promotion_api -- --ignored` → viewer, operator and admin reads passed on PostgreSQL 17.12, including read-only repeats, freeze, policy reload, audit comparisons, and read failure.
- 3: `nice -n 19 cargo test -p ravn-server portal_routes -- --include-ignored` → 2 passed, including the unseeded control table and checked-in OpenAPI comparison.
- 3: `nice -n 19 cargo test -p ravn-server rbac_by_route` → role matrix passed.
- 3: `cd portal && corepack pnpm fetch:openapi && corepack pnpm gen:api` → regenerated both contracts from the local fixture server.
- 4: `cd portal && corepack pnpm exec tsc --noEmit && corepack pnpm test && corepack pnpm build` → typecheck passed, 18 tests passed, production bundle built.
- 4: `scripts/techdocs-sync.sh && cmp docs/upgrading.md docs-techdocs/upgrading.md` → synchronized copies match.
- 4: `nice -n 19 cargo fmt --all -- --check && nice -n 19 cargo clippy --workspace --all-targets -- -D warnings` → formatting and strict workspace Clippy passed.
- 4: `nice -n 19 cargo test --workspace` → 766 passed, 120 ignored by default.
- 4: `nice -n 19 cargo test -p ravn-server -- --include-ignored` → all 380 server tests passed against isolated native PostgreSQL 17.12.
- O1: `nice -n 19 cargo test -p ravn-server promotion_evidence -- --ignored` → four passed on PostgreSQL 17.12 with fixed boundaries, first/final approvals, duplicate delivery, namespaces, hosts and versions.
- O2: `nice -n 19 cargo test -p ravn-server promotion_rule` → three passed, covering the loaded template and literal rule placement. The live evidence and router tests also passed for historical vetoes, fleet freeze and reload to forbid.
- O3: `node target/promotion-check/drill.cjs` → disposable Chromium viewer drill matched the GET fragment and all ten command/proposal links, opened the first record's command_issued transition, and distinguished empty and failed reads.
- O4: `ravn-server templates test templates matching.json --policy policy.toml --auto --keys keys` → offline-signed template and policy selected auto on web-01. The same check with neighbor.json selected approve on web-02.
- O4: `nice -n 19 cargo test -p ravn-server reload_signed_rules_fail_closed_and_audit_before_swap -- --ignored` → signed reload regression passed.
- O4: `nice -n 19 cargo test -p ravn-server promotion_api -- --ignored` → read-only pool served the candidate twice with identical records, queue, controls, audit counts and chain heads, and the same active rules snapshot.
- 3: `DATABASE_URL=<disposable Postgres 17> cargo test -p ravn-server -- --ignored --test-threads=1` → 118 passed, 0 failed (manager)

## Review triage

- agy-plan r1: 3 findings
- agy-plan r1 F1 [blocker] Portal GET helper test missing from planned files and coverage => fixed (plan step 4)
- agy-plan r1 F2 Empty labels table in the suggested TOML => fixed (plan step 2)
- agy-plan r1 F3 Missing control row and independent live route list (freeze query in step 1) => fixed (plan step 3)
- agy-diff r1: 0 findings
