---
status: approved
issue: 282
author: olafkfreund
spec: spec/2026-12-28-282-silence-audit-chain.md
tiers:
  1: "heavy — migration backfills protected history under lock and serializes subsequent appends"
  2: "heavy — export integrity and detection of a changed silence decision"
  3: "standard — restore drill for current and pre-upgrade backups, with live checks"
  4: "light — operator documentation with generated copy checks"
coders:
  1: codex # Requested Codex for the database migration and live regression.
  2: codex # Requested Codex for the shared export path and integrity tests.
  3: codex # Requested Codex for the independently testable restore drill after step 1.
  4: codex # Requested Codex for the upgrade and backup notes.
reviewers:
  - agy (plan) # Review the migration order and check coverage.
  - agy (diff) # Compare the resulting migration and live evidence to the plan.
files:
  - intent/2026-12-28-282-silence-audit-chain.md
  - spec/2026-12-28-282-silence-audit-chain.md
  - plan/2026-12-28-282-silence-audit-chain.md
  - crates/ravn-server/migrations/0020_silence_audit_chain.sql
  - crates/ravn-server/src/audit.rs
  - crates/ravn-server/src/api.rs
  - scripts/backup-restore-check.sh
  - docs/upgrading.md
  - docs/operations-backup.md
  - docs-techdocs/upgrading.md
  - docs-techdocs/operations-backup.md
dependencies: []
---

# Extend the #255 chain to silence history

Migration 0015 already records create, update and delete snapshots for silences and maintenance windows. Migration 0016 provides the shared insert trigger. Use it for a third independent chain, then expose that chain through the existing audit table selector. The next migration after 0019 is 0020.

## Done when

| Outcome | Proven by | When |
|---|---|---|
| O1 Existing IDs and history survive backfill, and each new insert extends one ordered silence chain | Seeded 0019 upgrade, field comparison, genesis/link checks and concurrent appends on PostgreSQL 17 | pre-merge |
| O2 Silence history exports through the admin API and CLI and verifies offline in either format | Both formats round-trip, time-range and anchor checks pass, viewer and agent receive 403 | pre-merge |
| O3 Verification identifies the changed row in a fresh export | Stored-row tamper regression requires a hash mismatch at the expected line and ID | pre-merge |
| O4 Seeded backups restore and verify, and operators have upgrade and restore instructions | Current and 0019 backup drills and source-to-TechDocs comparison | pre-merge |

## Steps

1. Add `crates/ravn-server/migrations/0020_silence_audit_chain.sql` and its live regression beside `before_chain_db` and `broken` in `crates/ravn-server/src/audit.rs`. First adapt the scratch helper to stop before a supplied migration version (16 for its existing tests, 20 here). Seed create/edit/delete-shaped rows with timestamps out of ID order and capture the original six fields. Run the full migrator and append a row on another connection. Compare the old fields, explicitly check the canonical keys and values including null snapshots, and use `broken` for the zero genesis, links and digests. Exercise independent concurrent inserts and assert the final count, distinct predecessors and zero broken rows.
   - Extend `stale_snapshot_cannot_fork` to cover silence history. Read the seeded silence head in a `REPEATABLE READ` transaction, commit a second connection's append, then require the stale writer's insert to fail on `silence_audit_prev_hash_key`. Roll it back and assert zero broken links. In `guards_still_refuse_changes`, seed a silence audit row and include its table in the UPDATE, DELETE and TRUNCATE loop. Each operation must return the append-only error.
   - Follow 0016 in one SQLx transaction. Define the UTC, stable `ravn_audit_canonical(r silence_audit)` SQL overload with fixed JSONB keys `table` (literal `silence_audit`), `id`, `changed_at`, `actor`, `silence_id`, `old`, `new`, returned as text. Add two nullable `bytea` columns. Disable `silence_audit_no_change`, backfill only the new columns ordered by `id` from 32 zero bytes using `sha256(prev_hash || convert_to(ravn_audit_canonical(r), 'UTF8'))`, then re-enable the row guard. Set both columns `NOT NULL`, add unique `silence_audit_prev_hash_key(prev_hash)` and install `silence_audit_chain BEFORE INSERT FOR EACH ROW` using 0016's `ravn_audit_chain()`.
   - → verify by `cargo test -p ravn-server silence_chain_backfill -- --ignored` on the disposable database below. Add the test first and capture its missing-column/overload failure on 0019. Require the same test to pass after 0020. Also run `cargo test -p ravn-server silence_writes_are_audited_and_append_only -- --ignored` for the real #233 writers.
   - Deps: none.
   - Traps: Keep the truncate guard enabled. The DDL lock spans the transaction. The shared trigger takes the schema/table advisory lock before assigning the final serial ID. ID gaps are valid. Preserve old migrations and their SQLx checksums. Recheck the latest migration number before landing.
   - Skills: none.

2. In `crates/ravn-server/src/audit.rs` extend the size and contents of `TABLES` by one entry, `("silence_audit", "changed_at")`. The route and CLI both call `export` and offline `verify` already reads the table from each row. Extend the live HTTP tests near `audit_export_admin_gets_verifiable_jsonl_and_csv` in `crates/ravn-server/src/api.rs` to seed silence history and verify both responses, with viewer and agent refused for this table. In an isolated scratch DB, place a timestamp outside the requested time range between two matching rows in ID order. Verify the entire intervening span is exported. Check a saved head in the span and an absent head.
   - Extend `hash_ignores_the_writers_timezone` to insert a silence audit row under `SET LOCAL timezone = 'Asia/Kolkata'`. After commit, export the row in the default UTC session and require offline verification to pass.
   - Add `silence_export_detects_rewrite` beside `rewrite_with_guard_off_is_detected`. Seed three distinct audit rows and verify a clean JSONL export. In the scratch fixture only, change the middle row's actor with its stored hashes intact, using the same scoped guard handling as the #255 regression. Re-enable the guard before taking a **fresh database export**. Require the verifier to report the middle ID, line 2, and a hash mismatch.
   - → verify by `cargo test -p ravn-server silence_export -- --ignored` and `cargo test -p ravn-server audit_export -- --ignored`, then run the CLI checks below. Capture red before extending the allowlist (unknown table on export or HTTP 400). Green requires a successful clean export followed by the specific verification failure on the altered fixture.
   - Deps: 1.
   - Traps: The API is admin-only. The verifier takes a file and optional `--expect`; the table flag belongs to export. Preserve the shared 100,000-row cap and half-open timestamp semantics. A partial export may begin with a nonzero predecessor.
   - Skills: none.

3. In `scripts/backup-restore-check.sh` fold `chain_tables` into the existing sorted `audit_tables`. Compare both source trigger catalogs to the same three names. Keep the #233 pre-dump create and edit seed rows and the post-restore guard fixture. The existing loop must recompute every restored silence hash and link including genesis, and the script must still fail on differing row counts/content or a successful UPDATE, DELETE or TRUNCATE. Keep the per-table canonical-overload check for supplied legacy dumps and make its skip message accurate for silence history.
   - → verify by `bash -n scripts/backup-restore-check.sh` and `scripts/backup-restore-check.sh`. With 0020 applied, the old two-table expectation should first fail the catalog comparison. The revised drill must print `ok: restored silence_audit chain verifies`, its append-only success line, and `PASS: backup-restore-check`. Also run the legacy drill below.
   - Deps: 1.
   - Traps: Run the content comparison and hash checks before inserting the post-restore guard fixtures. A dump from 0019 has both older chains and a guarded silence table without the new overload.
   - Skills: none.

4. Add a #282 entry to `docs/upgrading.md`. Describe 0020, ID-ordered backfill under an exclusive lock, duration depending on row count, five-second silence writer lock timeout and retry, gaps in future IDs and stale-snapshot conflicts. Give the export/verify commands and the full restore procedure. Update the two-table lists in `docs/operations-backup.md` and describe keeping an off-host silence head. Regenerate both copies with `scripts/techdocs-sync.sh`.
   - → verify by `cmp docs/upgrading.md docs-techdocs/upgrading.md` and `cmp docs/operations-backup.md docs-techdocs/operations-backup.md`, and exercise the documented CLI examples against the seeded database.
   - Deps: 2, 3.
   - Traps: Full restore into an empty database preserves IDs and hashes. Data-only restore into a migrated schema fires the insert trigger. Backfill records the state observed during upgrade.
   - Skills: none.

## Post-merge

Check the server PostgreSQL and backup/restore CI results on the merged revision. At the next normal upgrade, operators with silence history can retain their first verified silence head with the backup.

## Tests

During implementation, run red and green on a throwaway `postgres:17-alpine` cluster. Keep each red failure and the matching green command output in Evidence. The existing Rust tests marked `#[ignore]` require `--ignored` and a role allowed to create scratch databases. Use an ephemeral loopback port:

```bash
set -euo pipefail
pg=$(docker run -d --rm -p 127.0.0.1::5432 -e POSTGRES_PASSWORD=throwaway postgres:17-alpine)
work=$(mktemp -d)
trap 'docker rm -fv "$pg" >/dev/null; rm -rf "$work"' EXIT
until docker exec "$pg" pg_isready -q -h 127.0.0.1 -U postgres; do sleep 1; done
addr=$(docker port "$pg" 5432/tcp)
export DATABASE_URL="postgres://postgres:throwaway@${addr}/postgres"
```

Run the step-specific red/green tests first. Then run the #255 suite and the extended HTTP tests. The HTTP test migrates and seeds the database used by the CLI:

```bash
cargo test -p ravn-server audit::tests
cargo test -p ravn-server audit::tests -- --ignored
cargo test -p ravn-server audit_export -- --ignored
cargo build -p ravn-server
for fmt in jsonl csv; do
  target/debug/ravn-server audit export --table silence_audit --format "$fmt" > "$work/silence.$fmt"
  env -u DATABASE_URL target/debug/ravn-server audit verify "$work/silence.$fmt"
done
head_hash=$(tail -n 1 "$work/silence.jsonl" | jq -er '.hash')
env -u DATABASE_URL target/debug/ravn-server audit verify "$work/silence.csv" --expect "$head_hash"
scripts/backup-restore-check.sh
```

For supplied-dump compatibility, create a separate database at exactly 0019 in the same disposable container. The drill restores its dump in its own container. Require the two #255 chain success lines, a silence-chain skip, all three guard checks and `PASS`.

```bash
docker exec "$pg" createdb -U postgres legacy282
cat crates/ravn-server/migrations/{000?,001?}_*.sql |
  docker exec -i "$pg" psql -Xq -v ON_ERROR_STOP=1 -U postgres -d legacy282
docker exec "$pg" pg_dump -U postgres -Fc legacy282 > "$work/0019.dump"
scripts/backup-restore-check.sh "$work/0019.dump"
```

## Rollback

An error during 0020 rolls back the backfill and trigger changes together. After it commits, retain the migration and hashes when reverting application changes and rebuild with the applied SQLx migrations present. For a return to the exact pre-upgrade database, restore the pre-upgrade full dump into a separate empty database and reconcile subsequent writes before cutover. Preserve independently held audit exports and heads.

## Deviations

The shared-host limit of one PostgreSQL container superseded the test setup in the plan. A temporary Docker command adapter mapped the restore script’s source and destination to separate fresh databases on 127.0.0.1:55282. All SQL, pg_dump, pg_restore and script assertions ran against PostgreSQL 17.12.

## Evidence

- 1 red: `cargo test -p ravn-server silence_chain_backfill -- --ignored` → PostgreSQL 42883: function ravn_audit_canonical(silence_audit) does not exist (0 passed, 1 failed on 0019).
- 1: `cargo test -p ravn-server silence_chain_backfill -- --ignored` → passed after 0020, including comparison of original fields and canonical JSON for create, edit and delete.
- 1: `cargo test -p ravn-server silence_writes_are_audited_and_append_only -- --ignored` → passed for the application writers.
- 1: `cargo test -p ravn-server stale_snapshot_cannot_fork -- --ignored` → passed, including rejection on silence_audit_prev_hash_key.
- 1: `cargo test -p ravn-server guards_still_refuse_changes -- --ignored` → UPDATE, DELETE and TRUNCATE refused on all three tables.
- O1: `cargo test -p ravn-server silence_chain_backfill -- --ignored` → 44 rows with distinct predecessors and zero broken links after backfill and concurrent appends on PostgreSQL 17.12.
- 2 red: `cargo test -p ravn-server silence_export -- --ignored` → both regressions failed at their clean database export with `export: UnknownTable` (0 passed, 2 failed).
- 2: `cargo test -p ravn-server silence_export -- --ignored` → 2 passed, covering the intervening row, present and absent anchors, and a fresh export after rewriting the middle actor.
- 2: `cargo test -p ravn-server audit_export -- --ignored` → 3 passed, including verifiable JSONL/CSV for admin and HTTP 403 for viewer and agent on silence_audit.
- 2: `cargo test -p ravn-server audit::tests` → 5 offline tests passed.
- 2: `cargo test -p ravn-server audit::tests -- --ignored` → all 13 live audit tests passed, including Asia/Kolkata writer and UTC export.
- O2: `env -u DATABASE_URL target/debug/ravn-server audit verify target/282-check/silence.csv --expect "$head_hash"` → both CLI export formats verified offline, with the same head as the seeded JSONL export.
- O3: `cargo test -p ravn-server silence_export -- --ignored` → clean JSONL verified, then a fresh database export reported line 2, the middle ID, and “hash does not match prev_hash and row”.
- 3 red: `scripts/backup-restore-check.sh` → FAIL: chained tables are 'control_state_audit remediation_transitions silence_audit', this script checks 'control_state_audit remediation_transitions': update chain_tables.
- 3: `bash -n scripts/backup-restore-check.sh` → passed.
- 3: `scripts/backup-restore-check.sh` → counts and audit content matched across 17 tables, “ok: restored silence_audit chain verifies”, all three tables refused UPDATE, DELETE and TRUNCATE, PASS.
- 3: `scripts/backup-restore-check.sh target/282-check/0019.dump` → one restored row in each audit table, both older chains verified, silence chain skipped, all three guard checks passed, PASS.
- 4: `scripts/techdocs-sync.sh` → regenerated 23 files.
- 4: `cmp docs/upgrading.md docs-techdocs/upgrading.md && cmp docs/operations-backup.md docs-techdocs/operations-backup.md` → both copies match their sources byte for byte.
- 4: `ravn-server audit verify silence.jsonl` → documented CLI export and offline verification passed on the seeded database.
- O4: `env -u DATABASE_URL ravn-server audit verify restored.csv --expect "$SILENCE_HEAD"` → full pg_restore into an empty database preserved the saved silence head and the exact CSV export. The current and 0019 drills passed and both TechDocs pages matched their sources.
- 1: `git ls-tree -r --name-only origin/main -- crates/ravn-server/migrations` → latest migration on the locally tracked origin/main was 0019 at final verification.
- 2: `cargo fmt --all && cargo fmt --all -- --check` → passed.
- 2: `cargo clippy --workspace --all-targets -- -D warnings` → passed.
- 2: `cargo test --workspace` → 708 passed, 0 failed, 115 ignored across workspace test targets.
- 2: `cargo test -p ravn-server -- --include-ignored` → 359 passed, 0 failed, 0 ignored against a fresh database in the same PostgreSQL 17.12 container.

## Review triage

- agy-plan r1: 3 findings
- agy-plan r1 F1 Silence hash lacks a non-UTC writer regression => fixed (plan step 2)
- agy-plan r1 F2 Stale silence writer lacks a constraint-specific fork check => fixed (plan step 1)
- agy-plan r1 F3 Rust guard test omits silence audit rows => fixed (plan step 1)
- agy-diff r1: 0 findings
