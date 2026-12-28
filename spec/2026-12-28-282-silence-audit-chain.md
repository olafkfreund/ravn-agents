---
status: approved
issue: 282
intent: intent/2026-12-28-282-silence-audit-chain.md
---

# Chain, export and verify silence history

## Design

**O1 — Database chain.** Migration `0015_silences.sql` defines the six audit fields. The create, update and delete writers call `db::audit_silence` in the same transaction as the change. Both silence kinds use this path. Migration `0019_chat_tokens.sql` is the latest in this checkout. Add `0020_silence_audit_chain.sql`, following the transaction in `0016_audit_chain.sql`.

1. Add the `ravn_audit_canonical(r silence_audit) RETURNS text` overload as `LANGUAGE sql STABLE SET timezone = 'UTC'`. Its fixed `jsonb_build_object(...)::text` contains the literal table tag `silence_audit` and `id`, `changed_at`, `actor`, `silence_id`, `old` and `new`. Emit both snapshot keys, including JSON null for a missing snapshot.
2. Add nullable `bytea` columns `prev_hash` and `row_hash`. Under the ALTER TABLE exclusive lock, disable only `silence_audit_no_change`. Walk the existing rows in ascending `id`, starting with 32 zero bytes. For each row, store the predecessor and `sha256(prev_hash || convert_to(ravn_audit_canonical(r), 'UTF8'))`, then carry the resulting hash forward. Update only those two columns. Re-enable the guard and set both columns `NOT NULL`. The truncate guard stays active throughout. SQLx commits the migration as a unit.
3. Create unique index `silence_audit_prev_hash_key` on `prev_hash` and a `BEFORE INSERT FOR EACH ROW` trigger named `silence_audit_chain` calling the existing `ravn_audit_chain()`. Its per-schema, per-table advisory transaction lock orders appends, assigns the serial ID under the lock and reads the current head. A stale snapshot attempting a second successor fails the uniqueness check. Each audit table has its own genesis and head.

**O2 — Export.** Add `("silence_audit", "changed_at")` to `audit::TABLES`. Both `GET /api/audit/export?table=silence_audit` and `ravn-server audit export --table silence_audit` use this allowlist. The route requires admin and the CLI uses `DATABASE_URL`. The existing query returns the contiguous ID span bounded by rows matching `[from, to)`, with a 100,000-row cap. A non-monotone timestamp inside the span therefore preserves the chain link. Both renderers export `prev_hash`, `hash` and the exact canonical `row` text.

**O3 — Verification.** `ravn-server audit verify FILE [--expect HASH]` already infers the table from the file, checks every digest, link between records and increasing ID, and reports the first failing line and ID. A retained head must occur in the exported span. Keep anchors per table, off-host. An unanchored export alone establishes internal consistency, and backfilling cannot establish whether older history was authentic before the migration.

**O4 — Restore and upgrade.** The restore drill already seeds two create snapshots and one edit, and inserts another silence record on the restored copy to exercise its guards. Use its sorted `audit_tables` for both the guarded/chained catalog comparisons and the restored hash loop. Keep the per-table overload check in supplied-dump mode so a legitimate 0019 dump still verifies the two #255 chains and checks the silence append-only guards. Document the third table in the backup guide, add the migration to the upgrade notes, and regenerate the two TechDocs copies.

## Alternatives rejected

Hashing in the silence writer would miss SQL inserts. A second trigger function or verifier would duplicate the #255 logic. Hashing the whole composite row would bind existing hashes to future schema changes.

## Risks

The backfill takes an exclusive table lock for its duration. A silence change can hit the writer's five-second local lock timeout on a large history and must then be retried. New IDs can have gaps. Use a full restore into an empty database to preserve historical IDs and hashes. Data-only loading into a migrated schema fires the insert trigger again.

## Verification

- O1 — Upgrade a seeded 0019 scratch database. Compare all six fields by ID across migration, check the zero genesis, each link and each digest, and verify a subsequent insert. Exercise concurrent connections and the append-only guards.
- O2 — Run both CLI formats and the admin route against disposable PostgreSQL 17. Verify the files with the database URL unset and with a retained head. Check a bounded range, an absent head, and viewer/agent refusal.
- O3 — In an isolated migrated fixture, verify a clean export, alter the stored actor on the middle row with its digest preserved, restore the guard, export again and require the hash mismatch at that same ID.
- O4 — Run the seeded full dump/restore drill and the 0019 supplied-dump case. Compare the published upgrade and backup pages to their canonical sources.
