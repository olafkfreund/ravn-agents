---
status: approved
issue: 282
author: olafkfreund
---

# Make silence history independently verifiable

## Problem

Creating, editing or deleting a silence or maintenance window records who changed it and the before/after values. PostgreSQL rejects ordinary changes to that history. An auditor can export and verify remediation and control history, but cannot do the same for the decisions that suppressed notifications or held auto-remediation. The #255 merge recorded this gap as #282. [Issue #282](https://github.com/olafkfreund/ravn-agents/issues/282) · [#233 silence history](2026-12-25-233-silences.md) · [#255 plan, Deviations](../plan/2026-12-25-255-audit-export.md#deviations)

## Proposed outcome

- **O1.** After upgrade, all existing silence audit rows retain their IDs and contents and form a verifiable chain in ID order. Every subsequent insert extends that table's chain, including concurrent writes.
- **O2.** An auditor can export `silence_audit` as JSONL or CSV through the admin API or database CLI and verify either file offline, including against a previously retained head.
- **O3.** A fresh export of a silence audit row whose stored contents have been altered fails verification at the affected row.
- **O4.** The backup drill restores seeded silence history with identical rows, verifies its chain and exercises its append-only guards. Operators can find the upgrade impact and the export and restore procedure.

## Affected users and systems

Auditors, administrators changing silence windows, server replicas sharing PostgreSQL, and operators rehearsing a restore.

## Constraints

Use the #255 database trigger, export format and verifier. Keep the #233 transactional writers, append-only protections and existing migration files. Exercise the upgrade and integrity checks on disposable PostgreSQL 17 databases. The first silence head attests to the history present at upgrade time.

## Open questions

None.
