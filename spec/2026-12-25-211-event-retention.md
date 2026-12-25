---
status: approved
issue: 211
author: olafkfreund
intent: intent/2026-12-25-211-event-retention.md
---

# Spec: event retention, pruned by partition (#211)

## Design

Three parts: a migration that makes the existing table droppable, one
maintenance function that creates and drops daily partitions, and a supervised
task that calls it at startup and every hour. Everything below was run on
Postgres 17.12 (the CI image) against migrations 0001 to 0008 of `fbbc052`.

### The rule

With `R` = `RAVN_EVENT_RETENTION_DAYS` and `today` = the current UTC date:

- Daily partitions are named `events_pYYYYMMDD` and hold
  `[day 00:00 UTC, next day 00:00 UTC)`. The name is the last day a partition
  holds.
- A pass makes sure the partitions for `today`, `today + 1` and `today + 2`
  exist.
- With `R > 0`, the cutoff is `today - R`. A pass drops every partition
  `events_pD` with `D < cutoff` and deletes the catch-all's rows with
  `occurred_at` before `cutoff 00:00 UTC`. So an event lives between `R` and
  `R + 1` days after its `occurred_at`.
- With `R = 0` nothing is dropped or deleted; partitions are still created.
- A partition is judged by its name only. `events_default` and any table whose
  name is not `events_p` plus exactly eight digits that form a date are never
  dropped. The digits are checked before the date is parsed: chrono's `%Y`
  also takes a sign and blanks, and the name goes into `DROP TABLE` unquoted.

### Upgrade: migration `0009_event_partitions.sql`

In one transaction (sqlx wraps each migration), with `events` locked in
`ACCESS EXCLUSIVE` mode:

1. If `events_default` is empty, stop: a new installation needs nothing.
2. Detach `events_default` and rename it to `events_p<today>`.
3. Create a new, empty `events_default` as the catch-all.
4. Move rows dated at or after the next UTC midnight from the renamed table to
   the new catch-all (events from hosts whose clock runs ahead).
5. Attach the renamed table `FOR VALUES FROM (MINVALUE) TO (<next UTC midnight>)`.

No row is deleted and no row older than tomorrow is rewritten. The history
from before the upgrade is now one partition whose name says "today", so the
rule above drops all of it at once when the day of the upgrade leaves the
window, `R` days later. Until then the operator can set `R` to `0` or a larger
number. The maintenance code has no special case for it.

Run on the test database: 401 rows from 400 days ago until today went to
`events_p20261225 FOR VALUES FROM (MINVALUE) TO ('2026-12-26 00:00:00+00')`,
the one row dated 40 days ahead stayed in `events_default`; both partitions
have the five indexes; `0` invalid indexes on `events`. The bounds are UTC
with the session time zone set to `Europe/Oslo`. On a table of 1,000,000
events (509 MB) the migration took 0.5 s.

### Maintenance: `db::maintain_event_partitions(pool, retention_days, now)`

One transaction per pass:

1. `SET LOCAL lock_timeout = '5s'`: a busy table makes the pass fail and retry
   an hour later; it does not hold up ingestion behind a waiting DDL statement.
2. `pg_try_advisory_xact_lock(211, hashtext(current_schema()))`: one replica
   at a time on one `events` table; the others skip the pass. The key carries
   the schema because a one-argument key is shared by the whole database: the
   live tests run in parallel, each on its own schema, and one would skip its
   pass and fail (measured on Postgres 17.12: the one-argument lock held in
   schema `a` is refused in schema `b`; the two-argument one is granted in `b`
   and refused to a second session in `a`).
3. Read the names of the partitions of `events` from `pg_inherits`.
4. If a partition is missing or expired, `LOCK TABLE ONLY events IN ACCESS
   EXCLUSIVE MODE` first. Readers and writers wait at the parent table, so no
   insert is routed to the catch-all while a partition is attached, and no
   query holds a partition the pass still has to lock.
5. For each missing day: create a plain table `LIKE events INCLUDING
   DEFAULTS`, move the catch-all's rows of that day into it, then `ATTACH
   PARTITION`. Attaching creates the primary key and the four indexes.
6. `DROP TABLE` each expired partition.
7. `DELETE FROM events_default WHERE occurred_at < cutoff`.

Step 5 moves rows because `CREATE TABLE ... PARTITION OF` fails as soon as the
catch-all holds one row of that day (`ERROR:  updated partition constraint for
default partition "events_default" would be violated by some row`). That
happens whenever a host sends an event dated more than two days ahead, or the
task did not run for more than two days.

Step 4 is needed for the same reason. Without it, an insert between the move
and the attach lands in the catch-all and the attach fails with the same
error. With the lock, the insert waited and went to the new partition
(`insert ok into events_p20261228`).

`now` is a parameter so that a test can move the clock. Table names and bounds
are built from dates only; DDL takes no bind parameters.

### Configuration and task

- `RAVN_EVENT_RETENTION_DAYS`: unset or empty means 30. `0` keeps events
  forever. Anything that is not a non-negative whole number is a startup error
  naming the variable. The other numeric settings fall back to their default
  on a typo; here that would turn "keep" into "delete".
- `main.rs` starts `state::supervise("event_retention", ...)` next to the
  three existing tasks. The task runs a pass at once and then every hour. A
  failed pass is logged at error level with the whole cause and tried again an
  hour later.
- The task gets its own unused health flag: it is not part of `/ready`.
  Retention that is late must not take the API out of service.
- Log lines: `event partition created`, `expired event partition dropped`,
  `expired events removed from the catch-all`, `event partition maintenance
  failed`.

### Documentation

A section at the top of `docs/upgrading.md`: the default and how to change it,
the day-granular rule, what the migration does and that history from before
the upgrade goes in one piece `R` days after the upgrade, the lock during the
first start, the catch-all, what a rollback does, and the NixOS line
`systemd.services.ravn-server.environment.RAVN_EVENT_RETENTION_DAYS`.

## Alternatives rejected

- Monthly partitions: the setting is in days. A month overshoots by up to 31
  days; `7` would keep up to 38.
- Row `DELETE` for everything: what the issue rules out. It leaves dead rows
  for vacuum and does not return the space.
- `pg_partman`, `pg_cron`, TimescaleDB: an extension every deployment would
  have to install, also on databases the operator does not run.
- No catch-all: an event with an unexpected date would fail to insert, and
  ingestion logs and drops it.
- Moving the existing rows into daily partitions at upgrade: rewrites the
  whole table during startup. One partition costs two scans.
- Deleting old rows at upgrade: data would vanish the moment the new binary
  starts, before the operator has read the note.
- Leaving old rows in the catch-all: unbounded growth again, and any enrolled
  agent chooses `occurred_at`.
- Refusing events with an old date at ingest: changes ingestion and loses late
  outbox deliveries; not asked.
- `DETACH PARTITION ... CONCURRENTLY`: not allowed while a default partition
  exists, and not inside a transaction.
- Reading bounds from the catalog instead of the name: `pg_get_expr` returns
  text in the session time zone.
- A `SHARE ROW EXCLUSIVE` lock for creation and the drop's own lock later: a
  reader that holds the parent and waits for the catch-all would deadlock with
  the drop. One `ACCESS EXCLUSIVE` lock on the parent first has no such order.
- Part of `/ready`, a metric, a NixOS option, partitions for
  `remediation_records`: the issue asks for none.

## Risks

- This deletes data by design. With the default, history from before the
  upgrade is gone 30 days after the upgrade, in one step. Nothing is removed
  at upgrade, the note says so, and `0` switches it off. Dropped events come
  back only from a database backup.
- The migration holds `events` locked while it scans the old table twice
  (0.5 s per million events measured). An old replica that is still running
  waits to insert for that long. It runs once.
- A drop or attach locks `events` for a few milliseconds, about once a day.
  Behind a long query on `events` the pass waits at most 5 s, new queries
  queue behind it for that long, then the pass gives up until the next hour.
- If the task does not run for more than two days, events land in the
  catch-all. The next pass moves them while it holds the lock; the time grows
  with the backlog of the three days it creates.
- Events dated before today for which no partition exists (late deliveries
  after such a gap) stay in the catch-all until they age out.
- The server's clock decides `today`, the database's clock named the
  partition of the upgrade day. If the server is behind across midnight on
  that day, one pass fails (the day before overlaps that partition) and the
  next one works.
- A table someone names `events_pYYYYMMDD` by hand is dropped when its date
  expires. A partition with another name is ignored; if its range overlaps a
  day to create, the pass fails every hour and says why.
- The number of partitions is `R + 3`. With `0` it grows by 365 a year, which
  slows queries that do not filter on `occurred_at` (an event by id) after
  several years.
- The database user must own `events`, because the server now runs DDL after
  startup. That is the case wherever the server ran its own migrations.
- The renamed partition keeps index names that start with `events_default_`;
  the new catch-all's indexes end in `1`. Cosmetic, gone with the partition.
- Migration number 0009 is also taken by the open branch of #212
  (`0009_agent_silence.sql`). Two files with one number break
  `sqlx::migrate!`. The one that merges second takes the next free number
  before its merge, never after: only the file name and its mentions in
  `docs/upgrading.md` change.
- `remediation_records.event_id` has no foreign key
  (`migrations/0005_remediations.sql:29`), so a remediation record outlives
  its event. `GET` of that event then answers 404 (`api.rs:145`,
  `db::get_event` returns `None`); the record itself is complete.

## Verification

- O1: live-database test `event_partitions_are_created_ahead_and_expired_ones_dropped`
  (a moved clock: the three partitions exist, an expired one is dropped, the
  day at the cutoff stays); the smoke check on the built server prints
  `first start: daily partitions=3` and
  `second start: daily partitions=3 expired partition=gone`, `events: old=0 today=1`.
- O2: the same test (events inside the window keep their count; the number of
  tables that are not `events*` is unchanged); the smoke check prints
  `other tables: 10`, as it does on the server before the change.
- O3: live-database tests `event_partitions_migration_keeps_history` (through
  `db::migrate`: all rows kept, one partition from `MINVALUE`, the future row
  in the catch-all) and `event_partitions_legacy_is_dropped_whole` (kept on day
  30, dropped on day 31).
- O4: unit test `event_retention_days_default_zero_and_garbage`; the first
  live test with `0` (nothing dropped).
- O5: the first live test: events dated in the past, in a gap and months
  ahead are stored, and the partition of a day that already has an event in
  the catch-all is created with that event in it.
- O6: `grep` for the variable, the default and `#211` in `docs/upgrading.md`;
  `scripts/techdocs-sync.sh` leaves no drift.
- Backups (#214, on main): `scripts/backup-restore-check.sh` with 0009 in the
  migrations directory ends with `PASS: backup-restore-check` (11 tables).
