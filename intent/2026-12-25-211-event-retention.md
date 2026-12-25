---
status: approved
issue: 211
author: olafkfreund
---

# Intent: event retention, pruned by partition (#211)

## Problem

`ravn-server` stores every event and never removes one. The `events` table is
range-partitioned on `occurred_at`, but it has a single partition, the
catch-all `events_default`, so there is no piece of it that could be dropped.
The table grows until the disk of the control plane is full. That is the
machine that is supposed to heal the others (F8 in the feature-gap review).

Proven on `fbbc052`, the base of the branch (`crates/ravn-server` is the same
on main, `d9261b5`):

- `crates/ravn-server/migrations/0001_events.sql:20-24` creates `events`
  `PARTITION BY RANGE (occurred_at)` and one partition,
  `events_default ... DEFAULT`. No later migration adds another.
- `grep -rnE "DELETE FROM events|DROP TABLE|DETACH PARTITION|RETENTION" crates/ravn-server/`
  → no match (exit 1). The only pruning in the repository is in the agent
  outbox and the actuator ledger.
- Postgres 17.12 with migrations 0001 to 0008 and 402 events dated from 400
  days ago to 40 days ahead:
  `SELECT tableoid::regclass, count(*), min(occurred_at)::date, max(occurred_at)::date FROM events GROUP BY 1`
  → `events_default|402|2025-11-20|2027-02-03`.
- The server built from `fbbc052`, started twice against a database that holds
  a 2020 partition and 2020 events (the smoke check in the plan) →
  `first start: daily partitions=0`,
  `second start: daily partitions=1 expired partition=events_p20200101`,
  `events: old=2 today=1`.

Two more facts shape any fix:

- An agent chooses `occurred_at`; the server does not check it. Late events
  from an outbox (#190, #202) and hosts with a wrong clock produce dates far
  from today.
- Once the catch-all holds a row for a day, Postgres refuses to create that
  day's partition:
  `CREATE TABLE ... PARTITION OF events FOR VALUES FROM (today) TO (tomorrow)`
  → `ERROR:  updated partition constraint for default partition
  "events_default" would be violated by some row`. Every existing database is
  in that state.

## Proposed outcome

- **O1.** A running control plane removes every event dated before 00:00 UTC
  of the day `RAVN_EVENT_RETENTION_DAYS` days ago (default 30) within about an
  hour, by dropping daily partitions; the table stops growing with age.
- **O2.** Events inside the window stay readable, and remediation records,
  commands, transitions, control state and audit rows are never touched.
- **O3.** Upgrading deletes nothing: every event stored before the upgrade is
  still there after the first start, and that history is removed in one piece
  once the day of the upgrade is older than the window.
- **O4.** `RAVN_EVENT_RETENTION_DAYS=0` keeps events forever, and a value that
  is not a whole number of days stops the server at startup with a message
  that names the variable.
- **O5.** An event with any date is still stored, and such an event does not
  stop later partitions from being created.
- **O6.** `docs/upgrading.md` states the default, how to keep events, what the
  migration does and how long it holds the table, and how to roll back.

## Affected users and systems

Operators of `ravn-server` (p510 and any other control plane) and its
PostgreSQL database; portal and MCP users, who lose events older than the
window; anyone who queries the `events` table directly.

## Constraints

- Time partitions are removed with `DROP TABLE`, not row deletes.
- No audit or remediation table is read or changed.
- Applied migrations (0001 to 0008) are not edited: the server checks their
  checksums.
- No new dependency and no database extension.
- The background task runs under the supervisor of #191. A failed pass must
  not stop ingestion or take the API out of `/ready`.
- It must be safe with several replicas on one database.
- An unreadable setting must never fall back to deleting.
- A deploy to p510 needs the owner's OK.

## Open questions

None. The owner delegated the open decisions; the lead settled each with the
safest small option:

- Partition size: one UTC day, created for today and two days ahead. The
  setting is in days, so a month would overshoot by up to a month.
- Default: 30 days, as the issue proposes. `0` keeps events forever.
- Existing rows: the catch-all becomes one partition, in place. Nothing is
  deleted at upgrade; the operator has the whole window to set another value.
- Events whose date has no partition stay in a new catch-all. Rows there that
  are older than the window are removed with a `DELETE`: they have no
  partition to drop, and leaving them would let any enrolled agent grow the
  table again with old dates.
- Not in `/ready`, no new metric, no NixOS module option, and
  `remediation_records` (also partitioned) keeps its single partition: the
  issue asks for none of these.
- Migration number: 0009, or the next free number if another open branch
  merges a 0009 first (#212 has `0009_agent_silence.sql`).
