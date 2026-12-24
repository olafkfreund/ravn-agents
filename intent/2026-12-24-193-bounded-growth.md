---
status: approved
issue: 193
author: olafkfreund
---

# Intent: bounded memory and bounded queries in the control plane (#193)

## Problem

Several things in `ravn-server` grow with the amount of traffic or history, some
of it chosen by whoever sends events:

- `GET /api/remediations` reads and returns every remediation ever recorded
  (`db.rs`, no `LIMIT`). The portal calls it every 5 seconds.
- The policy circuit breaker keeps one entry per (host, template) for the life
  of the process (`policy.rs`). The host is free text in the event, so one
  enrolled agent can grow the map without limit.
- Every ingested event starts a detached task to prepare a remediation
  (`remediation.rs`), and every bare Kubernetes event another one to ask the
  model for an explanation (`ingest.rs`). Nothing caps how many run at once.

The issue lists three more items that the current code no longer has, after the
stack #183-#189:

- Startup does not load remediations any more; only the API reads them.
- The agent's `remediation.rs` handles commands one at a time. The per-message
  spawn the review saw is in the server's `remediation.rs`.
- The unread results `Vec` in `command.rs` is gone.

## Proposed outcome

- **O1.** One request for the remediation list returns at most 500 records (100
  unless asked), and older records are reachable page by page.
- **O2.** The portal and the MCP server still show and act on every pending
  proposal, however much newer history there is.
- **O3.** The circuit breaker's memory has a fixed upper bound. Flooding it with
  host names neither grows it past the bound nor resets another host's limit.
- **O4.** The number of per-event background tasks running at once has a fixed
  upper bound.

## Affected users and systems

`ravn-server` operators (p510 and any control plane), portal users, MCP clients,
scripts that read `GET /api/remediations`.

## Constraints

- The list response stays a JSON array, so existing clients and scripts keep
  working.
- A full or overloaded state must never turn into more automatic execution.
- Event ingestion must not wait for the inference model.
- No new dependencies and no new configuration.

## Open questions

None. Settled with the recommended decisions:

- Paging by `limit` and a cursor over `(created_at, id)`; default 100, max 500.
- Breaker entries expire after their window, under a hard cap, with a metric.
- Per-event tasks are limited by a semaphore.

Not covered here: the on-disk knowledge base and the agent's command ledger also
grow with history, but on disk; the issue does not list them.
