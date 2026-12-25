---
layout: page
title: Silences and maintenance windows
permalink: /silences/
---

# Silences and maintenance windows

A silence tells Ravn to keep quiet about part of the fleet for a while, and
to leave the fixing to a human. Use one while you patch, reboot or drain a
host. The fleet-wide freeze on `/api/control` is still there for stopping
everything ([#233](https://github.com/olafkfreund/ravn-agents/issues/233)).

A silence only makes Ravn do less. It never turns `approve` into `auto`,
never allows a forbidden template and never runs a command. Events are never
dropped.

## What a silence matches

| Matcher | Matches | Example |
| --- | --- | --- |
| `host` | a glob on the host | `"web-*"` |
| `labels` | the agent's labels, exact values, all of them | `{"env": "prod"}` |
| `template` | a glob on the matched remediation template | `"restart-*"` |
| `source` | a glob on the event source | `"failed_unit"` |
| `namespace` | a glob on the Kubernetes namespace | `"shop"` |

Every matcher you give must match. A `template` or `namespace` matcher never
matches an event without one. A silence needs at least one matcher; to stop
everything, use the freeze. An unknown key is refused, so a typo cannot widen
a silence.

A **maintenance window** is a silence with `"kind": "maintenance"`. It may
only match on `host` and `labels`.

## When it is active

- A silence is active from `starts_at` (default: now) until `ends_at`, by the
  database clock. Nothing is held before the start or after the end.
- `ends_at` must be later than now and than `starts_at`.
- A silence lasts at most 7 days. To go on longer, create a new one.
- The `reason` is required (up to 1000 characters); Ravn records who created
  the silence.

## What it does

While a silence matches:

- **Events** are stored as usual, and `/api/events` returns them with
  `silenced_by` set to the silence's id. No `event` notification is sent.
  The portal shows a "silenced" badge.
- **Remediation:** a template that policy would run on its own (`auto`)
  becomes a pending proposal for a human, with
  `auto-execution held by silence <id>` at the end of its rationale. No
  command is queued. An `approve` proposal stays pending. `forbid` is
  unchanged. No `proposal` or `auto` notification is sent.
- Each notification that a silence holds back counts as
  `ravn_notifications_total{outcome="silenced"}`.

A silence does not block a human approval, or a command that was already
queued; the freeze does that. Agent-silence events (an agent that stopped
reporting) are silenced too, because a host in maintenance stops reporting.
The circuit-breaker alert is never silenced.

A new silence holds on every replica as soon as the API call returns. The
auto-approval transaction reads the silences again under the same lock the
silence write takes.

## When the silences cannot be read

- At ingest, the event is stored without a mark and notified. Ravn prefers
  noise to a missed alert.
- In remediation, an `auto` decision becomes a pending proposal. Ravn fails
  closed for actions.

## API

Reads are open to viewers. Writes need an admin, and each one appends a row
to the append-only `silence_audit` table with the actor and the old and new
values.

| Method | Path | Result |
| --- | --- | --- |
| `GET` | `/api/silences` | active, scheduled and ended in the last 7 days, newest start first |
| `POST` | `/api/silences` | 201 and the silence |
| `PUT` | `/api/silences/{id}` | 200 and the silence; the creator stays |
| `DELETE` | `/api/silences/{id}` | 204 |

An invalid body gets 400 with the reason (422 for malformed JSON or an unknown
key), and an unknown id gets 404.

```sh
curl -sf -X POST "$RAVN/api/silences" \
  -H "Authorization: Bearer $RAVN_ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"kind": "maintenance", "matchers": {"host": "web-*"},
       "ends_at": "2026-12-26T06:00:00Z", "reason": "kernel patching"}'
```

## Portal and MCP

The **Silences** page lists the silences for everyone. Admins can create and
delete them there; to change one, delete it and create it again (the API also
has `PUT`).

`ravn-mcp` has a read-only `list_silences` tool, and its event tools return
`silenced_by`. No MCP tool writes silences.

## Alerts

Alerts from Alertmanager or a webhook
([#232](https://github.com/olafkfreund/ravn-agents/issues/232)) start
remediation the same way, so a silence also holds their `auto` decisions.
Alert rows are not marked `silenced_by`.
