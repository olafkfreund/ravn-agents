---
layout: page
title: Incidents
permalink: /incidents/
---

One fault that keeps firing, such as a crash-looping pod or a unit that keeps
failing, used to be a stream of events and a stream of notifications. Ravn
now groups the events of one fault on one host into an **incident**
([#252](https://github.com/olafkfreund/ravn-agents/issues/252)), with a status
of `open`, `acknowledged` or `resolved`. Grouping is deterministic: no model
runs.

## What opens an incident

Each event has a fault signature, `<Source>:<object>:<state>` (the same one
the knowledge base uses). The incident key is the event's host plus that
signature, so a fault on another host, or another fault on the same host, is
another incident. A workload's namespace is part of its object (`ns/name`).
An alert's key also carries its fingerprint, so two alerts of one name on one
host are two incidents.

Only events of severity `warning` or worse open or join an incident. Lower
events are stored and notified as before.

## Lifecycle

| Event | Effect |
|---|---|
| Warning-or-worse event, no incident for its key | A new `open` incident |
| Another event of the same fault | Joins the active incident; `event_count` and `last_seen_at` go up |
| An event of the same fault with a higher severity than the incident's | Joins it and raises its severity |
| No event of the fault for 24 hours | The incident becomes `resolved`, `resolved_by = idle` |
| Clear signal for the fault | The active incident becomes `resolved`, `resolved_by = auto` |
| The fault fires again within 15 minutes of being resolved | The same incident reopens as `open` |
| The fault fires again later | A new incident |

Clear signals:

| Fault | Clear |
|---|---|
| An agent went silent ([#212](https://github.com/olafkfreund/ravn-agents/issues/212)) | The agent reports again |
| A firing alert ([#232](https://github.com/olafkfreund/ravn-agents/issues/232)) | The same alert resolves |
| A Kubernetes health reason `<X>` ([#248](https://github.com/olafkfreund/ravn-agents/issues/248)) | `<X>Cleared` for the same workload |

Faults with no clear signal, such as failed units, journald events, failed
logins, config drift and Kubernetes node conditions, stay open until an admin
resolves them or a day passes with no event of the fault. A fault that recurs
after that quiet day opens a new incident and notifies again.

Every replica writes one fault's incident under a per-key Postgres lock, so
two replicas seeing the same fault at once make one incident.

## API

Viewers can read; acknowledging and resolving need the admin role.

| Route | Result |
|---|---|
| `GET /api/incidents?status=&limit=` | Incidents, newest activity first. `status` is `open`, `acknowledged`, `resolved` or `active` (not resolved); another value is `400`. `limit` defaults to 50, at most 500. |
| `GET /api/incidents/{id}` | `{ incident, events, remediations }`: the newest 100 events and the newest 100 remediations those events started. `404` if unknown. |
| `POST /api/incidents/{id}/acknowledge` | `open` to `acknowledged`, recording who. `409` if not open, `404` if unknown. |
| `POST /api/incidents/{id}/resolve` | `open` or `acknowledged` to `resolved`, recording who. `409` if already resolved, `404` if unknown. |

The portal's **Incidents** page lists them by status, shows each one's events
and remediations, and offers Acknowledge and Resolve to admins.

## Notifications

An `event` notification (`RAVN_NOTIFY_FILE`, #231) goes out when
an event opens an incident or raises its severity (for example a `critical`
event joining a `warning` incident), with the incident's id in the webhook
body as `incident_id`, or when no incident tracks the event. Other events
that join, reopen or resolve an incident send nothing. Remediation notifications
(`proposal`, `auto`) are unchanged. Alerts still send no `event` notification;
Alertmanager notifies them.

If incident tracking fails (for example the database lock times out after 5
seconds), the event is stored and notified as before.

## Retention

Event retention (`RAVN_EVENT_RETENTION_DAYS`) also removes resolved incidents
and incident links older than the cutoff. An active incident with no event
for a day resolves as `idle` first, so none is kept for good.

## Known limits

- Replicas each handle the messages they store first. A raise and its clear a
  few seconds apart can land on two replicas and be recorded out of order;
  the clear then finds nothing and the incident stays open until an admin
  resolves it.
- The title is the opening event's; the severity is the highest seen.
- Events stored before the upgrade are not grouped.
- No grouping across faults (for example by namespace), no interaction with
  silences, no MCP tools.
