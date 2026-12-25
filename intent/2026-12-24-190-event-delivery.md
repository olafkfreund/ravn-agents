---
status: approved
issue: 190
author: olafkfreund
---

# Intent: An event is not lost or delayed on its way to the control plane

Covers #190 (R1) and #192 (R3).

## Problem

- The host agent publishes first and writes to its SQLite outbox only when the
  publish returns an error. A detection that is in memory when the agent stops,
  or that is waiting on a publish or a model, is lost.
- The outbox is opened after the transport connects.
- The agent waits for the local model before it publishes. A slow or hung model
  delays that alert, and every alert behind it, by up to the inference timeout
  each.
- The server ignores a second copy of a stored event, but still counts it,
  broadcasts it and prepares a remediation for it again. A retry is therefore
  not safe, and an explanation that arrives later cannot be attached.
- A core NATS flush only says the bytes left the process. A failed insert on
  the NATS path drops the event.

The HTTP half of #190 (202 after a failed insert) is already fixed by #178 and
#179: `/agents/{id}/events` and `/ingest` answer 503.

## Proposed outcome

- **O1.** An HTTP publish whose event could not be stored is answered 503, never 202.
- **O2.** Every event the host agent emits is in its on-disk outbox before any publish attempt, and leaves it only after the transport reports success (HTTP 202).
- **O3.** An outbox entry that the control plane keeps refusing does not stop newer events from being delivered.
- **O4.** A full outbox drops its oldest entry and logs how many it has dropped.
- **O5.** A slow or hung local model does not delay an alert.
- **O6.** A later explanation is attached to the same stored event, only by that event's agent, and a repeated publish does not count, broadcast or remediate the event again.
- **O7.** The docs say which transports can lose events and that the server is upgraded before the agents.

## Affected users and systems

- Host agents (`ravn-agent`) and the control plane (`ravn-server`).
- Operators of agents on `nats://`: delivery stays at-most-once.

## Constraints

- No JetStream, no new dependency, no schema migration.
- No change to the `Message` wire shape, so old agents keep working.
- The `http(s)` agent without a token still exits so enrollment is retried (#178).

## Open questions

Settled with the manager's recommendations (owner pre-approved):

1. NATS acknowledgement (request/reply)? **No.** NATS is for trusted local
   setups (#178); document it as at-most-once. HTTP is the durable path. An ack
   would also need a negative reply and an upgrade order for no remote user.
2. Outbox "metric"? **A warn log with the running total.** `ravnd` has no
   metrics endpoint; a heartbeat field would need a schema migration.
3. An outbox for the Kubernetes publishers (`ravn-k8s`)? **Not here.** They
   log a failed publish and drop it, as today. File a follow-up issue if wanted.
4. Change the agent's default `server.url` (`nats://127.0.0.1:14222`)? **No.**
   It would break local setups.
