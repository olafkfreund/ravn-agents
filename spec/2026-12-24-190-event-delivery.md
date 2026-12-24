---
status: approved
issue: 190
intent: intent/2026-12-24-190-event-delivery.md
---

# Spec: Outbox-first delivery, alert before explanation

## Design

### Server: a repeated publish is safe (O6)

- `db::insert_message` returns whether it inserted the row
  (`ON CONFLICT DO NOTHING` already exists).
- `db::update_explanation` only writes when the row has no explanation and its
  `agent_id` is the sender's, and returns whether it wrote. Its other caller,
  the K8s explainer (`maybe_explain`), counts and re-broadcasts only when it
  wrote. The primary key is
  `(id, occurred_at)`, so without the `agent_id` condition one agent could
  write text onto another's event.
- `ingest::persist_message`: a new row runs the side effects as today. An
  existing row runs none of them; if the message carries an explanation it is
  attached and, only if that wrote, the event is re-broadcast. A failed attach
  returns `false` (503, the agent retries).
- The HTTP routes already answer 503 on `false` (O1, no change).

### Agent: the outbox is the only publish path (O2, O3, O4)

- The outbox is opened before the transport connects. If the file cannot be
  opened, `:memory:` is used, so there is one code path.
- Startup, detections, digests and explanations are written to the outbox, then
  a drain task is woken (`tokio::sync::Notify`, plus a 10 s tick). If the write
  itself fails (full disk), one direct publish is spawned.
- The drain task removes an entry only when `Transport::publish` succeeds.
  `HttpTransport` succeeds on 202, and on the server's own marked 400/413/422
  (#178, unchanged: it can never be stored).
- On a failure the drain waits 1 s and continues after the failed entry; the
  tick goes back to the start (missed ticks are delayed, not replayed). A refused entry stays until oldest-drop removes
  it and never blocks the queue.
- `enqueue` replaces the body of an entry with the same event id. `delete`
  removes it only if the body is still the one that was sent, so an explanation
  written during a send is not lost.
- Oldest-drop exists; it gains a counter and a warn log.

### Agent: publish first, explain after (O5, O6)

- The detection loop queues the bare event, then hands it to one explainer task
  over a bounded channel (256, the size of the tap channel) with `try_send`.
  When the channel is full the event stays unexplained.
- The explainer calls the model (the existing `inference_timeout_secs` client
  timeout), sets `Message.explanation` and queues the same message again: same
  id, same `occurred_at`. No new wire type.
- If the bare entry is still queued, the two are merged and sent once.
- Digest mode is unchanged apart from going through the outbox.
- `last_detection` and `events_published` are updated when an event is queued,
  so an explained event is not counted twice.

### Docs (O7)

`docs/architecture.md` (transport) and `docs/upgrading.md`: HTTP is
acknowledged after storage and retried from the outbox; alerts are published
before their explanation; `nats://` and `ws://`
are at-most-once; `ravn-k8s` publishers do not retry; upgrade the server first.

## Alternatives rejected

- **NATS request/reply ack or JetStream.** See intent, question 1.
- **Keep publish-then-buffer-on-error.** An event in flight is not on disk.
- **Stop the drain at the first failure (today's flush).** With every event in
  the queue, one entry that can never be inserted (for example a NUL byte,
  which Postgres rejects) would block all alerts.
- **Classify SQLSTATE and answer 422 for bad data.** Covers only one cause; the
  skip covers a proxy's 413 or a 403 too, and drops nothing.
- **A separate "explanation" endpoint or message type.** New route, auth and
  wire type for what an idempotent re-publish does.
- **One task per event for inference.** Unbounded load on a CPU-only model.
- **A strict inline timeout instead of a follow-up.** Still delays every alert.

## Risks

- **New agent, old server:** the old server ignores the explanation and repeats
  the broadcast and remediation preparation for the duplicate. Server first.
- At-least-once over HTTP: a lost response means a resend. The server change
  makes that harmless.
- Delivery is no longer strictly oldest-first after a failure. The server
  orders by `occurred_at`.
- An explanation doubles that event's publishes against the per-agent rate
  limit (default burst 100, 10/s); a 429 is retried.
- One SQLite write per detection, on the async thread.
- Under a burst of more than 256 pending events some stay unexplained; today
  they are all explained, late.
- A server crash between the insert and the side effects skips them on the
  retry. Today the event's side effects are lost in the same crash.

## Verification

- O1: the existing dead-database tests `agent_publish_is_bound_to_the_token_and_host` and the `/ingest` allowlist test expect 503.
- O2: agent unit tests: an entry survives a failed publish and is removed after a successful one; the detection loop queues the event.
- O3: agent unit test: with a first entry that always fails, the second is delivered.
- O4: buffer unit test: cap 3, five entries, dropped count 2.
- O5: agent test with a model endpoint that never answers: the event is in the outbox within 1 s.
- O6: live Postgres test for `persist_message` (broadcasts, stored explanation,
  event count and remediation preparation); buffer unit test for replace and delete-if-unchanged.
- O7: `scripts/techdocs-sync.sh` leaves no drift and both docs say "at-most-once".
