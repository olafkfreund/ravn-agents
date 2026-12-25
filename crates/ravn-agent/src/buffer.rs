//! Local SQLite outbox (#21, #190) and its drain, shared by `ravnd` and the
//! Kubernetes agents (#202).
//!
//! Every message is written here before it is published and removed only once
//! the publish succeeds. Keyed by event id, latest body wins; bounded by a max
//! row count (oldest pruned). SQLite is bundled, so there is no system
//! dependency.

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use ravn_core::Message;
use rusqlite::{params, Connection};
use tokio::sync::Notify;
use tokio::time::MissedTickBehavior;

/// The server answered and did not store this payload. Any other publish error,
/// including a gateway's 502 or 504, means the server was not reached.
#[derive(Debug)]
pub struct Refused(pub String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

/// Judge the control plane's answer to a publish: `Ok` means the entry can be
/// removed, a [`Refused`] error that it was answered but not stored, any other
/// error that the server was not reached.
pub fn ack(url: &str, response: &reqwest::Response) -> anyhow::Result<()> {
    let status = response.status();
    if status == reqwest::StatusCode::ACCEPTED {
        return Ok(());
    }
    // Only ravn-server's own rejection can never succeed. A proxy's 400 or
    // 413 (wrong port, body limit) must keep the alarm buffered.
    if matches!(status.as_u16(), 400 | 413 | 422)
        && response.headers().contains_key("x-ravn-publish")
    {
        tracing::error!(status = %status, url, "control plane rejected payload; dropping");
        return Ok(());
    }
    let failure = format!("POST {url} failed ({status})");
    // A gateway that cannot reach the server. 503 is the server's own
    // per-entry insert failure, so it stays a refusal.
    if matches!(status.as_u16(), 502 | 504) {
        anyhow::bail!(failure);
    }
    Err(Refused(failure).into())
}

// Both walk the `outbox_age` index: a sort would spill to a temporary file,
// which a read-only root cannot hold (#202).
const PRUNE_OLDEST: &str = "DELETE FROM outbox WHERE event_id IN (
     SELECT event_id FROM outbox ORDER BY enqueued_at ASC, rowid ASC
     LIMIT max(0, (SELECT count(*) FROM outbox) - ?1)
 )";
const READ_OLDEST: &str = "SELECT event_id, message FROM outbox ORDER BY enqueued_at ASC, rowid ASC
     LIMIT ?1 OFFSET ?2";

pub struct Buffer {
    conn: Mutex<Connection>,
    max: usize,
    dropped: AtomicU64,
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl Buffer {
    /// Open the outbox at `path`; if that fails (no volume, read-only root),
    /// warn and queue in memory instead. Logs how many entries are pending.
    pub fn open_or_memory(path: &str, max: usize) -> anyhow::Result<Self> {
        let buffer = match Self::open(path, max) {
            Ok(buffer) => buffer,
            Err(error) => {
                tracing::warn!(%error, path = %path, "outbox unavailable; using memory");
                Self::open(":memory:", max)?
            }
        };
        if let Ok(n) = buffer.len() {
            if n > 0 {
                tracing::info!(buffered = n, "outbox has pending events");
            }
        }
        Ok(buffer)
    }

    /// Open (or create) the buffer at `path`, capped at `max` rows.
    pub fn open(path: &str, max: usize) -> anyhow::Result<Self> {
        let conn = Connection::open(path).with_context(|| format!("opening buffer at {path}"))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS outbox (
                 event_id    TEXT PRIMARY KEY,
                 message     TEXT NOT NULL,
                 enqueued_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS outbox_age ON outbox (enqueued_at);",
        )
        .context("initializing buffer schema")?;
        Ok(Self { conn: Mutex::new(conn), max: max.max(1), dropped: AtomicU64::new(0) })
    }

    /// Store a message; a second one with the same event id replaces the body.
    /// Prunes oldest beyond the cap.
    pub fn enqueue(&self, msg: &Message) -> anyhow::Result<()> {
        let json = serde_json::to_string(msg).context("serializing message")?;
        let id = msg.event.id.to_string();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO outbox (event_id, message, enqueued_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(event_id) DO UPDATE SET message = excluded.message",
            params![id, json, now_secs()],
        )?;
        // Drop oldest rows beyond the cap (max(0, …) avoids SQLite's
        // "negative LIMIT = unlimited" footgun).
        let pruned = conn.execute(PRUNE_OLDEST, params![self.max as i64])? as u64;
        if pruned > 0 {
            self.dropped.fetch_add(pruned, Ordering::Relaxed);
            tracing::warn!(
                dropped = pruned,
                dropped_total = self.dropped(),
                "outbox full; dropped oldest"
            );
        }
        Ok(())
    }

    /// Messages dropped by the cap since start.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Oldest-first batch of `(event_id, stored_json, message)`, after the first
    /// `skip` entries. Unparseable rows are dropped.
    pub fn drain_batch(
        &self,
        skip: usize,
        n: usize,
    ) -> anyhow::Result<Vec<(String, String, Message)>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(READ_OLDEST)?;
        let rows = stmt
            .query_map(params![n as i64, skip as i64], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut out = Vec::new();
        for (id, json) in rows {
            match serde_json::from_str::<Message>(&json) {
                Ok(m) => out.push((id, json, m)),
                Err(_) => {
                    conn.execute("DELETE FROM outbox WHERE event_id = ?1", params![id])?;
                }
            }
        }
        Ok(out)
    }

    /// Remove an entry, unless its body changed since `stored_json` was read
    /// (an explanation queued during the send).
    pub fn delete(&self, event_id: &str, stored_json: &str) -> anyhow::Result<()> {
        self.conn.lock().unwrap().execute(
            "DELETE FROM outbox WHERE event_id = ?1 AND message = ?2",
            params![event_id, stored_json],
        )?;
        Ok(())
    }

    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> anyhow::Result<i64> {
        let conn = self.conn.lock().unwrap();
        Ok(conn.query_row("SELECT count(*) FROM outbox", [], |r| r.get(0))?)
    }
}

/// Put a message in the outbox and wake the drain. If the write itself fails
/// (full disk), publish it directly, once. That publish is awaited, so a broken
/// outbox slows the caller instead of piling up tasks.
pub async fn queue<F, Fut>(buffer: &Buffer, wake: &Notify, message: &Message, publish: F)
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = anyhow::Result<()>>,
{
    match buffer.enqueue(message) {
        Ok(()) => wake.notify_one(),
        Err(error) => {
            tracing::error!(%error, event_id = %message.event.id, "outbox write failed; publishing directly");
            if let Err(error) = publish().await {
                tracing::error!(%error, event_id = %message.event.id, "direct publish failed; event lost");
            }
        }
    }
}

/// Publish the outbox, continuing after the first `skip` entries, so a refused
/// entry never blocks the queue. An entry is removed only once published.
/// A refused entry is passed over; an unreachable server ends the pass. Returns
/// `false` when the caller should back off: unreachable, or nothing delivered.
pub async fn drain<F, Fut>(buffer: &Buffer, skip: &mut usize, mut publish: F) -> bool
where
    F: FnMut(Message) -> Fut,
    Fut: Future<Output = anyhow::Result<()>>,
{
    let (mut delivered, mut failed) = (false, false);
    loop {
        let batch = match buffer.drain_batch(*skip, 100) {
            Ok(batch) if batch.is_empty() => return delivered || !failed,
            Ok(batch) => batch,
            Err(error) => {
                tracing::warn!(%error, "outbox read failed");
                return false;
            }
        };
        for (id, stored, message) in batch {
            if let Err(error) = publish(message).await {
                *skip += 1;
                failed = true;
                tracing::warn!(%error, event_id = %id, "publish failed; kept in outbox");
                if error.is::<Refused>() {
                    continue;
                }
                return false;
            }
            delivered = true;
            // Skip it too, or a delete that keeps failing resends it every second.
            if let Err(error) = buffer.delete(&id, &stored) {
                *skip += 1;
                tracing::warn!(%error, event_id = %id, "outbox delete failed");
            }
        }
    }
}

/// The only publish path: drain on every wake-up; the tick retries the skipped
/// entries.
pub async fn drain_loop<F, Fut>(buffer: &Buffer, wake: &Notify, retry_every: Duration, mut publish: F)
where
    F: FnMut(Message) -> Fut,
    Fut: Future<Output = anyhow::Result<()>>,
{
    let mut tick = tokio::time::interval(retry_every);
    // Ticks missed during an outage must not fire back to back.
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut skip = 0;
    loop {
        if drain(buffer, &mut skip, &mut publish).await {
            tokio::select! {
                _ = wake.notified() => {}
                _ = tick.tick() => skip = 0,
            }
        } else {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

/// Start the drain task: publish on every wake-up, retry skipped entries every
/// 10 s.
pub fn spawn_drain<F, Fut>(buffer: Arc<Buffer>, wake: Arc<Notify>, publish: F)
where
    F: FnMut(Message) -> Fut + Send + 'static,
    Fut: Future<Output = anyhow::Result<()>> + Send,
{
    tokio::spawn(async move {
        drain_loop(&buffer, &wake, Duration::from_secs(10), publish).await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use ravn_core::{AgentId, Event, JournaldPayload, Payload, Severity};
    use uuid::Uuid;

    fn msg() -> Message {
        let now = Utc::now();
        Message::new(Event {
            id: Uuid::now_v7(),
            occurred_at: now,
            observed_at: now,
            agent_id: AgentId(Uuid::now_v7()),
            host: "h".into(),
            severity: Severity::Warning,
            title: "t".into(),
            category_hints: vec![],
            payload: Payload::Journald(JournaldPayload { message: "m".into(), ..Default::default() }),
        })
    }

    fn buf(max: usize) -> Buffer {
        Buffer::open(":memory:", max).unwrap()
    }

    #[test]
    fn enqueue_and_drain_roundtrips() {
        let b = buf(100);
        let m = msg();
        b.enqueue(&m).unwrap();
        assert_eq!(b.len().unwrap(), 1);
        let batch = b.drain_batch(0, 10).unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].2, m);
        b.delete(&batch[0].0, &batch[0].1).unwrap();
        assert_eq!(b.len().unwrap(), 0);
    }

    #[test]
    fn dedupes_by_event_id() {
        let b = buf(100);
        let m = msg();
        b.enqueue(&m).unwrap();
        b.enqueue(&m).unwrap();
        assert_eq!(b.len().unwrap(), 1);
    }

    fn explained(m: &Message) -> Message {
        let mut m = m.clone();
        m.explanation = Some(ravn_core::Explanation {
            text: "why".into(),
            suggested_check: None,
            model: "test".into(),
            generated_at: Utc::now(),
        });
        m
    }

    #[test]
    fn enqueue_replaces_the_body() {
        let b = buf(100);
        let m = msg();
        b.enqueue(&m).unwrap();
        b.enqueue(&explained(&m)).unwrap();
        let batch = b.drain_batch(0, 10).unwrap();
        assert!(batch[0].2.explanation.is_some());
    }

    #[test]
    fn delete_keeps_a_body_replaced_since_the_read() {
        let b = buf(100);
        let m = msg();
        b.enqueue(&m).unwrap();
        let (id, sent, _) = b.drain_batch(0, 10).unwrap().remove(0);
        b.enqueue(&explained(&m)).unwrap();
        b.delete(&id, &sent).unwrap();
        assert_eq!(b.len().unwrap(), 1);
    }

    #[test]
    fn skip_returns_the_entries_after() {
        let b = buf(100);
        let (first, second) = (msg(), msg());
        b.enqueue(&first).unwrap();
        b.enqueue(&second).unwrap();
        assert_eq!(b.drain_batch(1, 10).unwrap()[0].2, second);
    }

    #[test]
    fn ordered_reads_need_no_sort() {
        let b = buf(100);
        let conn = b.conn.lock().unwrap();
        for (sql, args) in [(PRUNE_OLDEST, params![3]), (READ_OLDEST, params![100, 500])] {
            let plan: Vec<String> = conn
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap()
                .query_map(args, |r| r.get(3))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert!(!plan.iter().any(|row| row.contains("TEMP B-TREE")), "{sql}: {plan:?}");
        }
    }

    #[test]
    fn prunes_beyond_cap() {
        let b = buf(3);
        for _ in 0..5 {
            b.enqueue(&msg()).unwrap();
        }
        assert_eq!(b.len().unwrap(), 3);
        assert_eq!(b.dropped(), 2);
    }
}
