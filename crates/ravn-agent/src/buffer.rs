//! Local SQLite outbox (#21, #190).
//!
//! Every message is written here before it is published and removed only once
//! the publish succeeds. Keyed by event id, latest body wins; bounded by a max
//! row count (oldest pruned). SQLite is bundled, so there is no system
//! dependency.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Context;
use ravn_core::Message;
use rusqlite::{params, Connection};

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
    /// Open (or create) the buffer at `path`, capped at `max` rows.
    pub fn open(path: &str, max: usize) -> anyhow::Result<Self> {
        let conn = Connection::open(path).with_context(|| format!("opening buffer at {path}"))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS outbox (
                 event_id    TEXT PRIMARY KEY,
                 message     TEXT NOT NULL,
                 enqueued_at INTEGER NOT NULL
             );",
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
        let pruned = conn.execute(
            "DELETE FROM outbox WHERE event_id IN (
                 SELECT event_id FROM outbox ORDER BY enqueued_at ASC, rowid ASC
                 LIMIT max(0, (SELECT count(*) FROM outbox) - ?1)
             )",
            params![self.max as i64],
        )? as u64;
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
        let mut stmt = conn.prepare(
            "SELECT event_id, message FROM outbox ORDER BY enqueued_at ASC, rowid ASC
             LIMIT ?1 OFFSET ?2",
        )?;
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

    pub fn len(&self) -> anyhow::Result<i64> {
        let conn = self.conn.lock().unwrap();
        Ok(conn.query_row("SELECT count(*) FROM outbox", [], |r| r.get(0))?)
    }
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
    fn prunes_beyond_cap() {
        let b = buf(3);
        for _ in 0..5 {
            b.enqueue(&msg()).unwrap();
        }
        assert_eq!(b.len().unwrap(), 3);
        assert_eq!(b.dropped(), 2);
    }
}
