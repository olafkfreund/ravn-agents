//! PostgreSQL access: pool setup, migrations, and message persistence.
//!
//! Uses SQLx's runtime query API (not the `query!` macros) so the build needs
//! no live database — important for the hermetic Nix build.

use std::collections::BTreeMap;

use anyhow::Context;
use chrono::{DateTime, Days, Duration, NaiveDate, NaiveTime, Utc};
use ravn_core::{
    ActionResult, ActionStatus, ApprovalRef, CommandEnvelope, Decision, Effectiveness, Heartbeat,
    Message, RemediationProposal, RemediationRecord, RiskTier,
};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgPoolOptions;
use sqlx::{FromRow, PgConnection, PgExecutor, PgPool};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::policy::{BlastCounts, BlastLimits, ControlSnapshot, Hold};
use crate::silence::{Silence, SilenceSpec, Subject};

/// A persisted event as returned by the read API.
///
/// Normalized columns are surfaced directly; `payload` and `explanation` are
/// the raw JSON forms of the `ravn-core` types.
#[derive(Debug, Clone, Serialize, ToSchema, FromRow)]
pub struct StoredEvent {
    pub id: Uuid,
    pub occurred_at: DateTime<Utc>,
    pub observed_at: DateTime<Utc>,
    /// When the control plane ingested it.
    pub received_at: DateTime<Utc>,
    pub agent_id: Uuid,
    pub host: String,
    pub severity: String,
    pub source: String,
    pub title: String,
    pub category_hints: Vec<String>,
    /// Source-specific payload (`ravn_core::Payload`) as JSON.
    #[schema(value_type = Object)]
    pub payload: serde_json::Value,
    /// LLM explanation (`ravn_core::Explanation`) as JSON, if present.
    #[schema(value_type = Object)]
    pub explanation: Option<serde_json::Value>,
    /// The operator silence that quieted this event at ingest (#233).
    pub silenced_by: Option<Uuid>,
    /// Changes seen on the host in the hour before this fault (#253); null when not a fault.
    #[schema(value_type = Option<Vec<Object>>)]
    pub recent_changes: Option<serde_json::Value>,
}

/// Connect to PostgreSQL and verify the connection.
pub async fn connect(database_url: &str) -> anyhow::Result<PgPool> {
    PgPoolOptions::new()
        .max_connections(10)
        .connect(database_url)
        .await
        .context("connecting to PostgreSQL")
}

/// Apply embedded migrations.
pub async fn migrate(pool: &PgPool) -> anyhow::Result<()> {
    sqlx::migrate!("./migrations")
        .run(pool)
        .await
        .context("running migrations")
}

/// Lightweight readiness ping.
pub async fn ping(pool: &PgPool) -> bool {
    // Bounded: a dead database must not hold a probe for the acquire timeout.
    let query = sqlx::query("SELECT 1").execute(pool);
    matches!(
        tokio::time::timeout(std::time::Duration::from_secs(2), query).await,
        Ok(Ok(_))
    )
}

/// Daily partitions kept ready after today.
const EVENT_PARTITIONS_AHEAD: u64 = 2;
/// Advisory-lock key, paired with the schema: one replica maintains one
/// `events` table at a time.
const EVENT_PARTITION_LOCK: i32 = 211;
/// Advisory lock class that serialises auto-approvals across replicas (#229).
const BLAST_RADIUS_LOCK: i32 = 229;
/// Advisory lock class, paired with schema and incident key: one writer per
/// fault across replicas (#252).
const INCIDENT_LOCK: i32 = 252;

/// The day of a daily partition, from its name: `events_p` plus exactly
/// eight digits that form a date. chrono alone also takes a sign and
/// blanks, and the name goes into `DROP TABLE` unquoted.
fn event_partition_day(table: &str) -> Option<NaiveDate> {
    let day = table.strip_prefix("events_p")?;
    (day.len() == 8 && day.bytes().all(|b| b.is_ascii_digit()))
        .then(|| NaiveDate::parse_from_str(day, "%Y%m%d").ok())
        .flatten()
}

/// Keep the daily partitions `events_pYYYYMMDD` of today and the next two
/// UTC days in place, and remove every event dated before 00:00 UTC of
/// `now` minus `retention_days` (0 keeps everything): expired partitions
/// are dropped; the catch-all has no partition to drop, so its expired
/// rows are deleted (#211).
pub async fn maintain_event_partitions(
    pool: &PgPool,
    retention_days: u32,
    now: DateTime<Utc>,
) -> anyhow::Result<()> {
    let today = now.date_naive();
    let name = |day: NaiveDate| format!("events_p{}", day.format("%Y%m%d"));
    let mut tx = pool
        .begin()
        .await
        .context("starting event partition maintenance")?;
    // A busy table fails this pass; it must not stall ingestion behind waiting DDL.
    sqlx::query("SET LOCAL lock_timeout = '5s'")
        .execute(&mut *tx)
        .await?;
    let mine: bool =
        sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1, hashtext(current_schema()))")
            .bind(EVENT_PARTITION_LOCK)
            .fetch_one(&mut *tx)
            .await?;
    if !mine {
        return Ok(()); // another replica is at it
    }
    let existing: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid \
         WHERE i.inhparent = 'events'::regclass",
    )
    .fetch_all(&mut *tx)
    .await
    .context("listing event partitions")?;
    let missing: Vec<NaiveDate> = (0..=EVENT_PARTITIONS_AHEAD)
        .map(|ahead| today + Days::new(ahead))
        .filter(|day| !existing.contains(&name(*day)))
        .collect();
    let cutoff = (retention_days > 0)
        .then(|| today.checked_sub_days(Days::new(retention_days.into())))
        .flatten();
    // Judged by name only: the catch-all and foreign names are never dropped.
    let expired: Vec<&String> = existing
        .iter()
        .filter(|table| matches!((event_partition_day(table), cutoff), (Some(day), Some(cutoff)) if day < cutoff))
        .collect();
    if !missing.is_empty() || !expired.is_empty() {
        // Readers and writers wait at the parent: no insert is routed to the
        // catch-all while a partition is attached, and no query holds a
        // partition this pass still has to lock.
        sqlx::query("LOCK TABLE ONLY events IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await
            .context("locking events")?;
    }
    for day in missing {
        // Built from dates only; DDL takes no bind parameters.
        let (table, from, to) = (name(day), day, day + Days::new(1));
        let range = format!("('{from} 00:00:00+00') TO ('{to} 00:00:00+00')");
        // Not `PARTITION OF`: that fails once the catch-all holds a row of the day.
        for sql in [
            format!("CREATE TABLE {table} (LIKE events INCLUDING DEFAULTS)"),
            format!(
                "WITH moved AS (DELETE FROM events_default WHERE occurred_at >= '{from} 00:00:00+00' \
                 AND occurred_at < '{to} 00:00:00+00' RETURNING *) INSERT INTO {table} SELECT * FROM moved"
            ),
            format!("ALTER TABLE events ATTACH PARTITION {table} FOR VALUES FROM {range}"),
        ] {
            sqlx::query(&sql)
                .execute(&mut *tx)
                .await
                .with_context(|| format!("creating event partition {table}"))?;
        }
        tracing::info!(partition = %table, "event partition created");
    }
    for table in expired {
        sqlx::query(&format!("DROP TABLE {table}"))
            .execute(&mut *tx)
            .await
            .with_context(|| format!("dropping event partition {table}"))?;
        tracing::info!(partition = %table, "expired event partition dropped");
    }
    // Before the cutoff sweep, so an incident idle past the cutoff goes too (#252).
    let idle = expire_idle_incidents(&mut tx, None, now - crate::incidents::IDLE_EXPIRY).await?;
    if idle > 0 {
        tracing::info!(idle, "idle incidents resolved");
    }
    if let Some(cutoff) = cutoff {
        let removed = sqlx::query("DELETE FROM events_default WHERE occurred_at < $1")
            .bind(cutoff.and_time(NaiveTime::MIN).and_utc())
            .execute(&mut *tx)
            .await
            .context("sweeping the event catch-all")?
            .rows_affected();
        if removed > 0 {
            tracing::info!(removed, "expired events removed from the catch-all");
        }
        // An alert not repeated for the retention period lost its resolve (#232).
        let removed = sqlx::query("DELETE FROM open_alerts WHERE seen_at < $1")
            .bind(cutoff.and_time(NaiveTime::MIN).and_utc())
            .execute(&mut *tx)
            .await
            .context("sweeping expired open alerts")?
            .rows_affected();
        if removed > 0 {
            tracing::info!(removed, "expired open alerts removed");
        }
        let removed =
            sqlx::query("DELETE FROM incidents WHERE status = 'resolved' AND resolved_at < $1")
                .bind(cutoff.and_time(NaiveTime::MIN).and_utc())
                .execute(&mut *tx)
                .await
                .context("sweeping expired incidents")?
                .rows_affected();
        if removed > 0 {
            tracing::info!(removed, "expired resolved incidents removed");
        }
        let removed = sqlx::query("DELETE FROM incident_events WHERE occurred_at < $1")
            .bind(cutoff.and_time(NaiveTime::MIN).and_utc())
            .execute(&mut *tx)
            .await
            .context("sweeping expired incident links")?
            .rows_affected();
        if removed > 0 {
            tracing::info!(removed, "expired incident links removed");
        }
    }
    tx.commit()
        .await
        .context("committing event partition maintenance")
}

/// Persist a message, marked with the silence that quieted it (#233).
/// Idempotent: a duplicate `(id, occurred_at)` is ignored. `true` when the row
/// is new.
pub async fn insert_message<'e>(
    pool: impl PgExecutor<'e>,
    msg: &Message,
    silenced_by: Option<Uuid>,
) -> anyhow::Result<bool> {
    let ev = &msg.event;
    let result = sqlx::query(
        r#"
        INSERT INTO events
            (id, occurred_at, observed_at, agent_id, host, severity, source,
             title, category_hints, payload, explanation, silenced_by)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
        ON CONFLICT (id, occurred_at) DO NOTHING
        "#,
    )
    .bind(ev.id)
    .bind(ev.occurred_at)
    .bind(ev.observed_at)
    .bind(ev.agent_id.0)
    .bind(&ev.host)
    .bind(enum_str(&ev.severity))
    .bind(enum_str(&ev.source()))
    .bind(&ev.title)
    .bind(&ev.category_hints)
    .bind(sqlx::types::Json(&ev.payload))
    .bind(msg.explanation.as_ref().map(sqlx::types::Json))
    .bind(silenced_by)
    .execute(pool)
    .await
    .context("inserting event")?;

    Ok(result.rows_affected() == 1)
}

/// Claim an alert's fingerprint for a new event (#232): `true` when this call
/// inserted the row, `false` when the alert is already open (its `seen_at` is
/// then refreshed). The primary key is the dedup lock between replicas.
pub async fn claim_alert<'e>(
    conn: impl PgExecutor<'e>,
    fingerprint: &str,
    event_id: Uuid,
    occurred_at: DateTime<Utc>,
) -> anyhow::Result<bool> {
    let open: Uuid = sqlx::query_scalar(
        "INSERT INTO open_alerts (fingerprint, event_id, occurred_at) VALUES ($1, $2, $3) \
         ON CONFLICT (fingerprint) DO UPDATE SET seen_at = now() RETURNING event_id",
    )
    .bind(fingerprint)
    .bind(event_id)
    .bind(occurred_at)
    .fetch_one(conn)
    .await
    .context("claiming an open alert")?;
    Ok(open == event_id)
}

/// Close an open alert (#232): its event's `(id, occurred_at)`, or `None` when
/// none was open. Of two racing closes only one gets the row.
pub async fn close_alert<'e>(
    conn: impl PgExecutor<'e>,
    fingerprint: &str,
) -> anyhow::Result<Option<(Uuid, DateTime<Utc>)>> {
    sqlx::query_as("DELETE FROM open_alerts WHERE fingerprint = $1 RETURNING event_id, occurred_at")
        .bind(fingerprint)
        .fetch_optional(conn)
        .await
        .context("closing an open alert")
}

/// Rewrite a resolved alert's event (#232); `false` when the event is gone
/// (expired with its partition).
pub async fn resolve_event<'e>(
    conn: impl PgExecutor<'e>,
    id: Uuid,
    occurred_at: DateTime<Utc>,
    title: &str,
    payload: &ravn_core::Payload,
) -> anyhow::Result<bool> {
    let result = sqlx::query(
        "UPDATE events SET title = $3, payload = $4 WHERE id = $1 AND occurred_at = $2",
    )
    .bind(id)
    .bind(occurred_at)
    .bind(title)
    .bind(sqlx::types::Json(payload))
    .execute(conn)
    .await
    .context("resolving an alert event")?;
    Ok(result.rows_affected() == 1)
}

/// What recording an event did to its incident (#252).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Track {
    Opened(Uuid),
    Joined(Uuid),
    /// Joined with a higher severity than the incident had.
    Escalated(Uuid),
    Reopened(Uuid),
    Resolved(Uuid),
    Nothing,
}

/// Attach `event` to the incident of `key`, in one transaction under a
/// per-key advisory lock (#252): a clear resolves the active incident; any
/// other event joins it, reopens one resolved within `window`, or opens one.
pub async fn record_incident(
    pool: &PgPool,
    key: &str,
    clears: bool,
    event: &ravn_core::Event,
    window: Duration,
    tickets: Option<(&crate::notify::Notifier, Option<&str>)>,
) -> anyhow::Result<Track> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL lock_timeout = '5s'")
        .execute(&mut *tx)
        .await?;
    // Every replica's writes for one fault run one at a time; other keys do not wait.
    sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext(current_schema() || '|' || $2))")
        .bind(INCIDENT_LOCK)
        .bind(key)
        .execute(&mut *tx)
        .await
        .context("taking the incident lock")?;
    // A fault quiet for a day is over: this event opens a new incident.
    expire_idle_incidents(
        &mut tx,
        Some(key),
        event.occurred_at - crate::incidents::IDLE_EXPIRY,
    )
    .await?;
    // FOR UPDATE: the API's acknowledge and resolve wait on the row, not the advisory lock.
    let candidate: Option<(Uuid, String, String)> = sqlx::query_as(
        "SELECT id, status, severity FROM incidents WHERE key = $1 \
           AND (status <> 'resolved' OR resolved_at > now() - $2 * interval '1 second') \
         ORDER BY status = 'resolved', opened_at DESC LIMIT 1 FOR UPDATE",
    )
    .bind(key)
    .bind(window.num_seconds())
    .fetch_optional(&mut *tx)
    .await
    .context("finding the incident")?;
    let mut linked = None;
    let track = match candidate {
        Some((id, status, _)) if clears && status != "resolved" => {
            sqlx::query(
                "UPDATE incidents SET status = 'resolved', resolved_at = now(), resolved_by = 'auto' \
                 WHERE id = $1",
            )
            .bind(id)
            .execute(&mut *tx)
            .await
            .context("resolving the incident")?;
            link_incident_event(&mut tx, id, event).await?;
            Track::Resolved(id)
        }
        _ if clears => Track::Nothing,
        Some((id, status, severity)) => {
            if !link_incident_event(&mut tx, id, event).await? {
                tx.commit().await?;
                return Ok(Track::Joined(id));
            }
            linked = Some(id);
            let reopen = status == "resolved";
            let escalates = serde_json::from_value::<ravn_core::Severity>(severity.into())
                .is_ok_and(|s| event.severity > s);
            if escalates {
                sqlx::query("UPDATE incidents SET severity = $2 WHERE id = $1")
                    .bind(id)
                    .bind(enum_str(&event.severity))
                    .execute(&mut *tx)
                    .await
                    .context("raising the incident severity")?;
            }
            if reopen {
                sqlx::query(
                    "UPDATE incidents SET status = 'open', acknowledged_at = NULL, \
                     acknowledged_by = NULL, resolved_at = NULL, resolved_by = NULL, ticket_episode=ticket_episode+1, ticket_reopened_at=now() WHERE id = $1",
                )
                .bind(id)
                .execute(&mut *tx)
                .await
                .context("reopening the incident")?;
            }
            sqlx::query(
                "UPDATE incidents SET event_count = event_count + 1, \
                     last_seen_at = greatest(last_seen_at, $2) WHERE id = $1",
            )
            .bind(id)
            .bind(event.occurred_at)
            .execute(&mut *tx)
            .await
            .context("counting the incident event")?;
            if escalates {
                Track::Escalated(id)
            } else if reopen {
                Track::Reopened(id)
            } else {
                Track::Joined(id)
            }
        }
        None => {
            let id = Uuid::now_v7();
            sqlx::query(
                "INSERT INTO incidents (id, key, host, title, severity, status, opened_at, last_seen_at) \
                 VALUES ($1, $2, $3, $4, $5, 'open', $6, $6)",
            )
            .bind(id)
            .bind(key)
            .bind(&event.host)
            .bind(&event.title)
            .bind(enum_str(&event.severity))
            .bind(event.occurred_at)
            .execute(&mut *tx)
            .await
            .context("opening an incident")?;
            link_incident_event(&mut tx, id, event).await?;
            linked = Some(id);
            Track::Opened(id)
        }
    };
    if let (Some(id), Some((routes, template))) = (linked, tickets) {
        crate::tickets::record(&mut tx, id, event, routes, template).await?;
    }
    tx.commit().await.context("committing the incident")?;
    Ok(track)
}

/// Resolve as `idle` the active incidents last seen before `before`, of `key`
/// or of every key. `resolved_at` is their last event, so none reopens.
async fn expire_idle_incidents(
    conn: &mut PgConnection,
    key: Option<&str>,
    before: DateTime<Utc>,
) -> anyhow::Result<u64> {
    Ok(sqlx::query(
        "UPDATE incidents SET status = 'resolved', resolved_at = last_seen_at, resolved_by = 'idle' \
         WHERE status <> 'resolved' AND last_seen_at < $1 AND ($2::text IS NULL OR key = $2)",
    )
    .bind(before)
    .bind(key)
    .execute(conn)
    .await
    .context("expiring idle incidents")?
    .rows_affected())
}

/// Link an event to an incident; `true` when the link is new.
async fn link_incident_event(
    conn: &mut PgConnection,
    incident: Uuid,
    event: &ravn_core::Event,
) -> anyhow::Result<bool> {
    let result = sqlx::query(
        "INSERT INTO incident_events (incident_id, event_id, occurred_at) VALUES ($1, $2, $3) \
         ON CONFLICT DO NOTHING",
    )
    .bind(incident)
    .bind(event.id)
    .bind(event.occurred_at)
    .execute(conn)
    .await
    .context("linking an incident event")?;
    Ok(result.rows_affected() == 1)
}

/// An incident as the API returns it (#252).
#[derive(Debug, Clone, PartialEq, Serialize, FromRow)]
pub struct Incident {
    pub id: Uuid,
    pub key: String,
    pub host: String,
    pub title: String,
    pub severity: String,
    pub status: String,
    pub opened_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub event_count: i64,
    pub acknowledged_at: Option<DateTime<Utc>>,
    pub acknowledged_by: Option<String>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub resolved_by: Option<String>,
}

/// A remediation started by one of an incident's events.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct IncidentRemediation {
    pub proposal_id: Uuid,
    pub template_id: String,
    pub decision_state: String,
    pub proposal_created_at: DateTime<Utc>,
}

/// Incidents, newest `last_seen_at` first; `status` is a status or `active`.
pub async fn list_incidents(
    pool: &PgPool,
    status: Option<&str>,
    limit: i64,
) -> anyhow::Result<Vec<Incident>> {
    sqlx::query_as(
        "SELECT * FROM incidents \
         WHERE $1::text IS NULL OR status = $1 OR ($1 = 'active' AND status <> 'resolved') \
         ORDER BY last_seen_at DESC LIMIT $2",
    )
    .bind(status)
    .bind(limit)
    .fetch_all(pool)
    .await
    .context("listing incidents")
}

pub async fn get_incident(pool: &PgPool, id: Uuid) -> anyhow::Result<Option<Incident>> {
    sqlx::query_as("SELECT * FROM incidents WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await
        .context("fetching an incident")
}

/// The newest 100 stored events of an incident.
pub async fn incident_events(pool: &PgPool, id: Uuid) -> anyhow::Result<Vec<StoredEvent>> {
    sqlx::query_as(
        "SELECT e.id, e.occurred_at, e.observed_at, e.received_at, e.agent_id, e.host, \
                e.severity, e.source, e.title, e.category_hints, e.payload, e.explanation, e.silenced_by, e.recent_changes \
           FROM incident_events l JOIN events e ON e.id = l.event_id AND e.occurred_at = l.occurred_at \
          WHERE l.incident_id = $1 ORDER BY e.occurred_at DESC LIMIT 100",
    )
    .bind(id)
    .fetch_all(pool)
    .await
    .context("listing incident events")
}

pub async fn incident_remediations(
    pool: &PgPool,
    id: Uuid,
) -> anyhow::Result<Vec<IncidentRemediation>> {
    sqlx::query_as(
        "SELECT r.proposal_id, r.template_id, r.decision_state, r.proposal_created_at \
           FROM incident_events l JOIN remediation_records r ON r.event_id = l.event_id \
          WHERE l.incident_id = $1 ORDER BY r.proposal_created_at DESC LIMIT 100",
    )
    .bind(id)
    .fetch_all(pool)
    .await
    .context("listing incident remediations")
}

/// The result of an acknowledge or resolve.
#[derive(Debug)]
pub enum StatusChange {
    Changed(Box<Incident>),
    WrongState,
    NotFound,
}

/// Move an incident to `to` (`acknowledged` from `open`, `resolved` from
/// either active status) as `actor`. Waits on the row lock of a concurrent
/// [`record_incident`], so an auto and a manual resolve never both win.
pub async fn set_incident_status(
    pool: &PgPool,
    id: Uuid,
    to: &str,
    actor: &str,
) -> anyhow::Result<StatusChange> {
    let sql = match to {
        "acknowledged" => {
            "UPDATE incidents SET status = 'acknowledged', acknowledged_at = now(), \
             acknowledged_by = $2 WHERE id = $1 AND status = 'open' RETURNING *"
        }
        "resolved" => {
            "UPDATE incidents SET status = 'resolved', resolved_at = now(), resolved_by = $2 \
             WHERE id = $1 AND status IN ('open', 'acknowledged') RETURNING *"
        }
        _ => anyhow::bail!("unknown incident status {to}"),
    };
    let changed: Option<Incident> = sqlx::query_as(sql)
        .bind(id)
        .bind(actor)
        .fetch_optional(pool)
        .await
        .context("changing an incident")?;
    Ok(match changed {
        Some(incident) => StatusChange::Changed(Box::new(incident)),
        None if get_incident(pool, id).await?.is_some() => StatusChange::WrongState,
        None => StatusChange::NotFound,
    })
}

/// The one enrolled agent on `host` (#232), or `None` for none or several.
pub async fn enrolled_agent_for_host<'e>(
    conn: impl PgExecutor<'e>,
    host: &str,
) -> anyhow::Result<Option<Uuid>> {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT agent_id FROM agents WHERE host = $1 AND agent_token_hash IS NOT NULL LIMIT 2",
    )
    .bind(host)
    .fetch_all(conn)
    .await
    .context("looking up the agent for an alert's host")?;
    Ok(match ids[..] {
        [id] => Some(id),
        _ => None,
    })
}

/// Attach an event's LLM explanation: the control plane's for K8s events (#58),
/// or an agent's follow-up publish (#192). Only the event's own agent, and only
/// once; the stored title and payload when it wrote. The partition key `occurred_at` is in the WHERE
/// so the UPDATE targets a single partition.
pub async fn update_explanation(
    pool: &PgPool,
    event: &ravn_core::Event,
    explanation: &ravn_core::Explanation,
) -> anyhow::Result<Option<(String, sqlx::types::Json<ravn_core::Payload>)>> {
    sqlx::query_as(
        "UPDATE events SET explanation = $4 \
         WHERE id = $1 AND occurred_at = $2 AND agent_id = $3 AND explanation IS NULL \
         RETURNING title, payload",
    )
    .bind(event.id)
    .bind(event.occurred_at)
    .bind(event.agent_id.0)
    .bind(sqlx::types::Json(explanation))
    .fetch_optional(pool)
    .await
    .context("updating event explanation")
}

/// Build the API/wire `StoredEvent` shape from a `Message` (for live fan-out).
pub fn message_to_stored(msg: &Message) -> StoredEvent {
    let ev = &msg.event;
    StoredEvent {
        id: ev.id,
        occurred_at: ev.occurred_at,
        observed_at: ev.observed_at,
        received_at: Utc::now(),
        agent_id: ev.agent_id.0,
        host: ev.host.clone(),
        severity: enum_str(&ev.severity),
        source: enum_str(&ev.source()),
        title: ev.title.clone(),
        category_hints: ev.category_hints.clone(),
        payload: serde_json::to_value(&ev.payload).unwrap_or(serde_json::Value::Null),
        explanation: msg
            .explanation
            .as_ref()
            .map(|e| serde_json::to_value(e).unwrap_or(serde_json::Value::Null)),
        silenced_by: None,
        recent_changes: None,
    }
}

/// Build the API/wire `StoredEvent` shape from a synthetic control-plane
/// [`Event`] (#149). Used for self-observability events (e.g. circuit-breaker
/// trips) that are fanned out to WebSocket subscribers but not persisted in
/// the database.
pub fn synthetic_event_to_stored(ev: &ravn_core::Event) -> StoredEvent {
    StoredEvent {
        id: ev.id,
        occurred_at: ev.occurred_at,
        observed_at: ev.observed_at,
        received_at: Utc::now(),
        agent_id: ev.agent_id.0,
        host: ev.host.clone(),
        severity: enum_str(&ev.severity),
        source: enum_str(&ev.source()),
        title: ev.title.clone(),
        category_hints: ev.category_hints.clone(),
        payload: serde_json::to_value(&ev.payload).unwrap_or(serde_json::Value::Null),
        explanation: None,
        silenced_by: None,
        recent_changes: None,
    }
}

/// Filters and cursor of the event list (#236); `None` or empty is "any".
#[derive(Debug, Default)]
pub struct EventQuery {
    pub host: Option<String>,
    pub severities: Vec<String>,
    pub sources: Vec<String>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub text: Option<String>,
    pub before: Option<(DateTime<Utc>, Uuid)>,
    pub limit: i64,
}

/// Events matching `q`, newest first (`occurred_at DESC, id DESC`).
pub async fn list_events(pool: &PgPool, q: &EventQuery) -> anyhow::Result<Vec<StoredEvent>> {
    // Read-only: the transaction only scopes the timeout and is dropped without commit.
    let mut tx = pool.begin().await.context("starting event list")?;
    // shortcut: a rare `text` with no time range walks the whole index and is cut at 5 s; add pg_trgm if searches time out.
    sqlx::query("SET LOCAL statement_timeout = '5s'")
        .execute(&mut *tx)
        .await?;
    list_events_on(&mut tx, q).await
}

/// `list_events` on a caller's connection, under the caller's timeout.
pub async fn list_events_on(
    conn: &mut PgConnection,
    q: &EventQuery,
) -> anyhow::Result<Vec<StoredEvent>> {
    let mut sql = sqlx::QueryBuilder::<sqlx::Postgres>::new(
        "SELECT id, occurred_at, observed_at, received_at, agent_id, host, \
         severity, source, title, category_hints, payload, explanation, silenced_by, \
         recent_changes FROM events WHERE true",
    );
    // Only present filters, so each combination is planned with its values.
    if let Some(host) = &q.host {
        sql.push(" AND host = ").push_bind(host);
    }
    if !q.severities.is_empty() {
        sql.push(" AND severity = ANY(")
            .push_bind(&q.severities)
            .push(")");
    }
    if !q.sources.is_empty() {
        sql.push(" AND source = ANY(")
            .push_bind(&q.sources)
            .push(")");
    }
    if let Some(since) = q.since {
        sql.push(" AND occurred_at >= ").push_bind(since);
    }
    if let Some(until) = q.until {
        sql.push(" AND occurred_at < ").push_bind(until);
    }
    if let Some(text) = &q.text {
        sql.push(" AND (strpos(lower(title), lower(")
            .push_bind(text)
            .push(")) > 0 OR strpos(lower(host), lower(")
            .push_bind(text)
            .push(")) > 0)");
    }
    if let Some((at, id)) = q.before {
        // The plain bound prunes newer partitions; the row compare breaks ties.
        sql.push(" AND occurred_at <= ")
            .push_bind(at)
            .push(" AND (occurred_at, id) < (")
            .push_bind(at)
            .push(", ")
            .push_bind(id)
            .push(")");
    }
    sql.push(" ORDER BY occurred_at DESC, id DESC LIMIT ")
        .push_bind(q.limit);
    sql.build_query_as::<StoredEvent>()
        .fetch_all(conn)
        .await
        .context("listing events")
}

/// A single event, or `None` if unknown.
pub async fn get_event(pool: &PgPool, id: Uuid) -> anyhow::Result<Option<StoredEvent>> {
    sqlx::query_as::<_, StoredEvent>(
        r#"
        SELECT id, occurred_at, observed_at, received_at, agent_id, host,
               severity, source, title, category_hints, payload, explanation, silenced_by,
               recent_changes
        FROM events
        WHERE id = $1
        "#,
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .context("fetching event")
}

/// Store the changes found for a new fault (#253).
pub async fn set_recent_changes<'e>(
    pool: impl PgExecutor<'e>,
    id: Uuid,
    at: DateTime<Utc>,
    changes: &[ravn_core::RecentChange],
) -> anyhow::Result<()> {
    sqlx::query("UPDATE events SET recent_changes = $3 WHERE id = $1 AND occurred_at = $2")
        .bind(id)
        .bind(at)
        .bind(sqlx::types::Json(changes))
        .execute(pool)
        .await
        .context("storing recent changes")?;
    Ok(())
}

/// The changes stored with an event; `None` when not a fault or not looked up.
pub async fn recent_changes_of(
    pool: &PgPool,
    id: Uuid,
    at: DateTime<Utc>,
) -> anyhow::Result<Option<Vec<ravn_core::RecentChange>>> {
    let row: Option<Option<sqlx::types::Json<Vec<ravn_core::RecentChange>>>> =
        sqlx::query_scalar("SELECT recent_changes FROM events WHERE id = $1 AND occurred_at = $2")
            .bind(id)
            .bind(at)
            .fetch_optional(pool)
            .await
            .context("reading recent changes")?;
    Ok(row.flatten().map(|j| j.0))
}

/// Remediation commands dispatched to `host` in `[since, until)`, newest first,
/// as (dispatched at, template, outcome). With a namespace, only those whose
/// proposal has no namespace or the same one (#253).
pub async fn recent_remediations<'e>(
    pool: impl PgExecutor<'e>,
    host: &str,
    namespace: Option<&str>,
    since: DateTime<Utc>,
    until: DateTime<Utc>,
    limit: i64,
) -> anyhow::Result<Vec<(DateTime<Utc>, String, Option<String>)>> {
    // shortcut: no created_at index on remediation_commands (one row per dispatched command); add one if the table grows past a few thousand rows.
    sqlx::query_as(
        "SELECT c.created_at, r.template_id, c.outcome \
         FROM remediation_commands c JOIN remediation_records r ON r.command_id = c.command_id \
         WHERE r.host = $1 AND c.created_at >= $3 AND c.created_at < $4 \
           AND ($2::text IS NULL OR coalesce(r.proposal->'params'->>'namespace', $2) = $2) \
         ORDER BY c.created_at DESC LIMIT $5",
    )
    .bind(host)
    .bind(namespace)
    .bind(since)
    .bind(until)
    .bind(limit)
    .fetch_all(pool)
    .await
    .context("reading recent remediations")
}

/// Control changes in `[since, until)`, newest first, as (at, old, new) (#253).
pub async fn recent_control_changes<'e>(
    pool: impl PgExecutor<'e>,
    since: DateTime<Utc>,
    until: DateTime<Utc>,
    limit: i64,
) -> anyhow::Result<Vec<(DateTime<Utc>, serde_json::Value, serde_json::Value)>> {
    sqlx::query_as(
        "SELECT changed_at, old, new FROM control_state_audit \
         WHERE changed_at >= $1 AND changed_at < $2 ORDER BY changed_at DESC LIMIT $3",
    )
    .bind(since)
    .bind(until)
    .bind(limit)
    .fetch_all(pool)
    .await
    .context("reading recent control changes")
}

/// A registered agent with its derived liveness status and labels.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Agent {
    pub agent_id: Uuid,
    pub host: String,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    /// `online` | `stale` | `offline`, derived from `last_seen`.
    pub status: String,
    /// User-defined key/value labels.
    pub labels: BTreeMap<String, String>,
    /// Health from the latest heartbeat (#20), if any.
    pub last_heartbeat: Option<DateTime<Utc>>,
    pub uptime_secs: Option<i64>,
    pub inference_enabled: Option<bool>,
    pub events_published: Option<i64>,
}

/// One grouping dimension (label key) and its values.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CategoryDimension {
    pub key: String,
    pub values: Vec<CategoryValue>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CategoryValue {
    pub value: String,
    pub agent_count: i64,
}

#[derive(FromRow)]
struct AgentRow {
    agent_id: Uuid,
    host: String,
    first_seen: DateTime<Utc>,
    last_seen: DateTime<Utc>,
    last_heartbeat: Option<DateTime<Utc>>,
    uptime_secs: Option<i64>,
    inference_enabled: Option<bool>,
    events_published: Option<i64>,
}

const AGENT_COLUMNS: &str =
    "agent_id, host, first_seen, last_seen, last_heartbeat, uptime_secs, inference_enabled, events_published";

#[derive(FromRow)]
struct LabelRow {
    agent_id: Uuid,
    key: String,
    value: String,
}

/// Liveness from last-seen age.
fn agent_status(last_seen: DateTime<Utc>, now: DateTime<Utc>) -> &'static str {
    let age = now - last_seen;
    if age < Duration::seconds(60) {
        "online"
    } else if age < Duration::seconds(300) {
        "stale"
    } else {
        "offline"
    }
}

/// Record that an agent is alive (called on every ingested event).
pub async fn touch_agent<'e>(
    pool: impl PgExecutor<'e>,
    agent_id: Uuid,
    host: &str,
) -> anyhow::Result<()> {
    sqlx::query(
        r#"
        INSERT INTO agents (agent_id, host, last_seen) VALUES ($1, $2, now())
        ON CONFLICT (agent_id) DO UPDATE SET host = EXCLUDED.host, last_seen = now()
        "#,
    )
    .bind(agent_id)
    .bind(host)
    .execute(pool)
    .await
    .context("touching agent")?;
    Ok(())
}

/// Stamp issuance and expiry on the row locked by the enrollment transaction.
pub async fn record_enrollment<'e>(
    pool: impl PgExecutor<'e>,
    agent_id: Uuid,
    cert_not_after: DateTime<Utc>,
) -> anyhow::Result<()> {
    sqlx::query("UPDATE agents SET enrolled_at = now(), cert_not_after = $2 WHERE agent_id = $1")
        .bind(agent_id)
        .bind(cert_not_after)
        .execute(pool)
        .await
        .context("recording enrollment")?;
    Ok(())
}

pub async fn agent_token_hash_for<'e>(
    pool: impl PgExecutor<'e>,
    id: Uuid,
) -> anyhow::Result<Option<Vec<u8>>> {
    Ok(
        sqlx::query_scalar("SELECT agent_token_hash FROM agents WHERE agent_id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await?
            .flatten(),
    )
}

pub async fn set_agent_token_hash<'e>(
    pool: impl PgExecutor<'e>,
    id: Uuid,
    hash: &[u8],
) -> anyhow::Result<()> {
    sqlx::query("UPDATE agents SET agent_token_hash = $2 WHERE agent_id = $1")
        .bind(id)
        .bind(hash)
        .execute(pool)
        .await?;
    Ok(())
}

/// The `(agent_id, host)` an agent credential belongs to.
pub async fn agent_for_token_hash(
    pool: &PgPool,
    hash: &[u8],
) -> anyhow::Result<Option<(String, String)>> {
    Ok(
        sqlx::query_as("SELECT agent_id::text, host FROM agents WHERE agent_token_hash = $1")
            .bind(hash)
            .fetch_optional(pool)
            .await?,
    )
}

/// All registered agents with status and labels.
pub async fn list_agents(pool: &PgPool) -> anyhow::Result<Vec<Agent>> {
    let rows =
        sqlx::query_as::<_, AgentRow>(&format!("SELECT {AGENT_COLUMNS} FROM agents ORDER BY host"))
            .fetch_all(pool)
            .await
            .context("listing agents")?;

    let labels = sqlx::query_as::<_, LabelRow>("SELECT agent_id, key, value FROM agent_labels")
        .fetch_all(pool)
        .await
        .context("loading labels")?;

    let mut by_agent: BTreeMap<Uuid, BTreeMap<String, String>> = BTreeMap::new();
    for l in labels {
        by_agent
            .entry(l.agent_id)
            .or_default()
            .insert(l.key, l.value);
    }

    let now = Utc::now();
    Ok(rows
        .into_iter()
        .map(|r| Agent {
            status: agent_status(r.last_seen, now).to_string(),
            labels: by_agent.remove(&r.agent_id).unwrap_or_default(),
            agent_id: r.agent_id,
            host: r.host,
            first_seen: r.first_seen,
            last_seen: r.last_seen,
            last_heartbeat: r.last_heartbeat,
            uptime_secs: r.uptime_secs,
            inference_enabled: r.inference_enabled,
            events_published: r.events_published,
        })
        .collect())
}

/// One agent's labels (empty for an unknown or unlabelled agent).
pub async fn agent_labels<'e>(
    pool: impl PgExecutor<'e>,
    id: Uuid,
) -> anyhow::Result<BTreeMap<String, String>> {
    let labels = sqlx::query_as::<_, LabelRow>(
        "SELECT agent_id, key, value FROM agent_labels WHERE agent_id = $1",
    )
    .bind(id)
    .fetch_all(pool)
    .await
    .context("fetching labels")?;
    Ok(labels.into_iter().map(|l| (l.key, l.value)).collect())
}

/// A single agent, or `None` if unknown.
pub async fn get_agent(pool: &PgPool, id: Uuid) -> anyhow::Result<Option<Agent>> {
    let Some(r) = sqlx::query_as::<_, AgentRow>(&format!(
        "SELECT {AGENT_COLUMNS} FROM agents WHERE agent_id = $1"
    ))
    .bind(id)
    .fetch_optional(pool)
    .await
    .context("fetching agent")?
    else {
        return Ok(None);
    };

    Ok(Some(Agent {
        status: agent_status(r.last_seen, Utc::now()).to_string(),
        labels: agent_labels(pool, id).await?,
        agent_id: r.agent_id,
        host: r.host,
        first_seen: r.first_seen,
        last_seen: r.last_seen,
        last_heartbeat: r.last_heartbeat,
        uptime_secs: r.uptime_secs,
        inference_enabled: r.inference_enabled,
        events_published: r.events_published,
    }))
}

/// Record a heartbeat: refresh liveness and store the health snapshot.
pub async fn record_heartbeat(pool: &PgPool, hb: &Heartbeat) -> anyhow::Result<()> {
    sqlx::query(
        r#"
        INSERT INTO agents
            (agent_id, host, last_seen, last_heartbeat, uptime_secs, inference_enabled, events_published)
        VALUES ($1, $2, now(), now(), $3, $4, $5)
        ON CONFLICT (agent_id) DO UPDATE SET
            host = EXCLUDED.host,
            last_seen = now(),
            last_heartbeat = now(),
            uptime_secs = EXCLUDED.uptime_secs,
            inference_enabled = EXCLUDED.inference_enabled,
            events_published = EXCLUDED.events_published
        "#,
    )
    .bind(hb.agent_id.0)
    .bind(&hb.host)
    .bind(hb.uptime_secs as i64)
    .bind(hb.inference_enabled)
    .bind(hb.events_published as i64)
    .execute(pool)
    .await
    .context("recording heartbeat")?;
    Ok(())
}

/// An agent whose silence mark just changed (#212).
#[derive(FromRow)]
pub struct SilenceChange {
    pub agent_id: Uuid,
    pub host: String,
    pub last_seen: DateTime<Utc>,
}

/// Mark the heartbeating agents that reported nothing for `window` as silent
/// and return them. Each agent goes to one caller only: a concurrent caller
/// waits for the row and then sees the mark (#212).
pub async fn claim_silent<'e>(
    db: impl PgExecutor<'e>,
    window: std::time::Duration,
) -> anyhow::Result<Vec<SilenceChange>> {
    sqlx::query_as(
        r#"
        UPDATE agents SET silent_since = now()
        WHERE silent_since IS NULL AND last_heartbeat IS NOT NULL
          AND last_seen < now() - make_interval(secs => $1)
        RETURNING agent_id, host, last_seen
        "#,
    )
    .bind(window.as_secs_f64())
    .fetch_all(db)
    .await
    .context("claiming silent agents")
}

/// Clear the mark of the silent agents that reported again and return them;
/// one caller only, as in [`claim_silent`] (#212).
pub async fn claim_recovered<'e>(db: impl PgExecutor<'e>) -> anyhow::Result<Vec<SilenceChange>> {
    sqlx::query_as(
        r#"
        UPDATE agents SET silent_since = NULL
        WHERE silent_since IS NOT NULL AND last_seen > silent_since
        RETURNING agent_id, host, last_seen
        "#,
    )
    .fetch_all(db)
    .await
    .context("claiming recovered agents")
}

/// Replace an agent's labels. Returns `false` if the agent is unknown.
pub async fn replace_labels(
    pool: &PgPool,
    id: Uuid,
    labels: &BTreeMap<String, String>,
) -> anyhow::Result<bool> {
    let mut tx = pool.begin().await?;
    let exists: Option<(Uuid,)> = sqlx::query_as("SELECT agent_id FROM agents WHERE agent_id = $1")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
    if exists.is_none() {
        return Ok(false);
    }

    sqlx::query("DELETE FROM agent_labels WHERE agent_id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    for (key, value) in labels {
        sqlx::query("INSERT INTO agent_labels (agent_id, key, value) VALUES ($1, $2, $3)")
            .bind(id)
            .bind(key)
            .bind(value)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(true)
}

/// Delete an agent (cascades labels). Returns `false` if unknown.
pub async fn delete_agent(pool: &PgPool, id: Uuid) -> anyhow::Result<bool> {
    let n = sqlx::query("DELETE FROM agents WHERE agent_id = $1")
        .bind(id)
        .execute(pool)
        .await
        .context("deleting agent")?
        .rows_affected();
    Ok(n > 0)
}

/// Grouping dimensions: each label key with its values and agent counts.
pub async fn list_categories(pool: &PgPool) -> anyhow::Result<Vec<CategoryDimension>> {
    let rows = sqlx::query_as::<_, (String, String, i64)>(
        "SELECT key, value, count(*) FROM agent_labels GROUP BY key, value ORDER BY key, value",
    )
    .fetch_all(pool)
    .await
    .context("listing categories")?;

    let mut dims: Vec<CategoryDimension> = Vec::new();
    for (key, value, count) in rows {
        match dims.last_mut() {
            Some(d) if d.key == key => d.values.push(CategoryValue {
                value,
                agent_count: count,
            }),
            _ => dims.push(CategoryDimension {
                key,
                values: vec![CategoryValue {
                    value,
                    agent_count: count,
                }],
            }),
        }
    }
    Ok(dims)
}

/// The fleet shaped for the topology diagram.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Topology {
    /// The label key used for grouping, if any.
    pub group_by: Option<String>,
    /// Available grouping dimensions (label keys).
    pub dimensions: Vec<String>,
    pub groups: Vec<TopologyGroup>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TopologyGroup {
    /// Group label value (or "ungrouped"/"all").
    pub key: String,
    pub nodes: Vec<TopologyNode>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TopologyNode {
    pub agent_id: Uuid,
    pub host: String,
    pub status: String,
    /// Worst severity among the agent's recent events (last 24h), if any.
    pub severity: Option<String>,
    pub labels: BTreeMap<String, String>,
}

fn severity_from_rank(rank: i32) -> &'static str {
    match rank {
        5 => "critical",
        4 => "error",
        3 => "warning",
        2 => "notice",
        _ => "info",
    }
}

/// Build the topology view, grouping agents by the given label key.
pub async fn topology(pool: &PgPool, group_by: Option<&str>) -> anyhow::Result<Topology> {
    let agents = list_agents(pool).await?;

    // Worst recent severity per agent (last 24h).
    let sev_rows = sqlx::query_as::<_, (Uuid, i32)>(
        r#"
        SELECT agent_id, max(CASE severity
            WHEN 'critical' THEN 5 WHEN 'error' THEN 4 WHEN 'warning' THEN 3
            WHEN 'notice' THEN 2 ELSE 1 END)::int
        FROM events
        WHERE occurred_at > now() - interval '24 hours'
        GROUP BY agent_id
        "#,
    )
    .fetch_all(pool)
    .await
    .context("computing worst severity")?;
    let worst: BTreeMap<Uuid, String> = sev_rows
        .into_iter()
        .map(|(id, rank)| (id, severity_from_rank(rank).to_string()))
        .collect();

    let dimensions: Vec<String> = {
        let mut keys: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for a in &agents {
            keys.extend(a.labels.keys().cloned());
        }
        keys.into_iter().collect()
    };

    let mut grouped: BTreeMap<String, Vec<TopologyNode>> = BTreeMap::new();
    for a in &agents {
        let group_key = match group_by {
            Some(k) => a
                .labels
                .get(k)
                .cloned()
                .unwrap_or_else(|| "ungrouped".to_string()),
            None => "all".to_string(),
        };
        grouped.entry(group_key).or_default().push(TopologyNode {
            agent_id: a.agent_id,
            host: a.host.clone(),
            status: a.status.clone(),
            severity: worst.get(&a.agent_id).cloned(),
            labels: a.labels.clone(),
        });
    }

    Ok(Topology {
        group_by: group_by.map(str::to_string),
        dimensions,
        groups: grouped
            .into_iter()
            .map(|(key, nodes)| TopologyGroup { key, nodes })
            .collect(),
    })
}

/// Render a fieldless serde enum (Severity, Source) as its wire string,
/// e.g. `Severity::Warning -> "warning"`.
pub(crate) fn enum_str<T: Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

// ── Remediation audit trail (#143) ──────────────────────────────────────────

/// A raw row from `remediation_records`, used internally by the DB layer.
#[derive(FromRow)]
struct RemediationRow {
    /// Composite PK — stored for completeness; not accessed post-fetch.
    #[allow(dead_code)]
    proposal_id: Uuid,
    #[allow(dead_code)]
    proposal_created_at: DateTime<Utc>,
    proposal: serde_json::Value,
    /// Denormalised tag — the authoritative form is `decision_json`.
    #[allow(dead_code)]
    decision_state: String,
    decision_json: serde_json::Value,
    command_id: Option<Uuid>,
    command_signature: Option<String>,
    result_json: Option<serde_json::Value>,
    fault_signature: String,
    /// Derived: `soaking` past `soak_until` reads `effective` (#234).
    effectiveness: Option<String>,
    updated_at: DateTime<Utc>,
}

/// The read form of `effectiveness`: `effective` is never stored (#234).
const EFFECTIVENESS_SQL: &str = "CASE WHEN effectiveness = 'soaking' AND soak_until < now() \
     THEN 'effective' ELSE effectiveness END AS effectiveness";

impl RemediationRow {
    /// Reconstruct the full [`RemediationRecord`] from stored JSON columns.
    fn into_record(self) -> anyhow::Result<RemediationRecord> {
        let proposal: RemediationProposal =
            serde_json::from_value(self.proposal).context("deserializing proposal JSON")?;
        let decision: Decision =
            serde_json::from_value(self.decision_json).context("deserializing decision JSON")?;
        let result: Option<ActionResult> = self
            .result_json
            .map(serde_json::from_value)
            .transpose()
            .context("deserializing result JSON")?;
        Ok(RemediationRecord {
            proposal,
            decision,
            command_id: self.command_id,
            signature: self.command_signature,
            result,
            effectiveness: match self.effectiveness.as_deref() {
                Some("soaking") => Some(Effectiveness::Soaking),
                Some("effective") => Some(Effectiveness::Effective),
                Some("recurred") => Some(Effectiveness::Recurred),
                _ => None,
            },
            updated_at: self.updated_at,
        })
    }
}

/// The string tag stored in `decision_state` for quick filtering.
fn decision_state_tag(d: &Decision) -> &'static str {
    match d {
        Decision::Pending => "pending",
        Decision::Approved { .. } => "approved",
        Decision::Rejected { .. } => "rejected",
        Decision::Expired { .. } => "expired",
    }
}

/// Actor of the transitions the server writes on its own behalf for a match.
const POLICY_ACTOR: &str = "policy:auto";

/// Outcome of a human decision on a proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decided {
    Done,
    NotFound,
    /// Already approved or rejected; nothing changed.
    NotPending,
    /// The fleet is frozen; nothing changed.
    Frozen,
    /// Older than the proposal limit: marked expired, nothing run.
    Expired,
    /// The first of two approvals is recorded; nothing queued (#245).
    AwaitingSecond,
    /// The second approval came from the first approver; nothing changed (#245).
    SameApprover,
    /// A shared credential (a static token or `insecure`) approved where two
    /// named users must; nothing changed (#245).
    NamedApproverRequired,
}

/// Outcome of an agent's report.
pub enum ResultOutcome {
    /// No command with that id was issued to this agent.
    NotOwner,
    /// A result was already recorded; it is kept and this one only logged.
    Duplicate,
    /// The closed record and its stored fault signature.
    Recorded(Box<RemediationRecord>, String),
}

/// One row of the append-only history of a remediation (#169).
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Transition {
    pub id: i64,
    pub at: DateTime<Utc>,
    pub kind: String,
    pub actor: String,
    pub detail: Option<serde_json::Value>,
}

/// The actor string behind an approval (a human's `user` already is one).
pub fn approver(by: &ApprovalRef) -> &str {
    match by {
        ApprovalRef::Human { user, .. } => user,
        ApprovalRef::PolicyAuto => POLICY_ACTOR,
    }
}

async fn append_transition(
    conn: &mut PgConnection,
    (proposal_id, proposal_created_at): (Uuid, DateTime<Utc>),
    kind: &str,
    actor: &str,
    detail: Option<serde_json::Value>,
) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO remediation_transitions
             (proposal_id, proposal_created_at, kind, actor, detail)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(proposal_id)
    .bind(proposal_created_at)
    .bind(kind)
    .bind(actor)
    .bind(detail)
    .execute(conn)
    .await
    .context("appending remediation transition")?;
    Ok(())
}

/// Claim the fault for one undecided proposal. `false` = already claimed.
async fn claim_fault(
    conn: &mut PgConnection,
    dedup_key: &str,
    proposal: &RemediationProposal,
) -> anyhow::Result<bool> {
    let n = sqlx::query(
        "INSERT INTO pending_faults (dedup_key, proposal_id, proposal_created_at)
         VALUES ($1, $2, $3) ON CONFLICT (dedup_key) DO NOTHING",
    )
    .bind(dedup_key)
    .bind(proposal.id)
    .bind(proposal.created_at)
    .execute(&mut *conn)
    .await
    .context("claiming pending fault")?
    .rows_affected();
    if n == 0 {
        return Ok(false);
    }
    // Every replica sees every event (no NATS queue group): one record per event.
    // The claim serialises them, so this sees the winner's committed record.
    let seen: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM remediation_records WHERE event_id = $1 AND template_id = $2)",
    )
    .bind(proposal.event_id)
    .bind(&proposal.template_id)
    .fetch_one(conn)
    .await
    .context("checking for a handled event")?;
    Ok(!seen)
}

async fn release_fault(conn: &mut PgConnection, proposal_id: Uuid) -> anyhow::Result<()> {
    sqlx::query("DELETE FROM pending_faults WHERE proposal_id = $1")
        .bind(proposal_id)
        .execute(conn)
        .await
        .context("releasing pending fault")?;
    Ok(())
}

/// Expire pending proposals older than `ttl_secs` (#208): `only` one, or all.
/// One statement marks the record, releases its fault and appends `expired`
/// to the history. A concurrent decision on the same row wins or loses as a
/// whole: the row lock, then `decision_state` is read again. Returns how many.
pub async fn expire_proposals(
    conn: &mut PgConnection,
    ttl_secs: i64,
    only: Option<Uuid>,
) -> anyhow::Result<u64> {
    let decision = Decision::Expired { at: Utc::now() };
    let n = sqlx::query(
        "WITH gone AS (
             UPDATE remediation_records
             SET    decision_state = 'expired', decision_json = $1, updated_at = now()
             WHERE  decision_state = 'pending'
               AND  proposal_created_at < now() - make_interval(secs => $2::double precision)
               AND  ($3::uuid IS NULL OR proposal_id = $3)
             RETURNING proposal_id, proposal_created_at
         ), released AS (
             DELETE FROM pending_faults WHERE proposal_id IN (SELECT proposal_id FROM gone)
         )
         INSERT INTO remediation_transitions
             (proposal_id, proposal_created_at, kind, actor, detail)
         SELECT proposal_id, proposal_created_at, 'expired', 'system',
                jsonb_build_object('ttl_secs', $2::bigint)
         FROM gone
         -- The sort takes every row lock of `gone` before the first insert takes
         -- the audit chain lock (#255): no deadlock with a decision that holds
         -- a row and appends.
         ORDER BY proposal_created_at, proposal_id",
    )
    .bind(sqlx::types::Json(&decision))
    .bind(ttl_secs as f64)
    .bind(only)
    .execute(conn)
    .await
    .context("expiring pending proposals")?
    .rows_affected();
    Ok(n)
}

/// Why a proposal cannot be decided: unknown, expired, or already decided.
async fn not_pending(pool: &PgPool, proposal_id: Uuid) -> anyhow::Result<Decided> {
    let state: Option<String> =
        sqlx::query_scalar("SELECT decision_state FROM remediation_records WHERE proposal_id = $1")
            .bind(proposal_id)
            .fetch_optional(pool)
            .await
            .context("reading decision state")?;
    Ok(match state.as_deref() {
        None => Decided::NotFound,
        Some("expired") => Decided::Expired,
        Some(_) => Decided::NotPending,
    })
}

/// Why the proposal can no longer be decided, or `None` while it is pending;
/// one past the limit is marked first.
pub async fn proposal_closed(
    pool: &PgPool,
    proposal_id: Uuid,
    ttl_secs: i64,
) -> anyhow::Result<Option<Decided>> {
    expire_proposals(&mut *pool.acquire().await?, ttl_secs, Some(proposal_id)).await?;
    let pending: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM remediation_records
                        WHERE proposal_id = $1 AND decision_state = 'pending')",
    )
    .bind(proposal_id)
    .fetch_one(pool)
    .await
    .context("reading decision state")?;
    Ok(if pending {
        None
    } else {
        Some(not_pending(pool, proposal_id).await?)
    })
}

/// Insert the record row. `false` if this proposal already has one.
async fn insert_record(
    conn: &mut PgConnection,
    proposal: &RemediationProposal,
    decision: &Decision,
    command: Option<&CommandEnvelope>,
    fault_signature: &str,
) -> anyhow::Result<bool> {
    let n = sqlx::query(
        r#"
        INSERT INTO remediation_records
            (proposal_id, proposal_created_at, agent_id, host, template_id,
             risk_tier, event_id, proposal, decision_state, decision_json,
             command_id, command_signature, fault_signature)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
        ON CONFLICT (proposal_id, proposal_created_at) DO NOTHING
        "#,
    )
    .bind(proposal.id)
    .bind(proposal.created_at)
    .bind(proposal.agent_id.0)
    .bind(&proposal.host)
    .bind(&proposal.template_id)
    .bind(enum_str(&proposal.risk_tier))
    .bind(proposal.event_id)
    .bind(sqlx::types::Json(proposal))
    .bind(decision_state_tag(decision))
    // Serialize the real Decision so it round-trips on read. `Decision` is
    // internally tagged, so Pending is `{"decision":"pending"}` — NOT the bare
    // string `"pending"` a hardcoded literal would store (which failed to
    // deserialize on read; caught by the remediation VM e2e).
    .bind(sqlx::types::Json(decision))
    .bind(command.map(|c| c.command_id))
    .bind(command.and_then(|c| c.sig.as_deref()))
    .bind(fault_signature)
    .execute(conn)
    .await
    .context("inserting remediation record")?
    .rows_affected();
    Ok(n > 0)
}

/// Queue a signed command and log its issue, inside the caller's transaction.
async fn enqueue_command(
    conn: &mut PgConnection,
    proposal: (Uuid, DateTime<Utc>),
    envelope: &CommandEnvelope,
) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO remediation_commands
             (command_id, proposal_id, proposal_created_at, agent_id, envelope, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(envelope.command_id)
    .bind(proposal.0)
    .bind(proposal.1)
    .bind(envelope.agent_id.0)
    .bind(sqlx::types::Json(envelope))
    .bind(envelope.expires_at)
    .execute(&mut *conn)
    .await
    .context("queueing command")?;
    append_transition(
        conn,
        proposal,
        "command_issued",
        approver(&envelope.approval_ref),
        Some(serde_json::json!({
            "command_id": envelope.command_id,
            "expires_at": envelope.expires_at,
        })),
    )
    .await
}

/// Record a new pending proposal. `false` if the same fault already awaits a
/// decision (on this or any other replica).
pub async fn insert_remediation(
    pool: &PgPool,
    proposal: &RemediationProposal,
    dedup_key: &str,
    fault_signature: &str,
) -> anyhow::Result<bool> {
    let mut tx = pool.begin().await?;
    if !claim_fault(&mut tx, dedup_key, proposal).await?
        || !insert_record(&mut tx, proposal, &Decision::Pending, None, fault_signature).await?
    {
        return Ok(false);
    }
    let key = (proposal.id, proposal.created_at);
    append_transition(&mut tx, key, "proposed", "system", None).await?;
    tx.commit().await?;
    Ok(true)
}

/// What [`insert_auto_approved_remediation`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum AutoApproval {
    /// Recorded as approved and its command queued.
    Queued,
    /// Nothing new: the fault is already pending, this event or proposal was
    /// recorded before, or the database says frozen or auto off, or a silence
    /// matches (then the proposal is left pending for a human; this replica's
    /// snapshot was stale, or the silence was written after prepare, #233).
    Skipped,
    /// A blast-radius limit was reached: recorded as a pending proposal (#229).
    Held(Hold),
}

/// The counts the blast-radius limits are checked against (#229).
async fn blast_counts(
    conn: &mut PgConnection,
    p: &RemediationProposal,
    limits: &BlastLimits,
    fault_signature: &str,
) -> anyhow::Result<BlastCounts> {
    let (host_hits, fleet_busy, group_size, group_busy, recurred) =
        sqlx::query_as::<_, (i64, i64, i64, i64, i64)>(
            "WITH busy AS (
                 SELECT DISTINCT agent_id FROM remediation_commands
                  WHERE completed_at IS NULL AND expires_at > now()),
             grp AS (
                 SELECT a.agent_id, a.silent_since FROM agents a
                  WHERE (SELECT value FROM agent_labels l WHERE l.agent_id = a.agent_id AND l.key = $5)
                        IS NOT DISTINCT FROM
                        (SELECT value FROM agent_labels l WHERE l.agent_id = $4 AND l.key = $5))
             SELECT
                 (SELECT count(*) FROM remediation_records
                   WHERE host = $1 AND template_id = $2
                     AND decision_json -> 'by' ->> 'kind' = 'policy_auto'
                     AND inserted_at > now() - make_interval(secs => $3)),
                 (SELECT count(*) FROM busy WHERE agent_id <> $4),
                 (SELECT count(*) FROM grp WHERE silent_since IS NULL),
                 (SELECT count(*) FROM grp JOIN busy USING (agent_id) WHERE agent_id <> $4),
                 (SELECT count(*) FROM remediation_records
                   WHERE host = $1 AND template_id = $2 AND fault_signature = $6
                     AND effectiveness = 'recurred'
                     AND inserted_at > coalesce(
                         (SELECT max(inserted_at) FROM remediation_records
                           WHERE host = $1 AND template_id = $2 AND fault_signature = $6
                             AND effectiveness = 'soaking' AND soak_until < now()),
                         '-infinity'))",
        )
        .bind(&p.host)
        .bind(&p.template_id)
        .bind(limits.window.as_secs_f64())
        .bind(p.agent_id.0)
        .bind(limits.group_label.as_deref())
        .bind(fault_signature)
        .fetch_one(conn)
        .await
        .context("counting the blast radius")?;
    Ok(BlastCounts {
        host_hits,
        fleet_busy,
        group_size,
        group_busy,
        recurred,
    })
}

/// Record a policy-approved proposal and queue its command, atomically, unless
/// a blast-radius limit holds it for a human (#229). See [`AutoApproval`].
pub async fn insert_auto_approved_remediation(
    pool: &PgPool,
    proposal: &RemediationProposal,
    dedup_key: &str,
    envelope: &CommandEnvelope,
    fault_signature: &str,
    limits: &BlastLimits,
    subject: &Subject<'_>,
) -> anyhow::Result<AutoApproval> {
    let decision = Decision::Approved {
        by: envelope.approval_ref.clone(),
    };
    let mut tx = pool.begin().await?;
    // A stalled holder must not pin every replica's pool connections: fail closed.
    sqlx::query("SET LOCAL lock_timeout = '5s'")
        .execute(&mut *tx)
        .await?;
    // Every replica's auto-approvals count and insert one at a time (#229).
    sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext(current_schema()))")
        .bind(BLAST_RADIUS_LOCK)
        .execute(&mut *tx)
        .await
        .context("taking the blast-radius lock")?;
    // `FOR SHARE` holds a concurrent control change back until this commits.
    let allowed: Option<bool> = sqlx::query_scalar(
        r#"SELECT auto_remediation AND NOT "freeze" FROM control_state WHERE id = 1 FOR SHARE"#,
    )
    .fetch_optional(&mut *tx)
    .await
    .context("reading control state")?;
    if allowed == Some(false) {
        drop(tx);
        insert_remediation(pool, proposal, dedup_key, fault_signature).await?;
        return Ok(AutoApproval::Skipped);
    }
    // A silence written before this lock was taken holds it (#233, D6).
    let active = active_silences(&mut *tx).await?;
    if !active.is_empty() {
        // Prepare reads labels only when policy or a silence it saw used them.
        let fresh;
        let subject = if crate::silence::any_uses_labels(&active) {
            fresh = agent_labels(&mut *tx, proposal.agent_id.0).await?;
            Subject {
                labels: &fresh,
                ..*subject
            }
        } else {
            *subject
        };
        if crate::silence::first_match(&active, &subject).is_some() {
            drop(tx);
            insert_remediation(pool, proposal, dedup_key, fault_signature).await?;
            return Ok(AutoApproval::Skipped);
        }
    }
    let counts = blast_counts(&mut tx, proposal, limits, fault_signature).await?;
    if let Some(hold) = limits.hold(counts) {
        drop(tx);
        // `false`: another replica handled this event, or the fault already
        // waits; nothing new was proposed, so no trip to report.
        let proposed = insert_remediation(pool, proposal, dedup_key, fault_signature).await?;
        return Ok(if proposed {
            AutoApproval::Held(hold)
        } else {
            AutoApproval::Skipped
        });
    }
    if !claim_fault(&mut tx, dedup_key, proposal).await?
        || !insert_record(
            &mut tx,
            proposal,
            &decision,
            Some(envelope),
            fault_signature,
        )
        .await?
    {
        return Ok(AutoApproval::Skipped);
    }
    release_fault(&mut tx, proposal.id).await?;
    let key = (proposal.id, proposal.created_at);
    let actor = approver(&envelope.approval_ref);
    append_transition(&mut tx, key, "proposed", actor, None).await?;
    let detail = serde_json::to_value(&decision)?;
    append_transition(&mut tx, key, "approved", actor, Some(detail)).await?;
    enqueue_command(&mut tx, key, envelope).await?;
    tx.commit().await?;
    Ok(AutoApproval::Queued)
}

/// Approve a pending proposal and queue its command, atomically: of any number
/// of concurrent calls, one gets [`Decided::Done`]. With `second_approver` set
/// and the envelope's tier at or above it, the first approval is only recorded
/// ([`Decided::AwaitingSecond`]) and a different identity must approve (#245).
pub async fn approve_remediation(
    pool: &PgPool,
    proposal_id: Uuid,
    envelope: &CommandEnvelope,
    proposal_ttl_secs: i64,
    second_approver: Option<RiskTier>,
) -> anyhow::Result<Decided> {
    let decision = Decision::Approved {
        by: envelope.approval_ref.clone(),
    };
    let mut tx = pool.begin().await?;
    // `FOR SHARE` holds a concurrent freeze back until this approval commits.
    let frozen: Option<bool> =
        sqlx::query_scalar(r#"SELECT "freeze" FROM control_state WHERE id = 1 FOR SHARE"#)
            .fetch_optional(&mut *tx)
            .await
            .context("reading control state")?;
    if frozen == Some(true) {
        return Ok(Decided::Frozen);
    }
    // Same transaction, so the same `now()` as the approval below.
    if expire_proposals(&mut tx, proposal_ttl_secs, Some(proposal_id)).await? > 0 {
        tx.commit().await?;
        return Ok(Decided::Expired);
    }
    if second_approver.is_some_and(|tier| envelope.risk_tier >= tier) {
        // The row lock serializes approvals of one proposal, so a concurrent
        // first approval is seen below (after `control_state`: freeze's order).
        let locked: Option<DateTime<Utc>> = sqlx::query_scalar(
            "SELECT proposal_created_at FROM remediation_records
             WHERE proposal_id = $1 AND decision_state = 'pending' FOR UPDATE",
        )
        .bind(proposal_id)
        .fetch_optional(&mut *tx)
        .await
        .context("locking remediation")?;
        let Some(created_at) = locked else {
            tx.rollback().await?;
            return not_pending(pool, proposal_id).await;
        };
        let actor = approver(&envelope.approval_ref);
        // A static token or `insecure` is shared: whoever holds it may also be
        // the other approver, so only named users count here.
        if !actor.starts_with("user:") {
            tx.rollback().await?;
            return Ok(Decided::NamedApproverRequired);
        }
        let first: Option<String> = sqlx::query_scalar(
            "SELECT actor FROM remediation_transitions
             WHERE proposal_id = $1 AND kind = 'first_approval' LIMIT 1",
        )
        .bind(proposal_id)
        .fetch_optional(&mut *tx)
        .await
        .context("reading first approval")?;
        match first {
            None => {
                let detail = serde_json::json!({ "risk_tier": envelope.risk_tier });
                let key = (proposal_id, created_at);
                append_transition(&mut tx, key, "first_approval", actor, Some(detail)).await?;
                tx.commit().await?;
                return Ok(Decided::AwaitingSecond);
            }
            Some(first) if first == actor => {
                tx.rollback().await?;
                return Ok(Decided::SameApprover);
            }
            Some(_) => {} // a second, different approver: approve as usual
        }
    }
    let created_at: Option<DateTime<Utc>> = sqlx::query_scalar(
        r#"
        UPDATE remediation_records
        SET    decision_state    = $2,
               decision_json     = $3,
               command_id        = $4,
               command_signature = $5,
               updated_at        = now()
        WHERE  proposal_id = $1
          AND  decision_state = 'pending'
        RETURNING proposal_created_at
        "#,
    )
    .bind(proposal_id)
    .bind(decision_state_tag(&decision))
    .bind(sqlx::types::Json(&decision))
    .bind(envelope.command_id)
    .bind(envelope.sig.as_deref())
    .fetch_optional(&mut *tx)
    .await
    .context("approving remediation")?;
    let Some(created_at) = created_at else {
        // Give the connection back before taking another one.
        tx.rollback().await?;
        return not_pending(pool, proposal_id).await;
    };
    let key = (proposal_id, created_at);
    release_fault(&mut tx, proposal_id).await?;
    let detail = serde_json::to_value(&decision)?;
    append_transition(
        &mut tx,
        key,
        "approved",
        approver(&envelope.approval_ref),
        Some(detail),
    )
    .await?;
    enqueue_command(&mut tx, key, envelope).await?;
    tx.commit().await?;
    Ok(Decided::Done)
}

/// Reject a pending proposal. A decided one is left as it is.
pub async fn reject_remediation(
    pool: &PgPool,
    proposal_id: Uuid,
    actor: &str,
    reason: Option<String>,
) -> anyhow::Result<Decided> {
    let decision = Decision::Rejected {
        by: actor.to_string(),
        at: Utc::now(),
        reason,
    };
    let mut tx = pool.begin().await?;
    let created_at: Option<DateTime<Utc>> = sqlx::query_scalar(
        r#"
        UPDATE remediation_records
        SET    decision_state = $2,
               decision_json  = $3,
               updated_at     = now()
        WHERE  proposal_id = $1
          AND  decision_state = 'pending'
        RETURNING proposal_created_at
        "#,
    )
    .bind(proposal_id)
    .bind(decision_state_tag(&decision))
    .bind(sqlx::types::Json(&decision))
    .fetch_optional(&mut *tx)
    .await
    .context("rejecting remediation")?;
    let Some(created_at) = created_at else {
        // Give the connection back before taking another one.
        tx.rollback().await?;
        return not_pending(pool, proposal_id).await;
    };
    release_fault(&mut tx, proposal_id).await?;
    let detail = serde_json::to_value(&decision)?;
    append_transition(
        &mut tx,
        (proposal_id, created_at),
        "rejected",
        actor,
        Some(detail),
    )
    .await?;
    tx.commit().await?;
    Ok(Decided::Done)
}

pub const CHAT_TOKEN_TTL_SECS: i64 = 900;

#[derive(FromRow)]
pub struct ChatToken {
    pub proposal_id: Uuid,
    pub action: String,
    pub approver: String,
}

pub async fn mint_chat_tokens(
    pool: &PgPool,
    proposal_id: Uuid,
    approver: &str,
    ttl_secs: i64,
) -> anyhow::Result<Option<(String, String)>> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM chat_tokens WHERE expires_at < now() - interval '1 day'")
        .execute(&mut *tx)
        .await?;
    let approve = ravn_crypto::new_agent_token();
    let reject = ravn_crypto::new_agent_token();
    for (action, token) in [("approve", &approve), ("reject", &reject)] {
        let inserted = sqlx::query(
            "INSERT INTO chat_tokens (token_hash, proposal_id, proposal_created_at, action, approver, expires_at)
             SELECT $2, proposal_id, proposal_created_at, $3, $4, now() + $5::bigint * interval '1 second'
             FROM remediation_records WHERE proposal_id = $1 AND decision_state = 'pending'",
        )
        .bind(proposal_id)
        .bind(ravn_crypto::agent_token_hash(token).as_slice())
        .bind(action)
        .bind(approver)
        .bind(ttl_secs)
        .execute(&mut *tx)
        .await?;
        if inserted.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(None);
        }
    }
    tx.commit().await?;
    Ok(Some((approve, reject)))
}

pub async fn consume_chat_token(
    pool: &PgPool,
    hash: [u8; 32],
) -> anyhow::Result<Option<ChatToken>> {
    Ok(sqlx::query_as(
        "UPDATE chat_tokens t SET used_at = now() FROM remediation_records r
         WHERE t.token_hash = $1 AND t.used_at IS NULL AND t.expires_at > now()
           AND r.proposal_id = t.proposal_id AND r.proposal_created_at = t.proposal_created_at
         RETURNING t.proposal_id, t.action, t.approver",
    )
    .bind(hash.as_slice())
    .fetch_optional(pool)
    .await?)
}

/// Record the result of a command issued to `agent_id`. The first result wins.
pub async fn record_remediation_result(
    pool: &PgPool,
    agent_id: Uuid,
    actor: &str,
    result: &ActionResult,
    soak_secs: i64,
) -> anyhow::Result<ResultOutcome> {
    let mut tx = pool.begin().await?;
    let owned: Option<(Uuid, DateTime<Utc>)> = sqlx::query_as(
        "SELECT proposal_id, proposal_created_at FROM remediation_commands
         WHERE command_id = $1 AND agent_id = $2 FOR UPDATE",
    )
    .bind(result.command_id)
    .bind(agent_id)
    .fetch_optional(&mut *tx)
    .await
    .context("looking up command owner")?;
    let Some(key) = owned else {
        return Ok(ResultOutcome::NotOwner);
    };
    #[derive(FromRow)]
    struct Recorded {
        event_id: Uuid,
        #[sqlx(flatten)]
        row: RemediationRow,
    }
    let row = sqlx::query_as::<_, Recorded>(&format!(
        r#"
        UPDATE remediation_records
        SET    result_json   = $3,
               effectiveness = CASE WHEN $4 THEN 'soaking' END,
               soak_until    = CASE WHEN $4 THEN $5::timestamptz + make_interval(secs => $6) END,
               updated_at    = now()
        WHERE  proposal_id = $1 AND proposal_created_at = $2 AND result_json IS NULL
        RETURNING
            event_id, proposal_id, proposal_created_at, proposal,
            decision_state, decision_json,
            command_id, command_signature, result_json,
            fault_signature, {EFFECTIVENESS_SQL}, updated_at
        "#
    ))
    .bind(key.0)
    .bind(key.1)
    .bind(sqlx::types::Json(result))
    // The soak window opens on success, on the agent's clock (#234).
    .bind(result.status == ActionStatus::Succeeded)
    .bind(result.finished_at)
    .bind(soak_secs as f64)
    .fetch_optional(&mut *tx)
    .await
    .context("recording remediation result")?;
    let detail = serde_json::to_value(result)?;
    let outcome = match row {
        Some(Recorded { event_id, row }) => {
            complete_command(&mut tx, result.command_id, &enum_str(&result.status)).await?;
            append_transition(&mut tx, key, "result", actor, Some(detail)).await?;
            let signature = row.fault_signature.clone();
            let record = row.into_record()?;
            if matches!(result.status, ActionStatus::Failed | ActionStatus::Frozen) {
                crate::tickets::accelerate(
                    &mut *tx,
                    event_id,
                    if result.status == ActionStatus::Frozen {
                        "frozen"
                    } else {
                        "failed"
                    },
                )
                .await?;
            }
            ResultOutcome::Recorded(Box::new(record), signature)
        }
        None => {
            // One is enough evidence, and the table cannot be pruned. The command
            // row lock above serialises concurrent repeats.
            let noted: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM remediation_transitions
                 WHERE proposal_id = $1 AND kind = 'duplicate_result')",
            )
            .bind(key.0)
            .fetch_one(&mut *tx)
            .await
            .context("looking up duplicate results")?;
            if !noted {
                append_transition(&mut tx, key, "duplicate_result", actor, Some(detail)).await?;
            }
            ResultOutcome::Duplicate
        }
    };
    tx.commit().await?;
    Ok(outcome)
}

/// Mark the soaking records of this fault on this host `recurred` when the
/// event occurred inside their soak window, with one transition each (#234).
/// One statement: every replica runs it, the row lock and the `soaking`
/// re-check let the first win. Returns how many records it marked.
pub async fn mark_recurrence(
    pool: &PgPool,
    host: &str,
    fault_signature: &str,
    event_id: Uuid,
    occurred_at: DateTime<Utc>,
) -> anyhow::Result<u64> {
    if fault_signature.is_empty() {
        return Ok(0);
    }
    let marked = sqlx::query(
        "WITH hit AS (
             UPDATE remediation_records
                SET effectiveness = 'recurred', updated_at = now()
              WHERE host = $1 AND fault_signature = $2 AND effectiveness = 'soaking'
                AND (result_json ->> 'finished_at')::timestamptz < $3
                AND soak_until >= $3
          RETURNING proposal_id, proposal_created_at)
         INSERT INTO remediation_transitions
                (proposal_id, proposal_created_at, kind, actor, detail)
         SELECT proposal_id, proposal_created_at, 'recurred', 'system',
                jsonb_build_object('event_id', $4::uuid, 'occurred_at', $3)
           FROM hit
         -- Every row lock before the audit chain lock, as in `expire_proposals`.
         ORDER BY proposal_created_at, proposal_id",
    )
    .bind(host)
    .bind(fault_signature)
    .bind(occurred_at)
    .bind(event_id)
    .execute(pool)
    .await
    .context("marking a recurrence")?;
    Ok(marked.rows_affected())
}

/// Close a command so it is no longer delivered.
async fn complete_command(
    conn: &mut PgConnection,
    command_id: Uuid,
    outcome: &str,
) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE remediation_commands SET completed_at = now(), outcome = $2 WHERE command_id = $1",
    )
    .bind(command_id)
    .bind(outcome)
    .execute(conn)
    .await
    .context("completing command")?;
    Ok(())
}

/// The runtime controls: the single `control_state` row (#169).
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct ControlState {
    pub auto_remediation: bool,
    pub freeze: bool,
    pub version: i64,
    pub updated_at: DateTime<Utc>,
    pub updated_by: String,
}

impl ControlState {
    pub fn snapshot(&self) -> ControlSnapshot {
        ControlSnapshot {
            auto_remediation: self.auto_remediation,
            freeze: self.freeze,
            version: self.version,
        }
    }
}

/// A change to the runtime controls; an absent field keeps its value.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlPatch {
    pub auto_remediation: Option<bool>,
    pub freeze: Option<bool>,
}

/// Create the control row on first start; afterwards the database wins.
pub async fn seed_control_state(pool: &PgPool, auto_remediation: bool) -> anyhow::Result<()> {
    sqlx::query(
        r#"INSERT INTO control_state (id, auto_remediation, "freeze", version, updated_by)
           VALUES (1, $1, false, 1, 'system')
           ON CONFLICT (id) DO NOTHING"#,
    )
    .bind(auto_remediation)
    .execute(pool)
    .await
    .context("seeding control state")?;
    Ok(())
}

pub async fn load_control_state(pool: &PgPool) -> anyhow::Result<ControlState> {
    sqlx::query_as("SELECT * FROM control_state WHERE id = 1")
        .fetch_one(pool)
        .await
        .context("reading control state")
}

/// Change the controls, bump the version and audit the change, atomically; a
/// patch that changes nothing writes nothing. The
/// row lock waits for approvals that hold it `FOR SHARE`.
pub async fn update_control_state(
    pool: &PgPool,
    actor: &str,
    patch: ControlPatch,
) -> anyhow::Result<ControlState> {
    let mut tx = pool.begin().await?;
    let old: ControlState = sqlx::query_as("SELECT * FROM control_state WHERE id = 1 FOR UPDATE")
        .fetch_one(&mut *tx)
        .await
        .context("reading control state")?;
    let auto_remediation = patch.auto_remediation.unwrap_or(old.auto_remediation);
    let freeze = patch.freeze.unwrap_or(old.freeze);
    if (auto_remediation, freeze) == (old.auto_remediation, old.freeze) {
        return Ok(old);
    }
    let new: ControlState = sqlx::query_as(
        r#"UPDATE control_state
           SET    auto_remediation = $1, "freeze" = $2, version = version + 1,
                  updated_at = now(), updated_by = $3
           WHERE  id = 1
           RETURNING *"#,
    )
    .bind(auto_remediation)
    .bind(freeze)
    .bind(actor)
    .fetch_one(&mut *tx)
    .await
    .context("updating control state")?;
    insert_control_audit(&mut *tx, actor, &old, &new).await?;
    tx.commit().await?;
    Ok(new)
}

pub async fn insert_control_audit<'e, T: Serialize + Sync>(
    db: impl PgExecutor<'e>,
    actor: &str,
    old: &T,
    new: &T,
) -> anyhow::Result<()> {
    sqlx::query("INSERT INTO control_state_audit (actor, old, new) VALUES ($1, $2, $3)")
        .bind(actor)
        .bind(sqlx::types::Json(old))
        .bind(sqlx::types::Json(new))
        .execute(db)
        .await
        .context("auditing control state change")?;
    Ok(())
}

/// The silences in force now, by the database clock, in `starts_at, id`
/// order (#233).
pub async fn active_silences<'e>(db: impl PgExecutor<'e>) -> anyhow::Result<Vec<Silence>> {
    sqlx::query_as(
        "SELECT * FROM silences WHERE starts_at <= now() AND now() < ends_at ORDER BY starts_at, id",
    )
    .fetch_all(db)
    .await
    .context("reading active silences")
}

/// Active, scheduled and recently ended silences, newest start first (#233).
pub async fn list_silences(pool: &PgPool) -> anyhow::Result<Vec<Silence>> {
    // shortcut: no purge, rows are hand-made; add one to the retention job if they pile up
    sqlx::query_as(
        "SELECT * FROM silences WHERE ends_at > now() - interval '7 days' \
         ORDER BY starts_at DESC, id",
    )
    .fetch_all(pool)
    .await
    .context("listing silences")
}

/// Open a silence write: it takes the auto-approval lock, so once it commits
/// no auto-approval on any replica decides against the old set (#233, D6).
async fn begin_silence_write(
    pool: &PgPool,
) -> anyhow::Result<sqlx::Transaction<'_, sqlx::Postgres>> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL lock_timeout = '5s'")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext(current_schema()))")
        .bind(BLAST_RADIUS_LOCK)
        .execute(&mut *tx)
        .await
        .context("taking the blast-radius lock")?;
    Ok(tx)
}

async fn audit_silence(
    conn: &mut PgConnection,
    actor: &str,
    id: Uuid,
    old: Option<&Silence>,
    new: Option<&Silence>,
) -> anyhow::Result<()> {
    sqlx::query("INSERT INTO silence_audit (actor, silence_id, old, new) VALUES ($1, $2, $3, $4)")
        .bind(actor)
        .bind(id)
        .bind(old.map(sqlx::types::Json))
        .bind(new.map(sqlx::types::Json))
        .execute(conn)
        .await
        .context("auditing silence change")?;
    Ok(())
}

/// Create a validated silence and audit it, atomically.
pub async fn create_silence(
    pool: &PgPool,
    actor: &str,
    spec: &SilenceSpec,
) -> anyhow::Result<Silence> {
    let mut tx = begin_silence_write(pool).await?;
    let new: Silence = sqlx::query_as(
        "INSERT INTO silences (id, kind, matchers, starts_at, ends_at, reason, created_by) \
         VALUES ($1, $2, $3, coalesce($4, now()), $5, $6, $7) RETURNING *",
    )
    .bind(Uuid::now_v7())
    .bind(spec.kind.as_str())
    .bind(sqlx::types::Json(&spec.matchers))
    .bind(spec.starts_at)
    .bind(spec.ends_at)
    .bind(&spec.reason)
    .bind(actor)
    .fetch_one(&mut *tx)
    .await
    .context("creating silence")?;
    audit_silence(&mut tx, actor, new.id, None, Some(&new)).await?;
    tx.commit().await?;
    Ok(new)
}

/// Replace a silence's fields (not its creator) and audit it; `None` for an
/// unknown id.
pub async fn update_silence(
    pool: &PgPool,
    actor: &str,
    id: Uuid,
    spec: &SilenceSpec,
) -> anyhow::Result<Option<Silence>> {
    let mut tx = begin_silence_write(pool).await?;
    let Some(old) = sqlx::query_as::<_, Silence>("SELECT * FROM silences WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .context("reading silence")?
    else {
        return Ok(None);
    };
    let new: Silence = sqlx::query_as(
        "UPDATE silences SET kind = $2, matchers = $3, starts_at = coalesce($4, now()), \
         ends_at = $5, reason = $6, updated_at = now() WHERE id = $1 RETURNING *",
    )
    .bind(id)
    .bind(spec.kind.as_str())
    .bind(sqlx::types::Json(&spec.matchers))
    .bind(spec.starts_at)
    .bind(spec.ends_at)
    .bind(&spec.reason)
    .fetch_one(&mut *tx)
    .await
    .context("updating silence")?;
    audit_silence(&mut tx, actor, id, Some(&old), Some(&new)).await?;
    tx.commit().await?;
    Ok(Some(new))
}

/// Delete a silence and audit it; `false` for an unknown id.
pub async fn delete_silence(pool: &PgPool, actor: &str, id: Uuid) -> anyhow::Result<bool> {
    let mut tx = begin_silence_write(pool).await?;
    let Some(old) = sqlx::query_as::<_, Silence>("DELETE FROM silences WHERE id = $1 RETURNING *")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .context("deleting silence")?
    else {
        return Ok(false);
    };
    audit_silence(&mut tx, actor, id, Some(&old), None).await?;
    tx.commit().await?;
    Ok(true)
}

/// The agent's outstanding commands, oldest first; none while the fleet is
/// frozen. They stay queued until a result arrives or they expire (the agent's
/// ledger skips the ones it already ran).
pub async fn pending_commands_for(
    pool: &PgPool,
    agent_id: Uuid,
) -> anyhow::Result<Vec<CommandEnvelope>> {
    let rows: Vec<sqlx::types::Json<CommandEnvelope>> = sqlx::query_scalar(
        r#"
        WITH delivered AS (
            UPDATE remediation_commands
            SET    last_delivered_at = now(), delivery_count = delivery_count + 1
            WHERE  agent_id = $1 AND completed_at IS NULL AND expires_at > now()
              AND  NOT EXISTS (SELECT 1 FROM control_state WHERE id = 1 AND "freeze")
            RETURNING created_at, command_id, envelope
        )
        SELECT envelope FROM delivered ORDER BY created_at, command_id
        "#,
    )
    .bind(agent_id)
    .fetch_all(pool)
    .await
    .context("fetching pending commands")?;
    Ok(rows.into_iter().map(|j| j.0).collect())
}

/// Close outstanding commands signed by a key no longer in the keyring: no agent
/// could verify them. Returns how many.
pub async fn expire_unverifiable(pool: &PgPool, keyring_kids: &[String]) -> anyhow::Result<u64> {
    let n = sqlx::query(
        "WITH dead AS (
             UPDATE remediation_commands
             SET    completed_at = now(), outcome = 'unverifiable'
             WHERE  completed_at IS NULL AND expires_at > now()
               AND  coalesce(envelope ->> 'kid', '') <> ALL($1)
             RETURNING proposal_id, proposal_created_at, command_id, envelope ->> 'kid' AS kid
         )
         INSERT INTO remediation_transitions
             (proposal_id, proposal_created_at, kind, actor, detail)
         SELECT proposal_id, proposal_created_at, 'unverifiable', 'system',
                jsonb_build_object('command_id', command_id, 'kid', kid)
         FROM dead
         -- Every row lock before the audit chain lock, as in `expire_proposals`.
         ORDER BY proposal_created_at, command_id",
    )
    .bind(keyring_kids)
    .execute(pool)
    .await
    .context("expiring unverifiable commands")?
    .rows_affected();
    Ok(n)
}

/// A remediation's history, oldest first.
pub async fn list_transitions(pool: &PgPool, proposal_id: Uuid) -> anyhow::Result<Vec<Transition>> {
    sqlx::query_as::<_, Transition>(
        "SELECT id, at, kind, actor, detail FROM remediation_transitions
         WHERE proposal_id = $1 ORDER BY id",
    )
    .bind(proposal_id)
    .fetch_all(pool)
    .await
    .context("listing remediation transitions")
}

/// Fetch up to `limit` remediation records, newest first. `before` (a proposal
/// id) starts after that record — an unknown id yields none; `pending` keeps
/// only undecided proposals.
pub async fn list_remediation_records(
    pool: &PgPool,
    limit: i64,
    before: Option<Uuid>,
    pending: bool,
) -> anyhow::Result<Vec<RemediationRecord>> {
    let rows = sqlx::query_as::<_, RemediationRow>(&format!(
        r#"
        SELECT proposal_id, proposal_created_at, proposal,
               decision_state, decision_json,
               command_id, command_signature, result_json,
               fault_signature, {EFFECTIVENESS_SQL}, updated_at
        FROM   remediation_records
        WHERE  ($1::uuid IS NULL OR (proposal_created_at, proposal_id) <
                   (SELECT proposal_created_at, proposal_id FROM remediation_records
                    WHERE proposal_id = $1 LIMIT 1))
          AND  (NOT $2 OR decision_state = 'pending')
        ORDER  BY proposal_created_at DESC, proposal_id DESC
        LIMIT  $3
        "#
    ))
    .bind(before)
    .bind(pending)
    .bind(limit)
    .fetch_all(pool)
    .await
    .context("listing remediation records")?;

    rows.into_iter().map(|r| r.into_record()).collect()
}

#[derive(Debug, Serialize, FromRow, ToSchema)]
pub struct OutcomeCounts {
    pub template_id: Option<String>,
    pub succeeded: i64,
    pub total: i64,
    pub success_fraction: Option<f64>,
    pub duration_samples: i64,
    pub mean_seconds: Option<f64>,
}

#[derive(Serialize, ToSchema)]
pub struct PortalOutcomes {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub overall: OutcomeCounts,
    pub templates: Vec<OutcomeCounts>,
}

/// A counted command. Only the API's ID pair leaves the server.
#[derive(sqlx::FromRow)]
pub struct PromotionEvidence {
    pub template_id: String,
    pub template_version: i64,
    pub tier: String,
    pub host: String,
    pub namespace: Option<String>,
    pub source: String,
    pub command_id: Uuid,
    pub proposal_id: Uuid,
    pub params: serde_json::Value,
    pub envelope: serde_json::Value,
}

impl PromotionEvidence {
    pub fn group_key(&self) -> (&str, i64, &str, &str, Option<&str>) {
        (
            &self.template_id,
            self.template_version,
            &self.tier,
            &self.host,
            self.namespace.as_deref(),
        )
    }
}

pub async fn promotion_history(
    pool: &PgPool,
    min_successes: i64,
    window_days: i64,
) -> anyhow::Result<(DateTime<Utc>, DateTime<Utc>, Vec<PromotionEvidence>)> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SET LOCAL statement_timeout = '5s'")
        .execute(&mut *tx)
        .await?;
    let end: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *tx)
        .await?;
    let start = end - Duration::days(window_days);
    let frozen: bool = sqlx::query_scalar(
        r#"SELECT EXISTS (SELECT 1 FROM control_state WHERE id = 1 AND "freeze")"#,
    )
    .fetch_one(&mut *tx)
    .await?;
    let rows = if frozen {
        Vec::new()
    } else {
        promotion_between(&mut tx, start, end, min_successes).await?
    };
    tx.commit().await?;
    Ok((start, end, rows))
}

pub(crate) async fn promotion_between(
    conn: &mut PgConnection,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    min_successes: i64,
) -> anyhow::Result<Vec<PromotionEvidence>> {
    // Aggregate the event lookup before counting. Retention and partitioned event IDs
    // can leave a command with zero or multiple plausible namespaces.
    Ok(sqlx::query_as(r#"
        WITH recurrences AS (
            SELECT DISTINCT proposal_id, proposal_created_at FROM remediation_transitions
            WHERE kind = 'recurred' AND at >= $1 AND at < $2
        ), history AS (
            SELECT c.command_id, c.proposal_id, c.envelope, c.outcome, c.agent_id AS issued_agent,
                   r.host, r.template_id, r.risk_tier AS tier, r.proposal, r.decision_json,
                   r.result_json, r.agent_id, r.event_id, r.effectiveness, r.fault_signature,
                   r.soak_until, r.command_signature, r.decision_state, r.command_id AS recorded_command,
                   e.source, e.namespace, e.known_scope AND r.event_id::text = r.proposal->>'event_id'
                       AND r.host = r.proposal->>'host' AND r.agent_id::text = r.proposal->>'agent_id' AS known_scope,
                   c.completed_at >= $1 AS in_window, t.proposal_id IS NOT NULL AS late_recurrence
            FROM remediation_commands c
            LEFT JOIN remediation_records r USING (proposal_id, proposal_created_at)
            LEFT JOIN recurrences t USING (proposal_id, proposal_created_at)
            CROSS JOIN LATERAL (
                SELECT min(source) AS source,
                       min(payload->>'namespace') FILTER (WHERE source = 'kube_workload') AS namespace,
                       count(*) = 1 AND bool_and(CASE WHEN source = 'kube_workload' THEN
                           payload->>'kind' = source AND jsonb_typeof(payload->'namespace') = 'string'
                           AND trim(payload->>'namespace') <> ''
                           WHEN source = 'ravn_internal' THEN payload->>'kind' IN ('circuit_breaker_trip', 'agent_silence')
                           ELSE payload->>'kind' = source END) AS known_scope
                FROM events WHERE id = r.event_id AND agent_id = r.agent_id AND host = r.host
            ) e
            WHERE c.completed_at IS NOT NULL AND c.completed_at < $2
              AND (c.completed_at >= $1 OR t.proposal_id IS NOT NULL)
        ), veto AS (
            SELECT * FROM history
            WHERE late_recurrence OR effectiveness = 'recurred'
               OR outcome IS DISTINCT FROM 'succeeded' OR result_json->>'status' IS DISTINCT FROM 'succeeded'
               OR result_json->>'command_id' IS DISTINCT FROM command_id::text
               OR envelope->>'command_id' IS DISTINCT FROM command_id::text
               OR envelope->>'agent_id' IS DISTINCT FROM issued_agent::text
               OR agent_id IS DISTINCT FROM issued_agent OR recorded_command IS DISTINCT FROM command_id
               OR envelope->>'template_id' IS DISTINCT FROM template_id
               OR jsonb_typeof(envelope->'steps') IS DISTINCT FROM 'array'
               OR envelope->'steps' = '[]'
               OR jsonb_path_exists(envelope, '$.steps[*] ? (!exists(@.capability) || @.capability.type() != "string")')
               OR envelope->'steps' @> '[{"capability":"nix_rollback"}]'
               OR envelope->'steps' @> '[{"capability":"rollout_undo"}]'
        ), positives AS (
            SELECT h.*, (proposal->>'template_version')::bigint AS template_version,
                   count(*) OVER (PARTITION BY template_id, proposal->'template_version', tier, host, namespace) AS successes
            FROM history h
            WHERE in_window AND known_scope AND decision_state = 'approved'
              AND proposal->>'policy_decision' = 'approve'
              AND decision_json->>'decision' = 'approved'
              AND decision_json->'by' = envelope->'approval_ref'
              AND decision_json #>> '{by,kind}' = 'human'
              AND decision_json #>> '{by,user}' ~ '^user:.*[^[:space:]]'
              AND proposal->>'id' = proposal_id::text AND proposal->>'event_id' = event_id::text
              AND proposal->>'agent_id' = agent_id::text AND proposal->>'host' = host
              AND proposal->>'template_id' = template_id AND proposal->>'risk_tier' = tier
              AND envelope->>'risk_tier' = tier AND envelope->'template_version' = proposal->'template_version'
              AND jsonb_typeof(proposal->'template_version') = 'number'
              AND proposal->>'template_version' ~ '^[0-9]{1,10}$'
              AND envelope->>'sig' = command_signature AND trim(command_signature) <> ''
              AND jsonb_typeof(envelope #> '{verify,check}') = 'object'
              AND jsonb_typeof(envelope #> '{verify,equals}') = 'string'
              AND (result_json->'observed_state') = (envelope #> '{verify,equals}')
              AND trim(fault_signature) <> '' AND effectiveness = 'soaking' AND soak_until < $2
              AND NOT EXISTS (
                  SELECT FROM veto v WHERE (v.host IS NULL OR v.agent_id IS DISTINCT FROM v.issued_agent
                         OR h.host IN (v.host, v.proposal->>'host'))
                    AND (COALESCE(v.template_id, v.envelope->>'template_id') IS NULL
                         OR h.template_id IN (v.template_id, v.envelope->>'template_id', v.proposal->>'template_id'))
                    AND (v.known_scope IS NOT TRUE OR v.agent_id IS DISTINCT FROM v.issued_agent
                         OR v.namespace IS NOT DISTINCT FROM h.namespace))
        )
        SELECT template_id, template_version, tier, host, namespace, source, command_id, proposal_id,
               COALESCE(proposal->'params', '{}') AS params, envelope
        FROM positives WHERE successes >= $3
        ORDER BY template_id, template_version, tier, host, namespace, command_id
    "#).bind(start).bind(end).bind(min_successes).fetch_all(conn).await?)
}

pub async fn portal_outcomes(pool: &PgPool, days: i64) -> anyhow::Result<PortalOutcomes> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL statement_timeout = '5s'")
        .execute(&mut *tx)
        .await?;
    let end: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *tx)
        .await?;
    outcomes_between(&mut tx, end - Duration::days(days), end).await
}

pub(crate) async fn outcomes_between(
    conn: &mut PgConnection,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> anyhow::Result<PortalOutcomes> {
    let rows = sqlx::query_as::<_, OutcomeCounts>(
        "WITH cohort AS (
            SELECT template_id, result_json->>'status' = 'succeeded' AS success,
                   EXTRACT(EPOCH FROM ((result_json->>'finished_at')::timestamptz - proposal_created_at)) AS seconds
            FROM remediation_records
            WHERE proposal_created_at >= $1 AND proposal_created_at < $2 AND result_json IS NOT NULL
         )
         SELECT template_id, count(*) FILTER (WHERE success) AS succeeded, count(*) AS total,
                (count(*) FILTER (WHERE success))::float8 / nullif(count(*), 0) AS success_fraction,
                count(*) FILTER (WHERE success AND seconds >= 0) AS duration_samples,
                (avg(seconds) FILTER (WHERE success AND seconds >= 0))::float8 AS mean_seconds
         FROM cohort GROUP BY GROUPING SETS ((), (template_id))
         ORDER BY GROUPING(template_id) DESC, template_id"
    ).bind(start).bind(end).fetch_all(conn).await?;
    let mut rows = rows.into_iter();
    let overall = rows.next().context("missing overall aggregate")?;
    Ok(PortalOutcomes {
        start,
        end,
        overall,
        templates: rows.collect(),
    })
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TimelineStream {
    Event,
    Proposal,
}

#[derive(Clone, Copy, Serialize, ToSchema)]
pub struct TimelineCursor {
    pub before_at: DateTime<Utc>,
    pub before_stream: TimelineStream,
    pub before_id: Uuid,
}

#[derive(Serialize, ToSchema)]
pub struct TimelineRow {
    pub at: DateTime<Utc>,
    pub id: Uuid,
    pub kind: String,
    pub title: String,
    pub source: Option<String>,
    pub decision: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct HostTimeline {
    pub rows: Vec<TimelineRow>,
    pub next: Option<TimelineCursor>,
}

pub async fn host_timeline(
    pool: &PgPool,
    host: &str,
    limit: i64,
    cursor: Option<TimelineCursor>,
) -> anyhow::Result<HostTimeline> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SET LOCAL statement_timeout = '5s'")
        .execute(&mut *tx)
        .await?;
    let mut query = EventQuery {
        host: Some(host.into()),
        limit: limit + 1,
        ..Default::default()
    };
    // shortcut: the proposal scan has a 5 s timeout; add (host, proposal_created_at DESC, proposal_id DESC) if scans time out.
    let mut proposals = sqlx::QueryBuilder::new(
        "SELECT proposal_created_at, proposal_id, template_id, decision_state FROM remediation_records WHERE host = "
    );
    proposals.push_bind(host);
    if let Some(c) = cursor {
        match c.before_stream {
            TimelineStream::Event => {
                query.before = Some((c.before_at, c.before_id));
                proposals
                    .push(" AND proposal_created_at <= ")
                    .push_bind(c.before_at);
            }
            TimelineStream::Proposal => {
                query.until = Some(c.before_at);
                proposals
                    .push(" AND (proposal_created_at, proposal_id) < (")
                    .push_bind(c.before_at)
                    .push(", ")
                    .push_bind(c.before_id)
                    .push(")");
            }
        }
    }
    proposals
        .push(" ORDER BY proposal_created_at DESC, proposal_id DESC LIMIT ")
        .push_bind(limit + 1);
    let mut rows: Vec<_> = list_events_on(&mut tx, &query)
        .await?
        .into_iter()
        .map(|e| TimelineRow {
            at: e.occurred_at,
            id: e.id,
            kind: if matches!(e.source.as_str(), "update" | "config_drift") {
                "change"
            } else {
                "event"
            }
            .into(),
            title: e.title,
            source: Some(e.source),
            decision: None,
        })
        .collect();
    let items: Vec<(DateTime<Utc>, Uuid, String, String)> =
        proposals.build_query_as().fetch_all(&mut *tx).await?;
    rows.extend(
        items
            .into_iter()
            .map(|(at, id, title, decision)| TimelineRow {
                at,
                id,
                kind: "proposal".into(),
                title,
                source: None,
                decision: Some(decision),
            }),
    );
    rows.sort_unstable_by_key(|r| std::cmp::Reverse((r.at, r.source.is_some(), r.id)));
    let next = if rows.len() > limit as usize {
        rows.truncate(limit as usize);
        rows.last().map(|r| TimelineCursor {
            before_at: r.at,
            before_id: r.id,
            before_stream: if r.source.is_some() {
                TimelineStream::Event
            } else {
                TimelineStream::Proposal
            },
        })
    } else {
        None
    };
    Ok(HostTimeline { rows, next })
}

#[derive(Deserialize, Serialize, ToSchema)]
pub struct IssuedStep {
    pub capability: String,
    #[serde(flatten)]
    pub args: BTreeMap<String, serde_json::Value>,
}

/// Historical proposal detail. Issued capabilities describe the command, while
/// only an agent result reports execution.
#[derive(Serialize, ToSchema)]
pub struct PortalRecord {
    pub id: Uuid,
    pub event_id: Uuid,
    pub event: Option<StoredEvent>,
    pub agent_id: Uuid,
    pub host: String,
    pub template_id: String,
    pub template_version: u32,
    pub risk_tier: String,
    pub rationale: String,
    pub params: BTreeMap<String, String>,
    pub runbook_url: Option<String>,
    pub policy_decision: Option<String>,
    pub decision: String,
    pub actor: Option<String>,
    pub decision_at: Option<DateTime<Utc>>,
    pub rejection_reason: Option<String>,
    pub command_id: Option<Uuid>,
    pub issued_steps: Option<Vec<IssuedStep>>,
    pub command_state: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub result_status: Option<String>,
    pub detail: Option<String>,
    pub observed_state: Option<String>,
    pub finished_at: Option<DateTime<Utc>>,
    pub effectiveness: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

pub async fn portal_record(pool: &PgPool, id: Uuid) -> anyhow::Result<Option<PortalRecord>> {
    #[derive(FromRow)]
    struct DetailRow {
        #[sqlx(flatten)]
        record: RemediationRow,
        steps: Option<sqlx::types::Json<Vec<IssuedStep>>>,
        command_state: Option<String>,
        expires_at: Option<DateTime<Utc>>,
    }
    let Some(row) = sqlx::query_as::<_, DetailRow>(&format!(
        "SELECT r.proposal_id, r.proposal_created_at, r.proposal, r.decision_state, r.decision_json,
                r.command_id, r.command_signature, r.result_json, r.fault_signature, r.updated_at, {EFFECTIVENESS_SQL}, c.envelope->'steps' AS steps, c.expires_at,
            CASE WHEN c.command_id IS NULL THEN NULL WHEN c.outcome IS NOT NULL THEN c.outcome
                 WHEN c.expires_at <= now() THEN 'expired' WHEN c.delivery_count > 0 THEN 'delivered'
                 ELSE 'queued' END AS command_state
         FROM remediation_records r LEFT JOIN remediation_commands c ON c.command_id = r.command_id
         WHERE r.proposal_id = $1"
    )).bind(id).fetch_optional(pool).await? else { return Ok(None) };
    let record = row.record.into_record()?;
    let proposal = record.proposal;
    let (actor, decision_at, rejection_reason) = match &record.decision {
        Decision::Pending => (None, None, None),
        Decision::Approved { by } => (
            Some(approver(by).to_owned()),
            match by {
                ApprovalRef::Human { approved_at, .. } => Some(*approved_at),
                ApprovalRef::PolicyAuto => None,
            },
            None,
        ),
        Decision::Rejected { by, at, reason } => (Some(by.clone()), Some(*at), reason.clone()),
        Decision::Expired { at } => (None, Some(*at), None),
    };
    let result = record.result;
    Ok(Some(PortalRecord {
        id,
        event_id: proposal.event_id,
        event: get_event(pool, proposal.event_id).await?,
        agent_id: proposal.agent_id.0,
        host: proposal.host,
        template_id: proposal.template_id,
        template_version: proposal.template_version,
        risk_tier: enum_str(&proposal.risk_tier),
        rationale: proposal.rationale,
        params: proposal.params,
        runbook_url: proposal.runbook_url,
        policy_decision: proposal.policy_decision,
        decision: decision_state_tag(&record.decision).into(),
        actor,
        decision_at,
        rejection_reason,
        command_id: record.command_id,
        issued_steps: row.steps.map(|s| s.0),
        command_state: row.command_state,
        expires_at: row.expires_at,
        result_status: result.as_ref().map(|r| enum_str(&r.status)),
        detail: result.as_ref().and_then(|r| r.detail.clone()),
        observed_state: result.as_ref().and_then(|r| r.observed_state.clone()),
        finished_at: result.map(|r| r.finished_at),
        effectiveness: record.effectiveness.map(|e| enum_str(&e)),
        created_at: proposal.created_at,
        updated_at: record.updated_at,
    }))
}

/// Return the proposal of a record by id (decided or not), or `None`.
pub async fn remediation_proposal(
    pool: &PgPool,
    proposal_id: Uuid,
) -> anyhow::Result<Option<RemediationProposal>> {
    let maybe: Option<(serde_json::Value,)> =
        sqlx::query_as("SELECT proposal FROM remediation_records WHERE proposal_id = $1")
            .bind(proposal_id)
            .fetch_optional(pool)
            .await
            .context("fetching remediation proposal")?;

    match maybe {
        None => Ok(None),
        Some((json,)) => {
            let proposal: RemediationProposal =
                serde_json::from_value(json).context("deserializing proposal")?;
            Ok(Some(proposal))
        }
    }
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod agent_tests {
    use super::*;

    #[test]
    fn severity_rank_maps_back() {
        assert_eq!(severity_from_rank(5), "critical");
        assert_eq!(severity_from_rank(3), "warning");
        assert_eq!(severity_from_rank(1), "info");
    }

    #[test]
    fn status_from_last_seen_age() {
        let now = Utc::now();
        assert_eq!(agent_status(now, now), "online");
        assert_eq!(agent_status(now - Duration::seconds(120), now), "stale");
        assert_eq!(agent_status(now - Duration::seconds(600), now), "offline");
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ravn_core::{Severity, Source};

    #[test]
    fn enum_str_renders_wire_strings() {
        assert_eq!(enum_str(&Severity::Warning), "warning");
        assert_eq!(enum_str(&Severity::Critical), "critical");
        assert_eq!(enum_str(&Source::FailedUnit), "failed_unit");
    }

    #[test]
    fn decision_state_tags_are_correct() {
        assert_eq!(decision_state_tag(&Decision::Pending), "pending");
        assert_eq!(
            decision_state_tag(&Decision::Approved {
                by: ApprovalRef::PolicyAuto
            }),
            "approved"
        );
        assert_eq!(
            decision_state_tag(&Decision::Rejected {
                by: "x".into(),
                at: Utc::now(),
                reason: None
            }),
            "rejected"
        );
        assert_eq!(
            decision_state_tag(&Decision::Expired { at: Utc::now() }),
            "expired"
        );
    }

    /// A pool on a new schema of the live database: these tests replace and
    /// drop partitions of `events`, which the other live tests share.
    pub(crate) async fn own_schema() -> PgPool {
        let url = std::env::var("DATABASE_URL").expect("DATABASE_URL required");
        let schema = format!("event_partitions_{}", Uuid::now_v7().simple());
        sqlx::query(&format!("CREATE SCHEMA {schema}"))
            .execute(&connect(&url).await.unwrap())
            .await
            .unwrap();
        let separator = if url.contains('?') { '&' } else { '?' };
        connect(&format!("{url}{separator}options[search_path]={schema}"))
            .await
            .unwrap()
    }

    /// `at` is an SQL expression, such as `now()` or `'2030-06-17 08:00+00'`.
    async fn event_at(pool: &PgPool, host: &str, at: &str) {
        sqlx::query(&format!(
            "INSERT INTO events (id, occurred_at, observed_at, agent_id, host, severity, source, title, payload) \
             VALUES (gen_random_uuid(), {at}, now(), gen_random_uuid(), $1, 'info', 'journald', 't', '{{}}')"
        ))
        .bind(host)
        .execute(pool)
        .await
        .unwrap();
    }

    /// `host@partition` of every event, sorted.
    async fn placement(pool: &PgPool) -> Vec<String> {
        sqlx::query_scalar("SELECT host || '@' || tableoid::regclass::text FROM events ORDER BY 1")
            .fetch_all(pool)
            .await
            .unwrap()
    }

    /// Both #236 indexes exist on `events` and every partition, and the
    /// newest-first page, alone and per host, is read from them.
    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn event_search_indexes() {
        let (admin, pool, name) = crate::remediation::tests::migrated_scratch_db().await;
        maintain_event_partitions(&pool, 30, Utc::now())
            .await
            .unwrap();
        let on_parent: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_indexes WHERE tablename = 'events' \
             AND indexname IN ('events_occurred_id_idx', 'events_host_occurred_id_idx')",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(on_parent, 2);
        let partitions: Vec<String> = sqlx::query_scalar(
            "SELECT c.relname::text FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid \
             WHERE i.inhparent = 'events'::regclass",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert!(partitions.len() > 1, "{partitions:?}");
        for table in &partitions {
            let defs: Vec<String> =
                sqlx::query_scalar("SELECT indexdef FROM pg_indexes WHERE tablename = $1")
                    .bind(table)
                    .fetch_all(&pool)
                    .await
                    .unwrap();
            for cols in [
                "(occurred_at DESC, id DESC)",
                "(host, occurred_at DESC, id DESC)",
            ] {
                assert!(
                    defs.iter().any(|d| d.ends_with(cols)),
                    "{table} has no index on {cols}: {defs:?}"
                );
            }
        }
        // `title` is in neither index, so the plan cannot be an Index Only Scan.
        // Every partition index of the host index also contains `occurred_at_id`.
        for (sql, host_index) in [
            (
                "EXPLAIN SELECT title FROM events ORDER BY occurred_at DESC, id DESC LIMIT 50",
                false,
            ),
            (
                "EXPLAIN SELECT title FROM events WHERE host = 'h1' \
                 ORDER BY occurred_at DESC, id DESC LIMIT 50",
                true,
            ),
        ] {
            let mut tx = pool.begin().await.unwrap();
            for set in [
                "SET LOCAL enable_seqscan = off",
                "SET LOCAL enable_sort = off",
            ] {
                sqlx::query(set).execute(&mut *tx).await.unwrap();
            }
            let plan: Vec<String> = sqlx::query_scalar(sql).fetch_all(&mut *tx).await.unwrap();
            let plan = plan.join("\n");
            assert!(
                plan.contains("Index Scan")
                    && plan.contains("occurred_at_id")
                    && plan.contains("host_occurred_at_id") == host_index,
                "{sql}:\n{plan}"
            );
        }
        crate::remediation::tests::drop_scratch_db(admin, pool, name).await;
    }

    /// Migration 0017 (#253): every partition has the nullable column.
    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn recent_changes_column() {
        let (admin, pool, name) = crate::remediation::tests::migrated_scratch_db().await;
        maintain_event_partitions(&pool, 30, Utc::now())
            .await
            .unwrap();
        let message = crate::ingest::tests::message(Uuid::now_v7(), "h1");
        insert_message(&pool, &message, None).await.unwrap();
        sqlx::query("UPDATE events SET recent_changes = '[]'::jsonb WHERE id = $1")
            .bind(message.event.id)
            .execute(&pool)
            .await
            .unwrap();
        let (with_column, partitions): (i64, i64) = sqlx::query_as(
            "SELECT count(*) FILTER (WHERE EXISTS (SELECT 1 FROM pg_attribute a \
               WHERE a.attrelid = i.inhrelid AND a.attname = 'recent_changes')), count(*) \
             FROM pg_inherits i WHERE i.inhparent = 'events'::regclass",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(partitions > 1);
        assert_eq!(with_column, partitions);

        let ev = &message.event;
        let changes = [ravn_core::RecentChange {
            at: ev.occurred_at - Duration::minutes(5),
            kind: "update".into(),
            summary: "nixos switched".into(),
            event_id: Some(Uuid::now_v7()),
        }];
        set_recent_changes(&pool, ev.id, ev.occurred_at, &changes)
            .await
            .unwrap();
        let stored = get_event(&pool, ev.id).await.unwrap().unwrap();
        assert_eq!(stored.recent_changes, Some(serde_json::json!(changes)));
        assert_eq!(
            recent_changes_of(&pool, ev.id, ev.occurred_at)
                .await
                .unwrap(),
            Some(changes.to_vec())
        );
        crate::remediation::tests::drop_scratch_db(admin, pool, name).await;
    }

    /// A database from before #211 with events from 400 days ago, from today
    /// and from 40 days ahead, then migrated. Returns the UTC day of the
    /// migration, read from the partition's name so that a run across
    /// midnight cannot fail.
    async fn upgraded() -> (PgPool, NaiveDate) {
        let pool = own_schema().await;
        sqlx::raw_sql(include_str!("../migrations/0001_events.sql"))
            .execute(&pool)
            .await
            .unwrap();
        event_at(&pool, "old", "now() - interval '400 days'").await;
        event_at(&pool, "today", "now()").await;
        event_at(&pool, "ahead", "now() + interval '40 days'").await;
        migrate(&pool).await.unwrap();
        let bounds: Vec<(String, String)> = sqlx::query_as(
            "SELECT c.relname::text, pg_get_expr(c.relpartbound, c.oid) FROM pg_inherits i \
             JOIN pg_class c ON c.oid = i.inhrelid WHERE i.inhparent = 'events'::regclass ORDER BY 1",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            bounds.len(),
            2,
            "the catch-all was not converted: {bounds:?}"
        );
        assert_eq!(
            bounds[0],
            ("events_default".to_string(), "DEFAULT".to_string())
        );
        let (legacy, bound) = &bounds[1];
        assert!(
            bound.starts_with("FOR VALUES FROM (MINVALUE) TO ("),
            "{bound}"
        );
        let day = legacy
            .strip_prefix("events_p")
            .expect("named like a daily partition");
        (pool, NaiveDate::parse_from_str(day, "%Y%m%d").unwrap())
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn event_partitions_migration_keeps_history() {
        let (pool, day) = upgraded().await;
        let legacy = format!("events_p{}", day.format("%Y%m%d"));
        let history = [
            "ahead@events_default".to_string(),
            format!("old@{legacy}"),
            format!("today@{legacy}"),
        ];
        assert_eq!(placement(&pool).await, history);
        // Noon of the migration's day, not `now()`: across UTC midnight that is the catch-all's.
        event_at(&pool, "new", &format!("'{day} 12:00+00'")).await;
        assert!(placement(&pool).await.contains(&format!("new@{legacy}")));

        // A new installation is left alone.
        let pool = own_schema().await;
        migrate(&pool).await.unwrap();
        let partitions: Vec<String> = sqlx::query_scalar(
            "SELECT c.relname::text FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid \
             WHERE i.inhparent = 'events'::regclass",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(partitions, ["events_default"]);
    }

    fn noon(date: &str) -> DateTime<Utc> {
        format!("{date}T12:00:00Z").parse().unwrap()
    }

    async fn daily_partitions(pool: &PgPool) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT c.relname::text FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid \
             WHERE i.inhparent = 'events'::regclass AND c.relname <> 'events_default' ORDER BY 1",
        )
        .fetch_all(pool)
        .await
        .unwrap()
    }

    #[test]
    fn event_partitions_are_judged_by_strict_names() {
        assert_eq!(
            event_partition_day("events_p20300615"),
            NaiveDate::from_ymd_opt(2030, 6, 15)
        );
        for name in [
            "events_default",
            "events_p2030615",
            "events_p203006150",
            "events_p20301340",
            "events_x20300615",
            // chrono alone reads these two as a date
            "events_p2030 6 5",
            "events_p-1  0615",
        ] {
            assert_eq!(event_partition_day(name), None, "{name:?}");
        }
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn event_partitions_are_created_ahead_and_expired_ones_dropped() {
        let pool = own_schema().await;
        migrate(&pool).await.unwrap();
        let other_tables = || async {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM pg_tables WHERE schemaname = current_schema() AND tablename NOT LIKE 'events%'",
            )
            .fetch_one(&pool)
            .await
            .unwrap()
        };
        let others = other_tables().await;
        let days = |days: &[&str]| {
            days.iter()
                .map(|day| format!("events_p{day}"))
                .collect::<Vec<_>>()
        };

        event_at(&pool, "expired", "'2030-05-15 23:59:59+00'").await;
        event_at(&pool, "gap", "'2030-06-01 12:00+00'").await;
        event_at(&pool, "ahead", "'2030-06-17 08:00+00'").await;
        event_at(&pool, "far", "'2030-08-01 08:00+00'").await;
        maintain_event_partitions(&pool, 30, noon("2030-06-15"))
            .await
            .unwrap();
        assert_eq!(
            daily_partitions(&pool).await,
            days(&["20300615", "20300616", "20300617"])
        );
        assert_eq!(
            placement(&pool).await,
            [
                "ahead@events_p20300617",
                "far@events_default",
                "gap@events_default"
            ]
        );

        // A second pass changes nothing; new events go to their day's partition.
        event_at(&pool, "today", "'2030-06-15 13:00+00'").await;
        event_at(&pool, "cutoff", "'2030-06-16 00:00+00'").await;
        maintain_event_partitions(&pool, 30, noon("2030-06-15"))
            .await
            .unwrap();
        assert_eq!(
            daily_partitions(&pool).await,
            days(&["20300615", "20300616", "20300617"])
        );
        assert_eq!(
            placement(&pool).await,
            [
                "ahead@events_p20300617",
                "cutoff@events_p20300616",
                "far@events_default",
                "gap@events_default",
                "today@events_p20300615"
            ]
        );

        // A month on: the day before the cutoff goes, the cutoff day stays.
        maintain_event_partitions(&pool, 30, noon("2030-07-16"))
            .await
            .unwrap();
        assert_eq!(
            daily_partitions(&pool).await,
            days(&["20300616", "20300617", "20300716", "20300717", "20300718"])
        );
        let kept = [
            "ahead@events_p20300617",
            "cutoff@events_p20300616",
            "far@events_default",
        ];
        assert_eq!(placement(&pool).await, kept);

        // 0 keeps everything, a year later too.
        maintain_event_partitions(&pool, 0, noon("2031-07-16"))
            .await
            .unwrap();
        assert_eq!(
            daily_partitions(&pool).await,
            days(&[
                "20300616", "20300617", "20300716", "20300717", "20300718", "20310716", "20310717",
                "20310718"
            ])
        );
        assert_eq!(placement(&pool).await, kept);

        // An event that waited in the catch-all moves into its day's partition.
        maintain_event_partitions(&pool, 30, noon("2030-07-31"))
            .await
            .unwrap();
        assert_eq!(
            daily_partitions(&pool).await,
            days(&[
                "20300716", "20300717", "20300718", "20300731", "20300801", "20300802", "20310716",
                "20310717", "20310718"
            ])
        );
        assert_eq!(placement(&pool).await, ["far@events_p20300801"]);
        assert_eq!(other_tables().await, others);
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn event_partitions_legacy_is_dropped_whole() {
        let (pool, day) = upgraded().await;
        let at = |days: u64| (day + Days::new(days)).and_time(NaiveTime::MIN).and_utc();
        maintain_event_partitions(&pool, 30, at(0)).await.unwrap();
        maintain_event_partitions(&pool, 30, at(30)).await.unwrap();
        assert_eq!(placement(&pool).await.len(), 3);
        maintain_event_partitions(&pool, 30, at(31)).await.unwrap();
        assert_eq!(placement(&pool).await, ["ahead@events_default"]);
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn event_partitions_pass_yields_to_a_replica_and_to_a_reader() {
        let pool = own_schema().await;
        migrate(&pool).await.unwrap();
        let now = noon("2030-06-15");

        // Another replica holds the advisory lock: the pass does nothing.
        let mut replica = pool.begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext(current_schema()))")
            .bind(EVENT_PARTITION_LOCK)
            .execute(&mut *replica)
            .await
            .unwrap();
        maintain_event_partitions(&pool, 30, now).await.unwrap();
        assert!(daily_partitions(&pool).await.is_empty());
        replica.rollback().await.unwrap();

        // A reader holds the parent: the pass fails at `lock_timeout` (5 s)
        // and leaves nothing behind.
        let mut reader = pool.begin().await.unwrap();
        sqlx::query("LOCK TABLE ONLY events IN ACCESS SHARE MODE")
            .execute(&mut *reader)
            .await
            .unwrap();
        let pass = maintain_event_partitions(&pool, 30, now);
        let pass = tokio::time::timeout(std::time::Duration::from_secs(20), pass).await;
        assert!(pass
            .expect("the pass waits for the reader without a bound")
            .is_err());
        assert!(daily_partitions(&pool).await.is_empty());
        reader.rollback().await.unwrap();

        maintain_event_partitions(&pool, 30, now).await.unwrap();
        assert_eq!(daily_partitions(&pool).await.len(), 3);
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn silence_writes_are_audited_and_append_only() {
        use crate::remediation::tests::{drop_scratch_db, migrated_scratch_db};
        use crate::silence::{Kind, Matchers};
        let (admin, pool, name) = migrated_scratch_db().await;
        let spec = |reason: &str| SilenceSpec {
            kind: Kind::Silence,
            matchers: Matchers {
                host: Some("web-*".into()),
                ..Default::default()
            },
            starts_at: None,
            ends_at: Utc::now() + Duration::hours(1),
            reason: reason.into(),
        };
        let made = create_silence(&pool, "alice", &spec("patching"))
            .await
            .unwrap();
        assert_eq!(made.created_by, "alice");
        assert_eq!(active_silences(&pool).await.unwrap().len(), 1);
        let changed = update_silence(&pool, "bob", made.id, &spec("longer"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (changed.reason.as_str(), changed.created_by.as_str()),
            ("longer", "alice")
        );
        assert!(update_silence(&pool, "bob", Uuid::now_v7(), &spec("x"))
            .await
            .unwrap()
            .is_none());
        assert!(delete_silence(&pool, "carol", made.id).await.unwrap());
        assert!(!delete_silence(&pool, "carol", made.id).await.unwrap());
        assert!(list_silences(&pool).await.unwrap().is_empty());

        let audit: Vec<(String, bool, bool)> = sqlx::query_as(
            "SELECT actor, old IS NOT NULL, new IS NOT NULL FROM silence_audit ORDER BY id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            audit,
            [
                ("alice".into(), false, true),
                ("bob".into(), true, true),
                ("carol".into(), true, false)
            ]
        );
        let tamper = sqlx::query("UPDATE silence_audit SET actor = 'x'")
            .execute(&pool)
            .await
            .unwrap_err();
        assert!(
            tamper.to_string().contains("silence_audit is append-only"),
            "{tamper}"
        );

        let msg = Message::new(ravn_core::Event {
            id: Uuid::now_v7(),
            occurred_at: Utc::now(),
            observed_at: Utc::now(),
            agent_id: ravn_core::AgentId(Uuid::now_v7()),
            host: "web-1".into(),
            severity: Severity::Warning,
            title: "marked".into(),
            category_hints: vec![],
            payload: ravn_core::Payload::Journald(ravn_core::JournaldPayload {
                message: "m".into(),
                ..Default::default()
            }),
        });
        insert_message(&pool, &msg, Some(made.id)).await.unwrap();
        let stored = get_event(&pool, msg.event.id).await.unwrap().unwrap();
        assert_eq!(stored.silenced_by, Some(made.id));
        drop_scratch_db(admin, pool, name).await;
    }

    // ── Open alerts (#232) ──────────────────────────────────────────────────

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn alert_db_claims_are_exclusive() {
        use crate::remediation::tests::{drop_scratch_db, lock_waiters, migrated_scratch_db};
        let (admin, pool, name) = migrated_scratch_db().await;
        let (first, now) = (Uuid::now_v7(), Utc::now());
        // The first claim is in, uncommitted; only then does the contender start.
        let mut tx = pool.begin().await.unwrap();
        assert!(claim_alert(&mut *tx, "fp1", first, now).await.unwrap());
        let contender = {
            let pool = pool.clone();
            tokio::spawn(async move { claim_alert(&pool, "fp1", Uuid::now_v7(), now).await })
        };
        lock_waiters(&admin, &name, 1).await;
        tx.commit().await.unwrap();
        assert!(
            !contender.await.unwrap().unwrap(),
            "the waiting claim loses"
        );
        assert!(!claim_alert(&pool, "fp1", Uuid::now_v7(), now)
            .await
            .unwrap());
        let closed = close_alert(&pool, "fp1").await.unwrap();
        assert_eq!(closed.map(|(id, _)| id), Some(first));
        assert_eq!(close_alert(&pool, "fp1").await.unwrap(), None);
        assert!(claim_alert(&pool, "fp1", Uuid::now_v7(), now)
            .await
            .unwrap());
        drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn alert_db_enrolled_agent_needs_exactly_one() {
        use crate::remediation::tests::{drop_scratch_db, migrated_scratch_db};
        let (admin, pool, name) = migrated_scratch_db().await;
        let agent = |id: Uuid, token: bool| {
            let pool = pool.clone();
            async move {
                sqlx::query(
                    "INSERT INTO agents (agent_id, host, agent_token_hash) \
                     VALUES ($1, 'web-01', CASE WHEN $2 THEN sha256(convert_to($1::text, 'UTF8')) END)",
                )
                .bind(id)
                .bind(token)
                .execute(&pool)
                .await
                .unwrap();
            }
        };
        assert_eq!(
            enrolled_agent_for_host(&pool, "web-01").await.unwrap(),
            None
        );
        agent(Uuid::now_v7(), false).await;
        assert_eq!(
            enrolled_agent_for_host(&pool, "web-01").await.unwrap(),
            None
        );
        let one = Uuid::now_v7();
        agent(one, true).await;
        assert_eq!(
            enrolled_agent_for_host(&pool, "web-01").await.unwrap(),
            Some(one)
        );
        agent(Uuid::now_v7(), true).await;
        assert_eq!(
            enrolled_agent_for_host(&pool, "web-01").await.unwrap(),
            None
        );
        drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn alert_db_retention_sweeps_open_alerts() {
        use crate::remediation::tests::{drop_scratch_db, migrated_scratch_db};
        let (admin, pool, name) = migrated_scratch_db().await;
        let now = Utc::now();
        claim_alert(&pool, "old", Uuid::now_v7(), now - Duration::days(40))
            .await
            .unwrap();
        claim_alert(&pool, "new", Uuid::now_v7(), now - Duration::days(1))
            .await
            .unwrap();
        // Firing for 40 days but repeated today: still open, not stored again.
        claim_alert(&pool, "long", Uuid::now_v7(), now - Duration::days(40))
            .await
            .unwrap();
        // Not repeated for 40 days: "old" lost its resolve.
        sqlx::query("UPDATE open_alerts SET seen_at = now() - interval '40 days' WHERE fingerprint <> 'new'")
            .execute(&pool)
            .await
            .unwrap();
        assert!(!claim_alert(&pool, "long", Uuid::now_v7(), now)
            .await
            .unwrap());
        maintain_event_partitions(&pool, 30, now).await.unwrap();
        let mut left: Vec<String> = sqlx::query_scalar("SELECT fingerprint FROM open_alerts")
            .fetch_all(&pool)
            .await
            .unwrap();
        left.sort();
        assert_eq!(left, ["long", "new"]);
        drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn alert_db_late_explanation_keeps_the_resolve() {
        use crate::remediation::tests::{drop_scratch_db, migrated_scratch_db};
        let (admin, pool, name) = migrated_scratch_db().await;
        let mut msg = crate::ingest::tests::message(Uuid::now_v7(), "web-01");
        insert_message(&pool, &msg, None).await.unwrap();
        let ev = &msg.event;
        assert!(
            resolve_event(&pool, ev.id, ev.occurred_at, "resolved: x", &ev.payload)
                .await
                .unwrap()
        );
        let explanation = ravn_core::Explanation {
            text: "t".into(),
            suggested_check: None,
            model: "m".into(),
            generated_at: Utc::now(),
        };
        let stored = update_explanation(&pool, &msg.event, &explanation)
            .await
            .unwrap();
        assert_eq!(
            stored.map(|(title, _)| title).as_deref(),
            Some("resolved: x")
        );
        msg.explanation = Some(explanation.clone());
        assert!(update_explanation(&pool, &msg.event, &explanation)
            .await
            .unwrap()
            .is_none());
        drop_scratch_db(admin, pool, name).await;
    }

    // ── incident_ (#252) ───────────────────────────────────────────────────

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn incident_idle_expires() {
        use crate::remediation::tests::{drop_scratch_db, migrated_scratch_db};
        let (admin, pool, name) = migrated_scratch_db().await;
        let mut first = crate::ingest::tests::message(Uuid::now_v7(), "web-01").event;
        first.occurred_at = Utc::now() - Duration::hours(25);
        let Track::Opened(old) = record(&pool, &first).await else {
            panic!("opens")
        };
        // The fault recurs after a quiet day: a new incident, which notifies.
        let mut again = fresh(&first);
        again.occurred_at = Utc::now();
        let Track::Opened(new) = record(&pool, &again).await else {
            panic!("a recurrence after a quiet day opens a new incident")
        };
        assert_ne!(new, old);
        assert_eq!(
            incident_row(&pool, old).await,
            ("resolved".into(), 1, Some("idle".into()))
        );
        // The sweep resolves an idle incident whose fault never recurs.
        let mut lone = crate::ingest::tests::message(Uuid::now_v7(), "web-02").event;
        lone.occurred_at = first.occurred_at;
        let Track::Opened(lone) = record(&pool, &lone).await else {
            panic!("opens")
        };
        maintain_event_partitions(&pool, 0, Utc::now())
            .await
            .unwrap();
        assert_eq!(
            incident_row(&pool, lone).await,
            ("resolved".into(), 1, Some("idle".into()))
        );
        assert_eq!(incident_row(&pool, new).await, ("open".into(), 1, None));
        drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn incident_escalates() {
        use crate::remediation::tests::{drop_scratch_db, migrated_scratch_db};
        use ravn_core::Severity;
        let (admin, pool, name) = migrated_scratch_db().await;
        let mut warning = crate::ingest::tests::message(Uuid::now_v7(), "web-01").event;
        warning.severity = Severity::Warning;
        let Track::Opened(id) = record(&pool, &warning).await else {
            panic!("opens")
        };
        let mut critical = fresh(&warning);
        critical.severity = Severity::Critical;
        assert_eq!(record(&pool, &critical).await, Track::Escalated(id));
        assert_eq!(record(&pool, &fresh(&critical)).await, Track::Joined(id));
        assert_eq!(record(&pool, &fresh(&warning)).await, Track::Joined(id));
        let severity: String = sqlx::query_scalar("SELECT severity FROM incidents WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(severity, "critical");
        drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn incident_auto_resolve_keeps_manual() {
        use crate::incidents::tests::silence;
        use crate::remediation::tests::{drop_scratch_db, migrated_scratch_db};
        let (admin, pool, name) = migrated_scratch_db().await;
        let Track::Opened(id) = record(&pool, &silence("web-01", false)).await else {
            panic!("opens")
        };
        // An admin's resolve is in flight when the clear arrives.
        let mut tx = pool.begin().await.unwrap();
        sqlx::query(
            "UPDATE incidents SET status = 'resolved', resolved_at = now(), resolved_by = 'user:a' \
             WHERE id = $1",
        )
        .bind(id)
        .execute(&mut *tx)
        .await
        .unwrap();
        let clear = tokio::spawn({
            let pool = pool.clone();
            async move { record(&pool, &silence("web-01", true)).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        tx.commit().await.unwrap();
        // record_incident's FOR UPDATE re-reads the row: the manual resolve stands.
        assert_eq!(clear.await.unwrap(), Track::Nothing);
        assert_eq!(
            incident_row(&pool, id).await,
            ("resolved".into(), 1, Some("user:a".into()))
        );
        drop_scratch_db(admin, pool, name).await;
    }

    /// Record `e` on its incident with the default window.
    async fn record(pool: &PgPool, e: &ravn_core::Event) -> Track {
        let (key, clears) = crate::incidents::incident_key(e).expect("tracked");
        record_incident(pool, &key, clears, e, crate::incidents::REOPEN_WINDOW, None)
            .await
            .unwrap()
    }

    async fn incident_row(pool: &PgPool, id: Uuid) -> (String, i64, Option<String>) {
        sqlx::query_as("SELECT status, event_count, resolved_by FROM incidents WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    fn fresh(e: &ravn_core::Event) -> ravn_core::Event {
        ravn_core::Event {
            id: Uuid::now_v7(),
            ..e.clone()
        }
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn incident_burst_joins_one() {
        use crate::remediation::tests::{drop_scratch_db, migrated_scratch_db};
        let (admin, pool, name) = migrated_scratch_db().await;
        let first = crate::ingest::tests::message(Uuid::now_v7(), "web-01").event;
        let Track::Opened(id) = record(&pool, &first).await else {
            panic!("first event opens")
        };
        assert_eq!(record(&pool, &fresh(&first)).await, Track::Joined(id));
        assert_eq!(record(&pool, &fresh(&first)).await, Track::Joined(id));
        // A replay links nothing new and does not count.
        assert_eq!(record(&pool, &first).await, Track::Joined(id));
        assert_eq!(incident_row(&pool, id).await, ("open".into(), 3, None));
        let links: i64 =
            sqlx::query_scalar("SELECT count(*) FROM incident_events WHERE incident_id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(links, 3);
        let other = crate::ingest::tests::message(Uuid::now_v7(), "web-02").event;
        assert!(matches!(record(&pool, &other).await, Track::Opened(o) if o != id));
        let mut info = fresh(&first);
        info.severity = ravn_core::Severity::Info;
        assert_eq!(crate::incidents::incident_key(&info), None);
        drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn incident_clears_resolve_auto() {
        use crate::incidents::tests::{alert, silence, workload};
        use crate::remediation::tests::{drop_scratch_db, migrated_scratch_db};
        use ravn_core::AlertStatus;
        let (admin, pool, name) = migrated_scratch_db().await;
        let pairs = [
            (silence("web-01", false), silence("web-01", true)),
            (
                alert("web-01", "fp1", AlertStatus::Firing),
                alert("web-01", "fp1", AlertStatus::Resolved),
            ),
            (workload("PVCPending"), workload("PVCPendingCleared")),
        ];
        for (raise, clear) in pairs {
            let Track::Opened(id) = record(&pool, &raise).await else {
                panic!("raise opens")
            };
            assert_eq!(record(&pool, &clear).await, Track::Resolved(id));
            assert_eq!(
                incident_row(&pool, id).await,
                ("resolved".into(), 1, Some("auto".into()))
            );
            // A second clear finds nothing active and opens nothing.
            assert_eq!(record(&pool, &fresh(&clear)).await, Track::Nothing);
        }
        drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn incident_reopens_within_window() {
        use crate::incidents::tests::silence;
        use crate::remediation::tests::{drop_scratch_db, migrated_scratch_db};
        let (admin, pool, name) = migrated_scratch_db().await;
        let raise = silence("web-01", false);
        let Track::Opened(id) = record(&pool, &raise).await else {
            panic!("raise opens")
        };
        record(&pool, &silence("web-01", true)).await;
        assert_eq!(record(&pool, &fresh(&raise)).await, Track::Reopened(id));
        assert_eq!(incident_row(&pool, id).await, ("open".into(), 2, None));
        record(&pool, &silence("web-01", true)).await;
        sqlx::query("UPDATE incidents SET resolved_at = now() - interval '16 minutes'")
            .execute(&pool)
            .await
            .unwrap();
        assert!(matches!(record(&pool, &fresh(&raise)).await, Track::Opened(n) if n != id));
        drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn incident_concurrent_one_active() {
        use crate::remediation::tests::{drop_scratch_db, migrated_scratch_db};
        let (admin, pool, name) = migrated_scratch_db().await;
        // A second pool on the same database: another replica.
        let url = std::env::var("DATABASE_URL").unwrap();
        let opts: sqlx::postgres::PgConnectOptions = url.parse().unwrap();
        let replica = PgPool::connect_with(opts.database(&name)).await.unwrap();
        for round in 0..20 {
            let mut e = crate::ingest::tests::message(Uuid::now_v7(), "web-01").event;
            e.title = format!("round {round}");
            if let ravn_core::Payload::FailedUnit(p) = &mut e.payload {
                p.unit = format!("unit-{round}.service");
            }
            let (key, _) = crate::incidents::incident_key(&e).unwrap();
            let other = fresh(&e);
            let w = crate::incidents::REOPEN_WINDOW;
            let (a, b) = tokio::join!(
                record_incident(&pool, &key, false, &e, w, None),
                record_incident(&replica, &key, false, &other, w, None),
            );
            let (a, b) = (a.unwrap(), b.unwrap());
            let opened = [a, b]
                .iter()
                .filter(|t| matches!(t, Track::Opened(_)))
                .count();
            assert_eq!(opened, 1, "round {round}: {a:?} {b:?}");
            let active: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM incidents WHERE key = $1 AND status <> 'resolved'",
            )
            .bind(&key)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(active, 1);
        }
        replica.close().await;
        drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn incident_manual_resolve_waits() {
        use crate::remediation::tests::{drop_scratch_db, migrated_scratch_db};
        let (admin, pool, name) = migrated_scratch_db().await;
        let e = crate::ingest::tests::message(Uuid::now_v7(), "web-01").event;
        let Track::Opened(id) = record(&pool, &e).await else {
            panic!("opens")
        };
        // Stand in for `record_incident` between its candidate read and commit.
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SELECT id FROM incidents WHERE id = $1 FOR UPDATE")
            .bind(id)
            .execute(&mut *tx)
            .await
            .unwrap();
        let manual = tokio::spawn({
            let pool = pool.clone();
            async move { set_incident_status(&pool, id, "resolved", "user:a").await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            !manual.is_finished(),
            "the manual resolve waits on the row lock"
        );
        sqlx::query("UPDATE incidents SET status = 'resolved', resolved_by = 'auto' WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert!(matches!(
            manual.await.unwrap().unwrap(),
            StatusChange::WrongState
        ));
        assert_eq!(
            incident_row(&pool, id).await,
            ("resolved".into(), 1, Some("auto".into()))
        );
        drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn incident_retention_sweeps() {
        use crate::remediation::tests::{drop_scratch_db, migrated_scratch_db};
        let (admin, pool, name) = migrated_scratch_db().await;
        let mut old = crate::ingest::tests::message(Uuid::now_v7(), "web-01").event;
        old.occurred_at = Utc::now() - Duration::days(40);
        let Track::Opened(resolved) = record(&pool, &old).await else {
            panic!("opens")
        };
        let mut stale = crate::ingest::tests::message(Uuid::now_v7(), "web-02").event;
        stale.occurred_at = old.occurred_at;
        let Track::Opened(active) = record(&pool, &stale).await else {
            panic!("opens")
        };
        // Active and idle for 40 days: resolved as idle, then past the cutoff.
        let mut idle = crate::ingest::tests::message(Uuid::now_v7(), "web-03").event;
        idle.occurred_at = old.occurred_at;
        assert!(matches!(record(&pool, &idle).await, Track::Opened(_)));
        sqlx::query(
            "UPDATE incidents SET status = 'resolved', resolved_at = now() - interval '40 days' \
             WHERE id = $1",
        )
        .bind(resolved)
        .execute(&pool)
        .await
        .unwrap();
        // Still active today: an event of its fault was seen just now.
        sqlx::query("UPDATE incidents SET last_seen_at = now() WHERE id = $1")
            .bind(active)
            .execute(&pool)
            .await
            .unwrap();
        maintain_event_partitions(&pool, 30, Utc::now())
            .await
            .unwrap();
        let left: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM incidents")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(left, [active]);
        let links: i64 = sqlx::query_scalar("SELECT count(*) FROM incident_events")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            links, 0,
            "links older than the cutoff go, even of an active incident"
        );
        drop_scratch_db(admin, pool, name).await;
    }
}
