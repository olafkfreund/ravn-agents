//! Durable GitHub issue notification sink. Only a bounded projection crosses the HTTP boundary.
use std::{path::PathBuf, time::Duration};

use anyhow::{anyhow, ensure};
use chrono::{DateTime, SecondsFormat, Utc};
use ravn_core::Severity;
use reqwest::{header, Client, StatusCode, Url};
use serde_json::json;
use uuid::Uuid;

pub struct Github {
    repo: String,
    base: Url,
    delay: i32,
    portal: Url,
    client: Client,
    authorization: header::HeaderValue,
}

struct Projection {
    incident_id: Uuid,
    severity: Severity,
    source: String,
    host: String,
    opened_at: DateTime<Utc>,
    last_seen_at: DateTime<Utc>,
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Sent(i64),
    Retry(i64),
    Rejected,
    Unknown,
}

impl Github {
    pub fn new(
        repo: String,
        file: PathBuf,
        raw: &str,
        portal: &str,
        delay: i32,
    ) -> anyhow::Result<Self> {
        let valid_repo = repo.split_once('/').is_some_and(|(owner, name)| {
            !owner.is_empty()
                && !owner.starts_with('-')
                && !owner.ends_with('-')
                && owner
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                && !matches!(name, "" | "." | "..")
                && name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        });
        ensure!(valid_repo, "repo needs owner/name");
        ensure!(
            (1..86400).contains(&delay),
            "unresolved_after_secs must be 1 to 86399"
        );
        let base = crate::notify::slack_url(raw)
            .filter(|url| {
                url.has_host()
                    && !raw.contains(['%', '\\', '?', '#', '@'])
                    && raw.split('/').all(|s| !matches!(s, "." | ".."))
            })
            .ok_or_else(|| anyhow!("api_base needs a clean HTTPS prefix (HTTP on loopback)"))?;
        let base = Url::parse(base.as_str().trim_end_matches('/'))
            .map_err(|_| anyhow!("invalid api_base"))?;
        let mut portal = crate::notify::portal_origin(portal)?;
        portal.set_path("/incidents");
        let contents = std::fs::read_to_string(file).map_err(|_| anyhow!("reading token_file"))?;
        let token = contents.trim();
        ensure!(
            !token.is_empty()
                && token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b)),
            "invalid bearer header in token_file"
        );
        let mut authorization = header::HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|_| anyhow!("invalid bearer header in token_file"))?;
        authorization.set_sensitive(true);
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(10))
            .user_agent("ravn-server")
            .build()
            .map_err(|_| anyhow!("building github_issue client"))?;
        Ok(Self {
            repo,
            base,
            delay,
            portal,
            authorization,
            client,
        })
    }

    async fn send(&self, data: &Projection, number: Option<i64>) -> Outcome {
        let mut url = self.base.clone();
        {
            let mut path = url.path_segments_mut().expect("validated API base");
            path.pop_if_empty()
                .push("repos")
                .extend(self.repo.split('/'))
                .push("issues");
            if let Some(number) = number {
                if number <= 0 {
                    return Outcome::Rejected;
                }
                path.push(&number.to_string()).push("comments");
            }
        }
        let body = data.body(&self.portal);
        let payload = match number {
            None => json!({"title": format!("Ravn incident {}",data.incident_id), "body":body}),
            Some(_) => json!({"body":body}),
        };
        let mut response = match self
            .client
            .post(url)
            .header(header::AUTHORIZATION, self.authorization.clone())
            .header(header::ACCEPT, "application/vnd.github+json")
            .json(&payload)
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(e) if e.is_connect() => return Outcome::Retry(0),
            Err(_) => return Outcome::Unknown,
        };
        let status = response.status();
        if status != StatusCode::CREATED {
            tracing::warn!(
                operation = if number.is_some() {
                    "comment"
                } else {
                    "create"
                },
                status = status.as_u16(),
                "ticket POST response"
            );
        }
        let headers = response.headers();
        if status == StatusCode::TOO_MANY_REQUESTS
            || (status == StatusCode::FORBIDDEN
                && (headers.contains_key(header::RETRY_AFTER)
                    || headers
                        .get("x-ratelimit-remaining")
                        .is_some_and(|v| v == "0")))
        {
            return Outcome::Retry(retry_after(headers, Utc::now()));
        }
        if status != StatusCode::CREATED {
            return if status.is_success()
                || status.is_server_error()
                || status == StatusCode::REQUEST_TIMEOUT
            {
                Outcome::Unknown
            } else {
                Outcome::Rejected
            };
        }
        if let Some(n) = number {
            return Outcome::Sent(n);
        }
        let mut bytes = Vec::new();
        loop {
            let chunk = match response.chunk().await {
                Ok(Some(chunk)) => chunk,
                Ok(None) => break,
                Err(_) => return Outcome::Unknown,
            };
            if bytes.len() + chunk.len() > 64 * 1024 {
                return Outcome::Unknown;
            }
            bytes.extend_from_slice(&chunk);
        }
        #[derive(serde::Deserialize)]
        struct Created {
            number: i64,
        }
        serde_json::from_slice::<Created>(&bytes)
            .ok()
            .filter(|v| v.number > 0)
            .map_or(Outcome::Unknown, |v| Outcome::Sent(v.number))
    }
}

/// An unreadable Retry-After cannot safely be shortened to the default delay.
fn retry_after(headers: &header::HeaderMap, now: DateTime<Utc>) -> i64 {
    if let Some(value) = headers.get(header::RETRY_AFTER) {
        let Ok(raw) = value.to_str() else {
            return i64::MAX;
        };
        if let Ok(seconds) = raw.parse::<u64>() {
            return i64::try_from(seconds).unwrap_or(i64::MAX);
        }
        return DateTime::parse_from_rfc2822(raw)
            .map(|date| (date.timestamp() - now.timestamp()).max(0))
            .unwrap_or(i64::MAX);
    }
    headers
        .get("x-ratelimit-reset")
        .and_then(|value| value.to_str().ok()?.parse::<i64>().ok())
        .map_or(0, |end| end.saturating_sub(now.timestamp()).max(0))
}

impl Projection {
    fn body(&self, portal: &Url) -> String {
        let summary = match self.source.as_str() {
            "alert" => "Alert firing",
            "journald" => "Journal fault",
            "failed_unit" => "Service unit failed",
            "config_drift" => "Configuration drift detected",
            "auth" => "Authentication fault",
            "update" => "Update fault",
            "kube_workload" => "Kubernetes workload fault",
            "kube_node" => "Kubernetes node fault",
            "ravn_internal" => "Control plane fault",
            "host_check" => "Host check failed",
            "oom_kill" => "Out of memory kill",
            _ => "Unresolved fault",
        };
        let host = ravn_core::redact(&self.host);
        let host = if (1..=253).contains(&host.len())
            && host
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
        {
            &host
        } else {
            "unknown"
        };
        format!("{summary}\n\nSeverity: {}\nHost/cluster: `{host}`\nOpened: {}\nLast occurrence: {}\n\n<{portal}>",
            crate::remediation::severity_str(self.severity), self.opened_at.to_rfc3339_opts(SecondsFormat::AutoSi,true), self.last_seen_at.to_rfc3339_opts(SecondsFormat::AutoSi,true))
    }
}

#[derive(Clone)]
pub struct Destination {
    pub name: String,
    pub github: std::sync::Arc<Github>,
}

struct Claim {
    attempt: Uuid,
    number: Option<i64>,
    data: Projection,
    github: std::sync::Arc<Github>,
}

enum Work {
    Empty,
    Settled,
    Post(Claim),
}

#[derive(sqlx::FromRow)]
struct Due {
    incident_id: Uuid,
    sink: String,
    api_base: String,
    repo: String,
    state: String,
    issue_number: Option<i64>,
    attempt_id: Option<Uuid>,
    seq: i64,
    trigger: String,
    current_episode: bool,
    unresolved: bool,
    within_budget: bool,
    host: String,
    severity: String,
    opened_at: DateTime<Utc>,
    last_seen_at: DateTime<Utc>,
    agent_id: Uuid,
    template_id: Option<String>,
    namespace: Option<String>,
    source: String,
}

async fn claim<'a>(
    pool: &sqlx::PgPool,
    route: impl Fn(&str, Severity) -> Option<&'a Destination>,
) -> anyhow::Result<Work> {
    let mut tx = pool.begin().await?;
    let row: Option<Due> = sqlx::query_as(
        "SELECT t.incident_id,t.sink,t.api_base,t.repo,t.state,t.issue_number,t.attempt_id,o.seq,
             CASE WHEN state='ready' THEN trigger ELSE attempt_trigger END AS trigger,
             o.episode=i.ticket_episode AS current_episode,
             i.status IN ('open','acknowledged') AND i.last_seen_at >= now()-make_interval(secs=>$1) AS unresolved,
             state <> 'retry' OR now() <= first_attempt_at + interval '5 minutes' AS within_budget,
             i.host,i.severity,i.opened_at,i.last_seen_at,o.agent_id,o.template_id,o.namespace,o.source
         FROM incident_tickets t JOIN incidents i ON i.id=t.incident_id
         JOIN ticket_occurrences o ON o.incident_id=t.incident_id AND o.seq=CASE WHEN state='ready' THEN eligible_seq ELSE claimed_seq END
         WHERE ready_at <= now() ORDER BY ready_at,t.incident_id LIMIT 1 FOR UPDATE OF i,t SKIP LOCKED",
    ).bind(crate::incidents::IDLE_EXPIRY.num_seconds() as f64).fetch_optional(&mut *tx).await?;
    let Some(row) = row else {
        return Ok(Work::Empty);
    };
    if row.state == "sending" {
        // Its deadline elapsed. A remote write may already have succeeded.
        settle(
            &mut tx,
            row.incident_id,
            row.attempt_id.expect("reserved attempt"),
            Outcome::Unknown,
        )
        .await?;
        tx.commit().await?;
        return Ok(Work::Settled);
    }
    let severity = serde_json::from_value(row.severity.clone().into())?;
    let destination = route(&ravn_core::redact(&row.host), severity).filter(|d| {
        d.name == row.sink && d.github.base.as_str() == row.api_base && d.github.repo == row.repo
    });
    let destination = if row.unresolved && row.current_episode && row.within_budget {
        if let Some(d) = destination {
            let active = crate::db::active_silences(&mut *tx).await?;
            let labels = if crate::silence::any_uses_labels(&active) {
                crate::db::agent_labels(&mut *tx, row.agent_id).await?
            } else {
                Default::default()
            };
            let subject = crate::silence::Subject {
                host: &row.host,
                source: &row.source,
                template: row.template_id.as_deref(),
                namespace: row.namespace.as_deref(),
                labels: &labels,
            };
            crate::silence::first_match(&active, &subject)
                .is_none()
                .then_some(d)
        } else {
            None
        }
    } else {
        None
    };
    let attempt = Uuid::now_v7();
    let outcome = match destination {
        Some(_) => {
            sqlx::query("UPDATE incident_tickets SET state='sending',attempt_id=$2,claimed_seq=$3,attempt_trigger=$4,
                attempt_count=CASE WHEN state='retry' THEN attempt_count+1 ELSE 1 END,
                first_attempt_at=CASE WHEN state='retry' THEN first_attempt_at ELSE clock_timestamp() END,
                next_comment_at=CASE WHEN state='ready' AND issue_number IS NOT NULL THEN clock_timestamp()+interval '1 hour' ELSE next_comment_at END,
                next_attempt_at=clock_timestamp()+interval '1 minute' WHERE incident_id=$1")
                .bind(row.incident_id).bind(attempt).bind(row.seq).bind(&row.trigger).execute(&mut *tx).await?;
            "claimed"
        }
        None => {
            sqlx::query("UPDATE incident_tickets SET state='ready',consumed_seq=greatest(consumed_seq,$2) WHERE incident_id=$1")
                .bind(row.incident_id).bind(row.seq).execute(&mut *tx).await?;
            if row.within_budget {
                "cancelled"
            } else {
                "exhausted"
            }
        }
    };
    sqlx::query("INSERT INTO ticket_audit(incident_id,attempt_id,trigger,operation,outcome,issue_number) VALUES ($1,$2,$3,$4,$5,$6)")
        .bind(row.incident_id).bind(if destination.is_none() && row.state=="retry" {row.attempt_id.unwrap_or(attempt)} else {attempt})
        .bind(row.trigger).bind(if row.issue_number.is_some() {"comment"} else {"create"})
        .bind(outcome).bind(row.issue_number).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(match destination {
        None => Work::Settled,
        Some(d) => Work::Post(Claim {
            attempt,
            number: row.issue_number,
            github: d.github.clone(),
            data: Projection {
                incident_id: row.incident_id,
                host: row.host,
                severity,
                opened_at: row.opened_at,
                last_seen_at: row.last_seen_at,
                source: row.source,
            },
        }),
    })
}

/// The conditional update and its audit insert are a single database operation.
async fn settle(
    conn: &mut sqlx::PgConnection,
    id: Uuid,
    attempt: Uuid,
    result: Outcome,
) -> anyhow::Result<()> {
    let (outcome, number, retry_after) = match result {
        Outcome::Sent(n) => ("sent", Some(n), 0),
        Outcome::Unknown => ("unknown", None, 0),
        Outcome::Retry(delay) => ("retry", None, delay.min(301)),
        Outcome::Rejected => ("rejected", None, 0),
    };
    sqlx::query("WITH pending AS (
        SELECT incident_id, CASE WHEN issue_number IS NULL THEN 'create' ELSE 'comment' END AS op,
           greatest(CASE WHEN attempt_count=1 THEN 5 ELSE 30 END,$5::int) * interval '1 second' AS delay,
           attempt_count,first_attempt_at FROM incident_tickets
        WHERE incident_id=$1 AND attempt_id=$2 AND state='sending' FOR UPDATE
    ), decision AS (
        SELECT *, CASE WHEN $3='retry' AND (attempt_count>=3 OR now()+delay>first_attempt_at+interval '5 minutes')
             THEN 'exhausted' ELSE $3 END AS result FROM pending
    ), updated AS (
        UPDATE incident_tickets t SET
          state=CASE WHEN d.result='unknown' AND d.op='create' THEN 'unknown' WHEN d.result='retry' THEN 'retry' ELSE 'ready' END,
          issue_number=coalesce($4,t.issue_number),
          consumed_seq=CASE WHEN d.result='retry' THEN consumed_seq ELSE greatest(consumed_seq,claimed_seq) END,
          next_attempt_at=CASE WHEN d.result='retry' THEN now()+d.delay END,
          next_comment_at=CASE WHEN d.op='comment' AND d.result IN ('sent','unknown') THEN now()+interval '1 hour' ELSE next_comment_at END
        FROM decision d WHERE t.incident_id=d.incident_id
        RETURNING t.incident_id,t.attempt_id,t.attempt_trigger,d.op,d.result,t.issue_number
    ) INSERT INTO ticket_audit(incident_id,attempt_id,trigger,operation,outcome,issue_number) SELECT * FROM updated")
        .bind(id).bind(attempt).bind(outcome).bind(number).bind(retry_after as i32).execute(conn).await?;
    Ok(())
}

pub async fn record(
    conn: &mut sqlx::PgConnection,
    id: Uuid,
    event: &ravn_core::Event,
    routes: &crate::notify::Notifier,
    template: Option<&str>,
) -> anyhow::Result<()> {
    let severity: String = sqlx::query_scalar("SELECT severity FROM incidents WHERE id=$1")
        .bind(id)
        .fetch_one(&mut *conn)
        .await?;
    let Some(dest) = routes.destination(
        &ravn_core::redact(&event.host),
        serde_json::from_value(severity.into())?,
    ) else {
        return Ok(());
    };
    let cursor:Option<(i64,i64)> = sqlx::query_as("INSERT INTO incident_tickets AS t (incident_id,sink,api_base,repo,episode,episode_at,due_at,eligible_seq)
        SELECT id,$2,$3,$4,ticket_episode,coalesce(ticket_reopened_at,opened_at),coalesce(ticket_reopened_at,opened_at)+make_interval(secs=>$5),1
        FROM incidents WHERE id=$1
        ON CONFLICT(incident_id) DO UPDATE SET
           eligible_seq=t.eligible_seq+1,episode=excluded.episode,episode_at=excluded.episode_at,
           consumed_seq=CASE WHEN excluded.episode<>t.episode THEN t.eligible_seq ELSE t.consumed_seq END,
           due_at=CASE WHEN excluded.episode<>t.episode OR t.eligible_seq=greatest(t.claimed_seq,t.consumed_seq) THEN excluded.due_at ELSE t.due_at END,
           trigger=CASE WHEN excluded.episode<>t.episode OR t.eligible_seq=greatest(t.claimed_seq,t.consumed_seq) THEN 'age' ELSE t.trigger END
        WHERE (t.sink,t.api_base,t.repo)=(excluded.sink,excluded.api_base,excluded.repo)
        RETURNING eligible_seq,episode").bind(id).bind(&dest.name).bind(dest.github.base.as_str())
        .bind(&dest.github.repo).bind(f64::from(dest.github.delay)).fetch_optional(&mut *conn).await?;
    if let Some((seq, episode)) = cursor {
        sqlx::query("INSERT INTO ticket_occurrences(incident_id,seq,episode,event_id,agent_id,source,template_id,namespace) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)")
            .bind(id).bind(seq).bind(episode).bind(event.id).bind(event.agent_id.0).bind(crate::db::enum_str(&event.source())).bind(template)
            .bind(crate::remediation::event_field(event,"payload.namespace")).execute(conn).await?;
    }
    Ok(())
}

pub async fn accelerate<'e>(
    db: impl sqlx::PgExecutor<'e>,
    event: Uuid,
    trigger: &str,
) -> anyhow::Result<()> {
    sqlx::query("UPDATE incident_tickets t SET due_at=least(t.due_at,now()),trigger=$2
        FROM ticket_occurrences o JOIN incident_events l ON l.incident_id=o.incident_id AND l.event_id=o.event_id
        JOIN incidents i ON i.id=o.incident_id
        WHERE o.event_id=$1 AND t.incident_id=o.incident_id AND o.episode=i.ticket_episode
          AND i.status IN ('open','acknowledged') AND o.seq>t.consumed_seq
          AND (t.state='ready' OR o.seq>t.claimed_seq)")
        .bind(event).bind(trigger).execute(db).await?;
    Ok(())
}

async fn sweep(pool: &sqlx::PgPool, routes: &crate::notify::Notifier) -> anyhow::Result<()> {
    for _ in 0..32 {
        let started = tokio::time::Instant::now();
        match claim(pool, |h, s| routes.destination(h, s)).await? {
            Work::Empty => break,
            Work::Settled => continue,
            Work::Post(work) => {
                // Leave time for the ten-second HTTP deadline inside the one-minute reservation.
                let result = if started.elapsed() >= Duration::from_secs(45) {
                    Outcome::Retry(0)
                } else {
                    work.github.send(&work.data, work.number).await
                };
                let mut conn = pool.acquire().await?;
                settle(&mut conn, work.data.incident_id, work.attempt, result).await?;
            }
        }
    }
    Ok(())
}

pub async fn run(pool: sqlx::PgPool, routes: std::sync::Arc<crate::notify::Notifier>) {
    loop {
        if sweep(&pool, &routes).await.is_err() {
            tracing::warn!("ticket database operation failed");
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        extract::OriginalUri,
        http::{HeaderMap, Method, StatusCode},
        response::{IntoResponse, Redirect},
        Json, Router,
    };
    use serde_json::{json, Value};
    use tokio::sync::mpsc;

    #[test]
    fn github_issue_store_embedded_migration() {
        assert!(
            sqlx::migrate!("./migrations")
                .iter()
                .any(|m| m.version == 21),
            "ticket migration 0021 missing from server"
        );
        assert!(crate::audit::TABLES.contains(&("ticket_audit", "changed_at")));
    }

    #[tokio::test]
    #[ignore = "requires live Postgres"]
    async fn github_issue_store_retention_and_audit() {
        let pool = crate::db::tests::own_schema().await;
        crate::db::migrate(&pool).await.unwrap();
        let incident: Uuid = sqlx::query_scalar("INSERT INTO incidents (id,key,host,title,severity,status,opened_at,last_seen_at,resolved_at) VALUES (gen_random_uuid(),'key','host','fault','error','resolved', now()-interval '40 days',now()-interval '40 days',now()-interval '40 days') RETURNING id").fetch_one(&pool).await.unwrap();
        sqlx::query("INSERT INTO incident_tickets(incident_id,sink,api_base,repo,episode_at,due_at,eligible_seq) VALUES ($1,'ops','http://localhost','a/b',now(),now(),1)").bind(incident).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO ticket_occurrences(incident_id,seq,episode,event_id,source,agent_id) VALUES ($1,1,1,gen_random_uuid(),'alert',gen_random_uuid())").bind(incident).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO ticket_audit(incident_id,attempt_id,trigger,operation,outcome) VALUES ($1,gen_random_uuid(),'age','create','claimed')").bind(incident).execute(&pool).await.unwrap();
        crate::db::maintain_event_partitions(&pool, 30, Utc::now())
            .await
            .unwrap();
        for table in ["incidents", "incident_tickets", "ticket_occurrences"] {
            let count: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(count, 0, "{table}");
        }
        let rows = crate::audit::export(&pool, "ticket_audit", None, None)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        let mut bytes = Vec::new();
        crate::audit::write_jsonl(&rows, &mut bytes).unwrap();
        assert!(crate::audit::verify(std::str::from_utf8(&bytes).unwrap(), None).is_ok());
    }

    #[tokio::test]
    #[ignore = "requires live Postgres"]
    async fn github_issue_store_comment_retry_keeps_watermark_and_slot() {
        let pool = crate::db::tests::own_schema().await;
        crate::db::migrate(&pool).await.unwrap();
        let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls = attempts.clone();
        let base = serve(Router::new().fallback(move |uri: OriginalUri| {
            assert!(uri.0.path().ends_with("/17/comments"));
            let n = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async move {
                let status = match n {
                    0 => StatusCode::TOO_MANY_REQUESTS,
                    1 => StatusCode::CREATED,
                    _ => StatusCode::BAD_GATEWAY,
                };
                (status, [("retry-after", "5")])
            }
        }))
        .await;
        let destination = Destination {
            name: "ops".into(),
            github: std::sync::Arc::new(sink(&base)),
        };
        let id: Uuid = sqlx::query_scalar("INSERT INTO incidents(id,key,host,title,severity,status,opened_at,last_seen_at) VALUES(gen_random_uuid(),'key','host','fault','warning','open',now(),now()) RETURNING id").fetch_one(&pool).await.unwrap();
        sqlx::query("INSERT INTO incident_tickets(incident_id,sink,api_base,repo,episode_at,due_at,eligible_seq,issue_number) VALUES ($1,'ops',$2,$3,now(),now(),1,17)")
            .bind(id).bind(destination.github.base.as_str()).bind(&destination.github.repo).execute(&pool).await.unwrap();
        for seq in 1..=2i64 {
            sqlx::query("INSERT INTO ticket_occurrences(incident_id,seq,episode,event_id,source,agent_id) VALUES($1,$2,1,gen_random_uuid(),'alert',gen_random_uuid())").bind(id).bind(seq).execute(&pool).await.unwrap();
        }
        let claim_next = || claim(&pool, |_, _| Some(&destination));
        let Work::Post(first) = claim_next().await.unwrap() else {
            panic!("first comment")
        };
        assert_eq!(first.number, Some(17));
        settle(
            &mut pool.acquire().await.unwrap(),
            id,
            first.attempt,
            first.github.send(&first.data, first.number).await,
        )
        .await
        .unwrap();
        let delay: bool = sqlx::query_scalar("SELECT next_attempt_at >= now()+interval '4 seconds' AND next_comment_at > now()+interval '59 minutes' FROM incident_tickets").fetch_one(&pool).await.unwrap();
        assert!(delay);
        sqlx::query("UPDATE incident_tickets SET eligible_seq=2,next_attempt_at=now()")
            .execute(&pool)
            .await
            .unwrap();
        let Work::Post(retry) = claim_next().await.unwrap() else {
            panic!("retry independent of slot")
        };
        assert_ne!(first.attempt, retry.attempt);
        settle(
            &mut pool.acquire().await.unwrap(),
            id,
            retry.attempt,
            retry.github.send(&retry.data, retry.number).await,
        )
        .await
        .unwrap();
        let cursors: (i64, i64, i32) =
            sqlx::query_as("SELECT consumed_seq,eligible_seq,attempt_count FROM incident_tickets")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(cursors, (1, 2, 2));
        assert!(matches!(claim_next().await.unwrap(), Work::Empty));
        sqlx::query("UPDATE incident_tickets SET next_comment_at=now()")
            .execute(&pool)
            .await
            .unwrap();
        let Work::Post(comment) = claim_next().await.unwrap() else {
            panic!("next comment")
        };
        let reply = comment.github.send(&comment.data, comment.number).await;
        assert_eq!(reply, Outcome::Unknown);
        settle(
            &mut pool.acquire().await.unwrap(),
            id,
            comment.attempt,
            reply,
        )
        .await
        .unwrap();
        sqlx::query("INSERT INTO ticket_occurrences(incident_id,seq,episode,event_id,source,agent_id) VALUES($1,3,1,gen_random_uuid(),'alert',gen_random_uuid())").bind(id).execute(&pool).await.unwrap();
        sqlx::query("UPDATE incident_tickets SET eligible_seq=3")
            .execute(&pool)
            .await
            .unwrap();
        assert!(matches!(claim_next().await.unwrap(), Work::Empty));
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 3);
        sqlx::query("UPDATE incident_tickets SET next_comment_at=now()")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE incidents SET last_seen_at=now()-interval '25 hours'")
            .execute(&pool)
            .await
            .unwrap();
        assert!(matches!(claim_next().await.unwrap(), Work::Settled));
        assert!(matches!(claim_next().await.unwrap(), Work::Empty));
    }

    fn notifier(
        base: &str,
        extra: &str,
    ) -> (
        std::sync::Arc<crate::notify::Notifier>,
        crate::notify::Delivery,
    ) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("credential"), " fixture-token\n").unwrap();
        let extra = extra.replace("{dir}", dir.path().to_str().unwrap());
        let config = dir.path().join("notify.toml");
        std::fs::write(&config, format!("[[sink]]\nname='ops'\nkind='github_issue'\napi_base='{base}'\nrepo='test-owner/duty_log.git'\nportal_url='https://portal.example'\ntoken_file='{}/credential'\nunresolved_after_secs=1\n[[route]]\nsink='ops'\nhost='web-*'\nkinds=['event']\n{extra}",dir.path().display())).unwrap();
        let (notify, delivery) =
            crate::notify::channel(crate::notify::load_file(&config).unwrap(), None);
        (std::sync::Arc::new(notify), delivery)
    }

    #[tokio::test]
    #[ignore = "requires live Postgres"]
    async fn github_issue_trigger_persisted_age() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let base = serve(Router::new().fallback(move |Json(body): Json<Value>| {
            let _ = tx.send(body);
            async { (StatusCode::CREATED, Json(json!({"number":17}))) }
        }))
        .await;
        let pool = crate::db::tests::own_schema().await;
        crate::db::migrate(&pool).await.unwrap();
        let mut state = crate::api::tests::test_state(pool.clone()).await;
        let (notifier, _delivery) = notifier(&base, "");
        state.notifier = Some(notifier.clone());
        state.rules.replace(crate::rules::Rules {
            templates: crate::remediation::tests::registry(),
            ..Default::default()
        });
        let mut msg = crate::ingest::tests::message(Uuid::now_v7(), "web-1");
        msg.event.occurred_at -= chrono::Duration::minutes(1);
        msg.event.title = "annotated-title-sentinel @team".into();
        if let ravn_core::Payload::FailedUnit(unit) = &mut msg.event.payload {
            unit.recent_log
                .push("raw-log-sentinel password=payload-sentinel".into());
        }
        persist(&state, &msg).await;
        sqlx::query("DELETE FROM events")
            .execute(&pool)
            .await
            .unwrap();
        sweep(&pool, &notifier).await.unwrap();
        let captured = rx.try_recv().unwrap().to_string();
        assert!(captured.contains("Service unit failed"));
        assert!(!captured.contains("sentinel") && !captured.contains("@team"));
    }

    #[test]
    fn github_issue_trigger_bypasses_ordinary_queue() {
        let (notifier, mut delivery) = notifier("http://127.0.0.1:1", "");
        let event = crate::ingest::tests::message(Uuid::now_v7(), "web-1").event;
        notifier.notify(
            crate::notify::Notification::event(&event),
            &crate::metrics::Metrics::new(),
        );
        assert!(
            delivery.rx.try_recv().is_err(),
            "ticket incorrectly entered ordinary queue"
        );
    }

    async fn live(base: &str) -> crate::state::AppState {
        let pool = crate::db::tests::own_schema().await;
        crate::db::migrate(&pool).await.unwrap();
        let mut state = crate::api::tests::test_state(pool).await;
        state.notifier = Some(notifier(base, "").0);
        state.rules.replace(crate::rules::Rules {
            templates: crate::remediation::tests::registry(),
            ..Default::default()
        });
        state
    }

    async fn persist(state: &crate::state::AppState, msg: &ravn_core::Message) {
        assert!(crate::ingest::persist_message(state, msg).await);
        // Prepare owns its permit before persist_message returns.
        drop(
            state
                .prepare_slots
                .acquire_many(crate::state::PREPARE_CONCURRENCY as u32)
                .await
                .unwrap(),
        );
    }

    async fn count_posts() -> (String, mpsc::UnboundedReceiver<String>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let base = serve(Router::new().fallback(move |uri: OriginalUri| {
            tx.send(uri.0.path().to_owned()).unwrap();
            async { (StatusCode::CREATED, Json(json!({"number":17}))) }
        }))
        .await;
        (base, rx)
    }

    #[tokio::test]
    #[ignore = "requires live Postgres"]
    async fn github_issue_trigger_reopen_labels_and_retained_projection() {
        let (base, mut posts) = count_posts().await;
        let state = live(&base).await;
        let routes = state.ticket_routes().unwrap();
        let pool = &state.pool;
        let mut msg = crate::ingest::tests::message(Uuid::now_v7(), "web-1");
        msg.event.severity = Severity::Warning;
        persist(&state, &msg).await;
        let id: Uuid = sqlx::query_scalar("SELECT incident_id FROM incident_tickets")
            .fetch_one(pool)
            .await
            .unwrap();
        crate::db::set_incident_status(pool, id, "resolved", "operator")
            .await
            .unwrap();
        sqlx::query("UPDATE incident_tickets SET due_at=now()")
            .execute(pool)
            .await
            .unwrap();
        sweep(pool, routes).await.unwrap();
        assert!(posts.try_recv().is_err());
        msg.event.id = Uuid::now_v7();
        msg.event.severity = Severity::Critical;
        persist(&state, &msg).await;
        persist(&state, &msg).await;
        let episode:(Uuid,i64,i64,bool) = sqlx::query_as("SELECT incident_id,episode,eligible_seq,due_at=episode_at+interval '1 second' FROM incident_tickets").fetch_one(pool).await.unwrap();
        assert_eq!(episode, (id, 2, 2, true));
        crate::db::set_incident_status(pool, id, "acknowledged", "operator")
            .await
            .unwrap();
        sqlx::query("INSERT INTO silences(id,kind,matchers,starts_at,ends_at,reason,created_by) VALUES(gen_random_uuid(),'silence','{\"labels\":{\"env\":\"maintenance\"}}',now(),now()+interval '1 hour','test','operator')").execute(pool).await.unwrap();
        sqlx::query("INSERT INTO agent_labels(agent_id,key,value) VALUES($1,'env','maintenance')")
            .bind(msg.event.agent_id.0)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM events WHERE id=$1")
            .bind(msg.event.id)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("UPDATE incident_tickets SET due_at=now()")
            .execute(pool)
            .await
            .unwrap();
        sweep(pool, routes).await.unwrap();
        assert!(posts.try_recv().is_err());
        sqlx::query("DELETE FROM agent_labels")
            .execute(pool)
            .await
            .unwrap();
        msg.event.id = Uuid::now_v7();
        persist(&state, &msg).await;
        sqlx::query("DELETE FROM events")
            .execute(pool)
            .await
            .unwrap();
        // The new occurrence restored the reopened episode's age deadline.
        sqlx::query("UPDATE incident_tickets SET due_at=now() WHERE incident_id=$1")
            .bind(id)
            .execute(pool)
            .await
            .unwrap();
        sweep(pool, routes).await.unwrap();
        assert!(posts.try_recv().unwrap().ends_with("/issues"));
        assert!(posts.try_recv().is_err());
    }

    #[tokio::test]
    #[ignore = "requires live Postgres"]
    async fn github_issue_trigger_results_and_template_miss() {
        use ravn_core::{ActionResult, ActionStatus};
        let (base, mut posts) = count_posts().await;
        let state = live(&base).await;
        let pool = &state.pool;
        for (i, status) in [
            ActionStatus::Succeeded,
            ActionStatus::Failed,
            ActionStatus::Frozen,
        ]
        .into_iter()
        .enumerate()
        {
            let msg = crate::ingest::tests::message(Uuid::now_v7(), &format!("web-{i}"));
            persist(&state, &msg).await;
            let event_id = msg.event.id;
            let mut proposal = crate::remediation::tests::fault();
            proposal.event_id = event_id;
            proposal.agent_id = msg.event.agent_id;
            proposal.host = msg.event.host.clone();
            let cmd = Uuid::now_v7();
            sqlx::query("INSERT INTO remediation_records(proposal_id,proposal_created_at,agent_id,host,template_id,risk_tier,event_id,proposal,decision_json) VALUES($1,$2,$3,$4,'test','safe',$5,$6,$7)")
                .bind(proposal.id).bind(proposal.created_at).bind(proposal.agent_id.0).bind(&proposal.host).bind(event_id).bind(sqlx::types::Json(&proposal)).bind(sqlx::types::Json(ravn_core::Decision::Pending)).execute(pool).await.unwrap();
            sqlx::query("INSERT INTO remediation_commands(command_id,proposal_id,proposal_created_at,agent_id,envelope,expires_at) VALUES($1,$2,$3,$4,'{}',now()+interval '5 minutes')")
                .bind(cmd).bind(proposal.id).bind(proposal.created_at).bind(proposal.agent_id.0).execute(pool).await.unwrap();
            sqlx::query("UPDATE incident_tickets SET due_at=now()+interval '10 minutes'")
                .execute(pool)
                .await
                .unwrap();
            let mut result = ActionResult {
                command_id: cmd,
                status,
                detail: Some("private-result".into()),
                observed_state: None,
                finished_at: Utc::now(),
            };
            let report = |agent, result: ActionResult| async move {
                crate::db::record_remediation_result(pool, agent, "test", &result, 60)
                    .await
                    .unwrap()
            };
            let trigger = || {
                sqlx::query_scalar::<_,String>("SELECT t.trigger FROM incident_tickets t JOIN ticket_occurrences o USING(incident_id) WHERE event_id=$1").bind(event_id).fetch_one(pool)
            };
            report(Uuid::now_v7(), result.clone()).await;
            assert_eq!(trigger().await.unwrap(), "age");
            report(proposal.agent_id.0, result.clone()).await;
            let expected = match result.status {
                ActionStatus::Failed => "failed",
                ActionStatus::Frozen => "frozen",
                _ => "age",
            };
            assert_eq!(trigger().await.unwrap(), expected);
            result.status = ActionStatus::Frozen;
            report(proposal.agent_id.0, result).await;
            assert_eq!(trigger().await.unwrap(), expected);
            sweep(pool, state.ticket_routes().unwrap()).await.unwrap();
            assert_eq!(posts.try_recv().is_ok(), expected != "age");
        }
        state.rules.replace(Default::default());
        let msg = crate::ingest::tests::message(Uuid::now_v7(), "web-miss");
        persist(&state, &msg).await;
        let immediate:bool=sqlx::query_scalar("SELECT trigger='miss' AND due_at<=now() FROM incident_tickets t JOIN ticket_occurrences o USING(incident_id) WHERE event_id=$1").bind(msg.event.id).fetch_one(pool).await.unwrap();
        assert!(immediate);
        sweep(pool, state.ticket_routes().unwrap()).await.unwrap();
        assert!(posts.try_recv().unwrap().ends_with("/issues"));
    }

    async fn replica(pool: &sqlx::PgPool) -> sqlx::PgPool {
        sqlx::PgPool::connect_with((*pool.connect_options()).clone())
            .await
            .unwrap()
    }

    #[tokio::test]
    #[ignore = "requires live Postgres"]
    async fn github_issue_recovery_races_replay_and_comment_slots() {
        let (base, mut posts) = count_posts().await;
        let state = live(&base).await;
        let pool = &state.pool;
        let other = replica(pool).await;
        let (restart, _) = notifier(&base, "");
        let mut msg = crate::ingest::tests::message(Uuid::now_v7(), "web-1");
        msg.event.occurred_at -= chrono::Duration::minutes(1);
        persist(&state, &msg).await;
        let (a, b, c, d) = tokio::join!(
            sweep(pool, state.ticket_routes().unwrap()),
            sweep(&other, &restart),
            accelerate(pool, msg.event.id, "miss"),
            accelerate(&other, msg.event.id, "failed")
        );
        a.unwrap();
        b.unwrap();
        c.unwrap();
        d.unwrap();
        assert_eq!(
            posts.try_recv().unwrap(),
            "/repos/test-owner/duty_log.git/issues"
        );
        persist(&state, &msg).await;
        sweep(&other, &restart).await.unwrap();
        assert!(posts.try_recv().is_err());
        for _ in 0..2 {
            msg.event.id = Uuid::now_v7();
            persist(&state, &msg).await;
            sweep(&other, &restart).await.unwrap();
        }
        assert!(posts.try_recv().unwrap().ends_with("/17/comments"));
        assert!(posts.try_recv().is_err());
        sqlx::query("UPDATE incident_tickets SET next_comment_at=now()")
            .execute(pool)
            .await
            .unwrap();
        let restarted = replica(pool).await;
        sweep(&restarted, &notifier(&base, "").0).await.unwrap();
        assert!(posts.try_recv().unwrap().ends_with("/17/comments"));
        sweep(&other, &restart).await.unwrap();
        assert!(posts.try_recv().is_err());
        msg.event.id = Uuid::now_v7();
        if let ravn_core::Payload::FailedUnit(u) = &mut msg.event.payload {
            u.unit = "distinct.service".into();
        }
        persist(&state, &msg).await;
        sweep(pool, &restart).await.unwrap();
        assert!(posts.try_recv().unwrap().ends_with("/issues"));
        assert!(posts.try_recv().is_err());
    }

    #[tokio::test]
    #[ignore = "requires live Postgres"]
    async fn github_issue_recovery_unknown_create_and_verified_attachment() {
        for lost_response in [true, false] {
            let (tx, mut posts) = mpsc::unbounded_channel();
            let base = serve(Router::new().fallback(move |uri: OriginalUri| {
                let path = uri.0.path().to_owned();
                tx.send(path.clone()).unwrap();
                async move {
                    if lost_response && path.ends_with("/issues") {
                        let chunks = futures_util::stream::once(async {
                            Err::<axum::body::Bytes, _>(std::io::Error::other(
                                "mock closed after accepting",
                            ))
                        });
                        return (StatusCode::CREATED, axum::body::Body::from_stream(chunks))
                            .into_response();
                    }
                    (StatusCode::CREATED, Json(json!({"number":42}))).into_response()
                }
            }))
            .await;
            let state = live(&base).await;
            let pool = &state.pool;
            let routes = state.ticket_routes().unwrap();
            let mut msg = crate::ingest::tests::message(Uuid::now_v7(), "web-a");
            msg.event.occurred_at -= chrono::Duration::minutes(2);
            persist(&state, &msg).await;
            if lost_response {
                sweep(pool, routes).await.unwrap();
            } else {
                let Work::Post(work) = claim(pool, |h, s| routes.destination(h, s)).await.unwrap()
                else {
                    panic!("missing create")
                };
                assert_eq!(
                    work.github.send(&work.data, work.number).await,
                    Outcome::Sent(42)
                );
                // Simulate process death after GitHub commits but before local finalization.
                sweep(pool, routes).await.unwrap();
                sqlx::query(
                    "UPDATE incident_tickets SET next_attempt_at=now() WHERE state='sending'",
                )
                .execute(pool)
                .await
                .unwrap();
            }
            let other = replica(pool).await;
            let restart = notifier(&base, "").0;
            sweep(&other, &restart).await.unwrap();
            let (id,attempt):(Uuid,Uuid)=sqlx::query_as("SELECT incident_id,attempt_id FROM incident_tickets WHERE state='unknown' AND issue_number IS NULL").fetch_one(pool).await.unwrap();
            msg.event.id = Uuid::now_v7();
            persist(&state, &msg).await;
            sweep(&other, &restart).await.unwrap();
            assert!(posts.try_recv().unwrap().ends_with("/issues"));
            assert!(posts.try_recv().is_err());
            for (attempt, expected) in [(Uuid::now_v7(), false), (attempt, true), (attempt, false)]
            {
                let attached: bool = sqlx::query_scalar("SELECT ravn_attach_ticket($1,$2,42)")
                    .bind(id)
                    .bind(attempt)
                    .fetch_one(pool)
                    .await
                    .unwrap();
                assert_eq!(attached, expected);
            }
            sweep(&other, &restart).await.unwrap();
            assert!(posts.try_recv().unwrap().ends_with("/42/comments"));
            assert!(posts.try_recv().is_err());
            let rows = crate::audit::export(&other, "ticket_audit", None, None)
                .await
                .unwrap();
            let records: Vec<Value> = rows
                .iter()
                .map(|r| serde_json::from_str(&r.row).unwrap())
                .collect();
            assert_eq!(
                records
                    .iter()
                    .map(|r| r["outcome"].as_str().unwrap())
                    .collect::<Vec<_>>(),
                ["claimed", "unknown", "attached", "claimed", "sent"]
            );
            for r in &records[..3] {
                assert_eq!(r["attempt_id"], attempt.to_string());
            }
            assert_eq!(records[2]["issue_number"], 42);
            let mut bytes = Vec::new();
            crate::audit::write_jsonl(&rows, &mut bytes).unwrap();
            let text = std::str::from_utf8(&bytes).unwrap();
            assert!(crate::audit::verify(text, None).is_ok());
            for marker in ["fixture-token", "credential", "mock closed", "web-a"] {
                assert!(!text.contains(marker));
            }
        }
    }

    #[tokio::test]
    #[ignore = "requires live Postgres"]
    async fn github_issue_recovery_retry_budget() {
        for (status, after, expected, ending) in [
            (429, 5, 3, "exhausted"),
            (429, 600, 1, "exhausted"),
            (401, 0, 1, "rejected"),
            (500, 0, 1, "unknown"),
        ] {
            let (tx, mut rx) = mpsc::unbounded_channel();
            let base = serve(Router::new().fallback(move || {
                tx.send(()).unwrap();
                async move {
                    (
                        StatusCode::from_u16(status).unwrap(),
                        [("retry-after", after.to_string())],
                        "private-response-body",
                    )
                }
            }))
            .await;
            let state = live(&base).await;
            let pool = &state.pool;
            let mut msg = crate::ingest::tests::message(Uuid::now_v7(), "web-retry");
            msg.event.occurred_at -= chrono::Duration::minutes(1);
            persist(&state, &msg).await;
            for attempt in 1..=expected {
                sweep(pool, state.ticket_routes().unwrap()).await.unwrap();
                rx.try_recv().unwrap();
                if attempt < expected {
                    let wait:i64=sqlx::query_scalar("SELECT round(extract(epoch FROM next_attempt_at-changed_at))::bigint FROM incident_tickets JOIN ticket_audit USING(incident_id) WHERE outcome='retry' ORDER BY id DESC LIMIT 1").fetch_one(pool).await.unwrap();
                    assert_eq!(wait, if attempt == 1 { 5 } else { 30 });
                    sqlx::query("UPDATE incident_tickets SET next_attempt_at=now()")
                        .execute(pool)
                        .await
                        .unwrap();
                }
            }
            sweep(pool, state.ticket_routes().unwrap()).await.unwrap();
            assert!(rx.try_recv().is_err());
            let last: String =
                sqlx::query_scalar("SELECT outcome FROM ticket_audit ORDER BY id DESC LIMIT 1")
                    .fetch_one(pool)
                    .await
                    .unwrap();
            assert_eq!(last, ending);
        }
    }

    #[tokio::test]
    async fn github_issue_transport_timeout_and_response_limit() {
        let base = serve(Router::new().fallback(|| async {
            tokio::time::sleep(Duration::from_secs(20)).await;
            StatusCode::CREATED
        }))
        .await;
        let started = tokio::time::Instant::now();
        assert_eq!(
            sink(&base).send(&projection(), None).await,
            Outcome::Unknown
        );
        assert!(started.elapsed() < Duration::from_secs(18));
        let base = serve(Router::new().fallback(|| async {
            (
                StatusCode::CREATED,
                Json(json!({"number":1,"large":"x".repeat(65536)})),
            )
        }))
        .await;
        assert_eq!(
            sink(&base).send(&projection(), None).await,
            Outcome::Unknown
        );
    }

    #[tokio::test]
    async fn github_issue_routes_precedence_and_ordinary_delivery() {
        let (webhook, mut received) = crate::notify::tests::capture(StatusCode::OK).await;
        let (first, mut first_posts) = count_posts().await;
        let (second, mut second_posts) = count_posts().await;
        let extra=format!("[[sink]]\nname='alternate'\nkind='github_issue'\nrepo='alt/repo'\napi_base='{second}'\nportal_url='https://portal.example'\ntoken_file='{{dir}}/credential'\n[[route]]\nsink='alternate'\nhost='web-*'\nmin_severity='error'\n[[route]]\nsink='ops'\nhost='web-*'\n[[sink]]\nname='ordinary'\nkind='webhook'\nurl='{webhook}'\n[[route]]\nsink='ordinary'");
        let (routes, delivery) = notifier(&first, &extra);
        assert!(routes.destination("db-1", Severity::Error).is_none());
        let dest = routes.destination("web-a", Severity::Error).unwrap();
        assert_eq!(dest.name, "ops");
        assert_eq!(
            dest.github.send(&projection(), None).await,
            Outcome::Sent(17)
        );
        let metrics = std::sync::Arc::new(crate::metrics::Metrics::new());
        let msg = crate::ingest::tests::message(Uuid::now_v7(), "web-a");
        routes.notify(crate::notify::Notification::event(&msg.event), &metrics);
        drop(routes);
        crate::notify::run(
            std::sync::Arc::new(tokio::sync::Mutex::new(delivery)),
            metrics,
        )
        .await;
        assert!(received.try_recv().is_ok());
        assert!(
            first_posts.try_recv().unwrap().ends_with("/issues") && first_posts.try_recv().is_err()
        );
        assert!(second_posts.try_recv().is_err());
    }

    #[tokio::test]
    #[ignore = "requires live Postgres"]
    async fn github_issue_trigger_alert_resolution_and_route_change() {
        let (base, mut posts) = count_posts().await;
        let (other, mut other_posts) = count_posts().await;
        let mut state = live(&base).await;
        let alerts = |host: &str, status: &str| {
            vec![serde_json::from_value(json!({
                "labels":{"host":host,"severity":"critical","alertname":"DiskFull"},
                "annotations":{"summary":"private-alert @team"},"fingerprint":host,"status":status
            }))
            .unwrap()]
        };
        let enabled = state.notifier.take().unwrap();
        crate::alert::ingest_alerts(&state, "webhook", alerts("web-off", "firing"))
            .await
            .unwrap();
        state.notifier = Some(enabled);
        for host in ["web-auto", "web-changed", "web-muted", "no-route"] {
            if host == "web-muted" {
                sqlx::query("INSERT INTO silences(id,kind,matchers,starts_at,ends_at,reason,created_by) VALUES(gen_random_uuid(),'silence','{\"host\":\"web-muted\"}',now(),now()+interval '1 hour','test','operator')").execute(&state.pool).await.unwrap();
            }
            crate::alert::ingest_alerts(&state, "webhook", alerts(host, "firing"))
                .await
                .unwrap();
        }
        crate::alert::ingest_alerts(&state, "webhook", alerts("web-auto", "resolved"))
            .await
            .unwrap();
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM incident_tickets")
            .fetch_one(&state.pool)
            .await
            .unwrap();
        assert_eq!(count, 2);
        sqlx::query("UPDATE incident_tickets SET due_at=now()")
            .execute(&state.pool)
            .await
            .unwrap();
        sweep(&state.pool, &notifier(&other, "").0).await.unwrap();
        assert!(posts.try_recv().is_err() && other_posts.try_recv().is_err());
        crate::alert::ingest_alerts(&state, "webhook", alerts("web-control", "firing"))
            .await
            .unwrap();
        sqlx::query("UPDATE incident_tickets SET due_at=now()")
            .execute(&state.pool)
            .await
            .unwrap();
        sweep(&state.pool, state.ticket_routes().unwrap())
            .await
            .unwrap();
        assert!(posts.try_recv().unwrap().ends_with("/issues") && posts.try_recv().is_err());
    }

    #[tokio::test]
    #[ignore = "requires live Postgres"]
    async fn github_issue_trigger_agent_silence_recovery() {
        let (base, mut posts) = count_posts().await;
        let state = live(&base).await;
        let heartbeat = crate::ingest::tests::heartbeat(Uuid::now_v7(), "web-silent");
        let window = Duration::from_secs(60);
        crate::db::record_heartbeat(&state.pool, &heartbeat)
            .await
            .unwrap();
        sqlx::query("UPDATE agents SET last_seen=now()-interval '10 minutes'")
            .execute(&state.pool)
            .await
            .unwrap();
        assert_eq!(
            crate::ingest::sweep_silence(&state, window, true)
                .await
                .unwrap(),
            1
        );
        crate::db::record_heartbeat(&state.pool, &heartbeat)
            .await
            .unwrap();
        assert_eq!(
            crate::ingest::sweep_silence(&state, window, false)
                .await
                .unwrap(),
            1
        );
        let result:(i64,String)=sqlx::query_as("SELECT eligible_seq,status FROM incident_tickets t JOIN incidents i ON i.id=t.incident_id").fetch_one(&state.pool).await.unwrap();
        assert_eq!(result, (1, "resolved".into()));
        sqlx::query("UPDATE incident_tickets SET due_at=now()")
            .execute(&state.pool)
            .await
            .unwrap();
        sweep(&state.pool, state.ticket_routes().unwrap())
            .await
            .unwrap();
        assert!(posts.try_recv().is_err());
    }

    async fn serve(app: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }

    fn sink(base: &str) -> Github {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("private-credential-path");
        std::fs::write(&file, " fixture-token\n").unwrap();
        Github::new(
            "test-owner/duty_log.git".into(),
            file,
            base,
            "https://portal.example",
            900,
        )
        .unwrap()
    }

    fn projection() -> Projection {
        Projection {
            incident_id: uuid::Uuid::nil(),
            host: "@team\n<img src=evil> https://bad".to_owned(),
            severity: ravn_core::Severity::Error,
            source: "alert".to_owned(),
            opened_at: "2026-01-01T00:00:00Z".parse().unwrap(),
            last_seen_at: "2026-01-01T12:00:00Z".parse().unwrap(),
        }
    }

    #[test]
    fn github_issue_transport_validates_destination() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sensitive-filename");
        std::fs::write(&path, "token").unwrap();
        let load = |repo: &str, base: &str| {
            Github::new(repo.into(), path.clone(), base, "https://portal.example", 1)
        };
        for repo in [
            "/b", "a/", "a/b/c", "a/.", "a/..", "-a/b", "a-/b", "a_b/c", "a/b%2fc", "u/r?q", "a/é",
        ] {
            assert!(load(repo, "https://example.org").is_err(), "{repo}");
        }
        for base in [
            "http://example.org",
            "https://u:p@example.org",
            "https://@example.org",
            "https://example.org/a/../b",
            "https://example.org/%2e%2e",
            "https://example.org/a%2fb",
            "https://example.org/a%5Cb",
            "https://example.org/a\\b",
            "https://example.org/?x",
            "https://example.org/#x",
        ] {
            assert!(load("a/b", base).is_err(), "{base}");
        }
        assert!(load("a-b/x_y.z", "https://ghes.example/api/v3").is_ok());
        for invalid in ["", "first second", "token\nHeader: leaked-value"] {
            std::fs::write(&path, invalid).unwrap();
            let err = load("a/b", "https://ghes.example").err().unwrap();
            let diagnostic = format!("{err:#}");
            assert!(
                !diagnostic.contains("sensitive-filename") && !diagnostic.contains("leaked-value")
            );
        }
    }

    #[tokio::test]
    async fn github_issue_transport_exact_requests() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let base = serve(Router::new().fallback(
            move |method: Method, uri: OriginalUri, headers: HeaderMap, Json(body): Json<Value>| {
                let _ = tx.send((method, uri.0.path().to_string(), headers, body));
                async {
                    (
                        StatusCode::CREATED,
                        Json(json!({"number": 17, "comments_url": "http://outside.invalid"})),
                    )
                }
            },
        ))
        .await;
        let github = sink(&format!("{base}/api/v3/"));
        let body = "Alert firing\n\nSeverity: error\nHost/cluster: `unknown`\nOpened: 2026-01-01T00:00:00Z\nLast occurrence: 2026-01-01T12:00:00Z\n\n<https://portal.example/incidents>";
        for number in [None, Some(17)] {
            let reply = github.send(&projection(), number).await;
            assert_eq!(reply, Outcome::Sent(17));
            let (method, path, headers, actual) = rx.try_recv().unwrap();
            assert_eq!(method, Method::POST);
            let suffix = if number.is_some() { "/17/comments" } else { "" };
            assert_eq!(
                path,
                format!("/api/v3/repos/test-owner/duty_log.git/issues{suffix}")
            );
            assert_eq!(headers["authorization"], "Bearer fixture-token");
            assert_eq!(headers["accept"], "application/vnd.github+json");
            assert_eq!(headers["user-agent"], "ravn-server");
            let expected = if number.is_some() {
                json!({"body":body})
            } else {
                json!({"title":format!("Ravn incident {}", uuid::Uuid::nil()),"body": body})
            };
            assert_eq!(actual, expected);
        }
    }

    #[tokio::test]
    async fn github_issue_transport_classifies_responses() {
        let log = tempfile::NamedTempFile::new().unwrap();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(log.reopen().unwrap())
                .finish(),
        );
        for (status, body, delay, expected) in [
            (403, "response-body-marker", None, Outcome::Rejected),
            (401, "response-body-marker", None, Outcome::Rejected),
            (422, "response-body-marker", None, Outcome::Rejected),
            (503, "response-body-marker", None, Outcome::Unknown),
            (201, "{\"number\":0}", None, Outcome::Unknown),
            (201, "{\"number\":-7}", None, Outcome::Unknown),
            (201, "{\"url\":\"external\"}", None, Outcome::Unknown),
            (429, "response-body-marker", Some("5"), Outcome::Retry(5)),
            (
                403,
                "response-body-marker",
                Some("301"),
                Outcome::Retry(301),
            ),
        ] {
            let base = serve(Router::new().fallback(move || async move {
                let mut response = (StatusCode::from_u16(status).unwrap(), body).into_response();
                if let Some(delay) = delay {
                    response
                        .headers_mut()
                        .insert("retry-after", delay.parse().unwrap());
                }
                response
            }))
            .await;
            assert_eq!(sink(&base).send(&projection(), None).await, expected);
        }
        let logged = std::fs::read_to_string(log.path()).unwrap();
        assert!(logged.contains("ticket POST response") && logged.contains("401"));
        for private in [
            "response-body-marker",
            "fixture-token",
            "private-credential-path",
        ] {
            assert!(!logged.contains(private));
        }
    }

    #[tokio::test]
    async fn github_issue_transport_no_redirect() {
        let (target, mut rx) = crate::notify::tests::capture(StatusCode::OK).await;
        let origin = serve(Router::new().fallback(move || {
            let response = Redirect::temporary(&target).into_response();
            async move { response }
        }))
        .await;
        assert_eq!(
            sink(&origin).send(&projection(), None).await,
            Outcome::Rejected
        );
        assert!(rx.try_recv().is_err());
    }
}
