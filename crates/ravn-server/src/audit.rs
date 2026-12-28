//! Tamper-evident audit history (#255). The `audit_chain` migration
//! hash-chains the append-only audit tables in the database; this module
//! exports a table as JSONL or CSV and verifies an export offline
//! (`ravn-server audit export|verify`).

use std::collections::BTreeMap;
use std::io::Write;

use anyhow::Context;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;

/// The chained tables and their time column: the only names put into SQL text.
pub const TABLES: [(&str, &str); 4] = [
    ("remediation_transitions", "at"),
    ("control_state_audit", "changed_at"),
    ("silence_audit", "changed_at"),
    ("ticket_audit", "changed_at"),
];
/// The most rows one export returns; a larger range is refused, never cut off.
pub const MAX_EXPORT_ROWS: i64 = 100_000;
const CSV_HEADER: &str = "prev_hash,hash,row";
const USAGE: &str = "usage: ravn-server audit export --table <name> [--from <RFC 3339>] [--to <RFC 3339>] [--format jsonl|csv]
       ravn-server audit verify <file> [--expect <hash>]";

/// Entry point for `ravn-server audit ...`. Export needs only `DATABASE_URL`:
/// no migration and no server config. Verify needs neither; it exits 1 on a FAIL.
pub async fn main(args: Vec<String>) -> anyhow::Result<()> {
    let mut rest = args.iter().map(String::as_str);
    let command = rest.next();
    let allowed: &[&str] = match command {
        Some("export") => &["--table", "--from", "--to", "--format"],
        Some("verify") => &["--expect"],
        _ => anyhow::bail!("{USAGE}"),
    };
    let (mut positional, mut flags) = (Vec::new(), BTreeMap::new());
    while let Some(arg) = rest.next() {
        match arg {
            a if allowed.contains(&a) => {
                flags.insert(a, rest.next().context(USAGE)?);
            }
            a if a.starts_with('-') => anyhow::bail!("unknown flag {a}\n{USAGE}"),
            a => positional.push(a),
        }
    }
    match (command, &positional[..]) {
        (Some("export"), []) => {
            let table = flags.get("--table").context(USAGE)?;
            let time = |flag| {
                flags
                    .get(flag)
                    .map(|v| {
                        DateTime::parse_from_rfc3339(v)
                            .map(|t| t.with_timezone(&Utc))
                            .with_context(|| format!("{flag} {v} is not RFC 3339"))
                    })
                    .transpose()
            };
            let (from, to) = (time("--from")?, time("--to")?);
            let csv = match flags.get("--format").copied().unwrap_or("jsonl") {
                "jsonl" => false,
                "csv" => true,
                f => anyhow::bail!("unknown format {f}\n{USAGE}"),
            };
            let url = std::env::var("DATABASE_URL").context("DATABASE_URL must be set")?;
            let pool = crate::db::connect(&url).await?;
            let rows = export(&pool, table, from, to).await?;
            let mut out = std::io::stdout().lock();
            if csv {
                write_csv(&rows, &mut out)?;
            } else {
                write_jsonl(&rows, &mut out)?;
            }
            out.flush()?;
        }
        (Some("verify"), [file]) => {
            let input = std::fs::read_to_string(file).with_context(|| format!("reading {file}"))?;
            match verify(&input, flags.get("--expect").copied()) {
                Ok(line) => println!("{line}"),
                Err(line) => {
                    eprintln!("{line}");
                    std::process::exit(1);
                }
            }
        }
        _ => anyhow::bail!("{USAGE}"),
    }
    Ok(())
}

/// One exported row: both hashes as lowercase hex and the canonical text that was hashed.
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct ExportRow {
    pub prev_hash: String,
    pub hash: String,
    pub row: String,
}

#[derive(Debug)]
pub enum ExportError {
    UnknownTable,
    TooMany,
    Db(anyhow::Error),
}

impl std::fmt::Display for ExportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownTable => write!(
                f,
                "unknown table; one of: {}",
                TABLES.map(|(t, _)| t).join(", ")
            ),
            Self::TooMany => write!(
                f,
                "more than {MAX_EXPORT_ROWS} rows; narrow the range with from and to"
            ),
            Self::Db(error) => write!(f, "{error:#}"),
        }
    }
}

impl std::error::Error for ExportError {}

/// The contiguous piece of `table`'s chain from the first to the last row whose
/// time is in `[from, to)`, in id order.
pub async fn export(
    pool: &PgPool,
    table: &str,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
) -> Result<Vec<ExportRow>, ExportError> {
    export_capped(pool, table, from, to, MAX_EXPORT_ROWS).await
}

async fn export_capped(
    pool: &PgPool,
    table: &str,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    cap: i64,
) -> Result<Vec<ExportRow>, ExportError> {
    let (table, column) = TABLES
        .iter()
        .find(|(t, _)| *t == table)
        .ok_or(ExportError::UnknownTable)?;
    let range = format!(
        "($1::timestamptz IS NULL OR {column} >= $1) AND ($2::timestamptz IS NULL OR {column} < $2)"
    );
    let rows: Vec<ExportRow> = sqlx::query_as(&format!(
        r#"SELECT encode(prev_hash, 'hex') AS prev_hash, encode(row_hash, 'hex') AS hash,
                  ravn_audit_canonical(t) AS "row"
             FROM {table} t
            WHERE id BETWEEN (SELECT min(id) FROM {table} WHERE {range})
                         AND (SELECT max(id) FROM {table} WHERE {range})
            ORDER BY id LIMIT $3"#
    ))
    .bind(from)
    .bind(to)
    .bind(cap + 1)
    .fetch_all(pool)
    .await
    .map_err(|e| ExportError::Db(anyhow::Error::new(e).context("exporting audit rows")))?;
    if rows.len() as i64 > cap {
        return Err(ExportError::TooMany);
    }
    Ok(rows)
}

/// One `{"prev_hash":…,"hash":…,"row":…}` object per line.
pub fn write_jsonl(rows: &[ExportRow], out: &mut impl Write) -> std::io::Result<()> {
    for row in rows {
        serde_json::to_writer(&mut *out, row)?;
        out.write_all(b"\n")?;
    }
    Ok(())
}

/// A `prev_hash,hash,row` header, then one line per row with `row` always quoted.
pub fn write_csv(rows: &[ExportRow], out: &mut impl Write) -> std::io::Result<()> {
    writeln!(out, "{CSV_HEADER}")?;
    for r in rows {
        writeln!(
            out,
            "{},{},\"{}\"",
            r.prev_hash,
            r.hash,
            r.row.replace('"', "\"\"")
        )?;
    }
    Ok(())
}

/// Check an export offline: the `ok: …` summary, or the first `FAIL: …`.
/// No database and no config: auditors run it on their own machine.
pub fn verify(input: &str, expect: Option<&str>) -> Result<String, String> {
    let mut lines = input.lines().zip(1..).peekable();
    let csv = lines.peek().is_some_and(|(line, _)| *line == CSV_HEADER);
    if csv {
        lines.next();
    }
    let mut seen: Option<(String, i64, i64, String, String)> = None; // table, first id, last id, first prev_hash, last hash
    let mut found = false;
    let mut n = 0;
    for (line, k) in lines {
        let record = if csv {
            csv_record(line)
        } else {
            serde_json::from_str::<ExportRow>(line).map_err(|e| format!("not a record: {e}"))
        };
        let row = record.as_ref().ok().and_then(|r| {
            serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&r.row).ok()
        });
        let id = row
            .as_ref()
            .and_then(|r| r.get("id"))
            .and_then(|v| v.as_i64());
        let fail = |reason: String| {
            let id = id.map_or("?".to_string(), |id| id.to_string());
            Err(format!("FAIL: line {k} (id {id}): {reason}"))
        };
        let record = match record {
            Ok(record) => record,
            Err(reason) => return fail(reason),
        };
        let (Some(row), Some(id)) = (row, id) else {
            return fail("row is not a JSON object with a numeric id".into());
        };
        let Some(table) = row.get("table").and_then(|t| t.as_str()) else {
            return fail("row has no table".into());
        };
        let Some(prev) = hex_decode(&record.prev_hash) else {
            return fail("prev_hash is not 64 lowercase hex characters".into());
        };
        if hex_decode(&record.hash).is_none() {
            return fail("hash is not 64 lowercase hex characters".into());
        }
        let mut digest = Sha256::new();
        digest.update(prev);
        digest.update(record.row.as_bytes());
        if format!("{:x}", digest.finalize()) != record.hash {
            return fail("hash does not match prev_hash and row".into());
        }
        if let Some((first_table, _, last_id, _, last_hash)) = &seen {
            if record.prev_hash != *last_hash {
                return fail("prev_hash is not the hash of the line before".into());
            }
            if table != first_table {
                return fail(format!("table {table} after {first_table}"));
            }
            if id <= *last_id {
                return fail(format!("id {id} does not follow {last_id}"));
            }
        }
        found |= expect == Some(record.hash.as_str());
        n += 1;
        let first = seen.take();
        seen = Some(match first {
            Some((t, first_id, _, first_prev, _)) => (t, first_id, id, first_prev, record.hash),
            None => (table.to_string(), id, id, record.prev_hash, record.hash),
        });
    }
    let Some((table, first_id, last_id, first_prev, head)) = seen else {
        return Err("FAIL: no records".into());
    };
    if let Some(expect) = expect.filter(|_| !found) {
        return Err(format!("FAIL: no record has the expected hash {expect}"));
    }
    Ok(format!(
        "ok: {n} rows of {table}, ids {first_id}..{last_id}, after {first_prev}, head {head}"
    ))
}

/// `prev_hash,hash,"row"`, with `"` inside the row doubled.
fn csv_record(line: &str) -> Result<ExportRow, String> {
    let mut fields = line.splitn(3, ',');
    let (Some(prev_hash), Some(hash), Some(quoted)) = (fields.next(), fields.next(), fields.next())
    else {
        return Err("not three fields".into());
    };
    let inner = quoted
        .strip_prefix('"')
        .and_then(|q| q.strip_suffix('"'))
        .ok_or("row is not quoted")?;
    if inner.replace("\"\"", "").contains('"') {
        return Err("a lone quote inside row".into());
    }
    Ok(ExportRow {
        prev_hash: prev_hash.into(),
        hash: hash.into(),
        row: inner.replace("\"\"", "\""),
    })
}

/// 32 bytes from exactly 64 lowercase hex characters.
fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scratch database migrated up to, but excluding, the supplied version.
    async fn before_chain_db(version: i64) -> (PgPool, PgPool, String) {
        let url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set for this test");
        let admin = crate::db::connect(&url).await.expect("connect");
        let name = format!("ravn_audit_{}", uuid::Uuid::now_v7().simple());
        sqlx::query(&format!("CREATE DATABASE {name}"))
            .execute(&admin)
            .await
            .expect("create scratch database");
        let opts: sqlx::postgres::PgConnectOptions = url.parse().expect("parse DATABASE_URL");
        let pool = PgPool::connect_with(opts.database(&name))
            .await
            .expect("connect scratch");
        let mut before = sqlx::migrate!("./migrations");
        before.migrations = before
            .migrations
            .iter()
            .take_while(|m| m.version < version)
            .cloned()
            .collect::<Vec<_>>()
            .into();
        before.run(&pool).await.expect("migrate scratch database");
        (admin, pool, name)
    }

    /// Rows whose hash or link to the row before is wrong.
    async fn broken(pool: &PgPool, table: &'static str) -> i64 {
        sqlx::query_scalar(&format!(
            "SELECT count(*) FROM (
                 SELECT prev_hash, row_hash,
                        sha256(prev_hash || convert_to(ravn_audit_canonical(t), 'UTF8')) AS want,
                        lag(row_hash) OVER (ORDER BY id) AS before,
                        row_number() OVER (ORDER BY id) AS n
                   FROM {table} t) x
              WHERE row_hash IS DISTINCT FROM want
                 OR (n > 1 AND prev_hash IS DISTINCT FROM before)
                 OR (n = 1 AND prev_hash IS DISTINCT FROM decode(repeat('00', 32), 'hex'))"
        ))
        .fetch_one(pool)
        .await
        .expect("broken links")
    }

    async fn exec(pool: &PgPool, sql: &str) {
        sqlx::query(sql).execute(pool).await.expect(sql);
    }

    const TRANSITION: &str = "INSERT INTO remediation_transitions
         (proposal_id, proposal_created_at, kind, actor, detail)
         VALUES (gen_random_uuid(), now(), 'proposed', 'test', '{\"n\": 1}')";

    const SILENCE: &str = "INSERT INTO silence_audit (actor, silence_id, new)
         VALUES ('test', gen_random_uuid(), '{}')";

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn silence_chain_backfill() {
        let (admin, pool, name) = before_chain_db(20).await;
        let silence_id = uuid::Uuid::now_v7();
        sqlx::query(
            "INSERT INTO silence_audit (changed_at, actor, silence_id, old, new) VALUES
             ('2026-01-03 UTC', 'create', $1, NULL, '{\"reason\":\"patch\"}'),
             ('2026-01-01 UTC', 'edit', $1, '{\"reason\":\"patch\"}', '{\"reason\":\"reboot\"}'),
             ('2026-01-02 UTC', 'delete', $1, '{\"reason\":\"reboot\"}', NULL)",
        )
        .bind(silence_id)
        .execute(&pool)
        .await
        .unwrap();
        let originals: Vec<serde_json::Value> =
            sqlx::query_scalar("SELECT to_jsonb(t) FROM silence_audit t ORDER BY id")
                .fetch_all(&pool)
                .await
                .unwrap();

        let mut writer = pool.acquire().await.unwrap();
        crate::db::migrate(&pool).await.expect("migrate");
        sqlx::query(SILENCE).execute(&mut *writer).await.unwrap();
        drop(writer);

        let backfilled: Vec<(serde_json::Value, serde_json::Value)> = sqlx::query_as(
            "SELECT to_jsonb(t) - 'prev_hash' - 'row_hash', ravn_audit_canonical(t)::jsonb
               FROM silence_audit t ORDER BY id LIMIT 3",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(backfilled.len(), 3);
        for ((fields, canonical), mut original) in backfilled.into_iter().zip(originals) {
            assert_eq!(fields, original);
            original["table"] = "silence_audit".into();
            assert_eq!(canonical, original);
        }
        assert_eq!(broken(&pool, "silence_audit").await, 0);

        let mut writers = tokio::task::JoinSet::new();
        for _ in 0..4 {
            let mut conn = pool.acquire().await.unwrap();
            writers.spawn(async move {
                for _ in 0..10 {
                    sqlx::query(SILENCE).execute(&mut *conn).await.unwrap();
                }
            });
        }
        while let Some(writer) = writers.join_next().await {
            writer.unwrap();
        }
        let counts: (i64, i64) =
            sqlx::query_as("SELECT count(*), count(DISTINCT prev_hash) FROM silence_audit")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(counts, (44, 44));
        assert_eq!(broken(&pool, "silence_audit").await, 0);
        crate::remediation::tests::drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn chain_covers_backfill_and_every_writer() {
        let (admin, pool, name) = before_chain_db(16).await;
        for _ in 0..3 {
            exec(&pool, TRANSITION).await;
        }
        exec(
            &pool,
            "INSERT INTO control_state_audit (actor, old, new)
             SELECT 'test', jsonb_build_object('v', n), jsonb_build_object('v', n + 1)
               FROM generate_series(1, 2) n",
        )
        .await;
        crate::db::migrate(&pool).await.expect("migrate");

        exec(&pool, TRANSITION).await;
        exec(
            &pool,
            "INSERT INTO remediation_transitions (proposal_id, proposal_created_at, kind, actor)
             SELECT gen_random_uuid(), now(), 'result', 'test-' || n FROM generate_series(1, 5) n",
        )
        .await;
        exec(
            &pool,
            "INSERT INTO control_state (id, auto_remediation, \"freeze\", version, updated_by)
             VALUES (1, false, false, 1, 'test')",
        )
        .await;
        let patch = crate::db::ControlPatch {
            auto_remediation: Some(true),
            freeze: None,
        };
        crate::db::update_control_state(&pool, "test", patch)
            .await
            .expect("control change");

        for (table, rows) in [("remediation_transitions", 9), ("control_state_audit", 3)] {
            let (all, missing): (i64, i64) = sqlx::query_as(&format!(
                "SELECT count(*), count(*) FILTER (WHERE prev_hash IS NULL OR row_hash IS NULL)
                   FROM {table}"
            ))
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!((all, missing), (rows, 0), "{table}");
            assert_eq!(broken(&pool, table).await, 0, "{table}");
        }
        crate::remediation::tests::drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn concurrent_appends_keep_one_chain() {
        let (admin, pool, name) = crate::remediation::tests::migrated_scratch_db().await;
        let writers = (0..8).map(|_| {
            let pool = pool.clone();
            tokio::spawn(async move {
                let mut conn = pool.acquire().await.unwrap().detach();
                for _ in 0..25 {
                    let mut tx = sqlx::Connection::begin(&mut conn).await.unwrap();
                    sqlx::query(TRANSITION).execute(&mut *tx).await.unwrap();
                    tx.commit().await.unwrap();
                }
            })
        });
        for writer in writers.collect::<Vec<_>>() {
            writer.await.unwrap();
        }
        let (rows, links): (i64, i64) = sqlx::query_as(
            "SELECT count(*), count(DISTINCT prev_hash) FROM remediation_transitions",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!((rows, links), (200, 200));
        assert_eq!(broken(&pool, "remediation_transitions").await, 0);
        crate::remediation::tests::drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn stale_snapshot_cannot_fork() {
        let (admin, pool, name) = crate::remediation::tests::migrated_scratch_db().await;
        for (table, insert, constraint) in [
            (
                "remediation_transitions",
                TRANSITION,
                "rem_transitions_prev_hash_key",
            ),
            ("silence_audit", SILENCE, "silence_audit_prev_hash_key"),
        ] {
            exec(&pool, insert).await;
            let mut stale = pool.begin().await.unwrap();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *stale)
                .await
                .unwrap();
            sqlx::query(&format!(
                "SELECT row_hash FROM {table} ORDER BY id DESC LIMIT 1"
            ))
            .fetch_one(&mut *stale)
            .await
            .unwrap();
            exec(&pool, insert).await;
            let err = sqlx::query(insert)
                .execute(&mut *stale)
                .await
                .expect_err("a stale head must not fork the chain");
            assert_eq!(
                err.as_database_error().and_then(|e| e.constraint()),
                Some(constraint)
            );
            stale.rollback().await.unwrap();
            assert_eq!(broken(&pool, table).await, 0);
        }
        crate::remediation::tests::drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn guards_still_refuse_changes() {
        let (admin, pool, name) = crate::remediation::tests::migrated_scratch_db().await;
        exec(&pool, TRANSITION).await;
        exec(
            &pool,
            "INSERT INTO control_state_audit (actor, old, new) VALUES ('t', '{}', '{}')",
        )
        .await;
        exec(&pool, SILENCE).await;
        assert_eq!(broken(&pool, "control_state_audit").await, 0);
        for table in [
            "remediation_transitions",
            "control_state_audit",
            "silence_audit",
        ] {
            for sql in [
                format!("UPDATE {table} SET actor = 'x'"),
                format!("DELETE FROM {table}"),
                format!("TRUNCATE {table}"),
            ] {
                let err = sqlx::query(&sql).execute(&pool).await.expect_err(&sql);
                assert!(err.to_string().contains("append-only"), "{sql}: {err}");
            }
        }
        crate::remediation::tests::drop_scratch_db(admin, pool, name).await;
    }

    /// A multi-row sweep takes the chain lock only after all its row locks, so
    /// a writer that holds one of those rows and appends does not deadlock it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn sweep_takes_the_chain_lock_after_its_row_locks() {
        let (admin, pool, name) = crate::remediation::tests::migrated_scratch_db().await;
        exec(
            &pool,
            "INSERT INTO remediation_commands
                 (command_id, proposal_id, proposal_created_at, agent_id, envelope, expires_at)
             SELECT gen_random_uuid(), gen_random_uuid(), now() - (3 - n) * interval '1 second',
                    gen_random_uuid(), '{}', now() + interval '5 minutes'
               FROM generate_series(1, 2) n",
        )
        .await;
        // A result writer holds the second command, as record_remediation_result does.
        let mut held = pool.begin().await.unwrap();
        let (proposal, created): (uuid::Uuid, DateTime<Utc>) = sqlx::query_as(
            "SELECT proposal_id, proposal_created_at FROM remediation_commands
              ORDER BY proposal_created_at DESC LIMIT 1 FOR UPDATE",
        )
        .fetch_one(&mut *held)
        .await
        .unwrap();
        let sweep = tokio::spawn({
            let pool = pool.clone();
            async move { crate::db::expire_unverifiable(&pool, &[]).await }
        });
        crate::remediation::tests::lock_waiters(&admin, &name, 1).await;
        sqlx::query("UPDATE remediation_commands SET completed_at = now(), outcome = 'success' WHERE proposal_id = $1")
            .bind(proposal)
            .execute(&mut *held)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO remediation_transitions (proposal_id, proposal_created_at, kind, actor)
             VALUES ($1, $2, 'result', 'agent')",
        )
        .bind(proposal)
        .bind(created)
        .execute(&mut *held)
        .await
        .expect("the result writer appends");
        held.commit().await.unwrap();
        assert_eq!(sweep.await.unwrap().expect("the sweep finishes"), 1);
        assert_eq!(broken(&pool, "remediation_transitions").await, 0);
        crate::remediation::tests::drop_scratch_db(admin, pool, name).await;
    }

    /// The same for the recurrence sweep (#234): two soaking records, a writer
    /// holds the second and appends.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn recurrence_takes_the_chain_lock_after_its_row_locks() {
        let (admin, pool, name) = crate::remediation::tests::migrated_scratch_db().await;
        exec(
            &pool,
            "INSERT INTO remediation_records
                 (proposal_id, proposal_created_at, agent_id, host, template_id, risk_tier,
                  event_id, proposal, fault_signature, effectiveness, soak_until, result_json)
             SELECT gen_random_uuid(), now() - (3 - n) * interval '1 second', gen_random_uuid(),
                    'h', 't', 'low', gen_random_uuid(), '{}', 's', 'soaking',
                    now() + interval '5 minutes',
                    jsonb_build_object('finished_at', now() - interval '1 minute')
               FROM generate_series(1, 2) n",
        )
        .await;
        let mut held = pool.begin().await.unwrap();
        let (proposal, created): (uuid::Uuid, DateTime<Utc>) = sqlx::query_as(
            "SELECT proposal_id, proposal_created_at FROM remediation_records
              ORDER BY proposal_created_at DESC LIMIT 1 FOR UPDATE",
        )
        .fetch_one(&mut *held)
        .await
        .unwrap();
        let sweep = tokio::spawn({
            let pool = pool.clone();
            async move {
                crate::db::mark_recurrence(&pool, "h", "s", uuid::Uuid::now_v7(), Utc::now()).await
            }
        });
        crate::remediation::tests::lock_waiters(&admin, &name, 1).await;
        sqlx::query(
            "INSERT INTO remediation_transitions (proposal_id, proposal_created_at, kind, actor)
             VALUES ($1, $2, 'result', 'agent')",
        )
        .bind(proposal)
        .bind(created)
        .execute(&mut *held)
        .await
        .expect("the writer appends");
        held.commit().await.unwrap();
        assert_eq!(sweep.await.unwrap().expect("the sweep finishes"), 2);
        assert_eq!(broken(&pool, "remediation_transitions").await, 0);
        crate::remediation::tests::drop_scratch_db(admin, pool, name).await;
    }

    // ── Offline verification ────────────────────────────────────────────────

    /// A chain of rows `(table, id)`, hashed as the database does.
    fn chain(rows: &[(&str, i64)]) -> Vec<ExportRow> {
        let mut prev = "0".repeat(64);
        rows.iter()
            .map(|(table, id)| {
                let row = format!(r#"{{"id": {id}, "actor": "a \"q\" é", "table": "{table}"}}"#);
                let mut digest = Sha256::new();
                digest.update(hex_decode(&prev).unwrap());
                digest.update(row.as_bytes());
                let hash = format!("{:x}", digest.finalize());
                ExportRow {
                    prev_hash: std::mem::replace(&mut prev, hash.clone()),
                    hash,
                    row,
                }
            })
            .collect()
    }

    fn four() -> Vec<ExportRow> {
        chain(&[("t", 1), ("t", 2), ("t", 4), ("t", 7)])
    }

    fn jsonl(rows: &[ExportRow]) -> String {
        let mut out = Vec::new();
        write_jsonl(rows, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    fn csv(rows: &[ExportRow]) -> String {
        let mut out = Vec::new();
        write_csv(rows, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    fn fails_at(input: &str, line: usize) {
        let err = verify(input, None).expect_err(input);
        assert!(err.starts_with(&format!("FAIL: line {line} ")), "{err}");
    }

    #[test]
    fn verify_passes_an_untouched_export() {
        let rows = four();
        let head = &rows[3].hash;
        let want = format!(
            "ok: 4 rows of t, ids 1..7, after {}, head {head}",
            "0".repeat(64)
        );
        assert_eq!(verify(&jsonl(&rows), None), Ok(want.clone()));
        assert_eq!(verify(&csv(&rows), None), Ok(want));
        // A piece from the middle of a chain passes too.
        assert!(verify(&jsonl(&rows[1..]), None).is_ok());
    }

    #[test]
    fn verify_names_the_changed_line() {
        let rows = four();
        let mut changed_row = rows.clone();
        changed_row[1].row = changed_row[1].row.replace("\"a ", "\"b ");
        fails_at(&jsonl(&changed_row), 2);
        fails_at(&csv(&changed_row), 3);
        let mut changed_hash = rows.clone();
        changed_hash[1].hash = "f".repeat(64);
        fails_at(&jsonl(&changed_hash), 2);

        let mut removed = rows.clone();
        removed.remove(1);
        fails_at(&jsonl(&removed), 2);
        let mut added = rows.clone();
        added.insert(2, rows[1].clone());
        fails_at(&jsonl(&added), 3);
        let mut swapped = rows.clone();
        swapped.swap(1, 2);
        fails_at(&jsonl(&swapped), 2);
        let mut moved = rows.clone();
        moved.rotate_left(1);
        fails_at(&jsonl(&moved), 4);

        let other_table = chain(&[("t", 1), ("t", 2), ("u", 3)]);
        fails_at(&jsonl(&other_table), 3);
        let decreasing = chain(&[("t", 1), ("t", 3), ("t", 2)]);
        fails_at(&jsonl(&decreasing), 3);
        let mut bad_hex = rows.clone();
        bad_hex[1].prev_hash = bad_hex[1].prev_hash.to_uppercase();
        fails_at(&jsonl(&bad_hex), 2);
        let lone_quote = csv(&rows).replacen("\"\"q", "\"q", 1);
        fails_at(&lone_quote, 2);
    }

    #[test]
    fn verify_fails_a_row_without_an_id() {
        let row = ExportRow {
            prev_hash: "0".repeat(64),
            hash: "0".repeat(64),
            row: r#"{"table": "x"}"#.into(),
        };
        fails_at(&jsonl(&[row]), 1);
    }

    #[test]
    fn verify_refuses_a_file_without_records() {
        for input in ["", "\n", "prev_hash,hash,row\n"] {
            assert!(verify(input, None).is_err(), "{input:?}");
        }
    }

    #[test]
    fn verify_expect_needs_the_head_in_the_file() {
        let rows = four();
        assert!(verify(&jsonl(&rows), Some(&rows[1].hash)).is_ok());
        assert!(verify(&jsonl(&rows), Some(&"a".repeat(64))).is_err());
    }

    // ── Export (live Postgres) ──────────────────────────────────────────────

    async fn exported(pool: &PgPool, table: &str) -> Vec<ExportRow> {
        export(pool, table, None, None).await.expect("export")
    }

    fn ids(rows: &[ExportRow]) -> Vec<i64> {
        rows.iter()
            .map(|r| {
                serde_json::from_str::<serde_json::Value>(&r.row).unwrap()["id"]
                    .as_i64()
                    .unwrap()
            })
            .collect()
    }

    fn at(second: u32) -> DateTime<Utc> {
        chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 1, 1, 0, 0, second).unwrap()
    }

    async fn transition_at(pool: &PgPool, second: u32) {
        sqlx::query(
            "INSERT INTO remediation_transitions (proposal_id, proposal_created_at, at, kind, actor)
             VALUES (gen_random_uuid(), $1, $1, 'proposed', 'test')",
        )
        .bind(at(second))
        .execute(pool)
        .await
        .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn export_round_trip() {
        let (admin, pool, name) = before_chain_db(16).await;
        let control = "INSERT INTO control_state_audit (actor, old, new)
                       VALUES ('test', '{\"ü\": \"\\\"\"}', '{}')";
        transition_at(&pool, 1).await;
        transition_at(&pool, 2).await;
        exec(&pool, control).await;
        crate::db::migrate(&pool).await.expect("migrate");
        transition_at(&pool, 3).await;
        transition_at(&pool, 4).await;
        exec(&pool, control).await;

        for table in ["remediation_transitions", "control_state_audit"] {
            let rows = exported(&pool, table).await;
            for text in [jsonl(&rows), csv(&rows)] {
                let ok = verify(&text, None).expect(&text);
                assert!(
                    ok.contains(&format!("{} rows of {table}", rows.len())),
                    "{ok}"
                );
            }
        }
        // The backfilled second row and the triggered third.
        let want: Vec<i64> = sqlx::query_scalar(
            "SELECT id FROM remediation_transitions WHERE at >= $1 AND at < $2 ORDER BY id",
        )
        .bind(at(2))
        .bind(at(4))
        .fetch_all(&pool)
        .await
        .unwrap();
        let piece = export(&pool, "remediation_transitions", Some(at(2)), Some(at(4)))
            .await
            .unwrap();
        assert_eq!((ids(&piece), want.len()), (want, 2));
        assert!(verify(&jsonl(&piece), None).is_ok());
        crate::remediation::tests::drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn rewrite_with_guard_off_is_detected() {
        let (admin, pool, name) = crate::remediation::tests::migrated_scratch_db().await;
        for _ in 0..3 {
            exec(&pool, TRANSITION).await;
        }
        assert!(verify(
            &jsonl(&exported(&pool, "remediation_transitions").await),
            None
        )
        .is_ok());
        exec(
            &pool,
            "ALTER TABLE remediation_transitions DISABLE TRIGGER rem_transitions_no_change",
        )
        .await;
        exec(
            &pool,
            "UPDATE remediation_transitions SET actor = 'mallory'
              WHERE id = (SELECT id FROM remediation_transitions ORDER BY id OFFSET 1 LIMIT 1)",
        )
        .await;
        exec(
            &pool,
            "ALTER TABLE remediation_transitions ENABLE TRIGGER rem_transitions_no_change",
        )
        .await;
        let err = verify(
            &jsonl(&exported(&pool, "remediation_transitions").await),
            None,
        )
        .expect_err("a rewritten row must fail");
        assert!(err.starts_with("FAIL: line 2 "), "{err}");
        crate::remediation::tests::drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn silence_export_keeps_intervening_rows() {
        let (admin, pool, name) = crate::remediation::tests::migrated_scratch_db().await;
        for second in [1, 2, 4, 3, 4] {
            sqlx::query(
                "INSERT INTO silence_audit (changed_at, actor, silence_id, new)
                 VALUES ($1, 'test', gen_random_uuid(), '{}')",
            )
            .bind(at(second))
            .execute(&pool)
            .await
            .unwrap();
        }
        let all = exported(&pool, "silence_audit").await;
        let piece = export(&pool, "silence_audit", Some(at(2)), Some(at(4)))
            .await
            .unwrap();
        assert_eq!(ids(&piece), ids(&all[1..4]));
        for text in [jsonl(&piece), csv(&piece)] {
            verify(&text, Some(&all[2].hash)).expect("intervening head in range");
            assert_eq!(
                verify(&text, Some(&all[0].hash)),
                Err(format!(
                    "FAIL: no record has the expected hash {}",
                    all[0].hash
                ))
            );
        }
        crate::remediation::tests::drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn silence_export_detects_rewrite() {
        let (admin, pool, name) = crate::remediation::tests::migrated_scratch_db().await;
        for _ in 0..3 {
            exec(&pool, SILENCE).await;
        }
        let clean = exported(&pool, "silence_audit").await;
        verify(&jsonl(&clean), None).expect("clean silence export");
        let middle = ids(&clean)[1];

        let mut tx = pool.begin().await.unwrap();
        sqlx::query("ALTER TABLE silence_audit DISABLE TRIGGER silence_audit_no_change")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("UPDATE silence_audit SET actor = 'changed' WHERE id = $1")
            .bind(middle)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("ALTER TABLE silence_audit ENABLE TRIGGER silence_audit_no_change")
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let fresh = exported(&pool, "silence_audit").await;
        assert_eq!(
            verify(&jsonl(&fresh), None),
            Err(format!(
                "FAIL: line 2 (id {middle}): hash does not match prev_hash and row"
            ))
        );
        crate::remediation::tests::drop_scratch_db(admin, pool, name).await;
    }

    /// The hash does not depend on the writer's session time zone.
    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn hash_ignores_the_writers_timezone() {
        let (admin, pool, name) = crate::remediation::tests::migrated_scratch_db().await;
        let mut tx = pool.begin().await.unwrap();
        for sql in [
            "SET LOCAL timezone = 'Asia/Kolkata'",
            TRANSITION,
            SILENCE,
            "INSERT INTO control_state_audit (actor, old, new) VALUES ('t', '{}', '{}')",
        ] {
            sqlx::query(sql).execute(&mut *tx).await.expect(sql);
        }
        tx.commit().await.unwrap();
        for table in [
            "remediation_transitions",
            "control_state_audit",
            "silence_audit",
        ] {
            let text = jsonl(&exported(&pool, table).await);
            assert!(verify(&text, None).is_ok(), "{text}");
        }
        crate::remediation::tests::drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn export_refuses_over_the_cap() {
        let (admin, pool, name) = crate::remediation::tests::migrated_scratch_db().await;
        for _ in 0..3 {
            exec(&pool, TRANSITION).await;
        }
        let capped = |cap| export_capped(&pool, "remediation_transitions", None, None, cap);
        assert!(matches!(capped(2).await, Err(ExportError::TooMany)));
        assert_eq!(capped(3).await.unwrap().len(), 3);
        assert!(matches!(
            export(&pool, "agents", None, None).await,
            Err(ExportError::UnknownTable)
        ));
        crate::remediation::tests::drop_scratch_db(admin, pool, name).await;
    }
}
