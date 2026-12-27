//! Change-aware triage (#253): store with a new fault the changes Ravn saw on
//! its host in the hour before it. Deterministic and advisory: nothing decides
//! on them. Bounded and fail-open, so ingestion never waits long or fails.

use std::time::Duration;

use chrono::{DateTime, Utc};
use ravn_core::{
    is_fault, Event, Payload, RecentChange, CHANGE_WINDOW_MINUTES, MAX_RECENT_CHANGES,
};

use crate::db;
use crate::state::AppState;

/// Longest the lookup may hold up ingestion.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);

/// Look up and store the recent changes of a new fault. `None` for a
/// non-fault, or when the lookup fails or times out (logged).
pub async fn attach(state: &AppState, event: &Event) -> Option<Vec<RecentChange>> {
    if !is_fault(event) {
        return None;
    }
    match tokio::time::timeout(LOOKUP_TIMEOUT, lookup(state, event)).await {
        Ok(Ok(changes)) => Some(changes),
        Ok(Err(error)) => {
            tracing::warn!(%error, event_id = %event.id, "recent changes lookup failed");
            None
        }
        Err(_) => {
            tracing::warn!(event_id = %event.id, "recent changes lookup timed out");
            None
        }
    }
}

async fn lookup(state: &AppState, event: &Event) -> anyhow::Result<Vec<RecentChange>> {
    let until = event.occurred_at;
    let since = until - chrono::Duration::minutes(CHANGE_WINDOW_MINUTES);
    let limit = MAX_RECENT_CHANGES as i64;
    let namespace = match &event.payload {
        Payload::KubeWorkload(p) if !p.namespace.is_empty() => Some(p.namespace.as_str()),
        _ => None,
    };
    let query = db::EventQuery {
        host: Some(event.host.clone()),
        sources: vec!["config_drift".into(), "update".into()],
        since: Some(since),
        until: Some(until),
        limit,
        ..Default::default()
    };
    // Postgres cuts each statement below the 2 s cap, so a query the tokio
    // timeout drops cannot keep holding its pooled connection.
    let mut tx = state.pool.begin().await?;
    sqlx::query("SET LOCAL statement_timeout = '1500ms'")
        .execute(&mut *tx)
        .await?;
    let mut changes: Vec<RecentChange> = db::list_events_on(&mut tx, &query)
        .await?
        .into_iter()
        .map(|e| RecentChange {
            at: e.occurred_at,
            kind: e.source,
            summary: e.title,
            event_id: Some(e.id),
        })
        .collect();
    let remediations =
        db::recent_remediations(&mut *tx, &event.host, namespace, since, until, limit).await?;
    changes.extend(
        remediations
            .into_iter()
            .map(|(at, template, outcome)| RecentChange {
                at,
                kind: "remediation".into(),
                summary: format!(
                    "remediation {template} dispatched ({})",
                    outcome.as_deref().unwrap_or("pending")
                ),
                event_id: None,
            }),
    );
    let controls = db::recent_control_changes(&mut *tx, since, until, limit).await?;
    changes.extend(
        controls
            .into_iter()
            .map(|(at, old, new)| control_change(at, &old, &new)),
    );
    changes.sort_by_key(|c| std::cmp::Reverse(c.at));
    changes.truncate(MAX_RECENT_CHANGES);
    db::set_recent_changes(&mut *tx, event.id, event.occurred_at, &changes).await?;
    tx.commit().await?;
    Ok(changes)
}

/// `controls changed: auto-remediation on → off`, naming only the changed controls; no actor.
fn control_change(
    at: DateTime<Utc>,
    old: &serde_json::Value,
    new: &serde_json::Value,
) -> RecentChange {
    let summary = if let Some(templates) = new["rules"]["templates"].as_array() {
        format!(
            "templates and policy reloaded ({} templates)",
            templates.len()
        )
    } else if new.get("rules_error").is_some() {
        "templates and policy reload failed".into()
    } else {
        let word = |v: &serde_json::Value| {
            if v.as_bool() == Some(true) {
                "on"
            } else {
                "off"
            }
        };
        let parts: Vec<String> = [
            ("auto_remediation", "auto-remediation"),
            ("freeze", "freeze"),
        ]
        .into_iter()
        .filter(|(key, _)| old[key] != new[key])
        .map(|(key, label)| format!("{label} {} → {}", word(&old[key]), word(&new[key])))
        .collect();
        format!("controls changed: {}", parts.join(", "))
    };
    RecentChange {
        at,
        kind: "control".into(),
        summary,
        event_id: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_change_summarizes_rule_reloads() {
        for (row, expected) in [
            (
                serde_json::json!({"rules":{"templates":["a@1","b@2"]}}),
                "templates and policy reloaded (2 templates)",
            ),
            (
                serde_json::json!({"rules_error":"broken"}),
                "templates and policy reload failed",
            ),
        ] {
            assert_eq!(
                control_change(Utc::now(), &serde_json::Value::Null, &row).summary,
                expected
            );
        }
    }

    #[test]
    fn control_change_names_only_changed_controls() {
        let old = serde_json::json!({"auto_remediation": true, "freeze": false});
        let new = serde_json::json!({"auto_remediation": false, "freeze": false});
        let c = control_change(Utc::now(), &old, &new);
        assert_eq!(c.summary, "controls changed: auto-remediation on → off");
    }
}
