//! Alert ingest (#232): Alertmanager and generic webhook alerts become events.
//!
//! One `open_alerts` row per firing fingerprint deduplicates repeats across
//! replicas; a resolve deletes the row and rewrites the event in place. An alert
//! reaches remediation Prepare only on opt-in ([`remediation::alert_opted_in`]).

use std::collections::BTreeMap;

use chrono::{DateTime, Datelike, Utc};
use ravn_core::{AgentId, AlertPayload, AlertStatus, Event, Message, Payload, Severity};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::state::AppState;
use crate::{db, ingest, remediation};

/// The longest fingerprint accepted, in bytes.
const MAX_FINGERPRINT: usize = 128;

/// One alert as Alertmanager sends it; every field but `labels` optional.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookAlert {
    labels: BTreeMap<String, String>,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
    #[serde(default)]
    status: AlertStatus,
    starts_at: Option<DateTime<Utc>>,
    ends_at: Option<DateTime<Utc>>,
    #[serde(rename = "generatorURL")]
    generator_url: Option<String>,
    fingerprint: Option<String>,
}

/// Alertmanager's webhook envelope; fields other than these are ignored.
#[derive(Debug, Deserialize)]
pub struct AlertmanagerPayload {
    pub version: String,
    pub alerts: Vec<WebhookAlert>,
}

/// The generic webhook body: one alert or an array of them.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum Generic {
    Many(Vec<WebhookAlert>),
    One(WebhookAlert),
}

impl From<Generic> for Vec<WebhookAlert> {
    fn from(body: Generic) -> Self {
        match body {
            Generic::Many(alerts) => alerts,
            Generic::One(alert) => vec![alert],
        }
    }
}

/// Refuse a request whose alerts cannot be stored.
pub fn check(alerts: &[WebhookAlert]) -> Result<(), &'static str> {
    if alerts.iter().any(|a| {
        a.fingerprint
            .as_ref()
            .is_some_and(|f| f.len() > MAX_FINGERPRINT)
    }) {
        return Err("fingerprint longer than 128 bytes");
    }
    Ok(())
}

/// Lowercase hex SHA-256 of the labels as sorted-key JSON.
fn fingerprint(labels: &BTreeMap<String, String>) -> String {
    let json = serde_json::to_vec(labels).expect("a string map serializes");
    format!("{:x}", Sha256::digest(json))
}

/// The `host` label; else `instance` without its port and brackets; else `via`.
fn host(labels: &BTreeMap<String, String>, via: &str) -> String {
    let label = |k: &str| labels.get(k).filter(|v| !v.is_empty());
    if let Some(host) = label("host") {
        return host.clone();
    }
    let Some(instance) = label("instance") else {
        return via.to_string();
    };
    if let Some(rest) = instance.strip_prefix('[') {
        // `[v6]` or `[v6]:port`
        return rest.split(']').next().unwrap_or(rest).to_string();
    }
    match instance.rsplit_once(':') {
        // One colon only: a bare IPv6 address keeps its colons.
        Some((name, port))
            if !name.contains(':')
                && !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit()) =>
        {
            name.to_string()
        }
        _ => instance.clone(),
    }
}

fn severity(labels: &BTreeMap<String, String>) -> Severity {
    match labels.get("severity").map(|s| s.to_lowercase()).as_deref() {
        Some("info") => Severity::Info,
        Some("notice") => Severity::Notice,
        Some("error") => Severity::Error,
        Some("critical") => Severity::Critical,
        _ => Severity::Warning,
    }
}

/// Map one alert to an event, not yet tied to an agent.
fn to_event(alert: WebhookAlert, via: &str, now: DateTime<Utc>) -> Event {
    let alertname = alert
        .labels
        .get("alertname")
        .filter(|v| !v.is_empty())
        .cloned()
        .unwrap_or_else(|| "alert".to_string());
    let title = match alert.annotations.get("summary") {
        Some(summary) => format!("{alertname}: {summary}"),
        None => alertname.clone(),
    };
    let starts_at = alert.starts_at.unwrap_or(now);
    // Alertmanager sends year 1 while firing; only a resolve has an end.
    let ends_at = (alert.status == AlertStatus::Resolved)
        .then(|| alert.ends_at.filter(|e| e.year() > 1).unwrap_or(now));
    let fingerprint = alert
        .fingerprint
        .filter(|f| !f.is_empty())
        .unwrap_or_else(|| fingerprint(&alert.labels));
    Event {
        id: Uuid::now_v7(),
        occurred_at: starts_at,
        observed_at: now,
        agent_id: AgentId(Uuid::nil()),
        host: host(&alert.labels, via),
        severity: severity(&alert.labels),
        title,
        category_hints: vec!["alert".to_string()],
        payload: Payload::Alert(AlertPayload {
            alertname,
            status: alert.status,
            fingerprint,
            labels: alert.labels,
            annotations: alert.annotations,
            starts_at,
            ends_at,
            generator_url: alert.generator_url,
        }),
    }
}

/// Store, deduplicate and close alerts, in order. A database error stops the
/// batch; a replay of the stored part is a no-op.
pub async fn ingest_alerts(
    state: &AppState,
    via: &str,
    alerts: Vec<WebhookAlert>,
) -> anyhow::Result<()> {
    for alert in alerts {
        let mut event = to_event(alert, via, Utc::now());
        if let Some(agent) = db::enrolled_agent_for_host(&state.pool, &event.host).await? {
            event.agent_id = AgentId(agent);
        }
        let Payload::Alert(payload) = &event.payload else {
            unreachable!("to_event builds an alert payload")
        };
        let fingerprint = payload.fingerprint.clone();
        let resolved = payload.status == AlertStatus::Resolved;
        let (silenced, ticket_eligible) = if resolved {
            (None, false)
        } else {
            ingest::silenced_by(state, &event).await
        };
        let mut tx = state.pool.begin().await?;
        if resolved {
            let Payload::Alert(payload) = &mut event.payload else {
                unreachable!()
            };
            let Some((id, occurred_at)) = db::close_alert(&mut *tx, &fingerprint).await? else {
                continue; // nothing open: Alertmanager repeats resolves
            };
            payload.starts_at = occurred_at;
            event.id = id;
            event.occurred_at = occurred_at;
            event.title = format!("resolved: {}", event.title);
            let updated =
                db::resolve_event(&mut *tx, id, occurred_at, &event.title, &event.payload).await?;
            tx.commit().await?;
            if updated {
                let message = Message {
                    event,
                    explanation: None,
                };
                let _ = state.events_tx.send(db::message_to_stored(&message));
                // Alerts send no `event` notification (#232): Alertmanager does.
                crate::incidents::track(state, &message.event, false).await;
            }
            continue;
        }
        let message = Message {
            event,
            explanation: None,
        };
        let ev = &message.event;
        let new = db::claim_alert(&mut *tx, &fingerprint, ev.id, ev.occurred_at).await?
            && db::insert_message(&mut *tx, &message, silenced).await?;
        tx.commit().await?;
        if !new {
            continue;
        }
        let severity = serde_json::to_value(ev.severity)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default();
        state
            .metrics
            .events_ingested
            .with_label_values(&[&severity])
            .inc();
        // After the commit: the lookup never holds the alert transaction (#253).
        let changes = crate::triage::attach(state, ev).await;
        let _ = state.events_tx.send(db::StoredEvent {
            silenced_by: silenced,
            recent_changes: changes.as_ref().map(|c| serde_json::json!(c)),
            ..db::message_to_stored(&message)
        });
        crate::incidents::track(state, &message.event, ticket_eligible).await;
        ingest::maybe_explain(state, &message, changes);
        if remediation::alert_opted_in(ev) {
            remediation::prepare(state, &message).await;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn alert(v: serde_json::Value) -> WebhookAlert {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn host_comes_from_host_or_instance() {
        assert_eq!(
            host(
                &labels(&[("host", "db-01"), ("instance", "x:1")]),
                "webhook"
            ),
            "db-01"
        );
        assert_eq!(
            host(&labels(&[("instance", "web-01:9100")]), "webhook"),
            "web-01"
        );
        assert_eq!(
            host(&labels(&[("instance", "[::1]:9100")]), "webhook"),
            "::1"
        );
        assert_eq!(host(&labels(&[("instance", "::1")]), "webhook"), "::1");
        assert_eq!(
            host(&labels(&[("instance", "web-01")]), "webhook"),
            "web-01"
        );
        assert_eq!(host(&labels(&[]), "webhook"), "webhook");
    }

    #[test]
    fn severity_title_and_name_are_mapped() {
        let now = Utc::now();
        let event = to_event(
            alert(serde_json::json!({
                "labels": {"alertname": "DiskFull", "severity": "CRITICAL"},
                "annotations": {"summary": "/ is full"},
                "endsAt": "0001-01-01T00:00:00Z"
            })),
            "alertmanager",
            now,
        );
        assert_eq!(event.severity, Severity::Critical);
        assert_eq!(event.title, "DiskFull: / is full");
        assert_eq!(event.host, "alertmanager");
        assert_eq!(event.occurred_at, now);
        assert_eq!(event.category_hints, ["alert"]);
        let Payload::Alert(p) = &event.payload else {
            panic!()
        };
        assert_eq!((p.status, p.ends_at), (AlertStatus::Firing, None));

        let event = to_event(
            alert(serde_json::json!({"labels": {"severity": "page"}})),
            "webhook",
            now,
        );
        assert_eq!(event.severity, Severity::Warning);
        assert_eq!(event.title, "alert");
        let Payload::Alert(p) = &event.payload else {
            panic!()
        };
        assert_eq!(p.alertname, "alert");
        assert_eq!(p.fingerprint.len(), 64);

        let resolved = to_event(
            alert(
                serde_json::json!({"labels": {}, "status": "resolved", "endsAt": "2026-12-25T10:30:00Z"}),
            ),
            "webhook",
            now,
        );
        let Payload::Alert(p) = &resolved.payload else {
            panic!()
        };
        assert_eq!(p.ends_at, Some("2026-12-25T10:30:00Z".parse().unwrap()));
    }

    #[test]
    fn derived_fingerprint_is_stable() {
        let mut a = BTreeMap::new();
        a.insert("b".to_string(), "2".to_string());
        a.insert("a".to_string(), "1".to_string());
        let b = labels(&[("a", "1"), ("b", "2")]);
        let fp = fingerprint(&a);
        assert_eq!(fp, fingerprint(&b));
        assert_eq!(fp.len(), 64);
        assert!(fp
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_ne!(fp, fingerprint(&labels(&[("a", "1"), ("b", "3")])));
    }

    #[test]
    fn bodies_parse() {
        let am: AlertmanagerPayload = serde_json::from_value(serde_json::json!({
            "version": "4", "groupKey": "{}:{}", "truncatedAlerts": 0, "status": "firing",
            "receiver": "ravn", "groupLabels": {}, "commonLabels": {}, "commonAnnotations": {},
            "externalURL": "http://am:9093",
            "alerts": [{
                "status": "firing", "labels": {"alertname": "A"}, "annotations": {},
                "startsAt": "2026-12-25T10:00:00Z", "endsAt": "0001-01-01T00:00:00Z",
                "generatorURL": "http://prom/graph", "fingerprint": "abc"
            }]
        }))
        .unwrap();
        assert_eq!(am.version, "4");
        assert_eq!(
            am.alerts[0].generator_url.as_deref(),
            Some("http://prom/graph")
        );
        let one: Vec<WebhookAlert> = serde_json::from_str::<Generic>(r#"{"labels":{}}"#)
            .unwrap()
            .into();
        let many: Vec<WebhookAlert> =
            serde_json::from_str::<Generic>(r#"[{"labels":{}},{"labels":{"a":"b"}}]"#)
                .unwrap()
                .into();
        assert_eq!((one.len(), many.len()), (1, 2));
        assert!(serde_json::from_str::<Generic>(r#"{"annotations":{}}"#).is_err());
    }

    #[test]
    fn check_refuses_long_fingerprints() {
        let with =
            |n: usize| alert(serde_json::json!({"labels": {}, "fingerprint": "f".repeat(n)}));
        assert!(check(&[with(128)]).is_ok());
        assert_eq!(
            check(&[with(1), with(129)]),
            Err("fingerprint longer than 128 bytes")
        );
    }
}
