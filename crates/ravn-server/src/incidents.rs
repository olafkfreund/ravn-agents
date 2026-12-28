//! Incidents (#252): repeated events of one fault on one host attach to one
//! incident, open until a clear signal or an admin resolves it.
//!
//! The key is the event's host plus [`knowledge::fault_signature`] with a
//! clear's state mapped back to the raise state it clears, so a raise and its
//! clear share one key. Only clears and warning-or-worse events are tracked.
//! [`db::record_incident`] writes one transaction per event under a per-key
//! advisory lock; a resolved incident reopens within [`REOPEN_WINDOW`], and an
//! active one quiet for [`IDLE_EXPIRY`] resolves as `idle`, so a fault with no
//! clear signal notifies again when it recurs and never stays open for good.
//! Tracking never fails ingestion: an error falls back to today's
//! per-event notification.

use ravn_core::{AlertStatus, Event, Payload, Severity};
use uuid::Uuid;

pub use crate::db::Track;
use crate::{db, knowledge, state::AppState};

// shortcut: a constant, make it a setting when an operator needs another window
pub const REOPEN_WINDOW: chrono::Duration = chrono::Duration::minutes(15);
// shortcut: a constant, make it a setting when an operator needs another expiry
pub const IDLE_EXPIRY: chrono::Duration = chrono::Duration::hours(24);

/// The incident an event belongs to and whether it clears it, or `None` when
/// the event opens nothing (below warning and not a clear).
pub fn incident_key(event: &Event) -> Option<(String, bool)> {
    let signature = knowledge::fault_signature(event);
    let (base, state) = signature.rsplit_once(':')?;
    let (base, raise, clears) = match &event.payload {
        Payload::AgentSilence(p) if p.recovered => (base.to_string(), "silent", true),
        Payload::HostCheck(p) if p.recovered => (base.to_string(), "raised", true),
        // The signature keys alerts by name only; the fingerprint tells two alerts apart.
        Payload::Alert(p) => (
            format!("{base}#{}", p.fingerprint),
            "firing",
            p.status == AlertStatus::Resolved,
        ),
        Payload::KubeWorkload(p) => match p.reason.strip_suffix("Cleared") {
            Some(raise) if !raise.is_empty() => (base.to_string(), raise, true),
            _ => (base.to_string(), state, false),
        },
        _ => (base.to_string(), state, false),
    };
    (clears || event.severity >= Severity::Warning)
        .then(|| (format!("{}|{base}:{raise}", event.host), clears))
}

/// Record `event` on its incident; `Nothing` when it is not tracked or the
/// database fails (logged; the caller then notifies as before).
pub async fn track(state: &AppState, event: &Event, ticket_eligible: bool) -> Track {
    let Some((key, clears)) = incident_key(event) else {
        return Track::Nothing;
    };
    let rules = state.rules.snapshot();
    let tickets = state
        .ticket_routes()
        .filter(|_| ticket_eligible && !clears)
        .map(|routes| {
            (
                routes,
                rules.templates.match_event(event).map(|t| t.id.as_str()),
            )
        });
    match db::record_incident(&state.pool, &key, clears, event, REOPEN_WINDOW, tickets).await {
        Ok(track) => track,
        Err(error) => {
            tracing::warn!(error = format!("{error:#}"), event_id = %event.id, "incident tracking failed");
            Track::Nothing
        }
    }
}

impl Track {
    /// Whether the event still sends an `event` notification: it opened an
    /// incident, raised its severity, or no incident tracks it.
    pub fn notifies(&self) -> bool {
        matches!(
            self,
            Track::Opened(_) | Track::Escalated(_) | Track::Nothing
        )
    }

    /// The incident the event opened or raised the severity of.
    pub fn opened(&self) -> Option<Uuid> {
        match self {
            Track::Opened(id) | Track::Escalated(id) => Some(*id),
            _ => None,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::ingest::tests::message;
    use ravn_core::{AgentSilencePayload, AlertPayload, KubeWorkloadPayload};

    fn event(host: &str, severity: Severity, payload: Payload) -> Event {
        let mut e = message(Uuid::now_v7(), host).event;
        e.severity = severity;
        e.payload = payload;
        e
    }

    pub(crate) fn silence(host: &str, recovered: bool) -> Event {
        let severity = if recovered {
            Severity::Notice
        } else {
            Severity::Error
        };
        event(
            host,
            severity,
            Payload::AgentSilence(AgentSilencePayload {
                recovered,
                last_seen: chrono::Utc::now(),
                window_secs: 60,
            }),
        )
    }

    pub(crate) fn alert(host: &str, fingerprint: &str, status: AlertStatus) -> Event {
        event(
            host,
            Severity::Warning,
            Payload::Alert(AlertPayload {
                alertname: "DiskFull".into(),
                status,
                fingerprint: fingerprint.into(),
                labels: Default::default(),
                annotations: Default::default(),
                starts_at: chrono::Utc::now(),
                ends_at: None,
                generator_url: None,
            }),
        )
    }

    pub(crate) fn workload(reason: &str) -> Event {
        event(
            "cluster-1",
            Severity::Warning,
            Payload::KubeWorkload(KubeWorkloadPayload {
                namespace: "prod".into(),
                name: "data".into(),
                reason: reason.into(),
                ..Default::default()
            }),
        )
    }

    fn host_check(recovered: bool) -> Event {
        event(
            "web-01",
            if recovered {
                Severity::Notice
            } else {
                Severity::Warning
            },
            Payload::HostCheck(ravn_core::HostCheckPayload {
                check: "disk".into(),
                target: "/var".into(),
                recovered,
                detail: "93% used".into(),
                value: Some(93.0),
                extra: Default::default(),
            }),
        )
    }

    fn key(e: &Event) -> (String, bool) {
        incident_key(e).expect("tracked")
    }

    #[test]
    fn incident_key_pairs_raise_and_clear() {
        let pairs = [
            (silence("web-01", false), silence("web-01", true)),
            (
                alert("web-01", "fp1", AlertStatus::Firing),
                alert("web-01", "fp1", AlertStatus::Resolved),
            ),
            (workload("PVCPending"), workload("PVCPendingCleared")),
            (host_check(false), host_check(true)),
        ];
        for (raise, clear) in pairs {
            let (raise_key, raise_clears) = key(&raise);
            let (clear_key, clear_clears) = key(&clear);
            assert_eq!(raise_key, clear_key);
            assert!(!raise_clears && clear_clears, "{raise_key}");
        }
        assert_eq!(
            key(&workload("PVCPending")).0,
            "cluster-1|KubeWorkload:prod/data:PVCPending"
        );
        // Two alerts of one name on one host are two faults.
        assert_ne!(
            key(&alert("web-01", "fp1", AlertStatus::Firing)).0,
            key(&alert("web-01", "fp2", AlertStatus::Firing)).0
        );
        // A bare `Cleared` reason clears nothing.
        assert_eq!(
            key(&workload("Cleared")),
            (
                "cluster-1|KubeWorkload:prod/data:Cleared".to_string(),
                false
            )
        );
    }

    #[test]
    fn incident_key_scopes_host() {
        let a = message(Uuid::now_v7(), "web-01").event;
        let b = message(Uuid::now_v7(), "web-02").event;
        assert_eq!(key(&a).0, "web-01|FailedUnit:nginx.service:exit-code");
        assert_ne!(key(&a).0, key(&b).0);
    }

    #[test]
    fn incident_escalation_notifies() {
        let id = Uuid::now_v7();
        assert!(Track::Escalated(id).notifies());
        assert_eq!(Track::Escalated(id).opened(), Some(id));
        assert!(!Track::Joined(id).notifies());
    }

    #[test]
    fn incident_key_skips_low_severity() {
        let mut e = message(Uuid::now_v7(), "web-01").event;
        e.severity = Severity::Info;
        assert_eq!(incident_key(&e), None);
        // The agent-back clear is `notice` and still tracked.
        assert!(key(&silence("web-01", true)).1);
    }
}
