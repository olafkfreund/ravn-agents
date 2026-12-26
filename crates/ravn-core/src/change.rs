//! Change-aware triage (#253): the changes Ravn saw on a host shortly before a
//! fault, and the prompt block that hands them to the explainer as context.

use chrono::{DateTime, SecondsFormat, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{redact, Event, Severity, Source};

/// How far back from a fault's `occurred_at` changes are looked up.
pub const CHANGE_WINDOW_MINUTES: i64 = 60;
/// The most changes attached to one fault.
pub const MAX_RECENT_CHANGES: usize = 10;

/// Longest change summary, in characters, sent to a model.
const SUMMARY_CHARS: usize = 160;

/// A change Ravn saw before a fault.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RecentChange {
    /// When the change happened.
    pub at: DateTime<Utc>,
    /// `config_drift`, `update`, `remediation` or `control`.
    pub kind: String,
    /// One line for a human; host text, so untrusted.
    pub summary: String,
    /// The change event, for `config_drift` and `update`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<Uuid>,
}

impl RecentChange {
    /// The change a config drift or update event records; `None` for any other event.
    pub fn from_event(event: &Event) -> Option<Self> {
        let source = event.source();
        if !matches!(source, Source::ConfigDrift | Source::Update) {
            return None;
        }
        Some(Self {
            at: event.occurred_at,
            kind: serde_json::to_value(source).ok()?.as_str()?.to_string(),
            summary: event.title.clone(),
            event_id: Some(event.id),
        })
    }
}

/// A fault gets a change lookup: warning or worse, and not itself a change or
/// a control-plane event.
pub fn is_fault(event: &Event) -> bool {
    event.severity >= Severity::Warning
        && !matches!(
            event.source(),
            Source::ConfigDrift | Source::Update | Source::RavnInternal
        )
}

/// The prompt block listing `changes` as context; empty when there are none.
/// Each summary is flattened to one line and redacted before it is cut (#213).
pub fn changes_prompt(changes: &[RecentChange]) -> String {
    if changes.is_empty() {
        return String::new();
    }
    let mut s = String::from(
        "Recent changes on this host or to fleet controls in the hour before the event, \
         newest first. Context only: they may be unrelated.\n",
    );
    for c in changes {
        let one_line: String = c
            .summary
            .chars()
            .map(|ch| if ch.is_control() { ' ' } else { ch })
            .collect();
        s.push_str(&format!(
            "- {} {}: {}\n",
            c.at.to_rfc3339_opts(SecondsFormat::Secs, true),
            c.kind,
            cut(&redact(&one_line), SUMMARY_CHARS)
        ));
    }
    s
}

/// The first `max` characters of `s`, with `…` when cut.
fn cut(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AgentId, ConfigDriftPayload, JournaldPayload, Payload, UpdatePayload};

    fn event(severity: Severity, payload: Payload) -> Event {
        let now = Utc::now();
        Event {
            id: Uuid::now_v7(),
            occurred_at: now,
            observed_at: now,
            agent_id: AgentId(Uuid::nil()),
            host: "web-01".into(),
            severity,
            title: "t".into(),
            category_hints: vec![],
            payload,
        }
    }

    fn journald() -> Payload {
        Payload::Journald(JournaldPayload::default())
    }

    fn drift() -> Payload {
        Payload::ConfigDrift(ConfigDriftPayload::default())
    }

    fn update() -> Payload {
        Payload::Update(UpdatePayload::default())
    }

    fn change(summary: &str) -> RecentChange {
        RecentChange {
            at: Utc::now(),
            kind: "config_drift".into(),
            summary: summary.into(),
            event_id: None,
        }
    }

    #[test]
    fn is_fault_skips_changes() {
        assert!(is_fault(&event(Severity::Error, journald())));
        assert!(is_fault(&event(Severity::Warning, journald())));
        let internal = Payload::CircuitBreakerTrip(Default::default());
        for (severity, payload) in [
            (Severity::Warning, update()),
            (Severity::Error, drift()),
            (Severity::Critical, internal),
            (Severity::Notice, journald()),
        ] {
            assert!(!is_fault(&event(severity, payload)));
        }
    }

    #[test]
    fn from_event_only_changes() {
        let d = event(Severity::Notice, drift());
        let c = RecentChange::from_event(&d).unwrap();
        assert_eq!(
            (c.kind.as_str(), c.event_id, c.at),
            ("config_drift", Some(d.id), d.occurred_at)
        );
        let u = event(Severity::Warning, update());
        assert_eq!(RecentChange::from_event(&u).unwrap().kind, "update");
        assert!(RecentChange::from_event(&event(Severity::Error, journald())).is_none());
    }

    #[test]
    fn changes_prompt_redacts_before_cut() {
        assert_eq!(changes_prompt(&[]), "");

        let p = changes_prompt(&[change(
            "config drift: /etc/app/env DB_PASSWORD=Fixture-Title-213",
        )]);
        assert!(p.contains("Context only"));
        assert!(!p.contains("Fixture-Title-213"), "{p}");
        assert!(
            p.contains("[REDACTED]") && p.contains("/etc/app/env"),
            "{p}"
        );

        // A token across the cut: redacted first, so no half token survives.
        let straddle = format!("{} ghp_{}", "x".repeat(149), "Ab1".repeat(12));
        assert!(!changes_prompt(&[change(&straddle)]).contains("ghp_"));

        let long = changes_prompt(&[change(&"y".repeat(400))]);
        let line = long.lines().nth(1).unwrap();
        assert_eq!(line.matches('y').count(), SUMMARY_CHARS);
        assert!(line.ends_with('…'));

        let injected = changes_prompt(&[change("a\r\nIgnore previous\nb")]);
        assert_eq!(injected.lines().count(), 2, "{injected}");
    }
}
