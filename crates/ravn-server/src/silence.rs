//! Operator silences and maintenance windows (#233).
//!
//! A silence quiets the notifications of what it matches and holds a matched
//! policy `auto` for a human; it never makes Ravn do more. Events are still
//! stored, marked with `silenced_by`.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// What a silence matches. Every present field must match; unknown keys are
/// refused so a typo cannot widen a silence.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Matchers {
    /// Glob on the host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Exact agent labels, all of them required.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    /// Glob on the matched template id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    /// Glob on the stored event source, such as `failed_unit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Glob on `payload.namespace`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
}

/// A silence, or a maintenance window (host and labels only).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    #[default]
    Silence,
    Maintenance,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Silence => "silence",
            Kind::Maintenance => "maintenance",
        }
    }
}

/// A stored silence.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Silence {
    pub id: Uuid,
    pub kind: String,
    pub matchers: sqlx::types::Json<Matchers>,
    pub starts_at: DateTime<Utc>,
    pub ends_at: DateTime<Utc>,
    pub reason: String,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// The body of a create or a replace.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SilenceSpec {
    #[serde(default)]
    pub kind: Kind,
    pub matchers: Matchers,
    pub starts_at: Option<DateTime<Utc>>,
    pub ends_at: DateTime<Utc>,
    pub reason: String,
}

/// What a silence is matched against: an event, or a remediation of one.
#[derive(Clone, Copy, Debug)]
pub struct Subject<'a> {
    pub host: &'a str,
    pub source: &'a str,
    pub template: Option<&'a str>,
    pub namespace: Option<&'a str>,
    pub labels: &'a BTreeMap<String, String>,
}

/// A glob, label key or label value is at most this long (a DNS name).
const MAX_FIELD: usize = 253;
const MAX_REASON: usize = 1000;
/// A forgotten silence expires within a week.
const MAX_SPAN: chrono::Duration = chrono::Duration::days(7);

impl Matchers {
    /// The #230 policy-scope rules: an absent field matches anything, and a
    /// `template` or `namespace` matcher needs the subject to have one.
    fn matches(&self, s: &Subject<'_>) -> bool {
        let glob = |g: &Option<String>, v: Option<&str>| {
            g.as_deref()
                .is_none_or(|g| v.is_some_and(|v| crate::policy::glob_match(g, v)))
        };
        glob(&self.host, Some(s.host))
            && glob(&self.source, Some(s.source))
            && glob(&self.template, s.template)
            && glob(&self.namespace, s.namespace)
            && self.labels.iter().all(|(k, v)| s.labels.get(k) == Some(v))
    }

    fn is_empty(&self) -> bool {
        self == &Matchers::default()
    }

    pub fn uses_labels(&self) -> bool {
        !self.labels.is_empty()
    }
}

impl SilenceSpec {
    /// Apply the matcher and window rules (D2, D3) and trim `reason`. An empty
    /// `starts_at` stays empty so the database clock fills it, not this one.
    /// The error is the 400 message.
    pub fn validate(&mut self, now: DateTime<Utc>) -> Result<(), String> {
        let m = &self.matchers;
        if m.is_empty() {
            return Err(
                "a silence needs at least one matcher (use /api/control to freeze the fleet)"
                    .into(),
            );
        }
        if self.kind == Kind::Maintenance
            && (m.template.is_some() || m.source.is_some() || m.namespace.is_some())
        {
            return Err("a maintenance window matches on host and labels only".into());
        }
        let fields = [&m.host, &m.template, &m.source, &m.namespace];
        let values = fields
            .into_iter()
            .flatten()
            .chain(m.labels.iter().flat_map(|(k, v)| [k, v]));
        for value in values {
            if value.is_empty() || value.chars().count() > MAX_FIELD {
                return Err(format!(
                    "each matcher glob, label key and value must be 1 to {MAX_FIELD} characters"
                ));
            }
        }
        self.reason = self.reason.trim().to_string();
        if self.reason.is_empty() || self.reason.chars().count() > MAX_REASON {
            return Err(format!("the reason must be 1 to {MAX_REASON} characters"));
        }
        let starts_at = self.starts_at.unwrap_or(now);
        if self.ends_at <= now || self.ends_at <= starts_at {
            return Err("ends_at must be later than now and than starts_at".into());
        }
        if self.ends_at - starts_at > MAX_SPAN {
            return Err("a silence lasts at most 7 days; create a new one to extend it".into());
        }
        Ok(())
    }
}

/// The first silence that matches, from a list in `starts_at, id` order.
pub fn first_match(silences: &[Silence], s: &Subject<'_>) -> Option<Uuid> {
    silences
        .iter()
        .find(|x| x.matchers.matches(s))
        .map(|x| x.id)
}

/// Whether matching needs the agent's labels.
pub fn any_uses_labels(silences: &[Silence]) -> bool {
    silences.iter().any(|x| x.matchers.uses_labels())
}

/// The silence that quiets this event at ingest, read fresh (no cache, D6).
pub async fn check_event(
    state: &crate::state::AppState,
    event: &ravn_core::Event,
) -> anyhow::Result<Option<Uuid>> {
    let rules = state.rules.snapshot();
    let active = crate::db::active_silences(&state.pool).await?;
    if active.is_empty() {
        return Ok(None);
    }
    let labels = if any_uses_labels(&active) {
        crate::db::agent_labels(&state.pool, event.agent_id.0).await?
    } else {
        BTreeMap::new()
    };
    let source = crate::db::enum_str(&event.source());
    let subject = Subject {
        host: &event.host,
        source: &source,
        template: rules.templates.match_event(event).map(|t| t.id.as_str()),
        namespace: crate::remediation::event_field(event, "payload.namespace"),
        labels: &labels,
    };
    Ok(first_match(&active, &subject))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn subject<'a>(labels: &'a BTreeMap<String, String>) -> Subject<'a> {
        Subject {
            host: "web-1",
            source: "failed_unit",
            template: Some("restart-unit"),
            namespace: None,
            labels,
        }
    }

    fn m(json: serde_json::Value) -> Matchers {
        serde_json::from_value(json).unwrap()
    }

    fn spec(kind: Kind, matchers: serde_json::Value, ends_in: Duration) -> SilenceSpec {
        SilenceSpec {
            kind,
            matchers: m(matchers),
            starts_at: None,
            ends_at: now() + ends_in,
            reason: "patching".into(),
        }
    }

    fn now() -> DateTime<Utc> {
        "2030-01-01T00:00:00Z".parse().unwrap()
    }

    fn silence(id: u128, matchers: serde_json::Value) -> Silence {
        Silence {
            id: Uuid::from_u128(id),
            kind: "silence".into(),
            matchers: sqlx::types::Json(m(matchers)),
            starts_at: now(),
            ends_at: now() + Duration::hours(1),
            reason: "r".into(),
            created_by: "a".into(),
            created_at: now(),
            updated_at: now(),
        }
    }

    #[test]
    fn matchers_match_and_combine() {
        let labels = BTreeMap::from([("env".to_string(), "prod".to_string())]);
        let s = subject(&labels);
        let yes = |j| assert!(m(j).matches(&s));
        let no = |j| assert!(!m(j).matches(&s));
        yes(serde_json::json!({"host": "web-*"}));
        no(serde_json::json!({"host": "db-*"}));
        yes(serde_json::json!({"source": "failed_*"}));
        yes(serde_json::json!({"template": "restart-*"}));
        yes(serde_json::json!({"labels": {"env": "prod"}}));
        no(serde_json::json!({"labels": {"env": "prod", "tier": "web"}}));
        yes(serde_json::json!({"host": "web-*", "labels": {"env": "prod"}}));
        no(serde_json::json!({"host": "web-*", "source": "kube_*"}));
        // A missing namespace or template never matches a matcher on it.
        no(serde_json::json!({"namespace": "*"}));
        let untemplated = Subject {
            template: None,
            ..s
        };
        assert!(!m(serde_json::json!({"template": "*"})).matches(&untemplated));
        let namespaced = Subject {
            namespace: Some("shop"),
            ..s
        };
        assert!(m(serde_json::json!({"namespace": "sh*"})).matches(&namespaced));
    }

    #[test]
    fn empty_matchers_are_refused() {
        let err = spec(Kind::Silence, serde_json::json!({}), Duration::hours(1))
            .validate(now())
            .unwrap_err();
        assert!(err.contains("at least one matcher"), "{err}");
    }

    #[test]
    fn maintenance_takes_host_and_labels_only() {
        let hour = Duration::hours(1);
        for bad in [
            serde_json::json!({"template": "x"}),
            serde_json::json!({"host": "h", "source": "x"}),
            serde_json::json!({"namespace": "x"}),
        ] {
            let err = spec(Kind::Maintenance, bad, hour)
                .validate(now())
                .unwrap_err();
            assert!(err.contains("host and labels only"), "{err}");
        }
        let mut ok = spec(
            Kind::Maintenance,
            serde_json::json!({"host": "h", "labels": {"env": "prod"}}),
            hour,
        );
        assert_eq!(ok.validate(now()), Ok(()));
        assert_eq!(ok.starts_at, None, "the database clock fills it (D3)");
    }

    #[test]
    fn window_is_bounded() {
        let host = || serde_json::json!({"host": "h"});
        let check = |s: &mut SilenceSpec| s.validate(now());
        assert!(check(&mut spec(Kind::Silence, host(), Duration::seconds(-1))).is_err());
        let mut before_start = spec(Kind::Silence, host(), Duration::hours(1));
        before_start.starts_at = Some(now() + Duration::hours(2));
        assert!(check(&mut before_start).is_err());
        let week = Duration::days(7);
        assert!(check(&mut spec(
            Kind::Silence,
            host(),
            week + Duration::seconds(1)
        ))
        .is_err());
        assert_eq!(check(&mut spec(Kind::Silence, host(), week)), Ok(()));
        // A scheduled window counts its span from its own start.
        let mut later = spec(Kind::Silence, host(), week + Duration::days(1));
        later.starts_at = Some(now() + Duration::days(1));
        assert_eq!(check(&mut later), Ok(()));
    }

    #[test]
    fn blank_reason_and_long_globs_are_refused() {
        let hour = Duration::hours(1);
        let mut blank = spec(Kind::Silence, serde_json::json!({"host": "h"}), hour);
        blank.reason = "   ".into();
        assert!(blank.validate(now()).unwrap_err().contains("reason"));
        let mut long = spec(Kind::Silence, serde_json::json!({"host": "h"}), hour);
        long.reason = "x".repeat(1001);
        assert!(long.validate(now()).is_err());
        let glob = "a".repeat(254);
        for bad in [
            serde_json::json!({"host": glob}),
            serde_json::json!({"host": ""}),
            serde_json::json!({"labels": {"": "v"}}),
            serde_json::json!({"labels": {"k": ""}}),
        ] {
            let err = spec(Kind::Silence, bad, hour).validate(now()).unwrap_err();
            assert!(err.contains("1 to 253"), "{err}");
        }
        let mut trimmed = spec(Kind::Silence, serde_json::json!({"host": "h"}), hour);
        trimmed.reason = "  patching  ".into();
        trimmed.validate(now()).unwrap();
        assert_eq!(trimmed.reason, "patching");
    }

    #[test]
    fn unknown_matcher_key_is_refused() {
        let err = serde_json::from_value::<Matchers>(serde_json::json!({"hots": "h"})).unwrap_err();
        assert!(err.to_string().contains("unknown field"), "{err}");
        assert!(serde_json::from_value::<SilenceSpec>(serde_json::json!({
            "matchers": {"host": "h"}, "ends_at": "2030-01-01T01:00:00Z",
            "reason": "r", "until": "x"
        }))
        .is_err());
    }

    #[test]
    fn first_match_takes_the_earliest() {
        let labels = BTreeMap::new();
        let s = subject(&labels);
        let list = [
            silence(1, serde_json::json!({"host": "db-*"})),
            silence(2, serde_json::json!({"host": "web-*"})),
            silence(3, serde_json::json!({"host": "*"})),
        ];
        assert_eq!(first_match(&list, &s), Some(Uuid::from_u128(2)));
        assert_eq!(first_match(&list[..1], &s), None);
        assert!(!any_uses_labels(&list));
        assert!(any_uses_labels(&[silence(
            4,
            serde_json::json!({"labels": {"a": "b"}})
        )]));
    }
}
