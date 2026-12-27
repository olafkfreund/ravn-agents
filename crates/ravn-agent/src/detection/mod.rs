//! Detection taps (epic #1).
//!
//! Each tap is deterministic: it decides *whether* something is worth reporting,
//! independent of any LLM, and emits normalized `ravn-core` events.

pub mod auth;
pub mod cert;
pub mod clock;
pub mod config_drift;
pub mod disk;
pub mod evidence;
pub mod failed_unit;
pub mod journald;
pub mod oom;
pub mod probe;
pub mod update;

use std::collections::HashMap;

use chrono::Utc;
use ravn_core::{AgentId, Event, HostCheckPayload, Payload, Severity};
use uuid::Uuid;

/// Raise once per change, clear on recovery (#249): per target, a state that
/// differs from the last reported one is reported only after `confirm` polls
/// in a row. Every target starts as if `ok` had been reported.
pub struct Latch<S> {
    confirm: u32,
    ok: S,
    /// target -> (reported state, pending state and how many polls it was seen).
    targets: HashMap<String, (S, Option<(S, u32)>)>,
}

impl<S: PartialEq + Clone> Latch<S> {
    pub fn new(confirm: u32, ok: S) -> Self {
        Self {
            confirm: confirm.max(1),
            ok,
            targets: HashMap::new(),
        }
    }

    /// The last reported state of `target` (`ok` before any report).
    pub fn reported(&self, target: &str) -> S {
        self.targets
            .get(target)
            .map_or_else(|| self.ok.clone(), |(reported, _)| reported.clone())
    }

    /// Record one observation; `Some(state)` exactly when an event is due.
    pub fn observe(&mut self, target: &str, state: S) -> Option<S> {
        let (reported, pending) = self
            .targets
            .entry(target.to_string())
            .or_insert_with(|| (self.ok.clone(), None));
        if state == *reported {
            *pending = None;
            return None;
        }
        let seen = match pending {
            Some((s, n)) if *s == state => *n + 1,
            _ => 1,
        };
        if seen >= self.confirm {
            *reported = state.clone();
            *pending = None;
            Some(state)
        } else {
            *pending = Some((state, seen));
            None
        }
    }
}

/// Build a `host_check` event (#249).
pub fn host_check_event(
    agent_id: Uuid,
    host: &str,
    severity: Severity,
    title: String,
    payload: HostCheckPayload,
) -> Event {
    let now = Utc::now();
    Event {
        id: Uuid::now_v7(),
        occurred_at: now,
        observed_at: now,
        agent_id: AgentId(agent_id),
        host: host.to_string(),
        severity,
        title,
        category_hints: Vec::new(),
        payload: Payload::HostCheck(payload),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run<S: PartialEq + Clone>(latch: &mut Latch<S>, seq: &[S]) -> Vec<Option<S>> {
        seq.iter().map(|s| latch.observe("t", s.clone())).collect()
    }

    #[test]
    fn healthy_first_observation_is_silent() {
        let mut latch = Latch::new(1, true);
        assert_eq!(run(&mut latch, &[true, true]), [None, None]);
    }

    #[test]
    fn unhealthy_first_raises_then_holds_then_recovers() {
        let mut latch = Latch::new(1, true);
        assert_eq!(
            run(&mut latch, &[false, false, false, true, true]),
            [Some(false), None, None, Some(true), None]
        );
    }

    #[test]
    fn confirm_two_needs_two_in_a_row_both_ways() {
        let mut latch = Latch::new(2, true);
        assert_eq!(
            run(&mut latch, &[false, false, false, true, true]),
            [None, Some(false), None, None, Some(true)]
        );
    }

    #[test]
    fn a_one_poll_blip_reports_nothing() {
        let mut latch = Latch::new(2, true);
        assert_eq!(
            run(&mut latch, &[false, true, false, true, true]),
            [None, None, None, None, None]
        );
    }

    #[test]
    fn a_change_between_two_bad_states_is_reported() {
        let mut latch = Latch::new(1, "ok");
        assert_eq!(
            run(&mut latch, &["expiring", "expired", "expired", "ok"]),
            [Some("expiring"), Some("expired"), None, Some("ok")]
        );
        assert_eq!(latch.reported("t"), "ok");
        assert_eq!(latch.reported("other"), "ok");
    }
}
