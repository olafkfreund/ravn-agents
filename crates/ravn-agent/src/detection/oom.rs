//! Kernel OOM kills from the journal (#249).
//!
//! The kernel logs `Out of memory: Killed process <pid> (<name>) ...` (or
//! `Memory cgroup out of memory: ...`). Only `_TRANSPORT=kernel` is matched:
//! journald sets it, so a userspace process cannot forge it the way it can set
//! `SYSLOG_IDENTIFIER`.

use chrono::{TimeZone, Utc};
use ravn_core::{AgentId, Event, OomKillPayload, Payload, Severity};
use serde_json::{Map, Value};
use uuid::Uuid;

pub fn classify(rec: &Map<String, Value>, agent_id: Uuid, host: &str) -> Option<Event> {
    let field = |k: &str| rec.get(k).and_then(Value::as_str);
    if field("_TRANSPORT") != Some("kernel") {
        return None;
    }
    let message = field("MESSAGE")?;
    let (_, rest) = message.split_once("Killed process ")?;
    let (pid, rest) = rest.split_once(" (")?;
    let (process, _) = rest.split_once(')')?;
    let pid: Option<u32> = pid.parse().ok();

    let occurred_at = field("__REALTIME_TIMESTAMP")
        .and_then(|t| t.parse::<i64>().ok())
        .and_then(|us| Utc.timestamp_micros(us).single())
        .unwrap_or_else(Utc::now);
    let pid_text = pid.map_or_else(|| "?".to_string(), |p| p.to_string());

    Some(Event {
        id: Uuid::now_v7(),
        occurred_at,
        observed_at: Utc::now(),
        agent_id: AgentId(agent_id),
        host: host.to_string(),
        severity: Severity::Error,
        title: format!("kernel OOM killed {process} (pid {pid_text})"),
        category_hints: Vec::new(),
        payload: Payload::OomKill(OomKillPayload {
            process: process.to_string(),
            pid,
            message: message.to_string(),
            extra: Default::default(),
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::journald::JournaldTap;
    use ravn_core::Source;

    /// The kernel line from a real host (#249).
    const GLOBAL: &str = "Out of memory: Killed process 1610336 (argocd-applicat) \
        total-vm:2216412kB, anon-rss:484212kB, file-rss:20kB, shmem-rss:0kB, \
        UID:999 pgtables:1696kB oom_score_adj:1000";
    const CGROUP: &str = "Memory cgroup out of memory: Killed process 4242 (java) \
        total-vm:100kB, anon-rss:50kB, file-rss:0kB, shmem-rss:0kB, UID:0 \
        pgtables:4kB oom_score_adj:0";

    fn record(transport: &str, message: &str) -> Map<String, Value> {
        [
            ("PRIORITY", "3"),
            ("_TRANSPORT", transport),
            ("SYSLOG_IDENTIFIER", "kernel"),
            ("MESSAGE", message),
            ("__REALTIME_TIMESTAMP", "1717405200000000"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), Value::from(*v)))
        .collect()
    }

    fn journald(oom_enable: bool, skip_kernel: bool) -> JournaldTap {
        JournaldTap {
            agent_id: Uuid::nil(),
            host: "h".into(),
            min_priority: 4,
            auth_enable: false,
            skip_kernel,
            oom_enable,
        }
    }

    #[test]
    fn the_real_kernel_line_is_an_oom_kill() {
        let ev = classify(&record("kernel", GLOBAL), Uuid::nil(), "h").expect("oom");
        assert_eq!(ev.source(), Source::OomKill);
        assert_eq!(ev.severity, Severity::Error);
        assert_eq!(ev.title, "kernel OOM killed argocd-applicat (pid 1610336)");
        match ev.payload {
            Payload::OomKill(p) => {
                assert_eq!(p.process, "argocd-applicat");
                assert_eq!(p.pid, Some(1610336));
                assert_eq!(p.message, GLOBAL);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_cgroup_line_matches() {
        let ev = classify(&record("kernel", CGROUP), Uuid::nil(), "h").expect("oom");
        assert_eq!(ev.title, "kernel OOM killed java (pid 4242)");
    }

    #[test]
    fn a_userspace_copy_is_not_an_oom_kill() {
        assert!(classify(&record("syslog", GLOBAL), Uuid::nil(), "h").is_none());
        assert!(classify(&record("journal", GLOBAL), Uuid::nil(), "h").is_none());
        // Other kernel lines are not OOM kills.
        assert!(classify(&record("kernel", "usb 1-1: new device"), Uuid::nil(), "h").is_none());
    }

    #[test]
    fn journald_tap_routes_oom_and_respects_skip_kernel() {
        let rec = record("kernel", GLOBAL);
        let on = journald(true, false).classify(&rec).expect("event");
        assert_eq!(on.source(), Source::OomKill);
        // Off: the old generic journald event.
        let off = journald(false, false).classify(&rec).expect("event");
        assert_eq!(off.source(), Source::Journald);
        // skip_kernel suppresses it too.
        assert!(journald(true, true).classify(&rec).is_none());
        // A userspace copy stays a generic journald line.
        let copy = journald(true, false)
            .classify(&record("syslog", GLOBAL))
            .expect("event");
        assert_eq!(copy.source(), Source::Journald);
    }
}
