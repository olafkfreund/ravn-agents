//! Failed-unit detection via D-Bus (#10).
//!
//! Watches systemd unit state over D-Bus (`zbus`) and emits an event when a
//! unit enters `failed`. We poll `ListUnits` on a short interval and diff
//! against the previously-failed set — robust and far simpler than subscribing
//! to per-unit PropertiesChanged signals. For each new failure we attach the
//! systemd `Result` (e.g. `exit-code`, `oom-kill`) and recent journal lines.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use anyhow::Context;
use chrono::Utc;
use ravn_core::{AgentId, Event, FailedUnitPayload, JournaldPayload, Message, Payload, Severity};
use serde::Deserialize;
use tokio::process::Command;
use tokio::sync::mpsc::Sender;
use uuid::Uuid;
use zbus::zvariant::{OwnedObjectPath, Type};
use zbus::{proxy, Connection, Proxy};

/// One row of `org.freedesktop.systemd1.Manager.ListUnits` (`a(ssssssouso)`).
/// All ten fields are required to match the D-Bus signature; several aren't
/// read but must be present for positional deserialization.
#[derive(Debug, Clone, Deserialize, Type)]
#[allow(dead_code)]
pub struct UnitStatus {
    pub name: String,
    pub description: String,
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
    pub followed: String,
    pub unit_path: OwnedObjectPath,
    pub job_id: u32,
    pub job_type: String,
    pub job_path: OwnedObjectPath,
}

#[proxy(
    interface = "org.freedesktop.systemd1.Manager",
    default_service = "org.freedesktop.systemd1",
    default_path = "/org/freedesktop/systemd1"
)]
trait Manager {
    fn list_units(&self) -> zbus::Result<Vec<UnitStatus>>;
}

/// Polls systemd over D-Bus for units entering the failed state.
pub struct FailedUnitTap {
    pub agent_id: Uuid,
    pub host: String,
    /// Use the per-user systemd manager (session bus) instead of the system one.
    pub user_bus: bool,
    pub poll_interval: Duration,
    /// A unit must stay `failed` continuously for at least this long before an
    /// event is emitted. Suppresses brief blips that systemd's own `Restart=`
    /// (or a planned restart) recovers before it matters. Zero = emit on the
    /// first observation (the original behaviour).
    pub grace: Duration,
}

impl FailedUnitTap {
    /// Poll until the receiver is gone, reconnecting with backoff when the bus
    /// connection cannot be made or is lost (#201).
    pub async fn run(&self, tx: Sender<Message>) {
        // Outlives a reconnect, so a unit already reported is not reported again.
        let mut tracker = GraceTracker::new();
        let mut retry = Retry::default();
        loop {
            let started = Instant::now();
            let Err(error) = self.poll(&tx, &mut tracker).await else {
                return; // receiver gone: shutting down
            };
            let (delay, report) = retry.failed(started.elapsed(), self.poll_interval);
            let error = format!("{error:#}");
            tracing::error!(%error, retry_in_secs = delay.as_secs(), "failed-unit tap stopped; retrying");
            // One event per outage, so the control plane shows detection is down.
            if report && tx.send(Message::new(self.down_event(&error))).await.is_err() {
                return;
            }
            // `poll` cannot see a closed receiver while the bus is unreachable.
            if tx.is_closed() {
                return;
            }
            tokio::time::sleep(delay).await;
        }
    }

    /// One bus connection: connect, then poll until it fails or the receiver is gone.
    async fn poll(&self, tx: &Sender<Message>, tracker: &mut GraceTracker) -> anyhow::Result<()> {
        let conn = if self.user_bus {
            Connection::session().await
        } else {
            Connection::system().await
        }
        .context("connecting to D-Bus")?;

        let manager = ManagerProxy::new(&conn).await.context("systemd manager proxy")?;
        let mut ticker = tokio::time::interval(self.poll_interval);
        tracing::info!(
            user_bus = self.user_bus,
            grace_secs = self.grace.as_secs(),
            "failed-unit tap polling"
        );

        loop {
            ticker.tick().await;
            if tx.is_closed() {
                return Ok(());
            }

            // A lost bus never comes back on this connection: reconnect.
            let units = manager.list_units().await.context("ListUnits")?;

            let current_failed: HashSet<String> = units
                .iter()
                .filter(|u| u.active_state == "failed")
                .map(|u| u.name.clone())
                .collect();

            // Only units that stayed `failed` for the whole grace window are
            // emitted (exactly once); a unit that recovered in time is dropped.
            let to_emit = tracker.observe(&current_failed, Instant::now(), self.grace);
            if to_emit.is_empty() {
                continue;
            }
            let by_name: HashMap<&str, &UnitStatus> =
                units.iter().map(|u| (u.name.as_str(), u)).collect();
            for name in to_emit {
                let Some(unit) = by_name.get(name.as_str()) else {
                    continue; // vanished between observation and emit; skip
                };
                let result = unit_result(&conn, &unit.unit_path)
                    .await
                    .unwrap_or_else(|| unit.sub_state.clone());
                let recent_log = recent_log(&unit.name, self.user_bus).await;
                let event = self.build_event(&unit.name, result, recent_log, &unit.active_state);
                if tx.send(Message::new(event)).await.is_err() {
                    return Ok(());
                }
            }
        }
    }

    fn down_event(&self, error: &str) -> Event {
        let now = Utc::now();
        Event {
            id: Uuid::now_v7(),
            occurred_at: now,
            observed_at: now,
            agent_id: AgentId(self.agent_id),
            host: self.host.clone(),
            severity: Severity::Error,
            title: "failed-unit detection is down".to_string(),
            category_hints: Vec::new(),
            payload: Payload::Journald(JournaldPayload {
                unit: Some("ravnd.service".to_string()),
                priority: Some(3),
                message: format!("failed-unit tap stopped, retrying: {error}"),
                ..Default::default()
            }),
        }
    }

    fn build_event(&self, unit: &str, result: String, recent_log: Vec<String>, active_state: &str) -> Event {
        let now = Utc::now();
        let mut payload = FailedUnitPayload {
            unit: unit.to_string(),
            result,
            recent_log,
            extra: Default::default(),
        };
        payload
            .extra
            .insert("active_state".to_string(), active_state.into());

        Event {
            id: Uuid::now_v7(),
            occurred_at: now,
            observed_at: now,
            agent_id: AgentId(self.agent_id),
            host: self.host.clone(),
            severity: Severity::Error,
            title: format!("unit failed: {unit}"),
            category_hints: Vec::new(),
            payload: Payload::FailedUnit(payload),
        }
    }
}

/// Longest wait between reconnects.
const RETRY_MAX: Duration = Duration::from_secs(60);
/// A connection that lasted this long ends the outage: the next failure starts over.
const HEALTHY_RUN: Duration = Duration::from_secs(60);

/// Reconnect backoff. Pure, like [`GraceTracker`]: the caller passes how long
/// the failed attempt ran.
#[derive(Default)]
struct Retry {
    failures: u32,
}

impl Retry {
    /// Returns the wait before the next attempt (`base` doubling to
    /// [`RETRY_MAX`]) and whether to report the outage: once, on its second
    /// failure, so a single lost connection that reconnects raises no event.
    fn failed(&mut self, ran_for: Duration, base: Duration) -> (Duration, bool) {
        if ran_for >= HEALTHY_RUN {
            self.failures = 0;
        }
        self.failures += 1;
        let delay = base.saturating_mul(1 << (self.failures - 1).min(16)).min(RETRY_MAX);
        (delay, self.failures == 2)
    }
}

/// Tracks how long each unit has been continuously `failed` so the tap emits
/// only once a failure has persisted for the grace window — and exactly once per
/// failure episode. Pure: the caller injects `now`, so it is fully unit-testable.
#[derive(Default)]
struct GraceTracker {
    /// Failed units still inside their grace window: name -> first time seen failed.
    pending: HashMap<String, Instant>,
    /// Units already emitted for, while they remain failed (dedup guard).
    emitted: HashSet<String>,
}

impl GraceTracker {
    fn new() -> Self {
        Self::default()
    }

    /// Reconcile against the set of currently-`failed` unit names and return the
    /// units that have now been continuously failed for at least `grace` and have
    /// not yet been emitted. A unit that recovers before `grace` elapses is
    /// dropped silently; if it fails again later it re-arms. `grace == 0` emits on
    /// first observation (the original behaviour).
    fn observe(
        &mut self,
        current_failed: &HashSet<String>,
        now: Instant,
        grace: Duration,
    ) -> Vec<String> {
        // Forget units that have recovered: clears both a pending grace timer and
        // a prior emission, so a future failure of the same unit fires again.
        self.pending.retain(|name, _| current_failed.contains(name));
        self.emitted.retain(|name| current_failed.contains(name));

        let mut to_emit = Vec::new();
        for name in current_failed {
            if self.emitted.contains(name) {
                continue; // already emitted; still failed
            }
            let first_seen = *self.pending.entry(name.clone()).or_insert(now);
            if now.saturating_duration_since(first_seen) >= grace {
                self.pending.remove(name);
                self.emitted.insert(name.clone());
                to_emit.push(name.clone());
            }
        }
        to_emit
    }
}

/// Best-effort fetch of a unit's systemd `Result` property.
async fn unit_result(conn: &Connection, path: &OwnedObjectPath) -> Option<String> {
    let proxy = Proxy::new(
        conn,
        "org.freedesktop.systemd1",
        path.clone(),
        "org.freedesktop.systemd1.Service",
    )
    .await
    .ok()?;
    proxy.get_property::<String>("Result").await.ok()
}

/// Recent journal lines for a unit (context for the explanation).
async fn recent_log(unit: &str, user: bool) -> Vec<String> {
    let mut cmd = Command::new("journalctl");
    if user {
        cmd.arg("--user");
    }
    cmd.args(["-u", unit, "-n", "12", "-o", "cat", "--no-pager"]);
    match cmd.output().await {
        Ok(out) => String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::to_string)
            .collect(),
        Err(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(names: &[&str]) -> HashSet<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn retry_backs_off_and_reports_once_per_outage() {
        let base = Duration::from_secs(5);
        let mut r = Retry::default();
        let got: Vec<(u64, bool)> = (0..6)
            .map(|_| r.failed(Duration::ZERO, base))
            .map(|(d, report)| (d.as_secs(), report))
            .collect();
        assert_eq!(
            got,
            vec![(5, false), (10, true), (20, false), (40, false), (60, false), (60, false)]
        );
        // A connection that held ends the outage: start over, report again.
        assert_eq!(r.failed(HEALTHY_RUN, base), (base, false));
        assert_eq!(r.failed(Duration::ZERO, base), (Duration::from_secs(10), true));
    }

    #[tokio::test]
    async fn unreachable_bus_is_retried_and_reported_once() {
        // No bus here; this is the only test that touches this variable.
        std::env::set_var("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/ravn-test-bus");
        let tap = FailedUnitTap {
            agent_id: Uuid::now_v7(),
            host: "host-1".into(),
            user_bus: true,
            poll_interval: Duration::from_millis(10),
            grace: Duration::ZERO,
        };
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let task = tokio::spawn(async move { tap.run(tx).await });

        let message = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("no event after two failed connections")
            .expect("tap ended");
        assert_eq!(message.event.title, "failed-unit detection is down");
        let Payload::Journald(p) = &message.event.payload else {
            panic!("unexpected payload")
        };
        // The whole chain, not only the top context.
        assert!(p.message.contains("connecting to D-Bus: "), "{}", p.message);
        // Later failures of the same outage are retried but not reported again.
        assert!(tokio::time::timeout(Duration::from_millis(300), rx.recv()).await.is_err());
        assert!(!task.is_finished(), "the tap must keep retrying");
        // With the receiver gone it stops, even though the bus never came back.
        drop(rx);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the tap must stop once the receiver is gone")
            .unwrap();
    }

    #[test]
    fn grace_zero_emits_on_first_observation() {
        let mut t = GraceTracker::new();
        let now = Instant::now();
        assert_eq!(
            t.observe(&set(&["nginx.service"]), now, Duration::ZERO),
            vec!["nginx.service".to_string()]
        );
    }

    #[test]
    fn still_failed_unit_is_not_re_emitted() {
        let mut t = GraceTracker::new();
        let t0 = Instant::now();
        assert_eq!(t.observe(&set(&["a.service"]), t0, Duration::ZERO).len(), 1);
        // Next poll, still failed -> no re-emit.
        assert!(t
            .observe(&set(&["a.service"]), t0 + Duration::from_secs(5), Duration::ZERO)
            .is_empty());
    }

    #[test]
    fn brief_failure_then_recovery_is_suppressed() {
        let mut t = GraceTracker::new();
        let grace = Duration::from_secs(15);
        let t0 = Instant::now();
        // Seen failed, but inside the grace window -> not yet emitted.
        assert!(t.observe(&set(&["flap.service"]), t0, grace).is_empty());
        // Recovered before the window elapsed -> dropped, never emitted.
        assert!(t.observe(&set(&[]), t0 + Duration::from_secs(5), grace).is_empty());
        // And nothing fires later either — the timer was cleared on recovery.
        assert!(t.observe(&set(&[]), t0 + Duration::from_secs(30), grace).is_empty());
    }

    #[test]
    fn persistent_failure_emits_once_after_grace() {
        let mut t = GraceTracker::new();
        let grace = Duration::from_secs(15);
        let t0 = Instant::now();
        assert!(t.observe(&set(&["down.service"]), t0, grace).is_empty()); // within window
        assert!(t
            .observe(&set(&["down.service"]), t0 + Duration::from_secs(10), grace)
            .is_empty()); // still within
        assert_eq!(
            t.observe(&set(&["down.service"]), t0 + Duration::from_secs(15), grace),
            vec!["down.service".to_string()]
        );
        // Not again while it stays failed.
        assert!(t
            .observe(&set(&["down.service"]), t0 + Duration::from_secs(20), grace)
            .is_empty());
    }

    #[test]
    fn recovery_then_refailure_re_arms_and_emits_again() {
        let mut t = GraceTracker::new();
        let grace = Duration::from_secs(10);
        let t0 = Instant::now();
        assert!(t.observe(&set(&["svc.service"]), t0, grace).is_empty());
        assert_eq!(
            t.observe(&set(&["svc.service"]), t0 + Duration::from_secs(10), grace).len(),
            1
        );
        // Recovers, then fails again -> a fresh grace window, emits again after it.
        assert!(t.observe(&set(&[]), t0 + Duration::from_secs(15), grace).is_empty());
        assert!(t
            .observe(&set(&["svc.service"]), t0 + Duration::from_secs(20), grace)
            .is_empty());
        assert_eq!(
            t.observe(&set(&["svc.service"]), t0 + Duration::from_secs(30), grace).len(),
            1
        );
    }
}
