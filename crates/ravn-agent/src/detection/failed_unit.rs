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
    /// Attach the read-only evidence bundle to each event (#251).
    pub evidence: bool,
}

impl FailedUnitTap {
    /// Poll until the receiver is gone, reconnecting with backoff when the bus
    /// connection cannot be made or is lost (#201).
    pub async fn run(&self, tx: Sender<Message>) {
        // Outlives a reconnect, so a unit already reported is not reported again.
        let mut tracker = GraceTracker::new();
        let mut retry = Retry::default();
        loop {
            let Err(error) = self.poll(&tx, &mut tracker, &mut retry).await else {
                return; // receiver gone: shutting down
            };
            let (delay, report) = retry.failed(self.poll_interval);
            let error = format!("{error:#}");
            tracing::error!(%error, retry_in_secs = delay.as_secs(), "failed-unit tap stopped; retrying");
            // So the control plane shows detection is down; `poll` reports the recovery.
            if report {
                let message = format!("failed-unit tap stopped, retrying: {error}");
                let event =
                    self.tap_event(Severity::Error, 3, "failed-unit detection is down", message);
                if tx.send(Message::new(event)).await.is_err() {
                    return;
                }
            }
            // `poll` cannot see a closed receiver while the bus is unreachable.
            if tx.is_closed() {
                return;
            }
            tokio::time::sleep(delay).await;
        }
    }

    /// One bus connection: connect, then poll until it fails or the receiver is gone.
    async fn poll(
        &self,
        tx: &Sender<Message>,
        tracker: &mut GraceTracker,
        retry: &mut Retry,
    ) -> anyhow::Result<()> {
        let conn = if self.user_bus {
            Connection::session().await
        } else {
            Connection::system().await
        }
        .context("connecting to D-Bus")?;

        let manager = ManagerProxy::new(&conn)
            .await
            .context("systemd manager proxy")?;
        let mut ticker = tokio::time::interval(self.poll_interval);
        tracing::info!(
            user_bus = self.user_bus,
            grace_secs = self.grace.as_secs(),
            "failed-unit tap polling"
        );

        // Set by the first successful poll: connecting is not healthy time (#205).
        let mut healthy_since = None;
        loop {
            ticker.tick().await;
            if tx.is_closed() {
                return Ok(());
            }

            // A lost bus never comes back on this connection: reconnect.
            let units = manager.list_units().await.context("ListUnits")?;
            if retry.polled(healthy_since.get_or_insert_with(Instant::now).elapsed()) {
                tracing::info!("failed-unit tap recovered");
                let message = "failed-unit tap polling again".to_string();
                let event = self.tap_event(
                    Severity::Info,
                    6,
                    "failed-unit detection recovered",
                    message,
                );
                if tx.send(Message::new(event)).await.is_err() {
                    return Ok(());
                }
            }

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
                let mut event =
                    self.build_event(&unit.name, result, recent_log, &unit.active_state);
                if self.evidence {
                    super::evidence::attach(&mut event, self.user_bus).await;
                }
                if tx.send(Message::new(event)).await.is_err() {
                    return Ok(());
                }
            }
        }
    }

    /// An event about the tap itself, shaped like a journal line of ravnd.service.
    fn tap_event(&self, severity: Severity, priority: u8, title: &str, message: String) -> Event {
        let now = Utc::now();
        Event {
            id: Uuid::now_v7(),
            occurred_at: now,
            observed_at: now,
            agent_id: AgentId(self.agent_id),
            host: self.host.clone(),
            severity,
            title: title.to_string(),
            category_hints: Vec::new(),
            payload: Payload::Journald(JournaldPayload {
                unit: Some("ravnd.service".to_string()),
                priority: Some(priority),
                message,
                ..Default::default()
            }),
        }
    }

    fn build_event(
        &self,
        unit: &str,
        result: String,
        recent_log: Vec<String>,
        active_state: &str,
    ) -> Event {
        let now = Utc::now();
        let mut payload = FailedUnitPayload {
            unit: unit.to_string(),
            result,
            recent_log,
            evidence: Vec::new(),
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
/// A connection that polled this long ends the outage: the next failure starts over.
const HEALTHY_RUN: Duration = Duration::from_secs(60);

/// Reconnect backoff and the down and recovery reports. Pure, like
/// [`GraceTracker`]: the caller passes how long the connection has polled.
#[derive(Default)]
struct Retry {
    failures: u32,
    /// A down report is out and no recovery has followed it.
    down: bool,
}

impl Retry {
    /// Returns the wait before the next attempt (`base` doubling to
    /// [`RETRY_MAX`]) and whether to report detection down: from the second
    /// failure since the last healthy run, once until a recovery. So after a
    /// healthy run a single lost connection that reconnects raises no event.
    fn failed(&mut self, base: Duration) -> (Duration, bool) {
        self.failures += 1;
        let delay = base
            .saturating_mul(1 << (self.failures - 1).min(16))
            .min(RETRY_MAX);
        let report = self.failures >= 2 && !self.down;
        self.down |= report;
        (delay, report)
    }

    /// Call after each successful poll, with the time since the connection's
    /// first one. Returns whether to report recovery: once per down report.
    /// The failure count, and with it the backoff, starts over only after
    /// [`HEALTHY_RUN`], so a flapping bus cannot flood down and recovery events.
    fn polled(&mut self, healthy_for: Duration) -> bool {
        if healthy_for >= HEALTHY_RUN {
            self.failures = 0;
        }
        std::mem::take(&mut self.down)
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
        // Redacted at source: these lines leave the host (#251, #213).
        Ok(out) => ravn_core::redact(&String::from_utf8_lossy(&out.stdout))
            .lines()
            .map(str::to_string)
            .collect(),
        Err(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    fn set(names: &[&str]) -> HashSet<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn retry_backs_off_and_reports_once_per_outage() {
        let base = Duration::from_secs(5);
        let mut r = Retry::default();
        let got: Vec<(u64, bool)> = (0..6)
            .map(|_| r.failed(base))
            .map(|(d, report)| (d.as_secs(), report))
            .collect();
        assert_eq!(
            got,
            vec![
                (5, false),
                (10, true),
                (20, false),
                (40, false),
                (60, false),
                (60, false)
            ]
        );
        // A connection that polled long enough ends the outage: start over, report again.
        assert!(r.polled(HEALTHY_RUN));
        assert_eq!(r.failed(base), (base, false));
        assert_eq!(r.failed(base), (Duration::from_secs(10), true));
    }

    #[test]
    fn recovery_is_reported_once_per_down_report() {
        let base = Duration::from_secs(5);
        let short = HEALTHY_RUN - Duration::from_secs(1);
        let secs = Duration::from_secs;
        let mut r = Retry::default();
        // Nothing to recover from; one lost connection raises nothing.
        assert!(!r.polled(Duration::ZERO));
        assert_eq!(r.failed(base), (secs(5), false));
        assert!(!r.polled(short));
        assert_eq!(r.failed(base), (secs(10), true));
        // One recovery per down report.
        assert!(r.polled(Duration::ZERO));
        assert!(!r.polled(short));
        // A bus that fails again is reported again, with a growing wait.
        assert_eq!(r.failed(base), (secs(20), true));
        assert_eq!(r.failed(base), (secs(40), false));
        assert!(r.polled(short));
        assert_eq!(r.failed(base), (secs(60), true));
        // Only a healthy run starts over.
        assert!(r.polled(HEALTHY_RUN));
        assert_eq!(r.failed(base), (secs(5), false));
    }

    type UnitRow = (
        String,
        String,
        String,
        String,
        String,
        String,
        OwnedObjectPath,
        u32,
        String,
        OwnedObjectPath,
    );

    /// The two calls the tap makes, served on one connection without a bus daemon.
    struct FakeBus;

    #[zbus::interface(name = "org.freedesktop.DBus")]
    impl FakeBus {
        fn hello(&self) -> String {
            ":1.1".to_string()
        }
    }

    struct FakeSystemd(Arc<AtomicU32>);

    #[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
    impl FakeSystemd {
        fn list_units(&self) -> Vec<UnitRow> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Vec::new()
        }
    }

    #[tokio::test]
    async fn outage_and_recovery_are_each_reported_once() {
        // No bus here yet; this is the only test that touches this variable.
        let dir = std::env::temp_dir().join(format!("ravn-test-bus-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir); // left by a failed run of a process with this pid
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("bus");
        std::env::set_var(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path={}", socket.display()),
        );
        let tap = FailedUnitTap {
            agent_id: Uuid::now_v7(),
            host: "host-1".into(),
            user_bus: true,
            poll_interval: Duration::from_millis(10),
            grace: Duration::ZERO,
            evidence: false,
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
        assert!(tokio::time::timeout(Duration::from_millis(300), rx.recv())
            .await
            .is_err());
        assert!(!task.is_finished(), "the tap must keep retrying");

        // The bus comes back: one recovery event.
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let polls = Arc::new(AtomicU32::new(0));
        let served = polls.clone();
        let bus = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _connection = zbus::connection::Builder::unix_stream(stream)
                .server(zbus::Guid::generate())
                .unwrap()
                .p2p()
                .serve_at("/org/freedesktop/DBus", FakeBus)
                .unwrap()
                .serve_at("/org/freedesktop/systemd1", FakeSystemd(served))
                .unwrap()
                .build()
                .await
                .unwrap();
            std::future::pending::<()>().await
        });
        let message = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("no recovery event after the bus came back")
            .expect("tap ended");
        assert_eq!(message.event.title, "failed-unit detection recovered");
        assert_eq!(message.event.severity, Severity::Info);
        assert!(matches!(message.event.payload, Payload::Journald(_)));
        // Later polls succeed and report nothing more.
        let seen = polls.load(Ordering::Relaxed);
        tokio::time::timeout(Duration::from_secs(5), async {
            while polls.load(Ordering::Relaxed) < seen + 5 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the tap stopped polling after the recovery event");
        assert!(rx.try_recv().is_err());

        // The bus goes away again: a new down report, and the tap keeps retrying.
        bus.abort();
        let message = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("no event after the bus went away again")
            .expect("tap ended");
        assert_eq!(message.event.title, "failed-unit detection is down");
        // On the first failure: polling for less than HEALTHY_RUN did not start the count over.
        let Payload::Journald(p) = &message.event.payload else {
            panic!("unexpected payload")
        };
        assert!(p.message.contains("ListUnits: "), "{}", p.message);

        // With the receiver gone it stops, even though the bus never came back.
        drop(rx);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the tap must stop once the receiver is gone")
            .unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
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
            .observe(
                &set(&["a.service"]),
                t0 + Duration::from_secs(5),
                Duration::ZERO
            )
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
        assert!(t
            .observe(&set(&[]), t0 + Duration::from_secs(5), grace)
            .is_empty());
        // And nothing fires later either — the timer was cleared on recovery.
        assert!(t
            .observe(&set(&[]), t0 + Duration::from_secs(30), grace)
            .is_empty());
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
            t.observe(&set(&["svc.service"]), t0 + Duration::from_secs(10), grace)
                .len(),
            1
        );
        // Recovers, then fails again -> a fresh grace window, emits again after it.
        assert!(t
            .observe(&set(&[]), t0 + Duration::from_secs(15), grace)
            .is_empty());
        assert!(t
            .observe(&set(&["svc.service"]), t0 + Duration::from_secs(20), grace)
            .is_empty());
        assert_eq!(
            t.observe(&set(&["svc.service"]), t0 + Duration::from_secs(30), grace)
                .len(),
            1
        );
    }
}
