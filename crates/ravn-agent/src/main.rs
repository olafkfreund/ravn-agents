//! `ravnd` — the Ravn agent daemon.
//!
//! Transport skeleton (#22): connect to the control plane (NATS, or a
//! WebSocket fallback) and publish a `Message`. Detection taps (epic #1),
//! local inference (epic #2), enrollment, heartbeat, and the offline buffer
//! (epic #3) hang off this. For now the daemon emits one startup event so the
//! agent → server → store thread is demonstrable end to end.

mod config;
mod detection;
mod transport;

use ravn_agent::{buffer, enrollment, inference, remediation};

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use ravn_core::{
    is_fault, AgentId, Event, Heartbeat, JournaldPayload, Message, Payload, RecentChange, Severity,
    CHANGE_WINDOW_MINUTES, MAX_RECENT_CHANGES,
};
use tokio::sync::Notify;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};
use uuid::Uuid;

use crate::config::Config;
use crate::transport::Transport;

/// Health state shared between the detection loop and the heartbeat task.
#[derive(Clone)]
struct Health {
    started: Instant,
    last_detection: Arc<Mutex<Option<DateTime<Utc>>>>,
    published: Arc<AtomicU64>,
}

impl Health {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            last_detection: Arc::new(Mutex::new(None)),
            published: Arc::new(AtomicU64::new(0)),
        }
    }
}

/// Digest mode's window: the accumulator, its minimum severity and its cap.
type Digest = (Arc<Mutex<Vec<Event>>>, Severity, usize);

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut config = Config::load()?;
    let id_from_env = std::env::var("RAVN_AGENT_ID")
        .ok()
        .is_some_and(|v| !v.is_empty());
    config.agent_id = enrollment::resolve_agent_id(&config.cred_dir, config.agent_id, id_from_env);
    init_tracing(&config);

    tracing::info!(
        agent_id = %config.agent_id,
        host = %config.host,
        server = %config.server_url,
        version = VERSION,
        "ravnd starting"
    );

    // Enrollment (#19): obtain/reuse the agent's mTLS identity before
    // connecting. A failure is not fatal here (the mTLS handshake on the
    // transport itself is wired in #26); an http(s) transport left without a
    // token then exits, and the service manager retries enrollment (#178).
    let params = enrollment::EnrollParams {
        cred_dir: &config.cred_dir,
        endpoint: config.enroll_endpoint.as_deref(),
        bootstrap_token: config.bootstrap_token.as_deref(),
        agent_id: config.agent_id,
        host: &config.host,
    };
    let identity = match enrollment::ensure_enrolled(&params).await {
        Ok(id) => id,
        Err(error) => {
            tracing::warn!(%error, "enrollment failed; continuing without an mTLS identity");
            None
        }
    };
    let transport_token = identity
        .as_ref()
        .and_then(enrollment::Identity::agent_token);
    let agent_token = identity
        .unwrap_or_else(|| enrollment::Identity::in_dir(&config.cred_dir))
        .agent_token();

    // Outbox (#21, #190): every message is stored here before it is published,
    // so it is opened before the transport connects.
    let buffer = Arc::new(buffer::Buffer::open_or_memory(
        &config.buffer_path,
        config.buffer_max,
    )?);
    let wake = Arc::new(Notify::new());

    let transport = Arc::new(
        Transport::connect(
            &config.server_url,
            config.agent_id,
            &config.host,
            transport_token,
        )
        .await?,
    );
    tracing::info!("transport connected");

    let health = Health::new();

    // Announce the agent is online (a journald-style "ravnd started" line).
    queue(&buffer, &wake, &transport, &startup_message(&config)).await;

    // Heartbeat task: keeps the control plane's liveness fresh even when quiet.
    spawn_heartbeat(&config, transport.clone(), health.clone());

    // Remediation command pull (#114): opt-in. Pull signed commands over the
    // existing outbound HTTP path, verify against the pinned key, and relay to
    // the privileged actuator. ravnd never executes a capability itself.
    if config.remediation_enable {
        spawn_remediation(&config, agent_token);
    }

    spawn_drain(transport.clone(), buffer.clone(), wake.clone());

    let any_tap = config.journald_enable
        || !config.config_drift_paths.is_empty()
        || config.failed_units_enable
        || config.updates_enable
        || (config.disk_enable && !config.disk_paths.is_empty())
        || !config.cert_files.is_empty()
        || !config.cert_endpoints.is_empty()
        || config.clock_enable
        || !config.probe_targets.is_empty();
    if any_tap {
        run_detection(&config, transport, health, buffer, wake).await;
    } else {
        tracing::info!("no detection taps enabled; idling (heartbeat only)");
        shutdown_signal().await;
    }

    Ok(())
}

/// Periodically publish a heartbeat with agent health.
fn spawn_heartbeat(config: &Config, transport: Arc<Transport>, health: Health) {
    let agent_id = config.agent_id;
    let host = config.host.clone();
    let inference_enabled = config.inference_enable;
    let interval = Duration::from_secs(config.heartbeat_interval_secs);

    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        loop {
            tick.tick().await;
            let hb = Heartbeat {
                agent_id: AgentId(agent_id),
                host: host.clone(),
                sent_at: Utc::now(),
                uptime_secs: health.started.elapsed().as_secs(),
                last_detection: *health.last_detection.lock().unwrap(),
                inference_enabled,
                events_published: health.published.load(Ordering::Relaxed),
            };
            if let Err(error) = transport.publish_heartbeat(&hb).await {
                tracing::debug!(%error, "heartbeat publish failed");
            }
        }
    });
}

/// Spawn the remediation command-pull loop (#114) when a pinned key and an HTTP
/// control-plane endpoint are available; otherwise log why it stays off.
fn spawn_remediation(config: &Config, agent_token: Option<String>) {
    let Some(ring) = remediation::load_pinned_keyring(&config.cred_dir) else {
        tracing::warn!(
            "remediation enabled but no pinned command key (enroll first); pull disabled"
        );
        return;
    };
    let Some(base) = config.enroll_endpoint.clone() else {
        tracing::warn!(
            "remediation enabled but RAVN_ENROLL_ENDPOINT (HTTP control plane) is unset; pull disabled"
        );
        return;
    };
    let ledger = Arc::new(remediation::Ledger::load(
        config.cred_dir.join("command-ledger"),
    ));
    let bearer = remediation::Bearer::new(agent_token, config.api_token.clone());
    let socket = config.actuator_socket.clone();
    tracing::info!(socket = %socket.display(), "remediation command pull enabled");
    tokio::spawn(remediation::run(
        reqwest::Client::new(),
        base,
        config.agent_id,
        bearer,
        ring,
        config.cred_dir.clone(),
        ledger,
        // The actuator holds its own keyring and re-verifies.
        move |env, _ring| remediation::dispatch_to_actuator(socket.clone(), env),
        config.command_poll_secs,
    ));
}

/// Put a message in the outbox and wake the drain; see [`buffer::queue`].
async fn queue(buffer: &buffer::Buffer, wake: &Notify, transport: &Transport, message: &Message) {
    buffer::queue(buffer, wake, message, || transport.publish(message)).await;
}

fn spawn_drain(transport: Arc<Transport>, buffer: Arc<buffer::Buffer>, wake: Arc<Notify>) {
    buffer::spawn_drain(buffer, wake, move |message| {
        let transport = transport.clone();
        async move { transport.publish(&message).await }
    });
}

/// Run the detection taps, queueing each emitted event until shutdown.
async fn run_detection(
    config: &Config,
    transport: Arc<Transport>,
    health: Health,
    buffer: Arc<buffer::Buffer>,
    wake: Arc<Notify>,
) {
    let (tx, rx) = tokio::sync::mpsc::channel::<Message>(256);

    if config.journald_enable {
        let tap = detection::journald::JournaldTap {
            agent_id: config.agent_id,
            host: config.host.clone(),
            min_priority: config.journald_min_priority,
            auth_enable: config.auth_enable,
            skip_kernel: config.journald_skip_kernel,
            oom_enable: config.oom_enable,
        };
        let tx = tx.clone();
        tokio::spawn(async move {
            if let Err(error) = tap.run(tx).await {
                tracing::error!(error = format!("{error:#}"), "journald tap exited");
            }
        });
    }

    if !config.config_drift_paths.is_empty() {
        let tap = detection::config_drift::ConfigDriftTap {
            agent_id: config.agent_id,
            host: config.host.clone(),
            paths: config.config_drift_paths.clone(),
        };
        let tx = tx.clone();
        tokio::spawn(async move {
            if let Err(error) = tap.run(tx).await {
                tracing::error!(error = format!("{error:#}"), "config-drift tap exited");
            }
        });
    }

    if config.failed_units_enable {
        let tap = detection::failed_unit::FailedUnitTap {
            agent_id: config.agent_id,
            host: config.host.clone(),
            user_bus: config.systemd_user_bus,
            poll_interval: std::time::Duration::from_secs(5),
            grace: std::time::Duration::from_secs(config.failed_units_grace_secs),
            evidence: config.evidence_enable,
        };
        let tx = tx.clone();
        tokio::spawn(async move { tap.run(tx).await });
    }

    if config.updates_enable {
        let tap = detection::update::UpdateTap {
            agent_id: config.agent_id,
            host: config.host.clone(),
            profile: config.nix_profile.clone(),
            poll_interval: std::time::Duration::from_secs(config.update_poll_secs),
        };
        let tx = tx.clone();
        tokio::spawn(async move {
            if let Err(error) = tap.run(tx).await {
                tracing::error!(error = format!("{error:#}"), "update tap exited");
            }
        });
    }

    if config.disk_enable && !config.disk_paths.is_empty() {
        let tap = detection::disk::DiskTap {
            agent_id: config.agent_id,
            host: config.host.clone(),
            paths: config.disk_paths.clone(),
            threshold_percent: config.disk_threshold_percent,
            poll_interval: std::time::Duration::from_secs(60),
        };
        let tx = tx.clone();
        tokio::spawn(async move { tap.run(tx).await });
    }

    if !config.cert_files.is_empty() || !config.cert_endpoints.is_empty() {
        let tap = detection::cert::CertTap {
            agent_id: config.agent_id,
            host: config.host.clone(),
            files: config.cert_files.clone(),
            endpoints: config.cert_endpoints.clone(),
            warn_days: config.cert_warn_days,
            poll_interval: std::time::Duration::from_secs(3600),
        };
        let tx = tx.clone();
        tokio::spawn(async move { tap.run(tx).await });
    }

    if config.clock_enable {
        let tap = detection::clock::ClockTap {
            agent_id: config.agent_id,
            host: config.host.clone(),
            poll_interval: std::time::Duration::from_secs(300),
        };
        let tx = tx.clone();
        tokio::spawn(async move { tap.run(tx).await });
    }

    if !config.probe_targets.is_empty() {
        let tap = detection::probe::ProbeTap {
            agent_id: config.agent_id,
            host: config.host.clone(),
            targets: config.probe_targets.clone(),
            poll_interval: std::time::Duration::from_secs(60),
        };
        let tx = tx.clone();
        tokio::spawn(async move { tap.run(tx).await });
    }

    // Close the original sender so the loop ends once all taps stop.
    drop(tx);

    // Optional local inference: the alert is queued first and the explanation
    // follows as the same message (#192). Best-effort with a timeout — a
    // slow/down model never delays the alarm, only its wording.
    let inference = config.inference_enable.then(|| {
        tracing::info!(endpoint = %config.inference_endpoint, "inference enrichment enabled");
        Arc::new(inference::InferenceClient::new(
            config.inference_endpoint.clone(),
            config.inference_model.clone(),
            std::time::Duration::from_secs(config.inference_timeout_secs),
        ))
    });

    // Digest mode (#17): instead of explaining each event, collect a
    // window and summarize it with one batched inference call. Bounds CPU and
    // hides per-event latency. Per-event enrichment is skipped while it's on.
    let digest_buf: Option<Arc<Mutex<Vec<Event>>>> = match (&inference, config.digest_enable) {
        (Some(client), true) => {
            let buf = Arc::new(Mutex::new(Vec::<Event>::new()));
            spawn_digest(
                config.digest_interval_secs,
                config.agent_id,
                config.host.clone(),
                transport.clone(),
                buffer.clone(),
                wake.clone(),
                client.clone(),
                buf.clone(),
                health.clone(),
            );
            tracing::info!(
                interval_secs = config.digest_interval_secs,
                "digest mode enabled; per-event inference disabled"
            );
            Some(buf)
        }
        _ => None,
    };

    let digest = digest_buf.map(|buf| (buf, config.digest_min_severity, config.digest_max_events));
    tokio::select! {
        _ = shutdown_signal() => {}
        _ = pump(rx, buffer, wake, transport, health.clone(), inference, digest) => {} // taps ended
    }

    tracing::info!(
        published = health.published.load(Ordering::Relaxed),
        "detection loop ended"
    );
}

/// The detection loop: queue every event the taps emit, then hand it to the
/// explainer. In digest mode, instead collect the events at or above the minimum
/// severity for the next digest. Never waits for the model.
async fn pump(
    mut rx: tokio::sync::mpsc::Receiver<Message>,
    buffer: Arc<buffer::Buffer>,
    wake: Arc<Notify>,
    transport: Arc<Transport>,
    health: Health,
    inference: Option<Arc<inference::InferenceClient>>,
    digest: Option<Digest>,
) {
    // One explainer at a time: the model is CPU-bound.
    let explainer = inference.filter(|_| digest.is_none()).map(|client| {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<(Message, Vec<RecentChange>)>(256);
        let (buffer, wake, transport) = (buffer.clone(), wake.clone(), transport.clone());
        tokio::spawn(async move {
            while let Some((mut message, changes)) = rx.recv().await {
                message.explanation = client.explain(&message.event, &changes).await;
                if message.explanation.is_some() {
                    // Same id and `occurred_at`: the server attaches it.
                    queue(&buffer, &wake, &transport, &message).await;
                }
            }
        });
        tx
    });

    // This agent's own recent drift and update events, for its explainer (#253).
    let mut ring = VecDeque::new();
    while let Some(message) = rx.recv().await {
        note_change(&mut ring, &message.event);
        if let Some((buf, min_severity, max_events)) = &digest {
            // Collect for the next digest (scoped by severity); the event
            // itself still publishes immediately, bare.
            if message.event.severity >= *min_severity {
                let mut g = buf.lock().unwrap();
                if g.len() < *max_events {
                    g.push(message.event.clone());
                }
            }
        }
        queue(&buffer, &wake, &transport, &message).await;
        health.published.fetch_add(1, Ordering::Relaxed);
        *health.last_detection.lock().unwrap() = Some(Utc::now());
        if let Some(explainer) = &explainer {
            let changes = if is_fault(&message.event) {
                changes_before(&ring, message.event.occurred_at)
            } else {
                Vec::new()
            };
            if message.explanation.is_none() && explainer.try_send((message, changes)).is_err() {
                tracing::debug!("explainer busy; event stays unexplained");
            }
        }
    }
}

/// Remember a drift or update event; forget what is older than the window
/// before `event`, and all but the newest [`MAX_RECENT_CHANGES`].
fn note_change(ring: &mut VecDeque<RecentChange>, event: &Event) {
    if let Some(change) = RecentChange::from_event(event) {
        ring.push_back(change);
    }
    let since = event.occurred_at - chrono::Duration::minutes(CHANGE_WINDOW_MINUTES);
    ring.retain(|c| c.at >= since);
    while ring.len() > MAX_RECENT_CHANGES {
        // Events may arrive out of order: drop the oldest by time.
        let oldest = (0..ring.len()).min_by_key(|&i| ring[i].at);
        ring.remove(oldest.expect("ring is not empty"));
    }
}

/// The remembered changes in the window before `at`, newest first.
fn changes_before(ring: &VecDeque<RecentChange>, at: DateTime<Utc>) -> Vec<RecentChange> {
    let since = at - chrono::Duration::minutes(CHANGE_WINDOW_MINUTES);
    let mut changes: Vec<RecentChange> = ring
        .iter()
        .filter(|c| c.at >= since && c.at < at)
        .cloned()
        .collect();
    changes.sort_by_key(|c| std::cmp::Reverse(c.at));
    changes.truncate(MAX_RECENT_CHANGES);
    changes
}

/// Periodically drain the accumulated window into a single batched-inference
/// digest and queue it (#17).
#[allow(clippy::too_many_arguments)]
fn spawn_digest(
    interval_secs: u64,
    agent_id: Uuid,
    host: String,
    transport: Arc<Transport>,
    buffer: Arc<buffer::Buffer>,
    wake: Arc<Notify>,
    client: Arc<inference::InferenceClient>,
    accumulator: Arc<Mutex<Vec<Event>>>,
    health: Health,
) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(interval_secs));
        tick.tick().await; // the first tick fires immediately; skip it
        loop {
            tick.tick().await;
            let batch: Vec<Event> = {
                let mut g = accumulator.lock().unwrap();
                std::mem::take(&mut *g)
            };
            if batch.is_empty() {
                continue;
            }

            let explanation = client.digest(&batch).await;
            let message = build_digest_message(agent_id, &host, &batch, explanation);
            queue(&buffer, &wake, &transport, &message).await;
            health.published.fetch_add(1, Ordering::Relaxed);
            tracing::info!(events = batch.len(), "queued digest");
        }
    });
}

/// Build the digest message wrapping a window of events plus the batched
/// explanation. Represented as a journald-style event (`ravn-digest`) so it
/// rides the existing schema; its severity is the window's maximum.
fn build_digest_message(
    agent_id: Uuid,
    host: &str,
    events: &[Event],
    explanation: Option<ravn_core::Explanation>,
) -> Message {
    let now = Utc::now();
    let severity = events
        .iter()
        .map(|e| e.severity)
        .max()
        .unwrap_or(Severity::Notice);

    let mut counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for e in events {
        *counts.entry(format!("{:?}", e.source())).or_default() += 1;
    }
    let summary = counts
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(", ");

    let mut message = Message::new(Event {
        id: Uuid::now_v7(),
        occurred_at: now,
        observed_at: now,
        agent_id: AgentId(agent_id),
        host: host.to_string(),
        severity,
        title: format!("Digest: {} events ({summary})", events.len()),
        category_hints: vec!["digest".to_string()],
        payload: Payload::Journald(JournaldPayload {
            unit: Some("ravn-digest".to_string()),
            priority: None,
            message: format!("Periodic digest of {} events — {summary}", events.len()),
            ..Default::default()
        }),
    });
    message.explanation = explanation;
    message
}

/// Build the one-off startup event.
fn startup_message(config: &Config) -> Message {
    let now = Utc::now();
    Message::new(Event {
        id: Uuid::now_v7(),
        occurred_at: now,
        observed_at: now,
        agent_id: AgentId(config.agent_id),
        host: config.host.clone(),
        severity: Severity::Info,
        title: format!("ravnd {VERSION} started"),
        category_hints: Vec::new(),
        payload: Payload::Journald(JournaldPayload {
            unit: Some("ravnd.service".to_string()),
            priority: Some(6),
            message: format!("ravnd {VERSION} started on {}", config.host),
            ..Default::default()
        }),
    })
}

fn init_tracing(config: &Config) {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(config.log.clone()));

    tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer())
        .init();
}

/// Resolve on SIGINT or SIGTERM.
async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl-C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    tracing::info!("shutdown signal received");
}

#[cfg(test)]
mod tests {
    use super::*;
    use ravn_agent::buffer::{drain, drain_loop, Cursor};
    use ravn_core::{Explanation, FailedUnitPayload, JournaldPayload, Source};

    fn ev(severity: Severity, payload: Payload) -> Event {
        let now = Utc::now();
        Event {
            id: Uuid::now_v7(),
            occurred_at: now,
            observed_at: now,
            agent_id: AgentId(Uuid::now_v7()),
            host: "host-9".into(),
            severity,
            title: "t".into(),
            category_hints: vec![],
            payload,
        }
    }

    /// A fault's explainer gets this agent's drift and update events of the
    /// hour before it, newest first, at most 10 (#253).
    #[test]
    fn agent_changes_before_fault() {
        use chrono::Duration;
        let t = Utc::now();
        let at = |minutes: i64, seconds: i64, payload: Payload| {
            let mut e = ev(Severity::Notice, payload);
            e.occurred_at = t - Duration::minutes(minutes) + Duration::seconds(seconds);
            e
        };
        let drift = || Payload::ConfigDrift(Default::default());
        let mut ring = VecDeque::new();
        let mut events = vec![
            at(70, 0, drift()),
            at(30, 0, Payload::Update(Default::default())),
            at(5, 0, drift()),
            at(1, 0, Payload::Journald(Default::default())),
        ];
        events.extend((0..12).map(|i| at(2, i * 5, drift())));
        events.push(at(50, 0, drift())); // late and old: evicted by time

        for e in &events {
            note_change(&mut ring, e);
        }
        let changes = changes_before(&ring, t);
        assert_eq!(changes.len(), 10);
        assert_eq!(
            changes[0].at,
            t - Duration::minutes(2) + Duration::seconds(55)
        );
        assert!(changes.iter().all(|c| c.at != t - Duration::minutes(50)));
        assert!(changes.windows(2).all(|w| w[0].at >= w[1].at));
        assert!(changes.iter().all(|c| c.at > t - Duration::minutes(60)));
        assert!(changes
            .iter()
            .all(|c| c.kind == "config_drift" || c.kind == "update"));
        assert!(changes_before(&ring, t - Duration::minutes(90)).is_empty());
    }

    #[test]
    fn digest_message_summarizes_window() {
        let events = vec![
            ev(
                Severity::Warning,
                Payload::Journald(JournaldPayload {
                    message: "a".into(),
                    ..Default::default()
                }),
            ),
            ev(
                Severity::Error,
                Payload::FailedUnit(FailedUnitPayload {
                    unit: "x".into(),
                    result: "y".into(),
                    ..Default::default()
                }),
            ),
        ];
        let expl = Some(Explanation {
            text: "two issues; the failed unit matters most".into(),
            suggested_check: Some("systemctl --failed".into()),
            model: "m".into(),
            generated_at: Utc::now(),
        });
        let msg = build_digest_message(Uuid::now_v7(), "host-9", &events, expl);

        assert_eq!(
            msg.event.severity,
            Severity::Error,
            "digest takes the window's max severity"
        );
        assert!(msg.event.title.contains("2 events"));
        assert!(msg.event.category_hints.contains(&"digest".to_string()));
        // Rides the existing journald schema (no new payload variant).
        assert_eq!(msg.event.source(), Source::Journald);
        assert_eq!(
            msg.explanation.as_ref().unwrap().text,
            "two issues; the failed unit matters most"
        );
    }

    fn message() -> Message {
        Message::new(ev(
            Severity::Error,
            Payload::Journald(JournaldPayload {
                message: "a".into(),
                ..Default::default()
            }),
        ))
    }

    fn outbox() -> buffer::Buffer {
        buffer::Buffer::open(":memory:", 100).unwrap()
    }

    #[tokio::test]
    async fn drain_keeps_an_entry_until_it_is_published() {
        let outbox = outbox();
        outbox.enqueue(&message()).unwrap();
        let mut cursor = Cursor::default();
        let pass = drain(&outbox, &mut cursor, |_| async { anyhow::bail!("down") }).await;
        assert_eq!(pass, Some(Duration::from_secs(1)));
        assert_eq!(outbox.len().unwrap(), 1);
        cursor.skip = 0;
        assert!(drain(&outbox, &mut cursor, |_| async { Ok(()) })
            .await
            .is_none());
        assert_eq!(outbox.len().unwrap(), 0);
    }

    #[tokio::test]
    async fn refused_entry_does_not_block() {
        let outbox = outbox();
        let (refused, next) = (message(), message());
        outbox.enqueue(&refused).unwrap();
        outbox.enqueue(&next).unwrap();
        let sent = Mutex::new(Vec::new());
        let mut cursor = Cursor::default();
        for _ in 0..3 {
            drain(&outbox, &mut cursor, |m| {
                let ok = m.event.id != refused.event.id;
                if ok {
                    sent.lock().unwrap().push(m.event.id);
                }
                async move {
                    anyhow::ensure!(ok, transport::Refused("refused".into()));
                    Ok(())
                }
            })
            .await;
        }
        assert_eq!(*sent.lock().unwrap(), [next.event.id]);
        assert_eq!(outbox.len().unwrap(), 1);
    }

    /// A transport that is never used: `pump` only writes the outbox.
    async fn idle_transport() -> Arc<Transport> {
        Arc::new(
            Transport::connect("http://127.0.0.1:1", Uuid::now_v7(), "h", Some("t".into()))
                .await
                .unwrap(),
        )
    }

    #[tokio::test]
    async fn pump_leaves_a_sent_message_in_the_outbox() {
        let outbox = Arc::new(outbox());
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let sent = message();
        tx.send(sent.clone()).await.unwrap();
        drop(tx);
        let health = Health::new();
        pump(
            rx,
            outbox.clone(),
            Arc::default(),
            idle_transport().await,
            health.clone(),
            None,
            None,
        )
        .await;
        assert_eq!(outbox.drain_batch(0, 10).unwrap()[0].2, sent);
        assert_eq!(health.published.load(Ordering::Relaxed), 1);
    }

    /// An outbox on which every `operation` (INSERT, DELETE) fails.
    fn broken_outbox(operation: &str) -> (buffer::Buffer, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!("ravnd-test-{}.db", Uuid::now_v7()));
        let outbox = buffer::Buffer::open(path.to_str().unwrap(), 100).unwrap();
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch(&format!(
                "CREATE TRIGGER broken BEFORE {operation} ON outbox
                 BEGIN SELECT RAISE(ABORT, 'broken'); END"
            ))
            .unwrap();
        (outbox, path)
    }

    #[tokio::test]
    async fn failed_delete_does_not_resend_in_the_same_pass() {
        let (outbox, path) = broken_outbox("DELETE");
        outbox.enqueue(&message()).unwrap();
        let (mut cursor, sent) = (Cursor::default(), AtomicU64::new(0));
        for _ in 0..3 {
            drain(&outbox, &mut cursor, |_| {
                sent.fetch_add(1, Ordering::Relaxed);
                async { Ok(()) }
            })
            .await;
        }
        assert_eq!(sent.load(Ordering::Relaxed), 1);
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn drain_loop_retries_a_skipped_entry() {
        let outbox = Arc::new(outbox());
        outbox.enqueue(&message()).unwrap();
        let task = tokio::spawn({
            let outbox = outbox.clone();
            async move {
                let mut calls = 0;
                drain_loop(&outbox, &Notify::new(), Duration::from_millis(50), |_| {
                    calls += 1;
                    let ok = calls > 1;
                    async move {
                        anyhow::ensure!(ok, "down");
                        Ok(())
                    }
                })
                .await;
            }
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            while outbox.len().unwrap() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the skipped entry is never retried");
        task.abort();
    }

    #[tokio::test]
    async fn refused_entries_do_not_pace_delivery() {
        let outbox = Arc::new(outbox());
        let refused: Vec<_> = (0..5).map(|_| message()).collect();
        for m in &refused {
            outbox.enqueue(m).unwrap();
        }
        outbox.enqueue(&message()).unwrap();
        let ids: Vec<_> = refused.iter().map(|m| m.event.id).collect();
        let task = tokio::spawn({
            let outbox = outbox.clone();
            async move {
                drain_loop(&outbox, &Notify::new(), Duration::from_secs(60), |m| {
                    let ok = !ids.contains(&m.event.id);
                    async move {
                        anyhow::ensure!(ok, transport::Refused("refused".into()));
                        Ok(())
                    }
                })
                .await;
            }
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            while outbox.len().unwrap() != 5 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("refused entries delay the deliverable one");
        task.abort();
    }

    #[tokio::test]
    async fn transport_failure_ends_the_pass() {
        let outbox = outbox();
        for _ in 0..3 {
            outbox.enqueue(&message()).unwrap();
        }
        let (mut cursor, mut attempts) = (Cursor::default(), 0);
        let pass = drain(&outbox, &mut cursor, |_| {
            attempts += 1;
            async { anyhow::bail!("connect timed out") }
        })
        .await;
        assert_eq!(
            pass,
            Some(Duration::from_secs(1)),
            "the 1 s retry, not the back-off"
        );
        assert_eq!(attempts, 1);
    }

    #[tokio::test]
    async fn gateway_error_ends_the_pass() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let _ = socket.read(&mut [0; 8192]).await;
                let reply =
                    b"HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
                let _ = socket.write_all(reply).await;
            }
        });
        let transport = Transport::connect(&endpoint, Uuid::now_v7(), "h", Some("t".into()))
            .await
            .unwrap();
        let outbox = outbox();
        for _ in 0..3 {
            outbox.enqueue(&message()).unwrap();
        }
        let (mut cursor, mut attempts) = (Cursor::default(), 0);
        let pass = drain(&outbox, &mut cursor, |m| {
            attempts += 1;
            let transport = &transport;
            async move { transport.publish(&m).await }
        })
        .await;
        assert_eq!(
            pass,
            Some(Duration::from_secs(1)),
            "the 1 s retry, not the back-off"
        );
        assert_eq!(attempts, 1);
        server.abort();
    }

    /// 503 (and 429) say the server is overloaded: the drain must not send it
    /// the whole outbox on every pass (#206).
    #[tokio::test]
    async fn overloaded_server_is_not_hammered() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let overloaded = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let requests = Arc::new(AtomicU64::new(0));
        let server = tokio::spawn({
            let (overloaded, requests) = (overloaded.clone(), requests.clone());
            async move {
                while let Ok((mut socket, _)) = listener.accept().await {
                    let _ = socket.read(&mut [0; 8192]).await;
                    requests.fetch_add(1, Ordering::Relaxed);
                    let status = match overloaded.load(Ordering::Relaxed) {
                        true => "503 Service Unavailable",
                        false => "202 Accepted",
                    };
                    let reply = format!(
                        "HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                    );
                    let _ = socket.write_all(reply.as_bytes()).await;
                }
            }
        });
        let transport = Arc::new(
            Transport::connect(&endpoint, Uuid::now_v7(), "h", Some("t".into()))
                .await
                .unwrap(),
        );
        let (outbox, wake) = (Arc::new(outbox()), Arc::new(Notify::new()));
        for _ in 0..3 {
            outbox.enqueue(&message()).unwrap();
        }
        let task = tokio::spawn({
            let (outbox, wake) = (outbox.clone(), wake.clone());
            async move {
                drain_loop(&outbox, &wake, Duration::from_millis(50), |m| {
                    let transport = transport.clone();
                    async move { transport.publish(&m).await }
                })
                .await;
            }
        });

        // Events raised during the wait must not cut it short.
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            outbox.enqueue(&message()).unwrap();
            wake.notify_one();
        }
        tokio::time::sleep(Duration::from_millis(1400)).await;
        let sent = requests.load(Ordering::Relaxed);
        assert!(
            (1..=2).contains(&sent),
            "{sent} requests in 2 s of 503 answers"
        );
        assert_eq!(
            outbox.len().unwrap(),
            6,
            "an overloaded answer keeps the entry"
        );

        overloaded.store(false, Ordering::Relaxed);
        tokio::time::timeout(Duration::from_secs(10), async {
            while outbox.len().unwrap() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the outbox is not delivered after the overload ends");
        task.abort();
        server.abort();
    }

    /// Accepts connections and never answers.
    async fn silent_server() -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let mut open = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                open.push(socket);
            }
        });
        (endpoint, server)
    }

    #[tokio::test]
    async fn failed_outbox_write_holds_the_caller_until_published() {
        let (outbox, path) = broken_outbox("INSERT");
        let (endpoint, server) = silent_server().await;
        let transport = Transport::connect(&endpoint, Uuid::now_v7(), "h", Some("t".into()))
            .await
            .unwrap();
        let (wake, message) = (Notify::new(), message());
        let queued = queue(&outbox, &wake, &transport, &message);
        assert!(tokio::time::timeout(Duration::from_millis(300), queued)
            .await
            .is_err());
        server.abort();
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn explanation_is_queued_as_the_same_message() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let body = r#"{"choices":[{"message":{"content":"{\"explanation\":\"why\"}"}}]}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                body.len()
            );
            let mut open = Vec::new();
            while let Ok((mut socket, _)) = listener.accept().await {
                let _ = socket.read(&mut [0; 8192]).await;
                socket.write_all(reply.as_bytes()).await.unwrap();
                open.push(socket);
            }
        });
        let client = inference::InferenceClient::new(endpoint, "m".into(), Duration::from_secs(30));
        let outbox = Arc::new(outbox());
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let bare = message();
        tx.send(bare.clone()).await.unwrap();
        drop(tx);
        let transport = idle_transport().await;
        pump(
            rx,
            outbox.clone(),
            Arc::default(),
            transport,
            Health::new(),
            Some(Arc::new(client)),
            None,
        )
        .await;
        let stored = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let batch = outbox.drain_batch(0, 10).unwrap();
                if batch[0].2.explanation.is_some() {
                    break batch;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the explanation is never queued");
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].2.event, bare.event);
        server.abort();
    }

    #[tokio::test]
    async fn hung_model_does_not_delay_alert() {
        let (endpoint, server) = silent_server().await;
        let client = inference::InferenceClient::new(endpoint, "m".into(), Duration::from_secs(30));
        let outbox = Arc::new(outbox());
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        tx.send(message()).await.unwrap();
        let pump = tokio::spawn(pump(
            rx,
            outbox.clone(),
            Arc::default(),
            idle_transport().await,
            Health::new(),
            Some(Arc::new(client)),
            None,
        ));
        tokio::time::timeout(Duration::from_secs(1), async {
            while outbox.len().unwrap() == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the alert waits for the model");
        pump.abort();
        server.abort();
    }

    #[test]
    fn empty_window_defaults_to_notice() {
        let msg = build_digest_message(Uuid::now_v7(), "h", &[], None);
        assert_eq!(msg.event.severity, Severity::Notice);
        assert!(msg.explanation.is_none());
    }
}
