//! Outbox-first delivery of the Kubernetes agents (#202): `Publisher` against a
//! stub control plane that can be down, refuse one event, or store.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ravn_agent::buffer::Buffer;
use ravn_core::{AgentId, Event, JournaldPayload, Message, Payload, Severity};
use ravn_k8s::config::Config;
use ravn_k8s::publish::Publisher;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

/// The stub control plane. While `up` is false it closes every connection
/// unanswered; otherwise it gives the event `refuse` names that answer and any
/// other request 202, recording an event's id. For the first `overloaded` requests it
/// answers every request 503 and counts it in `turned_away`.
struct Stub {
    url: String,
    up: Arc<AtomicBool>,
    stored: Arc<Mutex<Vec<String>>>,
    overloaded: Arc<AtomicUsize>,
    turned_away: Arc<AtomicUsize>,
}

impl Stub {
    async fn start(up: bool, refuse: Option<(Uuid, &'static str)>) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/ingest", listener.local_addr().unwrap());
        let up = Arc::new(AtomicBool::new(up));
        let stored = Arc::new(Mutex::new(Vec::new()));
        let refuse = refuse.map(|(id, answer)| (id.to_string(), answer));
        let (is_up, store) = (up.clone(), stored.clone());
        let overloaded = Arc::new(AtomicUsize::new(0));
        let turned_away = Arc::new(AtomicUsize::new(0));
        let (is_overloaded, count) = (overloaded.clone(), turned_away.clone());
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                if !is_up.load(Ordering::SeqCst) {
                    continue;
                }
                let Some(body) = read_body(&mut sock).await else {
                    continue;
                };
                if count.load(Ordering::SeqCst) < is_overloaded.load(Ordering::SeqCst) {
                    count.fetch_add(1, Ordering::SeqCst);
                    let _ = sock
                        .write_all(b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                        .await;
                    continue;
                }
                // A followed redirect arrives as a GET without a body.
                let id = serde_json::from_slice::<serde_json::Value>(&body)
                    .ok()
                    .map(|json| json["event"]["id"].as_str().unwrap().to_string());
                let status = match (id, &refuse) {
                    (Some(id), Some((refused, answer))) if id == *refused => *answer,
                    (id, _) => {
                        store.lock().unwrap().extend(id);
                        "202 Accepted"
                    }
                };
                let answer =
                    format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
                let _ = sock.write_all(answer.as_bytes()).await;
            }
        });
        Self {
            url,
            up,
            stored,
            overloaded,
            turned_away,
        }
    }

    fn stored(&self) -> Vec<String> {
        self.stored.lock().unwrap().clone()
    }
}

/// The body of one HTTP request, or `None` if the client hung up first.
async fn read_body(sock: &mut tokio::net::TcpStream) -> Option<Vec<u8>> {
    let mut request = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = sock.read(&mut chunk).await.ok().filter(|n| *n > 0)?;
        request.extend_from_slice(&chunk[..n]);
        let Some(head_end) = request.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&request[..head_end]).to_ascii_lowercase();
        let length: usize = head
            .lines()
            .find_map(|line| line.strip_prefix("content-length:"))
            .map_or(0, |v| v.trim().parse().unwrap());
        let body = head_end + 4;
        if request.len() >= body + length {
            return Some(request[body..body + length].to_vec());
        }
    }
}

/// The token file and the outbox file of one test, removed when it ends.
struct Files {
    token: PathBuf,
    outbox: PathBuf,
}

impl Files {
    fn new() -> Self {
        let id = Uuid::now_v7();
        let token = std::env::temp_dir().join(format!("ravn-k8s-outbox-{id}.token"));
        std::fs::write(&token, "sa-token\n").unwrap();
        Self {
            token,
            outbox: std::env::temp_dir().join(format!("ravn-k8s-outbox-{id}.db")),
        }
    }

    fn outbox(&self) -> String {
        self.outbox.display().to_string()
    }

    /// Event ids in the outbox file. The drain may hold the file: `None` is "not yet".
    fn queued(&self) -> Option<Vec<String>> {
        let entries = Buffer::open(&self.outbox(), 100)
            .ok()?
            .drain_batch(0, 100)
            .ok()?;
        Some(entries.into_iter().map(|(id, _, _)| id).collect())
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.token);
        let _ = std::fs::remove_file(&self.outbox);
    }
}

fn config(stub: &Stub, files: &Files, buffer_path: String, buffer_max: usize) -> Config {
    Config {
        nats_url: "nats://127.0.0.1:1".into(),
        agent_id: AgentId(Uuid::now_v7()),
        host: "cluster".into(),
        namespace: None,
        node_name: None,
        ingest_url: Some(stub.url.clone()),
        sa_token_file: files.token.display().to_string(),
        buffer_path,
        buffer_max,
    }
}

fn message(agent_id: AgentId) -> Message {
    let now = chrono::Utc::now();
    Message::new(Event {
        id: Uuid::now_v7(),
        occurred_at: now,
        observed_at: now,
        agent_id,
        host: "cluster".into(),
        severity: Severity::Warning,
        title: "BackOff".into(),
        category_hints: vec![],
        payload: Payload::Journald(JournaldPayload {
            message: "m".into(),
            ..Default::default()
        }),
    })
}

fn ids(messages: &[Message]) -> Vec<String> {
    messages.iter().map(|m| m.event.id.to_string()).collect()
}

fn sorted(mut ids: Vec<String>) -> Vec<String> {
    ids.sort();
    ids
}

/// Allow a full 10 s retry tick plus the overload backoff.
async fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !check() {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn assert_metric(publisher: &Publisher, name: &str, value: usize) {
    let text = publisher.metrics().encode().await.unwrap();
    let want = format!("ravn_k8s_{name} {value}");
    assert!(
        text.lines().any(|line| line == want),
        "{want} missing in {text}"
    );
}

#[tokio::test]
async fn outage_then_recovery_delivers_everything() {
    let files = Files::new();
    let stub = Stub::start(false, None).await;
    let config = config(&stub, &files, files.outbox(), 100);
    let publisher = Publisher::connect(&config).await.unwrap();

    let messages: Vec<_> = (0..3).map(|_| message(config.agent_id)).collect();
    for m in &messages {
        publisher.publish(m).await;
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(
        stub.stored().is_empty(),
        "nothing is stored while the control plane is down"
    );

    stub.up.store(true, Ordering::SeqCst);
    // Not in order: an entry tried during the outage waits for the retry tick.
    eventually("the three events stored", || {
        sorted(stub.stored()) == sorted(ids(&messages))
    })
    .await;
    eventually("an empty outbox", || files.queued() == Some(vec![])).await;
}

#[tokio::test]
async fn entries_left_by_a_previous_container_are_sent() {
    let files = Files::new();
    // The previous container ran under another generated id.
    let left: Vec<_> = (0..2).map(|_| message(AgentId(Uuid::now_v7()))).collect();
    {
        let outbox = Buffer::open(&files.outbox(), 100).unwrap();
        for m in &left {
            outbox.enqueue(m).unwrap();
        }
    }

    let stub = Stub::start(false, None).await;
    let publisher = Publisher::connect(&config(&stub, &files, files.outbox(), 100))
        .await
        .unwrap();
    assert_metric(&publisher, "queue_depth", 2).await;
    publisher.publish(&left[0]).await;
    assert_metric(&publisher, "queue_depth", 2).await;
    stub.up.store(true, Ordering::SeqCst);
    eventually("both queued events stored", || {
        sorted(stub.stored()) == sorted(ids(&left))
    })
    .await;
}

/// Only 202 removes an entry: a refusal, a proxy's 200 and a redirect (which,
/// followed, would end in the stub's 202) leave it queued.
#[tokio::test]
async fn refused_entry_does_not_block_the_next() {
    for answer in [
        "403 Forbidden",
        "200 OK",
        "301 Moved Permanently\r\nlocation: /moved",
    ] {
        let files = Files::new();
        let agent_id = AgentId(Uuid::now_v7());
        let (refused, next) = (message(agent_id), message(agent_id));
        let stub = Stub::start(true, Some((refused.event.id, answer))).await;
        let publisher = Publisher::connect(&config(&stub, &files, files.outbox(), 100))
            .await
            .unwrap();

        publisher.publish(&refused).await;
        publisher.publish(&next).await;
        let (refused, next) = (ids(&[refused]), ids(&[next]));
        eventually(&format!("the next event stored after {answer:?}"), || {
            stub.stored() == next
        })
        .await;
        eventually(
            &format!("only the refused event queued after {answer:?}"),
            || files.queued().as_ref() == Some(&refused),
        )
        .await;
    }
}

/// A 503 (or 429) ends the pass and the drain backs off (#206): the outbox is
/// not sent again in full while the control plane says it is overloaded.
#[tokio::test]
async fn overloaded_control_plane_is_not_hammered() {
    let files = Files::new();
    let stub = Stub::start(true, None).await;
    stub.overloaded.store(usize::MAX, Ordering::SeqCst);
    // In memory: on a busy disk the file's fsyncs would time the recovery below.
    let config = config(&stub, &files, ":memory:".into(), 100);
    let publisher = Publisher::connect(&config).await.unwrap();

    let messages: Vec<_> = (0..5).map(|_| message(config.agent_id)).collect();
    for m in &messages {
        publisher.publish(m).await;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let sent = stub.turned_away.load(Ordering::SeqCst);
    assert!(
        (1..=2).contains(&sent),
        "{sent} requests in 2 s of 503 answers"
    );

    stub.overloaded.store(0, Ordering::SeqCst);
    // Entries tried during the overload wait for the retry tick.
    eventually("the five events stored", || {
        sorted(stub.stored()) == sorted(ids(&messages))
    })
    .await;
}

#[tokio::test]
async fn outbox_is_bounded() {
    let files = Files::new();
    let stub = Stub::start(false, None).await;
    let config = config(&stub, &files, files.outbox(), 3);
    let publisher = Publisher::connect(&config).await.unwrap();

    let messages: Vec<_> = (0..5).map(|_| message(config.agent_id)).collect();
    for m in &messages {
        publisher.publish(m).await;
    }
    assert_metric(&publisher, "queue_depth", 3).await;
    eventually("three entries queued", || {
        files.queued().map(|q| q.len()) == Some(3)
    })
    .await;

    stub.up.store(true, Ordering::SeqCst);
    eventually("the three newest stored", || {
        sorted(stub.stored()) == sorted(ids(&messages[2..]))
    })
    .await;
}

#[tokio::test]
async fn missing_volume_falls_back_to_memory() {
    let files = Files::new();
    let stub = Stub::start(false, None).await;
    let missing = std::env::temp_dir().join(format!("ravn-k8s-no-volume-{}", Uuid::now_v7()));
    let buffer_path = missing.join("outbox.db").display().to_string();
    let config = config(&stub, &files, buffer_path, 100);
    let publisher = Publisher::connect(&config).await.unwrap();

    let m = message(config.agent_id);
    publisher.publish(&m).await;
    assert_metric(&publisher, "queue_depth", 1).await;
    stub.up.store(true, Ordering::SeqCst);
    eventually("the event stored", || {
        stub.stored() == ids(std::slice::from_ref(&m))
    })
    .await;
    assert!(!missing.exists(), "the fall-back creates nothing on disk");
}

#[tokio::test]
async fn overload_then_acceptance_counts_both_attempts() {
    let files = Files::new();
    let stub = Stub::start(true, None).await;
    stub.overloaded.store(1, Ordering::SeqCst);
    let config = config(&stub, &files, files.outbox(), 100);
    let publisher = Publisher::connect(&config).await.unwrap();
    publisher.publish(&message(config.agent_id)).await;
    eventually("row delivered after overload", || {
        files.queued() == Some(vec![])
    })
    .await;
    assert_metric(&publisher, "publish_failures_total", 1).await;
    assert_metric(&publisher, "events_published_total", 1).await;
    assert_metric(&publisher, "queue_depth", 0).await;
}

#[tokio::test]
async fn permanent_rejection_counts_a_failure_and_retires_the_row() {
    let files = Files::new();
    let msg = message(AgentId(Uuid::now_v7()));
    let stub = Stub::start(
        true,
        Some((
            msg.event.id,
            "422 Unprocessable Entity\r\nx-ravn-publish: rejected",
        )),
    )
    .await;
    let publisher = Publisher::connect(&config(&stub, &files, files.outbox(), 100))
        .await
        .unwrap();
    publisher.publish(&msg).await;
    eventually("rejected row retired", || files.queued() == Some(vec![])).await;
    assert_metric(&publisher, "publish_failures_total", 1).await;
    assert_metric(&publisher, "events_published_total", 0).await;
    assert_metric(&publisher, "queue_depth", 0).await;
}

#[tokio::test]
async fn read_only_outbox_counts_direct_send_once() {
    let files = Files::new();
    Buffer::open(&files.outbox(), 100).unwrap();
    let stub = Stub::start(true, None).await;
    let config = config(
        &stub,
        &files,
        format!("file:{}?mode=ro", files.outbox()),
        100,
    );
    let publisher = Publisher::connect(&config).await.unwrap();
    publisher.publish(&message(config.agent_id)).await;
    assert_eq!(stub.stored().len(), 1);
    assert_metric(&publisher, "events_published_total", 1).await;
    std::fs::remove_file(&files.token).unwrap();
    publisher.publish(&message(config.agent_id)).await;
    assert_metric(&publisher, "publish_failures_total", 1).await;
    assert_metric(&publisher, "queue_depth", 0).await;
}
