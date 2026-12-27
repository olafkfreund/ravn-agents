//! Outbound transport: publish [`Message`]s to the control plane.
//!
//! The scheme of the server URL selects the transport:
//! `http://` / `https://` → authenticated per-agent HTTP (#178),
//! `nats://` / `tls://` → NATS (#22), `ws://` / `wss://` → WebSocket fallback.

use std::time::Duration;

use anyhow::Context;
use futures_util::SinkExt;
use ravn_core::{AgentId, Heartbeat, Message};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};
use uuid::Uuid;

// Only the tests name it; publishing judges answers through `buffer::ack`.
#[cfg(test)]
pub use ravn_agent::buffer::Refused;

/// A connected outbound transport.
pub enum Transport {
    Nats(NatsTransport),
    // Boxed: a WsTransport holds a whole WebSocket stream, far larger than the
    // NATS client handle.
    Ws(Box<WsTransport>),
    Http(HttpTransport),
}

impl Transport {
    /// Connect the transport implied by the URL scheme.
    pub async fn connect(
        server_url: &str,
        agent_id: Uuid,
        host: &str,
        token: Option<String>,
    ) -> anyhow::Result<Self> {
        if server_url.starts_with("nats://") || server_url.starts_with("tls://") {
            // The server drops an enrolled agent's NATS messages (#246).
            anyhow::ensure!(
                token.as_deref().is_none_or(|t| t.trim().is_empty()),
                "an enrolled agent publishes over http(s)://, not NATS (#246): \
                 set the server URL to the control plane's http(s) URL"
            );
            Ok(Self::Nats(
                NatsTransport::connect(server_url, agent_id).await?,
            ))
        } else if server_url.starts_with("ws://") || server_url.starts_with("wss://") {
            Ok(Self::Ws(Box::new(WsTransport::connect(server_url).await?)))
        } else if server_url.starts_with("http://") || server_url.starts_with("https://") {
            Ok(Self::Http(HttpTransport::connect(
                server_url, agent_id, host, token,
            )?))
        } else {
            anyhow::bail!("unsupported transport URL scheme: {server_url}");
        }
    }

    /// Publish a message, awaiting confirmation that it left the process.
    pub async fn publish(&self, message: &Message) -> anyhow::Result<()> {
        match self {
            Transport::Nats(t) => t.publish(message).await,
            Transport::Ws(t) => t.publish(message).await,
            Transport::Http(t) => t.publish(message).await,
        }
    }

    /// Publish a heartbeat (separate subject from messages).
    pub async fn publish_heartbeat(&self, hb: &Heartbeat) -> anyhow::Result<()> {
        match self {
            Transport::Nats(t) => t.publish_heartbeat(hb).await,
            Transport::Ws(t) => t.publish_heartbeat(hb).await,
            Transport::Http(t) => t.publish_heartbeat(hb).await,
        }
    }
}

/// Authenticated per-agent HTTP transport (`POST /agents/{id}/events` and
/// `/heartbeat`). Stamps `agent_id` and `host` on every payload before sending.
pub struct HttpTransport {
    client: reqwest::Client,
    events_url: String,
    heartbeat_url: String,
    agent_id: Uuid,
    host: String,
    token: String,
}

impl HttpTransport {
    pub fn connect(
        url: &str,
        agent_id: Uuid,
        host: &str,
        token: Option<String>,
    ) -> anyhow::Result<Self> {
        let token = token
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .ok_or_else(|| anyhow::anyhow!("http(s) transport requires an enrolled agent token"))?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            // A followed 301/302 turns the POST into a GET and could look stored.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("building HTTP transport client")?;
        let base = url.trim_end_matches('/');
        Ok(Self {
            client,
            events_url: format!("{base}/agents/{agent_id}/events"),
            heartbeat_url: format!("{base}/agents/{agent_id}/heartbeat"),
            agent_id,
            host: host.to_string(),
            token,
        })
    }

    pub async fn publish(&self, message: &Message) -> anyhow::Result<()> {
        let mut stamped = message.clone();
        stamped.event.agent_id = AgentId(self.agent_id);
        stamped.event.host = self.host.clone();
        self.post_json(&self.events_url, &stamped).await
    }

    pub async fn publish_heartbeat(&self, hb: &Heartbeat) -> anyhow::Result<()> {
        let mut stamped = hb.clone();
        stamped.agent_id = AgentId(self.agent_id);
        stamped.host = self.host.clone();
        self.post_json(&self.heartbeat_url, &stamped).await
    }

    async fn post_json<T: serde::Serialize>(&self, url: &str, value: &T) -> anyhow::Result<()> {
        let resp = self
            .client
            .post(url)
            .bearer_auth(&self.token)
            .json(value)
            .send()
            .await
            .with_context(|| format!("POST {url}"))?;
        ravn_agent::buffer::ack(url, &resp)
    }
}

/// NATS transport. async-nats reconnects automatically with backoff.
pub struct NatsTransport {
    client: async_nats::Client,
    heartbeat_subject: String,
}

impl NatsTransport {
    pub async fn connect(url: &str, agent_id: Uuid) -> anyhow::Result<Self> {
        let client = async_nats::ConnectOptions::new()
            .retry_on_initial_connect()
            .connect(url)
            .await
            .with_context(|| format!("connecting to NATS at {url}"))?;

        Ok(Self {
            client,
            heartbeat_subject: format!("ravn.heartbeat.{agent_id}"),
        })
    }

    pub async fn publish(&self, message: &Message) -> anyhow::Result<()> {
        // The server binds the subject to the payload's agent_id (#178), and a
        // buffered message may carry the id of an earlier run.
        let subject = format!("ravn.messages.{}", message.event.agent_id.0);
        self.publish_to(&subject, message).await
    }

    pub async fn publish_heartbeat(&self, hb: &Heartbeat) -> anyhow::Result<()> {
        self.publish_to(&self.heartbeat_subject, hb).await
    }

    async fn publish_to<T: serde::Serialize>(
        &self,
        subject: &str,
        value: &T,
    ) -> anyhow::Result<()> {
        let payload = serde_json::to_vec(value).context("serializing payload")?;
        self.client
            .publish(subject.to_string(), payload.into())
            .await
            .context("publishing to NATS")?;
        // Our emissions are bursty and the process may be short-lived, so flush
        // to make sure the message actually leaves before we move on.
        self.client.flush().await.context("flushing NATS")?;
        Ok(())
    }
}

type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Plain-WebSocket fallback transport for running without a broker.
pub struct WsTransport {
    url: String,
    stream: Mutex<WsStream>,
}

impl WsTransport {
    pub async fn connect(url: &str) -> anyhow::Result<Self> {
        let stream = connect_with_backoff(url).await?;
        Ok(Self {
            url: url.to_string(),
            stream: Mutex::new(stream),
        })
    }

    pub async fn publish(&self, message: &Message) -> anyhow::Result<()> {
        self.send_json(message).await
    }

    pub async fn publish_heartbeat(&self, hb: &Heartbeat) -> anyhow::Result<()> {
        self.send_json(hb).await
    }

    async fn send_json<T: serde::Serialize>(&self, value: &T) -> anyhow::Result<()> {
        let text = serde_json::to_string(value).context("serializing payload")?;
        let mut stream = self.stream.lock().await;

        if let Err(error) = stream.send(WsMessage::text(text.clone())).await {
            // The connection likely dropped; reconnect once and resend.
            tracing::warn!(%error, "WebSocket send failed; reconnecting");
            *stream = connect_with_backoff(&self.url).await?;
            stream
                .send(WsMessage::text(text))
                .await
                .context("WebSocket resend after reconnect")?;
        }

        Ok(())
    }
}

/// Connect to a WebSocket URL, retrying with exponential backoff.
async fn connect_with_backoff(url: &str) -> anyhow::Result<WsStream> {
    let mut delay = Duration::from_millis(200);
    let max_attempts = 5;

    for attempt in 1..=max_attempts {
        match connect_async(url).await {
            Ok((stream, _response)) => return Ok(stream),
            Err(error) if attempt == max_attempts => {
                return Err(anyhow::Error::new(error)
                    .context(format!("connecting to {url} after {attempt} attempts")));
            }
            Err(error) => {
                tracing::warn!(%error, attempt, "WebSocket connect failed; retrying");
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(5));
            }
        }
    }

    unreachable!("loop returns on the final attempt")
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use futures_util::StreamExt;
    use ravn_core::{AgentId, Event, JournaldPayload, Payload, Severity};
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_async;

    fn sample_message() -> Message {
        let now = Utc::now();
        Message::new(Event {
            id: Uuid::now_v7(),
            occurred_at: now,
            observed_at: now,
            agent_id: AgentId(Uuid::now_v7()),
            host: "test".into(),
            severity: Severity::Info,
            title: "hello".into(),
            category_hints: vec![],
            payload: Payload::Journald(JournaldPayload {
                message: "ping".into(),
                ..Default::default()
            }),
        })
    }

    #[tokio::test]
    async fn ws_transport_delivers_message() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // In-process WebSocket server that captures the first frame.
        let (tx, rx) = tokio::sync::oneshot::channel::<String>();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(sock).await.unwrap();
            if let Some(Ok(msg)) = ws.next().await {
                let _ = tx.send(msg.into_text().unwrap().as_str().to_string());
            }
        });

        let url = format!("ws://{addr}");
        let transport = Transport::connect(&url, Uuid::now_v7(), "test", None)
            .await
            .unwrap();
        let message = sample_message();
        transport.publish(&message).await.unwrap();

        let received = rx.await.unwrap();
        let decoded: Message = serde_json::from_str(&received).unwrap();
        assert_eq!(decoded, message);
    }

    #[tokio::test]
    async fn unknown_scheme_is_rejected() {
        let result = Transport::connect("ftp://example.com", Uuid::now_v7(), "test", None).await;
        let err = match result {
            Ok(_) => panic!("expected an error for an unsupported scheme"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("unsupported transport URL scheme"));
    }

    async fn read_http_request(
        stream: &mut TcpStream,
    ) -> (String, std::collections::HashMap<String, String>, Vec<u8>) {
        use tokio::io::AsyncReadExt;

        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        let header_end = loop {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF before headers");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let mut lines = header_str.split("\r\n");
        let req_line = lines.next().unwrap_or_default().to_string();
        let mut headers = std::collections::HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        let content_len: usize = headers
            .get("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            let n = stream.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        (req_line, headers, buf[header_end..].to_vec())
    }

    async fn spawn_http_stub(
        statuses: Vec<u16>,
        extra_header: &'static str,
    ) -> (
        String,
        tokio::task::JoinHandle<Vec<(String, std::collections::HashMap<String, String>, Vec<u8>)>>,
    ) {
        use tokio::io::AsyncWriteExt;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut seen = Vec::new();
            for status in statuses {
                let (mut stream, _) = listener.accept().await.unwrap();
                let req = read_http_request(&mut stream).await;
                seen.push(req);
                let resp = format!(
                    "HTTP/1.1 {status} STATUS\r\nLocation: /elsewhere\r\n{extra_header}Content-Length: 0\r\nConnection: close\r\n\r\n"
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
                let _ = stream.shutdown().await;
            }
            seen
        });
        (format!("http://{addr}"), handle)
    }

    #[tokio::test]
    async fn http_transport_publishes_event_with_bearer_and_stamped_fields() {
        let (base, handle) = spawn_http_stub(vec![202], "").await;
        let agent_id = Uuid::now_v7();
        let url_with_slash = format!("{base}/");
        let transport = Transport::connect(
            &url_with_slash,
            agent_id,
            "real-host",
            Some("tok-123".into()),
        )
        .await
        .unwrap();

        let mut msg = sample_message();
        msg.event.agent_id = AgentId(Uuid::now_v7());
        msg.event.host = "stale-host".into();
        transport.publish(&msg).await.unwrap();

        let seen = handle.await.unwrap();
        assert_eq!(seen.len(), 1);
        let (req_line, headers, body) = &seen[0];
        assert_eq!(
            req_line,
            &format!("POST /agents/{agent_id}/events HTTP/1.1")
        );
        assert_eq!(
            headers.get("authorization").map(String::as_str),
            Some("Bearer tok-123")
        );
        let decoded: Message = serde_json::from_slice(body).unwrap();
        assert_eq!(decoded.event.agent_id, AgentId(agent_id));
        assert_eq!(decoded.event.host, "real-host");
        assert_eq!(decoded.event.id, msg.event.id);
    }

    #[tokio::test]
    async fn http_transport_publishes_heartbeat_with_bearer_and_stamped_fields() {
        let (base, handle) = spawn_http_stub(vec![202], "").await;
        let agent_id = Uuid::now_v7();
        let transport = Transport::connect(&base, agent_id, "real-host", Some("tok-hb".into()))
            .await
            .unwrap();

        let hb = Heartbeat {
            agent_id: AgentId(Uuid::now_v7()),
            host: "stale-host".into(),
            sent_at: Utc::now(),
            uptime_secs: 42,
            last_detection: None,
            inference_enabled: false,
            events_published: 3,
        };
        transport.publish_heartbeat(&hb).await.unwrap();

        let seen = handle.await.unwrap();
        assert_eq!(seen.len(), 1);
        let (req_line, headers, body) = &seen[0];
        assert_eq!(
            req_line,
            &format!("POST /agents/{agent_id}/heartbeat HTTP/1.1")
        );
        assert_eq!(
            headers.get("authorization").map(String::as_str),
            Some("Bearer tok-hb")
        );
        let decoded: Heartbeat = serde_json::from_slice(body).unwrap();
        assert_eq!(decoded.agent_id, AgentId(agent_id));
        assert_eq!(decoded.host, "real-host");
        assert_eq!(decoded.uptime_secs, 42);
    }

    /// 429 and 503 ask the sender to slow down; `Retry-After` in seconds is
    /// passed on, a date is not (#206).
    #[tokio::test]
    async fn http_transport_backs_off_on_429_and_503() {
        use ravn_agent::buffer::Overloaded;
        for (header, retry_after) in [
            ("Retry-After: 7\r\n", Some(Duration::from_secs(7))),
            ("", None),
            ("Retry-After: Wed, 21 Oct 2026 07:28:00 GMT\r\n", None),
        ] {
            let (base, handle) = spawn_http_stub(vec![429, 503], header).await;
            let transport =
                Transport::connect(&base, Uuid::now_v7(), "real-host", Some("tok-busy".into()))
                    .await
                    .unwrap();
            for status in [429, 503] {
                let error = transport
                    .publish(&sample_message())
                    .await
                    .expect_err("must stay buffered");
                let overloaded = error
                    .downcast_ref::<Overloaded>()
                    .unwrap_or_else(|| panic!("{status}: {error}"));
                assert_eq!(overloaded.1, retry_after, "{status} with {header:?}");
            }
            assert_eq!(handle.await.unwrap().len(), 2);
        }
    }

    #[tokio::test]
    async fn http_transport_retries_on_403() {
        // 200 is not "stored": a wrong server answering it must not lose the alarm.
        let (base, handle) = spawn_http_stub(vec![403, 200, 302], "").await;
        let agent_id = Uuid::now_v7();
        let transport = Transport::connect(&base, agent_id, "real-host", Some("tok-err".into()))
            .await
            .unwrap();
        let msg = sample_message();

        let error = transport
            .publish(&msg)
            .await
            .expect_err("403 must return Err to buffer");
        assert!(error.is::<Refused>(), "an HTTP status is an answer");
        assert!(
            transport.publish(&msg).await.is_err(),
            "only 202 means stored"
        );
        assert!(
            transport.publish(&msg).await.is_err(),
            "a redirect is not followed"
        );
        let seen = handle.await.unwrap();
        assert_eq!(seen.len(), 3);
    }

    #[tokio::test]
    async fn http_transport_drops_on_400_413_422() {
        let (base, handle) = spawn_http_stub(vec![422, 400, 413], "X-Ravn-Publish: 1\r\n").await;
        let agent_id = Uuid::now_v7();
        let transport = Transport::connect(&base, agent_id, "real-host", Some("tok-drop".into()))
            .await
            .unwrap();
        let msg = sample_message();

        transport
            .publish(&msg)
            .await
            .expect("422 must be dropped (Ok)");
        transport
            .publish(&msg)
            .await
            .expect("400 must be dropped (Ok)");
        transport
            .publish(&msg)
            .await
            .expect("413 must be dropped (Ok)");
        let seen = handle.await.unwrap();
        assert_eq!(seen.len(), 3);
    }

    #[tokio::test]
    async fn http_transport_keeps_a_proxy_rejection() {
        let (base, handle) = spawn_http_stub(vec![422, 400, 413], "").await;
        let transport = Transport::connect(&base, Uuid::now_v7(), "real-host", Some("tok".into()))
            .await
            .unwrap();
        let msg = sample_message();

        for _ in 0..3 {
            assert!(
                transport.publish(&msg).await.is_err(),
                "not ravn's answer: keep the alarm"
            );
        }
        assert_eq!(handle.await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn nats_transport_publishes_on_the_payloads_own_id() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("nats://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            sock.write_all(b"INFO {\"max_payload\":1048576}\r\n")
                .await
                .unwrap();
            let (read, mut write) = sock.into_split();
            let mut lines = tokio::io::BufReader::new(read).lines();
            while let Some(line) = lines.next_line().await.unwrap() {
                if line == "PING" {
                    write.write_all(b"PONG\r\n").await.unwrap();
                } else if let Some(rest) = line.strip_prefix("PUB ") {
                    return rest.split(' ').next().unwrap().to_string();
                }
            }
            panic!("no PUB received");
        });

        let transport = Transport::connect(&url, Uuid::now_v7(), "h", None)
            .await
            .unwrap();
        // Buffered by an earlier run, so its id is not the transport's.
        let message = sample_message();
        transport.publish(&message).await.unwrap();

        let want = format!("ravn.messages.{}", message.event.agent_id.0);
        let got = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, want);
    }

    #[tokio::test]
    async fn http_transport_requires_token() {
        for url in ["http://127.0.0.1:1", "https://127.0.0.1:1"] {
            let err = match Transport::connect(url, Uuid::now_v7(), "h", None).await {
                Ok(_) => panic!("{url} without a token must fail"),
                Err(err) => err,
            };
            assert!(
                err.to_string().contains("token"),
                "expected missing-token error for {url}, got: {err}"
            );
        }
    }

    #[tokio::test]
    async fn enrolled_agent_refuses_nats() {
        for url in ["nats://127.0.0.1:1", "tls://127.0.0.1:1"] {
            let connect = Transport::connect(url, Uuid::now_v7(), "h", Some("t".into()));
            let err = match tokio::time::timeout(Duration::from_secs(2), connect).await {
                Ok(Err(err)) => err,
                Ok(Ok(_)) => panic!("{url} with a token must fail"),
                Err(_) => panic!("{url} with a token kept connecting"),
            };
            let err = err.to_string();
            assert!(
                err.contains("#246") && err.contains("http(s)://"),
                "{url}: {err}"
            );
        }
    }
}
