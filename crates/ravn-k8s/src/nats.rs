//! Minimal NATS publisher: the controller emits [`Message`]s on the same
//! `ravn.messages.<id>` subject the host agent uses, so the control plane's
//! existing ingestion (`ravn.messages.*`) picks them up unchanged (#22).

use anyhow::Context;
use ravn_core::Message;

/// Read `NATS_USER` and `NATS_PASSWORD` (or `NATS_PASSWORD_FILE`); both or neither.
fn nats_auth(get: &impl Fn(&str) -> Option<String>) -> anyhow::Result<Option<(String, String)>> {
    let var = |k: &str| get(k).filter(|v| !v.is_empty());
    let user = var("NATS_USER");
    let password = match var("NATS_PASSWORD") {
        Some(p) => Some(p),
        None => match var("NATS_PASSWORD_FILE") {
            Some(path) => {
                let raw = std::fs::read_to_string(&path).context("reading NATS_PASSWORD_FILE")?;
                let trimmed = raw.trim();
                anyhow::ensure!(!trimmed.is_empty(), "NATS_PASSWORD_FILE is empty");
                Some(trimmed.to_owned())
            }
            None => None,
        },
    };
    match (user, password) {
        (Some(u), Some(p)) => Ok(Some((u, p))),
        (None, None) => Ok(None),
        _ => anyhow::bail!(
            "set both NATS_USER and NATS_PASSWORD (or NATS_PASSWORD_FILE), or neither"
        ),
    }
}

/// Build NATS connect options with initial retry and optional user/password auth (#178).
pub fn connect_options() -> anyhow::Result<async_nats::ConnectOptions> {
    let opts = async_nats::ConnectOptions::new().retry_on_initial_connect();
    let get = |k: &str| std::env::var(k).ok();
    Ok(match nats_auth(&get)? {
        Some((user, password)) => opts.user_and_password(user, password),
        None => opts,
    })
}

/// A connected outbound NATS publisher; each message goes out on the subject of
/// its own `agent_id`.
pub struct NatsPublisher {
    client: async_nats::Client,
}

impl NatsPublisher {
    /// Connect to NATS, retrying the initial connect with backoff.
    pub async fn connect(url: &str) -> anyhow::Result<Self> {
        let client = connect_options()?
            .connect(url)
            .await
            .with_context(|| format!("connecting to NATS at {url}"))?;
        Ok(Self { client })
    }

    /// Publish a message and flush, so it leaves the process before we move on.
    pub async fn publish(&self, message: &Message) -> anyhow::Result<()> {
        let payload = serde_json::to_vec(message).context("serializing message")?;
        // The server binds the subject to the payload's agent_id (#178), and a
        // queued message may carry an earlier container's id.
        let subject = format!("ravn.messages.{}", message.event.agent_id.0);
        self.client
            .publish(subject, payload.into())
            .await
            .context("publishing to NATS")?;
        self.client.flush().await.context("flushing NATS")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    struct TempFile(PathBuf);

    impl TempFile {
        fn write(contents: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("ravn-k8s-nats-auth-{}.txt", uuid::Uuid::now_v7()));
            std::fs::write(&path, contents).unwrap();
            Self(path)
        }

        fn as_str(&self) -> String {
            self.0.display().to_string()
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn lookup<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k| {
            vars.iter()
                .find(|(name, _)| *name == k)
                .map(|(_, v)| (*v).to_string())
        }
    }

    #[test]
    fn nats_auth_none_when_unset() {
        assert_eq!(nats_auth(&lookup(&[])).unwrap(), None);
        assert_eq!(
            nats_auth(&lookup(&[("NATS_USER", ""), ("NATS_PASSWORD", "")])).unwrap(),
            None
        );
    }

    #[test]
    fn nats_auth_user_and_plain_password() {
        let creds = nats_auth(&lookup(&[
            ("NATS_USER", "ravn"),
            ("NATS_PASSWORD", "s3cr3t"),
        ]))
        .unwrap();
        assert_eq!(creds, Some(("ravn".into(), "s3cr3t".into())));
    }

    #[test]
    fn nats_auth_user_and_password_file() {
        let file = TempFile::write("  from-file\n");
        let path = file.as_str();
        let creds = nats_auth(&lookup(&[
            ("NATS_USER", "ravn"),
            ("NATS_PASSWORD_FILE", &path),
        ]))
        .unwrap();
        assert_eq!(creds, Some(("ravn".into(), "from-file".into())));

        // Plain NATS_PASSWORD takes precedence over NATS_PASSWORD_FILE.
        let both = nats_auth(&lookup(&[
            ("NATS_USER", "ravn"),
            ("NATS_PASSWORD", "plain"),
            ("NATS_PASSWORD_FILE", &path),
        ]))
        .unwrap();
        assert_eq!(both, Some(("ravn".into(), "plain".into())));

        // Empty / whitespace-only password file fails.
        let empty = TempFile::write(" \n ");
        let empty_path = empty.as_str();
        assert!(nats_auth(&lookup(&[
            ("NATS_USER", "ravn"),
            ("NATS_PASSWORD_FILE", &empty_path)
        ]))
        .is_err());

        // Missing password file fails.
        let missing = std::env::temp_dir()
            .join(format!("ravn-k8s-missing-{}.txt", uuid::Uuid::now_v7()))
            .display()
            .to_string();
        assert!(nats_auth(&lookup(&[
            ("NATS_USER", "ravn"),
            ("NATS_PASSWORD_FILE", &missing)
        ]))
        .is_err());
    }

    #[test]
    fn nats_auth_rejects_partial_credentials() {
        let file = TempFile::write("file-secret\n");
        let path = file.as_str();

        for single in [
            ("NATS_USER", "ravn"),
            ("NATS_PASSWORD", "super-secret-value"),
            ("NATS_PASSWORD_FILE", path.as_str()),
        ] {
            let err = nats_auth(&lookup(&[single])).unwrap_err();
            let msg = format!("{err:#}");
            assert!(
                !msg.contains("super-secret-value"),
                "error must not leak password"
            );
            assert!(
                !msg.contains("file-secret"),
                "error must not leak password from file"
            );
        }
    }

    #[tokio::test]
    async fn nats_publishes_on_the_payloads_own_id() {
        use ravn_core::{AgentId, Event, JournaldPayload, Payload, Severity};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("nats://{}", listener.local_addr().unwrap());
        // Ignores the client's CONNECT line; returns the subject of the first PUB.
        let (subject, received) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let mut subject = Some(subject);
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
                    if let Some(subject) = subject.take() {
                        subject
                            .send(rest.split(' ').next().unwrap().to_string())
                            .unwrap();
                    }
                }
            }
        });

        // Queued by an earlier container, so its id is not the running one.
        let now = chrono::Utc::now();
        let message = Message::new(Event {
            id: uuid::Uuid::now_v7(),
            occurred_at: now,
            observed_at: now,
            agent_id: AgentId(uuid::Uuid::now_v7()),
            host: "h".into(),
            severity: Severity::Warning,
            title: "t".into(),
            category_hints: vec![],
            payload: Payload::Journald(JournaldPayload {
                message: "m".into(),
                ..Default::default()
            }),
        });
        let config = crate::config::Config {
            nats_url: url,
            agent_id: message.event.agent_id,
            host: "h".into(),
            namespace: None,
            node_name: None,
            ingest_url: None,
            sa_token_file: String::new(),
            buffer_path: ":memory:".into(),
            buffer_max: 100,
        };
        let publisher = crate::publish::Publisher::connect(&config).await.unwrap();
        publisher.publish(&message).await;

        let want = format!("ravn.messages.{}", message.event.agent_id.0);
        let got = tokio::time::timeout(std::time::Duration::from_secs(5), received)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, want, "a queued message must go out on its own id");
        let mut oversized = message;
        oversized.event.id = uuid::Uuid::now_v7();
        oversized.event.title = "x".repeat(1048576);
        publisher.publish(&oversized).await;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let text = publisher.metrics().encode().await.unwrap();
                if text
                    .lines()
                    .any(|line| line == "ravn_k8s_publish_failures_total 1")
                {
                    assert!(text
                        .lines()
                        .any(|line| line == "ravn_k8s_events_published_total 1"));
                    assert!(text.lines().any(|line| line == "ravn_k8s_queue_depth 1"));
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
}
