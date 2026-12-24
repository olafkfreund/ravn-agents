//! Minimal NATS publisher: the controller emits [`Message`]s on the same
//! `ravn.messages.<id>` subject the host agent uses, so the control plane's
//! existing ingestion (`ravn.messages.*`) picks them up unchanged (#22).

use anyhow::Context;
use ravn_core::{AgentId, Message};

/// Read `NATS_USER` and `NATS_PASSWORD` (or `NATS_PASSWORD_FILE`); both or neither.
fn nats_auth(get: &impl Fn(&str) -> Option<String>) -> anyhow::Result<Option<(String, String)>> {
    let var = |k: &str| get(k).filter(|v| !v.is_empty());
    let user = var("NATS_USER");
    let password = match var("NATS_PASSWORD") {
        Some(p) => Some(p),
        None => match var("NATS_PASSWORD_FILE") {
            Some(path) => {
                let raw =
                    std::fs::read_to_string(&path).context("reading NATS_PASSWORD_FILE")?;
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

/// A connected outbound NATS publisher bound to the agent's subject.
pub struct NatsPublisher {
    client: async_nats::Client,
    subject: String,
}

impl NatsPublisher {
    /// Connect to NATS, retrying the initial connect with backoff.
    pub async fn connect(url: &str, agent_id: AgentId) -> anyhow::Result<Self> {
        let client = connect_options()?
            .connect(url)
            .await
            .with_context(|| format!("connecting to NATS at {url}"))?;
        Ok(Self { client, subject: format!("ravn.messages.{}", agent_id.0) })
    }

    /// Publish a message and flush, so it leaves the process before we move on.
    pub async fn publish(&self, message: &Message) -> anyhow::Result<()> {
        let payload = serde_json::to_vec(message).context("serializing message")?;
        self.client
            .publish(self.subject.clone(), payload.into())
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
        move |k| vars.iter().find(|(name, _)| *name == k).map(|(_, v)| (*v).to_string())
    }

    #[test]
    fn nats_auth_none_when_unset() {
        assert_eq!(nats_auth(&lookup(&[])).unwrap(), None);
        assert_eq!(nats_auth(&lookup(&[("NATS_USER", ""), ("NATS_PASSWORD", "")])).unwrap(), None);
    }

    #[test]
    fn nats_auth_user_and_plain_password() {
        let creds = nats_auth(&lookup(&[("NATS_USER", "ravn"), ("NATS_PASSWORD", "s3cr3t")]))
            .unwrap();
        assert_eq!(creds, Some(("ravn".into(), "s3cr3t".into())));
    }

    #[test]
    fn nats_auth_user_and_password_file() {
        let file = TempFile::write("  from-file\n");
        let path = file.as_str();
        let creds =
            nats_auth(&lookup(&[("NATS_USER", "ravn"), ("NATS_PASSWORD_FILE", &path)])).unwrap();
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
        assert!(
            nats_auth(&lookup(&[("NATS_USER", "ravn"), ("NATS_PASSWORD_FILE", &empty_path)]))
                .is_err()
        );

        // Missing password file fails.
        let missing = std::env::temp_dir()
            .join(format!("ravn-k8s-missing-{}.txt", uuid::Uuid::now_v7()))
            .display()
            .to_string();
        assert!(
            nats_auth(&lookup(&[("NATS_USER", "ravn"), ("NATS_PASSWORD_FILE", &missing)]))
                .is_err()
        );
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
            assert!(!msg.contains("super-secret-value"), "error must not leak password");
            assert!(!msg.contains("file-secret"), "error must not leak password from file");
        }
    }
}
