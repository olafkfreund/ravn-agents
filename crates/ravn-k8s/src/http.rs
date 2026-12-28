//! Authenticated HTTP ingest transport (#57).
//!
//! Publishes [`Message`]s by POSTing them to the control plane's `/ingest`
//! endpoint with the pod's projected ServiceAccount token as a bearer
//! credential. The token is re-read from disk on each publish so kubelet token
//! rotation (projected tokens refresh well before expiry) is picked up without
//! a restart.

use std::time::Duration;

use anyhow::Context;
use ravn_core::Message;

/// HTTP publisher targeting the control plane's authenticated ingest endpoint.
pub struct HttpPublisher {
    client: reqwest::Client,
    ingest_url: String,
    token_file: String,
}

impl HttpPublisher {
    /// Build a publisher for the given ingest URL and SA-token file path.
    pub fn new(ingest_url: String, token_file: String) -> anyhow::Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            // A followed 301/302 turns the POST into a GET and could look stored.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("building HTTP client")?;
        Ok(Self {
            client,
            ingest_url,
            token_file,
        })
    }

    /// POST a message with the current ServiceAccount token. `Ok` means the
    /// outbox entry can be removed (`ravn_agent::buffer::ack`).
    pub async fn publish(&self, message: &Message) -> anyhow::Result<()> {
        self.publish_accepted(message).await.map(|_| ())
    }

    /// Whether the server stored the event. A permanent rejection retires it too.
    pub(crate) async fn publish_accepted(&self, message: &Message) -> anyhow::Result<bool> {
        let token = tokio::fs::read_to_string(&self.token_file)
            .await
            .with_context(|| format!("reading ServiceAccount token at {}", self.token_file))?;

        let response = self
            .client
            .post(&self.ingest_url)
            .bearer_auth(token.trim())
            .json(message)
            .send()
            .await
            .with_context(|| format!("POSTing to {}", self.ingest_url))?;

        ravn_agent::buffer::ack(&self.ingest_url, &response)?;
        Ok(response.status() == reqwest::StatusCode::ACCEPTED)
    }
}
