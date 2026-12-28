//! Outbound publishing: every message goes through the outbox (#202), over NATS
//! (default) or authenticated HTTP ingest.
//!
//! The agent publishes to NATS unless `RAVN_INGEST_URL` is set, in which case
//! it uses the authenticated HTTP ingest endpoint with its ServiceAccount
//! token (#57). Both controller and node-agent go through this one type so the
//! choice lives in a single place. A message is written to the outbox
//! (`ravn_agent::buffer`, shared with `ravnd`) and a drain task publishes it,
//! so an outage or a container restart does not lose it.

use std::sync::Arc;

use prometheus::IntCounter;
use ravn_agent::buffer::{self, Buffer};
use ravn_core::Message;
use tokio::sync::Notify;

use crate::config::Config;
use crate::http::HttpPublisher;
use crate::metrics::Metrics;
use crate::nats::NatsPublisher;

enum Transport {
    Nats(NatsPublisher),
    Http(HttpPublisher),
}

/// The outbox, its drain task and the connected transport.
#[derive(Clone)]
pub struct Publisher {
    outbox: Arc<Buffer>,
    wake: Arc<Notify>,
    transport: Arc<Transport>,
    metrics: Metrics,
    published: IntCounter,
    failures: IntCounter,
}

impl Publisher {
    pub fn metrics(&self) -> &Metrics {
        &self.metrics
    }

    async fn send(&self, message: &Message) -> anyhow::Result<()> {
        let accepted = match self.transport.as_ref() {
            Transport::Nats(p) => p.publish(message).await.map(|()| true),
            Transport::Http(p) => p.publish_accepted(message).await,
        };
        if matches!(accepted, Ok(true)) {
            self.published.inc();
        } else {
            self.failures.inc();
        }
        accepted.map(|_| ())
    }

    /// Open the outbox (in memory if `buffer_path` cannot be opened), connect
    /// the transport implied by the config (HTTP ingest when `ingest_url` is
    /// set, otherwise NATS) and start the drain.
    pub async fn connect(config: &Config) -> anyhow::Result<Self> {
        let outbox = Arc::new(Buffer::open_or_memory(
            &config.buffer_path,
            config.buffer_max,
        )?);
        let wake = Arc::new(Notify::new());
        let transport = Arc::new(match &config.ingest_url {
            Some(url) => {
                tracing::info!(url, "publishing via authenticated HTTP ingest");
                Transport::Http(HttpPublisher::new(
                    url.clone(),
                    config.sa_token_file.clone(),
                )?)
            }
            None => {
                tracing::info!(url = %config.nats_url, "publishing via NATS");
                Transport::Nats(NatsPublisher::connect(&config.nats_url).await?)
            }
        });
        let (metrics, published, failures) = Metrics::publisher(outbox.clone())?;
        let publisher = Self {
            outbox,
            wake,
            transport,
            metrics,
            published,
            failures,
        };
        let drain = Arc::new(publisher.clone());
        buffer::spawn_drain(
            publisher.outbox.clone(),
            publisher.wake.clone(),
            move |message| {
                let drain = drain.clone();
                async move { drain.send(&message).await }
            },
        );
        Ok(publisher)
    }

    /// Queue a message for delivery; see [`buffer::queue`].
    pub async fn publish(&self, message: &Message) {
        buffer::queue(&self.outbox, &self.wake, message, || self.send(message)).await;
    }
}
