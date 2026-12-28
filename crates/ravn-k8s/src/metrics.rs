//! Private Prometheus registry for one Kubernetes agent process.

use std::{future::Future, net::SocketAddr, sync::Arc};

use anyhow::Context;
use axum::{
    extract::State,
    http::{header::CONTENT_TYPE, StatusCode},
    routing::get,
    Router,
};
use prometheus::{IntCounter, IntGauge, Registry, TextEncoder};
use ravn_agent::buffer::Buffer;

#[derive(Clone, Default)]
pub struct Metrics {
    registry: Registry,
    queue: Option<(Arc<Buffer>, IntGauge)>,
}

impl Metrics {
    fn counter(&self, name: &str, help: &str) -> prometheus::Result<IntCounter> {
        let counter = IntCounter::new(name, help)?;
        self.registry.register(Box::new(counter.clone()))?;
        Ok(counter)
    }

    pub(crate) fn publisher(
        queue: Arc<Buffer>,
    ) -> prometheus::Result<(Self, IntCounter, IntCounter)> {
        let mut metrics = Self::default();
        let published = metrics.counter(
            "ravn_k8s_events_published_total",
            "Event sends accepted by the transport",
        )?;
        let failures = metrics.counter(
            "ravn_k8s_publish_failures_total",
            "Failed event publish attempts",
        )?;
        let depth = IntGauge::new("ravn_k8s_queue_depth", "Rows pending in the event outbox")?;
        metrics.registry.register(Box::new(depth.clone()))?;
        metrics.queue = Some((queue, depth));
        Ok((metrics, published, failures))
    }

    pub async fn encode(&self) -> anyhow::Result<String> {
        let metrics = self.clone();
        tokio::task::spawn_blocking(move || {
            if let Some((queue, depth)) = metrics.queue {
                depth.set(queue.len()?);
            }
            Ok(TextEncoder::new().encode_to_string(&metrics.registry.gather())?)
        })
        .await?
    }

    pub fn executor() -> prometheus::Result<(Self, CommandsStarted)> {
        let metrics = Self::default();
        let started = metrics.counter(
            "ravn_k8s_executor_commands_started_total",
            "Commands the Kubernetes executor started handling",
        )?;
        Ok((metrics, CommandsStarted(started)))
    }

    pub async fn serve_from_env(&self) -> anyhow::Result<()> {
        let value = match std::env::var("RAVN_K8S_METRICS_BIND") {
            Ok(value) => Some(value),
            Err(std::env::VarError::NotPresent) => None,
            Err(error) => return Err(error).context("reading RAVN_K8S_METRICS_BIND"),
        };
        self.serve(parse_bind(value.as_deref())?).await?;
        Ok(())
    }

    pub async fn serve(&self, bind: Option<SocketAddr>) -> anyhow::Result<Option<SocketAddr>> {
        let Some(addr) = bind else { return Ok(None) };
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding Kubernetes metrics listener at {addr}"))?;
        let addr = listener.local_addr()?;
        let app = Router::new()
            .route(
                "/metrics",
                get(scrape).head(|| async { StatusCode::METHOD_NOT_ALLOWED }),
            )
            .with_state(self.clone());
        tokio::spawn(async move {
            if let Err(error) = axum::serve(listener, app).await {
                tracing::error!(%error, %addr, "Kubernetes metrics listener stopped");
            }
        });
        Ok(Some(addr))
    }
}

/// An absent or whitespace-only bind leaves the listener disabled.
pub fn parse_bind(value: Option<&str>) -> anyhow::Result<Option<SocketAddr>> {
    value
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::parse)
        .transpose()
        .context("RAVN_K8S_METRICS_BIND must be a socket address")
}

async fn scrape(
    State(metrics): State<Metrics>,
) -> Result<impl axum::response::IntoResponse, StatusCode> {
    let body = metrics.encode().await.map_err(|error| {
        tracing::warn!(%error, "Kubernetes metrics scrape failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    Ok((
        [(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        body,
    ))
}

#[derive(Clone)]
pub struct CommandsStarted(IntCounter);

impl CommandsStarted {
    pub async fn dispatch<F: Future>(self, command: F) -> F::Output {
        self.0.inc();
        command.await
    }
}
