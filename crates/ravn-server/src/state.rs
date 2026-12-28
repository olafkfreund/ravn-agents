//! Shared application state handed to HTTP handlers and the ingestion task.

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sqlx::PgPool;
use tokio::sync::{broadcast, Semaphore};

use crate::auth::{IngestAuth, TokenReviewValidator, UserAuth};
use crate::ca::Ca;
use crate::command::{CommandQueue, CommandSigner};
use crate::db::StoredEvent;
use crate::inference::InferenceClient;
use crate::knowledge::KnowledgeBase;
use crate::metrics::Metrics;
use crate::policy::{ControlSnapshot, PolicyEngine};
use crate::remediation::RemediationStore;
use crate::rules::LiveRules;

/// Public OIDC settings the portal SPA needs to start the auth-code+PKCE flow
/// (#26). Served at `/auth/config`; contains no secrets.
#[derive(Clone, serde::Serialize)]
pub struct OidcPublic {
    pub issuer: String,
    pub client_id: String,
    pub scopes: String,
}

/// Resolves an agent token hash to the agent's id and registered host.
pub type AgentLookup =
    fn(
        &PgPool,
        [u8; 32],
    ) -> futures_util::future::BoxFuture<'_, anyhow::Result<Option<(uuid::Uuid, String)>>>;

pub fn lookup_agent(
    pool: &PgPool,
    hash: [u8; 32],
) -> futures_util::future::BoxFuture<'_, anyhow::Result<Option<(uuid::Uuid, String)>>> {
    Box::pin(async move {
        crate::db::agent_for_token_hash(pool, &hash)
            .await?
            .map(|(id, host)| Ok((id.parse()?, host)))
            .transpose()
    })
}

/// Most remediation Prepare tasks in flight; further events wait (#193).
pub const PREPARE_CONCURRENCY: usize = 8;
/// Most explanation tasks in flight; further events are not explained (#193).
pub const EXPLAIN_CONCURRENCY: usize = 4;

/// Which long-running tasks currently work, as reported by `/ready` (#191).
#[derive(Clone, Default)]
pub struct TaskHealth {
    pub ingest: Arc<AtomicBool>,
    pub heartbeats: Arc<AtomicBool>,
    pub control_refresh: Arc<AtomicBool>,
}

/// Rerun `task` whenever it returns or panics. The task raises `up` itself once
/// it works; this only lowers it.
pub fn supervise<F>(name: &'static str, up: Arc<AtomicBool>, task: impl Fn() -> F + Send + 'static)
where
    F: Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        let mut backoff = Duration::from_secs(1);
        loop {
            let started = Instant::now();
            let outcome = tokio::spawn(task()).await;
            up.store(false, Ordering::SeqCst);
            let (delay, next) = restart_delay(backoff, started.elapsed());
            backoff = next;
            tracing::error!(task = name, error = ?outcome.err(), ?delay, "task stopped; restarting");
            tokio::time::sleep(delay).await;
        }
    });
}

/// (wait before this restart, backoff for the next one): doubles up to 30 s,
/// and a run of 30 s or more starts over at 1 s.
fn restart_delay(backoff: Duration, ran: Duration) -> (Duration, Duration) {
    let delay = if ran >= Duration::from_secs(30) {
        Duration::from_secs(1)
    } else {
        backoff
    };
    (delay, (delay * 2).min(Duration::from_secs(30)))
}

/// Cloneable handle to the control plane's runtime dependencies.
#[derive(Clone)]
pub struct AppState {
    /// PostgreSQL connection pool.
    pub pool: PgPool,
    pub promotion: crate::config::PromotionConfig,
    /// NATS client (cloneable; shares the underlying connection).
    pub nats: async_nats::Client,
    /// Fan-out of freshly ingested events to live WebSocket subscribers (#29).
    pub events_tx: broadcast::Sender<StoredEvent>,
    /// API auth tokens (#26). Auth is enforced only when at least one is set.
    pub admin_token: Option<String>,
    pub viewer_token: Option<String>,
    /// Origins allowed to call the API from a browser (#210); empty: no CORS headers.
    pub cors_origins: Vec<axum::http::HeaderValue>,
    pub agent_lookup: AgentLookup,
    pub legacy_agent_auth: bool,
    pub legacy_warnings:
        Arc<std::sync::Mutex<std::collections::HashMap<uuid::Uuid, std::time::Instant>>>,
    /// Prometheus metrics (#40).
    pub metrics: Arc<Metrics>,
    /// Internal CA for agent enrollment (#19). `None` disables `/enroll`.
    pub ca: Option<Arc<Ca>>,
    /// Bootstrap token agents present to enroll. Paired with `ca`.
    pub enroll_token: Option<String>,
    /// Bearer token of the alert endpoints (#232). `None` disables them.
    pub alert_token: Option<String>,
    /// ServiceAccount-token validator for the authenticated HTTP ingest
    /// endpoint (#57). `None` disables JWKS validation.
    pub ingest_auth: Option<Arc<IngestAuth>>,
    /// Kubernetes TokenReview fallback for ingest auth (#102).
    pub ingest_token_review: Option<Arc<TokenReviewValidator>>,
    /// Hosts each ingest ServiceAccount may report for (#178).
    pub ingest_allow: Arc<crate::config::IngestAllow>,
    /// Enrolled agent ids that may publish over NATS (#246).
    pub nats_trusted_ids: Arc<std::collections::HashSet<uuid::Uuid>>,
    /// Shared inference client for async K8s-event explanations (#58). `None`
    /// disables explanation generation.
    pub inference: Option<Arc<InferenceClient>>,
    /// Portal user OIDC validator (#26). `None` disables user OIDC (static
    /// tokens still apply).
    pub user_auth: Option<Arc<UserAuth>>,
    /// Public OIDC settings served to the SPA at `/auth/config` (#26).
    pub oidc_public: Option<OidcPublic>,
    /// Ed25519 signer for remediation commands; its public key is delivered to
    /// agents at enrollment (#114).
    pub command_signer: Arc<CommandSigner>,
    /// Per-agent queue of signed commands awaiting pull, plus reported results
    /// (#114). The orchestrator (#115) enqueues; agents pull and report.
    pub command_queue: Arc<CommandQueue>,
    /// Curated templates and policy, published together on reload.
    pub rules: Arc<LiveRules>,
    /// In-memory remediation records: proposals, decisions, results (#115).
    pub remediations: Arc<RemediationStore>,
    /// Per-environment remediation knowledge base (#118): deterministic
    /// retrospective writing, recall, and gap tracking. Disabled when
    /// `RAVN_KB_DIR` is unset.
    pub knowledge: Arc<KnowledgeBase>,
    /// Declarative default-deny policy engine: decides auto vs. approve vs.
    /// forbid, with the circuit breaker and kill switch (#116).
    pub policy: Arc<PolicyEngine>,
    /// How long (seconds) signed commands stay valid (#114/#115).
    pub command_ttl_secs: i64,
    /// Per-sender rate limiter for HTTP publishing, consumed after
    /// authentication (#178).
    pub ingest_rate_limiter: Arc<std::sync::Mutex<RateLimiter>>,
    /// One global bucket in front of TokenReview, a network call that an
    /// anonymous caller can trigger.
    pub token_review_limiter: Arc<std::sync::Mutex<TokenBucket>>,
    /// Serialises reads and atomic writes of `settings.json` so concurrent
    /// saves cannot overwrite a secret with a stale copy (#169).
    pub settings_lock: Arc<tokio::sync::Mutex<()>>,
    /// Failed-auth lookup throttle and denied-request warning cap (#181, #174).
    pub auth_throttle: Arc<std::sync::Mutex<crate::auth::AuthThrottle>>,
    /// Caps the per-event Prepare tasks (#193).
    pub prepare_slots: Arc<Semaphore>,
    /// Caps the per-event explanation tasks (#193).
    pub explain_slots: Arc<Semaphore>,

    /// Health of the supervised tasks (#191).
    pub tasks: TaskHealth,
    /// A callback URL and at least one sink approver are configured (#254).
    pub chat_callbacks: bool,
    /// Outbound notifications (#231); `None` when `RAVN_NOTIFY_FILE` is unset.
    pub notifier: Option<Arc<crate::notify::Notifier>>,
}

impl AppState {
    pub fn ticket_routes(&self) -> Option<&crate::notify::Notifier> {
        self.notifier.as_deref().filter(|n| n.tickets_enabled())
    }

    /// Route and queue a notification (#231). Never waits. Built only when
    /// notifications are on, so the redaction costs nothing otherwise.
    pub fn notify(&self, n: impl FnOnce() -> crate::notify::Notification) {
        if let Some(notifier) = &self.notifier {
            notifier.notify(n(), &self.metrics);
        }
    }

    /// Count a notification an operator silence held back (#233).
    pub fn silenced(&self) {
        if self.notifier.is_some() {
            self.metrics
                .notifications
                .with_label_values(&["silenced"])
                .inc();
        }
    }

    /// Put the stored controls in force (ignored when stale) and show them.
    pub fn apply_control(&self, snapshot: ControlSnapshot) {
        self.policy.apply_if_newer(snapshot);
        let now = self.policy.control();
        self.metrics
            .kill_switch_active
            .set(i64::from(!now.auto_remediation));
        self.metrics.fleet_frozen.set(i64::from(now.freeze));
    }
}

/// One token bucket per authenticated sender. Keys are allowlisted
/// ServiceAccounts and enrolled agent ids, so the map stays small.
pub struct RateLimiter {
    capacity: f64,
    refill_rate: f64,
    buckets: HashMap<String, TokenBucket>,
}

impl RateLimiter {
    pub fn new(capacity: f64, refill_rate: f64) -> Self {
        Self {
            capacity,
            refill_rate,
            buckets: HashMap::new(),
        }
    }

    pub fn consume(&mut self, key: &str) -> bool {
        self.buckets
            .entry(key.to_owned())
            .or_insert_with(|| TokenBucket::new(self.capacity, self.refill_rate))
            .consume(1.0)
    }
}

/// A thread-safe token bucket rate-limiter.
pub struct TokenBucket {
    capacity: f64,
    tokens: f64,
    refill_rate: f64,
    last_refill: std::time::Instant,
}

impl TokenBucket {
    pub fn new(capacity: f64, refill_rate: f64) -> Self {
        Self {
            capacity,
            tokens: capacity,
            refill_rate,
            last_refill: std::time::Instant::now(),
        }
    }

    pub fn consume(&mut self, amount: f64) -> bool {
        let now = std::time::Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;

        self.tokens = (self.tokens + elapsed * self.refill_rate).min(self.capacity);

        if self.tokens >= amount {
            self.tokens -= amount;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod supervise_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    /// Bounded, so that a task which is never restarted fails instead of hanging.
    async fn until(condition: impl Fn() -> bool) -> bool {
        for _ in 0..500 {
            if condition() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    #[tokio::test]
    async fn supervise_restarts() {
        let up = Arc::new(AtomicBool::new(false));
        let runs = Arc::new(AtomicUsize::new(0));
        let (flag, count) = (up.clone(), runs.clone());
        supervise("test", up.clone(), move || {
            let (flag, count) = (flag.clone(), count.clone());
            async move {
                flag.store(true, Ordering::SeqCst);
                match count.fetch_add(1, Ordering::SeqCst) {
                    0 => {}
                    1 => panic!("second run"),
                    _ => std::future::pending().await,
                }
            }
        });
        let at =
            |run, raised| runs.load(Ordering::SeqCst) == run && up.load(Ordering::SeqCst) == raised;
        assert!(
            until(|| at(1, false)).await,
            "flag stayed up after a return"
        );
        assert!(
            until(|| at(2, false)).await,
            "not restarted, or flag stayed up after a panic"
        );
        assert!(until(|| at(3, true)).await, "not restarted after a panic");
    }

    #[test]
    fn supervise_delay_resets() {
        let secs = Duration::from_secs;
        assert_eq!(restart_delay(secs(1), secs(0)), (secs(1), secs(2)));
        assert_eq!(restart_delay(secs(16), secs(29)), (secs(16), secs(30)));
        assert_eq!(restart_delay(secs(30), secs(0)), (secs(30), secs(30)));
        assert_eq!(restart_delay(secs(30), secs(30)), (secs(1), secs(2)));
    }
}
