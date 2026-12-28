//! `ravn-server` — the Ravn control plane.
//!
//! Axum API skeleton (#23): config, structured tracing, liveness/readiness
//! probes, and a served OpenAPI document. NATS ingestion + Postgres
//! persistence (#24), the agent registry (#25), and auth (#26) hang off this.

mod alert;
mod api;
mod audit;
mod auth;
mod ca;
mod command;
mod config;
mod db;
mod dryrun;
mod incidents;
mod inference;
mod ingest;
mod knowledge;
mod metrics;
mod notify;
mod policy;
mod remediation;
mod rules;
mod silence;
mod state;
mod tickets;
mod triage;

use anyhow::Context;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

use crate::auth::{IngestAuth, Jwks, TokenReviewValidator, UserAuth};
use crate::config::{Config, IngestAuthConfig, JwksSource, OidcConfig};
use crate::state::{AppState, OidcPublic};

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Offline template dry-run (#235): before any config, tracing or connection.
    if std::env::args().nth(1).as_deref() == Some("templates") {
        return dryrun::main(std::env::args().skip(2).collect());
    }
    // Audit export and offline verification (#255): no server config.
    if std::env::args().nth(1).as_deref() == Some("audit") {
        return audit::main(std::env::args().skip(2).collect()).await;
    }
    #[cfg(unix)]
    let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .context("installing SIGHUP handler")?;
    let config = Config::from_env()?;
    init_tracing(&config);

    if config.insecure_no_auth {
        const WARNING: &str =
            "RAVN_INSECURE_NO_AUTH=1 allows the API to start without authentication";
        tracing::warn!("{WARNING}");
        tokio::spawn(async {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(600)).await;
                tracing::warn!("{WARNING}");
            }
        });
    }

    if config::is_airgapped() {
        tracing::info!(
            "RAVN_AIRGAPPED=1 — air-gapped mode active: \
             all JWKS documents must be local files; outbound JWKS URL fetches are blocked"
        );
    }

    // Database: connect and migrate before serving.
    let pool = db::connect(&config.database_url).await?;
    db::migrate(&pool).await?;
    tracing::info!("database connected and migrated");

    // NATS: connect for ingestion.
    let mut options = async_nats::ConnectOptions::new();
    if let Some((user, password)) = &config.nats_auth {
        options = options.user_and_password(user.clone(), password.clone());
    }
    let nats = options
        .connect(&config.nats_url)
        .await
        .with_context(|| format!("connecting to NATS at {}", config.nats_url))?;
    tracing::info!(url = %config.nats_url, "NATS connected");

    let (events_tx, _) = tokio::sync::broadcast::channel(256);
    if config.admin_token.is_some() || config.viewer_token.is_some() || config.oidc.is_some() {
        tracing::info!("API auth enabled (bearer token + RBAC)");
    } else {
        tracing::warn!("API auth disabled — set RAVN_ADMIN_TOKEN / RAVN_VIEWER_TOKEN to enable");
    }
    if !config.cors_origins.is_empty() {
        tracing::info!(origins = ?config.cors_origins, "CORS enabled for the listed origins");
    }

    // Agent enrollment CA (#19): build from config when configured.
    let (ca, enroll_token) = match &config.enroll {
        Some(e) => {
            let ca = ca::Ca::load(&e.ca_cert_pem, &e.ca_key_pem, e.cert_ttl_days)
                .context("loading enrollment CA")?;
            tracing::info!(
                ttl_days = e.cert_ttl_days,
                "agent enrollment enabled (/enroll)"
            );
            (
                Some(std::sync::Arc::new(ca)),
                Some(e.bootstrap_token.clone()),
            )
        }
        None => {
            tracing::info!(
                "agent enrollment disabled — set RAVN_ENROLL_TOKEN/RAVN_CA_CERT/RAVN_CA_KEY"
            );
            (None, None)
        }
    };

    // Authenticated HTTP ingest (#57): load the cluster OIDC JWKS and build the
    // ServiceAccount-token validator when configured.
    let ingest_auth = match &config.ingest_auth {
        Some(cfg) => {
            let auth = build_ingest_auth(cfg)
                .await
                .context("initializing ingest auth")?;
            tracing::info!(
                issuer = %cfg.issuer,
                audience = %cfg.audience,
                "authenticated HTTP ingest enabled (/ingest, ServiceAccount OIDC)"
            );
            Some(std::sync::Arc::new(auth))
        }
        None => {
            tracing::info!(
                "authenticated HTTP ingest disabled — set RAVN_INGEST_OIDC_ISSUER + JWKS"
            );
            None
        }
    };

    // Shared inference endpoint for async K8s-event explanations (#58).
    let inference = match &config.inference {
        Some(cfg) => {
            tracing::info!(
                endpoint = %cfg.endpoint,
                model = %cfg.model,
                "K8s-event inference enabled (async explanations)"
            );
            Some(std::sync::Arc::new(inference::InferenceClient::new(
                cfg.endpoint.clone(),
                cfg.model.clone(),
                cfg.api_key.clone(),
                std::time::Duration::from_secs(cfg.timeout_secs),
            )))
        }
        None => {
            tracing::info!("K8s-event inference disabled — set RAVN_INFERENCE_ENDPOINT");
            None
        }
    };

    // Portal user OIDC + RBAC (#26).
    let (user_auth, oidc_public) = match &config.oidc {
        Some(cfg) => {
            let ua = build_user_auth(cfg)
                .await
                .context("initializing user OIDC auth")?;
            let client_id = cfg.client_id.clone();
            tracing::info!(
                issuer = %cfg.issuer,
                admin_group = cfg.admin_group.as_deref().unwrap_or("<none>"),
                operator_group = cfg.operator_group.as_deref().unwrap_or("<none>"),
                "portal user OIDC enabled (bearer JWT + RBAC)"
            );
            let public = OidcPublic {
                issuer: cfg.issuer.clone(),
                client_id,
                scopes: cfg.scopes.clone(),
            };
            (Some(std::sync::Arc::new(ua)), Some(public))
        }
        None => {
            tracing::info!("portal user OIDC disabled — set RAVN_OIDC_ISSUER + JWKS");
            (None, None)
        }
    };

    // Kubernetes TokenReview fallback for ingest auth (#102).
    let ingest_token_review = match &config.ingest_token_review {
        Some(cfg) => {
            let v = TokenReviewValidator::new(
                &cfg.api_url,
                cfg.credential.clone(),
                cfg.ca_pem.as_deref(),
                cfg.audience.clone(),
            )
            .context("initializing TokenReview validator")?;
            tracing::info!(api = %cfg.api_url, "ingest TokenReview fallback enabled");
            Some(std::sync::Arc::new(v))
        }
        None => None,
    };

    // Remediation command signing key (#114): its public key is advertised to
    // agents at enrollment; the orchestrator (#115) signs commands with it.
    let command_signer = std::sync::Arc::new(
        command::CommandSigner::load_or_generate_with_previous(
            config.command_key_path.as_deref(),
            config.command_previous_keys_dir.as_deref(),
        )
        .context("initializing the remediation command signing key")?,
    );
    // A command signed by a key that has left the keyring can never be verified.
    let expired = db::expire_unverifiable(&pool, command_signer.kids())
        .await
        .context("expiring unverifiable commands")?;
    if expired > 0 {
        tracing::warn!(
            commands = expired,
            "queued commands were signed by an unknown key; closed as unverifiable"
        );
    }
    let command_queue = std::sync::Arc::new(command::CommandQueue::new(pool.clone()));

    // Template and policy signatures (#244): an offline key, never the command key.
    let template_keys =
        command::template_keyring(config.template_keys_dir.as_deref(), command_signer.kids())?;
    match &template_keys {
        Some(ring) => tracing::info!(
            keys = ring.len(),
            "templates and the policy file must be signed"
        ),
        None => tracing::warn!(
            "RAVN_TEMPLATE_KEYS_DIR unset — templates and the policy file are not signature-checked"
        ),
    }

    let sources = std::sync::Arc::new(rules::RuleSources {
        templates_dir: config.templates_dir.clone().into(),
        policy_file: config.policy.file.clone().map(Into::into),
        keys: template_keys,
    });
    let rules = std::sync::Arc::new(rules::LiveRules::default());
    rules.replace(sources.load(false)?);
    // Durable remediation store (#143), backed by Postgres.
    let remediations = std::sync::Arc::new(
        remediation::RemediationStore::new(pool.clone())
            .with_proposal_ttl(config.proposal_ttl_secs)
            .with_second_approver(config.second_approver_tier)
            .with_soak_secs(config.soak_secs),
    );

    // Remediation knowledge base (#118): per-env markdown wiki for deterministic
    // recall + gap tracking. Disabled (no-op) when RAVN_KB_DIR is unset.
    let knowledge = std::sync::Arc::new(
        knowledge::KnowledgeBase::open(config.kb_dir.as_deref())
            .context("opening the remediation knowledge base")?,
    );

    // Outbound notifications (#231): off unless RAVN_NOTIFY_FILE is set; a set
    // but bad file stops the start.
    let (notifier, delivery, chat_callbacks) = match &config.notify_file {
        Some(path) => {
            let routing = notify::load_file(std::path::Path::new(path))
                .context("loading notification routing")?;
            let chat_callbacks = routing.chat_enabled();
            let chat_pool = chat_callbacks.then(|| pool.clone());
            let (notifier, delivery) = notify::channel(routing, chat_pool);
            (
                Some(std::sync::Arc::new(notifier)),
                Some(std::sync::Arc::new(tokio::sync::Mutex::new(delivery))),
                chat_callbacks,
            )
        }
        None => {
            tracing::info!("notifications off — set RAVN_NOTIFY_FILE to enable");
            (None, None, false)
        }
    };
    // Kill switch and freeze (#169): `RAVN_REMEDIATION_AUTO` only seeds the row.
    db::seed_control_state(&pool, config.policy.auto_enabled)
        .await
        .context("seeding the remediation controls")?;
    let control = db::load_control_state(&pool)
        .await
        .context("loading the remediation controls")?;
    if control.auto_remediation != config.policy.auto_enabled {
        tracing::warn!(
            stored = control.auto_remediation,
            env = config.policy.auto_enabled,
            "RAVN_REMEDIATION_AUTO disagrees with the stored control state; the stored value wins (change it with PUT /api/control)"
        );
    }
    tracing::info!(
        auto_remediation = control.auto_remediation,
        freeze = control.freeze,
        max = config.policy.limits.max_auto,
        window_secs = config.policy.limits.window.as_secs(),
        max_hosts = config.policy.limits.max_hosts,
        max_percent = config.policy.limits.max_percent,
        group_label = config.policy.limits.group_label.as_deref(),
        "remediation controls loaded"
    );
    let policy = std::sync::Arc::new(policy::PolicyEngine::new(
        config.policy.auto_enabled,
        config.policy.limits.clone(),
    ));

    let metrics = std::sync::Arc::new(metrics::Metrics::new());

    if !config.nats_trusted_ids.is_empty() {
        tracing::warn!(
            count = config.nats_trusted_ids.len(),
            "RAVN_NATS_TRUSTED_IDS: NATS may publish as these enrolled agents"
        );
    }
    let app_state = AppState {
        promotion: config.promotion,
        prepare_slots: std::sync::Arc::new(tokio::sync::Semaphore::new(state::PREPARE_CONCURRENCY)),
        explain_slots: std::sync::Arc::new(tokio::sync::Semaphore::new(state::EXPLAIN_CONCURRENCY)),
        pool,
        nats,
        events_tx,
        admin_token: config.admin_token.clone(),
        viewer_token: config.viewer_token.clone(),
        cors_origins: config.cors_origins.clone(),
        agent_lookup: state::lookup_agent,
        legacy_agent_auth: config.legacy_agent_auth,
        legacy_warnings: Default::default(),
        metrics,
        ca,
        enroll_token,
        alert_token: config.alert_token.clone(),
        ingest_auth,
        ingest_token_review,
        ingest_allow: std::sync::Arc::new(config.ingest_allow.clone()),
        nats_trusted_ids: std::sync::Arc::new(config.nats_trusted_ids.clone()),
        inference,
        user_auth,
        oidc_public,
        command_signer,
        command_queue,
        rules,
        remediations,
        knowledge,
        policy,
        command_ttl_secs: config.command_ttl_secs,
        ingest_rate_limiter: std::sync::Arc::new(std::sync::Mutex::new(state::RateLimiter::new(
            config.rate_limit_capacity,
            config.rate_limit_refill_rate,
        ))),
        token_review_limiter: std::sync::Arc::new(std::sync::Mutex::new(state::TokenBucket::new(
            config.rate_limit_capacity,
            config.rate_limit_refill_rate,
        ))),
        settings_lock: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        auth_throttle: Default::default(),
        tasks: Default::default(),
        notifier,
        chat_callbacks,
    };

    #[cfg(unix)]
    {
        let state = app_state.clone();
        tokio::spawn(async move {
            while hangup.recv().await.is_some() {
                rules::reload(&state, &sources, "reload:sighup").await;
            }
        });
    }

    // In force (and on the gauges) before anything is ingested; then follow
    // changes made through other replicas.
    app_state.apply_control(control.snapshot());
    let tasks = app_state.tasks.clone();
    let state = app_state.clone();
    state::supervise("control_refresh", tasks.control_refresh, move || {
        refresh_control(state.clone())
    });

    // The ingestion loops (events + heartbeats), restarted if they stop (#191).
    let state = app_state.clone();
    state::supervise("ingest", tasks.ingest, move || ingest::run(state.clone()));
    let state = app_state.clone();
    state::supervise("heartbeats", tasks.heartbeats, move || {
        ingest::run_heartbeats(state.clone())
    });
    // Housekeeping, not readiness: an approval refuses a stale proposal by itself (#208).
    let store = app_state.remediations.clone();
    state::supervise("proposal_expiry", Default::default(), move || {
        expire_stale_proposals(store.clone())
    });
    // Notification delivery (#231). Not a /ready check: a dead sink must not
    // take the API out of service.
    if let Some(routes) = app_state.notifier.clone().filter(|n| n.tickets_enabled()) {
        let pool = app_state.pool.clone();
        state::supervise("tickets", Default::default(), move || {
            tickets::run(pool.clone(), routes.clone())
        });
    }
    if let Some(delivery) = delivery {
        let metrics = app_state.metrics.clone();
        state::supervise("notify", Default::default(), move || {
            notify::run(delivery.clone(), metrics.clone())
        });
    }

    // Daily event partitions and retention (#211). Not part of /ready: late
    // retention must not take the API out of service.
    let (pool, days) = (app_state.pool.clone(), config.event_retention_days);
    tracing::info!(days, "event retention in days (0 keeps events forever)");
    state::supervise("event_retention", Default::default(), move || {
        maintain_events(pool.clone(), days)
    });

    // Agent silence watch (#212). Not a /ready check: a failed sweep must
    // not take the API out of rotation.
    if config.agent_silent_secs > 0 {
        let state = app_state.clone();
        let window = std::time::Duration::from_secs(config.agent_silent_secs);
        state::supervise("agent_silence", Default::default(), move || {
            ingest::run_silence_watch(state.clone(), window)
        });
    }
    tracing::info!(
        window_secs = config.agent_silent_secs,
        "agent silence watch (0 = off)"
    );

    let listener = tokio::net::TcpListener::bind(config.bind)
        .await
        .with_context(|| format!("binding {}", config.bind))?;

    tracing::info!(addr = %config.bind, version = VERSION, "ravn-server listening");

    axum::serve(
        listener,
        api::router(app_state).into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .context("server error")?;

    Ok(())
}

/// Re-read the runtime controls every 5 s. A failed read keeps the last ones.
async fn refresh_control(state: AppState) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
    state
        .tasks
        .control_refresh
        .store(true, std::sync::atomic::Ordering::SeqCst);
    loop {
        tick.tick().await;
        match db::load_control_state(&state.pool).await {
            Ok(control) => state.apply_control(control.snapshot()),
            Err(error) => tracing::warn!(%error, "refreshing the remediation controls failed"),
        }
    }
}

/// Create the daily event partitions and remove expired events, now and
/// then every hour (#211). The next pass retries a failed one.
async fn maintain_events(pool: sqlx::PgPool, retention_days: u32) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(3600));
    loop {
        tick.tick().await;
        if let Err(error) =
            db::maintain_event_partitions(&pool, retention_days, chrono::Utc::now()).await
        {
            tracing::error!(
                error = format!("{error:#}"),
                "event partition maintenance failed; next try in an hour"
            );
        }
    }
}

/// Expire pending proposals past their limit, at start and then every minute.
async fn expire_stale_proposals(store: std::sync::Arc<remediation::RemediationStore>) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
    loop {
        tick.tick().await;
        match store.expire_stale().await {
            Ok(0) => {}
            Ok(expired) => tracing::info!(expired, "pending remediation proposals expired"),
            Err(error) => tracing::warn!(%error, "expiring remediation proposals failed"),
        }
    }
}

/// Load the OIDC JWKS (from a URL or a file) and build the ingest-token
/// validator. The set is read at the start and reloaded while the server
/// runs (#215), so rotated cluster signing keys need no restart.
async fn build_ingest_auth(cfg: &IngestAuthConfig) -> anyhow::Result<IngestAuth> {
    let jwks = Jwks::load(
        cfg.jwks_source.clone(),
        auth::JWKS_REFRESH_EVERY,
        auth::JWKS_MIN_REFETCH,
    )
    .await?;
    Ok(IngestAuth::new(
        cfg.issuer.clone(),
        cfg.audience.clone(),
        jwks,
    ))
}

/// Build the portal user OIDC validator from config (#26).
async fn build_user_auth(cfg: &OidcConfig) -> anyhow::Result<UserAuth> {
    let jwks = Jwks::load(
        cfg.jwks_source.clone(),
        auth::JWKS_REFRESH_EVERY,
        auth::JWKS_MIN_REFETCH,
    )
    .await?;
    Ok(UserAuth::new(
        cfg.issuer.clone(),
        Some(cfg.audience.clone()),
        jwks,
        cfg.groups_claim.clone(),
        cfg.admin_group.clone(),
        cfg.operator_group.clone(),
        cfg.viewer_group.clone(),
    ))
}

/// Time limit of one JWKS request, at the start and for every reload (#215).
const JWKS_FETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Load a JWKS document from a URL or a local file. Called at the start and
/// for every reload (#215).
///
/// When `RAVN_AIRGAPPED=1` is set the URL variant is rejected at startup rather
/// than silently making an outbound HTTPS call — the operator must supply the
/// JWKS as a local file (`RAVN_OIDC_JWKS_FILE` / `RAVN_INGEST_OIDC_JWKS_FILE`).
async fn load_jwks(source: &JwksSource) -> anyhow::Result<String> {
    if crate::config::is_airgapped() {
        if let JwksSource::Url(url) = source {
            anyhow::bail!(
                "RAVN_AIRGAPPED=1 is set but JWKS source is a URL ({url}). \
                 In air-gapped mode all JWKS documents must be provided as local \
                 files (RAVN_OIDC_JWKS_FILE / RAVN_INGEST_OIDC_JWKS_FILE)."
            );
        }
    }
    match source {
        JwksSource::Url(url) => reqwest::Client::builder()
            .timeout(JWKS_FETCH_TIMEOUT)
            .build()
            .context("building the JWKS HTTP client")?
            .get(url)
            .send()
            .await
            .with_context(|| format!("fetching JWKS from {url}"))?
            .error_for_status()
            .context("JWKS endpoint returned an error status")?
            .text()
            .await
            .context("reading JWKS response body"),
        // shortcut: a blocking read of a small local file on a runtime thread;
        // use spawn_blocking if a JWKS file may sit on a slow mount.
        JwksSource::File(path) => {
            std::fs::read_to_string(path).with_context(|| format!("reading JWKS file {path}"))
        }
    }
}

/// Initialize structured logging. `RUST_LOG` wins; otherwise the configured
/// default filter applies.
fn init_tracing(config: &Config) {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(config.log.clone()));

    tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer())
        .init();
}

/// Resolve when the process receives SIGINT or SIGTERM, so axum can drain.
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

    tracing::info!("shutdown signal received, draining");
}
