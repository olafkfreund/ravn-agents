//! HTTP API: the router, the system endpoints, and the OpenAPI document.
//!
//! This is the base everything else hangs off (#23). Ingestion, registry, and
//! auth routes are added by their own issues (#24, #25, #26).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path, Query, Request, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::{routing::get, Extension, Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::trace::TraceLayer;
use utoipa::{IntoParams, OpenApi, ToSchema};
use uuid::Uuid;

use crate::db;
use crate::db::{Agent, CategoryDimension, Decided, ResultOutcome, StoredEvent, Topology};
use crate::state::AppState;

/// Maximum number of events returned in one page.
const MAX_LIMIT: i64 = 500;
const DEFAULT_LIMIT: i64 = 50;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Liveness response.
#[derive(Debug, Serialize, ToSchema)]
pub struct Health {
    /// Always `"ok"` when the service is live.
    pub status: String,
    /// Build version of the control plane.
    pub version: String,
}

/// Readiness response.
#[derive(Debug, Serialize, ToSchema)]
pub struct Readiness {
    /// Whether the service is ready to accept traffic.
    pub ready: bool,
    /// Per-dependency readiness (e.g. database, NATS), populated as those
    /// dependencies are wired in (#24).
    pub checks: BTreeMap<String, bool>,
}

/// Liveness probe — the process is up and serving.
#[utoipa::path(
    get,
    path = "/health",
    tag = "system",
    responses((status = 200, description = "Service is live", body = Health))
)]
async fn health() -> Json<Health> {
    Json(Health {
        status: "ok".to_string(),
        version: VERSION.to_string(),
    })
}

/// Readiness probe — the process can serve real traffic.
#[utoipa::path(
    get,
    path = "/ready",
    tag = "system",
    responses(
        (status = 200, description = "Service is ready", body = Readiness),
        (status = 503, description = "A check failed; checks names it", body = Readiness)
    )
)]
async fn ready(State(state): State<AppState>) -> (StatusCode, Json<Readiness>) {
    let database = db::ping(&state.pool).await;
    let nats = matches!(
        state.nats.connection_state(),
        async_nats::connection::State::Connected
    );

    let mut checks = BTreeMap::new();
    checks.insert("database".to_string(), database);
    checks.insert("nats".to_string(), nats);
    for (name, up) in [
        ("ingest", &state.tasks.ingest),
        ("heartbeats", &state.tasks.heartbeats),
        ("control_refresh", &state.tasks.control_refresh),
    ] {
        checks.insert(
            name.to_string(),
            up.load(std::sync::atomic::Ordering::SeqCst),
        );
    }

    readiness(checks)
}

/// Ready only when every check passes.
fn readiness(checks: BTreeMap<String, bool>) -> (StatusCode, Json<Readiness>) {
    let ready = checks.values().all(|ok| *ok);
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(Readiness { ready, checks }))
}

/// Query parameters for listing events.
#[derive(Debug, Deserialize, IntoParams)]
pub struct ListEventsParams {
    /// Maximum number of events to return (1–500, default 50).
    pub limit: Option<i64>,
    /// Only events from this host (exact match).
    pub host: Option<String>,
    /// Only events of this severity, or of any in a comma-separated list.
    pub severity: Option<String>,
    /// Only events from this source (exact match).
    pub source: Option<String>,
    /// Case-insensitive text found in the title or the host (at most 200 characters).
    pub q: Option<String>,
    /// Only events that occurred at or after this time (RFC 3339).
    pub since: Option<DateTime<Utc>>,
    /// Only events that occurred before this time (RFC 3339).
    pub until: Option<DateTime<Utc>>,
    /// Cursor: `occurred_at` of the last event of the previous page; needs `before_id`.
    pub before_at: Option<DateTime<Utc>>,
    /// Cursor: `id` of the last event of the previous page; needs `before_at`.
    pub before_id: Option<Uuid>,
}

/// An error response.
struct ApiError(anyhow::Error);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        tracing::error!(error = %self.0, "request failed");
        (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
    }
}

impl IntoResponse for crate::audit::ExportError {
    fn into_response(self) -> Response {
        let status = match self {
            Self::UnknownTable => StatusCode::BAD_REQUEST,
            Self::TooMany => StatusCode::UNPROCESSABLE_ENTITY,
            Self::Db(error) => return ApiError(error).into_response(),
        };
        (status, self.to_string()).into_response()
    }
}

impl<E: Into<anyhow::Error>> From<E> for ApiError {
    fn from(err: E) -> Self {
        ApiError(err.into())
    }
}

/// List events matching the filters, newest first.
#[utoipa::path(
    get,
    path = "/api/events",
    tag = "events",
    params(ListEventsParams),
    responses((status = 200, description = "Events matching the filters, newest first", body = [StoredEvent]))
)]
async fn list_events(
    State(state): State<AppState>,
    Query(params): Query<ListEventsParams>,
) -> Result<Response, ApiError> {
    let present = |v: Option<String>| v.filter(|v| !v.is_empty());
    let before = match (params.before_at, params.before_id) {
        (Some(at), Some(id)) => Some((at, id)),
        (None, None) => None,
        _ => {
            return Ok((
                StatusCode::BAD_REQUEST,
                "before_at and before_id go together",
            )
                .into_response())
        }
    };
    let text = present(params.q);
    if text.as_ref().is_some_and(|q| q.chars().count() > 200) {
        return Ok((StatusCode::BAD_REQUEST, "q is longer than 200 characters").into_response());
    }
    let query = db::EventQuery {
        host: present(params.host),
        severities: params
            .severity
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect(),
        sources: present(params.source).into_iter().collect(),
        since: params.since,
        until: params.until,
        text,
        before,
        limit: params.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT),
    };
    Ok(Json(db::list_events(&state.pool, &query).await?).into_response())
}

/// Fetch a single event.
#[utoipa::path(get, path = "/api/events/{id}", tag = "events",
    params(("id" = Uuid, Path, description = "Event id")),
    responses((status = 200, body = StoredEvent), (status = 404, description = "Unknown event")))]
async fn get_event(State(state): State<AppState>, Path(id): Path<Uuid>) -> Response {
    match db::get_event(&state.pool, id).await {
        Ok(Some(event)) => Json(event).into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, "event not found").into_response(),
        Err(error) => ApiError(error).into_response(),
    }
}

/// List all registered agents with status and labels.
#[utoipa::path(get, path = "/api/agents", tag = "agents",
    responses((status = 200, description = "Registered agents", body = [Agent])))]
async fn list_agents(State(state): State<AppState>) -> Result<Json<Vec<Agent>>, ApiError> {
    Ok(Json(db::list_agents(&state.pool).await?))
}

/// Fetch a single agent.
#[utoipa::path(get, path = "/api/agents/{id}", tag = "agents",
    params(("id" = Uuid, Path, description = "Agent id")),
    responses((status = 200, body = Agent), (status = 404, description = "Unknown agent")))]
async fn get_agent(State(state): State<AppState>, Path(id): Path<Uuid>) -> Response {
    match db::get_agent(&state.pool, id).await {
        Ok(Some(agent)) => Json(agent).into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, "agent not found").into_response(),
        Err(error) => ApiError(error).into_response(),
    }
}

/// Replace an agent's labels.
#[utoipa::path(put, path = "/api/agents/{id}/labels", tag = "agents",
    params(("id" = Uuid, Path, description = "Agent id")),
    request_body = std::collections::BTreeMap<String, String>,
    responses((status = 200, body = Agent), (status = 404, description = "Unknown agent")))]
async fn put_labels(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(labels): Json<BTreeMap<String, String>>,
) -> Response {
    match db::replace_labels(&state.pool, id, &labels).await {
        Ok(false) => (StatusCode::NOT_FOUND, "agent not found").into_response(),
        Ok(true) => match db::get_agent(&state.pool, id).await {
            Ok(Some(agent)) => Json(agent).into_response(),
            Ok(None) => (StatusCode::NOT_FOUND, "agent not found").into_response(),
            Err(error) => ApiError(error).into_response(),
        },
        Err(error) => ApiError(error).into_response(),
    }
}

/// Remove an agent and its labels.
#[utoipa::path(delete, path = "/api/agents/{id}", tag = "agents",
    params(("id" = Uuid, Path, description = "Agent id")),
    responses((status = 204, description = "Deleted"), (status = 404, description = "Unknown agent")))]
async fn delete_agent(State(state): State<AppState>, Path(id): Path<Uuid>) -> Response {
    match db::delete_agent(&state.pool, id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => (StatusCode::NOT_FOUND, "agent not found").into_response(),
        Err(error) => ApiError(error).into_response(),
    }
}

/// List grouping dimensions (label keys, values, and agent counts).
#[utoipa::path(get, path = "/api/categories", tag = "agents",
    responses((status = 200, description = "Grouping dimensions", body = [CategoryDimension])))]
async fn list_categories(
    State(state): State<AppState>,
) -> Result<Json<Vec<CategoryDimension>>, ApiError> {
    Ok(Json(db::list_categories(&state.pool).await?))
}

/// Query parameters for the topology view.
#[derive(Debug, Deserialize, IntoParams)]
pub struct TopologyParams {
    /// Label key to group agents by (e.g. `env`). Omit for a single group.
    pub group_by: Option<String>,
}

/// The fleet shaped for the topology diagram.
#[utoipa::path(get, path = "/api/topology", tag = "agents",
    params(TopologyParams),
    responses((status = 200, description = "Grouped fleet", body = Topology)))]
async fn topology(
    State(state): State<AppState>,
    Query(params): Query<TopologyParams>,
) -> Result<Json<Topology>, ApiError> {
    Ok(Json(
        db::topology(&state.pool, params.group_by.as_deref()).await?,
    ))
}

/// Live event stream (#29). Upgrades to a WebSocket that emits each newly
/// ingested event as JSON.
async fn ws_events(State(state): State<AppState>, ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(move |socket| stream_events(socket, state))
}

async fn stream_events(mut socket: WebSocket, state: AppState) {
    let mut rx = state.events_tx.subscribe();
    loop {
        tokio::select! {
            received = rx.recv() => match received {
                Ok(event) => {
                    let json = match serde_json::to_string(&event) {
                        Ok(j) => j,
                        Err(_) => continue,
                    };
                    if socket.send(WsMessage::Text(json.into())).await.is_err() {
                        break; // client gone
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => break,
            },
            incoming = socket.recv() => match incoming {
                Some(Ok(_)) => {}      // ignore client messages (incl. pings handled by axum)
                _ => break,            // closed or errored
            },
        }
    }
}

/// The OpenAPI specification for the control plane.
#[derive(OpenApi)]
#[openapi(
    paths(health, ready, list_events, get_event, list_agents, get_agent, put_labels, delete_agent, list_categories, topology,
        get_remediation, list_knowledge, get_knowledge, get_outcomes, get_promotion_suggestions, get_host_timeline),
    components(schemas(Health, Readiness, StoredEvent, Agent, CategoryDimension, crate::db::CategoryValue,
        Topology, crate::db::TopologyGroup, crate::db::TopologyNode)),
    info(
        title = "Ravn control plane",
        description = "Ingests agent events, persists them, and serves the portal."
    ),
    tags(
        (name = "system", description = "Liveness and readiness probes"),
        (name = "events", description = "Persisted detection events"),
        (name = "agents", description = "Agent registry and categories")
    )
)]
pub struct ApiDoc;

/// Serve the OpenAPI document as JSON.
async fn openapi_json() -> Json<utoipa::openapi::OpenApi> {
    Json(ApiDoc::openapi())
}

/// Self-observability health snapshot (#149).
///
/// Returns the current kill-switch state, recent circuit-breaker trip count,
/// inference health (whether the client is configured), and command-channel
/// error count. Polled by the portal banner — lightweight (no DB).
#[derive(Debug, Serialize)]
pub struct SystemHealth {
    /// Whether the global auto-remediation kill switch is active (true = auto disabled).
    pub kill_switch_active: bool,
    /// Inference client is configured (true) or disabled (false).
    pub inference_configured: bool,
    /// Total circuit-breaker trips since startup.
    pub circuit_breaker_trips_total: u64,
    /// Total remediation outcomes by status since startup.
    pub remediation_outcomes: std::collections::BTreeMap<String, u64>,
    /// Total inference timeouts since startup.
    pub inference_timeouts_total: u64,
    /// Total command-channel errors since startup.
    pub command_channel_errors_total: u64,
}

async fn system_health(State(state): State<AppState>) -> Json<SystemHealth> {
    // Collect counter values from the Prometheus metric families.
    use prometheus::core::Collector;

    let breaker_trips = state.metrics.circuit_breaker_trips.get();
    let inference_timeouts = state.metrics.inference_timeouts.get();
    let command_errors = state.metrics.command_channel_errors.get();
    let kill_switch = state.metrics.kill_switch_active.get() == 1;

    // Gather remediation_outcomes label values.
    let mut outcomes = std::collections::BTreeMap::new();
    for mf in state.metrics.remediation_outcomes.collect() {
        for m in mf.get_metric() {
            let status = m
                .get_label()
                .iter()
                .find(|lp| lp.get_name() == "status")
                .map(|lp| lp.get_value().to_string())
                .unwrap_or_else(|| "unknown".to_string());
            outcomes.insert(status, m.get_counter().get_value() as u64);
        }
    }

    Json(SystemHealth {
        kill_switch_active: kill_switch,
        inference_configured: state.inference.is_some(),
        circuit_breaker_trips_total: breaker_trips,
        remediation_outcomes: outcomes,
        inference_timeouts_total: inference_timeouts,
        command_channel_errors_total: command_errors,
    })
}

/// Prometheus metrics in text exposition format (#40). Public.
async fn metrics(State(state): State<AppState>) -> Response {
    if let Ok(agents) = db::list_agents(&state.pool).await {
        let (mut online, mut stale, mut offline) = (0i64, 0i64, 0i64);
        for a in &agents {
            match a.status.as_str() {
                "online" => online += 1,
                "stale" => stale += 1,
                _ => offline += 1,
            }
        }
        state.metrics.set_agent_counts(online, stale, offline);
    }
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        state.metrics.encode(),
    )
        .into_response()
}

/// Agent enrollment (#19): exchange a bootstrap token + CSR for a signed
/// client certificate. Authenticated by the bootstrap token itself (so it is
/// exempt from bearer auth). Re-enrollment also requires the current agent token,
/// or the pending `X-Ravn-Next-Agent-Token` it was already rotated to (#181).
async fn enroll(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<ravn_core::EnrollRequest>,
) -> Result<Response, ApiError> {
    let (Some(ca), Some(expected)) = (state.ca.as_ref(), state.enroll_token.as_deref()) else {
        return Ok((StatusCode::NOT_FOUND, "enrollment is not enabled").into_response());
    };

    if !constant_time_eq(req.bootstrap_token.as_bytes(), expected.as_bytes()) {
        return Ok((StatusCode::UNAUTHORIZED, "invalid bootstrap token").into_response());
    }

    enroll_agent(&state.pool, ca, &state.command_signer, &headers, req).await
}

async fn enroll_agent(
    pool: &sqlx::PgPool,
    ca: &crate::ca::Ca,
    signer: &crate::command::CommandSigner,
    headers: &axum::http::HeaderMap,
    req: ravn_core::EnrollRequest,
) -> Result<Response, ApiError> {
    let id = req.agent_id.0;
    // The token the agent stored before asking, so a lost response can be retried (#181).
    let next = match headers.get("X-Ravn-Next-Agent-Token") {
        None => None,
        Some(value) => match value.to_str() {
            Ok(token) if token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()) => {
                Some(token)
            }
            _ => return Ok((StatusCode::BAD_REQUEST, "invalid next agent token").into_response()),
        },
    };
    let mut tx = pool.begin().await?;
    // The upsert locks even a newly created row until token issuance commits.
    db::touch_agent(&mut *tx, id, &req.host).await?;
    if let Some(expected) = db::agent_token_hash_for(&mut *tx, id).await? {
        let current = headers
            .get("X-Ravn-Agent-Token")
            .and_then(|value| value.to_str().ok());
        let matches = [current, next]
            .into_iter()
            .flatten()
            .any(|token| constant_time_eq(&ravn_crypto::agent_token_hash(token), &expected));
        if !matches {
            return Ok((StatusCode::UNAUTHORIZED, "invalid agent token").into_response());
        }
    }

    let (certificate_pem, not_after) = match ca.sign(&req.csr_pem, req.agent_id.0) {
        Ok(v) => v,
        Err(error) => {
            tracing::warn!(%error, agent_id = %req.agent_id.0, "enrollment CSR signing failed");
            return Ok((StatusCode::BAD_REQUEST, "could not sign CSR").into_response());
        }
    };

    let not_after = chrono::DateTime::from_timestamp(not_after.unix_timestamp(), 0)
        .unwrap_or_else(chrono::Utc::now);

    let agent_token = next.map_or_else(ravn_crypto::new_agent_token, str::to_owned);
    db::record_enrollment(&mut *tx, id, not_after).await?;
    db::set_agent_token_hash(&mut *tx, id, &ravn_crypto::agent_token_hash(&agent_token)).await?;
    tx.commit().await?;

    tracing::info!(agent_id = %req.agent_id.0, host = %req.host, %not_after, "agent enrolled");
    Ok(Json(ravn_core::EnrollResponse {
        agent_token: Some(agent_token),
        agent_id: req.agent_id,
        certificate_pem,
        ca_certificate_pem: ca.ca_cert_pem().to_string(),
        command_signing_pubkey: signer.pubkey_b64().to_string(),
        command_keyring: signer.keyring_json().to_string(),
        not_after,
    })
    .into_response())
}

/// Publish the current command-signing keyring (#150): the active key plus any
/// previous keys still inside a rotation overlap window. Agents fetch this on
/// each check-in and re-pin it, so a key rotates with zero verification failures
/// and no re-enrollment.
///
/// Auth: behind the API's bearer middleware, the same authenticated channel the
/// command pull uses. The document contains only *public* keys — no secret is
/// exposed — but serving it under auth keeps an unauthenticated party from
/// learning the fleet's trust set. The response is signed-key material the agent
/// only ever uses to *verify*, never to sign.
async fn get_command_keys(
    State(state): State<AppState>,
    Extension(_principal): Extension<Principal>,
) -> Response {
    (
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        state.command_signer.keyring_json().to_string(),
    )
        .into_response()
}

/// Pull pending remediation commands for an agent (#114). The agent long-polls
/// this over its outbound connection, verifies each signed [`CommandEnvelope`]
/// against the pinned control-plane key, and executes via the actuator.
///
async fn get_commands(
    State(state): State<AppState>,
    Path(agent_id): Path<Uuid>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Vec<ravn_core::CommandEnvelope>>, StatusCode> {
    principal.require_agent(&state, agent_id)?;
    state
        .command_queue
        .pending_for(agent_id)
        .await
        .map(Json)
        .map_err(|error| {
            tracing::error!(%error, "command pull failed");
            StatusCode::INTERNAL_SERVER_ERROR
        })
}

/// Report the outcome of a command (#114): the agent POSTs an [`ActionResult`]
/// after the actuator runs (or rejects) it.
async fn post_command_result(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((agent_id, command_id)): Path<(Uuid, Uuid)>,
    Json(result): Json<ravn_core::ActionResult>,
) -> Response {
    if principal.require_agent(&state, agent_id).is_err() || result.command_id != command_id {
        return StatusCode::FORBIDDEN.into_response();
    }
    let actor = principal.actor();
    let (record, signature) = match state
        .remediations
        .record_result(agent_id, &actor, &result)
        .await
    {
        Ok(ResultOutcome::Recorded(record, signature)) => (record, signature),
        Ok(ResultOutcome::Duplicate) => return StatusCode::OK.into_response(),
        Ok(ResultOutcome::NotOwner) => return StatusCode::FORBIDDEN.into_response(),
        Err(error) => return ApiError(error).into_response(),
    };
    tracing::info!(command_id = %result.command_id, status = ?result.status, "command result reported");
    // Count only results accepted for this agent.
    let status_str = serde_json::to_value(result.status)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| "unknown".to_string());
    state.metrics.record_remediation_outcome(&status_str);

    // Reflect the outcome into the knowledge base (#118): create or update
    // the per-fault entry so future occurrences recall this resolution.
    if state.knowledge.is_enabled() && !signature.is_empty() {
        let approver = match &record.decision {
            ravn_core::Decision::Approved { by } => db::approver(by),
            _ => "unknown",
        };
        let ttr_s = record
            .result
            .as_ref()
            .map(|r| (r.finished_at - record.proposal.created_at).num_seconds());
        state.knowledge.record_outcome(
            &signature,
            &record.proposal,
            result.status,
            ttr_s,
            approver,
        );
    }
    StatusCode::ACCEPTED.into_response()
}

/// Query parameters for listing remediations.
#[derive(Deserialize)]
struct ListRemediationsParams {
    limit: Option<i64>,
    before: Option<Uuid>,
    #[serde(default)]
    pending: bool,
}

/// List remediation records — pending proposals plus decided/executed history
/// (#115), newest first, one page at a time (#193). Drives the portal approval
/// queue (#119). Reads from Postgres (#143).
async fn list_remediations(
    State(state): State<AppState>,
    Query(params): Query<ListRemediationsParams>,
) -> Result<Json<Vec<ravn_core::RemediationRecord>>, ApiError> {
    let limit = params.limit.unwrap_or(100).clamp(1, MAX_LIMIT);
    // An error must not read as an empty list: that means "no more pages".
    Ok(Json(
        state
            .remediations
            .list(limit, params.before, params.pending)
            .await?,
    ))
}

#[derive(Deserialize, IntoParams)]
struct TimelineParams {
    /// Exact host.
    host: String,
    /// Page size, 1–100 (default 50).
    limit: Option<i64>,
    before_at: Option<DateTime<Utc>>,
    before_stream: Option<db::TimelineStream>,
    before_id: Option<Uuid>,
}

#[utoipa::path(get, path = "/api/hosts/timeline", tag = "hosts",
    params(TimelineParams),
    responses((status = 200, body = db::HostTimeline),
        (status = 400, description = "Invalid request"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Human role required"),
        (status = 500, description = "Read failed")))]
async fn get_host_timeline(
    State(state): State<AppState>,
    Query(q): Query<TimelineParams>,
) -> Result<Response, ApiError> {
    let cursor = match (q.before_at, q.before_stream, q.before_id) {
        (None, None, None) => None,
        (Some(before_at), Some(before_stream), Some(before_id)) => Some(db::TimelineCursor {
            before_at,
            before_stream,
            before_id,
        }),
        _ => {
            return Ok((
                StatusCode::BAD_REQUEST,
                "timeline cursor requires at, stream and id",
            )
                .into_response())
        }
    };
    let limit = q.limit.unwrap_or(50);
    if q.host.trim().is_empty() || !(1..=100).contains(&limit) {
        return Ok((
            StatusCode::BAD_REQUEST,
            "host required and limit must be between 1 and 100",
        )
            .into_response());
    }
    Ok(Json(db::host_timeline(&state.pool, &q.host, limit, cursor).await?).into_response())
}

#[derive(Serialize, ToSchema)]
struct PromotionCommand {
    command_id: Uuid,
    proposal_id: Uuid,
}

#[derive(Serialize, ToSchema)]
struct PromotionSuggestion {
    template_id: String,
    template_version: u32,
    tier: String,
    host: String,
    #[schema(required = true)]
    namespace: Option<String>,
    successes: usize,
    evidence: Vec<PromotionCommand>,
    rule_toml: String,
    /// One-based position in the loaded policy. A null position means append.
    #[schema(required = true)]
    before_rule: Option<usize>,
}

#[derive(Serialize, ToSchema)]
struct PromotionSuggestions {
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    min_successes: i64,
    window_days: i64,
    suggestions: Vec<PromotionSuggestion>,
}

#[utoipa::path(get, path = "/api/remediations/promotion-suggestions", tag = "remediations",
    responses((status = 200, body = PromotionSuggestions),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Human role required"),
        (status = 500, description = "Read failed")))]
async fn get_promotion_suggestions(
    State(state): State<AppState>,
) -> Result<Json<PromotionSuggestions>, ApiError> {
    let crate::config::PromotionConfig {
        min_successes,
        window_days,
    } = state.promotion;
    let (start, end, rows) = db::promotion_history(&state.pool, min_successes, window_days).await?;
    let rules = state.rules.snapshot();
    let mut suggestions = Vec::new();
    for group in rows.chunk_by(|a, b| a.group_key() == b.group_key()) {
        let row = &group[0];
        let Some(template) = rules.templates.get(&row.template_id) else {
            continue;
        };
        if !group
            .iter()
            .all(|r| crate::remediation::promotion_template_matches(template, r))
        {
            continue;
        }
        let Some((rule_toml, before_rule)) =
            rules
                .policy
                .promotion_rule(&row.host, &row.template_id, row.namespace.as_deref())
        else {
            continue;
        };
        suggestions.push(PromotionSuggestion {
            template_id: row.template_id.clone(),
            template_version: template.version,
            tier: row.tier.clone(),
            host: row.host.clone(),
            namespace: row.namespace.clone(),
            successes: group.len(),
            evidence: group
                .iter()
                .map(|r| PromotionCommand {
                    command_id: r.command_id,
                    proposal_id: r.proposal_id,
                })
                .collect(),
            rule_toml,
            before_rule,
        });
    }
    Ok(Json(PromotionSuggestions {
        start,
        end,
        min_successes,
        window_days,
        suggestions,
    }))
}

#[derive(Deserialize, IntoParams)]
struct OutcomesParams {
    /// Proposal creation window in UTC days, 1–90 (default 7).
    days: Option<i64>,
}

#[utoipa::path(get, path = "/api/remediations/outcomes", tag = "remediations",
    params(OutcomesParams),
    responses((status = 200, body = db::PortalOutcomes),
        (status = 400, description = "Invalid request"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Human role required"),
        (status = 500, description = "Read failed")))]
async fn get_outcomes(
    State(state): State<AppState>,
    Query(params): Query<OutcomesParams>,
) -> Result<Response, ApiError> {
    let days = params.days.unwrap_or(7);
    if !(1..=90).contains(&days) {
        return Ok((StatusCode::BAD_REQUEST, "days must be between 1 and 90").into_response());
    }
    Ok(Json(db::portal_outcomes(&state.pool, days).await?).into_response())
}

#[utoipa::path(get, path = "/api/knowledge", tag = "knowledge",
    responses((status = 200, body = [crate::knowledge::KnowledgeSummary]),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Human role required"),
        (status = 500, description = "Read failed")))]
async fn list_knowledge(
    State(state): State<AppState>,
) -> Result<Json<Vec<crate::knowledge::KnowledgeSummary>>, ApiError> {
    Ok(Json(
        tokio::task::spawn_blocking(move || state.knowledge.summaries()).await??,
    ))
}

#[utoipa::path(get, path = "/api/knowledge/{id}", tag = "knowledge",
    params(("id" = String, Path, description = "Opaque knowledge entry ID")),
    responses((status = 200, body = crate::knowledge::KnowledgeDetail),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Human role required"),
        (status = 404, description = "Unknown record"),
        (status = 500, description = "Read failed")))]
async fn get_knowledge(
    State(state): State<AppState>,
    path: Result<Path<String>, axum::extract::rejection::PathRejection>,
) -> Result<Response, ApiError> {
    let Ok(Path(id)) = path else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    Ok(
        match tokio::task::spawn_blocking(move || state.knowledge.detail(&id)).await?? {
            Some(entry) => Json(entry).into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        },
    )
}

#[utoipa::path(get, path = "/api/remediations/{id}", tag = "remediations",
    params(("id" = Uuid, Path)),
    responses((status = 200, body = db::PortalRecord),
        (status = 400, description = "Invalid request"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Human role required"),
        (status = 404, description = "Unknown record"),
        (status = 500, description = "Read failed")))]
async fn get_remediation(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Response, ApiError> {
    Ok(match db::portal_record(&state.pool, id).await? {
        Some(record) => Json(record).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    })
}

/// Approve a pending remediation (#115): sign a command for the proposal and
/// queue it for the agent to pull. Mutating → requires operator or admin (RBAC). Responds
/// only after the approval and the command are committed (#169).
async fn approve_remediation(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Extension(principal): Extension<Principal>,
) -> Response {
    approve_as(&state, id, principal.actor()).await
}

async fn approve_as(state: &AppState, id: Uuid, actor: String) -> Response {
    let rules = state.rules.snapshot();
    let proposal = match state.remediations.proposal(id).await {
        Ok(Some(proposal)) => proposal,
        Ok(None) => return decision_error(Decided::NotFound),
        Err(error) => return ApiError(error).into_response(),
    };
    let template = match loaded_template(&rules, &proposal) {
        Ok(template) => template,
        Err(refusal) => return template_refusal(state, id, refusal).await,
    };
    let approval = ravn_core::ApprovalRef::Human {
        user: actor,
        approved_at: chrono::Utc::now(),
    };
    let envelope = match crate::remediation::build_command(
        &proposal,
        template,
        &state.command_signer,
        approval,
        state.command_ttl_secs,
    ) {
        Ok(env) => env,
        Err(error) => return ApiError(error).into_response(),
    };
    let command_id = envelope.command_id;
    match state.remediations.approve(id, &envelope).await {
        Ok(Decided::Done) => {
            tracing::info!(remediation = %id, %command_id, "remediation approved; command queued");
            Json(serde_json::json!({ "approved": true, "command_id": command_id })).into_response()
        }
        Ok(Decided::AwaitingSecond) => {
            tracing::info!(remediation = %id, "first approval recorded; a second, different approver must approve");
            (
                StatusCode::ACCEPTED,
                Json(serde_json::json!({ "approved": false, "awaiting_second_approver": true })),
            )
                .into_response()
        }
        Ok(refused) => decision_error(refused),
        Err(error) => ApiError(error).into_response(),
    }
}

/// Reject a pending remediation (#115). Mutating → requires operator or admin (RBAC).
/// Writes the rejection to Postgres (#143).
async fn reject_remediation(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Extension(principal): Extension<Principal>,
) -> Response {
    reject_as(&state, id, principal.actor()).await
}

async fn reject_as(state: &AppState, id: Uuid, actor: String) -> Response {
    match state.remediations.reject(id, &actor, None).await {
        Ok(Decided::Done) => Json(serde_json::json!({ "rejected": true })).into_response(),
        Ok(refused) => decision_error(refused),
        Err(error) => ApiError(error).into_response(),
    }
}

async fn chat_callback(State(state): State<AppState>, req: Request) -> Response {
    if !state.chat_callbacks {
        return StatusCode::NOT_FOUND.into_response();
    }
    let peer = peer_ip(&req);
    let Ok(body) = axum::body::to_bytes(req.into_body(), 256).await else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(token) = std::str::from_utf8(&body).map(str::trim) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if token.len() != 64
        || !token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if !state
        .auth_throttle
        .lock()
        .expect("auth throttle lock poisoned")
        .take(peer)
    {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let binding =
        match db::consume_chat_token(&state.pool, ravn_crypto::agent_token_hash(token)).await {
            Ok(Some(binding)) => binding,
            Ok(None) => {
                return (StatusCode::FORBIDDEN, "invalid, expired or used token").into_response()
            }
            Err(error) => return ApiError(error).into_response(),
        };
    state
        .auth_throttle
        .lock()
        .expect("auth throttle lock poisoned")
        .refund(peer);
    let actor = format!("chat:{}", binding.approver);
    let response = match binding.action.as_str() {
        "approve" => approve_as(&state, binding.proposal_id, actor).await,
        "reject" => reject_as(&state, binding.proposal_id, actor).await,
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    tracing::info!(proposal = %binding.proposal_id, action = %binding.action, approver = %binding.approver, outcome = %response.status(), "chat decision");
    response
}

/// The template a proposal was made from, if it is still loaded at the same
/// version; else why not.
fn loaded_template<'a>(
    rules: &'a crate::rules::Rules,
    proposal: &ravn_core::RemediationProposal,
) -> Result<&'a ravn_core::Template, String> {
    let Some(template) = rules.templates.get(&proposal.template_id) else {
        return Err("template for this proposal is no longer loaded".into());
    };
    if template.version != proposal.template_version {
        return Err(format!(
            "template {} changed since this was proposed (version {} then, {} now); reject it and wait for a new proposal",
            template.id, proposal.template_version, template.version
        ));
    }
    Ok(template)
}

/// The exact steps approving a remediation would sign (#235). Read-only: it
/// signs and writes nothing, so viewers may call it.
async fn preview_remediation(State(state): State<AppState>, Path(id): Path<Uuid>) -> Response {
    let rules = state.rules.snapshot();
    let proposal = match state.remediations.proposal(id).await {
        Ok(Some(proposal)) => proposal,
        Ok(None) => return decision_error(Decided::NotFound),
        Err(error) => return ApiError(error).into_response(),
    };
    let template = match loaded_template(&rules, &proposal) {
        Ok(template) => template,
        Err(refusal) => return (StatusCode::CONFLICT, refusal).into_response(),
    };
    match crate::remediation::preview_steps(template, &proposal.params) {
        Ok(preview) => Json(preview).into_response(),
        Err(error) => ApiError(error).into_response(),
    }
}

/// Refuse for the template's sake, unless the proposal expired or was
/// decided: that is said first (#208).
async fn template_refusal(state: &AppState, id: Uuid, refusal: String) -> Response {
    match state.remediations.closed(id).await {
        Ok(Some(closed)) => decision_error(closed),
        Ok(None) => (StatusCode::CONFLICT, refusal).into_response(),
        Err(error) => ApiError(error).into_response(),
    }
}

#[derive(Deserialize)]
struct ListIncidentsParams {
    status: Option<String>,
    limit: Option<i64>,
}

/// List incidents (#252), newest activity first; `status` is `open`,
/// `acknowledged`, `resolved` or `active` (not resolved).
async fn list_incidents(
    State(state): State<AppState>,
    Query(params): Query<ListIncidentsParams>,
) -> Response {
    let status = params.status.as_deref();
    if !matches!(
        status,
        None | Some("open" | "acknowledged" | "resolved" | "active")
    ) {
        return (StatusCode::BAD_REQUEST, "invalid status").into_response();
    }
    let limit = params.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    match db::list_incidents(&state.pool, status, limit).await {
        Ok(incidents) => Json(incidents).into_response(),
        Err(error) => ApiError(error).into_response(),
    }
}

/// One incident with its newest events and the remediations they started (#252).
async fn get_incident(State(state): State<AppState>, Path(id): Path<Uuid>) -> Response {
    let detail = async {
        let Some(incident) = db::get_incident(&state.pool, id).await? else {
            return Ok(None);
        };
        let events = db::incident_events(&state.pool, id).await?;
        let remediations = db::incident_remediations(&state.pool, id).await?;
        anyhow::Ok(Some(serde_json::json!({
            "incident": incident, "events": events, "remediations": remediations,
        })))
    };
    match detail.await {
        Ok(Some(detail)) => Json(detail).into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, "incident not found").into_response(),
        Err(error) => ApiError(error).into_response(),
    }
}

/// Acknowledge an open incident (#252). Mutating → requires admin.
async fn acknowledge_incident(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Extension(principal): Extension<Principal>,
) -> Response {
    change_incident(&state, id, "acknowledged", &principal).await
}

/// Resolve an open or acknowledged incident (#252). Mutating → requires admin.
async fn resolve_incident(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Extension(principal): Extension<Principal>,
) -> Response {
    change_incident(&state, id, "resolved", &principal).await
}

async fn change_incident(state: &AppState, id: Uuid, to: &str, principal: &Principal) -> Response {
    match db::set_incident_status(&state.pool, id, to, &principal.actor()).await {
        Ok(db::StatusChange::Changed(incident)) => Json(incident).into_response(),
        Ok(db::StatusChange::WrongState) => (
            StatusCode::CONFLICT,
            format!("this incident cannot become {to} from its current status"),
        )
            .into_response(),
        Ok(db::StatusChange::NotFound) => {
            (StatusCode::NOT_FOUND, "incident not found").into_response()
        }
        Err(error) => ApiError(error).into_response(),
    }
}

fn decision_error(refused: Decided) -> Response {
    match refused {
        Decided::NotFound => (StatusCode::NOT_FOUND, "no remediation with that id"),
        Decided::Frozen => (StatusCode::LOCKED, "the fleet is frozen"),
        Decided::Expired => (
            StatusCode::CONFLICT,
            "this proposal expired before it was decided; nothing was run. A new one is proposed when the fault fires again",
        ),
        Decided::SameApprover => (
            StatusCode::CONFLICT,
            "a second, different approver must approve this",
        ),
        Decided::NamedApproverRequired => (
            StatusCode::FORBIDDEN,
            "two named users must approve this; a shared token cannot",
        ),
        // `Done` and `AwaitingSecond` are not refusals; callers answer them themselves.
        Decided::NotPending | Decided::Done | Decided::AwaitingSecond => {
            (StatusCode::CONFLICT, "this remediation was already decided")
        }
    }
    .into_response()
}

/// The runtime kill switch and freeze (#169), as stored.
async fn get_control(State(state): State<AppState>) -> Response {
    match crate::db::load_control_state(&state.pool).await {
        Ok(control) => Json(control).into_response(),
        Err(error) => ApiError(error).into_response(),
    }
}

/// Change the kill switch or freeze. Mutating → requires admin (RBAC). Other
/// replicas pick the change up on their next refresh; approval and delivery
/// check the freeze in SQL, so it holds everywhere once this returns.
async fn put_control(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Json(patch): Json<crate::db::ControlPatch>,
) -> Response {
    let actor = principal.actor();
    match crate::db::update_control_state(&state.pool, &actor, patch).await {
        Ok(control) => {
            state.apply_control(control.snapshot());
            tracing::warn!(
                %actor,
                auto_remediation = control.auto_remediation,
                freeze = control.freeze,
                version = control.version,
                "remediation controls changed"
            );
            Json(control).into_response()
        }
        Err(error) => ApiError(error).into_response(),
    }
}

/// Active, scheduled and recently ended silences (#233).
async fn list_silences(State(state): State<AppState>) -> Response {
    match crate::db::list_silences(&state.pool).await {
        Ok(silences) => Json(silences).into_response(),
        Err(error) => ApiError(error).into_response(),
    }
}

/// Create a silence. Mutating → requires admin (RBAC); audited (#233).
async fn create_silence(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Json(mut spec): Json<crate::silence::SilenceSpec>,
) -> Response {
    if let Err(message) = spec.validate(chrono::Utc::now()) {
        return (StatusCode::BAD_REQUEST, message).into_response();
    }
    let actor = principal.actor();
    match crate::db::create_silence(&state.pool, &actor, &spec).await {
        Ok(silence) => {
            tracing::warn!(%actor, silence = %silence.id, "silence created");
            (StatusCode::CREATED, Json(silence)).into_response()
        }
        Err(error) => ApiError(error).into_response(),
    }
}

/// Replace a silence's fields. Mutating → requires admin (RBAC); audited.
async fn update_silence(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<Uuid>,
    Json(mut spec): Json<crate::silence::SilenceSpec>,
) -> Response {
    if let Err(message) = spec.validate(chrono::Utc::now()) {
        return (StatusCode::BAD_REQUEST, message).into_response();
    }
    let actor = principal.actor();
    match crate::db::update_silence(&state.pool, &actor, id, &spec).await {
        Ok(Some(silence)) => {
            tracing::warn!(%actor, silence = %id, "silence changed");
            Json(silence).into_response()
        }
        Ok(None) => (StatusCode::NOT_FOUND, "unknown silence").into_response(),
        Err(error) => ApiError(error).into_response(),
    }
}

/// Delete a silence. Mutating → requires admin (RBAC); the audit keeps it.
async fn delete_silence(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<Uuid>,
) -> Response {
    let actor = principal.actor();
    match crate::db::delete_silence(&state.pool, &actor, id).await {
        Ok(true) => {
            tracing::warn!(%actor, silence = %id, "silence deleted");
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => (StatusCode::NOT_FOUND, "unknown silence").into_response(),
        Err(error) => ApiError(error).into_response(),
    }
}

/// The append-only history of one remediation (#169).
async fn list_transitions(State(state): State<AppState>, Path(id): Path<Uuid>) -> Response {
    match state.remediations.transitions(id).await {
        Ok(rows) => Json(rows).into_response(),
        Err(error) => ApiError(error).into_response(),
    }
}

/// Query parameters for the audit export (#255).
#[derive(Debug, Deserialize)]
struct AuditExportParams {
    table: String,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    format: Option<String>,
}

/// A contiguous, hash-chained piece of an audit table as JSONL or CSV (#255).
/// `authorized` lets every viewer GET, so the admin check here is the guard.
async fn export_audit(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Query(q): Query<AuditExportParams>,
) -> Response {
    if principal.role() != Some(Role::Admin) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let (ext, content_type) = match q.format.as_deref().unwrap_or("jsonl") {
        "jsonl" => ("jsonl", "application/x-ndjson"),
        "csv" => ("csv", "text/csv"),
        _ => return (StatusCode::BAD_REQUEST, "format must be jsonl or csv").into_response(),
    };
    let rows = match crate::audit::export(&state.pool, &q.table, q.from, q.to).await {
        Ok(rows) => rows,
        Err(error) => return error.into_response(),
    };
    let mut body = Vec::new();
    let written = if ext == "csv" {
        crate::audit::write_csv(&rows, &mut body)
    } else {
        crate::audit::write_jsonl(&rows, &mut body)
    };
    if let Err(error) = written {
        return ApiError(error.into()).into_response();
    }
    tracing::info!(
        actor = %principal.actor(),
        table = %q.table,
        from = ?q.from,
        to = ?q.to,
        rows = rows.len(),
        "audit history exported"
    );
    // The table name passed the allowlist in `export`.
    let disposition = format!("attachment; filename=\"{}.{ext}\"", q.table);
    (
        [
            (CONTENT_TYPE, content_type.to_string()),
            (axum::http::header::CONTENT_DISPOSITION, disposition),
        ],
        body,
    )
        .into_response()
}

/// Authenticated HTTP ingest (#57): in-cluster agents POST a [`Message`] with
/// their projected ServiceAccount token as a bearer credential. The token is
/// validated against the cluster's OIDC JWKS (#57) and/or via Kubernetes
/// TokenReview (#102). Self-authenticating, so it is exempt from the API's
/// admin/viewer bearer auth.
async fn ingest(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(message): Json<ravn_core::Message>,
) -> Response {
    if state.ingest_auth.is_none() && state.ingest_token_review.is_none() {
        return (StatusCode::NOT_FOUND, "authenticated ingest is not enabled").into_response();
    }

    let token = headers
        .get(AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "));
    let Some(token) = token else {
        return (StatusCode::UNAUTHORIZED, "missing bearer token").into_response();
    };

    // Try the JWKS first (it is reloaded only for an unknown `kid`, #215);
    // fall back to TokenReview.
    let mut identity = match &state.ingest_auth {
        Some(auth) => auth.validate(token).await.ok(),
        None => None,
    };
    if identity.is_none() {
        if let Some(tr) = state.ingest_token_review.as_ref() {
            if !state.token_review_limiter.lock().unwrap().consume(1.0) {
                return rate_limited("token-review");
            }
            match tr.validate(token).await {
                Ok(claims) => identity = Some(claims),
                Err(error) => tracing::debug!(%error, "TokenReview rejected token"),
            }
        }
    }

    match identity {
        Some(claims) => {
            let event = &message.event;
            let (sub, agent_id, host) = (&claims.sub, event.agent_id.0, &event.host);
            let allowed = state.ingest_allow.get(sub);
            // `id:` elements name enrolled agents, never hosts.
            let listed = allowed.is_some_and(|hosts| {
                hosts.contains("*") || (!host.starts_with("id:") && hosts.contains(host))
            });
            // After the allowlist, so only configured identities get a bucket.
            let sender = format!("sa:{sub}");
            if listed && !state.ingest_rate_limiter.lock().unwrap().consume(&sender) {
                return rate_limited(&sender);
            }
            // An enrolled agent publishes with its own token, never through here,
            // unless the admin listed its id for this ServiceAccount (#179).
            let id_listed = allowed.is_some_and(|a| a.contains(&format!("id:{agent_id}")));
            let enrolled = if listed && id_listed {
                Ok(false)
            } else if listed && !agent_id.is_nil() {
                crate::db::agent_token_hash_for(&state.pool, agent_id)
                    .await
                    .map(|h| h.is_some())
            } else {
                Ok(true)
            };
            match enrolled {
                Ok(false) => {}
                Ok(true) => {
                    tracing::warn!(%sub, %agent_id, %host, "ingest refused");
                    return StatusCode::FORBIDDEN.into_response();
                }
                Err(error) => {
                    tracing::error!(%error, %sub, %agent_id, %host, "ingest check failed");
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
            }
            tracing::debug!(%sub, event_id = %event.id, "authenticated ingest");
            if !crate::ingest::persist_message(&state, &message).await {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            (StatusCode::ACCEPTED, "accepted").into_response()
        }
        None => {
            tracing::warn!("rejected ingest: invalid ServiceAccount token");
            (StatusCode::UNAUTHORIZED, "invalid token").into_response()
        }
    }
}

/// The alert endpoints' own auth (#232): 404 when no alert token is set, 401
/// for any other bearer (API tokens included), then one rate-limit token per
/// request. `Some` is the refusal to send.
fn alert_auth(state: &AppState, headers: &axum::http::HeaderMap) -> Option<Response> {
    let Some(expected) = &state.alert_token else {
        return Some((StatusCode::NOT_FOUND, "alert ingest is not enabled").into_response());
    };
    let token = headers
        .get(AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "));
    if !token.is_some_and(|t| constant_time_eq(t.as_bytes(), expected.as_bytes())) {
        tracing::warn!("rejected alert webhook: invalid alert token");
        return Some((StatusCode::UNAUTHORIZED, "invalid alert token").into_response());
    }
    if !state
        .ingest_rate_limiter
        .lock()
        .unwrap()
        .consume("alert:webhook")
    {
        return Some(rate_limited("alert:webhook"));
    }
    None
}

/// Check, store and answer one batch of alerts (#232).
async fn store_alerts(
    state: &AppState,
    via: &str,
    alerts: Vec<crate::alert::WebhookAlert>,
) -> Response {
    if let Err(why) = crate::alert::check(&alerts) {
        tracing::warn!(via, why, "refused alert batch");
        return (StatusCode::BAD_REQUEST, why).into_response();
    }
    if let Err(error) = crate::alert::ingest_alerts(state, via, alerts).await {
        tracing::error!(%error, via, "failed to store alerts");
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    (StatusCode::ACCEPTED, "accepted").into_response()
}

/// Alertmanager's webhook receiver (#232). Self-authenticating; the body is
/// parsed only after the token check.
async fn post_alertmanager(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Some(refusal) = alert_auth(&state, &headers) {
        return refusal;
    }
    let payload: crate::alert::AlertmanagerPayload = match serde_json::from_slice(&body) {
        Ok(payload) => payload,
        Err(error) => return (StatusCode::BAD_REQUEST, error.to_string()).into_response(),
    };
    if payload.version != "4" {
        return (
            StatusCode::BAD_REQUEST,
            "unsupported Alertmanager payload version",
        )
            .into_response();
    }
    store_alerts(&state, "alertmanager", payload.alerts).await
}

/// The generic alert webhook (#232): one alert object or an array of them.
async fn post_alert_webhook(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Some(refusal) = alert_auth(&state, &headers) {
        return refusal;
    }
    match serde_json::from_slice::<crate::alert::Generic>(&body) {
        Ok(alerts) => store_alerts(&state, "webhook", alerts.into()).await,
        Err(error) => (StatusCode::BAD_REQUEST, error.to_string()).into_response(),
    }
}

/// Lets `ravnd` and the Kubernetes agents tell a 400/413/422 from this server,
/// which they may drop, from a proxy's, which they must not (#178, #202).
async fn mark_publish(mut response: Response) -> Response {
    let value = axum::http::HeaderValue::from_static("1");
    response.headers_mut().insert("x-ravn-publish", value);
    response
}

/// Guard, per-agent rate limit and body binding shared by the publish routes.
fn check_publish(
    state: &AppState,
    principal: &Principal,
    id: Uuid,
    body_id: Uuid,
    body_host: &str,
) -> Result<(), StatusCode> {
    let host = principal.publisher_host(id)?;
    let sender = format!("agent:{id}");
    if !state.ingest_rate_limiter.lock().unwrap().consume(&sender) {
        tracing::warn!(%sender, "ingest rate limit exceeded");
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    if body_id != id || host.is_some_and(|host| host != body_host) {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

/// A host agent publishes a detection with its own token (#178).
async fn post_agent_event(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<Uuid>,
    Json(message): Json<ravn_core::Message>,
) -> StatusCode {
    let (agent_id, host) = (message.event.agent_id.0, &message.event.host);
    if let Err(refused) = check_publish(&state, &principal, id, agent_id, host) {
        return refused;
    }
    if !crate::ingest::persist_message(&state, &message).await {
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    StatusCode::ACCEPTED
}

/// A host agent's heartbeat, bound like its events (#178).
async fn post_agent_heartbeat(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<Uuid>,
    Json(heartbeat): Json<ravn_core::Heartbeat>,
) -> StatusCode {
    if let Err(refused) = check_publish(
        &state,
        &principal,
        id,
        heartbeat.agent_id.0,
        &heartbeat.host,
    ) {
        return refused;
    }
    state.metrics.heartbeats.inc();
    if let Err(error) = crate::db::record_heartbeat(&state.pool, &heartbeat).await {
        tracing::warn!(%error, agent_id = %id, "failed to record heartbeat");
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    StatusCode::ACCEPTED
}

fn rate_limited(sender: &str) -> Response {
    tracing::warn!(%sender, "ingest rate limit exceeded");
    (StatusCode::TOO_MANY_REQUESTS, "too many requests").into_response()
}

/// Look up a key in a URL query string. Values are returned as-is — JWT bearer
/// tokens contain only URL-safe characters, so no decoding is needed (#101).
fn query_param<'a>(query: Option<&'a str>, key: &str) -> Option<&'a str> {
    query?.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key).then_some(v)
    })
}

/// Constant-time byte comparison, to keep token checks free of timing leaks.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Endpoints reachable without auth even when tokens are configured.
fn is_public(path: &str) -> bool {
    matches!(
        path,
        "/ready"
            | "/metrics"
            | "/enroll"
            | "/ingest"
            | "/auth/config"
            | "/api/system/health"
            | "/webhooks/alertmanager"
            | "/webhooks/generic"
            | "/chat/callback"
    )
}

/// The caller's resolved role for the portal UI.
async fn me(Extension(principal): Extension<Principal>) -> Response {
    let role = match principal.role() {
        Some(Role::Admin) => "admin",
        Some(Role::Operator) => "operator",
        Some(Role::Viewer) => "viewer",
        None => return StatusCode::FORBIDDEN.into_response(),
    };
    Json(serde_json::json!({ "role": role })).into_response()
}

/// Public auth configuration for the SPA (#26, #171): whether user OIDC is
/// enabled (with the issuer / client id / scopes for auth-code+PKCE) or, when
/// OIDC is off, whether a static API token is required. No secrets.
async fn auth_config(State(state): State<AppState>) -> Response {
    match &state.oidc_public {
        Some(o) => Json(serde_json::json!({
            "enabled": true,
            "issuer": o.issuer,
            "clientId": o.client_id,
            "scopes": o.scopes,
        }))
        .into_response(),
        None => Json(serde_json::json!({
            "enabled": false,
            "tokenRequired": state.admin_token.is_some() || state.viewer_token.is_some(),
        }))
        .into_response(),
    }
}

use crate::auth::Role;

#[derive(Clone)]
enum Principal {
    User { subject: String, role: Role },
    Token { name: &'static str, role: Role },
    Agent { id: Uuid, host: String },
    Insecure,
}

impl Principal {
    fn role(&self) -> Option<Role> {
        match self {
            Self::Token { role, .. } | Self::User { role, .. } => Some(*role),
            Self::Insecure => Some(Role::Admin),
            Self::Agent { .. } => None,
        }
    }

    fn actor(&self) -> String {
        match self {
            Self::User { subject, .. } => format!("user:{subject}"),
            Self::Token { name, .. } => format!("token:{name}"),
            Self::Agent { id, .. } => format!("agent:{id}"),
            Self::Insecure => "insecure".into(),
        }
    }

    fn require_agent(&self, state: &AppState, agent_id: Uuid) -> Result<(), StatusCode> {
        match self {
            Self::Insecure => Ok(()),
            Self::Agent { id, .. } if *id == agent_id => Ok(()),
            Self::Token {
                role: Role::Admin, ..
            } if state.legacy_agent_auth => {
                let mut warnings = state
                    .legacy_warnings
                    .lock()
                    .expect("legacy warning lock poisoned");
                let hour = std::time::Duration::from_secs(3600);
                if warnings
                    .get(&agent_id)
                    .is_none_or(|last| last.elapsed() >= hour)
                {
                    warnings.retain(|_, last| last.elapsed() < hour);
                    warnings.insert(agent_id, std::time::Instant::now());
                    tracing::warn!(%agent_id, "legacy admin token used for agent request");
                }
                Ok(())
            }
            _ => Err(StatusCode::FORBIDDEN),
        }
    }

    /// Who may publish as `agent_id` (#178): that agent, bound to the returned
    /// host, or anyone when no auth is configured. No legacy admin fallback.
    fn publisher_host(&self, agent_id: Uuid) -> Result<Option<&str>, StatusCode> {
        match self {
            Self::Insecure => Ok(None),
            Self::Agent { id, host } if *id == agent_id => Ok(Some(host)),
            _ => Err(StatusCode::FORBIDDEN),
        }
    }
}

/// Resolve a static bearer token to a role (dev/bootstrap path).
fn role_for(token: &str, admin: Option<&str>, viewer: Option<&str>) -> Option<Role> {
    let is = |expected: Option<&str>| {
        expected.is_some_and(|e| constant_time_eq(token.as_bytes(), e.as_bytes()))
    };
    if is(admin) {
        Some(Role::Admin)
    } else if is(viewer) {
        Some(Role::Viewer)
    } else {
        None
    }
}

/// Routes an operator may call with a mutating method (#245): deciding on a
/// proposal. Every other mutating route (settings, control, agents) needs admin.
const OPERATOR_ROUTES: [&str; 2] = [
    "/api/remediations/{id}/approve",
    "/api/remediations/{id}/reject",
];

/// Whether `role` may send `method` to the route template `path`: safe methods
/// need any role; [`OPERATOR_ROUTES`] need operator or admin; every other
/// mutating request (including one that matched no route) needs admin.
fn authorized(method: &axum::http::Method, path: Option<&str>, role: Role) -> bool {
    method.is_safe()
        || role == Role::Admin
        || (role == Role::Operator && path.is_some_and(|p| OPERATOR_ROUTES.contains(&p)))
}

fn peer_ip(req: &Request) -> IpAddr {
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |info| info.0.ip())
}

async fn auth_mw(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    if is_public(req.uri().path()) {
        return next.run(req).await;
    }
    let agent_id = req
        .uri()
        .path()
        .strip_prefix("/agents/")
        .and_then(|path| path.split_once('/'))
        .and_then(|(id, _)| id.parse::<Uuid>().ok());
    let peer = peer_ip(&req);
    let has_bearer = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .is_some_and(|h| h.starts_with("Bearer "));
    let matched = req
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|p| p.as_str().to_owned());
    let response = match authenticate(&state, req.headers(), req.uri(), peer).await {
        Ok(principal) => {
            let allowed = match principal.role() {
                Some(role) => authorized(req.method(), matched.as_deref(), role),
                None => matches!(
                    matched.as_deref(),
                    Some(
                        "/agents/{id}/commands"
                            | "/agents/{id}/commands/{cmd}/result"
                            | "/command-keys"
                            | "/agents/{id}/events"
                            | "/agents/{id}/heartbeat"
                    )
                ),
            };
            if allowed {
                req.extensions_mut().insert(principal);
                next.run(req).await
            } else {
                StatusCode::FORBIDDEN.into_response()
            }
        }
        Err(status) => status.into_response(),
    };
    if let Some(agent_id) = agent_id {
        if matches!(
            response.status(),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ) && state
            .auth_throttle
            .lock()
            .expect("auth throttle lock poisoned")
            .warn_denied(agent_id, has_bearer)
        {
            tracing::warn!(%agent_id, status = %response.status(), "agent request denied");
        }
    }
    response
}

async fn authenticate(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    uri: &axum::http::Uri,
    peer: IpAddr,
) -> Result<Principal, StatusCode> {
    if state.admin_token.is_none() && state.viewer_token.is_none() && state.user_auth.is_none() {
        return Ok(Principal::Insecure);
    }
    // Prefer the Authorization header. Browsers cannot set headers on a WebSocket
    // upgrade, so the live feed (/ws/events), and only it, may present its bearer
    // in the `access_token` query param (#101, #174).
    let header_token = headers
        .get(AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "));
    let query_token =
        || query_param(uri.query(), "access_token").filter(|_| uri.path() == "/ws/events");
    let token = header_token
        .or_else(query_token)
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if let Some(role) = role_for(
        token,
        state.admin_token.as_deref(),
        state.viewer_token.as_deref(),
    ) {
        let name = match role {
            Role::Admin => "admin-token",
            // `role_for` yields only admin or viewer: there is no operator token.
            Role::Operator | Role::Viewer => "viewer-token",
        };
        return Ok(Principal::Token { name, role });
    }
    if let Some(auth) = &state.user_auth {
        match auth.authorize(token).await {
            Ok(Some((role, subject))) => return Ok(Principal::User { role, subject }),
            Ok(None) => return Err(StatusCode::FORBIDDEN),
            Err(_) => {}
        }
    }
    // Only the database lookup is throttled; a match gives the token back (#174).
    if !state
        .auth_throttle
        .lock()
        .expect("auth throttle lock poisoned")
        .take(peer)
    {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let (id, host) = (state.agent_lookup)(&state.pool, ravn_crypto::agent_token_hash(token))
        .await
        .map_err(|error| {
            tracing::error!(%error, "agent credential lookup failed");
            StatusCode::INTERNAL_SERVER_ERROR
        })?
        .ok_or(StatusCode::UNAUTHORIZED)?;
    state
        .auth_throttle
        .lock()
        .expect("auth throttle lock poisoned")
        .refund(peer);
    Ok(Principal::Agent { id, host })
}

/// Stateless system routes (liveness + the OpenAPI document).
fn system_router() -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/openapi.json", get(openapi_json))
}

/// Never a wildcard and never credentials: the portal sends a bearer header, not cookies.
fn cors_layer(origins: Vec<HeaderValue>) -> CorsLayer {
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
        .allow_headers([AUTHORIZATION, CONTENT_TYPE])
}

/// Build the full application router for the given state.
pub fn router(state: AppState) -> Router {
    let cors_origins = state.cors_origins.clone();
    let stateful = Router::new()
        .route("/ready", get(ready))
        .route("/api/events", get(list_events))
        .route("/api/events/{id}", get(get_event))
        .route("/api/agents", get(list_agents))
        .route("/api/agents/{id}", get(get_agent).delete(delete_agent))
        .route("/api/agents/{id}/labels", axum::routing::put(put_labels))
        .route("/api/categories", get(list_categories))
        .route("/api/topology", get(topology))
        .route("/ws/events", get(ws_events))
        .route("/metrics", get(metrics))
        .route("/enroll", axum::routing::post(enroll))
        .route(
            "/webhooks/alertmanager",
            axum::routing::post(post_alertmanager),
        )
        .route("/webhooks/generic", axum::routing::post(post_alert_webhook))
        .route(
            "/ingest",
            axum::routing::post(ingest).layer(middleware::map_response(mark_publish)),
        )
        .route(
            "/agents/{id}/events",
            axum::routing::post(post_agent_event).layer(middleware::map_response(mark_publish)),
        )
        .route(
            "/agents/{id}/heartbeat",
            axum::routing::post(post_agent_heartbeat).layer(middleware::map_response(mark_publish)),
        )
        .route("/agents/{id}/commands", get(get_commands))
        .route(
            "/agents/{id}/commands/{cmd}/result",
            axum::routing::post(post_command_result),
        )
        .route("/chat/callback", axum::routing::post(chat_callback))
        .route("/command-keys", get(get_command_keys))
        .route("/api/remediations", get(list_remediations))
        .route("/api/remediations/{id}", get(get_remediation))
        .route("/api/knowledge", get(list_knowledge))
        .route("/api/knowledge/{id}", get(get_knowledge))
        .route(
            "/api/remediations/promotion-suggestions",
            get(get_promotion_suggestions),
        )
        .route("/api/remediations/outcomes", get(get_outcomes))
        .route("/api/hosts/timeline", get(get_host_timeline))
        .route(
            "/api/remediations/{id}/approve",
            axum::routing::post(approve_remediation),
        )
        .route(
            "/api/remediations/{id}/reject",
            axum::routing::post(reject_remediation),
        )
        .route("/api/remediations/{id}/transitions", get(list_transitions))
        .route("/api/audit/export", get(export_audit))
        .route("/api/remediations/{id}/preview", get(preview_remediation))
        .route("/api/incidents", get(list_incidents))
        .route("/api/incidents/{id}", get(get_incident))
        .route(
            "/api/incidents/{id}/acknowledge",
            axum::routing::post(acknowledge_incident),
        )
        .route(
            "/api/incidents/{id}/resolve",
            axum::routing::post(resolve_incident),
        )
        .route("/api/control", get(get_control).put(put_control))
        .route("/api/silences", get(list_silences).post(create_silence))
        .route(
            "/api/silences/{id}",
            axum::routing::put(update_silence).delete(delete_silence),
        )
        .route("/auth/config", get(auth_config))
        .route("/api/me", get(me))
        .route("/api/settings", get(get_settings).put(put_settings))
        .route("/api/system/health", get(system_health))
        .layer(middleware::from_fn_with_state(state.clone(), auth_mw))
        .with_state(state);

    let app = system_router().merge(stateful);
    // No CORS headers unless origins are listed: the portal is same-origin (#210).
    let app = if cors_origins.is_empty() {
        app
    } else {
        app.layer(cors_layer(cors_origins))
    };
    app.layer(TraceLayer::new_for_http().make_span_with(|req: &Request| {
        tracing::debug_span!("request", method = %req.method(), path = req.uri().path())
    }))
}

const REDACTED_SECRET: &str = "__redacted__";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnowledgeSettings {
    #[serde(default)]
    pub local_runbooks_dir: String,
    #[serde(default)]
    pub github_wiki_dir: String,
    #[serde(default)]
    pub backstage_enabled: bool,
    #[serde(default)]
    pub backstage_url: String,
    #[serde(default)]
    pub backstage_token: String,
    #[serde(default)]
    pub confluence_enabled: bool,
    #[serde(default)]
    pub confluence_url: String,
    #[serde(default)]
    pub confluence_user: String,
    #[serde(default)]
    pub confluence_token: String,
    #[serde(default)]
    pub notion_enabled: bool,
    #[serde(default)]
    pub notion_api_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemSettings {
    #[serde(default)]
    pub knowledge: Option<KnowledgeSettings>,
}

fn default_system_settings() -> SystemSettings {
    SystemSettings {
        knowledge: Some(KnowledgeSettings {
            local_runbooks_dir: String::new(),
            github_wiki_dir: String::new(),
            backstage_enabled: false,
            backstage_url: String::new(),
            backstage_token: String::new(),
            confluence_enabled: false,
            confluence_url: String::new(),
            confluence_user: String::new(),
            confluence_token: String::new(),
            notion_enabled: false,
            notion_api_key: String::new(),
        }),
    }
}

fn redact_secret(value: &mut String) {
    if !value.is_empty() {
        *value = REDACTED_SECRET.to_string();
    }
}

fn redact_settings(settings: &mut SystemSettings) {
    if let Some(knowledge) = settings.knowledge.as_mut() {
        redact_secret(&mut knowledge.backstage_token);
        redact_secret(&mut knowledge.confluence_token);
        redact_secret(&mut knowledge.notion_api_key);
    }
}

fn merge_secret(incoming: &mut String, existing: Option<&str>) {
    if incoming == REDACTED_SECRET {
        *incoming = existing.unwrap_or_default().to_string();
    }
}

fn merge_redacted_secrets(incoming: &mut SystemSettings, existing: Option<&SystemSettings>) {
    let existing_knowledge = existing.and_then(|s| s.knowledge.as_ref());
    if let Some(knowledge) = incoming.knowledge.as_mut() {
        merge_secret(
            &mut knowledge.backstage_token,
            existing_knowledge.map(|k| k.backstage_token.as_str()),
        );
        merge_secret(
            &mut knowledge.confluence_token,
            existing_knowledge.map(|k| k.confluence_token.as_str()),
        );
        merge_secret(
            &mut knowledge.notion_api_key,
            existing_knowledge.map(|k| k.notion_api_key.as_str()),
        );
    }
}

fn get_settings_file_path() -> std::path::PathBuf {
    std::path::PathBuf::from("settings.json")
}

async fn read_settings_file(
    path: &std::path::Path,
) -> Result<Option<SystemSettings>, (StatusCode, String)> {
    match tokio::fs::read_to_string(path).await {
        Ok(data) => {
            let settings: SystemSettings = serde_json::from_str(&data).map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("failed to parse settings: {e}"),
                )
            })?;
            Ok(Some(settings))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to read settings file: {e}"),
        )),
    }
}

async fn write_settings_atomic(
    path: &std::path::Path,
    bytes: &[u8],
) -> Result<(), (StatusCode, String)> {
    use tokio::io::AsyncWriteExt;

    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("settings.json");
    let tmp_path = dir.join(format!(".{file_name}.{}.tmp", Uuid::now_v7()));

    let mut std_opts = std::fs::OpenOptions::new();
    std_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std_opts.mode(0o600);
    }

    let mut file = tokio::fs::OpenOptions::from(std_opts)
        .open(&tmp_path)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to create temp settings file: {e}"),
            )
        })?;

    let write_res = async {
        file.write_all(bytes).await?;
        file.sync_all().await?;
        Ok::<(), std::io::Error>(())
    }
    .await;

    drop(file);

    if let Err(e) = write_res {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to write settings file: {e}"),
        ));
    }

    if let Err(e) = tokio::fs::rename(&tmp_path, path).await {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to replace settings file: {e}"),
        ));
    }

    Ok(())
}

async fn get_settings_at(
    path: &std::path::Path,
    lock: &tokio::sync::Mutex<()>,
) -> Result<Json<SystemSettings>, (StatusCode, String)> {
    let _guard = lock.lock().await;
    let mut settings = read_settings_file(path)
        .await?
        .unwrap_or_else(default_system_settings);
    redact_settings(&mut settings);
    Ok(Json(settings))
}

async fn put_settings_at(
    path: &std::path::Path,
    lock: &tokio::sync::Mutex<()>,
    mut settings: SystemSettings,
) -> Result<StatusCode, (StatusCode, String)> {
    let _guard = lock.lock().await;

    let existing = read_settings_file(path).await?;
    merge_redacted_secrets(&mut settings, existing.as_ref());

    let data = serde_json::to_string_pretty(&settings).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to serialize settings: {e}"),
        )
    })?;

    write_settings_atomic(path, data.as_bytes()).await?;
    Ok(StatusCode::OK)
}

async fn get_settings(
    State(state): State<AppState>,
) -> Result<Json<SystemSettings>, (StatusCode, String)> {
    get_settings_at(&get_settings_file_path(), &state.settings_lock).await
}

async fn put_settings(
    State(state): State<AppState>,
    Json(settings): Json<SystemSettings>,
) -> Result<StatusCode, (StatusCode, String)> {
    put_settings_at(&get_settings_file_path(), &state.settings_lock, settings).await
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::rules::Rules;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt; // for `oneshot`

    pub(crate) async fn test_state(pool: sqlx::PgPool) -> AppState {
        use std::sync::Arc;
        AppState {
            promotion: crate::config::PromotionConfig::parse(|_| None).unwrap(),
            remediations: Arc::new(crate::remediation::RemediationStore::new(pool.clone())),
            agent_lookup: crate::state::lookup_agent,
            legacy_agent_auth: false,
            legacy_warnings: Default::default(),
            command_queue: Arc::new(crate::command::CommandQueue::new(pool.clone())),
            pool,
            nats: async_nats::ConnectOptions::new()
                .retry_on_initial_connect()
                .connect("127.0.0.1:0")
                .await
                .unwrap(),
            events_tx: tokio::sync::broadcast::channel(1).0,
            admin_token: Some("test-admin".into()),
            viewer_token: Some("test-viewer".into()),
            cors_origins: Vec::new(),
            metrics: Arc::new(crate::metrics::Metrics::new()),
            ca: None,
            enroll_token: None,
            alert_token: None,
            ingest_auth: None,
            ingest_token_review: None,
            ingest_allow: Default::default(),
            nats_trusted_ids: Default::default(),
            inference: None,
            user_auth: None,
            oidc_public: None,
            command_signer: Arc::new(
                crate::command::CommandSigner::load_or_generate(None).unwrap(),
            ),
            rules: Default::default(),
            knowledge: Arc::new(crate::knowledge::KnowledgeBase::open(None).unwrap()),
            policy: Arc::new(crate::policy::PolicyEngine::new(false, Default::default())),
            command_ttl_secs: 60,
            ingest_rate_limiter: Arc::new(std::sync::Mutex::new(crate::state::RateLimiter::new(
                1., 1.,
            ))),
            token_review_limiter: Arc::new(std::sync::Mutex::new(crate::state::TokenBucket::new(
                1., 1.,
            ))),
            settings_lock: Default::default(),
            auth_throttle: Default::default(),
            prepare_slots: Arc::new(tokio::sync::Semaphore::new(
                crate::state::PREPARE_CONCURRENCY,
            )),
            explain_slots: Arc::new(tokio::sync::Semaphore::new(
                crate::state::EXPLAIN_CONCURRENCY,
            )),
            tasks: Default::default(),
            notifier: None,
            chat_callbacks: false,
        }
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn mint_stores_only_digests() {
        use crate::remediation::tests as rem;
        let (admin, pool, name) = rem::migrated_scratch_db().await;
        let state = test_state(pool.clone()).await;
        let proposal = rem::fault();
        let id = proposal.id;
        state
            .remediations
            .insert(proposal, String::new())
            .await
            .unwrap();
        let (approve, reject) = db::mint_chat_tokens(&pool, id, "alice", 900)
            .await
            .unwrap()
            .unwrap();
        let rows: Vec<(String, Vec<u8>, String)> = sqlx::query_as(
            "SELECT action, token_hash, to_jsonb(t)::text FROM chat_tokens t ORDER BY action",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(rows.len(), 2);
        for ((action, hash, row), (expected, token)) in rows
            .iter()
            .zip([("approve", &approve), ("reject", &reject)])
        {
            assert_eq!(action, expected);
            assert_eq!(hash.as_slice(), ravn_crypto::agent_token_hash(token));
            assert!(!row.contains(&approve) && !row.contains(&reject));
        }
        state
            .remediations
            .reject(id, "user:alice", None)
            .await
            .unwrap();
        assert!(db::mint_chat_tokens(&pool, id, "bob", 900)
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM chat_tokens")
                .fetch_one(&pool)
                .await
                .unwrap(),
            2
        );
        rem::drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn run_mints_only_for_proposals() {
        use crate::{notify, remediation::tests as rem};
        let (admin, pool, name) = rem::migrated_scratch_db().await;
        let state = test_state(pool.clone()).await;
        let id = state
            .remediations
            .insert(rem::fault(), String::new())
            .await
            .unwrap();
        let (url, mut received) = notify::tests::capture(StatusCode::OK).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify.toml");
        std::fs::write(
            &path,
            format!(
                "chat_callback_url='{url}'\n\
            [[sink]]\nname='mapped'\nkind='webhook'\nurl='{url}'\napprover='alice'\n\
            [[sink]]\nname='plain'\nkind='webhook'\nurl='{url}'\n\
            [[route]]\nsink='mapped'\n[[route]]\nsink='plain'\n"
            ),
        )
        .unwrap();
        let (notifier, delivery) =
            notify::channel(notify::load_file(&path).unwrap(), Some(pool.clone()));
        let event = crate::ingest::tests::message(Uuid::now_v7(), "h").event;
        notifier.notify(
            notify::Notification::remediation(notify::Kind::Proposal, &event, id, "t"),
            &state.metrics,
        );
        notifier.notify(notify::Notification::event(&event), &state.metrics);
        notifier.notify(
            notify::Notification::remediation(notify::Kind::Auto, &event, id, "t"),
            &state.metrics,
        );
        drop(notifier);
        notify::run(
            std::sync::Arc::new(tokio::sync::Mutex::new(delivery)),
            state.metrics,
        )
        .await;
        for i in 0..6 {
            let (_, _, body) = received.try_recv().unwrap();
            let body: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(body.get("callback").is_some(), i == 0);
        }
        let actors: Vec<String> = sqlx::query_scalar("SELECT approver FROM chat_tokens")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(actors, ["alice", "alice"]);
        rem::drop_scratch_db(admin, pool, name).await;
    }

    struct ChatFixture {
        admin: sqlx::PgPool,
        name: String,
        state: AppState,
        id: Uuid,
        approve: String,
        reject: String,
    }

    impl ChatFixture {
        async fn new(proposal: ravn_core::RemediationProposal) -> Self {
            use crate::remediation::tests as rem;
            let (admin, pool, name) = rem::migrated_scratch_db().await;
            let mut state = test_state(pool.clone()).await;
            state.chat_callbacks = true;
            state.rules.replace(Rules {
                templates: rem::registry(),
                ..Default::default()
            });
            let id = state
                .remediations
                .insert(proposal, String::new())
                .await
                .unwrap();
            let (approve, reject) =
                db::mint_chat_tokens(&pool, id, "alice", db::CHAT_TOKEN_TTL_SECS)
                    .await
                    .unwrap()
                    .unwrap();
            Self {
                admin,
                name,
                state,
                id,
                approve,
                reject,
            }
        }

        async fn post(&self, body: &str) -> Response {
            post_chat(router(self.state.clone()), body).await
        }

        async fn invalid(&self, token: &str) {
            let response = self.post(token).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert_eq!(
                response.into_body().collect().await.unwrap().to_bytes(),
                "invalid, expired or used token"
            );
        }

        async fn check_decision(&self, expected: &str) {
            let state: String = sqlx::query_scalar(
                "SELECT decision_state FROM remediation_records WHERE proposal_id = $1",
            )
            .bind(self.id)
            .fetch_one(&self.state.pool)
            .await
            .unwrap();
            assert_eq!(state, expected);
        }

        async fn check_actor(&self, kind: &str) {
            let history = db::list_transitions(&self.state.pool, self.id)
                .await
                .unwrap();
            let actors: Vec<_> = history
                .iter()
                .filter(|t| t.kind == kind)
                .map(|t| t.actor.as_str())
                .collect();
            assert_eq!(actors, ["chat:alice"]);
        }

        async fn done(self) {
            crate::remediation::tests::drop_scratch_db(self.admin, self.state.pool, self.name)
                .await;
        }
    }

    async fn post_chat(app: Router, body: &str) -> Response {
        app.oneshot(
            Request::post("/chat/callback")
                .body(Body::from(body.to_owned()))
                .unwrap(),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn chat_callback_off_is_404() {
        let f = ChatFixture::new(crate::remediation::tests::fault()).await;
        let mut off = f.state.clone();
        off.chat_callbacks = false;
        off.pool = sqlx::PgPool::connect_lazy("postgres://127.0.0.1:1/test").unwrap();
        off.pool.close().await;
        assert_eq!(
            post_chat(router(off), &f.approve).await.status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM chat_tokens WHERE used_at IS NOT NULL"
            )
            .fetch_one(&f.state.pool)
            .await
            .unwrap(),
            0
        );
        let get = Request::get("/chat/callback").body(Body::empty()).unwrap();
        assert_eq!(
            router(f.state.clone()).oneshot(get).await.unwrap().status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
        f.done().await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn chat_callback_approves_once() {
        let f = ChatFixture::new(crate::remediation::tests::fault()).await;
        assert_eq!(
            f.post(&format!("{}\n", f.approve)).await.status(),
            StatusCode::OK
        );
        f.invalid(&f.approve).await;
        f.check_decision("approved").await;
        f.check_actor("approved").await;
        f.done().await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn chat_callback_rejects() {
        let f = ChatFixture::new(crate::remediation::tests::fault()).await;
        assert_eq!(f.post(&f.reject).await.status(), StatusCode::OK);
        f.check_decision("rejected").await;
        f.check_actor("rejected").await;
        f.done().await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn chat_token_expired_or_unknown() {
        let f = ChatFixture::new(crate::remediation::tests::fault()).await;
        sqlx::query("UPDATE chat_tokens SET expires_at = now() - interval '1 second'")
            .execute(&f.state.pool)
            .await
            .unwrap();
        f.invalid(&f.approve).await;
        f.invalid(&ravn_crypto::new_agent_token()).await;
        f.check_decision("pending").await;
        f.done().await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn chat_token_bound_to_record() {
        let f = ChatFixture::new(crate::remediation::tests::fault()).await;
        sqlx::query("UPDATE chat_tokens SET proposal_created_at = proposal_created_at + interval '1 second'").execute(&f.state.pool).await.unwrap();
        f.invalid(&f.approve).await;
        f.check_decision("pending").await;
        f.done().await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn chat_token_single_use_concurrent() {
        let f = ChatFixture::new(crate::remediation::tests::fault()).await;
        let app = router(f.state.clone());
        let mut uses = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let (app, token) = (app.clone(), f.approve.clone());
            uses.spawn(async move { post_chat(app, &token).await.status() });
        }
        let (mut ok, mut forbidden) = (0, 0);
        while let Some(result) = uses.join_next().await {
            match result.unwrap() {
                StatusCode::OK => ok += 1,
                StatusCode::FORBIDDEN => forbidden += 1,
                other => panic!("unexpected response {other}"),
            }
        }
        assert_eq!((ok, forbidden), (1, 7));
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM remediation_commands WHERE proposal_id = $1"
            )
            .bind(f.id)
            .fetch_one(&f.state.pool)
            .await
            .unwrap(),
            1
        );
        f.done().await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn chat_callback_respects_freeze() {
        let f = ChatFixture::new(crate::remediation::tests::fault()).await;
        db::seed_control_state(&f.state.pool, false).await.unwrap();
        assert_eq!(
            put(
                &router(f.state.clone()),
                "/api/control",
                "test-admin",
                serde_json::json!({"freeze": true})
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(f.post(&f.approve).await.status(), StatusCode::LOCKED);
        f.invalid(&f.approve).await;
        f.check_decision("pending").await;
        f.done().await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn chat_callback_respects_expiry() {
        let mut old = crate::remediation::tests::fault();
        old.created_at -= chrono::Duration::hours(2);
        let f = ChatFixture::new(old).await;
        assert_eq!(f.post(&f.approve).await.status(), StatusCode::CONFLICT);
        f.invalid(&f.approve).await;
        f.check_decision("expired").await;
        f.done().await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn chat_cannot_be_a_second_approver() {
        use crate::remediation::{RemediationStore, TemplateRegistry};
        let mut guarded = crate::remediation::tests::fault();
        guarded.template_id = "postgresql-restart".into();
        guarded.risk_tier = ravn_core::RiskTier::Guarded;
        let mut f = ChatFixture::new(guarded).await;
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/remediation-templates");
        f.state.rules.replace(Rules {
            templates: TemplateRegistry::load_dir(&dir, None).unwrap(),
            ..Default::default()
        });
        f.state.remediations = std::sync::Arc::new(
            RemediationStore::new(f.state.pool.clone())
                .with_second_approver(Some(ravn_core::RiskTier::Guarded)),
        );
        assert_eq!(f.post(&f.approve).await.status(), StatusCode::FORBIDDEN);
        let history = db::list_transitions(&f.state.pool, f.id).await.unwrap();
        assert!(!history.iter().any(|t| t.kind == "first_approval"));
        assert_eq!(
            approve_as(&f.state, f.id, "user:bob".into()).await.status(),
            StatusCode::ACCEPTED
        );
        let (approve, _) =
            db::mint_chat_tokens(&f.state.pool, f.id, "alice", db::CHAT_TOKEN_TTL_SECS)
                .await
                .unwrap()
                .unwrap();
        assert_eq!(f.post(&approve).await.status(), StatusCode::FORBIDDEN);
        f.check_decision("pending").await;
        assert_eq!(f.post(&f.reject).await.status(), StatusCode::OK);
        f.check_actor("rejected").await;
        f.done().await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn chat_callback_bad_body_and_throttle() {
        let f = ChatFixture::new(crate::remediation::tests::fault()).await;
        let mut unavailable = f.state.clone();
        unavailable.pool = sqlx::PgPool::connect_lazy("postgres://127.0.0.1:1/test").unwrap();
        unavailable.pool.close().await;
        let app = router(unavailable);
        for bad in [
            &f.approve[..63],
            &"z".repeat(64),
            &"A".repeat(64),
            &"f".repeat(4096),
        ] {
            assert_eq!(
                post_chat(app.clone(), bad).await.status(),
                StatusCode::BAD_REQUEST
            );
        }
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM chat_tokens WHERE used_at IS NOT NULL"
            )
            .fetch_one(&f.state.pool)
            .await
            .unwrap(),
            0
        );
        let app = router(f.state.clone());
        let unknown = ravn_crypto::new_agent_token();
        for _ in 0..20 {
            assert_eq!(
                post_chat(app.clone(), &unknown).await.status(),
                StatusCode::FORBIDDEN
            );
        }
        assert_eq!(
            post_chat(app, &unknown).await.status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        f.done().await;
    }

    async fn call(
        app: &Router,
        uri: &str,
        token: &str,
        body: Option<serde_json::Value>,
    ) -> StatusCode {
        let request = Request::builder()
            .uri(uri)
            .header(AUTHORIZATION, format!("Bearer {token}"));
        let request = match body {
            Some(json) => request
                .method("POST")
                .header("content-type", "application/json")
                .body(Body::from(json.to_string())),
            None => request.body(Body::empty()),
        }
        .unwrap();
        app.clone().oneshot(request).await.unwrap().status()
    }

    async fn put(app: &Router, uri: &str, token: &str, body: serde_json::Value) -> StatusCode {
        let request = Request::builder()
            .method("PUT")
            .uri(uri)
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        app.clone().oneshot(request).await.unwrap().status()
    }

    /// Headers of a GET and of a preflight for `PUT /api/control`, both sent from `origin`.
    async fn cors_probe(app: &Router, origin: &str) -> [axum::http::HeaderMap; 2] {
        let get = Request::get("/api/me")
            .header("origin", origin)
            .header(AUTHORIZATION, "Bearer test-admin")
            .body(Body::empty())
            .unwrap();
        let preflight = Request::builder()
            .method("OPTIONS")
            .uri("/api/control")
            .header("origin", origin)
            .header("access-control-request-method", "PUT")
            .header(
                "access-control-request-headers",
                "authorization,content-type",
            )
            .body(Body::empty())
            .unwrap();
        [
            app.clone().oneshot(get).await.unwrap().headers().clone(),
            app.clone()
                .oneshot(preflight)
                .await
                .unwrap()
                .headers()
                .clone(),
        ]
    }

    #[tokio::test]
    async fn cors_is_off_by_default() {
        let pool = sqlx::PgPool::connect_lazy("postgres://127.0.0.1:1/test").unwrap();
        let app = router(test_state(pool).await);
        for headers in cors_probe(&app, "https://evil.example").await {
            assert!(
                !headers
                    .keys()
                    .any(|name| name.as_str().starts_with("access-control-")),
                "{headers:?}"
            );
        }
    }

    #[tokio::test]
    async fn cors_allows_only_listed_origins() {
        let pool = sqlx::PgPool::connect_lazy("postgres://127.0.0.1:1/test").unwrap();
        let mut state = test_state(pool).await;
        state.cors_origins = vec![HeaderValue::from_static("https://portal.example")];
        let app = router(state);
        let allowed = |headers: &axum::http::HeaderMap, name: &str| {
            headers
                .get(name)
                .map(|value| value.to_str().unwrap().to_string())
        };
        let [get, preflight] = cors_probe(&app, "https://portal.example").await;
        assert_eq!(
            allowed(&get, "access-control-allow-origin").as_deref(),
            Some("https://portal.example")
        );
        assert_eq!(
            allowed(&preflight, "access-control-allow-origin").as_deref(),
            Some("https://portal.example")
        );
        assert_eq!(
            allowed(&preflight, "access-control-allow-methods").as_deref(),
            Some("GET,POST,PUT,DELETE")
        );
        assert_eq!(
            allowed(&preflight, "access-control-allow-headers").as_deref(),
            Some("authorization,content-type")
        );
        // Exact match only: a longer host, another port or another scheme is another origin.
        let mut refused = Vec::new();
        for origin in [
            "https://evil.example",
            "https://portal.example.evil.example",
            "https://portal.example:8443",
            "http://portal.example",
        ] {
            refused.extend(cors_probe(&app, origin).await);
        }
        for headers in &refused {
            assert_eq!(
                allowed(headers, "access-control-allow-origin"),
                None,
                "{headers:?}"
            );
        }
        for headers in [get, preflight].iter().chain(&refused) {
            assert_eq!(
                allowed(headers, "access-control-allow-credentials"),
                None,
                "{headers:?}"
            );
            assert_ne!(
                allowed(headers, "access-control-allow-origin").as_deref(),
                Some("*"),
                "{headers:?}"
            );
        }
    }

    #[tokio::test]
    async fn control_viewer_cannot_write() {
        // No database behind this pool: a request that passes the guard ends in 500.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(100))
            .connect_lazy("postgres://127.0.0.1:1/test")
            .unwrap();
        let app = router(test_state(pool).await);
        let freeze = serde_json::json!({ "freeze": true });
        assert_eq!(
            put(&app, "/api/control", "test-viewer", freeze.clone()).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            put(&app, "/api/control", "test-admin", freeze).await,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            call(&app, "/api/control", "test-viewer", None).await,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        // A misspelt field must not pass for a successful no-op.
        let typo = serde_json::json!({ "frozen": true });
        assert_eq!(
            put(&app, "/api/control", "test-admin", typo).await,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }

    #[tokio::test]
    async fn failed_auth_is_throttled() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static LOOKUPS: AtomicUsize = AtomicUsize::new(0);
        let pool = sqlx::PgPool::connect_lazy("postgres://127.0.0.1:1/test").unwrap();
        let mut state = test_state(pool).await;
        state.agent_lookup = |_, _| {
            Box::pin(async {
                LOOKUPS.fetch_add(1, Ordering::SeqCst);
                Ok(None)
            })
        };
        let app = router(state.clone());
        let mut last = StatusCode::OK;
        for _ in 0..30 {
            last = call(&app, "/api/me", "bad", None).await;
        }
        assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
        assert!(LOOKUPS.load(Ordering::SeqCst) <= 21);
        assert_eq!(
            call(&app, "/api/me", "test-admin", None).await,
            StatusCode::OK
        );
        // Another source address has its own budget, and its denial is logged once.
        let id = Uuid::now_v7();
        let peer: SocketAddr = "192.0.2.1:4000".parse().unwrap();
        let request = Request::get(format!("/agents/{id}/commands"))
            .header(AUTHORIZATION, "Bearer bad")
            .extension(ConnectInfo(peer))
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(request).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        assert!(!state.auth_throttle.lock().unwrap().warn_denied(id, true));
    }

    #[tokio::test]
    async fn matched_agent_lookups_are_refunded() {
        let pool = sqlx::PgPool::connect_lazy("postgres://127.0.0.1:1/test").unwrap();
        let mut state = test_state(pool).await;
        state.agent_lookup = |_, _| Box::pin(async { Ok(Some((Uuid::nil(), "h".into()))) });
        let app = router(state);
        // Past the burst of 20; an agent gets 403 on /api/me, never 429.
        for _ in 0..30 {
            assert_eq!(
                call(&app, "/api/me", "agent", None).await,
                StatusCode::FORBIDDEN
            );
        }
    }

    #[tokio::test]
    async fn query_token_only_on_event_stream() {
        let pool = sqlx::PgPool::connect_lazy("postgres://127.0.0.1:1/test").unwrap();
        let app = router(test_state(pool).await);
        let status = |uri: &'static str| {
            let app = app.clone();
            async move {
                app.oneshot(Request::get(uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap()
                    .status()
            }
        };
        assert_eq!(
            status("/api/me?access_token=test-admin").await,
            StatusCode::UNAUTHORIZED
        );
        assert_ne!(
            status("/ws/events?access_token=test-admin").await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn operator_decides_admin_configures() {
        use crate::remediation::tests as rem;
        use axum::http::Method;

        let (admin, pool, name) = rem::migrated_scratch_db().await;
        let mut state = test_state(pool.clone()).await;
        state.user_auth = Some(std::sync::Arc::new(crate::auth::tests::user_auth(
            Some("ravn-admins"),
            Some("ravn-ops"),
            None,
        )));
        let app = router(state);
        let operator = crate::auth::tests::user_token_as("olive", serde_json::json!(["ravn-ops"]));
        // No body: auth runs before the JSON extractor, so an authorized
        // request is refused by the extractor and nothing is written.
        let send = |method: Method, uri: String, token: String| {
            let app = app.clone();
            async move {
                let request = Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap();
                app.oneshot(request).await.unwrap()
            }
        };
        let id = Uuid::now_v7();
        let (approve, reject) = (
            format!("/api/remediations/{id}/approve"),
            format!("/api/remediations/{id}/reject"),
        );
        for uri in [&approve, &reject] {
            assert_eq!(
                send(Method::POST, uri.clone(), operator.clone())
                    .await
                    .status(),
                StatusCode::NOT_FOUND,
                "operator {uri}"
            );
        }
        let admin_routes = [
            (Method::PUT, "/api/settings".to_string()),
            (Method::PUT, "/api/control".to_string()),
            (Method::DELETE, format!("/api/agents/{id}")),
            (Method::PUT, format!("/api/agents/{id}/labels")),
        ];
        for (method, uri) in &admin_routes {
            assert_eq!(
                send(method.clone(), uri.clone(), operator.clone())
                    .await
                    .status(),
                StatusCode::FORBIDDEN,
                "operator {method} {uri}"
            );
        }
        let me = send(Method::GET, "/api/me".into(), operator.clone()).await;
        let body = me.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({ "role": "operator" })
        );
        for uri in [&approve, &reject] {
            assert_eq!(
                send(Method::POST, uri.clone(), "test-viewer".into())
                    .await
                    .status(),
                StatusCode::FORBIDDEN,
                "viewer {uri}"
            );
        }
        assert_eq!(
            send(Method::POST, approve.clone(), "test-admin".into())
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
        for (method, uri) in admin_routes {
            assert_ne!(
                send(method.clone(), uri.clone(), "test-admin".into())
                    .await
                    .status(),
                StatusCode::FORBIDDEN,
                "admin {method} {uri}"
            );
        }
        rem::drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn control_state_is_durable_audited_and_freezes() {
        use crate::remediation::tests as rem;
        use std::time::Duration;

        // A scratch database: freezing would break the other live tests.
        let (admin, pool, name) = rem::migrated_scratch_db().await;
        let mut state = test_state(pool.clone()).await;
        state.rules.replace(Rules {
            templates: rem::registry(),
            ..Default::default()
        });
        state.legacy_agent_auth = true; // the admin token pulls commands below
        let app = router(state.clone());

        let (waiting, queued) = (rem::fault(), rem::fault());
        state
            .remediations
            .insert(waiting.clone(), String::new())
            .await
            .unwrap();
        let env = rem::envelope(&queued, &rem::signer(), ravn_core::ApprovalRef::PolicyAuto);
        assert!(matches!(
            state
                .remediations
                .insert_auto_approved(
                    queued.clone(),
                    &env,
                    String::new(),
                    &rem::no_limits(),
                    &rem::no_silence()
                )
                .await,
            crate::remediation::AutoOutcome::Queued(_)
        ));
        crate::db::seed_control_state(&pool, false).await.unwrap();
        let pull = format!("/agents/{}/commands", queued.agent_id.0);
        let pulled = || async {
            let request = Request::builder()
                .uri(&pull)
                .header(AUTHORIZATION, "Bearer test-admin")
                .body(Body::empty())
                .unwrap();
            let body = app.clone().oneshot(request).await.unwrap().into_body();
            let body = body.collect().await.unwrap().to_bytes();
            serde_json::from_slice::<Vec<serde_json::Value>>(&body)
                .unwrap()
                .len()
        };

        // Flip both controls: visible here, stored, and audited.
        let on = serde_json::json!({ "auto_remediation": true, "freeze": true });
        assert_eq!(
            put(&app, "/api/control", "test-admin", on).await,
            StatusCode::OK
        );
        assert_eq!(
            call(&app, "/api/control", "test-viewer", None).await,
            StatusCode::OK
        );
        assert!(state.policy.control().freeze);
        assert_eq!(state.metrics.fleet_frozen.get(), 1);
        assert_eq!(state.metrics.kill_switch_active.get(), 0);

        // Repeating the current values writes nothing (version and audit below).
        for same in [serde_json::json!({}), serde_json::json!({ "freeze": true })] {
            assert_eq!(
                put(&app, "/api/control", "test-admin", same).await,
                StatusCode::OK
            );
        }

        // A restarted server or another replica: the database wins over the env.
        let replica = test_state(pool.clone()).await;
        crate::db::seed_control_state(&pool, false).await.unwrap();
        let stored = crate::db::load_control_state(&pool).await.unwrap();
        replica.apply_control(stored.snapshot());
        assert_eq!(replica.policy.control(), state.policy.control());
        assert_eq!(
            (stored.version, stored.updated_by.as_str()),
            (2, "token:admin-token")
        );

        let (actor, old, new): (String, serde_json::Value, serde_json::Value) =
            sqlx::query_as("SELECT actor, old, new FROM control_state_audit")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(actor, "token:admin-token");
        assert_eq!(
            (&old["auto_remediation"], &old["freeze"]),
            (&false.into(), &false.into())
        );
        assert_eq!(
            (&new["auto_remediation"], &new["freeze"]),
            (&true.into(), &true.into())
        );

        // Frozen: no approval, no delivery. Unfrozen: the held command arrives.
        let approve = format!("/api/remediations/{}/approve", waiting.id);
        assert_eq!(
            call(&app, &approve, "test-admin", Some(serde_json::json!({}))).await,
            StatusCode::LOCKED
        );
        assert_eq!(pulled().await, 0);
        let thaw = serde_json::json!({ "freeze": false });
        assert_eq!(
            put(&app, "/api/control", "test-admin", thaw).await,
            StatusCode::OK
        );
        assert!(
            state.policy.control().auto_remediation,
            "an absent field keeps its value"
        );
        assert_eq!(pulled().await, 1);

        // Transitions are for viewers, not agents; a rejected proposal stays so.
        let history = format!("/api/remediations/{}/transitions", waiting.id);
        assert_eq!(
            call(&app, &history, "test-viewer", None).await,
            StatusCode::OK
        );
        state.agent_lookup = |_, _| Box::pin(async { Ok(Some((Uuid::nil(), "h".into()))) });
        assert_eq!(
            call(&router(state.clone()), &history, "an-agent", None).await,
            StatusCode::FORBIDDEN
        );
        let gone = rem::fault();
        let gone = ravn_core::RemediationProposal {
            params: [("unit".into(), "gone.service".into())].into(),
            ..gone
        };
        state
            .remediations
            .insert(gone.clone(), String::new())
            .await
            .unwrap();
        for (verb, want) in [
            ("reject", StatusCode::OK),
            ("approve", StatusCode::CONFLICT),
        ] {
            let uri = format!("/api/remediations/{}/{verb}", gone.id);
            assert_eq!(
                call(&app, &uri, "test-admin", Some(serde_json::json!({}))).await,
                want
            );
        }

        // An approval that already read `freeze = false` holds a freeze back
        // until it commits. Stall one on its record row.
        let mut stall = pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM remediation_records WHERE proposal_id = $1 FOR UPDATE")
            .bind(waiting.id)
            .execute(&mut *stall)
            .await
            .unwrap();
        let blocked = |n: i64| {
            let pool = pool.clone();
            async move {
                for _ in 0..200 {
                    let waiting: i64 = sqlx::query_scalar(
                        "SELECT count(*) FROM pg_stat_activity
                         WHERE datname = current_database() AND wait_event_type = 'Lock'",
                    )
                    .fetch_one(&pool)
                    .await
                    .unwrap();
                    if waiting >= n {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                panic!("fewer than {n} sessions blocked on a lock");
            }
        };
        let approving = tokio::spawn({
            let (app, approve) = (app.clone(), approve.clone());
            async move { call(&app, &approve, "test-admin", Some(serde_json::json!({}))).await }
        });
        blocked(1).await;
        let freezing = tokio::spawn({
            let pool = pool.clone();
            async move {
                let patch = crate::db::ControlPatch {
                    freeze: Some(true),
                    ..Default::default()
                };
                crate::db::update_control_state(&pool, "test", patch).await
            }
        });
        blocked(2).await;
        assert!(!freezing.is_finished());
        stall.commit().await.unwrap();
        assert_eq!(approving.await.unwrap(), StatusCode::OK);
        assert!(freezing.await.unwrap().unwrap().freeze);

        rem::drop_scratch_db(admin, pool, name).await;
    }

    /// One stored event when an agent goes silent and one when it returns (#212).
    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn silent_agent_raises_one_event_and_one_recovery() {
        use crate::ingest::{sweep_silence, tests as ing};
        use crate::remediation::tests as rem;

        // A scratch database: the sweep looks at every row of `agents`.
        let (admin, pool, name) = rem::migrated_scratch_db().await;
        let mut state = test_state(pool.clone()).await;
        state.events_tx = tokio::sync::broadcast::channel(16).0;
        let mut live = state.events_tx.subscribe();
        let window = std::time::Duration::from_secs(300);

        // A and B heartbeat; K (like ravn-k8s) only ever published events.
        let (a, b, k) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        db::record_heartbeat(&pool, &ing::heartbeat(a, "web-01"))
            .await
            .unwrap();
        db::record_heartbeat(&pool, &ing::heartbeat(b, "web-02"))
            .await
            .unwrap();
        db::touch_agent(&pool, k, "cluster-1").await.unwrap();
        sqlx::query(
            "UPDATE agents SET last_seen = now() - interval '10 minutes' WHERE agent_id = ANY($1)",
        )
        .bind(vec![a, k])
        .execute(&pool)
        .await
        .unwrap();
        // (agent, host, source, severity, title, payload kind, payload recovered), oldest first.
        type Row = (Uuid, String, String, String, String, String, String);
        let rows = || async {
            sqlx::query_as::<_, Row>(
                "SELECT agent_id, host, source, severity, title, payload->>'kind', payload->>'recovered' \
                 FROM events ORDER BY occurred_at, id",
            ).fetch_all(&pool).await.unwrap()
        };
        let row = |severity: &str, title: &str, recovered: &str| -> Row {
            (
                a,
                "web-01".into(),
                "ravn_internal".into(),
                severity.into(),
                title.into(),
                "agent_silence".into(),
                recovered.into(),
            )
        };

        // 1. A replica that may not raise yet stores nothing.
        assert_eq!(sweep_silence(&state, window, false).await.unwrap(), 0);
        // 2. Two sweeps started together, then a third: one event in total.
        // (`overlapping_sweeps_raise_one_event` forces the two to overlap.)
        let (first, second) = tokio::join!(
            sweep_silence(&state, window, true),
            sweep_silence(&state, window, true)
        );
        assert_eq!(first.unwrap() + second.unwrap(), 1);
        assert_eq!(sweep_silence(&state, window, true).await.unwrap(), 0);
        // 3. It is A's: not B (reporting), not K (never sent a heartbeat).
        let silent = row("error", "agent went silent: web-01", "false");
        assert_eq!(rows().await, std::slice::from_ref(&silent));
        // 4. The event is not a sign of life from the agent.
        let aged: bool = sqlx::query_scalar(
            "SELECT last_seen < now() - interval '9 minutes' FROM agents WHERE agent_id = $1",
        )
        .bind(a)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(aged);
        // 5. A heartbeat brings one recovery event, whatever `raise` says, and no more.
        db::record_heartbeat(&pool, &ing::heartbeat(a, "web-01"))
            .await
            .unwrap();
        assert_eq!(sweep_silence(&state, window, false).await.unwrap(), 1);
        assert_eq!(sweep_silence(&state, window, true).await.unwrap(), 0);
        let back = row("notice", "agent is back: web-01", "true");
        assert_eq!(rows().await, [silent, back]);
        // 6. Both went to the live stream.
        let titles = [
            live.try_recv().unwrap().title,
            live.try_recv().unwrap().title,
        ];
        assert_eq!(
            titles,
            ["agent went silent: web-01", "agent is back: web-01"]
        );
        assert!(live.try_recv().is_err());
        // 7. Both are in the API the portal and the MCP tools read.
        let request = Request::builder()
            .uri("/api/events?limit=50")
            .header(AUTHORIZATION, "Bearer test-viewer")
            .body(Body::empty())
            .unwrap();
        let response = router(state.clone()).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let mut listed: Vec<String> = serde_json::from_slice::<Vec<serde_json::Value>>(&body)
            .unwrap()
            .iter()
            .map(|e| {
                format!(
                    "{} {}",
                    e["source"].as_str().unwrap(),
                    e["title"].as_str().unwrap()
                )
            })
            .collect();
        listed.sort();
        assert_eq!(
            listed,
            [
                "ravn_internal agent is back: web-01",
                "ravn_internal agent went silent: web-01"
            ]
        );
        // 8. Nothing was proposed for either event.
        let proposed: i64 = sqlx::query_scalar("SELECT count(*) FROM remediation_records")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(proposed, 0);

        rem::drop_scratch_db(admin, pool, name).await;
    }

    /// A notifier with one sink and one route that matches everything (#231);
    /// the test reads what it queued from the returned `Delivery`.
    fn test_notifier(state: &mut AppState) -> crate::notify::Delivery {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify.toml");
        std::fs::write(
            &path,
            "[[sink]]\nname = \"s\"\nkind = \"webhook\"\nurl = \"https://h.invalid/x\"\n\
             [[route]]\nsink = \"s\"\n",
        )
        .unwrap();
        let (notifier, delivery) =
            crate::notify::channel(crate::notify::load_file(&path).unwrap(), None);
        state.notifier = Some(std::sync::Arc::new(notifier));
        delivery
    }

    /// Waits until every spawned Prepare task has finished.
    async fn prepare_done(state: &AppState) {
        let all = crate::state::PREPARE_CONCURRENCY as u32;
        drop(
            tokio::time::timeout(
                std::time::Duration::from_secs(60),
                state.prepare_slots.acquire_many(all),
            )
            .await
            .unwrap()
            .unwrap(),
        );
    }

    /// One `event` notification per stored event: none for a replay or a late
    /// explanation; one for a raised silence (#231).
    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn notifies_new_events_once() {
        use crate::ingest::{persist_message, sweep_silence, tests as ing};
        use crate::notify::Kind;
        use crate::remediation::tests as rem;

        let (admin, pool, name) = rem::migrated_scratch_db().await;
        let mut state = test_state(pool.clone()).await;
        let mut delivery = test_notifier(&mut state);

        let mut message = ing::message(Uuid::now_v7(), "web-01");
        assert!(persist_message(&state, &message).await);
        assert!(persist_message(&state, &message).await);
        message.explanation = Some(ravn_core::Explanation {
            text: "late".into(),
            suggested_check: None,
            model: "test".into(),
            generated_at: chrono::Utc::now(),
        });
        assert!(persist_message(&state, &message).await);
        prepare_done(&state).await;
        let (_, n) = delivery.rx.try_recv().expect("one notification");
        assert_eq!(n.kind, Kind::Event);
        assert!(delivery.rx.try_recv().is_err(), "a replay must not notify");

        let silent = Uuid::now_v7();
        db::record_heartbeat(&pool, &ing::heartbeat(silent, "web-02"))
            .await
            .unwrap();
        sqlx::query(
            "UPDATE agents SET last_seen = now() - interval '10 minutes' WHERE agent_id = $1",
        )
        .bind(silent)
        .execute(&pool)
        .await
        .unwrap();
        let window = std::time::Duration::from_secs(300);
        assert_eq!(sweep_silence(&state, window, true).await.unwrap(), 1);
        let (_, n) = delivery.rx.try_recv().expect("the silence notifies");
        assert_eq!(n.kind, Kind::Event);
        assert!(delivery.rx.try_recv().is_err());

        rem::drop_scratch_db(admin, pool, name).await;
    }

    /// One `event` notification per incident, carrying its id; an untracked
    /// event notifies as before; a recovery that resolves sends none (#252).
    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn notifies_once_per_incident() {
        use crate::ingest::{persist_message, sweep_silence, tests as ing};
        use crate::notify::Kind;
        use crate::remediation::tests as rem;

        let (admin, pool, name) = rem::migrated_scratch_db().await;
        let mut state = test_state(pool.clone()).await;
        let mut delivery = test_notifier(&mut state);
        let agent = Uuid::now_v7();

        let message = ing::message(agent, "web-01");
        for _ in 0..3 {
            let mut m = message.clone();
            m.event.id = Uuid::now_v7();
            assert!(persist_message(&state, &m).await);
        }
        prepare_done(&state).await;
        let mut events = Vec::new();
        while let Ok((_, n)) = delivery.rx.try_recv() {
            if n.kind == Kind::Event {
                events.push(n);
            }
        }
        assert_eq!(events.len(), 1, "a burst of one fault notifies once");
        let incident: Uuid = sqlx::query_scalar("SELECT id FROM incidents")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(events[0].incident_id, Some(incident));

        let mut info = ing::message(agent, "web-01");
        info.event.severity = ravn_core::Severity::Info;
        if let ravn_core::Payload::FailedUnit(p) = &mut info.event.payload {
            p.unit = "other.service".into();
        }
        assert!(persist_message(&state, &info).await);
        prepare_done(&state).await;
        let (_, n) = delivery.rx.try_recv().expect("an untracked event notifies");
        assert_eq!((n.kind, n.incident_id), (Kind::Event, None));
        assert!(delivery.rx.try_recv().is_err());

        let silent = Uuid::now_v7();
        db::record_heartbeat(&pool, &ing::heartbeat(silent, "web-02"))
            .await
            .unwrap();
        sqlx::query(
            "UPDATE agents SET last_seen = now() - interval '10 minutes' WHERE agent_id = $1",
        )
        .bind(silent)
        .execute(&pool)
        .await
        .unwrap();
        let window = std::time::Duration::from_secs(300);
        assert_eq!(sweep_silence(&state, window, true).await.unwrap(), 1);
        let (_, n) = delivery.rx.try_recv().expect("the silence notifies");
        assert!(n.incident_id.is_some());
        db::record_heartbeat(&pool, &ing::heartbeat(silent, "web-02"))
            .await
            .unwrap();
        assert_eq!(sweep_silence(&state, window, true).await.unwrap(), 1);
        assert!(
            delivery.rx.try_recv().is_err(),
            "the recovery resolves, silently"
        );
        let (status, by): (String, Option<String>) =
            sqlx::query_as("SELECT status, resolved_by FROM incidents WHERE host = 'web-02'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!((status.as_str(), by.as_deref()), ("resolved", Some("auto")));

        rem::drop_scratch_db(admin, pool, name).await;
    }

    /// Viewers read incidents, admins acknowledge and resolve them; wrong
    /// states are 409, unknown ids 404 (#252).
    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn incidents_api() {
        use crate::ingest::{persist_message, tests as ing};
        use crate::remediation::tests as rem;

        let (admin, pool, name) = rem::migrated_scratch_db().await;
        let state = test_state(pool.clone()).await;
        state.rules.replace(Rules {
            templates: rem::registry(),
            ..Default::default()
        });
        let app = router(state.clone());
        let message = ing::message(Uuid::now_v7(), "web-01");
        assert!(persist_message(&state, &message).await);
        prepare_done(&state).await;
        let get = |uri: String| {
            let app = app.clone();
            async move {
                let request = Request::get(&uri)
                    .header(AUTHORIZATION, "Bearer test-viewer")
                    .body(Body::empty())
                    .unwrap();
                let response = app.oneshot(request).await.unwrap();
                let status = response.status();
                let body = response.into_body().collect().await.unwrap().to_bytes();
                (status, serde_json::from_slice(&body).unwrap_or_default())
            }
        };

        let (status, list): (_, serde_json::Value) =
            get("/api/incidents?status=active".into()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(list.as_array().unwrap().len(), 1, "{list}");
        let id = list[0]["id"].as_str().unwrap().to_string();
        let (status, detail) = get(format!("/api/incidents/{id}")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(detail["incident"]["status"], "open");
        assert_eq!(detail["events"][0]["id"], message.event.id.to_string());
        assert_eq!(
            detail["remediations"].as_array().unwrap().len(),
            1,
            "{detail}"
        );
        assert_eq!(detail["remediations"][0]["decision_state"], "pending");

        let ack = format!("/api/incidents/{id}/acknowledge");
        let resolve = format!("/api/incidents/{id}/resolve");
        let empty = || Some(serde_json::json!({}));
        assert_eq!(
            call(&app, &ack, "test-viewer", empty()).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(&app, &resolve, "test-viewer", empty()).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(&app, &ack, "test-admin", empty()).await,
            StatusCode::OK
        );
        assert_eq!(
            call(&app, &ack, "test-admin", empty()).await,
            StatusCode::CONFLICT
        );
        assert_eq!(
            call(&app, &resolve, "test-admin", empty()).await,
            StatusCode::OK
        );
        assert_eq!(
            call(&app, &resolve, "test-admin", empty()).await,
            StatusCode::CONFLICT
        );
        let (_, detail) = get(format!("/api/incidents/{id}")).await;
        assert_eq!(detail["incident"]["acknowledged_by"], "token:admin-token");
        assert_eq!(detail["incident"]["resolved_by"], "token:admin-token");

        assert_eq!(
            get("/api/incidents?status=bogus".into()).await.0,
            StatusCode::BAD_REQUEST
        );
        let (status, all) = get("/api/incidents?status=resolved".into()).await;
        assert_eq!((status, all.as_array().unwrap().len()), (StatusCode::OK, 1));
        let ghost = Uuid::now_v7();
        assert_eq!(
            get(format!("/api/incidents/{ghost}")).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            call(
                &app,
                &format!("/api/incidents/{ghost}/resolve"),
                "test-admin",
                empty()
            )
            .await,
            StatusCode::NOT_FOUND
        );

        rem::drop_scratch_db(admin, pool, name).await;
    }

    /// Admins write silences, viewers only read them; bad bodies get 400 and
    /// every write is audited (#233).
    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn silences_api_is_admin_only_validated_and_audited() {
        use crate::remediation::tests as rem;

        let (admin, pool, name) = rem::migrated_scratch_db().await;
        let app = router(test_state(pool.clone()).await);
        let send = |method: &str, uri: String, token: &str, body: Option<serde_json::Value>| {
            let request = Request::builder()
                .method(method)
                .uri(uri)
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
                .unwrap();
            let app = app.clone();
            async move {
                let response = app.oneshot(request).await.unwrap();
                let status = response.status();
                let body = response.into_body().collect().await.unwrap().to_bytes();
                (
                    status,
                    serde_json::from_slice::<serde_json::Value>(&body).ok(),
                )
            }
        };
        let ends_at = (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
        let body = |reason: &str| serde_json::json!({"matchers": {"host": "web-*"}, "ends_at": ends_at, "reason": reason});
        let list = "/api/silences".to_string();
        let one = |id: &str| format!("/api/silences/{id}");
        let random = Uuid::now_v7().to_string();

        for (method, uri) in [
            ("POST", list.clone()),
            ("PUT", one(&random)),
            ("DELETE", one(&random)),
        ] {
            let (status, _) = send(method, uri, "test-viewer", Some(body("x"))).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "viewer {method}");
        }
        assert_eq!(
            send("GET", list.clone(), "test-viewer", None).await.0,
            StatusCode::OK
        );

        let empty = serde_json::json!({"matchers": {}, "ends_at": ends_at, "reason": "r"});
        assert_eq!(
            send("POST", list.clone(), "test-admin", Some(empty))
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
        let typo =
            serde_json::json!({"matchers": {"hots": "h"}, "ends_at": ends_at, "reason": "r"});
        let status = send("POST", list.clone(), "test-admin", Some(typo)).await.0;
        assert!(
            [StatusCode::BAD_REQUEST, StatusCode::UNPROCESSABLE_ENTITY].contains(&status),
            "{status}"
        );

        let (status, made) = send("POST", list.clone(), "test-admin", Some(body("patching"))).await;
        assert_eq!(status, StatusCode::CREATED);
        let made = made.unwrap();
        let id = made["id"].as_str().unwrap().to_string();
        assert_eq!(made["created_by"], "token:admin-token");
        let (status, changed) = send("PUT", one(&id), "test-admin", Some(body("longer"))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(changed.unwrap()["reason"], "longer");
        let (_, listed) = send("GET", list.clone(), "test-viewer", None).await;
        assert_eq!(listed.unwrap().as_array().unwrap().len(), 1);
        assert_eq!(
            send("DELETE", one(&id), "test-admin", None).await.0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            send("PUT", one(&random), "test-admin", Some(body("x")))
                .await
                .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            send("DELETE", one(&id), "test-admin", None).await.0,
            StatusCode::NOT_FOUND
        );
        let (_, listed) = send("GET", list.clone(), "test-viewer", None).await;
        assert!(listed.unwrap().as_array().unwrap().is_empty());

        let actors: Vec<String> = sqlx::query_scalar("SELECT actor FROM silence_audit ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(actors, ["token:admin-token"; 3]);
        rem::drop_scratch_db(admin, pool, name).await;
    }

    /// A silenced event is stored, marked and quiet; an unmatched one, or one
    /// outside a silence's window, still notifies (#233).
    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn silenced_event_is_stored_marked_and_quiet() {
        use crate::ingest::{persist_message, tests as ing};
        use crate::notify::Kind;
        use crate::remediation::tests as rem;

        let (admin, pool, name) = rem::migrated_scratch_db().await;
        let mut state = test_state(pool.clone()).await;
        let mut delivery = test_notifier(&mut state);
        let mut live = state.events_tx.subscribe();
        let spec = crate::silence::SilenceSpec {
            kind: crate::silence::Kind::Maintenance,
            matchers: serde_json::from_value(serde_json::json!({"host": "web-0*"})).unwrap(),
            starts_at: None,
            ends_at: chrono::Utc::now() + chrono::Duration::hours(1),
            reason: "reboot".into(),
        };
        let silence = db::create_silence(&pool, "test-admin", &spec)
            .await
            .unwrap();
        // Scheduled and ended silences on the other host match nothing now.
        sqlx::query(
            "INSERT INTO silences (id, kind, matchers, starts_at, ends_at, reason, created_by) VALUES \
             (gen_random_uuid(), 'silence', '{\"host\":\"db-01\"}', now() + interval '1 hour', now() + interval '2 hours', 'later', 't'), \
             (gen_random_uuid(), 'silence', '{\"host\":\"db-01\"}', now() - interval '2 hours', now() - interval '1 hour', 'over', 't')",
        )
        .execute(&pool)
        .await
        .unwrap();

        let quiet = ing::message(Uuid::now_v7(), "web-01");
        assert!(persist_message(&state, &quiet).await);
        let stored = db::get_event(&pool, quiet.event.id).await.unwrap().unwrap();
        assert_eq!(stored.silenced_by, Some(silence.id));
        assert_eq!(live.try_recv().unwrap().silenced_by, Some(silence.id));
        assert!(
            delivery.rx.try_recv().is_err(),
            "a silenced event must not notify"
        );
        assert_eq!(
            state
                .metrics
                .notifications
                .with_label_values(&["silenced"])
                .get(),
            1
        );

        let loud = ing::message(Uuid::now_v7(), "db-01");
        assert!(persist_message(&state, &loud).await);
        let stored = db::get_event(&pool, loud.event.id).await.unwrap().unwrap();
        assert_eq!(stored.silenced_by, None);
        let (_, n) = delivery.rx.try_recv().expect("an unmatched event notifies");
        assert_eq!(n.kind, Kind::Event);
        assert!(delivery.rx.try_recv().is_err());

        rem::drop_scratch_db(admin, pool, name).await;
    }

    /// A message on `host` at `when` with this payload and severity (#253).
    fn change_msg(
        host: &str,
        payload: ravn_core::Payload,
        severity: ravn_core::Severity,
        when: chrono::DateTime<chrono::Utc>,
    ) -> ravn_core::Message {
        let mut m = crate::ingest::tests::message(Uuid::now_v7(), host);
        m.event.title = format!("{host} at {when}");
        (m.event.payload, m.event.severity) = (payload, severity);
        (m.event.occurred_at, m.event.observed_at) = (when, when);
        m
    }

    /// A remediation record and its command for `host`, dispatched at `at` (#253).
    async fn dispatched(
        pool: &sqlx::PgPool,
        host: &str,
        template: &str,
        namespace: Option<&str>,
        at: chrono::DateTime<chrono::Utc>,
    ) {
        let params = match namespace {
            Some(ns) => serde_json::json!({"params": {"namespace": ns}}),
            None => serde_json::json!({"params": {}}),
        };
        sqlx::query(
            "WITH r AS (INSERT INTO remediation_records (proposal_id, proposal_created_at, \
               agent_id, host, template_id, risk_tier, event_id, proposal, command_id) \
               VALUES ($1, $2, $1, $3, $4, 'low', $1, $5, $6)) \
             INSERT INTO remediation_commands (command_id, proposal_id, proposal_created_at, \
               agent_id, envelope, expires_at, created_at) \
             VALUES ($6, $1, $2, $1, '{}', $2 + interval '1 hour', $2)",
        )
        .bind(Uuid::now_v7())
        .bind(at)
        .bind(host)
        .bind(template)
        .bind(params)
        .bind(Uuid::now_v7())
        .execute(pool)
        .await
        .unwrap();
    }

    fn kinds(changes: &[ravn_core::RecentChange]) -> Vec<&str> {
        changes.iter().map(|c| c.kind.as_str()).collect()
    }

    /// The last live copy of event `id`, if any was broadcast.
    fn last_broadcast(
        live: &mut tokio::sync::broadcast::Receiver<db::StoredEvent>,
        id: Uuid,
    ) -> Option<db::StoredEvent> {
        let mut found = None;
        while let Ok(e) = live.try_recv() {
            if e.id == id {
                found = Some(e);
            }
        }
        found
    }

    /// A fault is stored with the changes of the hour before it on its host,
    /// newest first, at most 10; other hours, hosts and namespaces are not (#253).
    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn fault_gets_recent_changes() {
        use crate::ingest::persist_message;
        use crate::remediation::tests as rem;
        use chrono::{Duration, Utc};
        use ravn_core::{KubeWorkloadPayload, Payload, Severity};

        let (admin, pool, name) = rem::migrated_scratch_db().await;
        db::maintain_event_partitions(&pool, 30, Utc::now())
            .await
            .unwrap();
        let mut state = test_state(pool.clone()).await;
        state.events_tx = tokio::sync::broadcast::channel(64).0;
        let mut live = state.events_tx.subscribe();
        let stored = |m: &ravn_core::Message| {
            let (pool, id, at) = (pool.clone(), m.event.id, m.event.occurred_at);
            async move { db::recent_changes_of(&pool, id, at).await.unwrap() }
        };
        let fault = |host: &str, at| change_msg(host, ing_fault(), Severity::Error, at);
        let drift = |host: &str, at| {
            change_msg(
                host,
                Payload::ConfigDrift(Default::default()),
                Severity::Notice,
                at,
            )
        };
        let update = |at| {
            change_msg(
                "web-01",
                Payload::Update(Default::default()),
                Severity::Notice,
                at,
            )
        };

        // A fault with no change stores an empty list.
        let lonely = fault("db-09", Utc::now());
        assert!(persist_message(&state, &lonely).await);
        assert_eq!(stored(&lonely).await, Some(vec![]));

        db::seed_control_state(&pool, false).await.unwrap();
        let patch = db::ControlPatch {
            auto_remediation: Some(true),
            ..Default::default()
        };
        db::update_control_state(&pool, "test-admin", patch)
            .await
            .unwrap();
        // One second ahead, so the audit row is strictly before T.
        let t = chrono::DateTime::from_timestamp_micros(
            (Utc::now() + Duration::seconds(1)).timestamp_micros(),
        )
        .unwrap();
        let near = drift("web-01", t - Duration::minutes(5));
        for m in [
            near.clone(),
            update(t - Duration::minutes(30)),
            update(t - Duration::minutes(61)),
            drift("web-02", t - Duration::minutes(5)),
        ] {
            assert!(persist_message(&state, &m).await);
        }
        dispatched(
            &pool,
            "web-01",
            "restart-unit",
            None,
            t - Duration::minutes(20),
        )
        .await;
        dispatched(
            &pool,
            "web-02",
            "restart-unit",
            None,
            t - Duration::minutes(20),
        )
        .await;

        let hit = fault("web-01", t);
        assert!(persist_message(&state, &hit).await);
        let changes = stored(&hit).await.unwrap();
        assert_eq!(
            kinds(&changes),
            ["control", "config_drift", "remediation", "update"]
        );
        assert_eq!(
            changes[0].summary,
            "controls changed: auto-remediation off → on"
        );
        assert_eq!(changes[1].event_id, Some(near.event.id));
        assert_eq!(
            changes[2].summary,
            "remediation restart-unit dispatched (pending)"
        );
        let live_copy = last_broadcast(&mut live, hit.event.id).unwrap();
        assert_eq!(live_copy.recent_changes, Some(serde_json::json!(changes)));
        let app = router(state.clone());
        let resp = app
            .oneshot(
                Request::get(format!("/api/events/{}", hit.event.id))
                    .header(AUTHORIZATION, "Bearer test-viewer")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["recent_changes"], serde_json::json!(changes));

        // A non-fault and a change itself store none.
        let info = change_msg("web-01", ing_fault(), Severity::Info, t);
        assert!(persist_message(&state, &info).await);
        assert_eq!(stored(&info).await, None);
        assert_eq!(stored(&near).await, None);

        // The alert path is wired too.
        let firing = webhook_alert(serde_json::json!({
            "labels": {"alertname": "DiskFull", "host": "web-01"},
            "startsAt": t.to_rfc3339(), "fingerprint": "fp-253"
        }));
        crate::alert::ingest_alerts(&state, "alertmanager", vec![firing])
            .await
            .unwrap();
        let (id, at): (Uuid, chrono::DateTime<Utc>) =
            sqlx::query_as("SELECT id, occurred_at FROM events WHERE source = 'alert'")
                .fetch_one(&pool)
                .await
                .unwrap();
        let alert_changes = db::recent_changes_of(&pool, id, at).await.unwrap().unwrap();
        assert_eq!(kinds(&alert_changes), kinds(&changes));

        // At most 10, newest first.
        for i in 0..12 {
            let m = drift("web-03", t - Duration::minutes(2) + Duration::seconds(i));
            assert!(persist_message(&state, &m).await);
        }
        let busy = fault("web-03", t);
        assert!(persist_message(&state, &busy).await);
        let many = stored(&busy).await.unwrap();
        assert_eq!(many.len(), 10);
        assert!(many.windows(2).all(|w| w[0].at >= w[1].at));

        // A namespaced workload fault: its namespace or none, not another.
        dispatched(
            &pool,
            "web-01",
            "shop-fix",
            Some("shop"),
            t - Duration::minutes(15),
        )
        .await;
        dispatched(
            &pool,
            "web-01",
            "other-fix",
            Some("other"),
            t - Duration::minutes(15),
        )
        .await;
        let pod = change_msg(
            "web-01",
            Payload::KubeWorkload(KubeWorkloadPayload {
                namespace: "shop".into(),
                name: "api-0".into(),
                reason: "CrashLoopBackOff".into(),
                ..Default::default()
            }),
            Severity::Error,
            t,
        );
        assert!(persist_message(&state, &pod).await);
        let summaries: Vec<String> = stored(&pod)
            .await
            .unwrap()
            .into_iter()
            .map(|c| c.summary)
            .collect();
        let has = |s: &str| summaries.iter().any(|x| x.contains(s));
        assert!(
            has("shop-fix") && has("restart-unit") && !has("other-fix"),
            "{summaries:?}"
        );

        rem::drop_scratch_db(admin, pool, name).await;
    }

    fn ing_fault() -> ravn_core::Payload {
        crate::ingest::tests::message(Uuid::nil(), "x")
            .event
            .payload
    }

    /// A slow or failing change lookup never blocks or fails ingestion: the
    /// event is stored and broadcast without changes (#253).
    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn triage_failure_stores_event() {
        use crate::ingest::{persist_message, tests as ing};
        use crate::remediation::tests as rem;
        use std::time::{Duration, Instant};

        let (admin, pool, name) = rem::migrated_scratch_db().await;
        let mut state = test_state(pool.clone()).await;
        state.events_tx = tokio::sync::broadcast::channel(16).0;
        let mut live = state.events_tx.subscribe();
        let check = |m: ravn_core::Message, live: &mut tokio::sync::broadcast::Receiver<_>| {
            let copy = last_broadcast(live, m.event.id).expect("broadcast");
            assert_eq!(copy.recent_changes, None);
            let pool = pool.clone();
            async move {
                let row: Option<Option<serde_json::Value>> =
                    sqlx::query_scalar("SELECT recent_changes FROM events WHERE id = $1")
                        .bind(m.event.id)
                        .fetch_optional(&pool)
                        .await
                        .unwrap();
                assert_eq!(row, Some(None), "stored, without changes");
            }
        };

        // Slow: the control read waits on a lock until Postgres cuts it. More
        // faults than the pool has connections: none may be left held.
        let mut lock = pool.begin().await.unwrap();
        sqlx::query("LOCK TABLE control_state_audit IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *lock)
            .await
            .unwrap();
        for _ in 0..12 {
            let m = ing::message(Uuid::now_v7(), "web-01");
            let start = Instant::now();
            assert!(persist_message(&state, &m).await);
            let took = start.elapsed();
            assert!(took < Duration::from_millis(2500), "{took:?}");
            check(m, &mut live).await;
        }
        lock.rollback().await.unwrap();

        // Failing: the read errors at once.
        sqlx::query("ALTER TABLE control_state_audit RENAME TO csa_gone")
            .execute(&pool)
            .await
            .unwrap();
        let failing = ing::message(Uuid::now_v7(), "web-01");
        let start = Instant::now();
        assert!(persist_message(&state, &failing).await);
        assert!(start.elapsed() < Duration::from_secs(2));
        check(failing, &mut live).await;

        rem::drop_scratch_db(admin, pool, name).await;
    }

    /// An approval-gated and an auto-executed remediation each notify once (#231).
    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn notifies_remediations() {
        use crate::ingest::tests as ing;
        use crate::notify::Kind;
        use crate::remediation::tests as rem;
        use std::sync::Arc;

        let (admin, pool, name) = rem::migrated_scratch_db().await;
        let mut state = test_state(pool.clone()).await;
        state.rules.replace(Rules {
            templates: rem::registry(),
            ..Default::default()
        });
        let mut delivery = test_notifier(&mut state);

        // The default policy: approve.
        crate::remediation::prepare(&state, &ing::message(Uuid::now_v7(), "web-01")).await;
        prepare_done(&state).await;
        let (_, n) = delivery.rx.try_recv().expect("a proposal notifies");
        assert_eq!(n.kind, Kind::Proposal);
        assert!(n.title.starts_with("approval needed: "), "{}", n.title);
        assert!(delivery.rx.try_recv().is_err());

        // An `auto` rule for `safe` with auto on.
        let policy = toml::from_str("[[rule]]\ntier = \"safe\"\ndecision = \"auto\"").unwrap();
        state.rules.replace(Rules {
            templates: rem::registry(),
            policy,
        });
        state.policy = Arc::new(crate::policy::PolicyEngine::new(true, rem::no_limits()));
        crate::remediation::prepare(&state, &ing::message(Uuid::now_v7(), "web-02")).await;
        prepare_done(&state).await;
        let (_, n) = delivery.rx.try_recv().expect("an auto-execution notifies");
        assert_eq!(n.kind, Kind::Auto);
        assert!(n.title.starts_with("auto-executed: "), "{}", n.title);
        assert!(delivery.rx.try_recv().is_err());

        rem::drop_scratch_db(admin, pool, name).await;
    }

    /// A proposal's rationale names the fault's recent changes (#253).
    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn rationale_names_recent_changes() {
        use crate::ingest::persist_message;
        use crate::remediation::tests as rem;

        let (admin, pool, name) = rem::migrated_scratch_db().await;
        let state = test_state(pool.clone()).await;
        state.rules.replace(Rules {
            templates: rem::registry(),
            ..Default::default()
        });
        let now = chrono::Utc::now();
        let drift = change_msg(
            "web-01",
            ravn_core::Payload::ConfigDrift(Default::default()),
            ravn_core::Severity::Notice,
            now - chrono::Duration::minutes(5),
        );
        assert!(persist_message(&state, &drift).await);
        let fault = crate::ingest::tests::message(Uuid::now_v7(), "web-01");
        assert!(persist_message(&state, &fault).await);
        prepare_done(&state).await;
        let rationale: String = sqlx::query_scalar(
            "SELECT proposal->>'rationale' FROM remediation_records WHERE event_id = $1",
        )
        .bind(fault.event.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            rationale
                .contains("Recent changes before this fault: 1; latest: config_drift web-01 at"),
            "{rationale}"
        );
        rem::drop_scratch_db(admin, pool, name).await;
    }

    /// A matching silence holds an `auto` decision as a pending proposal with
    /// no command and no notification (#233).
    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn silence_holds_auto_and_quiets_notifications() {
        use crate::ingest::tests as ing;
        use crate::notify::Kind;
        use crate::remediation::tests as rem;
        use std::sync::Arc;

        let (admin, pool, name) = rem::migrated_scratch_db().await;
        let mut state = test_state(pool.clone()).await;
        let mut delivery = test_notifier(&mut state);
        let policy = toml::from_str("[[rule]]\ntier = \"safe\"\ndecision = \"auto\"").unwrap();
        state.rules.replace(Rules {
            templates: rem::registry(),
            policy,
        });
        state.policy = Arc::new(crate::policy::PolicyEngine::new(true, rem::no_limits()));
        let spec = crate::silence::SilenceSpec {
            kind: crate::silence::Kind::Silence,
            matchers: serde_json::from_value(serde_json::json!({"host": "web-01"})).unwrap(),
            starts_at: None,
            ends_at: chrono::Utc::now() + chrono::Duration::hours(1),
            reason: "patching".into(),
        };
        let silence = db::create_silence(&pool, "test-admin", &spec)
            .await
            .unwrap();
        let count = |sql: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, i64>(sql)
                    .fetch_one(&pool)
                    .await
                    .unwrap()
            }
        };
        let silenced = || {
            state
                .metrics
                .notifications
                .with_label_values(&["silenced"])
                .get()
        };

        crate::remediation::prepare(&state, &ing::message(Uuid::now_v7(), "web-01")).await;
        prepare_done(&state).await;
        assert_eq!(count("SELECT count(*) FROM remediation_commands").await, 0);
        let pending = state.remediations.list(10, None, true).await.unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].proposal.policy_decision.as_deref(), Some("auto"));
        let rationale = &pending[0].proposal.rationale;
        assert!(
            rationale.ends_with(&format!("auto-execution held by silence {}", silence.id)),
            "{rationale}"
        );
        assert!(
            delivery.rx.try_recv().is_err(),
            "a silenced proposal must not notify"
        );
        assert_eq!(silenced(), 1);

        // Without a matching silence the same fault is queued and notifies.
        crate::remediation::prepare(&state, &ing::message(Uuid::now_v7(), "web-02")).await;
        prepare_done(&state).await;
        assert_eq!(count("SELECT count(*) FROM remediation_commands").await, 1);
        let (_, n) = delivery.rx.try_recv().expect("an auto-execution notifies");
        assert_eq!(n.kind, Kind::Auto);

        rem::drop_scratch_db(admin, pool, name).await;
    }

    /// A label-scoped `auto` rule auto-runs on a labelled agent only (#230).
    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn label_scoped_rule_follows_agent_labels() {
        use crate::ingest::tests as ing;
        use crate::remediation::tests as rem;
        use std::sync::Arc;

        let (admin, pool, name) = rem::migrated_scratch_db().await;
        let mut state = test_state(pool.clone()).await;
        let policy = toml::from_str(
            "[[rule]]\nlabels = { role = \"web\" }\ntier = \"safe\"\ndecision = \"auto\"",
        )
        .unwrap();
        state.rules.replace(Rules {
            templates: rem::registry(),
            policy,
        });
        state.policy = Arc::new(crate::policy::PolicyEngine::new(true, rem::no_limits()));
        let (web, bare) = (Uuid::now_v7(), Uuid::now_v7());
        for (id, host) in [(web, "web-01"), (bare, "web-02")] {
            db::record_heartbeat(&pool, &ing::heartbeat(id, host))
                .await
                .unwrap();
        }
        sqlx::query("INSERT INTO agent_labels (agent_id, key, value) VALUES ($1, 'role', 'web')")
            .bind(web)
            .execute(&pool)
            .await
            .unwrap();

        for (id, host) in [(web, "web-01"), (bare, "web-02")] {
            crate::remediation::prepare(&state, &ing::message(id, host)).await;
            prepare_done(&state).await;
        }
        let commands = |id: Uuid| {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM remediation_commands WHERE agent_id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
        };
        assert_eq!(commands(web).await.unwrap(), 1);
        assert_eq!(commands(bare).await.unwrap(), 0);
        let state_of_bare: String = sqlx::query_scalar(
            "SELECT decision_state FROM remediation_records WHERE agent_id = $1",
        )
        .bind(bare)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(state_of_bare, "pending");

        rem::drop_scratch_db(admin, pool, name).await;
    }

    /// Server-side filters and keyset pages of `GET /api/events` (#236).
    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn event_search_filters_and_pages() {
        use crate::remediation::tests as rem;
        use chrono::SecondsFormat;

        let (admin, pool, name) = rem::migrated_scratch_db().await;
        let now = Utc::now();
        db::maintain_event_partitions(&pool, 30, now).await.unwrap();
        // Tomorrow's midnight UTC: both days around it are daily partitions.
        let midnight = (now.date_naive() + chrono::Days::new(1))
            .and_hms_opt(0, 0, 0)
            .unwrap()
            .and_utc();
        // (seconds from midnight, host, severity, source, title); two pairs share a time.
        let seeds = [
            (-40, "web-01", "info", "journald", "Disk OK"),
            (
                -30,
                "web-02",
                "error",
                "failed_unit",
                "nginx.service FAILED",
            ),
            (-20, "web-01", "critical", "journald", "Kernel Panic"),
            (-10, "web-02", "warning", "auth", "ssh login"),
            (-10, "web-01", "error", "journald", "OOM killer"),
            (0, "web-02", "info", "journald", "backup done"),
            (10, "web-01", "error", "failed_unit", "Backup failed"),
            (20, "web-02", "critical", "auth", "root login"),
            (30, "web-01", "notice", "journald", "update"),
            (30, "web-02", "error", "journald", "disk full"),
        ];
        type Seeded = (
            DateTime<Utc>,
            Uuid,
            &'static str,
            &'static str,
            &'static str,
            &'static str,
        );
        // (occurred_at, id, host, severity, source, title)
        let mut events: Vec<Seeded> = Vec::new();
        for (secs, host, severity, source, title) in seeds {
            // Sub-second part: the cursor must round-trip at microsecond precision.
            let at = midnight
                + chrono::Duration::seconds(secs)
                + chrono::Duration::microseconds(123_456);
            let id = Uuid::now_v7();
            sqlx::query(
                "INSERT INTO events (id, occurred_at, observed_at, agent_id, host, severity, source, title, payload) \
                 VALUES ($1, $2, $2, gen_random_uuid(), $3, $4, $5, $6, '{}')",
            )
            .bind(id)
            .bind(at)
            .bind(host)
            .bind(severity)
            .bind(source)
            .bind(title)
            .execute(&pool)
            .await
            .unwrap();
            events.push((at, id, host, severity, source, title));
        }
        events.sort_by_key(|e| std::cmp::Reverse((e.0, e.1)));
        let expect = |keep: &dyn Fn(&Seeded) -> bool| {
            events
                .iter()
                .filter(|e| keep(e))
                .map(|e| e.1.to_string())
                .collect::<Vec<_>>()
        };
        let app = router(test_state(pool.clone()).await);
        let get_on = |app: Router, query: String| async move {
            let request = Request::builder()
                .uri(format!("/api/events?{query}"))
                .header(AUTHORIZATION, "Bearer test-viewer")
                .body(Body::empty())
                .unwrap();
            let response = app.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{query}");
            let body = response.into_body().collect().await.unwrap().to_bytes();
            serde_json::from_slice::<Vec<serde_json::Value>>(&body).unwrap()
        };
        let get = |query: String| get_on(app.clone(), query);
        let ids = |page: &[serde_json::Value]| {
            page.iter()
                .map(|e| e["id"].as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        };
        let time = |secs: i64| {
            (midnight + chrono::Duration::seconds(secs))
                .to_rfc3339_opts(SecondsFormat::Micros, true)
        };
        let lower = |s: &str| s.to_lowercase();

        assert_eq!(ids(&get("limit=500".into()).await), expect(&|_| true));
        assert_eq!(
            ids(&get("host=web-01".into()).await),
            expect(&|e| e.2 == "web-01")
        );
        assert_eq!(
            ids(&get("severity=error,%20critical".into()).await),
            expect(&|e| e.3 == "error" || e.3 == "critical")
        );
        assert_eq!(
            ids(&get("source=failed_unit".into()).await),
            expect(&|e| e.4 == "failed_unit")
        );
        let (since, until) = (
            midnight - chrono::Duration::seconds(20),
            midnight + chrono::Duration::seconds(20),
        );
        assert_eq!(
            ids(&get(format!("since={}&until={}", time(-20), time(20))).await),
            expect(&|e| e.0 >= since && e.0 < until)
        );
        for q in ["fAiLeD", "WEB-02"] {
            let want =
                expect(&|e| lower(e.5).contains(&lower(q)) || lower(e.2).contains(&lower(q)));
            assert!(!want.is_empty(), "{q}");
            assert_eq!(ids(&get(format!("q={q}")).await), want, "{q}");
        }
        // Empty filters count as absent.
        assert_eq!(
            ids(&get("host=&severity=&source=&q=".into()).await),
            expect(&|_| true)
        );
        let all = format!(
            "host=web-01&severity=error,critical&source=failed_unit&since={}&until={}&q=FAIL",
            time(-20),
            time(20)
        );
        let want = expect(&|e| {
            e.2 == "web-01"
                && (e.3 == "error" || e.3 == "critical")
                && e.4 == "failed_unit"
                && e.0 >= since
                && e.0 < until
                && lower(e.5).contains("fail")
        });
        assert_eq!(want.len(), 1);
        assert_eq!(ids(&get(all).await), want);

        // Pages of two: through the ties at :30 and -:10 and across midnight.
        // Again without index scans: then a Sort orders the rows, so ties only
        // come out right if `ORDER BY` itself has the `id DESC` tie-break.
        let sorted = sqlx::PgPool::connect_with(
            (*pool.connect_options())
                .clone()
                .options([("enable_indexscan", "off"), ("enable_bitmapscan", "off")]),
        )
        .await
        .unwrap();
        for app in [app.clone(), router(test_state(sorted.clone()).await)] {
            let (mut paged, mut cursor) = (Vec::new(), String::new());
            loop {
                let page = get_on(app.clone(), format!("limit=2{cursor}")).await;
                paged.extend(ids(&page));
                if page.len() < 2 {
                    break;
                }
                let last = &page[1];
                let at = last["occurred_at"].as_str().unwrap();
                assert!(at.ends_with('Z'), "{at}");
                cursor = format!("&before_at={at}&before_id={}", last["id"].as_str().unwrap());
            }
            assert_eq!(paged, expect(&|_| true));
        }
        sorted.close().await;

        rem::drop_scratch_db(admin, pool, name).await;
    }

    /// Two sweeps in flight on the same agent, as two replicas are, still raise
    /// one event (#212): the claim is one atomic statement.
    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn overlapping_sweeps_raise_one_event() {
        use crate::ingest::{sweep_silence, tests as ing};
        use crate::remediation::tests as rem;

        let (admin, pool, name) = rem::migrated_scratch_db().await;
        let state = test_state(pool.clone()).await;
        let window = std::time::Duration::from_secs(300);
        let a = Uuid::now_v7();
        db::record_heartbeat(&pool, &ing::heartbeat(a, "web-01"))
            .await
            .unwrap();
        sqlx::query("UPDATE agents SET last_seen = now() - interval '10 minutes'")
            .execute(&pool)
            .await
            .unwrap();

        // Hold A's row until both sweeps wait for it, then let them go.
        let mut hold = pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM agents WHERE agent_id = $1 FOR UPDATE")
            .bind(a)
            .execute(&mut *hold)
            .await
            .unwrap();
        let sweep = || {
            let state = state.clone();
            tokio::spawn(async move { sweep_silence(&state, window, true).await.unwrap() })
        };
        let (first, second) = (sweep(), sweep());
        let both_wait = async {
            while sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM pg_stat_activity \
                 WHERE datname = current_database() AND wait_event_type = 'Lock'",
            )
            .fetch_one(&pool)
            .await
            .unwrap()
                < 2
            {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), both_wait)
            .await
            .expect("both sweeps wait for the held row");
        hold.rollback().await.unwrap();

        assert_eq!(first.await.unwrap() + second.await.unwrap(), 1);
        let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM events")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(stored, 1);

        rem::drop_scratch_db(admin, pool, name).await;
    }

    /// A pool with no database behind it: every query fails fast.
    fn dead_pool() -> sqlx::PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(100))
            .connect_lazy("postgres://127.0.0.1:1/test")
            .unwrap()
    }

    /// A signed ServiceAccount token for `sub`.
    fn sa_token(sub: &str) -> String {
        use crate::auth::tests::{claims, sign};
        let mut claims = claims("https://kube.test", "ravn", 600);
        claims.sub = sub.into();
        sign(&claims)
    }

    fn ingest_body(agent_id: Uuid, host: &str) -> Option<serde_json::Value> {
        Some(serde_json::to_value(crate::ingest::tests::message(agent_id, host)).unwrap())
    }

    #[tokio::test]
    async fn token_review_ingest_redacts_denials_and_malformed_responses() {
        use crate::auth::{
            tests::{review_stub, Log},
            TokenReviewValidator,
        };
        use crate::config::ReviewerCredential;
        use std::sync::Arc;

        const REVIEWER: &str = "test-reviewer-secret";
        const AGENT: &str = "test-agent-secret";
        for (malformed, reason) in [
            (false, "token not authenticated"),
            (true, "parsing TokenReview response"),
        ] {
            let respond = move |headers: axum::http::HeaderMap,
                                Json(body): Json<serde_json::Value>| async move {
                let reviewer = headers[AUTHORIZATION].to_str().unwrap();
                let token = body["spec"]["token"].as_str().unwrap();
                let echo = format!("{reviewer} {token}");
                let status = if malformed {
                    serde_json::json!({"authenticated": echo})
                } else {
                    serde_json::json!({"authenticated": false, "error": echo})
                };
                Json(serde_json::json!({"status": status}))
            };
            let url = review_stub(axum::routing::post(respond)).await;
            let validator = TokenReviewValidator::new(
                &url,
                ReviewerCredential::Inline(REVIEWER.into()),
                None,
                "ravn".into(),
            )
            .unwrap();
            let error = validator.validate(AGENT).await.unwrap_err();
            let chain = format!("{error:#}");
            assert!(!chain.contains(REVIEWER) && !chain.contains(AGENT));
            assert!(chain == reason);
            let mut state = test_state(dead_pool()).await;
            state.ingest_token_review = Some(Arc::new(validator));
            let app = router(state);
            let log = Log::default();
            let sink = log.clone();
            let _guard = tracing::subscriber::set_default(
                tracing_subscriber::fmt()
                    .with_max_level(tracing::Level::DEBUG)
                    .with_writer(move || sink.clone())
                    .finish(),
            );
            tracing::callsite::rebuild_interest_cache();
            let status = call(&app, "/ingest", AGENT, ingest_body(Uuid::now_v7(), "prod")).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            let bytes = log.0.lock().unwrap();
            let output = String::from_utf8_lossy(&bytes);
            assert!(output.contains("TokenReview rejected token"));
            assert!(!output.contains(REVIEWER) && !output.contains(AGENT));
        }
    }

    #[tokio::test]
    async fn ingest_rate_limit_is_per_sender_and_after_auth() {
        let mut state = test_state(dead_pool()).await;
        state.ingest_auth = Some(std::sync::Arc::new(crate::auth::tests::auth()));
        state.ingest_rate_limiter = std::sync::Arc::new(std::sync::Mutex::new(
            crate::state::RateLimiter::new(1., 0.),
        ));
        state.token_review_limiter = std::sync::Arc::new(std::sync::Mutex::new(
            crate::state::TokenBucket::new(1., 0.),
        ));
        let allow = ["a", "b", "c"].map(|sub| (sub.to_string(), ["*".to_string()].into()));
        state.ingest_allow = std::sync::Arc::new(allow.into());
        let limited = StatusCode::TOO_MANY_REQUESTS;
        let body = ingest_body(Uuid::now_v7(), "prod");
        let [a, b, c] = ["a", "b", "c"].map(sa_token);

        let app = router(state.clone());
        assert_ne!(call(&app, "/ingest", &a, body.clone()).await, limited);
        assert_eq!(call(&app, "/ingest", &a, body.clone()).await, limited);
        assert_ne!(
            call(&app, "/ingest", &b, body.clone()).await,
            limited,
            "sub B has its own bucket"
        );
        let unlisted = sa_token("d");
        for _ in 0..2 {
            let got = call(&app, "/ingest", &unlisted, body.clone()).await;
            assert_eq!(got, StatusCode::FORBIDDEN, "an unlisted sub gets no bucket");
        }

        state.ingest_token_review = Some(std::sync::Arc::new(
            crate::auth::TokenReviewValidator::new(
                "http://127.0.0.1:1",
                crate::config::ReviewerCredential::Inline("reviewer".into()),
                None,
                "ravn".into(),
            )
            .unwrap(),
        ));
        let app = router(state);
        assert_eq!(
            call(&app, "/ingest", "garbage", body.clone()).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(&app, "/ingest", "garbage", body.clone()).await,
            limited
        );
        assert_ne!(
            call(&app, "/ingest", &c, body).await,
            limited,
            "JWKS tokens bypass TokenReview"
        );
    }

    /// Ingest auth on, `sa-prod` bound to host `prod`, `sa-any` to any host.
    async fn ingest_state(pool: sqlx::PgPool) -> AppState {
        let mut state = test_state(pool).await;
        state.ingest_auth = Some(std::sync::Arc::new(crate::auth::tests::auth()));
        state.ingest_rate_limiter = std::sync::Arc::new(std::sync::Mutex::new(
            crate::state::RateLimiter::new(100., 0.),
        ));
        let allow = [("sa-prod", "prod"), ("sa-any", "*")]
            .map(|(sub, host)| (sub.to_string(), [host.to_string()].into()));
        state.ingest_allow = std::sync::Arc::new(allow.into());
        state
    }

    #[tokio::test]
    async fn ingest_allow_binds_the_serviceaccount_to_its_hosts() {
        // No database: an allowed event ends in 503, a refused one in 403.
        let app = router(ingest_state(dead_pool()).await);
        let id = Uuid::now_v7();
        for (sub, agent_id, host, want) in [
            ("sa-prod", id, "other", StatusCode::FORBIDDEN),
            ("sa-unknown", id, "prod", StatusCode::FORBIDDEN),
            ("sa-prod", Uuid::nil(), "prod", StatusCode::FORBIDDEN),
            ("sa-prod", id, "prod", StatusCode::SERVICE_UNAVAILABLE),
            ("sa-any", id, "other", StatusCode::SERVICE_UNAVAILABLE),
        ] {
            let got = call(&app, "/ingest", &sa_token(sub), ingest_body(agent_id, host)).await;
            assert_eq!(got, want, "{sub} {agent_id} {host}");
        }
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn ingest_enrolled_agent_id_is_refused() {
        let pool = live_pool().await;
        let app = router(ingest_state(pool.clone()).await);
        let enrolled = Uuid::now_v7();
        db::touch_agent(&pool, enrolled, "prod").await.unwrap();
        db::set_agent_token_hash(
            &pool,
            enrolled,
            &ravn_crypto::agent_token_hash(&enrolled.to_string()),
        )
        .await
        .unwrap();
        let token = sa_token("sa-prod");
        let post = |id| call(&app, "/ingest", &token, ingest_body(id, "prod"));
        assert_eq!(post(enrolled).await, StatusCode::FORBIDDEN);
        let fresh = Uuid::now_v7();
        assert_eq!(post(fresh).await, StatusCode::ACCEPTED);
        sqlx::query("DELETE FROM agents WHERE agent_id = ANY($1)")
            .bind(vec![enrolled, fresh])
            .execute(&pool)
            .await
            .unwrap();
    }

    /// #178/#179: the executor enrolls under the cluster id the controller
    /// publishes with, so an admin lists that id for the controller.
    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn ingest_listed_enrolled_id_is_accepted() {
        let pool = live_pool().await;
        let (cluster, other) = (Uuid::now_v7(), Uuid::now_v7());
        for id in [cluster, other] {
            db::touch_agent(&pool, id, "prod").await.unwrap();
            db::set_agent_token_hash(&pool, id, &ravn_crypto::agent_token_hash(&id.to_string()))
                .await
                .unwrap();
        }
        let mut state = ingest_state(pool.clone()).await;
        let allow = [
            ("sa-prod", vec!["prod".to_string(), format!("id:{cluster}")]),
            ("sa-any", vec!["*".into()]),
        ]
        .map(|(sub, items)| (sub.to_string(), items.into_iter().collect()));
        state.ingest_allow = std::sync::Arc::new(allow.into());
        let app = router(state);
        for (sub, id, host, want) in [
            ("sa-prod", cluster, "prod", StatusCode::ACCEPTED),
            ("sa-prod", cluster, "elsewhere", StatusCode::FORBIDDEN),
            ("sa-any", cluster, "prod", StatusCode::FORBIDDEN),
            ("sa-prod", other, "prod", StatusCode::FORBIDDEN),
        ] {
            let got = call(&app, "/ingest", &sa_token(sub), ingest_body(id, host)).await;
            assert_eq!(got, want, "{sub} {id} {host}");
        }
        sqlx::query("DELETE FROM agents WHERE agent_id = ANY($1)")
            .bind(vec![cluster, other])
            .execute(&pool)
            .await
            .unwrap();
    }

    fn publish_body(route: &str, agent_id: Uuid, host: &str) -> Option<serde_json::Value> {
        match route {
            "events" => ingest_body(agent_id, host),
            _ => {
                Some(serde_json::to_value(crate::ingest::tests::heartbeat(agent_id, host)).unwrap())
            }
        }
    }

    /// Just enough of a NATS server: on each `SUB`, deliver that subject's frames.
    async fn fake_nats(frames: Vec<(&'static str, Uuid, Vec<u8>)>) -> async_nats::Client {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            sock.write_all(b"INFO {\"max_payload\":1048576}\r\n")
                .await
                .unwrap();
            let (read, mut write) = sock.into_split();
            let mut lines = tokio::io::BufReader::new(read).lines();
            while let Some(line) = lines.next_line().await.unwrap() {
                if line == "PING" {
                    write.write_all(b"PONG\r\n").await.unwrap();
                } else if let Some(rest) = line.strip_prefix("SUB ") {
                    let (subject, sid) = rest.split_once(' ').unwrap();
                    let prefix = subject.trim_end_matches('*');
                    for (of, id, payload) in frames.iter().filter(|f| f.0 == prefix) {
                        let head = format!("MSG {of}{id} {sid} {}\r\n", payload.len());
                        write.write_all(head.as_bytes()).await.unwrap();
                        write.write_all(payload).await.unwrap();
                        write.write_all(b"\r\n").await.unwrap();
                    }
                }
            }
        });
        async_nats::connect(addr).await.unwrap()
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn nats_subject_is_enforced_by_both_loops() {
        let pool = live_pool().await;
        let [bad_msg, good_msg, bad_hb, good_hb] = [(); 4].map(|_| Uuid::now_v7());
        let message = |id| serde_json::to_vec(&ingest_body(id, "prod")).unwrap();
        let beat = |id| serde_json::to_vec(&publish_body("heartbeat", id, "prod")).unwrap();
        // Each loop gets a payload on another id's subject first, then a good one.
        let mut state = test_state(pool.clone()).await;
        state.nats = fake_nats(vec![
            ("ravn.messages.", Uuid::now_v7(), message(bad_msg)),
            ("ravn.messages.", good_msg, message(good_msg)),
            ("ravn.heartbeat.", Uuid::now_v7(), beat(bad_hb)),
            ("ravn.heartbeat.", good_hb, beat(good_hb)),
        ])
        .await;
        let loops = [
            tokio::spawn(crate::ingest::run(state.clone())),
            tokio::spawn(crate::ingest::run_heartbeats(state.clone())),
        ];
        let stored = || async {
            sqlx::query_scalar::<_, Uuid>("SELECT agent_id FROM agents WHERE agent_id = ANY($1)")
                .bind(vec![bad_msg, good_msg, bad_hb, good_hb])
                .fetch_all(&pool)
                .await
                .unwrap()
        };
        // Frames are handled in order: once the good ones are in, the bad ones are done.
        for _ in 0..100 {
            let got = stored().await;
            if got.contains(&good_msg) && got.contains(&good_hb) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let got = stored().await;
        loops.iter().for_each(|task| task.abort());
        sqlx::query("DELETE FROM agents WHERE agent_id = ANY($1)")
            .bind(vec![bad_msg, good_msg, bad_hb, good_hb])
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(got.contains(&good_msg) && got.contains(&good_hb));
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn nats_refuses_enrolled_agent_ids() {
        use std::sync::Arc;
        let pool = live_pool().await;
        let [enrolled, trusted, fresh] = [(); 3].map(|_| Uuid::now_v7());
        let ids = vec![enrolled, trusted, fresh];
        for id in [enrolled, trusted] {
            db::touch_agent(&pool, id, "prod").await.unwrap();
            db::set_agent_token_hash(&pool, id, &ravn_crypto::agent_token_hash(&id.to_string()))
                .await
                .unwrap();
        }
        let message = |id| serde_json::to_vec(&ingest_body(id, "prod")).unwrap();
        let beat = |id| serde_json::to_vec(&publish_body("heartbeat", id, "prod")).unwrap();
        let mut state = test_state(pool.clone()).await;
        state.nats_trusted_ids = Arc::new([trusted].into());
        // `fresh` last: once it is in, the frames before it are done.
        let mut frames = Vec::new();
        for id in [enrolled, trusted, fresh] {
            frames.push(("ravn.messages.", id, message(id)));
            frames.push(("ravn.heartbeat.", id, beat(id)));
        }
        state.nats = fake_nats(frames).await;
        let loops = [
            tokio::spawn(crate::ingest::run(state.clone())),
            tokio::spawn(crate::ingest::run_heartbeats(state.clone())),
        ];
        let events = || async {
            sqlx::query_scalar::<_, Uuid>("SELECT agent_id FROM events WHERE agent_id = ANY($1)")
                .bind(ids.clone())
                .fetch_all(&pool)
                .await
                .unwrap()
        };
        let beaten = |id: Uuid| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, bool>(
                    "SELECT last_heartbeat IS NOT NULL FROM agents WHERE agent_id = $1",
                )
                .bind(id)
                .fetch_optional(&pool)
                .await
                .unwrap()
                .unwrap_or(false)
            }
        };
        for _ in 0..100 {
            if events().await.contains(&fresh) && beaten(fresh).await {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let mut got = events().await;
        let beats = [
            beaten(enrolled).await,
            beaten(trusted).await,
            beaten(fresh).await,
        ];
        loops.iter().for_each(|task| task.abort());
        for table in ["events", "agents"] {
            sqlx::query(&format!("DELETE FROM {table} WHERE agent_id = ANY($1)"))
                .bind(ids.clone())
                .execute(&pool)
                .await
                .unwrap();
        }
        got.sort();
        assert_eq!(got, vec![trusted, fresh], "enrolled={enrolled}");
        assert_eq!(beats, [false, true, true]);
        assert_eq!(state.metrics.ingest_errors.get(), 2);
    }

    #[tokio::test]
    async fn nats_enrollment_check_fails_closed_on_db_error() {
        let id = Uuid::now_v7();
        let payload = serde_json::to_vec(&ingest_body(id, "prod")).unwrap();
        let state = test_state(dead_pool()).await;
        let accepted = crate::ingest::accept::<ravn_core::Message>(
            &state,
            &format!("ravn.messages.{id}"),
            &payload,
            |m| m.event.agent_id.0,
        )
        .await;
        assert!(accepted.is_err(), "a failed lookup must drop the message");
    }

    #[tokio::test]
    async fn publish_rejections_are_marked_as_ravns() {
        let app = router(test_state(dead_pool()).await);
        for route in ["events", "heartbeat"] {
            let request = Request::builder()
                .method("POST")
                .uri(format!("/agents/{}/{route}", Uuid::now_v7()))
                .header(AUTHORIZATION, "Bearer test-admin")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert!(response.headers().contains_key("x-ravn-publish"), "{route}");
        }
        let request = Request::builder()
            .method("POST")
            .uri("/ingest")
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert!(response.headers().contains_key("x-ravn-publish"), "ingest");
    }

    #[tokio::test]
    async fn agent_publish_is_bound_to_the_token_and_host() {
        // No database: a publish that passes the checks ends in 503.
        let mut state = test_state(dead_pool()).await;
        state.ingest_rate_limiter = std::sync::Arc::new(std::sync::Mutex::new(
            crate::state::RateLimiter::new(100., 0.),
        ));
        state.agent_lookup = |_, hash| {
            Box::pin(async move {
                Ok((hash == ravn_crypto::agent_token_hash("test-agent"))
                    .then(|| (Uuid::nil(), "h".into())))
            })
        };
        let (own, other) = (Uuid::nil(), Uuid::now_v7());
        let (forbidden, stored) = (StatusCode::FORBIDDEN, StatusCode::SERVICE_UNAVAILABLE);
        for legacy in [false, true] {
            state.legacy_agent_auth = legacy;
            let app = router(state.clone());
            for route in ["events", "heartbeat"] {
                for (path, token, body_id, host, want) in [
                    (own, "test-agent", own, "h", stored),
                    (other, "test-agent", other, "h", forbidden),
                    (own, "test-agent", other, "h", forbidden),
                    (own, "test-agent", own, "other", forbidden),
                    (own, "test-admin", own, "h", forbidden),
                    (own, "test-viewer", own, "h", forbidden),
                    (own, "unknown", own, "h", StatusCode::UNAUTHORIZED),
                ] {
                    let uri = format!("/agents/{path}/{route}");
                    let got = call(&app, &uri, token, publish_body(route, body_id, host)).await;
                    assert_eq!(
                        got, want,
                        "{route} {token} {path} {body_id} {host} legacy={legacy}"
                    );
                }
            }
        }

        // One bucket per agent, shared by both routes.
        state.ingest_rate_limiter = std::sync::Arc::new(std::sync::Mutex::new(
            crate::state::RateLimiter::new(1., 0.),
        ));
        let app = router(state.clone());
        for (route, want) in [
            ("events", stored),
            ("heartbeat", StatusCode::TOO_MANY_REQUESTS),
        ] {
            let uri = format!("/agents/{own}/{route}");
            assert_eq!(
                call(&app, &uri, "test-agent", publish_body(route, own, "h")).await,
                want
            );
        }

        // Development mode (no auth configured) is accepted.
        state.admin_token = None;
        state.viewer_token = None;
        state.ingest_rate_limiter = std::sync::Arc::new(std::sync::Mutex::new(
            crate::state::RateLimiter::new(100., 0.),
        ));
        let app = router(state);
        for route in ["events", "heartbeat"] {
            let uri = format!("/agents/{other}/{route}");
            assert_eq!(
                call(&app, &uri, "", publish_body(route, other, "any")).await,
                stored
            );
        }
    }

    #[tokio::test]
    async fn agent_routes_permissions() {
        // No database behind this pool: a command pull that passes the guard ends in 500.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(100))
            .connect_lazy("postgres://127.0.0.1:1/test")
            .unwrap();
        let mut state = test_state(pool).await;
        let id = Uuid::nil();
        state.agent_lookup = |_, hash| {
            Box::pin(async move {
                Ok((hash == ravn_crypto::agent_token_hash("test-agent"))
                    .then(|| (Uuid::nil(), "h".into())))
            })
        };
        let uri = format!("/agents/{id}/commands");
        let app = router(state.clone());
        for bearer in ["test-viewer", "test-admin"] {
            assert_eq!(call(&app, &uri, bearer, None).await, StatusCode::FORBIDDEN);
            assert_eq!(
                call(&app, "/command-keys", bearer, None).await,
                StatusCode::OK
            );
        }
        let other = Uuid::now_v7();
        assert_eq!(
            call(
                &app,
                &format!("/agents/{other}/commands"),
                "test-agent",
                None
            )
            .await,
            StatusCode::FORBIDDEN
        );
        let allowed = StatusCode::INTERNAL_SERVER_ERROR;
        assert_eq!(call(&app, &uri, "test-agent", None).await, allowed);
        assert_eq!(
            call(&app, "/api/me", "test-agent", None).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(&app, "/command-keys", "test-agent", None).await,
            StatusCode::OK
        );
        assert_eq!(
            call(&app, &uri, "unknown", None).await,
            StatusCode::UNAUTHORIZED
        );
        let result_uri = format!("{uri}/{other}/result");
        assert_eq!(
            call(&app, &result_uri, "test-agent", Some(result_body(id))).await,
            StatusCode::FORBIDDEN
        );

        state.legacy_agent_auth = true;
        let legacy = router(state.clone());
        for _ in 0..2 {
            assert_eq!(call(&legacy, &uri, "test-admin", None).await, allowed);
        }
        assert_eq!(state.legacy_warnings.lock().unwrap().len(), 1);
        assert_eq!(
            call(&legacy, &uri, "test-viewer", None).await,
            StatusCode::FORBIDDEN
        );
        state.admin_token = None;
        state.viewer_token = None;
        let insecure = router(state);
        assert_eq!(call(&insecure, &uri, "", None).await, allowed);
        assert_eq!(call(&insecure, "/api/me", "", None).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn auth_config_reports_static_token_requirement() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1:1/test")
            .unwrap();
        let mut state = test_state(pool).await;
        async fn get_config(state: AppState) -> String {
            let request = Request::builder()
                .uri("/auth/config")
                .body(Body::empty())
                .unwrap();
            let response = router(state).oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = response.into_body().collect().await.unwrap().to_bytes();
            String::from_utf8(body.to_vec()).unwrap()
        }
        let parse = |body: &str| serde_json::from_str::<serde_json::Value>(body).unwrap();
        let required = serde_json::json!({ "enabled": false, "tokenRequired": true });

        let body = get_config(state.clone()).await;
        assert_eq!(parse(&body), required);
        assert!(
            !body.contains("test-admin") && !body.contains("test-viewer"),
            "{body}"
        );

        state.admin_token = None;
        assert_eq!(parse(&get_config(state.clone()).await), required);
        state.viewer_token = None;
        assert_eq!(
            parse(&get_config(state.clone()).await),
            serde_json::json!({ "enabled": false, "tokenRequired": false })
        );

        state.oidc_public = Some(crate::state::OidcPublic {
            issuer: "https://issuer.example".into(),
            client_id: "portal".into(),
            scopes: "openid".into(),
        });
        let oidc = parse(&get_config(state).await);
        assert_eq!(oidc["enabled"], true);
        assert!(oidc.get("tokenRequired").is_none(), "{oidc}");
    }

    #[tokio::test]
    async fn list_events_rejects_bad_input() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(100))
            .connect_lazy("postgres://127.0.0.1:1/test")
            .unwrap();
        let app = router(test_state(pool).await);
        let long = "a".repeat(201);
        for query in [
            "since=yesterday",
            "before_id=x",
            "before_at=2026-12-25T00:00:00Z",
            "before_id=0195d4c0-0000-7000-8000-000000000000",
            &format!("q={long}"),
        ] {
            assert_eq!(
                call(&app, &format!("/api/events?{query}"), "test-viewer", None).await,
                StatusCode::BAD_REQUEST,
                "{query}"
            );
        }
    }

    #[tokio::test]
    async fn event_by_id_route_exists() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(100))
            .connect_lazy("postgres://127.0.0.1:1/test")
            .unwrap();
        let mut state = test_state(pool).await;
        state.agent_lookup = |_, hash| {
            Box::pin(async move {
                Ok((hash == ravn_crypto::agent_token_hash("test-agent"))
                    .then_some((Uuid::nil(), "h".into())))
            })
        };
        let app = router(state);
        assert_eq!(
            call(&app, "/api/events/not-a-uuid", "test-viewer", None).await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            call(&app, "/api/events/not-a-uuid", "unknown", None).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(&app, "/api/events/not-a-uuid", "test-agent", None).await,
            StatusCode::FORBIDDEN
        );

        let (status, body) = get_json("/openapi.json").await;
        assert_eq!(status, StatusCode::OK);
        assert!(body["paths"]["/api/events/{id}"]["get"].is_object());
    }

    fn result_body(command_id: Uuid) -> serde_json::Value {
        serde_json::json!({
            "command_id": command_id, "status": "succeeded", "finished_at": chrono::Utc::now()
        })
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn event_by_id_reads_a_stored_event() {
        let pool = live_pool().await;
        let msg = ravn_core::Message::new(ravn_core::Event {
            id: Uuid::now_v7(),
            occurred_at: chrono::Utc::now(),
            observed_at: chrono::Utc::now(),
            agent_id: ravn_core::AgentId(Uuid::now_v7()),
            host: "node-1".into(),
            severity: ravn_core::Severity::Warning,
            title: "stored".into(),
            category_hints: vec![],
            payload: ravn_core::Payload::Journald(ravn_core::JournaldPayload {
                message: "m".into(),
                ..Default::default()
            }),
        });
        db::insert_message(&pool, &msg, None).await.unwrap();
        let app = router(test_state(pool).await);
        let get = |id: Uuid| {
            app.clone().oneshot(
                Request::get(format!("/api/events/{id}"))
                    .header(AUTHORIZATION, "Bearer test-viewer")
                    .body(Body::empty())
                    .unwrap(),
            )
        };
        let found = get(msg.event.id).await.unwrap();
        assert_eq!(found.status(), StatusCode::OK);
        let body = found.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["title"],
            "stored"
        );
        assert_eq!(
            get(Uuid::now_v7()).await.unwrap().status(),
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn retried_event_is_acted_on_once() {
        let mut state = test_state(live_pool().await).await;
        state.rules.replace(Rules {
            templates: crate::remediation::tests::registry(),
            ..Default::default()
        });
        state.events_tx = tokio::sync::broadcast::channel(16).0;
        let mut rx = state.events_tx.subscribe();

        let owner = Uuid::now_v7();
        let bare = crate::ingest::tests::message(owner, "retry-test");
        let explained = |agent: Uuid, text: &str| {
            let mut m = bare.clone();
            m.event.agent_id = ravn_core::AgentId(agent);
            m.explanation = Some(ravn_core::Explanation {
                text: text.into(),
                suggested_check: None,
                model: "test".into(),
                generated_at: chrono::Utc::now(),
            });
            m
        };
        for msg in [
            bare.clone(),
            bare.clone(),
            explained(Uuid::now_v7(), "intruder"),
            explained(owner, "owner"),
            explained(owner, "owner again"),
        ] {
            assert!(crate::ingest::persist_message(&state, &msg).await);
        }

        let mut broadcasts = 0;
        while rx.try_recv().is_ok() {
            broadcasts += 1;
        }
        assert_eq!(broadcasts, 2, "the new event and its first explanation");
        let text: String =
            sqlx::query_scalar("SELECT explanation->>'text' FROM events WHERE id = $1")
                .bind(bare.event.id)
                .fetch_one(&state.pool)
                .await
                .unwrap();
        assert_eq!(text, "owner");
        assert_eq!(
            state
                .metrics
                .events_ingested
                .with_label_values(&["error"])
                .get(),
            1
        );
        // `prepare` is spawned; the metric counts every call, deduped rows would not.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert_eq!(
            state
                .metrics
                .remediation_proposed
                .with_label_values(&["approve"])
                .get(),
            1
        );
    }

    async fn live_pool() -> sqlx::PgPool {
        let pool = db::connect(&std::env::var("DATABASE_URL").expect("DATABASE_URL required"))
            .await
            .unwrap();
        db::migrate(&pool).await.unwrap();
        pool
    }

    async fn issued_token(response: Response) -> String {
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice::<ravn_core::EnrollResponse>(&body)
            .unwrap()
            .agent_token
            .unwrap()
    }

    fn test_ca() -> crate::ca::Ca {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap();
        crate::ca::Ca::load(&cert.pem(), &key.serialize_pem(), 1).unwrap()
    }

    fn enroll_request() -> ravn_core::EnrollRequest {
        use rcgen::{CertificateParams, KeyPair};
        ravn_core::EnrollRequest {
            agent_id: ravn_core::AgentId(Uuid::now_v7()),
            host: "agent-token-test".into(),
            bootstrap_token: "test".into(),
            csr_pem: CertificateParams::default()
                .serialize_request(&KeyPair::generate().unwrap())
                .unwrap()
                .pem()
                .unwrap(),
        }
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn agent_tokens_routes_and_replica_rotation() {
        let pool = live_pool().await;
        let mut issuer = test_state(pool.clone()).await;
        issuer.ca = Some(test_ca().into());
        issuer.enroll_token = Some("test".into());
        let issuer = router(issuer);
        let mut handler = test_state(pool.clone()).await;
        handler.ingest_rate_limiter = std::sync::Arc::new(std::sync::Mutex::new(
            crate::state::RateLimiter::new(100., 0.),
        ));
        let req = enroll_request();
        let enroll = |req: &ravn_core::EnrollRequest, current: Option<&str>| {
            let mut request = Request::post("/enroll").header("content-type", "application/json");
            if let Some(token) = current {
                request = request.header("X-Ravn-Agent-Token", token);
            }
            issuer.clone().oneshot(
                request
                    .body(Body::from(serde_json::to_vec(req).unwrap()))
                    .unwrap(),
            )
        };
        let old = issued_token(enroll(&req, None).await.unwrap()).await;
        let other = enroll_request();
        let other_token = issued_token(enroll(&other, None).await.unwrap()).await;
        let proposal = ravn_core::RemediationProposal {
            id: Uuid::now_v7(),
            event_id: Uuid::now_v7(),
            agent_id: req.agent_id,
            host: req.host.clone(),
            template_id: "failed-unit-restart".into(),
            template_version: 1,
            runbook_url: None,
            policy_decision: None,
            risk_tier: ravn_core::RiskTier::Safe,
            params: [("unit".into(), "test.service".into())].into(),
            rationale: "agent ownership test".into(),
            created_at: chrono::Utc::now(),
        };
        let registry = crate::remediation::TemplateRegistry::load_dir(
            std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../templates")),
            None,
        )
        .unwrap();
        let approval = ravn_core::ApprovalRef::PolicyAuto;
        let env = crate::remediation::build_command(
            &proposal,
            registry.get(&proposal.template_id).unwrap(),
            &handler.command_signer,
            approval,
            60,
        )
        .unwrap();
        let cmd = env.command_id;
        assert!(matches!(
            handler
                .remediations
                .insert_auto_approved(
                    proposal,
                    &env,
                    String::new(),
                    &crate::remediation::tests::no_limits(),
                    &crate::remediation::tests::no_silence()
                )
                .await,
            crate::remediation::AutoOutcome::Queued(_)
        ));
        let handler = router(handler);
        let uri = format!("/agents/{}/commands", req.agent_id.0);
        let pulled = handler
            .clone()
            .oneshot(
                Request::get(&uri)
                    .header(AUTHORIZATION, format!("Bearer {old}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pulled.status(), StatusCode::OK);
        let bytes = pulled.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<Vec<ravn_core::CommandEnvelope>>(&bytes).unwrap()[0]
                .command_id,
            cmd
        );

        let result = format!("{uri}/{cmd}/result");
        // The other agent presents its own valid path and token but a foreign command ID.
        let foreign = format!("/agents/{}/commands/{cmd}/result", other.agent_id.0);
        assert_eq!(
            call(&handler, &foreign, &other_token, Some(result_body(cmd))).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(&handler, &result, &other_token, Some(result_body(cmd))).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(&handler, &result, &old, Some(result_body(cmd))).await,
            StatusCode::ACCEPTED
        );
        let new = issued_token(enroll(&req, Some(&old)).await.unwrap()).await;
        assert_eq!(
            call(&handler, &uri, &old, None).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(call(&handler, &uri, &new, None).await, StatusCode::OK);
        for route in ["events", "heartbeat"] {
            let publish = format!("/agents/{}/{route}", req.agent_id.0);
            let body = publish_body(route, req.agent_id.0, &req.host);
            assert_eq!(
                call(&handler, &publish, &new, body.clone()).await,
                StatusCode::ACCEPTED,
                "{route}"
            );
            assert_eq!(
                call(&handler, &publish, &other_token, body).await,
                StatusCode::FORBIDDEN,
                "{route}"
            );
        }
        for id in [req.agent_id, other.agent_id] {
            assert!(db::delete_agent(&pool, id.0).await.unwrap());
        }
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn agent_tokens_enroll() {
        let pool = live_pool().await;
        let ca = test_ca();
        let signer = crate::command::CommandSigner::load_or_generate(None).unwrap();
        let req = enroll_request();
        let id = req.agent_id.0;
        let enroll = |headers| enroll_agent(&pool, &ca, &signer, headers, req.clone());
        let empty = axum::http::HeaderMap::new();
        let old = issued_token(enroll(&empty).await.into_response()).await;
        let old_hash = ravn_crypto::agent_token_hash(&old);
        assert_eq!(
            db::agent_token_hash_for(&pool, id).await.unwrap(),
            Some(old_hash.to_vec())
        );
        assert_eq!(
            enroll(&empty).await.into_response().status(),
            StatusCode::UNAUTHORIZED
        );

        let mut current = axum::http::HeaderMap::new();
        current.insert("X-Ravn-Agent-Token", old.parse().unwrap());
        let (a, b) = tokio::join!(enroll(&current), enroll(&current));
        let (a, b) = (a.into_response(), b.into_response());
        let (winner, stale) = if a.status() == StatusCode::OK {
            (a, b)
        } else {
            (b, a)
        };
        assert_eq!(stale.status(), StatusCode::UNAUTHORIZED);
        let new = issued_token(winner).await;
        assert!(old != new);
        assert!(db::agent_for_token_hash(&pool, &old_hash)
            .await
            .unwrap()
            .is_none());
        let new_hash = ravn_crypto::agent_token_hash(&new);
        assert_eq!(
            db::agent_for_token_hash(&pool, &new_hash).await.unwrap(),
            Some((id.to_string(), req.host.clone()))
        );
        assert!(db::delete_agent(&pool, id).await.unwrap());
        assert!(db::agent_for_token_hash(&pool, &new_hash)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn agent_tokens_retry_after_lost_response() {
        let pool = live_pool().await;
        let ca = test_ca();
        let signer = crate::command::CommandSigner::load_or_generate(None).unwrap();
        let req = enroll_request();
        let enroll = |current: Option<&str>, next: Option<&str>| {
            let mut headers = axum::http::HeaderMap::new();
            if let Some(token) = current {
                headers.insert("X-Ravn-Agent-Token", token.parse().unwrap());
            }
            if let Some(token) = next {
                headers.insert("X-Ravn-Next-Agent-Token", token.parse().unwrap());
            }
            let (pool, ca, signer, req) = (&pool, &ca, &signer, req.clone());
            async move {
                enroll_agent(pool, ca, signer, &headers, req)
                    .await
                    .into_response()
            }
        };
        let (n, m) = (
            ravn_crypto::new_agent_token(),
            ravn_crypto::new_agent_token(),
        );

        // A first enrollment whose response was lost, then retried.
        assert_eq!(issued_token(enroll(None, Some(&n)).await).await, n);
        assert_eq!(issued_token(enroll(None, Some(&n)).await).await, n);
        // The bootstrap token alone, or with a next token of the caller's choice, is not enough.
        assert_eq!(enroll(None, None).await.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            enroll(None, Some(&m)).await.status(),
            StatusCode::UNAUTHORIZED
        );
        // A rotation whose response was lost, then retried.
        assert_eq!(issued_token(enroll(Some(&n), Some(&m)).await).await, m);
        assert_eq!(issued_token(enroll(Some(&n), Some(&m)).await).await, m);
        assert_eq!(
            enroll(Some(&m), Some("abc")).await.status(),
            StatusCode::BAD_REQUEST
        );
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "X-Ravn-Next-Agent-Token",
            axum::http::HeaderValue::from_bytes(&[0xff; 64]).unwrap(),
        );
        let response = enroll_agent(&pool, &ca, &signer, &headers, req.clone())
            .await
            .into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(db::delete_agent(&pool, req.agent_id.0).await.unwrap());
    }

    // ── Remediation store over the handlers (#169) ──────────────────────────

    /// A live server state with the shipped templates and one pending proposal.
    async fn pending_remediation() -> (AppState, ravn_core::RemediationProposal) {
        let state = test_state(live_pool().await).await;
        state.rules.replace(Rules {
            templates: crate::remediation::tests::registry(),
            ..Default::default()
        });
        let proposal = ravn_core::RemediationProposal {
            id: Uuid::now_v7(),
            event_id: Uuid::now_v7(),
            agent_id: ravn_core::AgentId(Uuid::now_v7()),
            host: "store-test".into(),
            template_id: "failed-unit-restart".into(),
            template_version: 1,
            runbook_url: None,
            policy_decision: None,
            risk_tier: ravn_core::RiskTier::Safe,
            params: [("unit".into(), "test.service".into())].into(),
            rationale: "store test".into(),
            created_at: chrono::Utc::now(),
        };
        assert!(state
            .remediations
            .insert(proposal.clone(), String::new())
            .await
            .is_some());
        (state, proposal)
    }

    fn alice() -> Principal {
        Principal::User {
            subject: "alice@example.com".into(),
            role: Role::Admin,
        }
    }

    async fn approve(state: &AppState, id: Uuid) -> StatusCode {
        approve_remediation(State(state.clone()), Path(id), Extension(alice()))
            .await
            .status()
    }

    async fn reject(state: &AppState, id: Uuid) -> StatusCode {
        reject_remediation(State(state.clone()), Path(id), Extension(alice()))
            .await
            .status()
    }

    async fn pull(state: &AppState, agent: Uuid) -> Vec<ravn_core::CommandEnvelope> {
        get_commands(
            State(state.clone()),
            Path(agent),
            Extension(Principal::Agent {
                id: agent,
                host: String::new(),
            }),
        )
        .await
        .expect("pull commands")
        .0
    }

    async fn record_of(state: &AppState, id: Uuid) -> ravn_core::RemediationRecord {
        state
            .remediations
            .list(MAX_LIMIT, None, false)
            .await
            .expect("list")
            .into_iter()
            .find(|r| r.proposal.id == id)
            .expect("record")
    }

    /// `(kind, actor)` in append order.
    async fn history(state: &AppState, id: Uuid) -> Vec<(String, String)> {
        sqlx::query_as(
            "SELECT kind, actor FROM remediation_transitions WHERE proposal_id = $1 ORDER BY id",
        )
        .bind(id)
        .fetch_all(&state.pool)
        .await
        .unwrap()
    }

    fn pairs(rows: &[(&str, &str)]) -> Vec<(String, String)> {
        rows.iter()
            .map(|(k, a)| (k.to_string(), a.to_string()))
            .collect()
    }

    /// #235: the preview shows the steps, writes nothing, and refuses when the
    /// template changed.
    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn remediation_preview_shows_steps_and_writes_nothing() {
        let (state, p) = pending_remediation().await;
        let before = history(&state, p.id).await;
        let response = preview_remediation(State(state.clone()), Path(p.id)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let preview: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(preview["steps"][0]["capability"], "reset_failed");
        assert_eq!(preview["steps"][1]["capability"], "restart_unit");
        assert_eq!(preview["steps"][1]["unit"], "test.service");
        assert!(matches!(
            record_of(&state, p.id).await.decision,
            ravn_core::Decision::Pending
        ));
        assert_eq!(history(&state, p.id).await, before, "nothing written");

        let unknown = preview_remediation(State(state.clone()), Path(Uuid::now_v7())).await;
        assert_eq!(unknown.status(), StatusCode::NOT_FOUND);

        let dir = tempfile::tempdir().unwrap();
        let toml = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../templates/failed-unit-restart.toml"
        ))
        .unwrap()
        .replacen("version = 1", "version = 2", 1);
        std::fs::write(dir.path().join("failed-unit-restart.toml"), toml).unwrap();
        state.rules.replace(Rules {
            templates: crate::remediation::TemplateRegistry::load_dir(dir.path(), None).unwrap(),
            ..Default::default()
        });
        let changed = preview_remediation(State(state.clone()), Path(p.id)).await;
        assert_eq!(changed.status(), StatusCode::CONFLICT);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn concurrent_approve() {
        let (state, p) = pending_remediation().await;
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let state = state.clone();
                tokio::spawn(async move { approve(&state, p.id).await.as_u16() })
            })
            .collect();
        let mut got = Vec::new();
        for task in tasks {
            got.push(task.await.unwrap());
        }
        got.sort();
        assert_eq!(
            pull(&state, p.agent_id.0).await.len(),
            1,
            "one approval yields one command: {got:?}"
        );
        assert_eq!(got, [200, 409, 409, 409, 409, 409, 409, 409]);
        assert_eq!(approve(&state, Uuid::now_v7()).await, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn transitions_approve_then_reject_conflicts() {
        let (state, p) = pending_remediation().await;
        assert_eq!(approve(&state, p.id).await, StatusCode::OK);
        let before = record_of(&state, p.id).await;
        assert_eq!(reject(&state, p.id).await, StatusCode::CONFLICT);
        let after = record_of(&state, p.id).await;
        assert_eq!(
            after.decision, before.decision,
            "a decided record never changes"
        );
        assert!(matches!(
            after.decision,
            ravn_core::Decision::Approved { by: ravn_core::ApprovalRef::Human { ref user, .. } }
                if user == "user:alice@example.com"
        ));
        assert_eq!(
            history(&state, p.id).await,
            pairs(&[
                ("proposed", "system"),
                ("approved", "user:alice@example.com"),
                ("command_issued", "user:alice@example.com"),
            ])
        );
        assert_eq!(reject(&state, Uuid::now_v7()).await, StatusCode::NOT_FOUND);
    }

    // ── Proposal expiry and approval-time checks (#208) ─────────────────────

    /// A proposal like `p` from another agent, proposed `age` ago.
    fn aged(
        p: &ravn_core::RemediationProposal,
        age: chrono::Duration,
    ) -> ravn_core::RemediationProposal {
        ravn_core::RemediationProposal {
            id: Uuid::now_v7(),
            event_id: Uuid::now_v7(),
            agent_id: ravn_core::AgentId(Uuid::now_v7()),
            created_at: chrono::Utc::now() - age,
            ..p.clone()
        }
    }

    /// Status and body of an approval attempt.
    async fn approval(state: &AppState, id: Uuid) -> (StatusCode, String) {
        let response =
            approve_remediation(State(state.clone()), Path(id), Extension(alice())).await;
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn stale_proposal_expires_instead_of_running() {
        let (state, fresh) = pending_remediation().await;
        let stale = aged(&fresh, chrono::Duration::hours(2));
        assert!(state
            .remediations
            .insert(stale.clone(), String::new())
            .await
            .is_some());

        let (status, body) = approval(&state, stale.id).await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "a proposal older than the TTL was approved"
        );
        assert!(body.contains("expired"), "{body}");
        assert!(
            pull(&state, stale.agent_id.0).await.is_empty(),
            "no command for an expired proposal"
        );
        let stored: (String, String) = sqlx::query_as(
            "SELECT decision_state, decision_json ->> 'decision' FROM remediation_records WHERE proposal_id = $1",
        )
        .bind(stale.id)
        .fetch_one(&state.pool)
        .await
        .unwrap();
        assert_eq!(stored, ("expired".to_string(), "expired".to_string()));
        let expired = pairs(&[("proposed", "system"), ("expired", "system")]);
        assert_eq!(history(&state, stale.id).await, expired);
        // Deciding it again says why and records nothing.
        assert!(approval(&state, stale.id).await.1.contains("expired"));
        assert_eq!(reject(&state, stale.id).await, StatusCode::CONFLICT);
        assert_eq!(history(&state, stale.id).await, expired);
        // Expiry is said first when the template changed as well.
        let both = ravn_core::RemediationProposal {
            template_version: 0,
            ..aged(&fresh, chrono::Duration::hours(2))
        };
        assert!(state
            .remediations
            .insert(both.clone(), String::new())
            .await
            .is_some());
        assert!(approval(&state, both.id).await.1.contains("expired"));
        assert_eq!(history(&state, both.id).await, expired);
        // The fault is free again, and a young proposal is approved as before.
        let next = ravn_core::RemediationProposal {
            id: Uuid::now_v7(),
            event_id: Uuid::now_v7(),
            created_at: chrono::Utc::now(),
            ..stale.clone()
        };
        assert!(state
            .remediations
            .insert(next, String::new())
            .await
            .is_some());
        assert_eq!(approve(&state, fresh.id).await, StatusCode::OK);
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn changed_template_is_refused() {
        let (state, fresh) = pending_remediation().await;
        let old = ravn_core::RemediationProposal {
            template_version: 0,
            ..aged(&fresh, chrono::Duration::zero())
        };
        assert!(state
            .remediations
            .insert(old.clone(), String::new())
            .await
            .is_some());
        let (status, body) = approval(&state, old.id).await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "approved with a template other than the proposed one"
        );
        assert!(
            body.contains("changed since this was proposed (version 0 then, 1 now)"),
            "{body}"
        );
        assert!(pull(&state, old.agent_id.0).await.is_empty());
        assert_eq!(
            history(&state, old.id).await,
            pairs(&[("proposed", "system")])
        );
        let stored: String = sqlx::query_scalar(
            "SELECT decision_state FROM remediation_records WHERE proposal_id = $1",
        )
        .bind(old.id)
        .fetch_one(&state.pool)
        .await
        .unwrap();
        assert_eq!(stored, "pending");
        // Once it is decided, that is the answer, not the template.
        assert_eq!(reject(&state, old.id).await, StatusCode::OK);
        assert!(approval(&state, old.id).await.1.contains("already decided"));
    }

    async fn report(state: &AppState, agent: Uuid, command: Uuid, status: &str) -> StatusCode {
        let result = serde_json::from_value(serde_json::json!({
            "command_id": command, "status": status, "finished_at": chrono::Utc::now()
        }))
        .unwrap();
        report_action(state, agent, result).await
    }

    async fn report_action(
        state: &AppState,
        agent: Uuid,
        result: ravn_core::ActionResult,
    ) -> StatusCode {
        let command = result.command_id;
        post_command_result(
            State(state.clone()),
            Extension(Principal::Agent {
                id: agent,
                host: String::new(),
            }),
            Path((agent, command)),
            Json(result),
        )
        .await
        .status()
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn transitions_keep_the_first_result() {
        use ravn_core::ActionStatus::{Failed, Frozen, Succeeded};
        for (status, disposition) in [
            (Succeeded, "verified"),
            (Failed, "restore applied"),
            (Frozen, "restore refused"),
            (Frozen, "restore failed"),
        ] {
            let (state, p) = pending_remediation().await;
            let agent = p.agent_id.0;
            assert_eq!(approve(&state, p.id).await, StatusCode::OK);
            let command = pull(&state, agent).await[0].command_id;
            let expected = ravn_core::ActionResult {
                command_id: command,
                status,
                observed_state: Some("Progressing".into()),
                detail: Some(format!(
                    "verify mismatch; test/web UID dep-uid revision 3: {disposition}"
                )),
                finished_at: chrono::Utc::now(),
            };
            assert_eq!(
                report(&state, Uuid::now_v7(), command, "failed").await,
                StatusCode::FORBIDDEN
            );
            assert_eq!(
                report_action(&state, agent, expected.clone()).await,
                StatusCode::ACCEPTED
            );
            // Any number of repeats leaves one `duplicate_result` (rows cannot be pruned).
            for _ in 0..2 {
                assert_eq!(
                    report(&state, agent, command, "failed").await,
                    StatusCode::OK
                );
            }
            let result = record_of(&state, p.id).await.result.unwrap();
            assert_eq!(result, expected);
            let actor = format!("agent:{agent}");
            assert_eq!(
                history(&state, p.id).await[3..],
                pairs(&[
                    ("result", actor.as_str()),
                    ("duplicate_result", actor.as_str())
                ])
            );
            assert!(pull(&state, agent).await.is_empty());
            let listed = list_transitions(State(state), Path(p.id)).await;
            let body = listed.into_body().collect().await.unwrap().to_bytes();
            let rows: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
            assert_eq!(rows.len(), 5);
            assert_eq!(rows[1]["detail"]["by"]["user"], "user:alice@example.com");
            assert_eq!(rows[3]["detail"], serde_json::to_value(&expected).unwrap());
        }
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn command_survives_restart() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("command.key");
        let signer = || {
            std::sync::Arc::new(
                crate::command::CommandSigner::load_or_generate(key.to_str()).unwrap(),
            )
        };
        let (mut state, p) = pending_remediation().await;
        let (other, late) = pending_remediation().await;
        state.command_signer = signer();
        state.command_ttl_secs = 600;
        assert_eq!(approve(&state, p.id).await, StatusCode::OK);
        assert_eq!(approve(&other, late.id).await, StatusCode::OK);
        sqlx::query("UPDATE remediation_commands SET expires_at = now() - interval '1 second' WHERE proposal_id = $1")
            .bind(late.id)
            .execute(&other.pool)
            .await
            .unwrap();
        state.pool.close().await;
        drop((state, other));

        // Nothing but the database and the key file is left.
        let mut state = test_state(live_pool().await).await;
        state.command_signer = signer();
        let agent = p.agent_id.0;
        assert!(
            pull(&state, late.agent_id.0).await.is_empty(),
            "expired commands are not delivered"
        );
        let first = pull(&state, agent).await;
        let ring = ravn_crypto::Keyring::from_json(state.command_signer.keyring_json()).unwrap();
        ravn_crypto::verify_envelope_with(&ring, &first[0], chrono::Utc::now()).unwrap();
        assert_eq!(pull(&state, agent).await[0].command_id, first[0].command_id);
        let delivered: i32 = sqlx::query_scalar(
            "SELECT delivery_count FROM remediation_commands WHERE command_id = $1",
        )
        .bind(first[0].command_id)
        .fetch_one(&state.pool)
        .await
        .unwrap();
        assert_eq!(delivered, 2);
        assert_eq!(
            report(&state, agent, first[0].command_id, "succeeded").await,
            StatusCode::ACCEPTED
        );
        assert!(pull(&state, agent).await.is_empty());
    }

    // Exercises only the stateless system routes — no DB/NATS required, so
    // these run in the hermetic Nix build. `/ready` is covered by the
    // `ready_*` tests below; the healthy case needs a live database.
    #[test]
    fn query_param_extracts_access_token() {
        assert_eq!(
            query_param(Some("a=1&access_token=abc.def.ghi&b=2"), "access_token"),
            Some("abc.def.ghi")
        );
        assert_eq!(
            query_param(Some("access_token=xyz"), "access_token"),
            Some("xyz")
        );
        assert_eq!(query_param(Some("foo=bar"), "access_token"), None);
        assert_eq!(query_param(None, "access_token"), None);
    }

    async fn get_json(path: &str) -> (StatusCode, serde_json::Value) {
        json_from(system_router(), path).await
    }

    async fn json_from(app: Router, path: &str) -> (StatusCode, serde_json::Value) {
        let resp = app
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    #[tokio::test]
    async fn ready_reports_failing_checks() {
        // Nothing listens on port 1; the default acquire timeout is 30 s.
        let pool = sqlx::PgPool::connect_lazy("postgres://127.0.0.1:1/test").unwrap();
        let app = router(test_state(pool).await);
        let started = std::time::Instant::now();
        let (status, body) = json_from(app, "/ready").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["ready"], false);
        assert_eq!(body["checks"]["database"], false);
        assert_eq!(body["checks"]["nats"], false);
        for task in ["ingest", "heartbeats", "control_refresh"] {
            assert!(body["checks"][task].is_boolean(), "{task} missing");
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    #[test]
    fn ready_needs_every_check() {
        let names = [
            "database",
            "nats",
            "ingest",
            "heartbeats",
            "control_refresh",
        ];
        let checks: BTreeMap<String, bool> = names.map(|n| (n.to_string(), true)).into();
        assert_eq!(readiness(checks.clone()).0, StatusCode::OK);
        for name in names {
            let mut checks = checks.clone();
            checks.insert(name.to_string(), false);
            let (status, body) = readiness(checks);
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{name}");
            assert!(!body.0.ready, "{name}");
        }
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn ready_status_follows_checks() {
        use std::sync::atomic::Ordering::SeqCst;
        let mut state = test_state(live_pool().await).await;
        state.nats = fake_nats(vec![]).await;
        let tasks = state.tasks.clone();
        // The real tasks must raise their own flags.
        tokio::spawn(crate::ingest::run(state.clone()));
        tokio::spawn(crate::ingest::run_heartbeats(state.clone()));
        tokio::spawn(crate::refresh_control(state.clone()));
        let app = router(state);
        let (mut status, mut body) = json_from(app.clone(), "/ready").await;
        for _ in 0..100 {
            if status == StatusCode::OK {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            (status, body) = json_from(app.clone(), "/ready").await;
        }
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["ready"], true);

        tasks.ingest.store(false, SeqCst);
        let (status, body) = json_from(app, "/ready").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(
            body["checks"],
            serde_json::json!({
                "database": true, "nats": true,
                "ingest": false, "heartbeats": true, "control_refresh": true,
            })
        );
    }

    #[tokio::test]
    async fn health_reports_ok() {
        let (status, body) = get_json("/health").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["status"], "ok");
        assert_eq!(body["version"], VERSION);
    }

    #[tokio::test]
    async fn openapi_document_is_served() {
        let (status, body) = get_json("/openapi.json").await;
        assert_eq!(status, StatusCode::OK);
        assert!(body["openapi"].as_str().unwrap().starts_with("3."));
        assert!(body["paths"]["/health"].is_object());
        assert!(body["paths"]["/ready"].is_object());
    }

    #[test]
    fn role_resolution() {
        assert_eq!(role_for("a", Some("a"), Some("v")), Some(Role::Admin));
        assert_eq!(role_for("v", Some("a"), Some("v")), Some(Role::Viewer));
        assert_eq!(role_for("x", Some("a"), Some("v")), None);
        assert_eq!(role_for("a", None, Some("v")), None);
    }

    #[tokio::test]
    #[ignore = "requires live Postgres"]
    async fn promotion_api_reads_without_mutation_and_rechecks_policy() {
        use crate::remediation::tests as rem;
        use std::sync::Arc;
        const PATH: &str = "/api/remediations/promotion-suggestions";
        async fn snapshot(pool: &sqlx::PgPool) -> Vec<serde_json::Value> {
            let mut rows = Vec::new();
            for table in [
                "remediation_records",
                "remediation_commands",
                "control_state",
            ] {
                rows.push(sqlx::query_scalar(&format!("SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)), '[]') FROM {table} t"))
                    .fetch_one(pool).await.unwrap());
            }
            for (table, _) in crate::audit::TABLES {
                rows.push(sqlx::query_scalar(&format!("SELECT jsonb_build_array(count(*), (SELECT encode(row_hash,'hex') FROM {table} ORDER BY id DESC LIMIT 1)) FROM {table}"))
                    .fetch_one(pool).await.unwrap());
            }
            rows
        }
        let (admin, pool, name) = rem::migrated_scratch_db().await;
        db::seed_control_state(&pool, false).await.unwrap();
        let mut evidence = Vec::new();
        for _ in 0..10 {
            let (command_id, proposal_id) =
                rem::promotion_success(&pool, "web-01", true, chrono::Utc::now()).await;
            evidence
                .push(serde_json::json!({ "command_id": command_id, "proposal_id": proposal_id }));
        }
        let readonly = sqlx::PgPool::connect_with(
            pool.connect_options()
                .as_ref()
                .clone()
                .options([("default_transaction_read_only", "on")]),
        )
        .await
        .unwrap();
        assert_eq!(
            sqlx::query_scalar::<_, String>("SHOW transaction_read_only")
                .fetch_one(&readonly)
                .await
                .unwrap(),
            "on"
        );
        let mut state = test_state(readonly.clone()).await;
        state.agent_lookup = |_, _| Box::pin(async { Ok(Some((Uuid::nil(), "host".into()))) });
        state.user_auth = Some(Arc::new(crate::auth::tests::user_auth(
            Some("ravn-admins"),
            Some("ravn-ops"),
            None,
        )));
        let broad = "[[rule]]\ntier='safe'\ndecision='approve'\n";
        state.rules.replace(Rules {
            templates: rem::registry(),
            policy: toml::from_str(broad).unwrap(),
        });
        let active = state.rules.snapshot();
        let before = snapshot(&pool).await;
        let app = router(state.clone());
        let get = || {
            let app = app.clone();
            async move {
                let response = app
                    .oneshot(
                        Request::get(PATH)
                            .header(AUTHORIZATION, "Bearer test-viewer")
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    response.status(),
                    StatusCode::OK,
                    "viewer GET on populated fixture"
                );
                serde_json::from_slice::<serde_json::Value>(
                    &response.into_body().collect().await.unwrap().to_bytes(),
                )
                .unwrap()
            }
        };
        for _ in 0..2 {
            let body = get().await;
            assert_eq!(body["min_successes"], 10);
            assert_eq!(body["window_days"], 30);
            assert_eq!(body["suggestions"].as_array().unwrap().len(), 1);
            let item = &body["suggestions"][0];
            assert_eq!(item["evidence"], serde_json::Value::Array(evidence.clone()));
            assert_eq!(item["successes"], 10);
            assert_eq!(item["before_rule"], 1);
            let rule: crate::policy::Policy =
                toml::from_str(item["rule_toml"].as_str().unwrap()).unwrap();
            assert_eq!(rule.rule_count(), 1);
            let fragment: toml::Table =
                toml::from_str(item["rule_toml"].as_str().unwrap()).unwrap();
            assert_eq!(
                serde_json::to_value(fragment).unwrap(),
                serde_json::json!({
                    "rule": [{"host": "web-01", "template": "failed-unit-restart", "tier": "safe", "decision": "auto"}]
                })
            );
            assert_eq!(item["template_id"], "failed-unit-restart");
            assert_eq!(item["template_version"], 1);
            assert_eq!(item["host"], "web-01");
            assert!(item["namespace"].is_null());
            assert!(!body.to_string().contains("user:operator"));
        }
        let operator = crate::auth::tests::user_token_as("olive", serde_json::json!(["ravn-ops"]));
        for bearer in [operator.as_str(), "test-admin"] {
            assert_eq!(call(&app, PATH, bearer, None).await, StatusCode::OK);
        }
        assert_eq!(call(&app, PATH, "agent", None).await, StatusCode::FORBIDDEN);
        assert_eq!(
            call(&app, PATH, "test-admin", Some(serde_json::json!({}))).await,
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            app.clone()
                .oneshot(Request::get(PATH).body(Body::empty()).unwrap())
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(before, snapshot(&pool).await);
        assert!(Arc::ptr_eq(&active, &state.rules.snapshot()));

        for freeze in [true, false] {
            sqlx::query(r#"UPDATE control_state SET "freeze" = $1"#)
                .bind(freeze)
                .execute(&pool)
                .await
                .unwrap();
            assert_eq!(
                get().await["suggestions"].as_array().unwrap().is_empty(),
                freeze
            );
        }
        let dir = tempfile::tempdir().unwrap();
        let policy_file = dir.path().join("policy.toml");
        std::fs::write(&policy_file, broad.replace("approve", "forbid")).unwrap();
        let sources = crate::rules::RuleSources {
            templates_dir: std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates"),
            policy_file: Some(policy_file),
            keys: None,
        };
        let mut writer = state.clone();
        writer.pool = pool.clone();
        crate::rules::reload(&writer, &Arc::new(sources), "test-owner").await;
        assert!(!Arc::ptr_eq(&active, &state.rules.snapshot()));
        assert!(get().await["suggestions"].as_array().unwrap().is_empty());
        readonly.close().await;
        assert_eq!(
            call(&app, PATH, "test-viewer", None).await,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        rem::drop_scratch_db(admin, pool, name).await;
    }

    const PORTAL_PATHS: [&str; 6] = [
        "/api/remediations/{id}",
        "/api/knowledge",
        "/api/knowledge/{id}",
        "/api/remediations/outcomes",
        "/api/remediations/promotion-suggestions",
        "/api/hosts/timeline",
    ];

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn portal_routes_enforce_auth_and_serve_reads() {
        use crate::remediation::tests as rem;
        use sha2::{Digest, Sha256};
        let (admin, pool, name) = rem::migrated_scratch_db().await;
        let mut state = test_state(pool.clone()).await;
        state.agent_lookup = |_, _| Box::pin(async { Ok(Some((Uuid::nil(), "host".into()))) });
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("fault.md"), "---\nfault_signature: fault\ntemplate_used: gap\nlast_seen: 2026-01-01T00:00:00Z\n---\nbody").unwrap();
        state.knowledge = crate::knowledge::KnowledgeBase::open(dir.path().to_str())
            .unwrap()
            .into();
        let p = rem::fault();
        state
            .remediations
            .insert(p.clone(), "fault".into())
            .await
            .unwrap();
        let app = router(state);
        let knowledge_id = format!("{:x}", Sha256::digest(b"fault.md"));
        for path in [
            format!("/api/remediations/{}", p.id),
            "/api/knowledge".into(),
            format!("/api/knowledge/{knowledge_id}"),
            "/api/remediations/outcomes".into(),
            "/api/remediations/promotion-suggestions".into(),
            "/api/hosts/timeline?host=host-1".into(),
        ] {
            let no_auth = Request::get(&path).body(Body::empty()).unwrap();
            assert_eq!(
                app.clone().oneshot(no_auth).await.unwrap().status(),
                StatusCode::UNAUTHORIZED,
                "{path}"
            );
            assert_eq!(
                call(&app, &path, "agent", None).await,
                StatusCode::FORBIDDEN,
                "{path}"
            );
            assert_eq!(
                call(&app, &path, "test-viewer", None).await,
                StatusCode::OK,
                "{path}"
            );
            assert_eq!(
                call(&app, &path, "test-admin", Some(serde_json::json!({}))).await,
                StatusCode::METHOD_NOT_ALLOWED,
                "{path}"
            );
        }
        for path in [
            format!("/api/remediations/{}", Uuid::nil()),
            "/api/knowledge/invalid".into(),
            "/api/knowledge/..%2Foutside".into(),
            "/api/knowledge/%FF".into(),
            format!("/api/knowledge/{}", "a".repeat(64)),
        ] {
            assert_eq!(
                call(&app, &path, "test-viewer", None).await,
                StatusCode::NOT_FOUND,
                "{path}"
            );
        }
        for path in [
            "/api/remediations/outcomes?days=0",
            "/api/remediations/outcomes?days=91",
            "/api/remediations/outcomes?days=x",
            "/api/hosts/timeline?host=",
            "/api/hosts/timeline",
            "/api/hosts/timeline?host=h&limit=101",
            "/api/hosts/timeline?host=h&limit=0",
            "/api/hosts/timeline?host=h&before_stream=event",
            "/api/hosts/timeline?host=h&before_id=bad",
            "/api/hosts/timeline?host=h&before_stream=change",
        ] {
            assert_eq!(
                call(&app, path, "test-viewer", None).await,
                StatusCode::BAD_REQUEST,
                "{path}"
            );
        }
        drop(dir);
        let request = Request::get("/api/knowledge")
            .header(AUTHORIZATION, "Bearer test-viewer")
            .body(Body::empty())
            .unwrap();
        let failed = app.oneshot(request).await.unwrap();
        assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            failed
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .as_ref(),
            b"internal error"
        );
        rem::drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    async fn portal_routes_publish_contract() {
        let (_, served) = get_json("/openapi.json").await;
        let checked: serde_json::Value =
            serde_json::from_str(include_str!("../../../portal/openapi.json")).unwrap();
        assert_eq!(
            served, checked,
            "regenerate the checked-in OpenAPI document"
        );
        for path in PORTAL_PATHS {
            for doc in [&served, &checked] {
                let op = &doc["paths"][path]["get"];
                assert!(
                    op["responses"]["200"]["content"]["application/json"]["schema"].is_object(),
                    "{path}"
                );
                for status in ["401", "403", "500"] {
                    assert!(op["responses"][status].is_object(), "{path} {status}");
                }
            }
        }
    }

    #[test]
    fn rbac_by_route() {
        use axum::http::Method;
        for path in PORTAL_PATHS {
            for role in [Role::Viewer, Role::Operator, Role::Admin] {
                assert!(authorized(&Method::GET, Some(path), role));
            }
        }
        let approve = Some("/api/remediations/{id}/approve");
        let reject = Some("/api/remediations/{id}/reject");
        let admin_only = [
            (Method::PUT, Some("/api/settings")),
            (Method::PUT, Some("/api/control")),
            (Method::DELETE, Some("/api/agents/{id}")),
            (Method::PUT, Some("/api/agents/{id}/labels")),
            (Method::POST, Some("/api/silences")), // any other route: default-deny
            (Method::POST, None),                  // matched no route
        ];
        // Viewer: read-only.
        assert!(authorized(
            &Method::GET,
            Some("/api/settings"),
            Role::Viewer
        ));
        assert!(!authorized(&Method::POST, approve, Role::Viewer));
        assert!(!authorized(&Method::POST, reject, Role::Viewer));
        // Operator: reads, approves and rejects; nothing else.
        assert!(authorized(
            &Method::GET,
            Some("/api/settings"),
            Role::Operator
        ));
        assert!(authorized(&Method::POST, approve, Role::Operator));
        assert!(authorized(&Method::POST, reject, Role::Operator));
        for (method, path) in &admin_only {
            assert!(
                !authorized(method, *path, Role::Operator),
                "{method} {path:?}"
            );
        }
        // Admin: everything.
        assert!(authorized(&Method::GET, None, Role::Admin));
        assert!(authorized(&Method::POST, approve, Role::Admin));
        for (method, path) in &admin_only {
            assert!(authorized(method, *path, Role::Admin), "{method} {path:?}");
        }
    }

    fn write_legacy_settings_0644(path: &std::path::Path) {
        let legacy = serde_json::json!({
            "auto_remediation": true,
            "risk_tier": "guarded",
            "inference_enabled": true,
            "inference_endpoint": "http://127.0.0.1:15000",
            "inference_model": "default",
            "knowledge": {
                "local_runbooks_dir": "/srv/runbooks",
                "github_wiki_dir": "/srv/wiki",
                "backstage_enabled": true,
                "backstage_url": "https://backstage.example",
                "backstage_token": "bs-secret-1",
                "confluence_enabled": true,
                "confluence_url": "https://confluence.example",
                "confluence_user": "bot@example",
                "confluence_token": "cf-secret-2",
                "notion_enabled": true,
                "notion_api_key": "nt-secret-3"
            }
        });
        std::fs::write(path, serde_json::to_string_pretty(&legacy).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
    }

    #[tokio::test]
    async fn settings_redact_get_redacts_secrets_and_omits_legacy_fields() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        write_legacy_settings_0644(&path);
        let lock = tokio::sync::Mutex::new(());

        let Json(got) = get_settings_at(&path, &lock).await.unwrap();
        let knowledge = got.knowledge.as_ref().unwrap();
        assert_eq!(knowledge.backstage_token, "__redacted__");
        assert_eq!(knowledge.confluence_token, "__redacted__");
        assert_eq!(knowledge.notion_api_key, "__redacted__");

        let serialized = serde_json::to_value(&got).unwrap();
        assert!(serialized.get("auto_remediation").is_none());
        assert!(serialized.get("risk_tier").is_none());
        // #213: no code read these three; the API no longer returns or stores them.
        for k in ["inference_enabled", "inference_endpoint", "inference_model"] {
            assert!(serialized.get(k).is_none(), "{k} is still served");
        }
    }

    #[tokio::test]
    async fn settings_redact_put_keeps_sentinels_replaces_new_and_sets_0600() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        write_legacy_settings_0644(&path);
        let lock = tokio::sync::Mutex::new(());

        // Legacy payload (with unknown auto_remediation/risk_tier) sent back
        // with sentinels for all three secrets must preserve every secret and
        // tighten file permissions from 0644 to 0600.
        let put_keep: SystemSettings = serde_json::from_value(serde_json::json!({
            "auto_remediation": true,
            "risk_tier": "safe",
            "inference_enabled": false,
            "inference_endpoint": "http://127.0.0.1:15000",
            "inference_model": "default",
            "knowledge": {
                "local_runbooks_dir": "/srv/runbooks",
                "github_wiki_dir": "/srv/wiki",
                "backstage_enabled": true,
                "backstage_url": "https://backstage.example",
                "backstage_token": "__redacted__",
                "confluence_enabled": true,
                "confluence_url": "https://confluence.example",
                "confluence_user": "bot@example",
                "confluence_token": "__redacted__",
                "notion_enabled": true,
                "notion_api_key": "__redacted__"
            }
        }))
        .unwrap();

        let status = put_settings_at(&path, &lock, put_keep).await.unwrap();
        assert_eq!(status, StatusCode::OK);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let on_disk: SystemSettings =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let k = on_disk.knowledge.as_ref().unwrap();
        assert_eq!(k.backstage_token, "bs-secret-1");
        assert_eq!(k.confluence_token, "cf-secret-2");
        assert_eq!(k.notion_api_key, "nt-secret-3");

        // Replacing one secret while keeping sentinels for the other two.
        let mut put_replace = on_disk.clone();
        let k_mut = put_replace.knowledge.as_mut().unwrap();
        k_mut.backstage_token = "__redacted__".to_string();
        k_mut.confluence_token = "cf-secret-updated".to_string();
        k_mut.notion_api_key = "__redacted__".to_string();

        let status = put_settings_at(&path, &lock, put_replace).await.unwrap();
        assert_eq!(status, StatusCode::OK);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let on_disk2: SystemSettings =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let k2 = on_disk2.knowledge.as_ref().unwrap();
        assert_eq!(k2.backstage_token, "bs-secret-1");
        assert_eq!(k2.confluence_token, "cf-secret-updated");
        assert_eq!(k2.notion_api_key, "nt-secret-3");

        // Ensure no leftover temp files remain in the settings directory.
        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["settings.json"]);
    }

    #[tokio::test]
    async fn settings_redact_empty_secret_stays_empty_and_can_be_cleared() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        write_legacy_settings_0644(&path);
        let lock = tokio::sync::Mutex::new(());

        // Clear backstage_token while preserving the other two via sentinels.
        let mut settings = default_system_settings();
        let k = settings.knowledge.as_mut().unwrap();
        k.backstage_token = String::new();
        k.confluence_token = "__redacted__".to_string();
        k.notion_api_key = "__redacted__".to_string();

        assert_eq!(
            put_settings_at(&path, &lock, settings).await.unwrap(),
            StatusCode::OK
        );

        let Json(got) = get_settings_at(&path, &lock).await.unwrap();
        let gk = got.knowledge.as_ref().unwrap();
        assert_eq!(gk.backstage_token, "");
        assert_eq!(gk.confluence_token, "__redacted__");
        assert_eq!(gk.notion_api_key, "__redacted__");
    }

    #[tokio::test]
    async fn settings_redact_defaults_have_empty_paths_and_empty_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing-settings.json");
        let lock = tokio::sync::Mutex::new(());

        let Json(got) = get_settings_at(&path, &lock).await.unwrap();
        let k = got.knowledge.as_ref().unwrap();
        assert_eq!(k.local_runbooks_dir, "");
        assert_eq!(k.github_wiki_dir, "");
        assert_eq!(k.backstage_token, "");
        assert_eq!(k.confluence_token, "");
        assert_eq!(k.notion_api_key, "");
    }

    fn bare_kube_message() -> ravn_core::Message {
        let now = chrono::Utc::now();
        ravn_core::Message::new(ravn_core::Event {
            id: Uuid::now_v7(),
            occurred_at: now,
            observed_at: now,
            agent_id: ravn_core::AgentId(Uuid::now_v7()),
            host: "k8s".into(),
            severity: ravn_core::Severity::Error,
            title: "pod crashlooping".into(),
            category_hints: vec![],
            payload: ravn_core::Payload::KubeWorkload(Default::default()),
        })
    }

    #[tokio::test]
    async fn prepare_waits_for_a_free_slot() {
        use std::{sync::Arc, time::Duration};
        use tokio::{sync::Semaphore, time::timeout};
        let pool = sqlx::PgPool::connect_lazy("postgres://127.0.0.1:1/test").unwrap();
        let mut state = test_state(pool).await;
        let message = bare_kube_message();
        state.prepare_slots = Arc::new(Semaphore::new(0));
        assert!(timeout(
            Duration::from_millis(50),
            crate::remediation::prepare(&state, &message)
        )
        .await
        .is_err());
        // The spawned task holds the permit until it ends (no template matches).
        state.prepare_slots = Arc::new(Semaphore::new(1));
        crate::remediation::prepare(&state, &message).await;
        assert_eq!(state.prepare_slots.available_permits(), 0);
        drop(
            timeout(Duration::from_secs(5), state.prepare_slots.acquire())
                .await
                .unwrap()
                .unwrap(),
        );
    }

    /// Fails fast, for tests that reach the database.
    fn unreachable_pool() -> sqlx::PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(100))
            .connect_lazy("postgres://127.0.0.1:1/test")
            .unwrap()
    }

    /// An unreadable database holds `auto` at the silence read (#233, D7),
    /// before the limits are read, so nothing reaches the auto transaction.
    #[tokio::test]
    async fn prepare_fails_closed_when_the_database_cannot_be_read() {
        use std::{sync::Arc, time::Duration};
        let mut state = test_state(unreachable_pool()).await;
        let policy = toml::from_str("[[rule]]\ntier = \"safe\"\ndecision = \"auto\"").unwrap();
        state.rules.replace(Rules {
            templates: crate::remediation::tests::registry(),
            policy,
        });
        state.policy = Arc::new(crate::policy::PolicyEngine::new(
            true,
            crate::remediation::tests::no_limits(),
        ));
        let mut message = bare_kube_message();
        message.event.host = "h".into();
        message.event.payload = ravn_core::Payload::FailedUnit(ravn_core::FailedUnitPayload {
            unit: "nginx.service".into(),
            result: "exit-code".into(),
            ..Default::default()
        });
        crate::remediation::prepare(&state, &message).await;
        // Every permit back means the spawned task has finished.
        let all = crate::state::PREPARE_CONCURRENCY as u32;
        drop(
            tokio::time::timeout(
                Duration::from_secs(60),
                state.prepare_slots.acquire_many(all),
            )
            .await
            .unwrap()
            .unwrap(),
        );
        assert_eq!(proposed(&state, "auto"), 0);
        assert_eq!(proposed(&state, "approve"), 1);
        assert_eq!(state.metrics.circuit_breaker_trips.get(), 0);
    }

    /// A failed auto transaction (lock or limits unreadable) counts as an
    /// overflow and notifies nothing; the store test covers how it fails.
    #[tokio::test]
    async fn failed_auto_counts_as_breaker_overflow() {
        let state = test_state(unreachable_pool()).await;
        let out = crate::remediation::record_auto_outcome(
            &state,
            crate::remediation::AutoOutcome::Failed,
            Uuid::now_v7(),
            "t",
            "h",
        );
        assert_eq!(out, None);
        assert_eq!(state.metrics.circuit_breaker_overflow.get(), 1);
        assert_eq!(state.metrics.circuit_breaker_trips.get(), 0);
    }

    /// `test_state` on an unreachable pool with the template catalog and `policy`.
    async fn policy_state(policy: &str) -> AppState {
        use std::sync::Arc;
        let mut state = test_state(unreachable_pool()).await;
        state.rules.replace(Rules {
            templates: crate::remediation::tests::registry(),
            policy: toml::from_str(policy).unwrap(),
        });
        state.policy = Arc::new(crate::policy::PolicyEngine::new(
            true,
            crate::remediation::tests::no_limits(),
        ));
        state
    }

    fn proposed(state: &AppState, decision: &str) -> u64 {
        state
            .metrics
            .remediation_proposed
            .with_label_values(&[decision])
            .get()
    }

    #[tokio::test]
    async fn prepare_fails_closed_when_labels_cannot_be_read() {
        let state = policy_state(
            "[[rule]]\nlabels = { role = \"db\" }\ntier = \"safe\"\ndecision = \"forbid\"\n\
             [[rule]]\ntier = \"safe\"\ndecision = \"auto\"",
        )
        .await;
        let message = crate::ingest::tests::message(Uuid::now_v7(), "h");
        crate::remediation::prepare(&state, &message).await;
        prepare_done(&state).await;
        assert_eq!(state.metrics.circuit_breaker_overflow.get(), 0);
        for d in ["auto", "approve", "forbid"] {
            assert_eq!(proposed(&state, d), 0, "{d}");
        }
    }

    #[tokio::test]
    async fn prepare_scopes_by_kube_namespace() {
        let state =
            policy_state("[[rule]]\nnamespace = \"shop\"\ntier = \"safe\"\ndecision = \"forbid\"")
                .await;
        let crashloop = |namespace: &str| {
            let mut message = bare_kube_message();
            message.event.payload =
                ravn_core::Payload::KubeWorkload(ravn_core::KubeWorkloadPayload {
                    namespace: namespace.into(),
                    object_kind: "Pod".into(),
                    name: "web-7d4b9c-x2x1z".into(),
                    reason: "CrashLoopBackOff".into(),
                    ..Default::default()
                });
            message
        };
        crate::remediation::prepare(&state, &crashloop("shop")).await;
        prepare_done(&state).await;
        assert_eq!(proposed(&state, "forbid"), 1);
        assert_eq!(proposed(&state, "approve"), 0);
        // The insert fails on the unreachable pool, but the metric is counted first.
        crate::remediation::prepare(&state, &crashloop("other")).await;
        prepare_done(&state).await;
        assert_eq!(proposed(&state, "forbid"), 1);
        assert_eq!(proposed(&state, "approve"), 1);
    }

    #[tokio::test]
    async fn auto_hold_counts_a_trip_and_emits_its_event() {
        let mut state = test_state(unreachable_pool()).await;
        state.events_tx = tokio::sync::broadcast::channel(4).0;
        let mut events = state.events_tx.subscribe();
        crate::remediation::record_auto_outcome(
            &state,
            crate::remediation::AutoOutcome::Held(crate::policy::Hold::FleetCap),
            uuid::Uuid::nil(),
            "t",
            "h",
        );
        let proposed = |d: &str| {
            state
                .metrics
                .remediation_proposed
                .with_label_values(&[d])
                .get()
        };
        assert_eq!(state.metrics.circuit_breaker_trips.get(), 1);
        assert_eq!(proposed("approve"), 1);
        assert_eq!(proposed("auto"), 0);
        assert_eq!(
            events.try_recv().unwrap().title,
            "Fleet blast-radius cap reached: auto→approve for template t on h"
        );
    }

    /// A circuit-breaker trip notifies as an event (#231).
    #[tokio::test]
    async fn breaker_trip_notifies() {
        let mut state = test_state(unreachable_pool()).await;
        let mut delivery = test_notifier(&mut state);
        crate::remediation::emit_breaker_trip_event(
            &state,
            "web-01",
            "restart-unit",
            "Circuit breaker tripped",
        );
        let (_, n) = delivery.rx.try_recv().expect("a breaker trip notifies");
        assert_eq!(n.kind, crate::notify::Kind::Event);
        assert!(
            n.title.starts_with("Circuit breaker tripped"),
            "{}",
            n.title
        );
        assert!(delivery.rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn remediation_list_reports_a_database_error() {
        let pool = unreachable_pool();
        let app = router(test_state(pool).await);
        let request = Request::get("/api/remediations")
            .header(AUTHORIZATION, "Bearer test-viewer")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.oneshot(request).await.unwrap().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[tokio::test]
    async fn explain_is_skipped_when_saturated() {
        use std::{sync::Arc, time::Duration};
        use tokio::{sync::Semaphore, time::timeout};
        let pool = sqlx::PgPool::connect_lazy("postgres://127.0.0.1:1/test").unwrap();
        let mut state = test_state(pool).await;
        state.inference = Some(Arc::new(crate::inference::InferenceClient::new(
            "http://127.0.0.1:1".into(),
            "m".into(),
            None,
            Duration::from_secs(1),
        )));
        let message = bare_kube_message();
        state.explain_slots = Arc::new(Semaphore::new(0));
        crate::ingest::maybe_explain(&state, &message, None);
        assert_eq!(state.metrics.explanation_errors.get(), 1);
        state.explain_slots = Arc::new(Semaphore::new(1));
        crate::ingest::maybe_explain(&state, &message, None);
        assert_eq!(state.explain_slots.available_permits(), 0);
        drop(
            timeout(Duration::from_secs(5), state.explain_slots.acquire())
                .await
                .unwrap()
                .unwrap(),
        );
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn remediation_list_pages() {
        // Own schema: the assertions read the whole table, which other live tests share.
        let schema = format!("list_pages_{}", Uuid::now_v7().simple());
        sqlx::query(&format!("CREATE SCHEMA {schema}"))
            .execute(&live_pool().await)
            .await
            .unwrap();
        let url = std::env::var("DATABASE_URL").expect("DATABASE_URL required");
        let separator = if url.contains('?') { '&' } else { '?' };
        let pool = db::connect(&format!("{url}{separator}options[search_path]={schema}"))
            .await
            .unwrap();
        db::migrate(&pool).await.unwrap();
        let state = test_state(pool).await;
        let now = chrono::Utc::now();
        let older = now - chrono::Duration::milliseconds(1);
        let mut ids = Vec::new();
        // The newest, then two sharing one `created_at`.
        for created_at in [now, older, older] {
            let id = Uuid::now_v7();
            let proposal = ravn_core::RemediationProposal {
                id,
                event_id: Uuid::now_v7(),
                agent_id: ravn_core::AgentId(Uuid::now_v7()),
                host: "list-test".into(),
                template_id: "failed-unit-restart".into(),
                template_version: 1,
                runbook_url: None,
                policy_decision: None,
                risk_tier: ravn_core::RiskTier::Safe,
                params: [("unit".into(), format!("{id}.service"))].into(),
                rationale: "list test".into(),
                created_at,
            };
            assert!(state
                .remediations
                .insert(proposal, String::new())
                .await
                .is_some());
            ids.push(id);
        }
        // Within the tie the larger id comes first.
        ids[1..].sort_by(|a, b| b.cmp(a));
        let app = router(state.clone());
        let list = |query: String| {
            let app = app.clone();
            async move {
                let request = Request::get(format!("/api/remediations?{query}"))
                    .header(AUTHORIZATION, "Bearer test-viewer")
                    .body(Body::empty())
                    .unwrap();
                let response = app.oneshot(request).await.unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                let body = response.into_body().collect().await.unwrap().to_bytes();
                serde_json::from_slice::<Vec<ravn_core::RemediationRecord>>(&body)
                    .unwrap()
                    .into_iter()
                    .map(|r| r.proposal.id)
                    .collect::<Vec<_>>()
            }
        };
        assert_eq!(list("limit=2".into()).await, ids[..2]);
        assert_eq!(list(format!("limit=2&before={}", ids[0])).await, ids[1..]);
        assert_eq!(
            list(format!("limit=2&before={}", ids[1])).await.first(),
            Some(&ids[2])
        );
        assert_eq!(list("limit=0".into()).await, ids[..1]);
        assert_eq!(reject(&state, ids[1]).await, StatusCode::OK);
        let pending = list("pending=true&limit=500".into()).await;
        assert!(pending.contains(&ids[0]) && !pending.contains(&ids[1]));
        assert!(list("limit=3".into()).await.contains(&ids[1]));
        assert!(list(format!("before={}", Uuid::now_v7())).await.is_empty());
        // Both filters together: what `ravn-mcp` sends for its second page.
        let older_pending = list(format!("pending=true&limit=500&before={}", ids[0])).await;
        assert!(older_pending.contains(&ids[2]));
        assert!(!older_pending.contains(&ids[0]) && !older_pending.contains(&ids[1]));
        // The upper clamp.
        for i in 0..501 {
            let proposal = ravn_core::RemediationProposal {
                id: Uuid::now_v7(),
                event_id: Uuid::now_v7(),
                agent_id: ravn_core::AgentId(Uuid::now_v7()),
                host: "list-test".into(),
                template_id: "failed-unit-restart".into(),
                template_version: 1,
                runbook_url: None,
                policy_decision: None,
                risk_tier: ravn_core::RiskTier::Safe,
                params: [("unit".into(), format!("{i}.service"))].into(),
                rationale: "list test".into(),
                created_at: older,
            };
            assert!(state
                .remediations
                .insert(proposal, String::new())
                .await
                .is_some());
        }
        assert_eq!(list("limit=1000".into()).await.len(), 500);
    }

    // ── Alert ingest (#232) ─────────────────────────────────────────────────

    fn webhook_alert(v: serde_json::Value) -> crate::alert::WebhookAlert {
        serde_json::from_value(v).unwrap()
    }

    #[tokio::test]
    async fn agents_cannot_publish_alerts() {
        let pool = sqlx::PgPool::connect_lazy("postgres://127.0.0.1:1/test").unwrap();
        let state = test_state(pool).await;
        let mut event = crate::remediation::tests::alert_event(&[], uuid::Uuid::now_v7());
        event.title = "forged".into();
        let message = ravn_core::Message {
            event,
            explanation: None,
        };
        // No database is reachable: a stored message would have failed with `false`.
        assert!(crate::ingest::persist_message(&state, &message).await);
        assert_eq!(state.metrics.ingest_errors.get(), 1);
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn alert_ingest_dedups_resolves_and_refires() {
        use crate::alert::ingest_alerts;
        use crate::remediation::tests as rem;
        let (admin, pool, name) = rem::migrated_scratch_db().await;
        let mut state = test_state(pool.clone()).await;
        state.events_tx = tokio::sync::broadcast::channel(16).0;
        let mut live = state.events_tx.subscribe();
        let labels = serde_json::json!({"alertname": "DiskFull", "instance": "web-01:9100"});
        let firing = webhook_alert(serde_json::json!({
            "labels": labels, "annotations": {"summary": "/ is 97% full"},
            "startsAt": "2026-12-25T10:00:00Z", "fingerprint": "fp-1"
        }));
        // Resolved without startsAt, as a generic sender may send it.
        let resolved = |fp: &str| {
            webhook_alert(serde_json::json!({
                "labels": labels, "annotations": {"summary": "/ is 97% full"},
                "status": "resolved", "endsAt": "2026-12-25T10:30:00Z", "fingerprint": fp
            }))
        };
        let rows = || async {
            sqlx::query_as::<_, (String, String, Option<String>, String)>(
                "SELECT title, payload->>'status', payload->>'ends_at', payload->>'starts_at' \
                 FROM events WHERE source = 'alert' ORDER BY received_at, id",
            )
            .fetch_all(&pool)
            .await
            .unwrap()
        };
        let mut drain = || {
            let mut titles = Vec::new();
            while let Ok(event) = live.try_recv() {
                titles.push(event.title);
            }
            titles
        };

        let (a, b) = tokio::join!(
            ingest_alerts(&state, "alertmanager", vec![firing.clone()]),
            ingest_alerts(&state, "alertmanager", vec![firing.clone()]),
        );
        a.unwrap();
        b.unwrap();
        let stored = rows().await;
        assert_eq!(stored.len(), 1, "{stored:?}");
        let (title, status, ends, starts) = stored[0].clone();
        assert_eq!(
            (title.as_str(), status.as_str(), ends),
            ("DiskFull: / is 97% full", "firing", None)
        );
        assert_eq!(drain(), ["DiskFull: / is 97% full"]);

        ingest_alerts(&state, "alertmanager", vec![firing.clone()])
            .await
            .unwrap();
        assert_eq!(rows().await.len(), 1);
        assert!(drain().is_empty());

        ingest_alerts(&state, "webhook", vec![resolved("fp-1")])
            .await
            .unwrap();
        let after = rows().await;
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].0, "resolved: DiskFull: / is 97% full");
        assert_eq!(after[0].1, "resolved");
        assert!(after[0].2.is_some());
        assert_eq!(after[0].3, starts, "a resolve keeps the original start");
        assert_eq!(drain(), ["resolved: DiskFull: / is 97% full"]);

        ingest_alerts(&state, "webhook", vec![resolved("fp-1")])
            .await
            .unwrap();
        ingest_alerts(&state, "webhook", vec![resolved("fp-ghost")])
            .await
            .unwrap();
        assert_eq!(rows().await, after);
        assert!(drain().is_empty());

        ingest_alerts(&state, "alertmanager", vec![firing])
            .await
            .unwrap();
        assert_eq!(rows().await.len(), 2);
        assert_eq!(drain(), ["DiskFull: / is 97% full"]);
        drop_scratch(admin, pool, name).await;
    }

    /// A resolved alert resolves its incident; a refire reopens it (#252).
    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn alert_resolve_resolves_incident() {
        use crate::alert::ingest_alerts;
        use crate::remediation::tests as rem;
        let (admin, pool, name) = rem::migrated_scratch_db().await;
        let state = test_state(pool.clone()).await;
        let alert = |status: &str| {
            webhook_alert(serde_json::json!({
                "labels": {"alertname": "DiskFull", "instance": "web-01:9100"},
                "status": status, "startsAt": "2026-12-25T10:00:00Z", "fingerprint": "fp-1"
            }))
        };
        let incident = || async {
            sqlx::query_as::<_, (Uuid, String, Option<String>)>(
                "SELECT id, status, resolved_by FROM incidents",
            )
            .fetch_all(&pool)
            .await
            .unwrap()
        };
        ingest_alerts(&state, "alertmanager", vec![alert("firing")])
            .await
            .unwrap();
        let open = incident().await;
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].1, "open");
        ingest_alerts(&state, "alertmanager", vec![alert("resolved")])
            .await
            .unwrap();
        assert_eq!(
            incident().await,
            [(open[0].0, "resolved".into(), Some("auto".into()))]
        );
        ingest_alerts(&state, "alertmanager", vec![alert("firing")])
            .await
            .unwrap();
        assert_eq!(incident().await, [(open[0].0, "open".into(), None)]);
        drop_scratch(admin, pool, name).await;
    }

    async fn drop_scratch(admin: sqlx::PgPool, pool: sqlx::PgPool, name: String) {
        crate::remediation::tests::drop_scratch_db(admin, pool, name).await;
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn alert_ingest_prepares_only_opted_in() {
        use crate::remediation::tests as rem;
        let (admin, pool, name) = rem::migrated_scratch_db().await;
        let state = test_state(pool.clone()).await;
        state.rules.replace(Rules {
            templates: rem::alert_registry(),
            ..Default::default()
        });
        let agent = uuid::Uuid::now_v7();
        sqlx::query(
            "INSERT INTO agents (agent_id, host, agent_token_hash) VALUES ($1, 'web-01', sha256('t'::bytea))",
        )
        .bind(agent)
        .execute(&pool)
        .await
        .unwrap();
        let alert = |fp: &str, host: &str, opt_in: bool| {
            let mut labels = serde_json::json!({
                "alertname": "UnitFailed", "instance": format!("{host}:9100"), "name": "nginx.service"
            });
            if opt_in {
                labels["ravn_remediate"] = "true".into();
            }
            webhook_alert(serde_json::json!({"labels": labels, "fingerprint": fp}))
        };
        let alerts = vec![
            alert("fp-plain", "web-01", false),
            alert("fp-opt", "web-01", true),
            alert("fp-nohost", "nohost", true),
        ];
        crate::alert::ingest_alerts(&state, "alertmanager", alerts)
            .await
            .unwrap();
        let mut records = Vec::new();
        for _ in 0..50 {
            records = state.remediations.list(50, None, false).await.unwrap();
            if !records.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        // Let any other Prepare finish before counting.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let records = if records.is_empty() {
            records
        } else {
            state.remediations.list(50, None, false).await.unwrap()
        };
        assert_eq!(records.len(), 1, "{records:?}");
        let p = &records[0].proposal;
        assert_eq!(p.template_id, "alert-unit-restart");
        assert_eq!(p.agent_id.0, agent);
        assert_eq!(
            p.params.get("unit").map(String::as_str),
            Some("nginx.service")
        );
        drop_scratch(admin, pool, name).await;
    }

    #[tokio::test]
    async fn alert_webhooks_need_the_alert_token() {
        let paths = ["/webhooks/alertmanager", "/webhooks/generic"];
        let raw = |app: &Router, uri: &str, auth: Option<&str>, body: &str| {
            let mut request = Request::post(uri).header("content-type", "application/json");
            if let Some(token) = auth {
                request = request.header(AUTHORIZATION, format!("Bearer {token}"));
            }
            let request = request.body(Body::from(body.to_string())).unwrap();
            let app = app.clone();
            async move { app.oneshot(request).await.unwrap().status() }
        };
        let pool = sqlx::PgPool::connect_lazy("postgres://127.0.0.1:1/test").unwrap();
        let state = test_state(pool).await;

        // Not configured: 404, also with API auth off as under RAVN_INSECURE_NO_AUTH=1.
        let mut no_auth = state.clone();
        (no_auth.admin_token, no_auth.viewer_token, no_auth.user_auth) = (None, None, None);
        for app in [router(state.clone()), router(no_auth)] {
            for path in paths {
                for auth in [None, Some("test-admin")] {
                    assert_eq!(
                        raw(&app, path, auth, "[]").await,
                        StatusCode::NOT_FOUND,
                        "{path}"
                    );
                }
            }
        }

        let mut state = state;
        state.alert_token = Some("test-alert".into());
        state.ingest_rate_limiter = std::sync::Arc::new(std::sync::Mutex::new(
            crate::state::RateLimiter::new(100., 100.),
        ));
        let app = router(state.clone());
        for path in paths {
            for auth in [None, Some("wrong"), Some("test-admin"), Some("test-viewer")] {
                assert_eq!(
                    raw(&app, path, auth, "[]").await,
                    StatusCode::UNAUTHORIZED,
                    "{path} {auth:?}"
                );
            }
        }
        let ok = Some("test-alert");
        let am = paths[0];
        let generic = paths[1];
        assert_eq!(
            raw(&app, am, ok, r#"{"version":"3","alerts":[]}"#).await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            raw(&app, am, ok, r#"{"version":"4","alerts":[]}"#).await,
            StatusCode::ACCEPTED
        );
        assert_eq!(raw(&app, generic, ok, "[]").await, StatusCode::ACCEPTED);
        assert_eq!(
            raw(&app, generic, ok, "not json").await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(raw(&app, am, ok, "not json").await, StatusCode::BAD_REQUEST);
        let long = format!(r#"{{"labels":{{}},"fingerprint":"{}"}}"#, "f".repeat(129));
        assert_eq!(raw(&app, generic, ok, &long).await, StatusCode::BAD_REQUEST);
        // axum's default 2 MB body limit applies, token or not.
        let big = format!("[{}]", " ".repeat(3 << 20));
        for auth in [None, ok] {
            assert_eq!(
                raw(&app, generic, auth, &big).await,
                StatusCode::PAYLOAD_TOO_LARGE
            );
        }

        state.ingest_rate_limiter = std::sync::Arc::new(std::sync::Mutex::new(
            crate::state::RateLimiter::new(1., 0.),
        ));
        let app = router(state);
        assert_eq!(raw(&app, generic, ok, "[]").await, StatusCode::ACCEPTED);
        assert_eq!(
            raw(&app, generic, ok, "[]").await,
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    // ── Audit export (#255) ─────────────────────────────────────────────────

    async fn audit_get(
        app: &Router,
        query: &str,
        token: &str,
    ) -> (StatusCode, axum::http::HeaderMap, String) {
        let request = Request::get(format!("/api/audit/export?{query}"))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let (parts, body) = response.into_parts();
        let body = body.collect().await.unwrap().to_bytes();
        (
            parts.status,
            parts.headers,
            String::from_utf8(body.to_vec()).unwrap(),
        )
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn audit_export_admin_gets_verifiable_jsonl_and_csv() {
        use chrono::SubsecRound;
        let pool = live_pool().await;
        let app = router(test_state(pool.clone()).await);
        sqlx::query(
            "INSERT INTO remediation_transitions (proposal_id, proposal_created_at, kind, actor)
             VALUES (gen_random_uuid(), now(), 'proposed', 'audit-export-test')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO control_state_audit (actor, old, new) VALUES ('audit-export-test', '{}', '{}')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO silence_audit (actor, silence_id, new)
             VALUES ('audit-export-test', gen_random_uuid(), '{}')",
        )
        .execute(&pool)
        .await
        .unwrap();
        for table in [
            "remediation_transitions",
            "control_state_audit",
            "silence_audit",
        ] {
            for (format, content_type) in [("jsonl", "application/x-ndjson"), ("csv", "text/csv")] {
                let (status, headers, body) = audit_get(
                    &app,
                    &format!("table={table}&format={format}"),
                    "test-admin",
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{table} {format}: {body}");
                assert_eq!(headers[CONTENT_TYPE], content_type);
                assert_eq!(
                    headers[axum::http::header::CONTENT_DISPOSITION],
                    format!("attachment; filename=\"{table}.{format}\"").as_str()
                );
                let ok = crate::audit::verify(&body, None).expect(&body);
                assert!(ok.contains(table), "{ok}");
            }
        }

        // Three rows written by one statement at a unique time a century ago.
        let proposal = Uuid::now_v7();
        let base = Utc::now().trunc_subsecs(6) - chrono::Duration::days(36_525);
        sqlx::query(
            "INSERT INTO remediation_transitions (proposal_id, proposal_created_at, at, kind, actor)
             SELECT $1, $2, $2 + n * interval '1 second', 'proposed', 'audit-range-test'
               FROM generate_series(0, 2) n",
        )
        .bind(proposal)
        .bind(base)
        .execute(&pool)
        .await
        .unwrap();
        let stamp = |t: DateTime<Utc>| t.to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
        let query = format!(
            "table=remediation_transitions&from={}&to={}",
            stamp(base),
            stamp(base + chrono::Duration::seconds(3))
        );
        let (status, _, body) = audit_get(&app, &query, "test-admin").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(crate::audit::verify(&body, None).is_ok(), "{body}");
        let proposals: Vec<String> = body
            .lines()
            .map(|line| {
                let record: crate::audit::ExportRow = serde_json::from_str(line).unwrap();
                let row: serde_json::Value = serde_json::from_str(&record.row).unwrap();
                row["proposal_id"].as_str().unwrap().to_string()
            })
            .collect();
        assert_eq!(proposals, vec![proposal.to_string(); 3]);
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn audit_export_is_admin_only() {
        let mut state = test_state(live_pool().await).await;
        state.agent_lookup = |_, _| Box::pin(async { Ok(Some((Uuid::nil(), "h".into()))) });
        let app = router(state);
        for query in ["table=remediation_transitions", "table=silence_audit"] {
            for token in ["test-viewer", "an-agent"] {
                assert_eq!(
                    audit_get(&app, query, token).await.0,
                    StatusCode::FORBIDDEN,
                    "{query} {token}"
                );
            }
        }
    }

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn audit_export_rejects_bad_input() {
        let app = router(test_state(live_pool().await).await);
        for query in [
            "table=agents",
            "table=remediation_transitions&format=xml",
            "table=remediation_transitions&from=yesterday",
        ] {
            assert_eq!(
                audit_get(&app, query, "test-admin").await.0,
                StatusCode::BAD_REQUEST,
                "{query}"
            );
        }
    }

    #[test]
    fn export_error_status() {
        use crate::audit::ExportError;
        assert_eq!(
            ExportError::TooMany.into_response().status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            ExportError::UnknownTable.into_response().status(),
            StatusCode::BAD_REQUEST
        );
    }
}
