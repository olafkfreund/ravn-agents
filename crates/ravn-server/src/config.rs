//! Runtime configuration for the control plane, sourced from the environment.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;

use anyhow::Context;
use axum::http::HeaderValue;

/// Control-plane configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// Address the HTTP API binds to. `RAVN_BIND`, default `0.0.0.0:8080`.
    pub bind: SocketAddr,
    /// Default tracing filter when `RUST_LOG` is unset. `RAVN_LOG`, default `info`.
    pub log: String,
    /// PostgreSQL connection string. `DATABASE_URL`.
    pub database_url: String,
    /// NATS server URL. `NATS_URL`, default `nats://127.0.0.1:4222`.
    pub nats_url: String,
    /// NATS user and password (#178). `NATS_USER` with `NATS_PASSWORD` or
    /// `NATS_PASSWORD_FILE`; `None` connects without credentials.
    pub nats_auth: Option<(String, String)>,
    /// Bearer token granting full (admin) API access. `RAVN_ADMIN_TOKEN`.
    pub admin_token: Option<String>,
    /// Bearer token granting read-only API access. `RAVN_VIEWER_TOKEN`.
    pub viewer_token: Option<String>,
    /// Bearer token for the alert endpoints (#232). `RAVN_ALERT_TOKEN` or `_FILE`.
    pub alert_token: Option<String>,
    /// Explicit opt-in to allow public binds without API authentication.
    pub insecure_no_auth: bool,
    /// Allow the static admin token on agent command routes during a rolling upgrade.
    pub legacy_agent_auth: bool,
    /// Agent enrollment config (#19). `Some` only when the bootstrap token and
    /// CA cert/key are all provided.
    pub enroll: Option<EnrollConfig>,
    /// Authenticated HTTP ingest config (#57). `Some` enables `/ingest` with
    /// ServiceAccount-token (OIDC/JWKS) validation.
    pub ingest_auth: Option<IngestAuthConfig>,
    /// Kubernetes TokenReview fallback for ingest auth (#102). `Some` lets the
    /// control plane validate agent SA tokens via the cluster API when JWKS
    /// validation is unavailable.
    pub ingest_token_review: Option<TokenReviewConfig>,
    /// Hosts each ingest ServiceAccount may report for (#178).
    /// `RAVN_INGEST_ALLOW`, required when ingest auth is configured.
    pub ingest_allow: IngestAllow,
    /// Enrolled agent ids that may still publish over NATS (#246).
    /// `RAVN_NATS_TRUSTED_IDS`, comma separated; empty by default.
    pub nats_trusted_ids: HashSet<uuid::Uuid>,
    /// Origins that may call the API from a browser (#210). `RAVN_CORS_ORIGINS`,
    /// comma separated; empty: no CORS headers.
    pub cors_origins: Vec<HeaderValue>,
    /// Shared inference endpoint for explaining K8s events (#58). `Some`
    /// enables async explanation generation.
    pub inference: Option<InferenceConfig>,
    /// Portal user authentication via OIDC + RBAC (#26). `Some` enables
    /// OIDC-bearer validation on the API (alongside the static dev tokens).
    pub oidc: Option<OidcConfig>,
    /// Path to the Ed25519 remediation command signing key (#114).
    /// `RAVN_COMMAND_KEY`. Generated and persisted (`0600`) if absent; when
    /// unset entirely, an ephemeral key is used (dev only).
    pub command_key_path: Option<String>,
    /// Directory of *previous* command-signing public keys still trusted during
    /// a rotation overlap window (#150). `RAVN_COMMAND_PREVIOUS_KEYS_DIR`. Each
    /// file is one base64 Ed25519 public key. Empty/absent → no overlap (only the
    /// active key is trusted). Drop the old pubkey here when rotating, remove it
    /// after the window.
    pub command_previous_keys_dir: Option<String>,
    /// Public keys (one base64 key per file) trusted to sign the templates and
    /// the policy file (#244). `RAVN_TEMPLATE_KEYS_DIR`. Set → every template and
    /// the policy file need a valid `<file>.sig`, or the start fails; unset →
    /// not checked (a warning).
    pub template_keys_dir: Option<String>,
    /// Directory of curated remediation templates (#115). `RAVN_TEMPLATES_DIR`,
    /// default `templates`. Missing dir → no proposals.
    pub templates_dir: String,
    /// How long (seconds) a signed command stays valid. `RAVN_COMMAND_TTL_SECS`,
    /// default 300.
    pub command_ttl_secs: i64,
    /// How long (seconds) a proposal may wait for a decision before it expires (#208).
    /// `RAVN_PROPOSAL_TTL_SECS`, default 3600, at least 60.
    pub proposal_ttl_secs: i64,
    /// Least risk tier whose human approval needs a second, different approver
    /// (#245). `RAVN_SECOND_APPROVER_TIER`; `None`: off.
    pub second_approver_tier: Option<ravn_core::RiskTier>,
    /// How long (seconds) after a remediation succeeds the same fault on the
    /// same host counts as a recurrence (#234). `RAVN_REMEDIATION_SOAK_SECS`,
    /// default 900, 60 to 86 400.
    pub soak_secs: i64,
    pub promotion: PromotionConfig,
    /// How long (seconds) a heartbeating agent may report nothing before the
    /// control plane stores an "agent went silent" event (#212).
    /// `RAVN_AGENT_SILENT_SECS`, default 300. `0` turns it off; any other
    /// value below 60 becomes 60.
    pub agent_silent_secs: u64,
    /// Directory for the remediation knowledge base (#118). `RAVN_KB_DIR`. When
    /// unset the KB is disabled (no retrospective writing, recall, or gap
    /// tracking) — P1 behaviour is unchanged.
    pub kb_dir: Option<String>,
    /// Remediation policy engine settings (#116): the per-env policy file plus
    /// the global auto kill switch and circuit-breaker limits.
    pub policy: PolicyConfig,
    /// Outbound notification routing file (#231). `RAVN_NOTIFY_FILE`. Unset:
    /// notifications are off; set but missing or invalid: the start fails.
    pub notify_file: Option<String>,
    /// Capacity of the token bucket rate limiter for HTTP ingest.
    pub rate_limit_capacity: f64,
    /// Refill rate of the token bucket rate limiter for HTTP ingest (tokens/sec).
    pub rate_limit_refill_rate: f64,
    /// Days of events to keep (#211). `RAVN_EVENT_RETENTION_DAYS`, default
    /// 30; `0` keeps events forever. Counted in whole UTC days.
    pub event_retention_days: u32,
}

/// Remediation policy-engine configuration (#116). When no policy file is set,
/// the default (empty) policy makes every match `approve` — P1 behaviour.
#[derive(Debug, Clone)]
pub struct PolicyConfig {
    /// Path to the per-env policy TOML. `RAVN_POLICY_FILE`. Missing file → an
    /// empty (default-deny) policy where everything requires approval.
    pub file: Option<String>,
    /// Fleet-wide kill switch. `RAVN_REMEDIATION_AUTO`, default **off**: when
    /// off, every decision is forced to `approve` regardless of policy. Only
    /// seeds the stored control state on first start; after that change it with
    /// `PUT /api/control` (#169).
    pub auto_enabled: bool,
    /// Blast-radius limits, checked in Postgres (#229):
    /// `RAVN_REMEDIATION_AUTO_MAX` (per-`(host, template)` breaker cap, default
    /// 5), `RAVN_REMEDIATION_AUTO_WINDOW_SECS` (its window, default 300),
    /// `RAVN_REMEDIATION_AUTO_MAX_HOSTS` (other hosts under remediation, default
    /// 5), `RAVN_REMEDIATION_AUTO_MAX_PERCENT` (of the label group, default 25,
    /// 1..=100, `100` = off) and `RAVN_REMEDIATION_AUTO_GROUP_LABEL` (the label
    /// key that forms groups, unset = the whole fleet), and
    /// `RAVN_REMEDIATION_RECUR_MAX` (remediations of one fault on one host
    /// that recurred since its last effective one, default 1, at least 1; #234).
    pub limits: crate::policy::BlastLimits,
}

/// Portal user OIDC + RBAC configuration (#26).
#[derive(Debug, Clone)]
pub struct OidcConfig {
    /// OIDC issuer URL. `RAVN_OIDC_ISSUER` (enables user auth).
    pub issuer: String,
    /// Where to load the IdP JWKS from. `RAVN_OIDC_JWKS_URL` / `_FILE`.
    pub jwks_source: JwksSource,
    /// Expected token audience / OIDC client id. `RAVN_OIDC_AUDIENCE`
    /// (required when OIDC is enabled — audience validation is never skipped).
    pub audience: String,
    /// Public client id the SPA uses for the auth-code+PKCE flow.
    /// `RAVN_OIDC_CLIENT_ID` (defaults to `audience`).
    pub client_id: String,
    /// Claim holding group memberships. `RAVN_OIDC_GROUPS_CLAIM`, default `groups`.
    pub groups_claim: String,
    /// Group granting admin. `RAVN_OIDC_ADMIN_GROUP`.
    pub admin_group: Option<String>,
    /// Group granting operator (approve and reject). `RAVN_OIDC_OPERATOR_GROUP`.
    pub operator_group: Option<String>,
    /// Group required for viewer access. `RAVN_OIDC_VIEWER_GROUP` (optional;
    /// when unset, any authenticated user is a viewer).
    pub viewer_group: Option<String>,
    /// OAuth scopes the SPA requests. `RAVN_OIDC_SCOPES`,
    /// default `openid profile email groups`.
    pub scopes: String,
}

/// Configuration for the shared inference endpoint (#58).
#[derive(Debug, Clone)]
pub struct InferenceConfig {
    /// OpenAI-compatible base URL. `RAVN_INFERENCE_ENDPOINT`
    /// (e.g. `http://inference.svc/v1`).
    pub endpoint: String,
    /// Model name to request. `RAVN_INFERENCE_MODEL`, default `default`.
    pub model: String,
    /// Optional bearer API key. `RAVN_INFERENCE_API_KEY` / `_FILE`.
    pub api_key: Option<String>,
    /// Request timeout in seconds. `RAVN_INFERENCE_TIMEOUT_SECS`, default 30.
    pub timeout_secs: u64,
}

/// Configuration for the authenticated HTTP ingest endpoint (#57).
#[derive(Debug, Clone)]
pub struct IngestAuthConfig {
    /// Expected token issuer (the cluster's OIDC issuer).
    /// `RAVN_INGEST_OIDC_ISSUER`.
    pub issuer: String,
    /// Expected audience on presented tokens. `RAVN_INGEST_AUDIENCE`,
    /// default `ravn`.
    pub audience: String,
    /// Where to load the OIDC JWKS document from: a URL
    /// (`RAVN_INGEST_OIDC_JWKS_URL`) or a local file
    /// (`RAVN_INGEST_OIDC_JWKS_FILE`), fetched at startup and reloaded while
    /// the server runs.
    pub jwks_source: JwksSource,
}

/// Kubernetes TokenReview fallback for ingest auth (#102).
#[derive(Debug, Clone)]
pub struct TokenReviewConfig {
    /// Cluster API base URL. `RAVN_INGEST_TOKENREVIEW_URL`
    /// (`/apis/authentication.k8s.io/v1/tokenreviews` is appended).
    pub api_url: String,
    /// Bearer the control plane authenticates to the API with (needs
    /// `system:auth-delegator`). `RAVN_INGEST_TOKENREVIEW_TOKEN[_FILE]`.
    pub credential: ReviewerCredential,
    /// Optional PEM CA bundle for the cluster API TLS.
    /// `RAVN_INGEST_TOKENREVIEW_CA_FILE`.
    pub ca_pem: Option<String>,
    /// Audience the presented token must be valid for. `RAVN_INGEST_AUDIENCE`,
    /// default `ravn`.
    pub audience: String,
}

#[derive(Clone)]
pub enum ReviewerCredential {
    Inline(String),
    File {
        path: std::path::PathBuf,
        bearer: std::sync::Arc<tokio::sync::Mutex<String>>,
    },
}

impl std::fmt::Debug for ReviewerCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Inline(_) => "Inline([redacted])",
            Self::File { .. } => "File([redacted])",
        })
    }
}

pub fn reviewer_file_bearer(contents: &str) -> anyhow::Result<&str> {
    let bearer = contents.trim();
    anyhow::ensure!(
        !bearer.is_empty() && HeaderValue::from_str(bearer).is_ok(),
        "invalid bearer in RAVN_INGEST_TOKENREVIEW_TOKEN_FILE"
    );
    Ok(bearer)
}

/// `RAVN_CORS_ORIGINS`: exact origins as a browser sends them
/// (`https://portal.example.com`, `http://localhost:5173`). Never a wildcard.
fn parse_cors_origins(raw: Option<&str>) -> anyhow::Result<Vec<HeaderValue>> {
    raw.unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|origin| !origin.is_empty())
        .map(|origin| {
            let authority = origin
                .strip_prefix("https://")
                .or_else(|| origin.strip_prefix("http://"));
            // tower-http compares byte for byte, so an entry a browser never sends is an error.
            anyhow::ensure!(
                authority.is_some_and(is_host_port),
                "RAVN_CORS_ORIGINS entry {origin:?} is not an origin \
                 (http[s]://host[:port] in lower case, no path, no wildcard)"
            );
            Ok(HeaderValue::from_str(origin)?)
        })
        .collect()
}

/// `host` or `host:port` as a browser writes it: a lower-case name or a bracketed IPv6 address.
fn is_host_port(authority: &str) -> bool {
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !port.ends_with(']') => (host, Some(port)),
        _ => (authority, None), // no port; the last `:` of `[::1]` is inside the brackets
    };
    let host_ok = match host.strip_prefix('[').and_then(|v6| v6.strip_suffix(']')) {
        Some(v6) => {
            !v6.contains(|c: char| c.is_ascii_uppercase())
                && v6.parse::<std::net::Ipv6Addr>().is_ok()
        }
        None => {
            !host.is_empty()
                && host
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-'))
        }
    };
    // The round trip refuses `+80`, `080` and an empty port; no browser loads a page from port 0.
    host_ok
        && port.is_none_or(|port| {
            port.parse::<u16>()
                .is_ok_and(|n| n != 0 && n.to_string() == port)
        })
}

/// ServiceAccount `sub` → hosts it may report for; `*` means any host.
pub type IngestAllow = HashMap<String, HashSet<String>>;

/// `RAVN_SECOND_APPROVER_TIER` (#245): unset or empty is off; `guarded` or
/// `dangerous`; anything else refuses to start.
fn second_approver_tier(raw: Option<&str>) -> anyhow::Result<Option<ravn_core::RiskTier>> {
    use ravn_core::RiskTier;
    match raw {
        None | Some("") => Ok(None),
        Some("guarded") => Ok(Some(RiskTier::Guarded)),
        Some("dangerous") => Ok(Some(RiskTier::Dangerous)),
        Some(_) => anyhow::bail!("RAVN_SECOND_APPROVER_TIER must be guarded or dangerous"),
    }
}

/// `RAVN_AGENT_SILENT_SECS` (#212): unset or unparsable is 300, `0` is off,
/// and any other value is at least 60 (a few missed heartbeats must not flap).
fn agent_silent_secs(raw: Option<&str>) -> u64 {
    match raw.and_then(|v| v.parse().ok()).unwrap_or(300) {
        0 => 0,
        secs => secs.max(60),
    }
}

/// Parse `<sub>=<host>[,<host>];<sub>=*`. An `id:<uuid>` element beside the
/// hosts also lets that ServiceAccount report for that enrolled agent id (`*`
/// never does). Missing is an error while ingest
/// auth is on, so the endpoint never fails open.
fn ingest_allow_from_env(
    token: &impl Fn(&str) -> Option<String>,
    ingest_enabled: bool,
) -> anyhow::Result<IngestAllow> {
    let mut allow = IngestAllow::new();
    for entry in token("RAVN_INGEST_ALLOW").unwrap_or_default().split(';') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let (sub, hosts) = entry.split_once('=').unwrap_or((entry, ""));
        let sub = sub.trim();
        let hosts: Vec<&str> = hosts.split(',').map(str::trim).collect();
        anyhow::ensure!(
            !sub.is_empty() && hosts.iter().all(|h| !h.is_empty()),
            "RAVN_INGEST_ALLOW: bad entry {entry:?}, expected <sub>=<host>[,<host>] or <sub>=*"
        );
        anyhow::ensure!(
            hosts.iter().any(|h| !h.starts_with("id:")),
            "RAVN_INGEST_ALLOW: entry {entry:?} lists no host"
        );
        let items = allow.entry(sub.to_string()).or_default();
        for item in hosts {
            items.insert(match item.strip_prefix("id:") {
                Some(id) => {
                    let id = uuid::Uuid::parse_str(id).with_context(|| {
                        format!("RAVN_INGEST_ALLOW: bad agent id in entry {entry:?}")
                    })?;
                    anyhow::ensure!(!id.is_nil(), "RAVN_INGEST_ALLOW: nil agent id in {entry:?}");
                    format!("id:{id}")
                }
                None => item.to_string(),
            });
        }
    }
    anyhow::ensure!(
        !ingest_enabled || !allow.is_empty(),
        "ingest auth is configured, so RAVN_INGEST_ALLOW must list the allowed \
         ServiceAccounts and hosts: <sub>=<host>[,<host>];<sub>=*"
    );
    Ok(allow)
}

/// `RAVN_NATS_TRUSTED_IDS` (#246): enrolled agent ids that may still publish
/// over NATS, comma separated. A bad or nil entry is an error.
fn nats_trusted_ids_from_env(raw: Option<&str>) -> anyhow::Result<HashSet<uuid::Uuid>> {
    raw.unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            let id = uuid::Uuid::parse_str(s)
                .with_context(|| format!("RAVN_NATS_TRUSTED_IDS: {s:?} is not a UUID"))?;
            anyhow::ensure!(!id.is_nil(), "RAVN_NATS_TRUSTED_IDS: nil agent id");
            Ok(id)
        })
        .collect()
}

/// Source of the OIDC JWKS document.
#[derive(Debug, Clone)]
pub enum JwksSource {
    /// Fetch over HTTPS at startup and reload while the server runs.
    Url(String),
    /// Read from a local file (e.g. a mounted ConfigMap), on the same schedule.
    File(String),
}

/// Configuration for the bootstrap-token → mTLS enrollment endpoint (#19).
#[derive(Debug, Clone)]
pub struct EnrollConfig {
    /// Shared bootstrap token agents present to enroll. `RAVN_ENROLL_TOKEN`.
    pub bootstrap_token: String,
    /// PEM CA certificate. Read from the path in `RAVN_CA_CERT`.
    pub ca_cert_pem: String,
    /// PEM CA private key. Read from the path in `RAVN_CA_KEY`.
    pub ca_key_pem: String,
    /// Validity of issued certificates, in days. `RAVN_CERT_TTL_DAYS`, default 90.
    pub cert_ttl_days: i64,
}

fn auth_token(
    name: &str,
    token: &impl Fn(&str) -> Option<String>,
) -> anyhow::Result<Option<String>> {
    if let Some(value) = token(name) {
        return Ok(Some(value));
    }
    let file_key = format!("{name}_FILE");
    let Some(path) = token(&file_key) else {
        return Ok(None);
    };
    let contents = std::fs::read_to_string(path).with_context(|| format!("reading {file_key}"))?;
    let value = contents.trim();
    anyhow::ensure!(!value.is_empty(), "{file_key} contains an empty token");
    Ok(Some(value.to_owned()))
}

/// Both `NATS_USER` and a password, or neither.
fn nats_auth_from_env(
    token: &impl Fn(&str) -> Option<String>,
) -> anyhow::Result<Option<(String, String)>> {
    match (token("NATS_USER"), auth_token("NATS_PASSWORD", token)?) {
        (Some(user), Some(password)) => Ok(Some((user, password))),
        (None, None) => Ok(None),
        _ => anyhow::bail!(
            "set both NATS_USER and NATS_PASSWORD (or NATS_PASSWORD_FILE), or neither"
        ),
    }
}

/// The alert endpoints' token (#232); it must not equal an API token.
fn alert_token_from_env(
    token: &impl Fn(&str) -> Option<String>,
    admin_token: &Option<String>,
    viewer_token: &Option<String>,
) -> anyhow::Result<Option<String>> {
    let alert_token = auth_token("RAVN_ALERT_TOKEN", token)?;
    anyhow::ensure!(
        alert_token.is_none() || (alert_token != *admin_token && alert_token != *viewer_token),
        "RAVN_ALERT_TOKEN must differ from RAVN_ADMIN_TOKEN and RAVN_VIEWER_TOKEN"
    );
    Ok(alert_token)
}

/// Unset is 30 days. A typo must not turn "keep" into "delete": anything
/// that is not a non-negative whole number is an error.
fn event_retention_days(raw: Option<String>) -> anyhow::Result<u32> {
    let Some(raw) = raw else { return Ok(30) };
    raw.trim().parse().with_context(|| {
        format!("RAVN_EVENT_RETENTION_DAYS must be a whole number of days (0 keeps events forever), got {raw:?}")
    })
}

/// `RAVN_PROPOSAL_TTL_SECS`: unset or unparsable means the default; never under a minute.
/// Nor over ten years: Postgres cannot subtract much more than that from `now()`.
fn proposal_ttl_secs(raw: Option<String>) -> i64 {
    raw.and_then(|v| v.parse().ok())
        .unwrap_or(crate::remediation::DEFAULT_PROPOSAL_TTL_SECS)
        .clamp(60, 10 * 365 * 86_400)
}

/// `RAVN_REMEDIATION_SOAK_SECS`: unset or unparsable means the default; a minute
/// to a day, so it cannot be switched off by accident.
fn soak_secs(raw: Option<String>) -> i64 {
    raw.and_then(|v| v.parse().ok())
        .unwrap_or(crate::remediation::DEFAULT_SOAK_SECS)
        .clamp(60, 86_400)
}

#[derive(Debug, Clone, Copy)]
pub struct PromotionConfig {
    pub min_successes: i64,
    pub window_days: i64,
}

impl PromotionConfig {
    pub fn parse(get: impl Fn(&str) -> Option<std::ffi::OsString>) -> anyhow::Result<Self> {
        let setting = |name, default, max| {
            let Some(raw) = get(name) else {
                return Ok(default);
            };
            raw.to_str()
                .and_then(|s| s.trim().parse::<i64>().ok())
                .filter(|n| (1..=max).contains(n))
                .with_context(|| format!("{name} must be an integer from 1 to {max}"))
        };
        Ok(Self {
            min_successes: setting("RAVN_PROMOTION_MIN_SUCCESSES", 10, 1000)?,
            window_days: setting("RAVN_PROMOTION_WINDOW_DAYS", 30, 90)?,
        })
    }
}

fn validate_auth(
    bind: SocketAddr,
    has_admin: bool,
    has_viewer: bool,
    has_oidc: bool,
    insecure: bool,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        bind.ip().is_loopback() || has_admin || has_viewer || has_oidc || insecure,
        "non-loopback RAVN_BIND {bind} requires RAVN_ADMIN_TOKEN or RAVN_VIEWER_TOKEN \
         (or their _FILE variants), or user OIDC. Bind to loopback or explicitly set \
         RAVN_INSECURE_NO_AUTH=1 for development."
    );
    Ok(())
}

impl Config {
    /// Build configuration from environment variables, applying defaults.
    pub fn from_env() -> anyhow::Result<Self> {
        let bind = std::env::var("RAVN_BIND").unwrap_or_else(|_| "0.0.0.0:8080".to_string());
        let bind: SocketAddr = bind
            .parse()
            .with_context(|| format!("RAVN_BIND is not a valid socket address: {bind:?}"))?;

        let log = std::env::var("RAVN_LOG").unwrap_or_else(|_| "info".to_string());

        let database_url = std::env::var("DATABASE_URL")
            .context("DATABASE_URL must be set (PostgreSQL connection string)")?;

        let nats_url =
            std::env::var("NATS_URL").unwrap_or_else(|_| "nats://127.0.0.1:4222".to_string());

        let token = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        let nats_auth = nats_auth_from_env(&token)?;
        let admin_token = auth_token("RAVN_ADMIN_TOKEN", &token)?;
        let viewer_token = auth_token("RAVN_VIEWER_TOKEN", &token)?;
        let alert_token = alert_token_from_env(&token, &admin_token, &viewer_token)?;
        let insecure_no_auth = token("RAVN_INSECURE_NO_AUTH").as_deref() == Some("1");

        let enroll = Self::enroll_from_env(&token)?;
        let ingest_auth = Self::ingest_auth_from_env(&token)?;
        let ingest_token_review = Self::token_review_from_env(&token)?;
        let ingest_allow = ingest_allow_from_env(
            &token,
            ingest_auth.is_some() || ingest_token_review.is_some(),
        )?;
        let nats_trusted_ids =
            nats_trusted_ids_from_env(token("RAVN_NATS_TRUSTED_IDS").as_deref())?;
        let cors_origins = parse_cors_origins(token("RAVN_CORS_ORIGINS").as_deref())?;
        let inference = Self::inference_from_env(&token)?;
        let oidc = Self::oidc_from_env(&token)?;
        let command_key_path = token("RAVN_COMMAND_KEY");
        let command_previous_keys_dir = token("RAVN_COMMAND_PREVIOUS_KEYS_DIR");
        let template_keys_dir = token("RAVN_TEMPLATE_KEYS_DIR");
        let templates_dir = token("RAVN_TEMPLATES_DIR").unwrap_or_else(|| "templates".to_string());
        let command_ttl_secs = std::env::var("RAVN_COMMAND_TTL_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(300)
            .max(1);
        let proposal_ttl_secs = proposal_ttl_secs(std::env::var("RAVN_PROPOSAL_TTL_SECS").ok());
        let second_approver_tier =
            second_approver_tier(token("RAVN_SECOND_APPROVER_TIER").as_deref())?;
        let soak_secs = soak_secs(std::env::var("RAVN_REMEDIATION_SOAK_SECS").ok());
        let agent_silent_secs =
            agent_silent_secs(std::env::var("RAVN_AGENT_SILENT_SECS").ok().as_deref());
        let kb_dir = token("RAVN_KB_DIR");

        let notify_file = token("RAVN_NOTIFY_FILE");
        let policy = PolicyConfig {
            file: token("RAVN_POLICY_FILE"),
            // Off unless explicitly enabled — the kill switch defaults closed.
            auto_enabled: matches!(
                std::env::var("RAVN_REMEDIATION_AUTO").ok().as_deref(),
                Some("1" | "true" | "yes" | "on")
            ),
            limits: crate::policy::BlastLimits {
                max_auto: std::env::var("RAVN_REMEDIATION_AUTO_MAX")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(5)
                    .max(1),
                window: std::time::Duration::from_secs(
                    std::env::var("RAVN_REMEDIATION_AUTO_WINDOW_SECS")
                        .ok()
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(300)
                        .max(1),
                ),
                max_hosts: std::env::var("RAVN_REMEDIATION_AUTO_MAX_HOSTS")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(5)
                    .max(1),
                max_percent: std::env::var("RAVN_REMEDIATION_AUTO_MAX_PERCENT")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(25)
                    .clamp(1, 100),
                max_recurred: std::env::var("RAVN_REMEDIATION_RECUR_MAX")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(1)
                    .max(1),
                group_label: token("RAVN_REMEDIATION_AUTO_GROUP_LABEL"),
            },
        };

        let rate_limit_capacity = std::env::var("RAVN_INGEST_RATE_LIMIT_CAPACITY")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(100.0);

        let rate_limit_refill_rate = std::env::var("RAVN_INGEST_RATE_LIMIT_REFILL_RATE")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(10.0);

        let event_retention_days = event_retention_days(token("RAVN_EVENT_RETENTION_DAYS"))?;

        validate_auth(
            bind,
            admin_token.is_some(),
            viewer_token.is_some(),
            oidc.is_some(),
            insecure_no_auth,
        )?;

        Ok(Self {
            bind,
            log,
            database_url,
            nats_url,
            nats_auth,
            admin_token,
            viewer_token,
            alert_token,
            insecure_no_auth,
            legacy_agent_auth: token("RAVN_LEGACY_AGENT_AUTH").as_deref() == Some("1"),
            enroll,
            ingest_auth,
            ingest_token_review,
            ingest_allow,
            nats_trusted_ids,
            cors_origins,
            inference,
            oidc,
            command_key_path,
            command_previous_keys_dir,
            template_keys_dir,
            templates_dir,
            command_ttl_secs,
            proposal_ttl_secs,
            second_approver_tier,
            soak_secs,
            promotion: PromotionConfig::parse(|name| std::env::var_os(name))?,
            agent_silent_secs,
            kb_dir,
            policy,
            notify_file,
            rate_limit_capacity,
            rate_limit_refill_rate,
            event_retention_days,
        })
    }

    /// Assemble the TokenReview fallback config; `None` when no API URL is set.
    fn token_review_from_env(
        token: &impl Fn(&str) -> Option<String>,
    ) -> anyhow::Result<Option<TokenReviewConfig>> {
        let Some(api_url) = token("RAVN_INGEST_TOKENREVIEW_URL") else {
            return Ok(None);
        };
        let credential = match token("RAVN_INGEST_TOKENREVIEW_TOKEN").filter(|t| !t.is_empty()) {
            Some(token) => ReviewerCredential::Inline(token),
            None => {
                let path = token("RAVN_INGEST_TOKENREVIEW_TOKEN_FILE").context(
                    "RAVN_INGEST_TOKENREVIEW_URL set but no credential — set RAVN_INGEST_TOKENREVIEW_TOKEN or _TOKEN_FILE"
                )?;
                let contents = std::fs::read_to_string(&path)
                    .context("reading RAVN_INGEST_TOKENREVIEW_TOKEN_FILE")?;
                ReviewerCredential::File {
                    path: path.into(),
                    bearer: std::sync::Arc::new(tokio::sync::Mutex::new(
                        reviewer_file_bearer(&contents)?.to_owned(),
                    )),
                }
            }
        };
        let ca_pem =
            match token("RAVN_INGEST_TOKENREVIEW_CA_FILE") {
                Some(path) => Some(std::fs::read_to_string(&path).with_context(|| {
                    format!("reading RAVN_INGEST_TOKENREVIEW_CA_FILE at {path}")
                })?),
                None => None,
            };
        let audience = token("RAVN_INGEST_AUDIENCE").unwrap_or_else(|| "ravn".to_string());
        Ok(Some(TokenReviewConfig {
            api_url,
            credential,
            ca_pem,
            audience,
        }))
    }

    /// Assemble portal OIDC config; `None` (disabled) when no issuer is set.
    fn oidc_from_env(
        token: &impl Fn(&str) -> Option<String>,
    ) -> anyhow::Result<Option<OidcConfig>> {
        let Some(issuer) = token("RAVN_OIDC_ISSUER") else {
            return Ok(None);
        };
        let jwks_source = match (token("RAVN_OIDC_JWKS_URL"), token("RAVN_OIDC_JWKS_FILE")) {
            (Some(url), None) => JwksSource::Url(url),
            (None, Some(path)) => JwksSource::File(path),
            (Some(_), Some(_)) => {
                anyhow::bail!("set only one of RAVN_OIDC_JWKS_URL or RAVN_OIDC_JWKS_FILE")
            }
            (None, None) => anyhow::bail!(
                "RAVN_OIDC_ISSUER set but no JWKS source — set RAVN_OIDC_JWKS_URL or RAVN_OIDC_JWKS_FILE"
            ),
        };
        // Audience is mandatory: skipping it would let a token minted for a
        // different relying party at the same issuer authenticate here
        // (audience confusion). Fail closed rather than silently disable it.
        let audience = token("RAVN_OIDC_AUDIENCE").context(
            "RAVN_OIDC_ISSUER is set but RAVN_OIDC_AUDIENCE is not — set the expected token \
             audience (the OIDC client id); audience validation must not be skipped",
        )?;
        let client_id = token("RAVN_OIDC_CLIENT_ID").unwrap_or_else(|| audience.clone());
        let groups_claim = token("RAVN_OIDC_GROUPS_CLAIM").unwrap_or_else(|| "groups".to_string());
        let admin_group = token("RAVN_OIDC_ADMIN_GROUP");
        let operator_group = token("RAVN_OIDC_OPERATOR_GROUP");
        let viewer_group = token("RAVN_OIDC_VIEWER_GROUP");
        let scopes =
            token("RAVN_OIDC_SCOPES").unwrap_or_else(|| "openid profile email groups".to_string());
        Ok(Some(OidcConfig {
            issuer,
            jwks_source,
            audience,
            client_id,
            groups_claim,
            admin_group,
            operator_group,
            viewer_group,
            scopes,
        }))
    }

    /// Assemble inference config; `None` (disabled) when no endpoint is set.
    fn inference_from_env(
        token: &impl Fn(&str) -> Option<String>,
    ) -> anyhow::Result<Option<InferenceConfig>> {
        let Some(endpoint) = token("RAVN_INFERENCE_ENDPOINT") else {
            return Ok(None);
        };
        let model = token("RAVN_INFERENCE_MODEL").unwrap_or_else(|| "default".to_string());
        let api_key = match token("RAVN_INFERENCE_API_KEY") {
            Some(k) => Some(k),
            None => match token("RAVN_INFERENCE_API_KEY_FILE") {
                Some(path) => Some(
                    std::fs::read_to_string(&path)
                        .with_context(|| format!("reading RAVN_INFERENCE_API_KEY_FILE at {path}"))?
                        .trim()
                        .to_string(),
                ),
                None => None,
            },
        };
        let timeout_secs = std::env::var("RAVN_INFERENCE_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(30);
        Ok(Some(InferenceConfig {
            endpoint,
            model,
            api_key,
            timeout_secs,
        }))
    }

    /// Assemble ingest-auth config. Enabled only when the issuer *and* a JWKS
    /// source are set; an issuer with no JWKS source is a misconfiguration.
    fn ingest_auth_from_env(
        token: &impl Fn(&str) -> Option<String>,
    ) -> anyhow::Result<Option<IngestAuthConfig>> {
        let issuer = token("RAVN_INGEST_OIDC_ISSUER");
        let jwks_source = match (
            token("RAVN_INGEST_OIDC_JWKS_URL"),
            token("RAVN_INGEST_OIDC_JWKS_FILE"),
        ) {
            (Some(url), None) => Some(JwksSource::Url(url)),
            (None, Some(path)) => Some(JwksSource::File(path)),
            (Some(_), Some(_)) => {
                anyhow::bail!(
                    "set only one of RAVN_INGEST_OIDC_JWKS_URL or RAVN_INGEST_OIDC_JWKS_FILE"
                )
            }
            (None, None) => None,
        };

        match (issuer, jwks_source) {
            (None, None) => Ok(None),
            (Some(issuer), Some(jwks_source)) => {
                let audience =
                    token("RAVN_INGEST_AUDIENCE").unwrap_or_else(|| "ravn".to_string());
                Ok(Some(IngestAuthConfig { issuer, audience, jwks_source }))
            }
            _ => anyhow::bail!(
                "incomplete ingest-auth config: set RAVN_INGEST_OIDC_ISSUER and one of RAVN_INGEST_OIDC_JWKS_URL / RAVN_INGEST_OIDC_JWKS_FILE (or none)"
            ),
        }
    }

    /// Assemble enrollment config from the environment. Enrollment is enabled
    /// only when the bootstrap token *and* both CA file paths are set; if some
    /// but not all are present, that's a misconfiguration and we error.
    fn enroll_from_env(
        token: &impl Fn(&str) -> Option<String>,
    ) -> anyhow::Result<Option<EnrollConfig>> {
        // The token may be given inline or, preferably, via a file (a systemd
        // credential) so it never lands in the Nix store or process env.
        let bootstrap = match token("RAVN_ENROLL_TOKEN") {
            Some(t) => Some(t),
            None => match token("RAVN_ENROLL_TOKEN_FILE") {
                Some(path) => Some(
                    std::fs::read_to_string(&path)
                        .with_context(|| format!("reading RAVN_ENROLL_TOKEN_FILE at {path}"))?
                        .trim()
                        .to_string(),
                ),
                None => None,
            },
        };
        let ca_cert_path = token("RAVN_CA_CERT");
        let ca_key_path = token("RAVN_CA_KEY");

        match (bootstrap, ca_cert_path, ca_key_path) {
            (None, None, None) => Ok(None),
            (Some(bootstrap_token), Some(cert_path), Some(key_path)) => {
                let ca_cert_pem = std::fs::read_to_string(&cert_path)
                    .with_context(|| format!("reading RAVN_CA_CERT at {cert_path}"))?;
                let ca_key_pem = std::fs::read_to_string(&key_path)
                    .with_context(|| format!("reading RAVN_CA_KEY at {key_path}"))?;
                let cert_ttl_days = std::env::var("RAVN_CERT_TTL_DAYS")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(90);
                Ok(Some(EnrollConfig { bootstrap_token, ca_cert_pem, ca_key_pem, cert_ttl_days }))
            }
            _ => anyhow::bail!(
                "incomplete enrollment config: set all of RAVN_ENROLL_TOKEN, RAVN_CA_CERT, RAVN_CA_KEY (or none)"
            ),
        }
    }
}

/// Returns `true` when `RAVN_AIRGAPPED=1` (or `true`/`yes`/`on`) is set.
///
/// In air-gapped mode the server refuses to make any outbound network calls
/// on startup (e.g. JWKS URL fetches).  All external documents must be
/// supplied as local files or already-mounted credentials.
pub fn is_airgapped() -> bool {
    matches!(
        std::env::var("RAVN_AIRGAPPED").ok().as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::auth::tests::review_stub;
    use axum::{
        http::{HeaderMap, StatusCode},
        routing::post,
        Json,
    };
    use serde_json::{json, Value};
    use std::{
        fs,
        path::Path,
        sync::{Arc, Mutex},
    };

    const REVIEWER_A: &str = "synthetic-reviewer-A";
    const REVIEWER_B: &str = "synthetic-reviewer-B";
    const AGENT: &str = "synthetic-agent";
    const SUBJECT: &str = "system:serviceaccount:ravn:agent";

    fn review_config(vars: &[(&str, &str)]) -> anyhow::Result<Option<TokenReviewConfig>> {
        Config::token_review_from_env(&|key| {
            vars.iter()
                .find(|(name, _)| *name == key)
                .map(|(_, v)| v.to_string())
        })
    }

    fn file_validator(url: &str, path: &Path) -> crate::auth::TokenReviewValidator {
        let cfg = review_config(&[
            ("RAVN_INGEST_TOKENREVIEW_URL", url),
            ("RAVN_INGEST_TOKENREVIEW_TOKEN_FILE", path.to_str().unwrap()),
            ("RAVN_INGEST_AUDIENCE", "test-audience"),
        ])
        .unwrap()
        .unwrap();
        validator(cfg)
    }

    fn validator(cfg: TokenReviewConfig) -> crate::auth::TokenReviewValidator {
        let debug = format!("{cfg:?}");
        assert!(!debug.contains(REVIEWER_A) && !debug.contains(AGENT));
        crate::auth::TokenReviewValidator::new(
            &cfg.api_url,
            cfg.credential,
            cfg.ca_pem.as_deref(),
            cfg.audience,
        )
        .unwrap()
    }

    fn review_response(accepted: bool) -> (StatusCode, Json<Value>) {
        let status = if accepted {
            StatusCode::OK
        } else {
            StatusCode::UNAUTHORIZED
        };
        (
            status,
            Json(json!({"status": {"authenticated": true, "user": {"username": SUBJECT}}})),
        )
    }

    fn generation(headers: &HeaderMap) -> char {
        match headers["authorization"]
            .to_str()
            .unwrap()
            .strip_prefix("Bearer ")
        {
            Some(REVIEWER_A) => 'A',
            Some(REVIEWER_B) => 'B',
            _ => panic!("unexpected reviewer authorization"),
        }
    }

    #[tokio::test]
    async fn token_review_rotated_file() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for (generation, bearer) in [("A", REVIEWER_A), ("B", REVIEWER_B)] {
            fs::create_dir(root.join(generation)).unwrap();
            fs::write(root.join(generation).join("token"), format!("{bearer}\n")).unwrap();
        }
        symlink("A", root.join("..data")).unwrap();
        symlink("..data/token", root.join("token")).unwrap();

        let seen = Arc::new(Mutex::new(Vec::new()));
        let requests = seen.clone();
        let url = review_stub(post(move |headers: HeaderMap, Json(body): Json<Value>| {
            let requests = requests.clone();
            async move {
                let mut requests = requests.lock().unwrap();
                let reviewer = generation(&headers);
                let accepted = reviewer == if requests.is_empty() { 'A' } else { 'B' };
                requests.push((reviewer, body));
                review_response(accepted)
            }
        }))
        .await;
        let validator = file_validator(&url, &root.join("token"));
        assert_eq!(validator.validate(AGENT).await.unwrap().sub, SUBJECT);
        symlink("B", root.join("..data_tmp")).unwrap();
        fs::rename(root.join("..data_tmp"), root.join("..data")).unwrap();
        let rotated = validator.validate(AGENT).await;
        assert!(rotated.is_ok(), "rotated reviewer should authenticate");
        assert_eq!(rotated.unwrap().sub, SUBJECT);
        assert_eq!(validator.validate(AGENT).await.unwrap().sub, SUBJECT);
        let requests = seen.lock().unwrap();
        let expected = ['A', 'A', 'B', 'B'];
        assert_eq!(requests.len(), expected.len());
        for ((reviewer, body), generation) in requests.iter().zip(expected) {
            assert_eq!(*reviewer, generation);
            assert!(body == &requests[0].1);
            assert!(body["spec"] == json!({"token": AGENT, "audiences": ["test-audience"]}));
        }
    }

    #[test]
    fn token_review_startup_requires_usable_file_only_when_enabled() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        let file = ("RAVN_INGEST_TOKENREVIEW_TOKEN_FILE", path.to_str().unwrap());
        let url = ("RAVN_INGEST_TOKENREVIEW_URL", "http://localhost");
        assert!(review_config(&[file]).unwrap().is_none());
        assert!(review_config(&[url]).is_err());
        for contents in [None, Some(" \n"), Some("bad\nheader")] {
            if let Some(contents) = contents {
                fs::write(&path, contents).unwrap();
            }
            assert!(review_config(&[url, file]).is_err());
        }
        fs::write(&path, REVIEWER_A).unwrap();
        let cfg = review_config(&[url, file, ("RAVN_INGEST_TOKENREVIEW_TOKEN", "")])
            .unwrap()
            .unwrap();
        assert!(matches!(cfg.credential, ReviewerCredential::File { .. }));
    }

    #[tokio::test]
    async fn token_review_inline_precedes_unreadable_file_and_never_retries() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let calls = seen.clone();
        let url = review_stub(post(move |headers: HeaderMap| {
            calls.lock().unwrap().push(generation(&headers));
            async { StatusCode::UNAUTHORIZED }
        }))
        .await;
        let dir = tempfile::tempdir().unwrap();
        let cfg = review_config(&[
            ("RAVN_INGEST_TOKENREVIEW_URL", &url),
            ("RAVN_INGEST_TOKENREVIEW_TOKEN", REVIEWER_A),
            (
                "RAVN_INGEST_TOKENREVIEW_TOKEN_FILE",
                dir.path().to_str().unwrap(),
            ),
        ])
        .unwrap()
        .unwrap();
        assert!(validator(cfg).validate(AGENT).await.is_err());
        assert_eq!(*seen.lock().unwrap(), ['A']);
    }

    #[tokio::test]
    async fn token_review_concurrent_rejections_share_the_replacement() {
        use tokio::sync::{Barrier, Notify};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        fs::write(&path, REVIEWER_A).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let calls = seen.clone();
        let both = Arc::new(Barrier::new(2));
        let refreshed = Arc::new(Notify::new());
        let file = path.clone();
        let url = review_stub(post(move |headers: HeaderMap, Json(body): Json<Value>| {
            let reviewer = generation(&headers);
            assert!(body["spec"] == json!({"token": AGENT, "audiences": ["test-audience"]}));
            let index = {
                let mut calls = calls.lock().unwrap();
                calls.push(reviewer);
                calls.len()
            };
            let (both, refreshed, file) = (both.clone(), refreshed.clone(), file.clone());
            async move {
                if reviewer == 'A' {
                    both.wait().await;
                    if index == 2 {
                        refreshed.notified().await;
                    }
                    return review_response(false);
                }
                if index == 3 {
                    // The delayed 401 can succeed only by reusing the shared cache.
                    fs::remove_file(file).unwrap();
                    refreshed.notify_one();
                }
                review_response(true)
            }
        }))
        .await;
        let validator = file_validator(&url, &path);
        fs::write(&path, REVIEWER_B).unwrap();
        let (one, two) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(validator.validate(AGENT), validator.validate(AGENT))
        })
        .await
        .expect("concurrent reviews should finish");
        for result in [one, two, validator.validate(AGENT).await] {
            assert_eq!(result.unwrap().sub, SUBJECT);
        }
        assert_eq!(*seen.lock().unwrap(), ['A', 'A', 'B', 'B', 'B']);
    }

    #[tokio::test]
    async fn token_review_unusable_replacements_recover_and_second_401_ends_retry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        fs::write(&path, REVIEWER_A).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let calls = seen.clone();
        let url = review_stub(post(move |headers: HeaderMap| {
            let reviewer = generation(&headers);
            let mut calls = calls.lock().unwrap();
            let accepted = reviewer == 'B' && calls.contains(&'B');
            calls.push(reviewer);
            async move { review_response(accepted) }
        }))
        .await;
        let validator = file_validator(&url, &path);
        for replacement in [Some(REVIEWER_A), None, Some(" \n"), Some("bad\nheader")] {
            match replacement {
                Some(contents) => fs::write(&path, contents).unwrap(),
                None => fs::remove_file(&path).unwrap(),
            }
            assert!(validator.validate(AGENT).await.is_err());
            assert_eq!(std::mem::take(&mut *seen.lock().unwrap()), ['A']);
        }
        fs::write(&path, REVIEWER_B).unwrap();
        assert!(validator.validate(AGENT).await.is_err());
        assert_eq!(*seen.lock().unwrap(), ['A', 'B']);
        assert_eq!(validator.validate(AGENT).await.unwrap().sub, SUBJECT);
        assert_eq!(*seen.lock().unwrap(), ['A', 'B', 'B']);
    }

    #[tokio::test]
    async fn token_review_other_responses_keep_the_cached_bearer() {
        use axum::http::header::LOCATION;
        for (status, body) in [
            (StatusCode::FORBIDDEN, "{}"),
            (StatusCode::TEMPORARY_REDIRECT, "{}"),
            (StatusCode::OK, "{"),
            (StatusCode::OK, r#"{"status":{"authenticated":false}}"#),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("token");
            fs::write(&path, REVIEWER_A).unwrap();
            let seen = Arc::new(Mutex::new(Vec::new()));
            let calls = seen.clone();
            let url = review_stub(post(move |headers: HeaderMap| {
                calls.lock().unwrap().push(generation(&headers));
                async move {
                    (
                        status,
                        [(LOCATION, "/apis/authentication.k8s.io/v1/tokenreviews")],
                        body,
                    )
                }
            }))
            .await;
            let validator = file_validator(&url, &path);
            fs::write(&path, REVIEWER_B).unwrap();
            for _ in 0..2 {
                assert!(validator.validate(AGENT).await.is_err());
            }
            assert_eq!(*seen.lock().unwrap(), ['A', 'A']);
        }
    }

    #[tokio::test]
    async fn token_review_transport_failure_sends_one_request() {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = calls.clone();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                socket.read_exact(&mut [0; 1]).await.unwrap();
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                // Close before sending any HTTP response.
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        fs::write(&path, REVIEWER_A).unwrap();
        let validator = file_validator(&url, &path);
        fs::write(&path, REVIEWER_B).unwrap();
        assert!(validator.validate(AGENT).await.is_err());
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn event_retention_days_default_zero_and_garbage() {
        assert_eq!(event_retention_days(None).unwrap(), 30);
        for (raw, days) in [("0", 0), ("90", 90), (" 7 ", 7)] {
            assert_eq!(
                event_retention_days(Some(raw.into())).unwrap(),
                days,
                "{raw:?}"
            );
        }
        for raw in ["30d", "-1", "1.5"] {
            let error = format!("{:#}", event_retention_days(Some(raw.into())).unwrap_err());
            assert!(
                error.contains("RAVN_EVENT_RETENTION_DAYS"),
                "{raw:?}: {error}"
            );
        }
    }

    #[test]
    fn proposal_ttl_defaults_and_has_a_floor() {
        let ttl = |raw: Option<&str>| proposal_ttl_secs(raw.map(str::to_string));
        assert_eq!(ttl(None), 3600);
        assert_eq!(ttl(Some("soon")), 3600);
        assert_eq!(ttl(Some("5400")), 5400);
        assert_eq!(ttl(Some("5")), 60);
        assert_eq!(ttl(Some("-1")), 60);
        assert_eq!(ttl(Some("9223372036854775807")), 315_360_000);
    }

    #[test]
    fn promotion_config_defaults_bounds_and_invalid_settings() {
        let defaults = PromotionConfig::parse(|_| None).unwrap();
        assert_eq!((defaults.min_successes, defaults.window_days), (10, 30));
        for (key, max) in [
            ("RAVN_PROMOTION_MIN_SUCCESSES", 1000),
            ("RAVN_PROMOTION_WINDOW_DAYS", 90),
        ] {
            let parse = |raw: &str| PromotionConfig::parse(|k| (k == key).then(|| raw.into()));
            for good in ["1".into(), max.to_string()] {
                assert!(parse(&good).is_ok());
            }
            for bad in ["", "-1", "0", "1.2", "many", &(max + 1).to_string()] {
                assert!(parse(bad).unwrap_err().to_string().contains(key));
            }
        }
    }

    #[test]
    fn soak_secs_defaults_and_is_clamped() {
        let soak = |raw: Option<&str>| soak_secs(raw.map(str::to_string));
        assert_eq!(soak(None), 900);
        assert_eq!(soak(Some("soon")), 900);
        assert_eq!(soak(Some("1800")), 1800);
        assert_eq!(soak(Some("5")), 60);
        assert_eq!(soak(Some("999999")), 86_400);
    }

    #[test]
    fn auth_required_for_public_bind() {
        let bind = "0.0.0.0:8080".parse().unwrap();
        assert!(validate_auth(bind, false, false, false, false).is_err());
        assert!(validate_auth(bind, true, false, false, false).is_ok());
        assert!(validate_auth(bind, false, true, false, false).is_ok());
        assert!(validate_auth(bind, false, false, true, false).is_ok());
        assert!(validate_auth(bind, false, false, false, true).is_ok());
        assert!(validate_auth("[::]:8080".parse().unwrap(), false, false, false, false).is_err());
    }

    #[test]
    fn second_approver_tier_parses_and_refuses_others() {
        use ravn_core::RiskTier;
        assert_eq!(second_approver_tier(None).unwrap(), None);
        assert_eq!(second_approver_tier(Some("")).unwrap(), None);
        assert_eq!(
            second_approver_tier(Some("guarded")).unwrap(),
            Some(RiskTier::Guarded)
        );
        assert_eq!(
            second_approver_tier(Some("dangerous")).unwrap(),
            Some(RiskTier::Dangerous)
        );
        for raw in ["safe", "x"] {
            let error = second_approver_tier(Some(raw)).unwrap_err().to_string();
            assert!(
                error.contains("RAVN_SECOND_APPROVER_TIER"),
                "{raw:?}: {error}"
            );
        }
    }

    #[test]
    fn agent_silent_secs_parses() {
        assert_eq!(agent_silent_secs(None), 300);
        assert_eq!(agent_silent_secs(Some("x")), 300);
        assert_eq!(agent_silent_secs(Some("0")), 0);
        assert_eq!(agent_silent_secs(Some("10")), 60);
        assert_eq!(agent_silent_secs(Some("900")), 900);
    }

    #[test]
    fn loopback_allows_no_auth() {
        for bind in ["127.0.0.1:8080", "[::1]:8080"] {
            assert!(validate_auth(bind.parse().unwrap(), false, false, false, false).is_ok());
        }
    }

    #[test]
    fn cors_origins_are_validated() {
        assert!(parse_cors_origins(None).unwrap().is_empty());
        assert!(parse_cors_origins(Some("")).unwrap().is_empty());
        let good =
            " https://portal.example.com, http://localhost:5173,,http://[::1]:5173,http://[::1] ";
        assert_eq!(
            parse_cors_origins(Some(good)).unwrap(),
            [
                "https://portal.example.com",
                "http://localhost:5173",
                "http://[::1]:5173",
                "http://[::1]"
            ]
        );
        for bad in [
            "*",
            "https://*.example.com",
            "https://portal.example.com/",
            "https://portal.example.com/app",
            "https://Portal.example.com",
            "portal.example.com",
            "null",
            "https://",
            "https://user@portal.example.com",
            "https://:",
            "https://portal.example.com:",
            "https://portal.example.com:abc",
            "https://portal.example.com:080",
            "https://portal.example.com:0",
            "https://portal.example.com:99999",
            "http://a:1:2",
            "http://[::1",
            "http://[zz]",
            "http://[::A]",
            "http://a[b]",
        ] {
            let error = parse_cors_origins(Some(bad)).unwrap_err().to_string();
            assert!(error.contains(bad), "{bad}: {error}");
        }
        let error = parse_cors_origins(Some("https://portal.example.com,*"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("\"*\""), "{error}");
    }

    #[test]
    fn ingest_allow_parses_and_fails_closed() {
        let parse = |value: &str, enabled| {
            let value = value.to_string();
            ingest_allow_from_env(
                &|_: &str| Some(value.clone()).filter(|v| !v.is_empty()),
                enabled,
            )
        };
        let allow = parse("system:serviceaccount:ravn:c=prod, dr ;sa:n=*;", true).unwrap();
        assert_eq!(allow.len(), 2);
        assert_eq!(
            allow["system:serviceaccount:ravn:c"],
            ["prod", "dr"].map(String::from).into()
        );
        assert_eq!(allow["sa:n"], ["*"].map(String::from).into());
        // Split at the first `=` only.
        assert!(parse("a=b=c", true).unwrap()["a"].contains("b=c"));
        for bad in ["sa", "=prod", "sa=", "sa=a,", "ok=x;broken"] {
            assert!(parse(bad, true).is_err(), "{bad}");
        }
        let id = "0198C0DE-0000-7000-8000-000000000001";
        let allow = parse(&format!("sa=prod,id:{id}"), true).unwrap();
        let canonical = format!("id:{}", id.to_lowercase());
        assert_eq!(allow["sa"], ["prod".to_string(), canonical].into());
        // A bad UUID, and an id with no host, would silently do nothing.
        for bad in [
            "sa=prod,id:nope",
            "sa=prod,id:",
            &format!("sa=id:{id}"),
            "sa=prod,id:00000000-0000-0000-0000-000000000000",
        ] {
            assert!(parse(bad, true).is_err(), "{bad}");
        }
        assert!(parse("", true).is_err(), "required while ingest auth is on");
        assert!(parse("", false).unwrap().is_empty());
    }

    #[test]
    fn nats_trusted_ids_parse_and_fail_closed() {
        assert!(nats_trusted_ids_from_env(None).unwrap().is_empty());
        assert!(nats_trusted_ids_from_env(Some(" , ")).unwrap().is_empty());
        let [a, b] = [uuid::Uuid::now_v7(), uuid::Uuid::now_v7()];
        let ids = nats_trusted_ids_from_env(Some(&format!(" {a} ,{b},"))).unwrap();
        assert_eq!(ids, [a, b].into());
        let error = nats_trusted_ids_from_env(Some(&format!("{a},nope")))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("RAVN_NATS_TRUSTED_IDS") && error.contains("\"nope\""),
            "{error}"
        );
        assert!(nats_trusted_ids_from_env(Some(&uuid::Uuid::nil().to_string())).is_err());
    }

    #[test]
    fn nats_auth_needs_both_or_neither() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("password");
        std::fs::write(&path, " from-file\n").unwrap();
        let file = path.display().to_string();
        let auth = |vars: &[(&str, &str)]| {
            nats_auth_from_env(&|k: &str| {
                vars.iter()
                    .find(|(name, _)| *name == k)
                    .map(|(_, v)| v.to_string())
            })
        };
        assert_eq!(auth(&[]).unwrap(), None);
        let plain = auth(&[("NATS_USER", "u"), ("NATS_PASSWORD", "p")]).unwrap();
        assert_eq!(plain, Some(("u".into(), "p".into())));
        let from_file = auth(&[("NATS_USER", "u"), ("NATS_PASSWORD_FILE", &file)]).unwrap();
        assert_eq!(from_file, Some(("u".into(), "from-file".into())));
        for one in [
            ("NATS_USER", "u"),
            ("NATS_PASSWORD", "p"),
            ("NATS_PASSWORD_FILE", &file),
        ] {
            assert!(auth(&[one]).is_err(), "{}", one.0);
        }
    }

    #[test]
    fn alert_token_must_differ_from_api_tokens() {
        let (admin, viewer) = (Some("a".to_string()), Some("v".to_string()));
        let alert = |value: Option<&str>| {
            alert_token_from_env(
                &|k: &str| {
                    (k == "RAVN_ALERT_TOKEN")
                        .then(|| value.map(str::to_string))
                        .flatten()
                },
                &admin,
                &viewer,
            )
        };
        assert!(alert(Some("a")).is_err());
        assert!(alert(Some("v")).is_err());
        assert_eq!(alert(Some("x")).unwrap().as_deref(), Some("x"));
        assert_eq!(alert(None).unwrap(), None);
    }

    #[test]
    fn reads_trimmed_token_file_unless_plain_token_set() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        for name in ["RAVN_ADMIN_TOKEN", "RAVN_VIEWER_TOKEN"] {
            let file_key = format!("{name}_FILE");
            let file_env = |k: &str| (k == file_key).then(|| path.display().to_string());
            std::fs::write(&path, " file-value\n").unwrap();
            assert_eq!(
                auth_token(name, &file_env).unwrap().as_deref(),
                Some("file-value")
            );
            std::fs::write(&path, "\n").unwrap();
            assert!(auth_token(name, &file_env).is_err());
            std::fs::remove_file(&path).unwrap();
            assert!(auth_token(name, &file_env).is_err());
            let both = |k: &str| {
                (k == name)
                    .then(|| "plain".to_string())
                    .or_else(|| file_env(k))
            };
            assert_eq!(auth_token(name, &both).unwrap().as_deref(), Some("plain"));
        }
    }

    #[test]
    fn oidc_operator_group() {
        let oidc = |operator: Option<&str>| {
            let operator = operator.map(str::to_string);
            Config::oidc_from_env(&|k: &str| match k {
                "RAVN_OIDC_ISSUER" => Some("https://idp.test".into()),
                "RAVN_OIDC_JWKS_URL" => Some("https://idp.test/jwks".into()),
                "RAVN_OIDC_AUDIENCE" => Some("ravn".into()),
                "RAVN_OIDC_OPERATOR_GROUP" => operator.clone(),
                _ => None,
            })
            .unwrap()
            .unwrap()
        };
        assert_eq!(
            oidc(Some("ravn-ops")).operator_group.as_deref(),
            Some("ravn-ops")
        );
        assert_eq!(oidc(None).operator_group, None);
    }
}
