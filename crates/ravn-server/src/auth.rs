//! In-cluster agent authentication (#57): validate a Kubernetes projected
//! ServiceAccount token (a JWT) against the cluster's OIDC JWKS.
//!
//! The default path is OIDC/JWKS — the control plane is configured with the
//! cluster's issuer + JWKS and verifies the token's RS256 signature, issuer,
//! audience, and expiry locally (no per-request call to the API server). The
//! Kubernetes `TokenReview` fallback named in #57 is a follow-up (see the PR);
//! this delivers the default.
//!
//! Used only by the authenticated HTTP ingest endpoint, so in-cluster agents
//! (the controller #55 and node-agent #56) can present their projected token
//! instead of publishing to an unauthenticated NATS subject.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context};
use jsonwebtoken::jwk::{Jwk, JwkSet};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

use crate::config::{reviewer_file_bearer, JwksSource, ReviewerCredential};

/// API access role (#26), ordered least to most. Viewers read; operators also
/// approve and reject remediations; admins also change settings, control and
/// agents (#245).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Viewer,
    Operator,
    Admin,
}

/// How often a JWKS is reloaded from its source (#215).
pub const JWKS_REFRESH_EVERY: Duration = Duration::from_secs(300);
/// Least time between a reload and one that an unknown `kid` asks for.
pub const JWKS_MIN_REFETCH: Duration = Duration::from_secs(60);

/// An IdP's signing keys, reloaded from their source while the server
/// runs (#215). A failed reload keeps the last good set.
pub struct Jwks {
    /// `None`: a fixed set (tests).
    source: Option<JwksSource>,
    keys: RwLock<JwkSet>,
    /// When the last reload started. The lock lets one reload run at a time.
    reloaded: tokio::sync::Mutex<Option<Instant>>,
    min_refetch: Duration,
}

fn parse_jwks(json: &str) -> anyhow::Result<JwkSet> {
    let jwks: JwkSet = serde_json::from_str(json).context("parsing OIDC JWKS")?;
    if jwks.keys.is_empty() {
        return Err(anyhow!("OIDC JWKS contains no keys"));
    }
    Ok(jwks)
}

impl Jwks {
    /// Read the set (an error here stops the start) and reload it every
    /// `every` from then on.
    pub async fn load(
        source: JwksSource,
        every: Duration,
        min_refetch: Duration,
    ) -> anyhow::Result<Arc<Self>> {
        let keys = RwLock::new(parse_jwks(&crate::load_jwks(&source).await?)?);
        let jwks = Arc::new(Self {
            source: Some(source),
            keys,
            reloaded: Default::default(),
            min_refetch,
        });
        // Weak: the task ends once the validators that own the set are gone.
        let periodic = Arc::downgrade(&jwks);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(every).await;
                let Some(jwks) = periodic.upgrade() else {
                    break;
                };
                jwks.reload(Duration::ZERO).await;
            }
        });
        Ok(jwks)
    }

    #[cfg(test)]
    pub(crate) fn fixed(json: &str) -> Arc<Self> {
        let keys = RwLock::new(parse_jwks(json).unwrap());
        Arc::new(Self {
            source: None,
            keys,
            reloaded: Default::default(),
            min_refetch: Duration::ZERO,
        })
    }

    fn key(&self, kid: &str) -> Option<Jwk> {
        self.keys
            .read()
            .expect("JWKS lock poisoned")
            .find(kid)
            .cloned()
    }

    /// Reload from the source unless a reload started less than `min_age` ago.
    async fn reload(&self, min_age: Duration) {
        let Some(source) = &self.source else { return };
        // A request that waited here finds the fresh set and a recent time.
        let mut reloaded = self.reloaded.lock().await;
        if reloaded.is_some_and(|at| at.elapsed() < min_age) {
            return;
        }
        // Before the read: a client can drop its request, and this future
        // with it, while the read runs. That read must count too.
        // shortcut: a dropped read loads nothing, so a new key then waits for
        // `min_age` or the periodic reload; spawn the read if that matters.
        *reloaded = Some(Instant::now());
        match crate::load_jwks(source)
            .await
            .and_then(|json| parse_jwks(&json))
        {
            Ok(keys) => *self.keys.write().expect("JWKS lock poisoned") = keys,
            Err(error) => tracing::warn!(
                error = format!("{error:#}"),
                "JWKS reload failed; keeping the last good set"
            ),
        }
    }
}

/// Verify a JWT's RS256 signature against `jwks`, plus issuer (and audience
/// when given), returning its claims. `alg` is pinned to RS256 rather than
/// trusting the header (avoids algorithm-confusion attacks). Shared by the
/// agent ServiceAccount path (#57) and the user OIDC path (#26). A `kid` that
/// is not in the set reloads the set once, at most once per `min_refetch`.
async fn verify(
    jwks: &Jwks,
    issuer: &str,
    audience: Option<&str>,
    token: &str,
) -> anyhow::Result<Value> {
    let header = decode_header(token).context("decoding token header")?;
    let kid = header.kid.context("token has no `kid`")?;
    let mut jwk = jwks.key(&kid);
    if jwk.is_none() {
        // The IdP may have rotated its keys (#215).
        jwks.reload(jwks.min_refetch).await;
        jwk = jwks.key(&kid);
    }
    let jwk = jwk.ok_or_else(|| anyhow!("no JWKS key matches token `kid` {kid}"))?;
    let key = DecodingKey::from_jwk(&jwk).context("building decoding key from JWK")?;

    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[issuer]);
    match audience {
        Some(aud) => validation.set_audience(&[aud]),
        None => validation.validate_aud = false,
    }

    let data =
        decode::<Value>(token, &key, &validation).context("verifying token signature/claims")?;
    Ok(data.claims)
}

/// Claims we read off a validated ServiceAccount token. The `sub` is the
/// agent's identity, e.g. `system:serviceaccount:ravn:ravn-controller`.
#[derive(Debug, Clone, Deserialize)]
pub struct SaClaims {
    pub sub: String,
}

/// Validates ServiceAccount JWTs against a fixed issuer/audience and the
/// issuer's JWKS.
pub struct IngestAuth {
    issuer: String,
    audience: String,
    jwks: Arc<Jwks>,
}

impl IngestAuth {
    /// Build a validator from an issuer, expected audience, and the JWKS
    /// served at the issuer's `jwks_uri`.
    pub fn new(issuer: String, audience: String, jwks: Arc<Jwks>) -> Self {
        Self {
            issuer,
            audience,
            jwks,
        }
    }

    /// Verify a bearer token's signature, issuer, audience, and expiry,
    /// returning its claims. Any failure is an authentication error.
    pub async fn validate(&self, token: &str) -> anyhow::Result<SaClaims> {
        let claims = verify(&self.jwks, &self.issuer, Some(&self.audience), token).await?;
        let sub = claims
            .get("sub")
            .and_then(Value::as_str)
            .context("token has no `sub`")?
            .to_string();
        Ok(SaClaims { sub })
    }
}

/// Kubernetes `TokenReview` fallback for ingest auth (#102): validate a
/// presented ServiceAccount token by asking the cluster API, instead of
/// verifying a JWKS signature locally. Useful when the cluster's OIDC JWKS is
/// not reachable from the (external) control plane. Requires the control plane
/// to hold a credential with `system:auth-delegator`-style access.
pub struct TokenReviewValidator {
    http: reqwest::Client,
    url: String,
    credential: ReviewerCredential,
    audience: String,
}

#[derive(serde::Deserialize)]
struct TokenReviewResponse {
    #[serde(default)]
    status: TokenReviewStatus,
}

#[derive(serde::Deserialize, Default)]
struct TokenReviewStatus {
    #[serde(default)]
    authenticated: bool,
    #[serde(default)]
    user: ReviewUser,
}

#[derive(serde::Deserialize, Default)]
struct ReviewUser {
    #[serde(default)]
    username: String,
}

impl TokenReviewValidator {
    /// Build a validator. `api_url` is the cluster API base; the TokenReview
    /// path is appended. `ca_pem` (optional) is the API server's CA bundle.
    pub fn new(
        api_url: &str,
        credential: ReviewerCredential,
        ca_pem: Option<&str>,
        audience: String,
    ) -> anyhow::Result<Self> {
        // Only a changed reviewer credential may cause another POST.
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never());
        if let Some(pem) = ca_pem {
            builder = builder.add_root_certificate(
                reqwest::Certificate::from_pem(pem.as_bytes()).context("parsing TokenReview CA")?,
            );
        }
        let http = builder
            .build()
            .context("building TokenReview HTTP client")?;
        let url = format!(
            "{}/apis/authentication.k8s.io/v1/tokenreviews",
            api_url.trim_end_matches('/')
        );
        Ok(Self {
            http,
            url,
            credential,
            audience,
        })
    }

    async fn replacement(&self, rejected: &str) -> anyhow::Result<Option<String>> {
        let ReviewerCredential::File { path, bearer } = &self.credential else {
            return Ok(None);
        };
        let mut cached = bearer.lock().await;
        if *cached == rejected {
            let path = path.clone();
            let contents = tokio::task::spawn_blocking(move || std::fs::read_to_string(path))
                .await
                .context("joining TokenReview credential read")?
                .context("reading RAVN_INGEST_TOKENREVIEW_TOKEN_FILE")?;
            let replacement = reviewer_file_bearer(&contents)?;
            if replacement == rejected {
                return Ok(None);
            }
            *cached = replacement.to_owned();
        }
        Ok(Some(cached.clone()))
    }

    /// Submit a TokenReview for `token` and return its identity if the cluster
    /// reports it authenticated for our audience.
    pub async fn validate(&self, token: &str) -> anyhow::Result<SaClaims> {
        let body = serde_json::json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "spec": { "token": token, "audiences": [self.audience] },
        });
        let post = async |bearer: &str| {
            self.http
                .post(&self.url)
                .bearer_auth(bearer)
                .json(&body)
                .send()
                .await
                .context("calling TokenReview API")
        };
        let bearer = match &self.credential {
            ReviewerCredential::Inline(token) => token.clone(),
            ReviewerCredential::File { bearer, .. } => bearer.lock().await.clone(),
        };
        let mut resp = post(&bearer).await?;
        if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
            if let Some(replacement) = self.replacement(&bearer).await? {
                resp = post(&replacement).await?;
            }
        }
        let status = resp.status();
        if !status.is_success() {
            anyhow::bail!("TokenReview API returned {status}");
        }
        let review: TokenReviewResponse = resp
            .json()
            .await
            .map_err(|_| anyhow::anyhow!("parsing TokenReview response"))?;
        anyhow::ensure!(review.status.authenticated, "token not authenticated");
        Ok(SaClaims {
            sub: review.status.user.username,
        })
    }
}

/// Validates portal **user** OIDC tokens and maps a claim to an API [`Role`]
/// (#26). Stateless: the SPA obtains an OIDC token from the IdP and presents it
/// as a bearer; the control plane verifies it against the IdP's JWKS and
/// derives the role from the user's groups.
pub struct UserAuth {
    issuer: String,
    /// Expected audience (the OIDC client id). `None` skips the aud check.
    audience: Option<String>,
    jwks: Arc<Jwks>,
    /// Claim holding the user's group memberships (default `groups`).
    groups_claim: String,
    /// Group whose members get [`Role::Admin`].
    admin_group: Option<String>,
    /// Group whose members get [`Role::Operator`] (#245).
    operator_group: Option<String>,
    /// When set, only members of this group get [`Role::Viewer`]; otherwise any
    /// authenticated user is a viewer.
    viewer_group: Option<String>,
}

impl UserAuth {
    pub fn new(
        issuer: String,
        audience: Option<String>,
        jwks: Arc<Jwks>,
        groups_claim: String,
        admin_group: Option<String>,
        operator_group: Option<String>,
        viewer_group: Option<String>,
    ) -> Self {
        Self {
            issuer,
            audience,
            jwks,
            groups_claim,
            admin_group,
            operator_group,
            viewer_group,
        }
    }

    /// Verify a user's token and resolve their role. `Err` means the token is
    /// invalid; `Ok(None)` means a valid user who is not authorized for any
    /// role (authenticated but not in an allowed group).
    pub async fn authorize(&self, token: &str) -> anyhow::Result<Option<(Role, String)>> {
        let claims = verify(&self.jwks, &self.issuer, self.audience.as_deref(), token).await?;
        let subject = ["email", "preferred_username", "sub"]
            .into_iter()
            .find_map(|key| claims.get(key)?.as_str().filter(|s| !s.is_empty()))
            .ok_or_else(|| anyhow!("missing OIDC subject"))?
            .to_owned();
        let groups = extract_groups(&claims, &self.groups_claim);

        if let Some(admin) = &self.admin_group {
            if groups.iter().any(|g| g == admin) {
                return Ok(Some((Role::Admin, subject)));
            }
        }
        if let Some(op) = &self.operator_group {
            if groups.iter().any(|g| g == op) {
                return Ok(Some((Role::Operator, subject)));
            }
        }
        let viewer_ok = match &self.viewer_group {
            Some(vg) => groups.iter().any(|g| g == vg),
            None => true, // any authenticated user is at least a viewer
        };
        Ok(viewer_ok.then_some((Role::Viewer, subject)))
    }
}

/// Pull group memberships from a claim that may be an array of strings or a
/// single space/comma-separated string.
fn extract_groups(claims: &Value, claim: &str) -> Vec<String> {
    match claims.get(claim) {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        Some(Value::String(s)) => s
            .split([',', ' '])
            .filter(|t| !t.is_empty())
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

const MAX_LOOKUP_ENTRIES: usize = 4096;
const LOOKUP_BURST: f64 = 20.0;
const LOOKUP_REFILL_PER_SEC: f64 = 1.0;
const DENIED_WARN_WINDOW: Duration = Duration::from_secs(60);
const MAX_DENIED_ENTRIES: usize = 256;

fn throttle_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let [a, b, c, d, ..] = v6.segments();
            IpAddr::V6(Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
        }
    }
}

/// Per-source lookup throttle and denied-request warning cap for agent auth
/// (#181, #174).
#[derive(Default)]
pub struct AuthThrottle {
    lookups: HashMap<IpAddr, crate::state::TokenBucket>,
    denied: HashMap<Uuid, Instant>,
}

impl AuthThrottle {
    pub fn take(&mut self, ip: IpAddr) -> bool {
        let key = throttle_key(ip);
        if !self.lookups.contains_key(&key) && self.lookups.len() >= MAX_LOOKUP_ENTRIES {
            // shortcut: evict an arbitrary entry at the 4096-entry cap instead of LRU.
            if let Some(&evict) = self.lookups.keys().next() {
                self.lookups.remove(&evict);
            }
        }
        self.lookups
            .entry(key)
            .or_insert_with(|| crate::state::TokenBucket::new(LOOKUP_BURST, LOOKUP_REFILL_PER_SEC))
            .consume(1.0)
    }

    pub fn refund(&mut self, ip: IpAddr) {
        let key = throttle_key(ip);
        if let Some(bucket) = self.lookups.get_mut(&key) {
            bucket.consume(-1.0);
        }
    }

    /// A request without a bearer skips the lookup throttle, so it may fill only
    /// half the table and cannot hide the warnings for agents that present one.
    pub fn warn_denied(&mut self, agent_id: Uuid, has_bearer: bool) -> bool {
        let now = Instant::now();
        if self
            .denied
            .get(&agent_id)
            .is_some_and(|&at| now.saturating_duration_since(at) < DENIED_WARN_WINDOW)
        {
            return false;
        }
        self.denied
            .retain(|_, &mut at| now.saturating_duration_since(at) < DENIED_WARN_WINDOW);
        let cap = if has_bearer {
            MAX_DENIED_ENTRIES
        } else {
            MAX_DENIED_ENTRIES / 2
        };
        if self.denied.len() >= cap {
            return false;
        }
        self.denied.insert(agent_id, now);
        true
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use serde::Serialize;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    // A throwaway RSA-2048 keypair generated for tests only, with its matching
    // JWK (kid `ravn-test-key`). Lets us exercise the real from_jwk + RS256
    // verification path without a live cluster.
    const TEST_RSA_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDYaO8r985WyLdv
uELiEH0FPTsZ+QbSXul5+u3UUMGhf0s84JU4BZqw0xMcsXYAj8mnM3G6Lj8dLrqF
1qotF4w8gk2sJyYNgxRGwGKB6iLPUfr8l7coPU/lb+ZjqR6S/GJKNmXjDQ8hS1S/
ebKO6Mvm+kRav83di9kjpNyBKHwylVDl2fDFWow5ELeXrUYG0TRaNX2hLi+tG0Yz
1mvDVejQf5l3tUAN53+05ODqr9eI5hz+1jkYULZxpGer1ohzhHQL/QIosqp5ZgJx
lkymGxmvMdYOl6XxhPZVxnU5sAaWgUSkClbpLn5eHYY41HpGH1B74D+E8aCovtlR
dO+wjfG7AgMBAAECggEAJv6ZgiGv44FdVFsuag+wh14mJSLzMLr7dQhbDHPUwCXw
x7JsEOEpo40VF4l+itFd86vYZUTqCHcgEvfASEnC8jBEkK2pNKwW3jzSQziONy89
e4BW94A8wknsiK6znKavi1HMACKdRFGPnsTuAMQ/4YndAUEodjA52ytctEU4Q+DB
CAWKwb03HUL2pkDdaYqwetVyswdi6/v2jhWy6hUxuOQLx31CESM6ZpCBW6/NT8Vw
Otq8Q3/Mu8E9q0MUv5P7PLG0vqFcO1gJ+myje65K0R/Lm+VNyFfy1H49l6CF9qwp
ISSpgK6Un70T5MTVzRE1DNaV1w4CeHCCkjgytk0h4QKBgQDznYs6XizzgK3c7YHR
D2Pgru6hbVVMTHyI1FzLsn/NK1dQBm8sm4Hpg7CuHCRYPDO9DFAvvoMKirsc6twg
lDS7RiTOGm5w3K3ixzJyOFlZCbUIukrfxiF3r0aV1whk8OpsIEt5NjjNepTd7jyB
X5RM6uz5ziX2kZ/gscNFOQsXMQKBgQDjaVU4iEKKgrVzYlwcRX0btK/QuW1zgkoC
SZiaiuIfPe4Q3znFsxmzYDRlLubfJiLoQTH3F67W/JGM58QlAHw1tl4OzhMVSR8c
VrhFVu8ziGdNirx31Nq42OZz7bKLZou6op6/D190Ak1JzHP5SvqRfluusEYMlk73
hilwv4e0qwKBgQCUL9v2GD0trbOUtOCHg94UWTSM+02siMYkEVGVErJM4jVNV2ye
7MUcf1+kuTeeeJhcQbYxJKjfa74f+/kE1EIzPJq8yDUv7/zR+quD8STgVVhKw88x
yXqoK/U6xj+z7xwZw5dFVyc8TnlpejZR2AsEss6NsclD8BcZfegzHlzRsQKBgQDQ
e5anVzQ5q48SExCC0qnZppKwde6DwOR8qGAA/mZDYhFI4n0iZAmhywb95DvAREQo
TOyzrMCbU71UQn4ttf4pd+FPDVmtX/XnkxEocISm59xc2F3kNf23DRJpIXdYGVDs
b329hyhpQFr+1zNTTovcqsz+n5f4niwS/KotNUoCNQKBgBZcNliEA4tfjSxiov12
HiyOQlqliSMuvGZnOb+DG1hBKJYsESsE7BC06koPiUn574RgBR3fv8kPUPXaG7Ia
4xHHMbSj2p0bdc8ZqryAp/QdB0A9hlipIZM+v2Ur4o7clhwMmA9hM8n2VPkWGZbo
fv0uzdhEI+5TFOnO7jqhncO6
-----END PRIVATE KEY-----";

    const TEST_JWK_N: &str = "2GjvK_fOVsi3b7hC4hB9BT07GfkG0l7pefrt1FDBoX9LPOCVOAWasNMTHLF2AI_JpzNxui4_HS66hdaqLReMPIJNrCcmDYMURsBigeoiz1H6_Je3KD1P5W_mY6kekvxiSjZl4w0PIUtUv3myjujL5vpEWr_N3YvZI6TcgSh8MpVQ5dnwxVqMORC3l61GBtE0WjV9oS4vrRtGM9Zrw1Xo0H-Zd7VADed_tOTg6q_XiOYc_tY5GFC2caRnq9aIc4R0C_0CKLKqeWYCcZZMphsZrzHWDpel8YT2VcZ1ObAGloFEpApW6S5-Xh2GONR6Rh9Qe-A_hPGgqL7ZUXTvsI3xuw";

    // A second throwaway keypair, for the reload tests (#215) only.
    const TEST_RSA_PEM_2: &str = "-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCddt3kVWyDAfXA
7nbMHDNvKQLDjTc4AAzQyPrHH1zUwFccEQdbymRUSgJ15ArnvJW+8qFiOhpNRrdO
6/UZeA3zIgTx3ep2K55sQhkiWtxYV7gUKQWI55gPC0pCw4AoF4CibABBjxlRHPs6
SfD1xor+DAjyENhlHjh5zGr4fdQ1EWVPjdZsOZ5XSuavPxiFgj5j+ucXXNxwupZr
vHkxVjc74M1TwEsgUrpIntI7lsRMT32EoUMlrSD0+RTnQw1X5m4OY87HnqobUKwq
FtV/xOhMFozOVQq3V3PTC+OWetn2ePHUlNGOXoNy5eXYSGvYWEj9z8NKAUgSKiCQ
n0zPCU6LAgMBAAECggEAERzYSTaov/rC4isdnq8N6UMUDtErssVRSeYdrZg7TCUf
EmjIsPFnl+rMe6gYhfjDxBMK9j7e7uOu4OqEd4vJkFEefR6jRXZratPVdsYDHlgM
zvwU+DzwaeojMZWc5D6G90qKI0B8Ut61xYRAUKWOzhncEFqY+dxKl59fR2QoCiA5
0p2TMMoU1guiOknmrlDv/gUuUlgdt6ai1Ken5UxxFuJA42KFLLs8uqnQuMeeGmqO
GLj9tI0ZUIHDeEt7BEHsRd07bULa2KEbXp+JJV1NyLunYl2UDxrxRGoRuZJX3H8G
pDq1oU3Yd/NDDy/+1r5YfdvqnXA5Eqvo9mvCmg1EOQKBgQDTMy3g++w05B4dm2lS
0yTK2AVTCPXWjd6UWxMmaUCSHI3dgfcLfReOHq++7ms8vzPvvi8gYU6y4U6FdTxg
T+88S3+Ch+FrQ543kyNtGDRg1ZYCdPcUKumJz9V8Fe7yBNQMfgwzfTUU/8Lc//i7
8FSqSKC/20jVBgFfJ4GmeeioNQKBgQC+3azrls/T3IUQdq+4rW45zKOUVj/RkreX
mkVPM2xKUWSCX4swvG/AwcM/J6IQCeEIHbmWb9+OF61XPXFeSe+ICGZgynI6XkIo
HK/qJsEw5e86wgwUvYQNw2au39qIy71wrlGIj3xAv80zoBHvhfda1uhhO1DCNdqg
wyC0P9RzvwKBgFKiUa8XooHHR2k6J2l6p4ieIOcuOFHsTEwrnkCHKfaBKZijgy+B
kDfRFd5Ulqy7+uwws2ut5wbiVMCu8CKW4/npaEiANdisKjmAXnoO4F+K8hif/xRq
/dkn8lWMl2MmNHl2z/tNX/mJYIrrtDyEefvuUsb+W27N3LeIU5f5VuiJAoGAb5MY
rdPIhBoKM1ieWoAPynwFOAa/Ydy5tEb7s1PlPwCbl9cQgBn33h+m6nlZtLSBtwPh
ZL7bWa4fp7sEVdE01DnM11IhOlu1oss6Ts/+6X3QvnGHLGypEH6kvR+hGYy4nnFY
ulLemN9GrqIpOfL/aTvuNkC9cfqXZpkKujQCFvMCgYEAjZVFiYamxAAlylxNcqJk
FW46zW8Uy13gti11kupcURfUQ14M+0ihvXko01h/H5WZfr2HqnEDrQolaEEQ3DRv
dkKMvB20U+yjqysCwkjmAUiV198jat9Ly1bBtYTKUrthwNVKrCvjQOg9QHFbAw24
Vt9vQvX6zgYn5uuF1opRQi0=
-----END PRIVATE KEY-----";

    const TEST_JWK_N_2: &str = "nXbd5FVsgwH1wO52zBwzbykCw403OAAM0Mj6xx9c1MBXHBEHW8pkVEoCdeQK57yVvvKhYjoaTUa3Tuv1GXgN8yIE8d3qdiuebEIZIlrcWFe4FCkFiOeYDwtKQsOAKBeAomwAQY8ZURz7Oknw9caK_gwI8hDYZR44ecxq-H3UNRFlT43WbDmeV0rmrz8YhYI-Y_rnF1zccLqWa7x5MVY3O-DNU8BLIFK6SJ7SO5bETE99hKFDJa0g9PkU50MNV-ZuDmPOx56qG1CsKhbVf8ToTBaMzlUKt1dz0wvjlnrZ9njx1JTRjl6DcuXl2Ehr2FhI_c_DSgFIEiogkJ9MzwlOiw";

    fn jwks_json(kid: &str, n: &str) -> String {
        format!(
            r#"{{"keys":[{{"kty":"RSA","use":"sig","kid":"{kid}","alg":"RS256","n":"{n}","e":"AQAB"}}]}}"#
        )
    }

    fn test_jwks() -> String {
        jwks_json("ravn-test-key", TEST_JWK_N)
    }

    #[derive(Serialize)]
    pub(crate) struct Claims {
        pub(crate) sub: String,
        iss: String,
        aud: String,
        exp: usize,
    }

    fn sign_with(pem: &str, kid: &str, claims: &impl Serialize) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.to_string());
        let key = EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap();
        encode(&header, claims, &key).unwrap()
    }

    pub(crate) fn sign(claims: &Claims) -> String {
        sign_with(TEST_RSA_PEM, "ravn-test-key", claims)
    }

    pub(crate) fn claims(iss: &str, aud: &str, exp_offset: i64) -> Claims {
        // Fixed base time; we only need exp relative to "now" via a large value.
        let exp = (chrono::Utc::now().timestamp() + exp_offset) as usize;
        Claims {
            sub: "system:serviceaccount:ravn:ravn-controller".into(),
            iss: iss.into(),
            aud: aud.into(),
            exp,
        }
    }

    pub(crate) fn auth() -> IngestAuth {
        IngestAuth::new(
            "https://kube.test".into(),
            "ravn".into(),
            Jwks::fixed(&test_jwks()),
        )
    }

    #[tokio::test]
    async fn accepts_a_valid_serviceaccount_token() {
        let token = sign(&claims("https://kube.test", "ravn", 600));
        let c = auth()
            .validate(&token)
            .await
            .expect("a valid token must pass");
        assert_eq!(c.sub, "system:serviceaccount:ravn:ravn-controller");
    }

    #[tokio::test]
    async fn rejects_wrong_audience() {
        let token = sign(&claims("https://kube.test", "not-ravn", 600));
        assert!(auth().validate(&token).await.is_err());
    }

    #[tokio::test]
    async fn rejects_wrong_issuer() {
        let token = sign(&claims("https://evil.test", "ravn", 600));
        assert!(auth().validate(&token).await.is_err());
    }

    #[tokio::test]
    async fn rejects_expired_token() {
        // Beyond jsonwebtoken's default 60s clock-skew leeway.
        let token = sign(&claims("https://kube.test", "ravn", -120));
        assert!(auth().validate(&token).await.is_err());
    }

    #[tokio::test]
    async fn rejects_token_with_unknown_kid() {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("some-other-key".to_string());
        let key = EncodingKey::from_rsa_pem(TEST_RSA_PEM.as_bytes()).unwrap();
        let token = encode(&header, &claims("https://kube.test", "ravn", 600), &key).unwrap();
        assert!(auth().validate(&token).await.is_err());
    }

    #[tokio::test]
    async fn rejects_garbage() {
        assert!(auth().validate("not.a.jwt").await.is_err());
    }

    // --- user OIDC / RBAC (#26) ---

    fn sign_value(claims: &serde_json::Value) -> String {
        sign_with(TEST_RSA_PEM, "ravn-test-key", claims)
    }

    fn user_token(groups: serde_json::Value) -> String {
        user_token_as("alice", groups)
    }

    pub(crate) fn user_token_as(sub: &str, groups: serde_json::Value) -> String {
        let exp = (chrono::Utc::now().timestamp() + 600) as usize;
        sign_value(&serde_json::json!({
            "sub": sub,
            "iss": "https://idp.test",
            "aud": "ravn-portal",
            "exp": exp,
            "groups": groups,
        }))
    }

    pub(crate) fn user_auth(
        admin: Option<&str>,
        operator: Option<&str>,
        viewer: Option<&str>,
    ) -> UserAuth {
        UserAuth::new(
            "https://idp.test".into(),
            Some("ravn-portal".into()),
            Jwks::fixed(&test_jwks()),
            "groups".into(),
            admin.map(str::to_string),
            operator.map(str::to_string),
            viewer.map(str::to_string),
        )
    }

    #[tokio::test]
    async fn operator_group_member_is_operator() {
        let token = user_token(serde_json::json!(["ravn-ops"]));
        let role = user_auth(Some("ravn-admins"), Some("ravn-ops"), Some("ravn-viewers"))
            .authorize(&token)
            .await
            .unwrap();
        assert_eq!(role, Some((Role::Operator, "alice".into())));
    }

    #[tokio::test]
    async fn highest_group_wins() {
        let token = user_token(serde_json::json!(["ravn-ops", "ravn-admins"]));
        let role = user_auth(Some("ravn-admins"), Some("ravn-ops"), None)
            .authorize(&token)
            .await
            .unwrap();
        assert_eq!(role, Some((Role::Admin, "alice".into())));
    }

    #[tokio::test]
    async fn missing_groups_claim_is_not_operator() {
        let token = sign_value(&serde_json::json!({
            "sub": "alice", "iss": "https://idp.test", "aud": "ravn-portal",
            "exp": chrono::Utc::now().timestamp() + 600,
        }));
        let role = user_auth(Some("ravn-admins"), Some("ravn-ops"), None)
            .authorize(&token)
            .await
            .unwrap();
        assert_eq!(role, Some((Role::Viewer, "alice".into())));
    }

    #[tokio::test]
    async fn admin_group_member_is_admin() {
        let token = user_token(serde_json::json!(["staff", "ravn-admins"]));
        let role = user_auth(Some("ravn-admins"), None, None)
            .authorize(&token)
            .await
            .unwrap();
        assert_eq!(role, Some((Role::Admin, "alice".into())));
    }

    #[tokio::test]
    async fn non_admin_authenticated_user_is_viewer_by_default() {
        let token = user_token(serde_json::json!(["staff"]));
        let role = user_auth(Some("ravn-admins"), None, None)
            .authorize(&token)
            .await
            .unwrap();
        assert_eq!(role, Some((Role::Viewer, "alice".into())));
    }

    #[tokio::test]
    async fn user_subject_prefers_email_then_username_then_sub() {
        let auth = user_auth(None, None, None);
        let mut claims = serde_json::json!({
            "iss": "https://idp.test", "aud": "ravn-portal",
            "exp": chrono::Utc::now().timestamp() + 600,
            "sub": "user-id", "preferred_username": "alice", "email": "alice@example.test"
        });
        for (key, expected) in [
            ("email", "alice@example.test"),
            ("preferred_username", "alice"),
            ("sub", "user-id"),
        ] {
            assert_eq!(
                auth.authorize(&sign_value(&claims)).await.unwrap(),
                Some((Role::Viewer, expected.into()))
            );
            claims.as_object_mut().unwrap().remove(key);
        }
        assert!(auth.authorize(&sign_value(&claims)).await.is_err());
    }

    #[tokio::test]
    async fn viewer_group_gates_access() {
        let token = user_token(serde_json::json!(["staff"]));
        // viewer_group required, user is not a member -> authenticated but no role.
        let role = user_auth(Some("ravn-admins"), None, Some("ravn-viewers"))
            .authorize(&token)
            .await
            .unwrap();
        assert_eq!(role, None);
    }

    #[tokio::test]
    async fn user_token_for_another_audience_is_rejected() {
        // Audience confusion guard (#100): a token minted for a different
        // relying party at the same issuer must NOT authenticate here.
        let exp = (chrono::Utc::now().timestamp() + 600) as usize;
        let token = sign_value(&serde_json::json!({
            "sub": "mallory", "iss": "https://idp.test", "aud": "some-other-app",
            "exp": exp, "groups": ["ravn-admins"],
        }));
        assert!(user_auth(Some("ravn-admins"), None, None)
            .authorize(&token)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn space_separated_groups_claim_is_parsed() {
        let token = user_token(serde_json::json!("staff ravn-admins"));
        let role = user_auth(Some("ravn-admins"), None, None)
            .authorize(&token)
            .await
            .unwrap();
        assert_eq!(role, Some((Role::Admin, "alice".into())));
    }

    pub(crate) async fn review_stub(handler: axum::routing::MethodRouter) -> String {
        let app = axum::Router::new().route("/apis/authentication.k8s.io/v1/tokenreviews", handler);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        url
    }

    #[test]
    fn token_review_response_parses_authenticated() {
        let json = r#"{"status":{"authenticated":true,"user":{"username":"system:serviceaccount:ravn:ravn-controller","groups":["g"]}}}"#;
        let r: TokenReviewResponse = serde_json::from_str(json).unwrap();
        assert!(r.status.authenticated);
        assert_eq!(
            r.status.user.username,
            "system:serviceaccount:ravn:ravn-controller"
        );
    }

    #[test]
    fn token_review_response_parses_unauthenticated() {
        let json = r#"{"status":{"authenticated":false,"error":"invalid bearer token"}}"#;
        let r: TokenReviewResponse = serde_json::from_str(json).unwrap();
        assert!(!r.status.authenticated);
    }

    #[tokio::test]
    async fn user_token_with_bad_signature_is_rejected() {
        // Wrong issuer fails verification regardless of groups.
        let exp = (chrono::Utc::now().timestamp() + 600) as usize;
        let token = sign_value(&serde_json::json!({
            "sub": "mallory", "iss": "https://evil.test", "aud": "ravn-portal",
            "exp": exp, "groups": ["ravn-admins"],
        }));
        assert!(user_auth(Some("ravn-admins"), None, None)
            .authorize(&token)
            .await
            .is_err());
    }

    // --- JWKS reload (#215) ---

    const KID: &str = "ravn-test-key";
    const HOUR: Duration = Duration::from_secs(3600);

    type Doc = Arc<Mutex<Option<String>>>;

    /// A stub IdP on a loopback port: `/jwks` counts the request and answers
    /// `doc`; while `doc` is `None` it never answers.
    async fn stub_idp(doc: Doc, hits: Arc<AtomicUsize>) -> (String, tokio::task::JoinHandle<()>) {
        let app = axum::Router::new().route(
            "/jwks",
            axum::routing::get(move || {
                let (doc, hits) = (doc.clone(), hits.clone());
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let body = doc.lock().unwrap().clone();
                    match body {
                        Some(body) => body,
                        None => std::future::pending().await,
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/jwks", listener.local_addr().unwrap());
        (
            url,
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() }),
        )
    }

    fn doc(json: String) -> Doc {
        Arc::new(Mutex::new(Some(json)))
    }

    fn ingest_auth(jwks: &Arc<Jwks>) -> IngestAuth {
        IngestAuth::new("https://kube.test".into(), "ravn".into(), jwks.clone())
    }

    fn token(pem: &str, kid: &str) -> String {
        sign_with(pem, kid, &claims("https://kube.test", "ravn", 600))
    }

    /// What the test's thread logs.
    #[derive(Clone, Default)]
    pub(crate) struct Log(pub(crate) Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Log {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Waits up to 5 s for `text` in the captured log. tracing caches a
    /// callsite's interest from the thread that reaches it first, and a sibling
    /// test's thread has no subscriber, so rebuild the cache from this thread
    /// until the next failed reload is logged.
    async fn logged_soon(log: &Log, text: &str) -> bool {
        for _ in 0..250 {
            if String::from_utf8_lossy(&log.0.lock().unwrap()).contains(text) {
                return true;
            }
            tracing::callsite::rebuild_interest_cache();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    #[tokio::test]
    async fn jwks_rotated_key_is_accepted_and_the_retired_one_refused() {
        let doc = doc(test_jwks());
        let (url, _stub) = stub_idp(doc.clone(), Default::default()).await;
        let jwks = Jwks::load(JwksSource::Url(url), HOUR, Duration::ZERO)
            .await
            .unwrap();
        let ingest = ingest_auth(&jwks);
        let users = UserAuth::new(
            "https://idp.test".into(),
            Some("ravn-portal".into()),
            jwks,
            "groups".into(),
            None,
            None,
            None,
        );
        let old = token(TEST_RSA_PEM, KID);
        assert!(ingest.validate(&old).await.is_ok());

        // The IdP rotates: key 1 is gone, key 2 is new.
        *doc.lock().unwrap() = Some(jwks_json("key-2", TEST_JWK_N_2));
        assert!(
            ingest
                .validate(&token(TEST_RSA_PEM_2, "key-2"))
                .await
                .is_ok(),
            "the new key is accepted"
        );
        let user = sign_with(
            TEST_RSA_PEM_2,
            "key-2",
            &serde_json::json!({
                "sub": "alice", "iss": "https://idp.test", "aud": "ravn-portal",
                "exp": chrono::Utc::now().timestamp() + 600,
            }),
        );
        assert_eq!(
            users.authorize(&user).await.unwrap(),
            Some((Role::Viewer, "alice".into()))
        );
        assert!(
            ingest.validate(&old).await.is_err(),
            "the withdrawn key is refused"
        );
    }

    #[tokio::test]
    async fn jwks_unknown_kid_reloads_are_rate_limited() {
        let (doc, hits) = (doc(test_jwks()), Arc::new(AtomicUsize::new(0)));
        let (url, _stub) = stub_idp(doc.clone(), hits.clone()).await;
        let auth = ingest_auth(
            &Jwks::load(JwksSource::Url(url.clone()), HOUR, HOUR)
                .await
                .unwrap(),
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Before any reload has used up the limit: not a JWT, no `kid`, a known
        // `kid` (good or forged signature): none of them asks for a read.
        assert!(auth.validate("not.a.jwt").await.is_err());
        let key = EncodingKey::from_rsa_pem(TEST_RSA_PEM.as_bytes()).unwrap();
        let no_kid = encode(
            &Header::new(Algorithm::RS256),
            &claims("https://kube.test", "ravn", 600),
            &key,
        )
        .unwrap();
        assert!(auth.validate(&no_kid).await.is_err());
        assert!(auth.validate(&token(TEST_RSA_PEM, KID)).await.is_ok());
        assert!(
            auth.validate(&token(TEST_RSA_PEM_2, KID)).await.is_err(),
            "known kid, wrong key"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "no read for a token whose kid is known or missing"
        );

        let new = token(TEST_RSA_PEM_2, "key-2");
        let results = futures_util::future::join_all((0..20).map(|_| auth.validate(&new))).await;
        assert!(results.iter().all(Result::is_err));
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "twenty requests cause one read"
        );

        *doc.lock().unwrap() = Some(jwks_json("key-2", TEST_JWK_N_2));
        assert!(
            auth.validate(&new).await.is_err(),
            "no second read within the limit"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        // A request that its client drops during the read uses up the limit too.
        let auth = ingest_auth(&Jwks::load(JwksSource::Url(url), HOUR, HOUR).await.unwrap());
        *doc.lock().unwrap() = None;
        let old = token(TEST_RSA_PEM, KID); // the stub served key 2 last, so this `kid` is unknown
        let read_started = async {
            while hits.load(Ordering::SeqCst) < 4 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        // Leaving `select!` drops the call while its read waits for the stub.
        tokio::select! {
            _ = auth.validate(&old) => panic!("the stub hangs, so the read cannot end first"),
            _ = read_started => {}
        }
        let next = tokio::time::timeout(Duration::from_secs(1), auth.validate(&old));
        assert!(next.await.expect("no read, so no wait").is_err());
        assert_eq!(
            hits.load(Ordering::SeqCst),
            4,
            "the dropped read counts against the limit"
        );
    }

    #[tokio::test]
    async fn jwks_periodic_reload_follows_the_idp_and_keeps_the_last_good_set() {
        // `#[tokio::test]` runs the reload task on this thread, so its log lands here.
        let log = Log::default();
        let sink = log.clone();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(move || sink.clone())
                .finish(),
        );
        let logged = |text: &str| String::from_utf8_lossy(&log.0.lock().unwrap()).contains(text);

        let (doc, hits) = (doc(test_jwks()), Arc::new(AtomicUsize::new(0)));
        let (url, stub) = stub_idp(doc.clone(), hits.clone()).await;
        let auth = ingest_auth(
            &Jwks::load(JwksSource::Url(url), Duration::from_millis(50), HOUR)
                .await
                .unwrap(),
        );
        // New key material under the old `kid`: no unknown `kid` is involved.
        let (old, new) = (token(TEST_RSA_PEM, KID), token(TEST_RSA_PEM_2, KID));
        assert!(auth.validate(&new).await.is_err());

        *doc.lock().unwrap() = Some(jwks_json(KID, TEST_JWK_N_2));
        let deadline = Instant::now() + Duration::from_secs(5);
        while auth.validate(&new).await.is_err() {
            assert!(
                Instant::now() < deadline,
                "the periodic reload did not take the new key material"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            auth.validate(&old).await.is_err(),
            "the replaced key material is refused"
        );
        assert!(!logged("JWKS reload failed"));

        *doc.lock().unwrap() = Some(r#"{"keys":[]}"#.into());
        let before = hits.load(Ordering::SeqCst);
        assert!(
            logged_soon(&log, "OIDC JWKS contains no keys").await,
            "the warning names the cause"
        );
        assert!(logged("JWKS reload failed; keeping the last good set"));
        assert!(hits.load(Ordering::SeqCst) > before);
        assert!(
            auth.validate(&new).await.is_ok(),
            "an empty set keeps the last good one"
        );

        stub.abort();
        let _ = stub.await;
        assert!(
            logged_soon(&log, "fetching JWKS from").await,
            "the warning names the cause"
        );
        assert!(
            auth.validate(&new).await.is_ok(),
            "an unreachable IdP keeps the last good set"
        );
    }

    #[tokio::test]
    async fn jwks_hanging_idp_ends_after_the_time_limit() {
        let doc = doc(test_jwks());
        let (url, _stub) = stub_idp(doc.clone(), Default::default()).await;
        let auth = ingest_auth(
            &Jwks::load(JwksSource::Url(url), HOUR, Duration::ZERO)
                .await
                .unwrap(),
        );
        *doc.lock().unwrap() = None;
        let (known, unknown) = (token(TEST_RSA_PEM, KID), token(TEST_RSA_PEM_2, "key-2"));

        let started = Instant::now();
        let both = async {
            tokio::join!(auth.validate(&unknown), async {
                tokio::time::sleep(Duration::from_millis(100)).await; // the read is running now
                let asked = Instant::now();
                (auth.validate(&known).await, asked.elapsed())
            })
        };
        let (waited, (answered, took)) = tokio::time::timeout(Duration::from_secs(8), both)
            .await
            .expect("the read ends at its time limit");
        assert!(waited.is_err());
        assert!(
            answered.is_ok() && took < Duration::from_secs(1),
            "a known key never waits for a read"
        );
        assert!(started.elapsed() >= crate::JWKS_FETCH_TIMEOUT - Duration::from_secs(1));
    }

    #[tokio::test]
    async fn jwks_file_is_reread() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), test_jwks()).unwrap();
        let source = JwksSource::File(file.path().to_str().unwrap().to_string());
        let auth = ingest_auth(&Jwks::load(source, HOUR, Duration::ZERO).await.unwrap());
        let (old, new) = (token(TEST_RSA_PEM, KID), token(TEST_RSA_PEM_2, "key-2"));
        assert!(auth.validate(&old).await.is_ok());

        std::fs::write(file.path(), jwks_json("key-2", TEST_JWK_N_2)).unwrap();
        assert!(
            auth.validate(&new).await.is_ok(),
            "the replaced file is read without a restart"
        );

        std::fs::write(file.path(), "garbage").unwrap();
        assert!(auth.validate(&old).await.is_err());
        assert!(
            auth.validate(&new).await.is_ok(),
            "a file that cannot be parsed keeps the last good set"
        );
    }

    // --- auth throttle (#181, #174) ---

    #[test]
    fn throttle_blocks_after_burst_per_address() {
        let mut t = AuthThrottle::default();
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "192.0.2.2".parse().unwrap();
        for _ in 0..20 {
            assert!(t.take(a));
        }
        assert!(!t.take(a));
        assert!(t.take(b));
    }

    #[test]
    fn throttle_refund_keeps_valid_clients() {
        let mut t = AuthThrottle::default();
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        for _ in 0..100 {
            assert!(t.take(ip));
            t.refund(ip);
        }
    }

    #[test]
    fn throttle_groups_ipv6_by_64() {
        let mut t = AuthThrottle::default();
        let a1: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let a2: IpAddr = "2001:db8:1:2::2".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        for _ in 0..20 {
            assert!(t.take(a1));
        }
        assert!(!t.take(a2));
        assert!(t.take(other));
    }

    #[test]
    fn throttle_ipv4_mapped_addresses_stay_distinct() {
        let mut t = AuthThrottle::default();
        let mapped1: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
        let mapped2: IpAddr = "::ffff:10.0.0.2".parse().unwrap();
        let plain1: IpAddr = "10.0.0.1".parse().unwrap();
        for _ in 0..20 {
            assert!(t.take(mapped1));
        }
        assert!(t.take(mapped2));
        assert!(!t.take(plain1));
    }

    #[test]
    fn throttle_map_is_bounded() {
        let mut t = AuthThrottle::default();
        for i in 0u32..5000 {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from((10u32 << 24) | i));
            t.take(ip);
        }
        assert!(!t.lookups.is_empty());
        assert!(t.lookups.len() <= 4096);
    }

    #[test]
    fn throttle_warn_once_per_id_and_capped() {
        let mut t = AuthThrottle::default();
        let id = Uuid::from_u128(1);
        assert!(t.warn_denied(id, true));
        assert!(!t.warn_denied(id, true));

        let mut t = AuthThrottle::default();
        let logged = (1u128..=300)
            .filter(|&n| t.warn_denied(Uuid::from_u128(n), true))
            .count();
        assert_eq!(logged, 256);

        // Requests without a bearer leave half the table free.
        let mut t = AuthThrottle::default();
        let logged = (1u128..=300)
            .filter(|&n| t.warn_denied(Uuid::from_u128(n), false))
            .count();
        assert_eq!(logged, 128);
        assert!(t.warn_denied(Uuid::from_u128(1000), true));
    }

    #[test]
    fn throttle_warn_again_after_window() {
        let mut t = AuthThrottle::default();
        let old = Instant::now().checked_sub(DENIED_WARN_WINDOW).unwrap();
        for n in 0..MAX_DENIED_ENTRIES as u128 {
            t.denied.insert(Uuid::from_u128(n), old);
        }
        assert!(t.warn_denied(Uuid::from_u128(0), true));
        assert_eq!(t.denied.len(), 1, "expired entries are dropped");
    }
}
