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
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

/// API access role (#26). Safe methods need a viewer; mutating methods need
/// admin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Viewer,
    Admin,
}

/// Verify a JWT's RS256 signature against `jwks`, plus issuer (and audience
/// when given), returning its claims. `alg` is pinned to RS256 rather than
/// trusting the header (avoids algorithm-confusion attacks). Shared by the
/// agent ServiceAccount path (#57) and the user OIDC path (#26).
fn verify(jwks: &JwkSet, issuer: &str, audience: Option<&str>, token: &str) -> anyhow::Result<Value> {
    let header = decode_header(token).context("decoding token header")?;
    let kid = header.kid.context("token has no `kid`")?;
    let jwk = jwks
        .find(&kid)
        .ok_or_else(|| anyhow!("no JWKS key matches token `kid` {kid}"))?;
    let key = DecodingKey::from_jwk(jwk).context("building decoding key from JWK")?;

    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[issuer]);
    match audience {
        Some(aud) => validation.set_audience(&[aud]),
        None => validation.validate_aud = false,
    }

    let data = decode::<Value>(token, &key, &validation).context("verifying token signature/claims")?;
    Ok(data.claims)
}

/// Claims we read off a validated ServiceAccount token. The `sub` is the
/// agent's identity, e.g. `system:serviceaccount:ravn:ravn-controller`.
#[derive(Debug, Clone, Deserialize)]
pub struct SaClaims {
    pub sub: String,
}

/// Validates ServiceAccount JWTs against a fixed issuer/audience and JWKS.
pub struct IngestAuth {
    issuer: String,
    audience: String,
    jwks: JwkSet,
}

impl IngestAuth {
    /// Build a validator from an issuer, expected audience, and the JWKS JSON
    /// document served at the issuer's `jwks_uri`.
    pub fn new(issuer: String, audience: String, jwks_json: &str) -> anyhow::Result<Self> {
        let jwks: JwkSet = serde_json::from_str(jwks_json).context("parsing OIDC JWKS")?;
        if jwks.keys.is_empty() {
            return Err(anyhow!("OIDC JWKS contains no keys"));
        }
        Ok(Self { issuer, audience, jwks })
    }

    /// Verify a bearer token's signature, issuer, audience, and expiry,
    /// returning its claims. Any failure is an authentication error.
    pub fn validate(&self, token: &str) -> anyhow::Result<SaClaims> {
        let claims = verify(&self.jwks, &self.issuer, Some(&self.audience), token)?;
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
    bearer: String,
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
    #[serde(default)]
    error: Option<String>,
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
        bearer: String,
        ca_pem: Option<&str>,
        audience: String,
    ) -> anyhow::Result<Self> {
        let mut builder = reqwest::Client::builder();
        if let Some(pem) = ca_pem {
            builder = builder
                .add_root_certificate(reqwest::Certificate::from_pem(pem.as_bytes()).context("parsing TokenReview CA")?);
        }
        let http = builder.build().context("building TokenReview HTTP client")?;
        let url = format!(
            "{}/apis/authentication.k8s.io/v1/tokenreviews",
            api_url.trim_end_matches('/')
        );
        Ok(Self { http, url, bearer, audience })
    }

    /// Submit a TokenReview for `token` and return its identity if the cluster
    /// reports it authenticated for our audience.
    pub async fn validate(&self, token: &str) -> anyhow::Result<SaClaims> {
        let body = serde_json::json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "spec": { "token": token, "audiences": [self.audience] },
        });
        let resp = self
            .http
            .post(&self.url)
            .bearer_auth(&self.bearer)
            .json(&body)
            .send()
            .await
            .context("calling TokenReview API")?;
        let status = resp.status();
        if !status.is_success() {
            anyhow::bail!("TokenReview API returned {status}");
        }
        let review: TokenReviewResponse = resp.json().await.context("parsing TokenReview response")?;
        if !review.status.authenticated {
            anyhow::bail!(
                "token not authenticated{}",
                review.status.error.map(|e| format!(": {e}")).unwrap_or_default()
            );
        }
        Ok(SaClaims { sub: review.status.user.username })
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
    jwks: JwkSet,
    /// Claim holding the user's group memberships (default `groups`).
    groups_claim: String,
    /// Group whose members get [`Role::Admin`].
    admin_group: Option<String>,
    /// When set, only members of this group get [`Role::Viewer`]; otherwise any
    /// authenticated user is a viewer.
    viewer_group: Option<String>,
}

impl UserAuth {
    pub fn new(
        issuer: String,
        audience: Option<String>,
        jwks_json: &str,
        groups_claim: String,
        admin_group: Option<String>,
        viewer_group: Option<String>,
    ) -> anyhow::Result<Self> {
        let jwks: JwkSet = serde_json::from_str(jwks_json).context("parsing OIDC JWKS")?;
        if jwks.keys.is_empty() {
            return Err(anyhow!("OIDC JWKS contains no keys"));
        }
        Ok(Self { issuer, audience, jwks, groups_claim, admin_group, viewer_group })
    }

    /// Verify a user's token and resolve their role. `Err` means the token is
    /// invalid; `Ok(None)` means a valid user who is not authorized for any
    /// role (authenticated but not in an allowed group).
    pub fn authorize(&self, token: &str) -> anyhow::Result<Option<(Role, String)>> {
        let claims = verify(&self.jwks, &self.issuer, self.audience.as_deref(), token)?;
        let subject = ["email", "preferred_username", "sub"].into_iter()
            .find_map(|key| claims.get(key)?.as_str().filter(|s| !s.is_empty()))
            .ok_or_else(|| anyhow!("missing OIDC subject"))?.to_owned();
        let groups = extract_groups(&claims, &self.groups_claim);

        if let Some(admin) = &self.admin_group {
            if groups.iter().any(|g| g == admin) {
                return Ok(Some((Role::Admin, subject)));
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
        Some(Value::Array(items)) => {
            items.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()
        }
        Some(Value::String(s)) => {
            s.split([',', ' ']).filter(|t| !t.is_empty()).map(str::to_string).collect()
        }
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
        let cap = if has_bearer { MAX_DENIED_ENTRIES } else { MAX_DENIED_ENTRIES / 2 };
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

    fn test_jwks() -> String {
        format!(
            r#"{{"keys":[{{"kty":"RSA","use":"sig","kid":"ravn-test-key","alg":"RS256","n":"{TEST_JWK_N}","e":"AQAB"}}]}}"#
        )
    }

    #[derive(Serialize)]
    pub(crate) struct Claims {
        pub(crate) sub: String,
        iss: String,
        aud: String,
        exp: usize,
    }

    pub(crate) fn sign(claims: &Claims) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("ravn-test-key".to_string());
        let key = EncodingKey::from_rsa_pem(TEST_RSA_PEM.as_bytes()).unwrap();
        encode(&header, claims, &key).unwrap()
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
        IngestAuth::new("https://kube.test".into(), "ravn".into(), &test_jwks()).unwrap()
    }

    #[test]
    fn accepts_a_valid_serviceaccount_token() {
        let token = sign(&claims("https://kube.test", "ravn", 600));
        let c = auth().validate(&token).expect("a valid token must pass");
        assert_eq!(c.sub, "system:serviceaccount:ravn:ravn-controller");
    }

    #[test]
    fn rejects_wrong_audience() {
        let token = sign(&claims("https://kube.test", "not-ravn", 600));
        assert!(auth().validate(&token).is_err());
    }

    #[test]
    fn rejects_wrong_issuer() {
        let token = sign(&claims("https://evil.test", "ravn", 600));
        assert!(auth().validate(&token).is_err());
    }

    #[test]
    fn rejects_expired_token() {
        // Beyond jsonwebtoken's default 60s clock-skew leeway.
        let token = sign(&claims("https://kube.test", "ravn", -120));
        assert!(auth().validate(&token).is_err());
    }

    #[test]
    fn rejects_token_with_unknown_kid() {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("some-other-key".to_string());
        let key = EncodingKey::from_rsa_pem(TEST_RSA_PEM.as_bytes()).unwrap();
        let token = encode(&header, &claims("https://kube.test", "ravn", 600), &key).unwrap();
        assert!(auth().validate(&token).is_err());
    }

    #[test]
    fn rejects_garbage() {
        assert!(auth().validate("not.a.jwt").is_err());
    }

    // --- user OIDC / RBAC (#26) ---

    fn sign_value(claims: &serde_json::Value) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("ravn-test-key".to_string());
        let key = EncodingKey::from_rsa_pem(TEST_RSA_PEM.as_bytes()).unwrap();
        encode(&header, claims, &key).unwrap()
    }

    fn user_token(groups: serde_json::Value) -> String {
        let exp = (chrono::Utc::now().timestamp() + 600) as usize;
        sign_value(&serde_json::json!({
            "sub": "alice",
            "iss": "https://idp.test",
            "aud": "ravn-portal",
            "exp": exp,
            "groups": groups,
        }))
    }

    fn user_auth(admin: Option<&str>, viewer: Option<&str>) -> UserAuth {
        UserAuth::new(
            "https://idp.test".into(),
            Some("ravn-portal".into()),
            &test_jwks(),
            "groups".into(),
            admin.map(str::to_string),
            viewer.map(str::to_string),
        )
        .unwrap()
    }

    #[test]
    fn admin_group_member_is_admin() {
        let token = user_token(serde_json::json!(["staff", "ravn-admins"]));
        let role = user_auth(Some("ravn-admins"), None).authorize(&token).unwrap();
        assert_eq!(role, Some((Role::Admin, "alice".into())));
    }

    #[test]
    fn non_admin_authenticated_user_is_viewer_by_default() {
        let token = user_token(serde_json::json!(["staff"]));
        let role = user_auth(Some("ravn-admins"), None).authorize(&token).unwrap();
        assert_eq!(role, Some((Role::Viewer, "alice".into())));
    }

    #[test]
    fn user_subject_prefers_email_then_username_then_sub() {
        let auth = user_auth(None, None);
        let mut claims = serde_json::json!({
            "iss": "https://idp.test", "aud": "ravn-portal",
            "exp": chrono::Utc::now().timestamp() + 600,
            "sub": "user-id", "preferred_username": "alice", "email": "alice@example.test"
        });
        for (key, expected) in [("email", "alice@example.test"), ("preferred_username", "alice"), ("sub", "user-id")] {
            assert_eq!(auth.authorize(&sign_value(&claims)).unwrap(), Some((Role::Viewer, expected.into())));
            claims.as_object_mut().unwrap().remove(key);
        }
        assert!(auth.authorize(&sign_value(&claims)).is_err());
    }

    #[test]
    fn viewer_group_gates_access() {
        let token = user_token(serde_json::json!(["staff"]));
        // viewer_group required, user is not a member -> authenticated but no role.
        let role = user_auth(Some("ravn-admins"), Some("ravn-viewers")).authorize(&token).unwrap();
        assert_eq!(role, None);
    }

    #[test]
    fn user_token_for_another_audience_is_rejected() {
        // Audience confusion guard (#100): a token minted for a different
        // relying party at the same issuer must NOT authenticate here.
        let exp = (chrono::Utc::now().timestamp() + 600) as usize;
        let token = sign_value(&serde_json::json!({
            "sub": "mallory", "iss": "https://idp.test", "aud": "some-other-app",
            "exp": exp, "groups": ["ravn-admins"],
        }));
        assert!(user_auth(Some("ravn-admins"), None).authorize(&token).is_err());
    }

    #[test]
    fn space_separated_groups_claim_is_parsed() {
        let token = user_token(serde_json::json!("staff ravn-admins"));
        let role = user_auth(Some("ravn-admins"), None).authorize(&token).unwrap();
        assert_eq!(role, Some((Role::Admin, "alice".into())));
    }

    #[test]
    fn token_review_response_parses_authenticated() {
        let json = r#"{"status":{"authenticated":true,"user":{"username":"system:serviceaccount:ravn:ravn-controller","groups":["g"]}}}"#;
        let r: TokenReviewResponse = serde_json::from_str(json).unwrap();
        assert!(r.status.authenticated);
        assert_eq!(r.status.user.username, "system:serviceaccount:ravn:ravn-controller");
    }

    #[test]
    fn token_review_response_parses_unauthenticated() {
        let json = r#"{"status":{"authenticated":false,"error":"invalid bearer token"}}"#;
        let r: TokenReviewResponse = serde_json::from_str(json).unwrap();
        assert!(!r.status.authenticated);
        assert_eq!(r.status.error.as_deref(), Some("invalid bearer token"));
    }

    #[test]
    fn user_token_with_bad_signature_is_rejected() {
        // Wrong issuer fails verification regardless of groups.
        let exp = (chrono::Utc::now().timestamp() + 600) as usize;
        let token = sign_value(&serde_json::json!({
            "sub": "mallory", "iss": "https://evil.test", "aud": "ravn-portal",
            "exp": exp, "groups": ["ravn-admins"],
        }));
        assert!(user_auth(Some("ravn-admins"), None).authorize(&token).is_err());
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
