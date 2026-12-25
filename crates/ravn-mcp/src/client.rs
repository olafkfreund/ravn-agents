//! A thin HTTP client for the Ravn control plane's read API (and the two gated
//! mutating endpoints).
//!
//! The control-plane API *is* the schema of record (`portal/openapi.json`), so
//! for the list/topology/event reads we pass JSON through verbatim — the MCP
//! tool's job is to relay the control plane's answer, not to re-model it, which
//! keeps this bridge resilient as the API grows fields. The one place we parse
//! into typed `ravn-core` values is the remediation list, where the typed
//! [`ravn_core::RemediationRecord`] lets us cleanly split *pending proposals*
//! from already-decided ones for the read-only `list_remediation_proposals`
//! tool.

use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};
use reqwest::{Client, StatusCode};
use serde_json::Value;

/// A client bound to one control-plane base URL and an optional bearer token.
///
/// The token, when present, is sent on every request. Read endpoints accept a
/// viewer (or admin) token; the gated mutating endpoints require admin. Auth may
/// be disabled control-plane-side, in which case no token is needed.
#[derive(Clone)]
pub struct ControlPlaneClient {
    http: Client,
    base_url: String,
    token: Option<String>,
}

impl ControlPlaneClient {
    /// Build a client for `base_url` (e.g. `http://127.0.0.1:8080`), optionally
    /// presenting `token` as a bearer credential.
    pub fn new(base_url: impl Into<String>, token: Option<String>) -> Result<Self> {
        let http = Client::builder()
            .user_agent(concat!("ravn-mcp/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(30))
            .build()
            .context("building HTTP client")?;
        let base_url = base_url.into();
        let base_url = base_url.trim_end_matches('/').to_string();
        Ok(Self {
            http,
            base_url,
            token,
        })
    }

    /// Issue a GET and return the parsed JSON body, mapping non-2xx into an
    /// error that carries the status and (truncated) body for diagnosis.
    async fn get(&self, path: &str) -> Result<Value> {
        let url = format!("{}{path}", self.base_url);
        let mut req = self.http.get(&url);
        if let Some(token) = &self.token {
            req = req.header(AUTHORIZATION, format!("Bearer {token}"));
        }
        let resp = req.send().await.with_context(|| format!("GET {url}"))?;
        Self::json_or_error(resp, &url).await
    }

    /// Issue a POST with no body to a mutating endpoint and return the parsed
    /// JSON body.
    async fn post(&self, path: &str) -> Result<Value> {
        let url = format!("{}{path}", self.base_url);
        let mut req = self
            .http
            .post(&url)
            .header(CONTENT_TYPE, "application/json");
        if let Some(token) = &self.token {
            req = req.header(AUTHORIZATION, format!("Bearer {token}"));
        }
        let resp = req.send().await.with_context(|| format!("POST {url}"))?;
        Self::json_or_error(resp, &url).await
    }

    /// Turn a response into JSON, or a descriptive error on a non-success status.
    /// 401/403 are called out explicitly because they are the common operator
    /// mistake (missing/insufficient token).
    async fn json_or_error(resp: reqwest::Response, url: &str) -> Result<Value> {
        let status = resp.status();
        if status.is_success() {
            // 204 No Content (and other empty bodies) decode to JSON null.
            let body = resp
                .text()
                .await
                .with_context(|| format!("reading body of {url}"))?;
            if body.trim().is_empty() {
                return Ok(Value::Null);
            }
            return serde_json::from_str(&body)
                .with_context(|| format!("parsing JSON body of {url}"));
        }
        let body = resp.text().await.unwrap_or_default();
        let hint = match status {
            StatusCode::UNAUTHORIZED => {
                " (missing or invalid token — set RAVN_MCP_TOKEN or --token-file to a \
                 control-plane bearer token)"
            }
            StatusCode::FORBIDDEN => {
                " (token lacks the required role — mutations need an admin-scoped token)"
            }
            _ => "",
        };
        Err(anyhow!(
            "control plane returned {status} for {url}{hint}: {}",
            truncate(&body, 500)
        ))
    }

    // ---- Read-only endpoints -------------------------------------------------

    /// `GET /api/agents` — all registered agents with status and labels.
    pub async fn list_agents(&self) -> Result<Value> {
        self.get("/api/agents").await
    }

    /// `GET /api/system/health` — the control plane's health counters.
    pub async fn system_health(&self) -> Result<Value> {
        self.get("/api/system/health").await
    }

    /// `GET /api/silences` — active, scheduled and recently ended silences (#233).
    pub async fn list_silences(&self) -> Result<Value> {
        self.get("/api/silences").await
    }

    /// `GET /api/events?limit=N[&name=value…]` — events matching the filters, newest first.
    pub async fn list_events(&self, limit: u32, filters: &[(&str, &str)]) -> Result<Value> {
        let mut path = format!("/api/events?limit={limit}");
        for (name, value) in filters {
            path.push_str(&format!("&{name}={}", urlencode(value)));
        }
        self.get(&path).await
    }

    /// `GET /api/events/{id}` — one stored event.
    pub async fn get_event(&self, id: &str) -> Result<Value> {
        self.get(&format!("/api/events/{}", urlencode(id))).await
    }

    /// `GET /api/remediations/{id}/preview` — the steps approval would sign (#235).
    pub async fn preview_remediation(&self, id: &str) -> Result<Value> {
        self.get(&format!("/api/remediations/{}/preview", urlencode(id)))
            .await
    }

    /// `GET /api/topology[?group_by=KEY]` — the fleet shaped for the diagram.
    pub async fn topology(&self, group_by: Option<&str>) -> Result<Value> {
        let path = match group_by {
            Some(key) => format!("/api/topology?group_by={}", urlencode(key)),
            None => "/api/topology".to_string(),
        };
        self.get(&path).await
    }

    /// `GET /api/remediations` — the remediation audit trail, newest first.
    /// The caller filters this for *pending proposals* in the read-only tool
    /// in case an older server ignores `pending`.
    pub async fn list_remediations(
        &self,
        pending: bool,
        limit: u64,
        before: Option<&str>,
    ) -> Result<Value> {
        let mut path = format!("/api/remediations?pending={pending}&limit={limit}");
        if let Some(before) = before {
            path.push_str("&before=");
            path.push_str(&urlencode(before));
        }
        self.get(&path).await
    }

    // ---- Gated mutating endpoints -------------------------------------------

    /// `POST /api/remediations/{id}/approve` — sign + enqueue the command for a
    /// pending proposal. Admin-only on the control plane; only reachable when the
    /// MCP server was started with `--allow-mutations`.
    pub async fn approve_remediation(&self, id: &str) -> Result<Value> {
        self.post(&format!("/api/remediations/{}/approve", urlencode(id)))
            .await
    }

    /// `POST /api/remediations/{id}/reject` — reject a pending proposal. Admin
    /// only on the control plane; gated behind `--allow-mutations`.
    pub async fn reject_remediation(&self, id: &str) -> Result<Value> {
        self.post(&format!("/api/remediations/{}/reject", urlencode(id)))
            .await
    }
}

/// Percent-encode the characters that matter for a single path/query segment.
/// The values we pass (UUIDs, label keys) are simple, so a minimal encoder is
/// enough and avoids pulling a dependency.
fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Truncate a string to `max` bytes for error messages, appending an ellipsis.
fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_url_trailing_slash_is_trimmed() {
        let c = ControlPlaneClient::new("http://x:8080/", None).unwrap();
        assert_eq!(c.base_url, "http://x:8080");
    }

    #[test]
    fn urlencode_passes_uuid_through() {
        let id = "018f0000-0000-7000-8000-000000000000";
        assert_eq!(urlencode(id), id);
    }

    #[test]
    fn urlencode_escapes_reserved() {
        assert_eq!(urlencode("a/b?c"), "a%2Fb%3Fc");
    }

    #[test]
    fn truncate_keeps_short_strings() {
        assert_eq!(truncate("abc", 10), "abc");
        assert!(truncate("abcdefghij", 3).starts_with("abc"));
    }

    #[test]
    fn truncate_backs_off_to_a_char_boundary() {
        assert_eq!(truncate("é€é€", 3), "é…");
    }

    #[tokio::test(start_paused = true)]
    async fn silent_control_plane_times_out() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        // Accept and never reply, keeping the sockets open.
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        let client = ControlPlaneClient::new(url, None).unwrap();
        let outcome = tokio::time::timeout(Duration::from_secs(120), client.list_agents()).await;
        assert!(outcome.expect("client never gave up").is_err());
    }
}
