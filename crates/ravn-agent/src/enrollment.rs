//! Agent enrollment client (#19).
//!
//! On startup the agent ensures it holds an mTLS identity: if credentials are
//! already on disk it reuses them (idempotent — no control-plane round trip),
//! otherwise — given a bootstrap token and enrollment endpoint — it generates a
//! keypair + CSR, exchanges the token at `/enroll`, and persists the signed
//! certificate, private key, and CA. Enrollment never blocks detection: a
//! failure is logged and the agent continues without an identity.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use ravn_core::{AgentId, EnrollRequest, EnrollResponse};
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use uuid::Uuid;

/// On-disk locations of the agent's mTLS and control-plane credentials.
#[derive(Debug, Clone)]
pub struct Identity {
    pub key_path: PathBuf,
    pub cert_path: PathBuf,
    pub ca_path: PathBuf,
    pub token_path: PathBuf,
    pub agent_id_path: PathBuf,
}

impl Identity {
    pub fn in_dir(dir: &Path) -> Self {
        Self {
            key_path: dir.join("agent.key"),
            cert_path: dir.join("agent.crt"),
            ca_path: dir.join("ca.crt"),
            token_path: dir.join("agent-token"),
            agent_id_path: dir.join("agent-id"),
        }
    }

    /// All three mTLS credential files are present.
    fn complete(&self) -> bool {
        self.key_path.exists() && self.cert_path.exists() && self.ca_path.exists()
    }

    /// Read the persisted per-agent bearer token, trimmed.
    pub fn agent_token(&self) -> Option<String> {
        std::fs::read_to_string(&self.token_path)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    /// Read the persisted agent UUID, if present and valid.
    pub fn agent_id(&self) -> Option<Uuid> {
        std::fs::read_to_string(&self.agent_id_path)
            .ok()
            .and_then(|s| s.trim().parse().ok())
    }
}

/// Pick the agent UUID to use on startup: an explicit `RAVN_AGENT_ID` wins,
/// otherwise reuse `<cred_dir>/agent-id` when present, else keep `current`.
pub fn resolve_agent_id(cred_dir: &Path, current: Uuid, from_env: bool) -> Uuid {
    if from_env {
        return current;
    }
    Identity::in_dir(cred_dir).agent_id().unwrap_or(current)
}

/// What enrollment needs, from `ravnd`'s config or the K8s executor's
/// environment.
#[derive(Clone, Copy)]
pub struct EnrollParams<'a> {
    pub cred_dir: &'a Path,
    pub endpoint: Option<&'a str>,
    pub bootstrap_token: Option<&'a str>,
    pub agent_id: Uuid,
    pub host: &'a str,
}

/// Ensure the agent holds an mTLS identity (and per-agent token when issued),
/// enrolling if necessary.
///
/// Returns `Some` when an identity is available (reused or freshly issued) and
/// `None` when enrollment isn't configured.
pub async fn ensure_enrolled(params: &EnrollParams<'_>) -> Result<Option<Identity>> {
    let id = Identity::in_dir(params.cred_dir);
    let existing_token = id.agent_token();
    let next_token_path = params.cred_dir.join("agent-token.next");

    if id.complete() {
        if (existing_token.is_some()
            && id.agent_id() == Some(params.agent_id)
            && !next_token_path.exists())
            || params.endpoint.is_none()
            || params.bootstrap_token.is_none()
        {
            tracing::info!(dir = %params.cred_dir.display(), "agent credentials present; reusing");
            return Ok(Some(id));
        }
        tracing::info!(
            dir = %params.cred_dir.display(),
            "agent credentials missing token or matching agent-id, or pending recovery; re-enrolling"
        );
    }

    let (Some(endpoint), Some(token)) = (params.endpoint, params.bootstrap_token) else {
        tracing::info!("enrollment not configured; continuing without an mTLS identity");
        return Ok(None);
    };

    std::fs::create_dir_all(params.cred_dir)
        .with_context(|| format!("creating credential dir {}", params.cred_dir.display()))?;
    // Before the POST: a retry after a lost response must present the same id with
    // the same next token. A pending next token still forces re-enrollment.
    std::fs::write(&id.agent_id_path, params.agent_id.to_string())
        .with_context(|| format!("writing {}", id.agent_id_path.display()))?;
    let next_token = match std::fs::read_to_string(&next_token_path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        Some(tok) => tok,
        None => {
            let tok = ravn_crypto::new_agent_token();
            write_private(&next_token_path, &tok)?;
            tok
        }
    };

    let (csr_pem, key_pem) = generate_csr(params.agent_id)?;

    let url = format!("{}/enroll", endpoint.trim_end_matches('/'));
    let request = EnrollRequest {
        bootstrap_token: token.to_string(),
        agent_id: AgentId(params.agent_id),
        host: params.host.to_string(),
        csr_pem,
    };
    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .context("building enrollment HTTP client")?;
    let mut req = http
        .post(&url)
        .json(&request)
        .header("X-Ravn-Next-Agent-Token", &next_token);
    if let Some(ref current_token) = existing_token {
        req = req.header("X-Ravn-Agent-Token", current_token);
    }
    let resp = req.send().await.with_context(|| format!("POST {url}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        anyhow::bail!("enrollment rejected ({status}): {body}");
    }
    let enrolled: EnrollResponse = resp.json().await.context("decoding enrollment response")?;

    write_private(&id.key_path, &key_pem)?;
    std::fs::write(&id.cert_path, &enrolled.certificate_pem)
        .with_context(|| format!("writing {}", id.cert_path.display()))?;
    std::fs::write(&id.ca_path, &enrolled.ca_certificate_pem)
        .with_context(|| format!("writing {}", id.ca_path.display()))?;
    let has_agent_token = if let Some(agent_token) = enrolled
        .agent_token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        write_private(&id.token_path, agent_token)?;
        true
    } else {
        false
    };
    // Pin the control plane's command-signing public key (#114) and, when it
    // provides one, the full keyring (#150); an older control plane sends an
    // empty keyring. Only on first enrollment (#177): an existing pin changes
    // solely through a signed keyring update, never by re-enrolling.
    if crate::remediation::load_pinned_keyring(params.cred_dir).is_none() {
        std::fs::write(
            params.cred_dir.join("command_pubkey.b64"),
            &enrolled.command_signing_pubkey,
        )
        .with_context(|| {
            format!(
                "writing command_pubkey.b64 in {}",
                params.cred_dir.display()
            )
        })?;
        if !enrolled.command_keyring.is_empty() {
            std::fs::write(
                params.cred_dir.join("command_keyring.json"),
                &enrolled.command_keyring,
            )
            .with_context(|| {
                format!(
                    "writing command_keyring.json in {}",
                    params.cred_dir.display()
                )
            })?;
        }
    }
    let _ = std::fs::remove_file(&next_token_path);

    tracing::info!(
        agent_id = %params.agent_id,
        not_after = %enrolled.not_after,
        dir = %params.cred_dir.display(),
        has_agent_token,
        "enrolled; stored mTLS credentials"
    );
    Ok(Some(id))
}

/// Generate an agent keypair and a PKCS#10 CSR bound to `agent_id`. Returns
/// `(csr_pem, key_pem)`. The control plane re-binds the identity at signing, so
/// the subject here is advisory.
fn generate_csr(agent_id: Uuid) -> Result<(String, String)> {
    let key_pair = KeyPair::generate().context("generating agent keypair")?;
    let mut params = CertificateParams::new(vec![format!("{agent_id}.agents.ravn")])
        .context("building CSR parameters")?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, agent_id.to_string());
    params.distinguished_name = dn;
    let csr_pem = params
        .serialize_request(&key_pair)
        .context("serializing CSR")?
        .pem()
        .context("encoding CSR as PEM")?;
    Ok((csr_pem, key_pair.serialize_pem()))
}

/// Write a file with owner-only (0600) permissions.
fn write_private(path: &Path, contents: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    f.set_permissions(std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("setting permissions on {}", path.display()))?;
    f.write_all(contents.as_bytes())
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ravn-enroll-{name}-{}-{}",
            std::process::id(),
            Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Owned [`EnrollParams`].
    struct TestConfig {
        cred_dir: PathBuf,
        agent_id: Uuid,
        enroll_endpoint: Option<String>,
        bootstrap_token: Option<String>,
    }

    impl TestConfig {
        fn params(&self) -> EnrollParams<'_> {
            EnrollParams {
                cred_dir: &self.cred_dir,
                endpoint: self.enroll_endpoint.as_deref(),
                bootstrap_token: self.bootstrap_token.as_deref(),
                agent_id: self.agent_id,
                host: "test-host",
            }
        }
    }

    fn test_config(
        cred_dir: PathBuf,
        enroll_endpoint: Option<String>,
        bootstrap_token: Option<String>,
    ) -> TestConfig {
        TestConfig {
            cred_dir,
            agent_id: Uuid::now_v7(),
            enroll_endpoint,
            bootstrap_token,
        }
    }

    async fn read_request(
        stream: &mut tokio::net::TcpStream,
    ) -> (String, HashMap<String, String>, Vec<u8>) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        let header_end = loop {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF before headers");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let mut lines = header_str.split("\r\n");
        let req_line = lines.next().unwrap_or_default().to_string();
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        let content_len: usize = headers
            .get("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            let n = stream.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        (req_line, headers, buf[header_end..].to_vec())
    }

    async fn spawn_enroll_server(
        responses: Vec<(u16, serde_json::Value)>,
    ) -> (
        String,
        Arc<Mutex<Vec<HashMap<String, String>>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_bg = seen.clone();
        let handle = tokio::spawn(async move {
            for (status, body_val) in responses {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (_line, headers, _body) = read_request(&mut stream).await;
                seen_bg.lock().await.push(headers);
                let body = body_val.to_string();
                let reason = if status == 200 { "OK" } else { "ERR" };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
                let _ = stream.shutdown().await;
            }
        });
        (format!("http://{addr}"), seen, handle)
    }

    fn enroll_response_json(agent_id: Uuid, agent_token: Option<&str>) -> serde_json::Value {
        let mut v = serde_json::json!({
            "agent_id": agent_id.to_string(),
            "certificate_pem": "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----\n",
            "ca_certificate_pem": "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n",
            "command_signing_pubkey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "command_keyring": "",
            "not_after": "2027-01-01T00:00:00Z"
        });
        if let Some(tok) = agent_token {
            v["agent_token"] = serde_json::Value::String(tok.to_string());
        }
        v
    }

    #[test]
    fn generated_csr_is_valid_pem_and_parses() {
        let agent_id = Uuid::now_v7();
        let (csr_pem, key_pem) = generate_csr(agent_id).unwrap();
        assert!(csr_pem.contains("BEGIN CERTIFICATE REQUEST"));
        assert!(key_pem.contains("BEGIN PRIVATE KEY"));
        assert!(csr_pem.contains("END CERTIFICATE REQUEST"));
        // (The server actually parsing/signing this CSR is covered by the live
        // enrollment e2e, against the real /enroll endpoint.)
    }

    #[test]
    fn complete_requires_all_three_files() {
        let dir = test_dir("complete");
        let id = Identity::in_dir(&dir);
        assert!(!id.complete());
        std::fs::write(&id.key_path, "k").unwrap();
        std::fs::write(&id.cert_path, "c").unwrap();
        assert!(
            !id.complete(),
            "missing ca.crt should not count as complete"
        );
        std::fs::write(&id.ca_path, "a").unwrap();
        assert!(id.complete());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn enroll_writes_agent_token_mode_0600() {
        let dir = test_dir("token-0600");
        let mut cfg = test_config(dir.clone(), None, Some("boot-tok".into()));
        let (endpoint, seen, handle) = spawn_enroll_server(vec![(
            200,
            enroll_response_json(cfg.agent_id, Some("agent-tok-1")),
        )])
        .await;
        cfg.enroll_endpoint = Some(endpoint);

        let id = ensure_enrolled(&cfg.params())
            .await
            .unwrap()
            .expect("enrolled");
        handle.await.unwrap();

        assert!(id.token_path.exists(), "agent-token file must be written");
        let mode = std::fs::metadata(&id.token_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "agent-token must be mode 0600");
        assert_eq!(id.agent_token().as_deref(), Some("agent-tok-1"));
        assert!(id.complete());
        let headers = seen.lock().await;
        assert_eq!(headers.len(), 1);
        assert!(!headers[0].contains_key("x-ravn-agent-token"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn enroll_without_agent_token_writes_no_token_file() {
        let dir = test_dir("old-server");
        let mut cfg = test_config(dir.clone(), None, Some("boot-tok".into()));
        let (endpoint, _seen, handle) =
            spawn_enroll_server(vec![(200, enroll_response_json(cfg.agent_id, None))]).await;
        cfg.enroll_endpoint = Some(endpoint);

        let id = ensure_enrolled(&cfg.params())
            .await
            .unwrap()
            .expect("enrolled");
        handle.await.unwrap();

        assert!(id.complete());
        assert!(
            !id.token_path.exists(),
            "old server response must not create agent-token"
        );
        assert_eq!(id.agent_token(), None);
        assert!(
            !dir.join("agent-token.next").exists(),
            "agent-token.next must be removed"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn complete_cert_without_token_reenrolls_once_when_bootstrap_configured() {
        let dir = test_dir("cert-no-token");
        let existing = Identity::in_dir(&dir);
        std::fs::write(&existing.key_path, "k").unwrap();
        std::fs::write(&existing.cert_path, "c").unwrap();
        std::fs::write(&existing.ca_path, "a").unwrap();
        assert!(existing.complete());
        assert_eq!(existing.agent_token(), None);

        let mut cfg = test_config(dir.clone(), None, Some("boot-tok".into()));
        let (endpoint, seen, handle) = spawn_enroll_server(vec![(
            200,
            enroll_response_json(cfg.agent_id, Some("upgraded-tok")),
        )])
        .await;
        cfg.enroll_endpoint = Some(endpoint);

        let id = ensure_enrolled(&cfg.params())
            .await
            .unwrap()
            .expect("re-enrolled");
        handle.await.unwrap();
        assert_eq!(id.agent_token().as_deref(), Some("upgraded-tok"));
        let mode = std::fs::metadata(&id.token_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(seen.lock().await.len(), 1);
        assert!(!seen.lock().await[0].contains_key("x-ravn-agent-token"));

        // Second call has both complete cert and agent token — must reuse without HTTP.
        let id2 = ensure_enrolled(&cfg.params())
            .await
            .unwrap()
            .expect("reused");
        assert_eq!(id2.agent_token().as_deref(), Some("upgraded-tok"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn complete_cert_without_token_reuses_when_bootstrap_unconfigured() {
        let dir = test_dir("cert-no-bootstrap");
        let existing = Identity::in_dir(&dir);
        std::fs::write(&existing.key_path, "k").unwrap();
        std::fs::write(&existing.cert_path, "c").unwrap();
        std::fs::write(&existing.ca_path, "a").unwrap();

        let cfg = test_config(dir.clone(), Some("http://127.0.0.1:1".into()), None);
        let id = ensure_enrolled(&cfg.params())
            .await
            .unwrap()
            .expect("reused");
        assert!(id.complete());
        assert_eq!(id.agent_token(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unconfigured_enrollment_without_creds_returns_none() {
        let dir = test_dir("unconfigured");
        let cfg = test_config(dir.clone(), None, None);
        assert!(ensure_enrolled(&cfg.params()).await.unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn reenroll_with_existing_token_sends_header_and_rotates() {
        let dir = test_dir("reenroll-header");
        let existing = Identity::in_dir(&dir);
        // Simulate missing cert (triggers re-enrollment) while token is already on disk.
        write_private(&existing.token_path, "old-agent-tok\n").unwrap();

        let mut cfg = test_config(dir.clone(), None, Some("boot-tok".into()));
        let (endpoint, seen, handle) = spawn_enroll_server(vec![(
            200,
            enroll_response_json(cfg.agent_id, Some("rotated-agent-tok")),
        )])
        .await;
        cfg.enroll_endpoint = Some(endpoint);

        let id = ensure_enrolled(&cfg.params())
            .await
            .unwrap()
            .expect("re-enrolled");
        handle.await.unwrap();

        let headers = seen.lock().await;
        assert_eq!(headers.len(), 1);
        assert_eq!(
            headers[0].get("x-ravn-agent-token").map(String::as_str),
            Some("old-agent-tok")
        );
        assert_eq!(id.agent_token().as_deref(), Some("rotated-agent-tok"));
        let mode = std::fs::metadata(&id.token_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_id_env_wins_over_file() {
        let dir = test_dir("id-env-wins");
        let file_id = Uuid::now_v7();
        let env_id = Uuid::now_v7();
        std::fs::write(dir.join("agent-id"), file_id.to_string()).unwrap();

        assert_eq!(resolve_agent_id(&dir, env_id, true), env_id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_id_file_wins_over_generated() {
        let dir = test_dir("id-file-wins");
        let file_id = Uuid::now_v7();
        let generated = Uuid::now_v7();
        std::fs::write(dir.join("agent-id"), format!("{file_id}\n")).unwrap();

        assert_eq!(resolve_agent_id(&dir, generated, false), file_id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_id_no_file_keeps_generated() {
        let dir = test_dir("id-no-file");
        let generated = Uuid::now_v7();

        assert_eq!(resolve_agent_id(&dir, generated, false), generated);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn agent_id_matching_reuses_without_request() {
        let dir = test_dir("id-matching");
        let cfg = test_config(
            dir.clone(),
            Some("http://127.0.0.1:1".into()),
            Some("boot-tok".into()),
        );
        let existing = Identity::in_dir(&dir);
        std::fs::write(&existing.key_path, "k").unwrap();
        std::fs::write(&existing.cert_path, "c").unwrap();
        std::fs::write(&existing.ca_path, "a").unwrap();
        write_private(&existing.token_path, "existing-tok").unwrap();
        std::fs::write(&existing.agent_id_path, cfg.agent_id.to_string()).unwrap();

        let id = ensure_enrolled(&cfg.params())
            .await
            .unwrap()
            .expect("reused");
        assert_eq!(id.agent_token().as_deref(), Some("existing-tok"));
        assert_eq!(id.agent_id(), Some(cfg.agent_id));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn agent_id_missing_file_with_bootstrap_reenrolls_and_writes_it() {
        let dir = test_dir("id-missing-file");
        let existing = Identity::in_dir(&dir);
        std::fs::write(&existing.key_path, "k").unwrap();
        std::fs::write(&existing.cert_path, "c").unwrap();
        std::fs::write(&existing.ca_path, "a").unwrap();
        write_private(&existing.token_path, "old-tok").unwrap();
        assert_eq!(existing.agent_id(), None);

        let mut cfg = test_config(dir.clone(), None, Some("boot-tok".into()));
        let (endpoint, seen, handle) = spawn_enroll_server(vec![(
            200,
            enroll_response_json(cfg.agent_id, Some("fresh-tok")),
        )])
        .await;
        cfg.enroll_endpoint = Some(endpoint);

        let id = ensure_enrolled(&cfg.params())
            .await
            .unwrap()
            .expect("re-enrolled");
        assert_eq!(
            seen.lock().await.len(),
            1,
            "missing agent-id with bootstrap token must re-enroll instead of reusing"
        );
        handle.await.unwrap();
        assert_eq!(id.agent_id(), Some(cfg.agent_id));
        assert_eq!(id.agent_token().as_deref(), Some("fresh-tok"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn agent_id_mismatched_file_reenrolls_and_updates_it() {
        let dir = test_dir("id-mismatch");
        let existing = Identity::in_dir(&dir);
        std::fs::write(&existing.key_path, "k").unwrap();
        std::fs::write(&existing.cert_path, "c").unwrap();
        std::fs::write(&existing.ca_path, "a").unwrap();
        write_private(&existing.token_path, "old-tok").unwrap();
        let stale_id = Uuid::now_v7();
        std::fs::write(&existing.agent_id_path, stale_id.to_string()).unwrap();

        let mut cfg = test_config(dir.clone(), None, Some("boot-tok".into()));
        assert_ne!(cfg.agent_id, stale_id);
        let (endpoint, seen, handle) = spawn_enroll_server(vec![(
            200,
            enroll_response_json(cfg.agent_id, Some("new-tok")),
        )])
        .await;
        cfg.enroll_endpoint = Some(endpoint);

        let id = ensure_enrolled(&cfg.params())
            .await
            .unwrap()
            .expect("re-enrolled");
        assert_eq!(
            seen.lock().await.len(),
            1,
            "mismatched agent-id with bootstrap token must re-enroll instead of reusing"
        );
        handle.await.unwrap();
        assert_eq!(id.agent_id(), Some(cfg.agent_id));
        assert_eq!(id.agent_token().as_deref(), Some("new-tok"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #177: enrollment is not a way to replace an existing command-key pin.
    #[tokio::test]
    async fn reenrollment_keeps_an_existing_pin() {
        let dir = test_dir("keeps-pin");
        let key = ravn_crypto::generate_signing_key().verifying_key();
        let pinned = ravn_crypto::Keyring::single(key).to_json();
        std::fs::write(dir.join("command_keyring.json"), &pinned).unwrap();

        let mut cfg = test_config(dir.clone(), None, Some("boot-tok".into()));
        let mut body = enroll_response_json(cfg.agent_id, Some("tok"));
        let other = ravn_crypto::generate_signing_key().verifying_key();
        body["command_keyring"] = ravn_crypto::Keyring::single(other).to_json().into();
        let (endpoint, _seen, handle) = spawn_enroll_server(vec![(200, body)]).await;
        cfg.enroll_endpoint = Some(endpoint);

        ensure_enrolled(&cfg.params())
            .await
            .unwrap()
            .expect("enrolled");
        handle.await.unwrap();

        assert_eq!(
            std::fs::read_to_string(dir.join("command_keyring.json")).unwrap(),
            pinned
        );
        assert!(
            !dir.join("command_pubkey.b64").exists(),
            "no second pin beside the first"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn lost_response_retry_resends_next_token() {
        let dir = test_dir("lost-response-retry");
        let next_path = dir.join("agent-token.next");
        let mut cfg = test_config(dir.clone(), None, Some("boot-tok".into()));
        let (endpoint, seen, handle) = spawn_enroll_server(vec![
            (500, serde_json::json!({"error": "lost"})),
            (
                200,
                enroll_response_json(cfg.agent_id, Some("recovered-agent-tok")),
            ),
        ])
        .await;
        cfg.enroll_endpoint = Some(endpoint);

        assert!(
            ensure_enrolled(&cfg.params()).await.is_err(),
            "first 500 response must error"
        );
        assert!(
            next_path.exists(),
            "failed enrollment must leave agent-token.next on disk"
        );
        let mode = std::fs::metadata(&next_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "agent-token.next must be mode 0600");

        let id = ensure_enrolled(&cfg.params())
            .await
            .unwrap()
            .expect("enrolled on retry");
        handle.await.unwrap();

        let headers = seen.lock().await;
        assert_eq!(headers.len(), 2);
        let tok1 = headers[0]
            .get("x-ravn-next-agent-token")
            .expect("first request must carry x-ravn-next-agent-token");
        let tok2 = headers[1]
            .get("x-ravn-next-agent-token")
            .expect("second request must carry x-ravn-next-agent-token");
        assert_eq!(tok1.len(), 64);
        assert!(tok1.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(tok1, tok2);
        assert!(
            id.token_path.exists(),
            "agent-token must exist after recovery"
        );
        assert_eq!(id.agent_token().as_deref(), Some("recovered-agent-tok"));
        assert!(
            !next_path.exists(),
            "agent-token.next must be removed after success"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The server may commit an enrollment whose response never arrives. The
    /// retry reuses the next token, which is unique per agent server-side, so it
    /// must also reuse the agent id.
    #[tokio::test]
    async fn lost_response_restart_reuses_agent_id() {
        let dir = test_dir("lost-response-restart");
        let mut cfg = test_config(dir.clone(), None, Some("boot-tok".into()));
        let (endpoint, seen, handle) = spawn_enroll_server(vec![
            (500, serde_json::json!({"error": "lost"})),
            (200, enroll_response_json(cfg.agent_id, Some("tok"))),
        ])
        .await;
        cfg.enroll_endpoint = Some(endpoint);
        let first_id = cfg.agent_id;

        assert!(ensure_enrolled(&cfg.params()).await.is_err());
        // Restart with RAVN_AGENT_ID unset: a fresh id is generated, then resolved.
        cfg.agent_id = resolve_agent_id(&dir, Uuid::now_v7(), false);
        assert_eq!(
            cfg.agent_id, first_id,
            "restart must keep the id of the pending enrollment"
        );
        ensure_enrolled(&cfg.params())
            .await
            .unwrap()
            .expect("enrolled on retry");
        handle.await.unwrap();

        let headers = seen.lock().await;
        assert_eq!(
            headers[0].get("x-ravn-next-agent-token"),
            headers[1].get("x-ravn-next-agent-token")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn lost_response_pending_next_reenrolls() {
        let dir = test_dir("lost-response-pending-next");
        let existing = Identity::in_dir(&dir);
        std::fs::write(&existing.key_path, "k").unwrap();
        std::fs::write(&existing.cert_path, "c").unwrap();
        std::fs::write(&existing.ca_path, "a").unwrap();
        write_private(&existing.token_path, "old-agent-tok").unwrap();
        let pending_next = "0123456789abcdef".repeat(4);
        let next_path = dir.join("agent-token.next");
        write_private(&next_path, &pending_next).unwrap();

        let mut cfg = test_config(dir.clone(), None, Some("boot-tok".into()));
        let (endpoint, seen, handle) = spawn_enroll_server(vec![(
            200,
            enroll_response_json(cfg.agent_id, Some(&pending_next)),
        )])
        .await;
        cfg.enroll_endpoint = Some(endpoint);
        std::fs::write(&existing.agent_id_path, cfg.agent_id.to_string()).unwrap();

        let id = ensure_enrolled(&cfg.params())
            .await
            .unwrap()
            .expect("re-enrolled");
        {
            let headers = seen.lock().await;
            assert_eq!(
                headers.len(),
                1,
                "pending agent-token.next must trigger re-enrollment"
            );
            assert_eq!(
                headers[0].get("x-ravn-agent-token").map(String::as_str),
                Some("old-agent-tok")
            );
            assert_eq!(
                headers[0]
                    .get("x-ravn-next-agent-token")
                    .map(String::as_str),
                Some(pending_next.as_str())
            );
        }
        handle.await.unwrap();

        assert_eq!(id.agent_token().as_deref(), Some(pending_next.as_str()));
        assert!(
            !next_path.exists(),
            "agent-token.next must be removed after success"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
