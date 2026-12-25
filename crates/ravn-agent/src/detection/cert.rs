//! TLS certificate expiry (#249).
//!
//! Every poll, read each configured PEM file (earliest `notAfter` of its
//! certificates) and each `host:port` HTTPS endpoint (the leaf the server
//! presents) and raise one `host_check` event per state change: `expiring`,
//! `expired` or `error`, and back to `ok` as the recovery.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::Context;
use ravn_core::{Event, HostCheckPayload, Message, Severity};
use tokio::sync::mpsc::Sender;
use uuid::Uuid;

use super::{host_check_event, Latch};

const DAY: i64 = 86_400;

pub struct CertTap {
    pub agent_id: Uuid,
    pub host: String,
    pub files: Vec<PathBuf>,
    /// `host:port`, fetched over HTTPS.
    pub endpoints: Vec<String>,
    pub warn_days: u32,
    pub poll_interval: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum CertState {
    Ok,
    Expiring,
    Expired,
    Error,
}

impl CertTap {
    pub async fn run(&self, tx: Sender<Message>) {
        let client = match client() {
            Ok(client) => client,
            Err(error) => {
                tracing::error!(%error, "cert tap: cannot build HTTPS client; tap idle");
                return;
            }
        };
        let mut latch = Latch::new(1, CertState::Ok);
        let mut ticker = tokio::time::interval(self.poll_interval);
        loop {
            ticker.tick().await;
            for event in self.poll(&client, &mut latch).await {
                if tx.send(Message::new(event)).await.is_err() {
                    return;
                }
            }
        }
    }

    /// One pass over files and endpoints; the events that are due.
    async fn poll(&self, client: &reqwest::Client, latch: &mut Latch<CertState>) -> Vec<Event> {
        let now = chrono::Utc::now().timestamp();
        let mut events = Vec::new();
        for path in &self.files {
            let result = std::fs::read(path)
                .with_context(|| format!("reading {}", path.display()))
                .and_then(|pem| earliest_not_after(&pem));
            events.extend(self.observe(latch, &path.display().to_string(), result, now));
        }
        for target in &self.endpoints {
            let result = endpoint_not_after(client, target).await;
            events.extend(self.observe(latch, target, result, now));
        }
        events
    }

    fn observe(
        &self,
        latch: &mut Latch<CertState>,
        target: &str,
        not_after: anyhow::Result<i64>,
        now: i64,
    ) -> Option<Event> {
        let (state, detail, value) = match not_after {
            Ok(not_after) => {
                let days = (not_after - now) as f64 / DAY as f64;
                (
                    state(not_after, now, self.warn_days),
                    format!("{days:.1} days left (warn at {})", self.warn_days),
                    Some(days),
                )
            }
            Err(error) => (CertState::Error, format!("{error:#}"), None),
        };
        let state = latch.observe(target, state)?;
        let (severity, title) = match state {
            CertState::Ok => (Severity::Info, format!("certificate ok again: {target}")),
            CertState::Expiring => (
                Severity::Warning,
                format!("certificate expiring: {target} ({detail})"),
            ),
            CertState::Expired => (Severity::Critical, format!("certificate expired: {target}")),
            CertState::Error => (
                Severity::Warning,
                format!("certificate check failed: {target} ({detail})"),
            ),
        };
        Some(host_check_event(
            self.agent_id,
            &self.host,
            severity,
            title,
            HostCheckPayload {
                check: "cert".to_string(),
                target: target.to_string(),
                recovered: state == CertState::Ok,
                detail,
                value,
                extra: Default::default(),
            },
        ))
    }
}

/// The tap's own HTTPS client, never the transport's (verifying) one. It reads
/// expiry only and sends no credential, so trust is deliberately not checked:
/// an expired certificate must still be readable.
fn client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .tls_info(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
}

/// Earliest `notAfter` (Unix seconds) of the `CERTIFICATE` blocks in a PEM
/// buffer: a chain expires with its first certificate. Other blocks (a key
/// pointed at by mistake) are skipped and never logged.
fn earliest_not_after(pem: &[u8]) -> anyhow::Result<i64> {
    let mut earliest: Option<i64> = None;
    for block in x509_parser::pem::Pem::iter_from_buffer(pem) {
        let block = block.context("malformed PEM")?;
        if block.label != "CERTIFICATE" {
            continue;
        }
        let cert = block
            .parse_x509()
            .map_err(|e| anyhow::anyhow!("malformed certificate: {e}"))?;
        let not_after = cert.validity().not_after.timestamp();
        earliest = Some(earliest.map_or(not_after, |e| e.min(not_after)));
    }
    earliest.context("no certificate in file")
}

/// `notAfter` of a DER certificate (an endpoint's leaf).
fn not_after_der(der: &[u8]) -> anyhow::Result<i64> {
    let (_, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|e| anyhow::anyhow!("malformed certificate: {e}"))?;
    Ok(cert.validity().not_after.timestamp())
}

/// The leaf certificate's `notAfter` of `https://<target>/`.
// shortcut: endpoints must speak HTTPS; a TLS service on another protocol
// (SMTPS, LDAPS) reports `error`; upgrade to a raw tokio-rustls handshake when
// an operator needs one.
async fn endpoint_not_after(client: &reqwest::Client, target: &str) -> anyhow::Result<i64> {
    let response = client
        .head(format!("https://{target}/"))
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("{e:#}"))?;
    let der = response
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(|info| info.peer_certificate())
        .context("no peer certificate")?;
    not_after_der(der)
}

fn state(not_after: i64, now: i64, warn_days: u32) -> CertState {
    if not_after <= now {
        CertState::Expired
    } else if not_after - now < i64::from(warn_days) * DAY {
        CertState::Expiring
    } else {
        CertState::Ok
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    /// A self-signed cert valid until midnight UTC `days` from today, and its key.
    fn cert(days: i64) -> (rcgen::Certificate, rcgen::KeyPair) {
        use chrono::Datelike;
        let day = (chrono::Utc::now() + chrono::Duration::days(days)).date_naive();
        let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        params.not_after = rcgen::date_time_ymd(day.year(), day.month() as u8, day.day() as u8);
        let key = rcgen::KeyPair::generate().unwrap();
        (params.self_signed(&key).unwrap(), key)
    }

    fn tap(files: Vec<PathBuf>, endpoints: Vec<String>) -> CertTap {
        CertTap {
            agent_id: Uuid::nil(),
            host: "h".into(),
            files,
            endpoints,
            warn_days: 14,
            poll_interval: Duration::from_secs(3600),
        }
    }

    fn titles(events: Vec<Event>) -> Vec<String> {
        events.into_iter().map(|e| e.title).collect()
    }

    #[test]
    fn state_thresholds() {
        assert_eq!(state(100, 100, 14), CertState::Expired);
        assert_eq!(state(100 + 13 * DAY, 100, 14), CertState::Expiring);
        assert_eq!(state(100 + 14 * DAY, 100, 14), CertState::Ok);
    }

    #[tokio::test]
    async fn files_expiring_expired_ok_chain_and_key_only() {
        let dir = std::env::temp_dir().join(format!("ravn-cert-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let (soon, soon_key) = cert(5);
        let (later, _) = cert(30);
        let (gone, _) = cert(-1);
        let write = |name: &str, body: String| {
            let path = dir.join(name);
            std::fs::write(&path, body).unwrap();
            path
        };
        let files = vec![
            write("soon.pem", soon.pem()),
            write("later.pem", later.pem()),
            write("gone.pem", gone.pem()),
            // Leaf first, the cert that expires first second.
            write("chain.pem", format!("{}{}", later.pem(), soon.pem())),
            write("key.pem", soon_key.serialize_pem()),
        ];
        let tap = tap(files, vec![]);
        let mut latch = Latch::new(1, CertState::Ok);
        let got = titles(tap.poll(&client().unwrap(), &mut latch).await);
        assert_eq!(got.len(), 4, "{got:?}");
        assert!(got[0].starts_with("certificate expiring: ") && got[0].contains("soon.pem"));
        assert!(got[1].starts_with("certificate expired: ") && got[1].contains("gone.pem"));
        assert!(got[2].starts_with("certificate expiring: ") && got[2].contains("chain.pem"));
        assert!(got[3].contains("key.pem") && got[3].contains("no certificate in file"));
        assert!(
            !got[3].contains("PRIVATE"),
            "key material must not leak: {got:?}"
        );
        // Unchanged on the next poll: nothing new.
        assert!(tap.poll(&client().unwrap(), &mut latch).await.is_empty());

        // Renewed: one recovery.
        std::fs::write(dir.join("soon.pem"), later.pem()).unwrap();
        let got = titles(tap.poll(&client().unwrap(), &mut latch).await);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(got[0].starts_with("certificate ok again: ") && got[0].contains("soon.pem"));
    }

    #[tokio::test]
    async fn endpoint_leaf_reads_expiring() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::rustls;

        let (leaf, key) = cert(5);
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = tls.read(&mut buf).await;
            let _ = tls
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                .await;
            let _ = tls.shutdown().await;
        });

        let target = addr.to_string();
        let tap = tap(vec![], vec![target.clone()]);
        let mut latch = Latch::new(1, CertState::Ok);
        let events = tap.poll(&client().unwrap(), &mut latch).await;
        assert_eq!(events.len(), 1, "{:?}", titles(events.clone()));
        assert_eq!(
            events[0].title,
            format!(
                "certificate expiring: {target} ({})",
                match &events[0].payload {
                    ravn_core::Payload::HostCheck(p) => p.detail.clone(),
                    other => panic!("{other:?}"),
                }
            )
        );
    }

    #[tokio::test]
    async fn unreachable_endpoint_reports_error() {
        // Bind then drop: nothing listens on the port.
        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let tap = tap(vec![], vec![addr.to_string()]);
        let mut latch = Latch::new(1, CertState::Ok);
        let got = titles(tap.poll(&client().unwrap(), &mut latch).await);
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(got[0].starts_with("certificate check failed: "), "{got:?}");
    }
}
