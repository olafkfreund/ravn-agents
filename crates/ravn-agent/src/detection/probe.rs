//! DNS/endpoint probes (#249).
//!
//! Every poll, for each `host:port` target: resolve, then TCP-connect to the
//! first address, each under a timeout. Failing for two polls in a row raises
//! one event naming the stage; succeeding for two polls sends the recovery.

use std::time::Duration;

use ravn_core::{Event, HostCheckPayload, Message, Severity};
use tokio::net::{lookup_host, TcpStream};
use tokio::sync::mpsc::Sender;
use tokio::time::{timeout, MissedTickBehavior};
use uuid::Uuid;

use super::{host_check_event, Latch};

/// Per-stage timeout (resolve, connect).
const STAGE_TIMEOUT: Duration = Duration::from_secs(5);

pub struct ProbeTap {
    pub agent_id: Uuid,
    pub host: String,
    /// `host:port`.
    pub targets: Vec<String>,
    pub poll_interval: Duration,
}

impl ProbeTap {
    pub async fn run(&self, tx: Sender<Message>) {
        let mut latch: Latch<Result<(), String>> = Latch::new(2, Ok(()));
        let mut ticker = tokio::time::interval(self.poll_interval);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            // Sequential: one slow target costs at most its own two timeouts.
            for target in &self.targets {
                let result = probe(target, STAGE_TIMEOUT).await;
                if let Some(event) = self.observe(&mut latch, target, result) {
                    if tx.send(Message::new(event)).await.is_err() {
                        return;
                    }
                }
            }
            if tx.is_closed() {
                return;
            }
        }
    }

    fn observe(
        &self,
        latch: &mut Latch<Result<(), String>>,
        target: &str,
        result: Result<(), String>,
    ) -> Option<Event> {
        // The latch keys on the failing stage only, so a changing error text
        // (another address, another errno) is not a new event.
        let stage = result
            .as_ref()
            .map_err(|e| stage_of(e).to_string())
            .copied();
        let recovered = latch.observe(target, stage)?.is_ok();
        let (severity, title, detail) = match result {
            Ok(()) => (
                Severity::Info,
                format!("probe ok again: {target}"),
                "ok".to_string(),
            ),
            Err(detail) => (
                Severity::Error,
                format!("probe failed: {target} ({detail})"),
                detail,
            ),
        };
        Some(host_check_event(
            self.agent_id,
            &self.host,
            severity,
            title,
            HostCheckPayload {
                check: "probe".to_string(),
                target: target.to_string(),
                recovered,
                detail,
                value: None,
                extra: Default::default(),
            },
        ))
    }
}

/// `dns` or `connect`, from a [`probe`] error.
fn stage_of(detail: &str) -> &'static str {
    if detail.starts_with("dns") || detail == "timeout (dns)" {
        "dns"
    } else {
        "connect"
    }
}

/// Resolve `target` and connect to its first address; the error names the stage.
async fn probe(target: &str, limit: Duration) -> Result<(), String> {
    let mut addrs = match timeout(limit, lookup_host(target)).await {
        Err(_) => return Err("timeout (dns)".to_string()),
        Ok(Err(error)) => return Err(format!("dns: {error}")),
        Ok(Ok(addrs)) => addrs,
    };
    let addr = addrs.next().ok_or("dns: no address")?;
    match timeout(limit, TcpStream::connect(addr)).await {
        Err(_) => Err("timeout (connect)".to_string()),
        Ok(Err(error)) => Err(format!("connect {addr}: {error}")),
        Ok(Ok(_)) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tap() -> ProbeTap {
        ProbeTap {
            agent_id: Uuid::nil(),
            host: "h".into(),
            targets: vec![],
            poll_interval: Duration::from_secs(60),
        }
    }

    #[tokio::test]
    async fn local_listener_is_ok() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap().to_string();
        assert_eq!(probe(&target, STAGE_TIMEOUT).await, Ok(()));
    }

    #[tokio::test]
    async fn closed_port_fails_at_connect() {
        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let err = probe(&addr.to_string(), STAGE_TIMEOUT).await.unwrap_err();
        assert!(err.starts_with(&format!("connect {addr}: ")), "{err}");
    }

    #[tokio::test]
    async fn invalid_name_fails_at_dns() {
        // `.invalid` never resolves (RFC 2606).
        let err = probe("name.invalid:80", STAGE_TIMEOUT).await.unwrap_err();
        assert_eq!(stage_of(&err), "dns", "{err}");
    }

    #[test]
    fn two_poll_confirm_both_ways() {
        let tap = tap();
        let mut latch = Latch::new(2, Ok(()));
        let fail = || Err::<(), _>("connect 127.0.0.1:1: refused".to_string());
        let got: Vec<Option<String>> = [fail(), fail(), fail(), Ok(()), Ok(())]
            .into_iter()
            .map(|r| tap.observe(&mut latch, "t:1", r).map(|e| e.title))
            .collect();
        assert_eq!(
            got,
            [
                None,
                Some("probe failed: t:1 (connect 127.0.0.1:1: refused)".to_string()),
                None,
                None,
                Some("probe ok again: t:1".to_string()),
            ]
        );
    }

    #[test]
    fn a_new_error_text_at_the_same_stage_is_not_a_new_event() {
        let tap = tap();
        let mut latch = Latch::new(1, Ok(()));
        assert!(tap
            .observe(&mut latch, "t:1", Err("connect 10.0.0.1:1: refused".into()))
            .is_some());
        assert!(tap
            .observe(&mut latch, "t:1", Err("connect 10.0.0.2:1: refused".into()))
            .is_none());
        assert!(tap
            .observe(&mut latch, "t:1", Err("dns: no address".into()))
            .is_some());
    }
}
