//! Clock sync (#249).
//!
//! Every poll, read timedated's `NTPSynchronized` on the system bus.
//! `ProtectClock=yes` blocks even a read-only `adjtimex`, so timedated is the
//! source; it works with timesyncd and chrony alike. Unsynchronized for two
//! polls raises one event; synchronized for two polls sends the recovery.
//! shortcut: reports sync state, not the offset; add a chrony/timesyncd offset
//! reader when an operator needs a skew threshold.

use std::time::Duration;

use ravn_core::{Event, HostCheckPayload, Message, Severity};
use tokio::sync::mpsc::Sender;
use uuid::Uuid;
use zbus::{proxy, Connection};

use super::{host_check_event, Latch};

#[proxy(
    interface = "org.freedesktop.timedate1",
    default_service = "org.freedesktop.timedate1",
    default_path = "/org/freedesktop/timedate1"
)]
trait Timedate {
    // zbus would otherwise ask for `NtpSynchronized`, which does not exist.
    #[zbus(property, name = "NTPSynchronized")]
    fn ntp_synchronized(&self) -> zbus::Result<bool>;
}

pub struct ClockTap {
    pub agent_id: Uuid,
    pub host: String,
    pub poll_interval: Duration,
}

impl ClockTap {
    pub async fn run(&self, tx: Sender<Message>) {
        let mut latch = Latch::new(2, true);
        let mut warned = false;
        let mut ticker = tokio::time::interval(self.poll_interval);
        loop {
            ticker.tick().await;
            match ntp_synchronized().await {
                Ok(synced) => {
                    warned = false;
                    if let Some(event) = self.observe(&mut latch, synced) {
                        if tx.send(Message::new(event)).await.is_err() {
                            return;
                        }
                    }
                }
                // A host without timedated is not a clock fault: no event.
                Err(error) if !warned => {
                    warned = true;
                    tracing::warn!(
                        error = format!("{error:#}"),
                        "clock tap: cannot read timedated"
                    );
                }
                Err(error) => {
                    tracing::debug!(
                        error = format!("{error:#}"),
                        "clock tap: cannot read timedated"
                    );
                }
            }
            if tx.is_closed() {
                return;
            }
        }
    }

    fn observe(&self, latch: &mut Latch<bool>, synced: bool) -> Option<Event> {
        let synced = latch.observe("ntp", synced)?;
        let (severity, title) = if synced {
            (Severity::Info, "clock NTP-synchronized again")
        } else {
            (Severity::Warning, "clock not NTP-synchronized")
        };
        Some(host_check_event(
            self.agent_id,
            &self.host,
            severity,
            title.to_string(),
            HostCheckPayload {
                check: "clock".to_string(),
                target: "ntp".to_string(),
                recovered: synced,
                detail: format!("timedated NTPSynchronized={synced}"),
                value: None,
                extra: Default::default(),
            },
        ))
    }
}

/// One uncached read of timedated's `NTPSynchronized` (bus-activated).
async fn ntp_synchronized() -> anyhow::Result<bool> {
    let conn = Connection::system().await?;
    let proxy = TimedateProxy::builder(&conn)
        .cache_properties(zbus::proxy::CacheProperties::No)
        .build()
        .await?;
    Ok(proxy.ntp_synchronized().await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsynchronized_raises_after_two_polls_and_recovers_after_two() {
        let tap = ClockTap {
            agent_id: Uuid::nil(),
            host: "h".into(),
            poll_interval: Duration::from_secs(300),
        };
        let mut latch = Latch::new(2, true);
        let got: Vec<Option<String>> = [false, false, false, true, true]
            .into_iter()
            .map(|s| tap.observe(&mut latch, s).map(|e| e.title))
            .collect();
        assert_eq!(
            got,
            [
                None,
                Some("clock not NTP-synchronized".to_string()),
                None,
                None,
                Some("clock NTP-synchronized again".to_string()),
            ]
        );
    }

    #[tokio::test]
    #[ignore = "reads timedated on this host's system bus"]
    async fn ntp_synchronized_reads_on_this_host() {
        let synced = ntp_synchronized().await.expect("read NTPSynchronized");
        println!("NTPSynchronized = {synced}");
    }
}
