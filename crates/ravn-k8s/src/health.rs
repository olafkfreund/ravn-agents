//! Health checks for faults that raise no Warning Event (#248): stuck
//! rollouts, pending PVCs, expiring TLS certificates (opt-in) and HPAs pinned
//! at `maxReplicas`.
//!
//! The objects are polled, not watched, because every check is time-based
//! ("longer than N"). Each poll turns the listed objects into the faults they
//! show now (pure functions, `now` passed in); a [`Tracker`] diffs them against
//! what it raised before, so a fault raises one event when it appears and one
//! `<reason>Cleared` event when it goes, never one per poll. Faults present at
//! the first poll raise too: they are state, not an Event backlog.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use chrono::{DateTime, SecondsFormat, Utc};
use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::autoscaling::v2::HorizontalPodAutoscaler;
use k8s_openapi::api::core::v1::{PersistentVolumeClaim, Secret};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::api::ListParams;
use kube::{Api, Client};
use ravn_core::{
    kube_severity_for_reason, AgentId, Event, KubeWorkloadPayload, Message, Payload, Severity,
};
use uuid::Uuid;

use crate::publish::Publisher;

/// Which check found a fault; part of the tracker key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Check {
    Rollout,
    Pvc,
    Cert,
    Hpa,
}

/// One fault an object shows now.
#[derive(Debug, Clone, PartialEq)]
pub struct Fault {
    pub check: Check,
    pub namespace: String,
    pub object_kind: &'static str,
    pub name: String,
    pub reason: &'static str,
    pub message: String,
    /// The object's own start time; `None` = first seen by the tracker.
    pub since: Option<DateTime<Utc>>,
    pub hold: chrono::Duration,
}

fn fault(
    check: Check,
    meta: &ObjectMeta,
    object_kind: &'static str,
    reason: &'static str,
    message: String,
    since: Option<DateTime<Utc>>,
    hold: chrono::Duration,
) -> Fault {
    Fault {
        check,
        namespace: meta.namespace.clone().unwrap_or_default(),
        object_kind,
        name: meta.name.clone().unwrap_or_default(),
        reason,
        message,
        since,
        hold,
    }
}

/// Deployments past their progress deadline (`Progressing=False`,
/// `ProgressDeadlineExceeded`); the deployment controller records no Event.
pub fn rollout_faults(items: &[Deployment]) -> Vec<Fault> {
    items
        .iter()
        .filter_map(|d| {
            let c = d.status.as_ref()?.conditions.as_ref()?.iter().find(|c| {
                c.type_ == "Progressing"
                    && c.status == "False"
                    && c.reason.as_deref() == Some("ProgressDeadlineExceeded")
            })?;
            Some(fault(
                Check::Rollout,
                &d.metadata,
                "Deployment",
                "ProgressDeadlineExceeded",
                c.message.clone().unwrap_or_default(),
                None,
                chrono::Duration::zero(),
            ))
        })
        .collect()
}

/// Claims still `Pending`, held from their creation time.
pub fn pvc_faults(items: &[PersistentVolumeClaim], hold: chrono::Duration) -> Vec<Fault> {
    items
        .iter()
        .filter(|p| p.status.as_ref().and_then(|s| s.phase.as_deref()) == Some("Pending"))
        .map(|p| {
            fault(
                Check::Pvc,
                &p.metadata,
                "PersistentVolumeClaim",
                "PVCPending",
                "claim is still Pending".to_string(),
                p.metadata.creation_timestamp.as_ref().map(|t| t.0),
                hold,
            )
        })
        .collect()
}

/// TLS Secrets whose first `tls.crt` certificate expires within `window`.
/// Only `not_after`, the namespace and the name leave this function: the
/// Secret's data is never logged or copied, and `tls.key` is never read.
pub fn cert_faults(items: &[Secret], now: DateTime<Utc>, window: chrono::Duration) -> Vec<Fault> {
    items
        .iter()
        .filter_map(|s| {
            let Some(not_after) = cert_not_after(s) else {
                tracing::debug!(
                    namespace = s.metadata.namespace.as_deref().unwrap_or(""),
                    name = s.metadata.name.as_deref().unwrap_or(""),
                    "TLS Secret has no parseable tls.crt; skipped"
                );
                return None;
            };
            if not_after - now > window {
                return None;
            }
            let at = not_after.to_rfc3339_opts(SecondsFormat::Secs, true);
            let message = if not_after <= now {
                format!("certificate expired {at}")
            } else {
                format!(
                    "certificate expires {at} (in {} days)",
                    (not_after - now).num_days()
                )
            };
            Some(fault(
                Check::Cert,
                &s.metadata,
                "Secret",
                "CertificateExpiring",
                message,
                None,
                chrono::Duration::zero(),
            ))
        })
        .collect()
}

fn cert_not_after(s: &Secret) -> Option<DateTime<Utc>> {
    let bytes = s.data.as_ref()?.get("tls.crt")?;
    let (_, pem) = x509_parser::pem::parse_x509_pem(&bytes.0).ok()?;
    let cert = pem.parse_x509().ok()?;
    DateTime::from_timestamp(cert.validity().not_after.timestamp(), 0)
}

/// HPAs at `maxReplicas` (a fixed-size HPA, min == max, is not saturation),
/// held from when the tracker first saw them there.
pub fn hpa_faults(items: &[HorizontalPodAutoscaler], hold: chrono::Duration) -> Vec<Fault> {
    items
        .iter()
        .filter_map(|h| {
            let spec = h.spec.as_ref()?;
            let current = h.status.as_ref()?.current_replicas?;
            let max = spec.max_replicas;
            if current < max || spec.min_replicas.unwrap_or(1) >= max {
                return None;
            }
            Some(fault(
                Check::Hpa,
                &h.metadata,
                "HorizontalPodAutoscaler",
                "HPAAtMaxReplicas",
                format!("at maxReplicas {max} (current {current})"),
                None,
                hold,
            ))
        })
        .collect()
}

/// Raised faults and when each fault was first seen, keyed
/// `<check>/<namespace>/<name>`.
#[derive(Default)]
pub struct Tracker {
    first_seen: HashMap<String, DateTime<Utc>>,
    raised: HashMap<String, Fault>,
}

impl Tracker {
    /// The faults one check found in a successful list: returns
    /// `(fault, cleared)` for each raise and each clear. Keys of other
    /// checks are untouched, so a failed list never clears anything.
    pub fn observe(
        &mut self,
        check: Check,
        faults: Vec<Fault>,
        now: DateTime<Utc>,
    ) -> Vec<(Fault, bool)> {
        let mut out = Vec::new();
        let mut present = HashSet::new();
        for f in faults {
            let key = format!("{:?}/{}/{}", f.check, f.namespace, f.name);
            let first = *self.first_seen.entry(key.clone()).or_insert(now);
            if now - f.since.unwrap_or(first) >= f.hold
                && self.raised.insert(key.clone(), f.clone()).is_none()
            {
                out.push((f, false));
            }
            present.insert(key);
        }
        let prefix = format!("{check:?}/");
        let gone = |k: &String| k.starts_with(&prefix) && !present.contains(k);
        self.first_seen.retain(|k, _| !gone(k));
        let cleared: Vec<String> = self.raised.keys().filter(|k| gone(k)).cloned().collect();
        for k in cleared {
            if let Some(f) = self.raised.remove(&k) {
                out.push((f, true));
            }
        }
        out
    }
}

/// The `kube_workload` message for a raise or a clear. A clear has its own
/// reason (`<reason>Cleared`) so policy rules on the reason never fire on a
/// recovery.
pub fn to_message(
    f: &Fault,
    cleared: bool,
    now: DateTime<Utc>,
    agent_id: AgentId,
    host: &str,
) -> Message {
    let (reason, severity, title) = if cleared {
        (
            format!("{}Cleared", f.reason),
            Severity::Notice,
            format!(
                "{} cleared: {} {}/{}",
                f.reason, f.object_kind, f.namespace, f.name
            ),
        )
    } else {
        (
            f.reason.to_string(),
            kube_severity_for_reason(f.reason),
            format!("{}: {} {}/{}", f.reason, f.object_kind, f.namespace, f.name),
        )
    };
    let payload = KubeWorkloadPayload {
        namespace: f.namespace.clone(),
        object_kind: f.object_kind.to_string(),
        name: f.name.clone(),
        reason,
        message: Some(f.message.clone()),
        count: None,
        container: None,
        evidence: Vec::new(),
        extra: Default::default(),
    };
    Message::new(Event {
        id: Uuid::now_v7(),
        occurred_at: now,
        observed_at: now,
        agent_id,
        host: host.to_string(),
        severity,
        title,
        category_hints: vec![f.namespace.clone(), "kubernetes".to_string()],
        payload: Payload::KubeWorkload(payload),
    })
}

/// Health check settings, all from the environment.
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    /// `RAVN_K8S_NAMESPACE`; `None` = all namespaces.
    pub namespace: Option<String>,
    /// `RAVN_HEALTH_PVC_PENDING_MINUTES` (10).
    pub pvc_pending: chrono::Duration,
    /// `RAVN_HEALTH_HPA_MAX_MINUTES` (15).
    pub hpa_at_max: chrono::Duration,
    /// `RAVN_HEALTH_CERT_DAYS` (14).
    pub cert_window: chrono::Duration,
    /// `RAVN_HEALTH_TLS_SECRETS` (`1`/`true`, any case; off by default; any
    /// other value is an error): needs the
    /// opt-in RBAC that lets the controller list Secrets.
    pub tls_secrets: bool,
}

impl Config {
    /// Build from a variable lookup; a bad, negative or huge number, or a bad
    /// TLS switch, is an error.
    pub fn from_lookup(
        namespace: Option<String>,
        get: impl Fn(&str) -> Option<String>,
    ) -> anyhow::Result<Self> {
        let num = |key: &str, default: u32| -> anyhow::Result<i64> {
            match get(key).filter(|s| !s.is_empty()) {
                Some(s) => Ok(s
                    .parse::<u32>()
                    .with_context(|| format!("{key} must be a whole number"))?
                    .into()),
                None => Ok(default.into()),
            }
        };
        Ok(Self {
            namespace,
            pvc_pending: chrono::Duration::minutes(num("RAVN_HEALTH_PVC_PENDING_MINUTES", 10)?),
            hpa_at_max: chrono::Duration::minutes(num("RAVN_HEALTH_HPA_MAX_MINUTES", 15)?),
            cert_window: chrono::Duration::days(num("RAVN_HEALTH_CERT_DAYS", 14)?),
            tls_secrets: match get("RAVN_HEALTH_TLS_SECRETS")
                .unwrap_or_default()
                .to_ascii_lowercase()
                .as_str()
            {
                "1" | "true" => true,
                "" | "0" | "false" => false,
                _ => anyhow::bail!("RAVN_HEALTH_TLS_SECRETS must be 1, true, 0 or false"),
            },
        })
    }

    /// Build from the process environment.
    pub fn from_env(namespace: Option<String>) -> anyhow::Result<Self> {
        Self::from_lookup(namespace, |k| std::env::var(k).ok())
    }
}

const INTERVAL: Duration = Duration::from_secs(60);

/// Poll the checks every minute and publish each raise and clear. Never
/// returns: a check that cannot list is logged and skipped for that round.
pub async fn run(
    client: Client,
    config: Config,
    agent_id: AgentId,
    host: String,
    publisher: Arc<Publisher>,
) {
    tracing::info!(
        namespace = ?config.namespace,
        pvc_pending_minutes = config.pvc_pending.num_minutes(),
        hpa_at_max_minutes = config.hpa_at_max.num_minutes(),
        cert_days = config.cert_window.num_days(),
        tls_secrets = config.tls_secrets,
        "health checks starting"
    );
    // shortcut: a full (paged) list per check per tick; move to a reflector if the API load matters.
    let mut tracker = Tracker::default();
    let mut failing: HashSet<Check> = HashSet::new();
    let mut tick = tokio::time::interval(INTERVAL);
    // After slow lists, poll once more instead of a burst of catch-up polls.
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        let now = Utc::now();
        for check in [Check::Rollout, Check::Pvc, Check::Hpa, Check::Cert] {
            if check == Check::Cert && !config.tls_secrets {
                continue;
            }
            match list_faults(&client, &config, check, now).await {
                Ok(faults) => {
                    if failing.remove(&check) {
                        tracing::info!(?check, "health check listing again");
                    }
                    for (fault, cleared) in tracker.observe(check, faults, now) {
                        publisher
                            .publish(&to_message(&fault, cleared, now, agent_id, &host))
                            .await;
                    }
                }
                Err(e) if failing.insert(check) => {
                    tracing::warn!(
                        ?check,
                        error = format!("{e:#}"),
                        "health check cannot list; skipping"
                    )
                }
                Err(e) => {
                    tracing::debug!(
                        ?check,
                        error = format!("{e:#}"),
                        "health check still cannot list"
                    )
                }
            }
        }
    }
}

fn api<K>(client: &Client, namespace: &Option<String>) -> Api<K>
where
    K: kube::Resource<Scope = k8s_openapi::NamespaceResourceScope>,
    K::DynamicType: Default,
{
    match namespace {
        Some(ns) => Api::namespaced(client.clone(), ns),
        None => Api::all(client.clone()),
    }
}

async fn list_faults(
    client: &Client,
    config: &Config,
    check: Check,
    now: DateTime<Utc>,
) -> anyhow::Result<Vec<Fault>> {
    let lp = ListParams::default();
    let ns = &config.namespace;
    match check {
        Check::Rollout => paged(api(client, ns), lp, rollout_faults).await,
        Check::Pvc => paged(api(client, ns), lp, |i| pvc_faults(i, config.pvc_pending)).await,
        Check::Hpa => paged(api(client, ns), lp, |i| hpa_faults(i, config.hpa_at_max)).await,
        Check::Cert => {
            paged(api(client, ns), lp.fields("type=kubernetes.io/tls"), |i| {
                cert_faults(i, now, config.cert_window)
            })
            .await
        }
    }
}

const PAGE: u32 = 500;

/// List in pages of [`PAGE`] (as the watchers do), turning each page into
/// faults before fetching the next, so a cluster-wide list is never held in
/// memory at once. A failed page fails the whole list.
async fn paged<K>(
    api: Api<K>,
    lp: ListParams,
    to_faults: impl Fn(&[K]) -> Vec<Fault>,
) -> anyhow::Result<Vec<Fault>>
where
    K: Clone + serde::de::DeserializeOwned + std::fmt::Debug,
{
    let mut lp = lp.limit(PAGE);
    let mut out = Vec::new();
    loop {
        let page = api.list(&lp).await?;
        out.extend(to_faults(&page.items));
        match page.metadata.continue_.filter(|c| !c.is_empty()) {
            Some(token) => lp = lp.continue_token(&token),
            None => return Ok(out),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use k8s_openapi::api::apps::v1::{DeploymentCondition, DeploymentStatus};
    use k8s_openapi::api::autoscaling::v2::{
        HorizontalPodAutoscalerSpec, HorizontalPodAutoscalerStatus,
    };
    use k8s_openapi::api::core::v1::PersistentVolumeClaimStatus;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
    use k8s_openapi::ByteString;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2030, 1, 7, 0, 0, 0).unwrap()
    }

    fn meta(name: &str) -> ObjectMeta {
        ObjectMeta {
            namespace: Some("shop".into()),
            name: Some(name.into()),
            ..Default::default()
        }
    }

    fn msgs(out: Vec<(Fault, bool)>) -> Vec<Message> {
        out.iter()
            .map(|(f, c)| to_message(f, *c, now(), AgentId(Uuid::nil()), "k3d"))
            .collect()
    }

    fn kube(m: &Message) -> &KubeWorkloadPayload {
        match &m.event.payload {
            Payload::KubeWorkload(p) => p,
            other => panic!("unexpected payload {other:?}"),
        }
    }

    fn deployment(status: &str, reason: &str) -> Deployment {
        Deployment {
            metadata: meta("web"),
            status: Some(DeploymentStatus {
                conditions: Some(vec![DeploymentCondition {
                    type_: "Progressing".into(),
                    status: status.into(),
                    reason: Some(reason.into()),
                    message: Some("ReplicaSet \"web-1\" has timed out progressing.".into()),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn stuck_rollout_raises_once_and_clears() {
        let mut t = Tracker::default();
        let stuck = [deployment("False", "ProgressDeadlineExceeded")];

        let first = msgs(t.observe(Check::Rollout, rollout_faults(&stuck), now()));
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].event.severity, Severity::Error);
        assert_eq!(kube(&first[0]).reason, "ProgressDeadlineExceeded");
        assert_eq!(
            first[0].event.title,
            "ProgressDeadlineExceeded: Deployment shop/web"
        );

        assert!(t
            .observe(Check::Rollout, rollout_faults(&stuck), now())
            .is_empty());

        let ok = [deployment("True", "NewReplicaSetAvailable")];
        let clear = msgs(t.observe(Check::Rollout, rollout_faults(&ok), now()));
        assert_eq!(clear.len(), 1);
        assert_eq!(clear[0].event.severity, Severity::Notice);
        assert_eq!(kube(&clear[0]).reason, "ProgressDeadlineExceededCleared");
    }

    fn pvc(name: &str, phase: &str, age_min: i64) -> PersistentVolumeClaim {
        let mut m = meta(name);
        m.creation_timestamp = Some(Time(now() - chrono::Duration::minutes(age_min)));
        PersistentVolumeClaim {
            metadata: m,
            status: Some(PersistentVolumeClaimStatus {
                phase: Some(phase.into()),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn pvc_pending_raises_after_hold_and_clears() {
        let hold = chrono::Duration::minutes(10);
        let mut t = Tracker::default();
        assert!(t
            .observe(
                Check::Pvc,
                pvc_faults(&[pvc("young", "Pending", 9)], hold),
                now()
            )
            .is_empty());

        let raised = msgs(t.observe(
            Check::Pvc,
            pvc_faults(&[pvc("data", "Pending", 11)], hold),
            now(),
        ));
        assert_eq!(raised.len(), 1);
        assert_eq!(kube(&raised[0]).reason, "PVCPending");
        assert_eq!(kube(&raised[0]).object_kind, "PersistentVolumeClaim");

        let bound = msgs(t.observe(
            Check::Pvc,
            pvc_faults(&[pvc("data", "Bound", 12)], hold),
            now(),
        ));
        assert_eq!(bound.len(), 1);
        assert_eq!(kube(&bound[0]).reason, "PVCPendingCleared");

        // A deleted claim (an empty list) clears too.
        t.observe(
            Check::Pvc,
            pvc_faults(&[pvc("data", "Pending", 13)], hold),
            now(),
        );
        let deleted = msgs(t.observe(Check::Pvc, pvc_faults(&[], hold), now()));
        assert_eq!(deleted.len(), 1);
        assert_eq!(kube(&deleted[0]).reason, "PVCPendingCleared");
    }

    fn tls_secret(name: &str, crt: Option<Vec<u8>>) -> Secret {
        let mut data = std::collections::BTreeMap::new();
        if let Some(crt) = crt {
            data.insert("tls.crt".to_string(), ByteString(crt));
        }
        data.insert("tls.key".to_string(), ByteString(b"PRIVATE".to_vec()));
        Secret {
            metadata: meta(name),
            type_: Some("kubernetes.io/tls".into()),
            data: Some(data),
            ..Default::default()
        }
    }

    fn cert_pem(y: i32, m: u8, d: u8) -> Vec<u8> {
        let mut params = rcgen::CertificateParams::new(vec!["soon.example".into()]).unwrap();
        params.not_after = rcgen::date_time_ymd(y, m, d);
        let key = rcgen::KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().pem().into_bytes()
    }

    #[test]
    fn tls_expiring_cert_raises_with_expiry_only() {
        let window = chrono::Duration::days(14);
        let mut t = Tracker::default();
        let items = [
            tls_secret("soon", Some(cert_pem(2030, 1, 10))),
            tls_secret("old", Some(cert_pem(2030, 1, 5))),
        ];
        let out = msgs(t.observe(Check::Cert, cert_faults(&items, now(), window), now()));
        assert_eq!(out.len(), 2);
        let by_name = |n: &str| out.iter().find(|m| kube(m).name == n).unwrap();
        let soon = kube(by_name("soon"));
        let text = soon.message.as_deref().unwrap();
        assert_eq!(soon.reason, "CertificateExpiring");
        assert_eq!(soon.object_kind, "Secret");
        assert!(text.contains("2030-01-10T00:00:00"), "{text}");
        assert!(text.contains("in 3 days"), "{text}");
        assert!(
            !text.contains("BEGIN") && !text.contains("PRIVATE"),
            "{text}"
        );
        let old = kube(by_name("old")).message.as_deref().unwrap();
        assert!(
            old.contains("certificate expired 2030-01-05T00:00:00"),
            "{old}"
        );

        let clear = msgs(t.observe(Check::Cert, cert_faults(&[], now(), window), now()));
        assert_eq!(clear.len(), 2);
        assert!(clear
            .iter()
            .all(|m| kube(m).reason == "CertificateExpiringCleared"));
    }

    #[test]
    fn tls_far_cert_and_garbage_are_ignored() {
        let items = [
            tls_secret("far", Some(cert_pem(2030, 2, 6))),
            tls_secret("garbage", Some(b"not a cert".to_vec())),
            tls_secret("empty", None),
        ];
        assert!(cert_faults(&items, now(), chrono::Duration::days(14)).is_empty());
    }

    #[test]
    fn tls_cert_at_window_edge_raises() {
        let edge = [tls_secret("edge", Some(cert_pem(2030, 1, 21)))];
        assert_eq!(
            cert_faults(&edge, now(), chrono::Duration::days(14)).len(),
            1
        );
    }

    fn hpa(current: i32, min: i32, max: i32) -> HorizontalPodAutoscaler {
        HorizontalPodAutoscaler {
            metadata: meta("api"),
            spec: Some(HorizontalPodAutoscalerSpec {
                min_replicas: Some(min),
                max_replicas: max,
                ..Default::default()
            }),
            status: Some(HorizontalPodAutoscalerStatus {
                current_replicas: Some(current),
                ..Default::default()
            }),
        }
    }

    #[test]
    fn hpa_at_max_after_hold_and_clears() {
        let hold = chrono::Duration::minutes(15);
        let at_max = [hpa(2, 1, 2)];
        let mut t = Tracker::default();
        let at = |m: i64| now() + chrono::Duration::minutes(m);
        assert!(t
            .observe(Check::Hpa, hpa_faults(&at_max, hold), at(0))
            .is_empty());
        assert!(t
            .observe(Check::Hpa, hpa_faults(&at_max, hold), at(14))
            .is_empty());
        let raised = msgs(t.observe(Check::Hpa, hpa_faults(&at_max, hold), at(16)));
        assert_eq!(raised.len(), 1);
        assert_eq!(kube(&raised[0]).reason, "HPAAtMaxReplicas");
        assert_eq!(
            kube(&raised[0]).message.as_deref(),
            Some("at maxReplicas 2 (current 2)")
        );
        let clear = msgs(t.observe(Check::Hpa, hpa_faults(&[hpa(1, 1, 2)], hold), at(17)));
        assert_eq!(clear.len(), 1);
        assert_eq!(kube(&clear[0]).reason, "HPAAtMaxReplicasCleared");
    }

    #[test]
    fn hpa_fixed_size_is_ignored() {
        assert!(hpa_faults(&[hpa(2, 2, 2)], chrono::Duration::zero()).is_empty());
    }

    #[test]
    fn config_defaults_and_bad_values() {
        fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
            let pairs: Vec<(String, String)> = pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            move |k| {
                pairs
                    .iter()
                    .find(|(key, _)| key == k)
                    .map(|(_, v)| v.clone())
            }
        }
        let c = Config::from_lookup(None, lookup(&[])).unwrap();
        assert_eq!(c.pvc_pending, chrono::Duration::minutes(10));
        assert_eq!(c.hpa_at_max, chrono::Duration::minutes(15));
        assert_eq!(c.cert_window, chrono::Duration::days(14));
        assert!(!c.tls_secrets);

        let c = Config::from_lookup(
            Some("shop".into()),
            lookup(&[
                ("RAVN_HEALTH_TLS_SECRETS", "true"),
                ("RAVN_HEALTH_PVC_PENDING_MINUTES", "1"),
                ("RAVN_HEALTH_HPA_MAX_MINUTES", ""),
            ]),
        )
        .unwrap();
        assert!(c.tls_secrets);
        assert!(
            Config::from_lookup(None, lookup(&[("RAVN_HEALTH_TLS_SECRETS", "TRUE")]))
                .unwrap()
                .tls_secrets
        );
        assert_eq!(c.pvc_pending, chrono::Duration::minutes(1));
        assert_eq!(c.hpa_at_max, chrono::Duration::minutes(15));
        assert_eq!(c.namespace.as_deref(), Some("shop"));

        for (key, bad) in [
            ("RAVN_HEALTH_CERT_DAYS", "soon"),
            ("RAVN_HEALTH_PVC_PENDING_MINUTES", "-1"),
            ("RAVN_HEALTH_TLS_SECRETS", "yes"),
        ] {
            let err = Config::from_lookup(None, lookup(&[(key, bad)])).unwrap_err();
            assert!(format!("{err:#}").contains(key), "{err:#}");
        }
    }

    #[test]
    fn failed_list_keeps_raised_faults() {
        let hold = chrono::Duration::minutes(10);
        let mut t = Tracker::default();
        let raised = t.observe(
            Check::Pvc,
            pvc_faults(&[pvc("data", "Pending", 11)], hold),
            now(),
        );
        assert_eq!(raised.len(), 1);
        // Only the rollout check listed this round: the PVC fault stays.
        assert!(t.observe(Check::Rollout, vec![], now()).is_empty());
        let clear = t.observe(Check::Pvc, vec![], now());
        assert_eq!(clear.len(), 1);
        assert!(clear[0].1);
    }

    #[tokio::test]
    async fn list_pages_with_continue_token() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let log = seen.clone();
        let svc = tower::service_fn(move |req: http::Request<kube::client::Body>| {
            let q = req.uri().query().unwrap_or_default().to_string();
            log.lock().unwrap().push(q.clone());
            let (name, next) = if q.contains("continue=") {
                ("b", "")
            } else {
                ("a", "tok")
            };
            let body = serde_json::json!({
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaimList",
                "metadata": {"continue": next},
                "items": [{
                    "metadata": {"name": name, "namespace": "shop"},
                    "status": {"phase": "Pending"},
                }],
            });
            let body = kube::client::Body::from(serde_json::to_vec(&body).unwrap());
            async move { Ok::<_, std::convert::Infallible>(http::Response::new(body)) }
        });
        let client = Client::new(svc, "default");
        let faults = paged(
            api::<PersistentVolumeClaim>(&client, &None),
            ListParams::default(),
            |i| pvc_faults(i, chrono::Duration::zero()),
        )
        .await
        .unwrap();
        let names: Vec<&str> = faults.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["a", "b"]);
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert!(seen.iter().all(|q| q.contains("limit=500")), "{seen:?}");
        assert!(seen[1].contains("continue=tok"), "{seen:?}");
    }
}
