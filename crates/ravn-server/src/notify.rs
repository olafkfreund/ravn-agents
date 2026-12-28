//! Outbound notifications (#231): webhook, ntfy, email and Slack sinks with routing rules.
//!
//! `RAVN_NOTIFY_FILE` names a TOML file of `[[sink]]` and `[[route]]` tables
//! (see `examples/notify.toml`). Three kinds are sent: a newly stored event
//! (`event`) when it opens an incident (#252, the body then carries
//! `incident_id`) or no incident tracks it, an approval-gated remediation
//! (`proposal`) and an auto-executed one (`auto`). Routing runs in the caller without I/O and
//! queues at most one copy per sink on a bounded channel; one supervised
//! worker delivers serially, at most once. A full queue drops and counts.
//!
//! The host and title sent to sinks pass through
//! `ravn_core::redact`. Never logged: a sink's URL (a webhook URL or ntfy
//! topic can be the secret), credentials, request bodies or SMTP replies.

use std::{
    net::IpAddr,
    num::NonZeroU16,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{anyhow, bail, Context};
use chrono::{DateTime, Utc};
use lettre::{
    message::header::ContentType, transport::smtp::authentication::Credentials, Address,
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
};
use ravn_core::{Event, Severity};
use serde::Deserialize;
use tokio::sync::{mpsc, Mutex};
use uuid::Uuid;

use crate::{db, metrics::Metrics, policy::glob_match, remediation::severity_str};

/// Queue capacity between the callers and the delivery worker.
pub const QUEUE: usize = 256;
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NotifyFile {
    chat_callback_url: Option<String>,
    #[serde(default, rename = "sink")]
    sinks: Vec<SinkSpec>,
    #[serde(default, rename = "route")]
    routes: Vec<RouteSpec>,
}

#[derive(Deserialize)]
struct SinkSpec {
    approver: Option<String>,
    name: String,
    kind: toml::Spanned<toml::Value>,
    #[serde(flatten)]
    fields: toml::Table,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteSpec {
    sink: String,
    min_severity: Option<Severity>,
    kinds: Option<Vec<Kind>>,
    host: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SinkKind {
    Webhook,
    Ntfy,
    Email,
    Slack,
    GithubIssue,
}

/// What a notification is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Event,
    Proposal,
    Auto,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Event => "event",
            Kind::Proposal => "proposal",
            Kind::Auto => "auto",
        }
    }
}

/// Credential-bearing delivery targets have no Debug or Display implementation.
struct Sink {
    approver: Option<String>,
    name: String,
    transport: Transport,
}

enum Transport {
    GithubIssue(Arc<crate::tickets::Github>),
    Webhook(HttpSink),
    Ntfy(HttpSink),
    Email(Box<EmailSink>),
    Slack {
        url: reqwest::Url,
        portal_url: reqwest::Url,
    },
}

struct HttpSink {
    url: reqwest::Url,
    token: Option<String>,
}

impl HttpSink {
    fn post(&self, client: &reqwest::Client) -> reqwest::RequestBuilder {
        let request = client.post(self.url.clone());
        match &self.token {
            Some(token) => request.bearer_auth(token),
            None => request,
        }
    }
}

struct EmailSink {
    smtp: AsyncSmtpTransport<Tokio1Executor>,
    from: Address,
    to: Vec<Address>,
}

impl SinkSpec {
    fn optional<T: serde::de::DeserializeOwned>(&mut self, key: &str) -> anyhow::Result<Option<T>> {
        self.fields
            .remove(key)
            .map(|v| v.try_into().map_err(|_| anyhow!("{key}: invalid value")))
            .transpose()
    }

    fn required<T: serde::de::DeserializeOwned>(&mut self, key: &str) -> anyhow::Result<T> {
        self.optional(key)?
            .ok_or_else(|| anyhow!("missing field `{key}`"))
    }

    fn load(mut self, chat_url: Option<&reqwest::Url>, source: &str) -> anyhow::Result<Sink> {
        let kind: SinkKind = self.kind.get_ref().clone().try_into().map_err(|_| {
            let line = source[..self.kind.span().start]
                .bytes()
                .filter(|&c| c == b'\n')
                .count()
                + 1;
            anyhow!("line {line}: kind: invalid value")
        })?;
        if self.approver.is_some() && !matches!(kind, SinkKind::Webhook | SinkKind::Ntfy) {
            bail!("approver is only supported for webhook and ntfy");
        }
        let transport = match kind {
            SinkKind::GithubIssue => {
                let base = self
                    .optional::<String>("api_base")?
                    .unwrap_or_else(|| "https://api.github.com".into());
                Transport::GithubIssue(Arc::new(crate::tickets::Github::new(
                    self.required("repo")?,
                    self.required("token_file")?,
                    &base,
                    &self.required::<String>("portal_url")?,
                    self.optional("unresolved_after_secs")?.unwrap_or(900),
                )?))
            }
            SinkKind::Email => Transport::Email(Box::new(EmailSink::load(&mut self)?)),
            SinkKind::Slack => {
                let file: PathBuf = self.required("url_file")?;
                let raw =
                    std::fs::read_to_string(file).map_err(|e| anyhow!("reading url_file: {e}"))?;
                let url = slack_url(raw.trim()).ok_or_else(|| {
                    anyhow!("url_file needs an HTTPS URL (HTTP on loopback) without userinfo")
                })?;
                let portal: String = self.required("portal_url")?;
                let portal_url = portal_origin(&portal)?;
                Transport::Slack { url, portal_url }
            }
            SinkKind::Webhook | SinkKind::Ntfy => {
                let raw: String = self.required("url")?;
                let url =
                    reqwest::Url::parse(&raw).map_err(|_| anyhow!("url is not a valid URL"))?;
                if !matches!(url.scheme(), "http" | "https") {
                    bail!("url scheme must be http or https");
                }
                if let Some(approver) = &self.approver {
                    if approver.trim().is_empty() {
                        bail!("approver is empty");
                    }
                    if chat_url.is_none() {
                        bail!("approver needs a chat_callback_url");
                    }
                }
                let token_file: Option<PathBuf> = self.optional("token_file")?;
                if (self.approver.is_some() || token_file.is_some())
                    && url.scheme() == "http"
                    && !is_loopback(&url)
                {
                    bail!("a token needs an https url unless the host is loopback");
                }
                let token = match token_file {
                    None => None,
                    Some(file) => {
                        let raw = std::fs::read_to_string(file)
                            .map_err(|e| anyhow!("reading token_file: {e}"))?;
                        let token = raw.trim().to_owned();
                        if token.is_empty() {
                            bail!("token_file is empty");
                        }
                        if reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
                            .is_err()
                        {
                            bail!("the token is not a valid HTTP header value");
                        }
                        Some(token)
                    }
                };
                let http = HttpSink { url, token };
                if kind == SinkKind::Webhook {
                    Transport::Webhook(http)
                } else {
                    Transport::Ntfy(http)
                }
            }
        };
        if let Some(key) = self.fields.keys().next() {
            bail!("{}", field_diagnostic("unknown field", key));
        }
        Ok(Sink {
            name: self.name,
            approver: self.approver,
            transport,
        })
    }
}

fn field_diagnostic(reason: &str, key: &str) -> String {
    if !key.is_empty() && key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
        format!("{reason} `{key}`")
    } else {
        reason.to_owned()
    }
}

impl EmailSink {
    fn load(spec: &mut SinkSpec) -> anyhow::Result<Self> {
        let host: String = spec.required("smtp_host")?;
        let dns = host.strip_suffix('.').unwrap_or(&host);
        if host.parse::<IpAddr>().is_err()
            && !(dns.len() <= 253
                && dns.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                }))
        {
            bail!("smtp_host must be a bare DNS name or IP address");
        }
        let tls: String = spec.required("tls")?;
        let mut builder = match tls.as_str() {
            "starttls" => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&host),
            "implicit" => AsyncSmtpTransport::<Tokio1Executor>::relay(&host),
            _ => bail!("tls must be starttls or implicit"),
        }
        .map_err(|_| anyhow!("tls setup failed"))?;
        if let Some(port) = spec.optional::<NonZeroU16>("port")? {
            builder = builder.port(port.get());
        }
        let username: String = spec.required("username")?;
        if username.trim().is_empty() || username.contains(char::is_control) {
            bail!("username must be nonblank and free of control characters");
        }
        let address = |raw: String, field: &str| {
            if raw.contains(char::is_control) {
                bail!("{field}: invalid address");
            }
            raw.parse::<Address>()
                .map_err(|_| anyhow!("{field}: invalid address"))
        };
        let from = address(spec.required("from")?, "from")?;
        let to = spec
            .required::<Vec<String>>("to")?
            .into_iter()
            .map(|s| address(s, "to"))
            .collect::<anyhow::Result<Vec<_>>>()?;
        if to.is_empty() {
            bail!("to needs at least one address");
        }
        let file: PathBuf = spec.required("password_file")?;
        let password = read_smtp_password(&file)?;
        let smtp = builder
            .credentials(Credentials::new(username, password))
            .build();
        Ok(Self { smtp, from, to })
    }

    async fn submit(
        &self,
        transport: &(impl AsyncTransport + Sync),
        n: &Notification,
    ) -> Result<(), String> {
        let mut message = Message::builder().from(self.from.clone().into());
        for to in &self.to {
            message = message.to(to.clone().into());
        }
        let mut body = format!(
            "Host: {}\nTitle: {}\nEvent: {}\nOccurred at: {}",
            n.host,
            n.title,
            n.event_id,
            n.occurred_at.to_rfc3339()
        );
        if let Some(id) = n.proposal_id {
            body.push_str(&format!("\nProposal: {id}"));
        }
        if let Some(id) = n.incident_id {
            body.push_str(&format!("\nIncident: {id}"));
        }
        let message = message
            .subject(format!(
                "Ravn {} {}",
                n.kind.as_str(),
                severity_str(n.severity)
            ))
            .header(ContentType::TEXT_PLAIN)
            .body(body)
            .map_err(|_| "SMTP message construction failed")?;
        tokio::time::timeout(DELIVERY_TIMEOUT, transport.send(message))
            .await
            .map_err(|_| "timed out")?
            .map(|_| ())
            .map_err(|_| "SMTP submission failed".into())
    }
}

fn read_smtp_password(file: &Path) -> anyhow::Result<String> {
    let mut password =
        std::fs::read_to_string(file).map_err(|_| anyhow!("cannot read password_file as UTF-8"))?;
    if password.ends_with('\n') {
        password.pop();
        if password.ends_with('\r') {
            password.pop();
        }
    }
    if password.is_empty() || password.contains(['\r', '\n']) {
        bail!("password_file must contain one nonempty line");
    }
    Ok(password)
}

/// One routing rule; an absent field matches everything.
struct Route {
    sink: usize,
    min_severity: Option<Severity>,
    kinds: Vec<Kind>,
    host: Option<String>,
}

impl Route {
    fn matches_notification(&self, n: &Notification) -> bool {
        self.matches(n.kind, n.severity, &n.host)
    }
    fn matches(&self, kind: Kind, severity: Severity, host: &str) -> bool {
        self.min_severity.is_none_or(|m| severity >= m)
            && (self.kinds.is_empty() || self.kinds.contains(&kind))
            && self.host.as_deref().is_none_or(|h| glob_match(h, host))
    }
}

/// The loaded, checked notification file.
pub struct NotifyConfig {
    chat_url: Option<reqwest::Url>,
    sinks: Vec<Sink>,
    routes: Vec<Route>,
}

impl NotifyConfig {
    pub fn chat_enabled(&self) -> bool {
        self.chat_url.is_some() && self.sinks.iter().any(|sink| sink.approver.is_some())
    }
}

fn sink_label(i: usize, name: &str) -> String {
    if !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        && ravn_core::redact(name) == name
    {
        format!("sink {name:?}")
    } else {
        format!("sink {}", i + 1)
    }
}

/// Load and check the notification file. Any problem is an error that names
/// the sink or route, never its URL or token.
pub fn load_file(path: &Path) -> anyhow::Result<NotifyConfig> {
    let text = std::fs::read_to_string(path).map_err(|_| anyhow!("reading notification file"))?;
    let file: NotifyFile = toml::from_str(&text).map_err(|e| {
        let line = e
            .span()
            .and_then(|s| text.get(..s.start))
            .map_or(0, |before| before.matches('\n').count() + 1);
        // The parser can quote rejected values even in message(), without its source snippet.
        let message = ["unknown field", "missing field"]
            .into_iter()
            .filter(|_| !e.message().contains("://"))
            .find_map(|prefix| {
                let rest = e.message().strip_prefix(prefix)?.strip_prefix(" `")?;
                Some(field_diagnostic(prefix, rest.split_once('`')?.0))
            })
            .unwrap_or_else(|| "invalid value".into());
        anyhow!("parsing notification file line {line}: {message}")
    })?;

    let chat_url = file
        .chat_callback_url
        .as_deref()
        .map(|raw| {
            let valid = reqwest::Url::parse(raw).ok().filter(|url| {
                !raw.contains([',', ';'])
                    && (url.scheme() == "https" || (url.scheme() == "http" && is_loopback(url)))
            });
            valid.ok_or_else(|| {
                let message =
                    "chat_callback_url needs https or loopback http and no comma or semicolon";
                match file
                    .sinks
                    .iter()
                    .enumerate()
                    .find(|(_, sink)| sink.approver.is_some())
                {
                    Some((i, sink)) => anyhow!("{}: {message}", sink_label(i, &sink.name)),
                    None => anyhow!("{message}"),
                }
            })
        })
        .transpose()?;
    let mut sinks: Vec<Sink> = Vec::new();
    for (i, s) in file.sinks.into_iter().enumerate() {
        let name = &s.name;
        let context = sink_label(i, name);
        if sinks.iter().any(|k| &k.name == name) {
            bail!("{context}: duplicate name");
        }
        sinks.push(s.load(chat_url.as_ref(), &text).context(context)?);
    }

    let mut routes = Vec::new();
    for (i, r) in file.routes.into_iter().enumerate() {
        let i = i + 1;
        let sink = sinks
            .iter()
            .position(|s| s.name == r.sink)
            // Not quoted: a URL pasted into `sink` would land in the log.
            .ok_or_else(|| anyhow!("route {i}: sink is not the name of a [[sink]]"))?;
        if r.kinds.as_ref().is_some_and(Vec::is_empty) {
            bail!("route {i}: kinds is empty (leave it out to match every kind)");
        }
        routes.push(Route {
            sink,
            min_severity: r.min_severity,
            kinds: r.kinds.unwrap_or_default(),
            host: r.host,
        });
    }

    if routes.is_empty() {
        tracing::warn!("notification file has no [[route]]; nothing will be sent");
    }
    let names: Vec<_> = sinks
        .iter()
        .enumerate()
        .map(|(i, s)| sink_label(i, &s.name))
        .collect();
    tracing::info!(sinks = ?names, routes = routes.len(), "loaded notification routing");
    Ok(NotifyConfig {
        chat_url,
        sinks,
        routes,
    })
}

fn is_loopback(url: &reqwest::Url) -> bool {
    match url.host_str() {
        Some("localhost") => true,
        Some(h) => h
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback()),
        None => false,
    }
}

pub(crate) fn portal_origin(raw: &str) -> anyhow::Result<reqwest::Url> {
    slack_url(raw)
        .filter(|_| {
            raw.split_once("://").is_some_and(|(_, authority)| {
                !authority
                    .strip_suffix('/')
                    .unwrap_or(authority)
                    .contains(['/', '?', '#', '@', '\\'])
            })
        })
        .ok_or_else(|| anyhow!("portal_url needs an HTTPS origin (HTTP on loopback)"))
}

pub(crate) fn slack_url(raw: &str) -> Option<reqwest::Url> {
    // The default parser repairs malformed URLs and accepts embedded credentials.
    let invalid = std::cell::Cell::new(false);
    let url = reqwest::Url::options()
        .syntax_violation_callback(Some(&|_| invalid.set(true)))
        .parse(raw)
        .ok()?;
    (!invalid.get() && (url.scheme() == "https" || (url.scheme() == "http" && is_loopback(&url))))
        .then_some(url)
}

/// One outbound message; host and title are already redacted.
#[derive(Clone, Debug)]
pub struct Notification {
    pub(crate) kind: Kind,
    severity: Severity,
    host: String,
    pub(crate) title: String,
    event_id: Uuid,
    proposal_id: Option<Uuid>,
    pub(crate) incident_id: Option<Uuid>,
    occurred_at: DateTime<Utc>,
}

impl Notification {
    /// A newly stored event.
    pub fn event(e: &Event) -> Self {
        Self::new(Kind::Event, e, None, &e.title)
    }

    /// A remediation proposal: `Kind::Proposal` waits for approval,
    /// `Kind::Auto` was auto-executed.
    pub fn remediation(kind: Kind, e: &Event, proposal_id: Uuid, template: &str) -> Self {
        let what = match kind {
            Kind::Auto => "auto-executed",
            _ => "approval needed",
        };
        let title = format!("{what}: {template} on {}: {}", e.host, e.title);
        Self::new(kind, e, Some(proposal_id), &title)
    }

    /// The incident this event opened (#252).
    pub fn incident(mut self, id: Uuid) -> Self {
        self.incident_id = Some(id);
        self
    }

    fn new(kind: Kind, e: &Event, proposal_id: Option<Uuid>, title: &str) -> Self {
        Self {
            kind,
            severity: e.severity,
            host: ravn_core::redact(&e.host),
            title: ravn_core::redact(title),
            event_id: e.id,
            proposal_id,
            incident_id: None,
            occurred_at: e.occurred_at,
        }
    }
}

/// The caller side: routes and the queue's sender.
pub struct Notifier {
    tickets: Vec<(Route, crate::tickets::Destination)>,
    routes: Vec<Route>,
    tx: mpsc::Sender<(usize, Notification)>,
}

/// The worker side: sinks, the queue's receiver and the HTTP client.
pub struct Delivery {
    pool: Option<sqlx::PgPool>,
    chat_url: Option<reqwest::Url>,
    sinks: Vec<Sink>,
    pub(crate) rx: mpsc::Receiver<(usize, Notification)>,
    http: reqwest::Client,
}

pub fn channel(config: NotifyConfig, pool: Option<sqlx::PgPool>) -> (Notifier, Delivery) {
    let (tx, rx) = mpsc::channel(QUEUE);
    let http = reqwest::Client::builder()
        .timeout(DELIVERY_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("building HTTP client");
    let mut tickets = Vec::new();
    let mut ordinary = Vec::new();
    for route in config.routes {
        let sink = &config.sinks[route.sink];
        if let Transport::GithubIssue(github) = &sink.transport {
            if route.kinds.is_empty() || route.kinds.contains(&Kind::Event) {
                tickets.push((
                    route,
                    crate::tickets::Destination {
                        name: sink.name.clone(),
                        github: github.clone(),
                    },
                ));
            }
        } else {
            ordinary.push(route);
        }
    }
    (
        Notifier {
            routes: ordinary,
            tickets,
            tx,
        },
        Delivery {
            pool,
            chat_url: config.chat_url,
            sinks: config.sinks,
            rx,
            http,
        },
    )
}

impl Notifier {
    pub fn tickets_enabled(&self) -> bool {
        !self.tickets.is_empty()
    }

    pub fn destination(
        &self,
        host: &str,
        severity: Severity,
    ) -> Option<&crate::tickets::Destination> {
        self.tickets
            .iter()
            .find(|(r, _)| r.matches(Kind::Event, severity, host))
            .map(|(_, d)| d)
    }

    /// Queue one copy per matching sink. Never waits: this runs on the
    /// ingest and remediation paths.
    pub fn notify(&self, n: Notification, metrics: &Metrics) {
        let mut queued: Vec<usize> = Vec::new();
        for route in self.routes.iter().filter(|r| r.matches_notification(&n)) {
            if queued.contains(&route.sink) {
                continue;
            }
            queued.push(route.sink);
            if self.tx.try_send((route.sink, n.clone())).is_err() {
                metrics.notifications.with_label_values(&["dropped"]).inc();
                tracing::debug!(kind = n.kind.as_str(), "notification queue full; dropped");
            }
        }
    }
}

async fn deliver(
    http: &reqwest::Client,
    sink: &Sink,
    n: &Notification,
    callback: Option<(&reqwest::Url, &str, &str)>,
) -> Result<(), String> {
    let req = match &sink.transport {
        Transport::GithubIssue(_) => return Err("ticket delivery requires a durable claim".into()),
        Transport::Email(mail) => return mail.submit(&mail.smtp, n).await,
        Transport::Slack { url, portal_url } => {
            let origin = portal_url.as_str().trim_end_matches('/');
            let link = match (n.kind, n.proposal_id) {
                (Kind::Event, _) => format!("{origin}/events"),
                (_, Some(id)) => format!("{origin}/remediations/{id}"),
                (_, None) => format!("{origin}/remediations"),
            };
            let escape = |s: &str| {
                s.replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;")
            };
            let text = format!(
                "Ravn {} {} — {}: {}\n{link}",
                n.kind.as_str(),
                severity_str(n.severity),
                escape(&n.host),
                escape(&n.title)
            );
            http.post(url.clone())
                .json(&serde_json::json!({ "text": text }))
        }
        Transport::Webhook(target) => {
            let mut body = serde_json::json!({
                "source": "ravn",
                "kind": n.kind.as_str(),
                "severity": severity_str(n.severity),
                "host": n.host,
                "title": n.title,
                "event_id": n.event_id,
                "proposal_id": n.proposal_id,
                "incident_id": n.incident_id,
                "occurred_at": n.occurred_at,
            });
            if let Some((url, approve, reject)) = callback {
                body["callback"] =
                    serde_json::json!({"url": url.as_str(), "approve": approve, "reject": reject});
            }
            target.post(http).json(&body)
        }
        // Header values must be ASCII without newlines, so the host goes in the body.
        Transport::Ntfy(target) => {
            let req = target.post(http);
            let req = if let Some((url, approve, reject)) = callback {
                req.header("Actions", format!(
                    "http, Approve, {url}, method=POST, body={approve}, clear=true; http, Reject, {url}, method=POST, body={reject}, clear=true"
                ))
            } else {
                req
            };
            req.header(
                "Title",
                format!("Ravn {} {}", n.kind.as_str(), severity_str(n.severity)),
            )
            .header("Priority", (n.severity as u8 + 1).to_string())
            .header("Tags", format!("ravn,{}", n.kind.as_str()))
            .body(format!("{}: {}", n.host, n.title))
        }
    };
    match req.send().await {
        Ok(resp) if resp.status().is_success() => Ok(()),
        Ok(resp) => Err(format!("HTTP {}", resp.status())),
        // Fixed words: the error's source chain can name the host.
        Err(e) if e.is_timeout() => Err("timed out".into()),
        Err(e) if e.is_connect() => Err("could not connect".into()),
        Err(e) => Err(e.without_url().to_string()),
    }
}

/// The delivery worker, run under `state::supervise`. A restarted worker
/// waits for the lock the stopped one released.
pub async fn run(delivery: Arc<Mutex<Delivery>>, metrics: Arc<Metrics>) {
    let mut d = delivery.lock().await;
    let Delivery {
        sinks,
        rx,
        http,
        pool,
        chat_url,
    } = &mut *d;
    // shortcut: serial delivery, one slow sink delays the rest by up to 10 s; per-sink workers when the dropped count shows it
    while let Some((i, n)) = rx.recv().await {
        let sink = &sinks[i];
        let mut callback = None;
        let tokens;
        if let (Kind::Proposal, Some(approver), Some(url), Some(pool), Some(id)) = (
            n.kind,
            &sink.approver,
            chat_url.as_ref(),
            pool.as_ref(),
            n.proposal_id,
        ) {
            match db::mint_chat_tokens(pool, id, approver, db::CHAT_TOKEN_TTL_SECS).await {
                Ok(Some(pair)) => {
                    tokens = pair;
                    callback = Some((url, tokens.0.as_str(), tokens.1.as_str()));
                }
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!(sink = %sink_label(i, &sink.name), %error, "chat tokens not minted")
                }
            }
        }
        match deliver(http, sink, &n, callback).await {
            Ok(()) => metrics.notifications.with_label_values(&["sent"]).inc(),
            Err(error) => {
                metrics.notifications.with_label_values(&["failed"]).inc();
                let kind = match sink.transport {
                    Transport::GithubIssue(_) => SinkKind::GithubIssue,
                    Transport::Webhook(_) => SinkKind::Webhook,
                    Transport::Ntfy(_) => SinkKind::Ntfy,
                    Transport::Email(_) => SinkKind::Email,
                    Transport::Slack { .. } => SinkKind::Slack,
                };
                tracing::warn!(sink = %sink_label(i, &sink.name), ?kind, %error, "notification not delivered");
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use axum::http::{HeaderMap, Method, StatusCode};

    /// A token built at run time: no literal in the source looks like a secret.
    fn token() -> String {
        format!("ravn231-{}", "Tk9".repeat(4))
    }

    /// Load a fixture, replacing `{dir}` with the directory containing its credentials.
    fn load_fixture(dir: &Path, config: &str) -> anyhow::Result<NotifyConfig> {
        let path = dir.join("notify.toml");
        std::fs::write(&path, config.replace("{dir}", dir.to_str().unwrap())).unwrap();
        load_file(&path)
    }

    #[test]
    fn github_issue_transport_startup_diagnostics() {
        let dir = tempfile::tempdir().unwrap();
        let log = tempfile::NamedTempFile::new().unwrap();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(log.reopen().unwrap())
                .finish(),
        );
        std::fs::write(dir.path().join("private-file-marker"), token()).unwrap();
        load_fixture(dir.path(), "[[sink]]\nname='/private-sink-marker'\nkind='github_issue'\nrepo='acme/ops'\nportal_url='https://portal.example'\ntoken_file='{dir}/private-file-marker'\n").unwrap();
        let output = std::fs::read_to_string(log.path()).unwrap();
        assert!(output.contains("sink 1") && output.contains("loaded notification routing"));
        for forbidden in [
            token().as_str(),
            dir.path().to_str().unwrap(),
            "private-sink-marker",
            "private-file-marker",
        ] {
            assert!(!output.contains(forbidden));
        }
    }

    #[test]
    fn github_issue_transport_loader() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("credential"), format!(" {}\n", token())).unwrap();
        let fixture = "[[sink]]\nname='issues'\nkind='github_issue'\nrepo='acme/ops'\nportal_url='https://portal.example'\ntoken_file='{dir}/credential'\n";
        load_fixture(dir.path(), fixture).unwrap();
        for field in [
            "approver='a'",
            "url='https://wrong'",
            "url_file='wrong'",
            "smtp_host='wrong'",
            "token='inline'",
            "unresolved_after_secs=0",
            "unresolved_after_secs=86400",
        ] {
            let err = load_fixture(dir.path(), &format!("{fixture}{field}"))
                .err()
                .unwrap();
            let text = format!("{err:#}");
            assert!(text.contains(field.split_once('=').unwrap().0), "{text}");
            assert!(!text.contains(dir.path().to_str().unwrap()));
        }
        let unsafe_name = fixture
            .replace("name='issues'", "name='https://unsafe/private-name'")
            .replace("{dir}/credential", "{dir}/private-file");
        let text = format!(
            "{:#}",
            load_fixture(dir.path(), &unsafe_name).err().unwrap()
        );
        assert!(
            text.contains("sink 1") && text.contains("token_file"),
            "{text}"
        );
        assert!(!text.contains("private") && !text.contains(dir.path().to_str().unwrap()));
    }

    fn load(toml: &str) -> (anyhow::Result<NotifyConfig>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        (load_fixture(dir.path(), toml), dir)
    }

    /// The load error's text; also asserts it leaks neither URL nor token (O5).
    fn load_err(toml: &str) -> String {
        let (res, _dir) = load(toml);
        let Err(e) = res else {
            panic!("expected a load error")
        };
        let text = format!("{e:#}");
        assert!(!text.contains("secret-path-231"), "URL leaked: {text}");
        assert!(!text.contains(&token()), "token leaked: {text}");
        text
    }

    fn with_token(url: &str) -> String {
        format!(
            "[[sink]]\nname = \"a\"\nkind = \"webhook\"\nurl = \"{url}\"\ntoken_file = \"{{dir}}/token\"\n"
        )
    }

    fn load_with_token(url: &str, tok: &str) -> anyhow::Result<NotifyConfig> {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("token"), tok).unwrap();
        load_fixture(dir.path(), &with_token(url))
    }

    const EMAIL: &str = "[[sink]]
name='mail'
kind='email'
smtp_host='127.0.0.1'
tls='starttls'
username='ravn'
password_file='{dir}/password'
from='ravn@example.org'
to=['ops@example.org','oncall@example.org']
";

    fn mail_config(config: &str, password: Option<&[u8]>) -> anyhow::Result<NotifyConfig> {
        let dir = tempfile::tempdir().unwrap();
        let credential = dir.path().join("password");
        if let Some(contents) = password {
            std::fs::write(&credential, contents).unwrap();
        }
        load_fixture(dir.path(), config)
    }

    #[test]
    fn email_valid_configuration_loads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pw");
        for ending in ["", "\n", "\r\n"] {
            std::fs::write(&path, format!("  pass  {ending}")).unwrap();
            assert_eq!(read_smtp_password(&path).unwrap(), "  pass  ");
        }
        for tls in ["starttls", "implicit"] {
            let config = mail_config(
                &EMAIL.replace("starttls", tls),
                Some(b" password with spaces \r\n"),
            )
            .expect("valid email sink");
            assert_eq!(config.sinks.len(), 1);
            assert!(!config.chat_enabled());
        }
    }

    #[test]
    fn email_rejects_invalid_configuration() {
        let secret = token();
        let reject = |input: String, password: Option<&[u8]>, field: &str| {
            let err = mail_config(&input, password)
                .err()
                .expect("expected load failure");
            let message = format!("{err:#}");
            assert!(!message.contains(&secret));
            assert!(message.contains(field), "expected {field}: {message}");
        };
        let pw = Some(secret.as_bytes());
        for field in [
            "smtp_host",
            "tls",
            "username",
            "password_file",
            "from",
            "to",
        ] {
            let input = EMAIL
                .lines()
                .filter(|line| !line.starts_with(&format!("{field}=")))
                .collect::<Vec<_>>()
                .join("\n");
            reject(input, pw, field);
        }
        for (old, new, field) in [
            ("'starttls'", "'plaintext'", "tls"),
            ("'starttls'", "'opportunistic'", "tls"),
            ("'ravn'", "'  '", "username"),
            ("'ravn@example.org'", "'bad'", "from"),
            ("'ravn@example.org'", "'a@b.org,c@d.org'", "from"),
            ("'oncall@example.org'", "'bad'", "to"),
            ("'oncall@example.org'", "\"bad\\n@example.org\"", "to"),
            ("['ops@example.org','oncall@example.org']", "[]", "to"),
        ] {
            reject(EMAIL.replace(old, new), pw, field);
        }
        for host in ["", "a b", "smtp://host", "host/path", "a@b", "host:587"] {
            reject(EMAIL.replace("127.0.0.1", host), pw, "smtp_host");
        }
        for (key, val) in [
            ("url", "'https://h'"),
            ("token_file", "'unused'"),
            ("approver", "'alice'"),
            ("port", "0"),
            ("port", "65536"),
            ("port", "-1"),
        ] {
            reject(format!("{EMAIL}{key}={val}"), pw, key);
        }
        reject(format!("{EMAIL}password='{secret}'"), pw, "password");
        for contents in [
            None,
            Some(&b""[..]),
            Some(b"\n"),
            Some(b"a\nb"),
            Some(b"a\n\n"),
            Some(b"a\r"),
            Some(b"\xff"),
        ] {
            reject(EMAIL.to_owned(), contents, "password_file");
        }
        for (field, value) in [
            ("kind", "'email'"),
            ("tls", "'starttls'"),
            ("to", "['ops@example.org','oncall@example.org']"),
        ] {
            reject(EMAIL.replace(value, &format!("'{secret}'")), pw, field);
        }
        reject(format!("{EMAIL}port='{secret}'"), pw, "port");
        for line in EMAIL.lines().skip(3) {
            let key = line.split_once('=').unwrap().0;
            reject(
                format!("[[sink]]\nname='ops'\nkind='ntfy'\nurl='https://h'\n{line}"),
                pw,
                key,
            );
        }
    }

    #[tokio::test]
    async fn email_submits_one_redacted_message_per_kind() {
        let config = mail_config(EMAIL, Some(token().as_bytes())).unwrap();
        let Transport::Email(mail) = &config.sinks[0].transport else {
            panic!("expected email")
        };
        let stub = lettre::transport::stub::AsyncStubTransport::new_ok();
        let mut e = event(Severity::Error, &format!("psk={}", token()));
        e.title = format!("token={}", token());
        let incident = Uuid::now_v7();
        let proposal = Uuid::now_v7();
        for kind in [Kind::Event, Kind::Proposal, Kind::Auto] {
            let n = match kind {
                Kind::Event => Notification::event(&e).incident(incident),
                _ => Notification::remediation(kind, &e, proposal, "t"),
            };
            mail.submit(&stub, &n).await.unwrap();
        }
        let messages = stub.messages().await;
        assert_eq!(messages.len(), 3);
        for ((envelope, text), kind) in
            messages
                .iter()
                .zip([Kind::Event, Kind::Proposal, Kind::Auto])
        {
            assert_eq!(envelope.from().unwrap().to_string(), "ravn@example.org");
            assert_eq!(
                envelope
                    .to()
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>(),
                ["ops@example.org", "oncall@example.org"]
            );
            let (headers, body) = text.split_once("\r\n\r\n").unwrap();
            assert!(headers.contains("From: ravn@example.org"));
            assert!(headers.contains("To: ops@example.org, oncall@example.org"));
            assert!(headers.contains(&format!("Subject: Ravn {} error", kind.as_str())));
            assert!(headers.contains("Content-Type: text/plain"));
            assert!(body.contains("Host: psk=[REDACTED]") && body.contains("token=[REDACTED]"));
            assert!(body.contains(&e.id.to_string()) && body.contains(&e.occurred_at.to_rfc3339()));
            assert_eq!(body.contains(&incident.to_string()), kind == Kind::Event);
            assert_eq!(body.contains(&proposal.to_string()), kind != Kind::Event);
            for excluded in [token().as_str(), "callback", "approve=", "nginx.service"] {
                assert!(!text.contains(excluded));
            }
        }
    }

    async fn relay(tls: &str, tables: &str) -> (tokio::net::TcpListener, NotifyConfig) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let config = format!("{}port={port}\n{tables}", EMAIL.replace("starttls", tls));
        let config = mail_config(&config, Some(token().as_bytes())).unwrap();
        (listener, config)
    }

    #[tokio::test]
    async fn email_starttls_required_before_auth_or_mail() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let (listener, config) = relay("starttls", "").await;
        let peer = async {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            stream
                .get_mut()
                .write_all(b"220 fixture ready\r\n")
                .await
                .unwrap();
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("EHLO "));
            stream
                .get_mut()
                .write_all(b"250-fixture\r\n250 AUTH PLAIN LOGIN\r\n")
                .await
                .unwrap();
            line.clear();
            if stream.read_line(&mut line).await.unwrap() > 0 {
                assert_eq!(line, "QUIT\r\n");
                stream.get_mut().write_all(b"221 bye\r\n").await.unwrap();
            }
        };
        let n = Notification::event(&event(Severity::Error, "web"));
        let http = client();
        let ((), result) = tokio::join!(peer, deliver(&http, &config.sinks[0], &n, None));
        assert_eq!(result.unwrap_err(), "SMTP submission failed");
    }

    #[tokio::test]
    async fn email_implicit_starts_with_tls_handshake() {
        use tokio::io::AsyncReadExt;
        let (listener, config) = relay("implicit", "").await;
        let peer = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut header = [0; 6];
            stream.read_exact(&mut header).await.unwrap();
            assert_eq!((header[0], header[1], header[5]), (22, 3, 1)); // TLS handshake, ClientHello
        };
        let n = Notification::event(&event(Severity::Error, "web"));
        let http = client();
        let ((), result) = tokio::join!(peer, deliver(&http, &config.sinks[0], &n, None));
        assert_eq!(result.unwrap_err(), "SMTP submission failed");
    }

    #[tokio::test]
    async fn email_relay_reply_is_hidden_from_error_and_warning() {
        use tokio::io::AsyncWriteExt;
        let (listener, config) = relay("starttls", "[[route]]\nsink='mail'").await;
        let reject = || async {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream
                .write_all(format!("554 {}\r\n", token()).as_bytes())
                .await
                .unwrap();
        };
        let n = Notification::event(&event(Severity::Error, "web"));
        let http = client();
        let ((), result) = tokio::join!(reject(), deliver(&http, &config.sinks[0], &n, None));
        assert_eq!(result.unwrap_err(), "SMTP submission failed");

        let log = tempfile::NamedTempFile::new().unwrap();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(log.reopen().unwrap())
                .finish(),
        );
        let (notifier, delivery) = channel(config, None);
        let metrics = Arc::new(Metrics::new());
        notifier.notify(n, &metrics);
        drop(notifier);
        tokio::join!(
            reject(),
            run(Arc::new(Mutex::new(delivery)), metrics.clone())
        );
        let output = std::fs::read_to_string(log.path()).unwrap();
        assert!(
            output.contains("notification not delivered")
                && output.contains("SMTP submission failed")
        );
        assert!(!output.contains(&token()));
        assert_eq!(
            metrics.notifications.with_label_values(&["failed"]).get(),
            1
        );
    }

    #[tokio::test]
    async fn email_stall_times_out_once_and_worker_drains_next_item() {
        let (url, mut captured) = capture(StatusCode::OK).await;
        let tables = format!("[[sink]]\nkind='webhook'\nname='web'\nurl='{url}'\n\
            [[route]]\nsink='mail'\nmin_severity='error'\n[[route]]\nsink='mail'\nmin_severity='error'\n\
            [[route]]\nsink='web'\nmin_severity='error'");
        let (listener, config) = relay("starttls", &tables).await;
        let (notifier, delivery) = channel(config, None);
        let metrics = Arc::new(Metrics::new());
        for level in [Severity::Info, Severity::Error] {
            notifier.notify(Notification::event(&event(level, "web")), &metrics);
        }
        drop(notifier);
        let start = tokio::time::Instant::now();
        let worker = run(Arc::new(Mutex::new(delivery)), metrics.clone());
        let slow_relay = async {
            use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            tokio::time::sleep(Duration::from_secs(6)).await;
            stream
                .get_mut()
                .write_all(b"220 fixture ready\r\n")
                .await
                .unwrap();
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("EHLO "));
            line.clear();
            assert_eq!(stream.read_line(&mut line).await.unwrap(), 0);
        };
        tokio::time::timeout(Duration::from_secs(15), async {
            tokio::join!(worker, slow_relay)
        })
        .await
        .expect("worker deadline and queue drain");
        assert!(start.elapsed() >= Duration::from_secs(10));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        assert!(captured.try_recv().is_ok());
        assert!(captured.try_recv().is_err());
        assert_eq!(
            metrics.notifications.with_label_values(&["failed"]).get(),
            1
        );
        assert_eq!(metrics.notifications.with_label_values(&["sent"]).get(), 1);
    }

    fn event(severity: Severity, host: &str) -> Event {
        let mut e = crate::ingest::tests::message(Uuid::now_v7(), host).event;
        e.severity = severity;
        e
    }

    fn route(min: Option<Severity>, kinds: Vec<Kind>, host: Option<&str>) -> Route {
        Route {
            sink: 0,
            min_severity: min,
            kinds,
            host: host.map(str::to_string),
        }
    }

    fn sink(url: &str, kind: SinkKind, token: Option<String>) -> Sink {
        Sink {
            approver: None,
            name: "s".into(),
            transport: {
                let target = HttpSink {
                    url: reqwest::Url::parse(url).unwrap(),
                    token,
                };
                match kind {
                    SinkKind::Webhook => Transport::Webhook(target),
                    SinkKind::Ntfy => Transport::Ntfy(target),
                    SinkKind::Email | SinkKind::Slack | SinkKind::GithubIssue => {
                        panic!("expected webhook or ntfy")
                    }
                }
            },
        }
    }

    fn client() -> reqwest::Client {
        reqwest::Client::new()
    }

    /// An HTTP listener on 127.0.0.1 that records each request and answers `status`.
    pub(crate) async fn capture(
        status: StatusCode,
    ) -> (String, mpsc::UnboundedReceiver<(Method, HeaderMap, String)>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let app = axum::Router::new().fallback(
            move |method: Method, headers: HeaderMap, body: String| {
                let tx = tx.clone();
                async move {
                    let _ = tx.send((method, headers, body));
                    status
                }
            },
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{addr}/hook"), rx)
    }

    const SLACK: &str = "[[sink]]\nname='ops'\nkind='slack'\nurl_file='{dir}/hook'\nportal_url='https://portal.example/'\n";
    const SECRET_PATH: &str = "synthetic-hook-240";

    fn load_slack(config: &str, credential: &str) -> anyhow::Result<NotifyConfig> {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("hook"), credential).unwrap();
        load_fixture(dir.path(), config)
    }

    #[tokio::test]
    async fn slack_posts_redacted_text() {
        let (url, mut rx) = capture(StatusCode::OK).await;
        let config = load_slack(&format!(
            "chat_callback_url='https://chat.example/decision'\n{SLACK}\
             [[sink]]\nname='chat'\nkind='ntfy'\nurl='https://ntfy.example/ops'\napprover='oncall'\n\
             [[route]]\nsink='ops'\nmin_severity='error'\n\
             [[route]]\nsink='ops'\nhost='web-*'\n"
        ), &format!(" {url}/{SECRET_PATH}\n")).unwrap();
        assert!(config.chat_enabled());
        let (notifier, mut delivery) = channel(config, None);
        let metrics = Arc::new(Metrics::new());
        notifier.notify(Notification::event(&event(Severity::Info, "db")), &metrics);
        assert!(delivery.rx.try_recv().is_err());
        let mut e = event(Severity::Error, "web-<&> password=fixture host");
        e.title = "failed <!channel> & token=fixture".into();
        let id = Uuid::now_v7();
        notifier.notify(Notification::event(&e), &metrics);
        for kind in [Kind::Proposal, Kind::Auto] {
            notifier.notify(Notification::remediation(kind, &e, id, "restart"), &metrics);
        }
        drop(notifier);
        run(Arc::new(Mutex::new(delivery)), metrics.clone()).await;

        let host = "web-&lt;&amp;&gt; password=[REDACTED] host";
        let title = "failed &lt;!channel&gt; &amp; token=[REDACTED]";
        for (kind, summary, path) in [
            ("event", title.to_string(), "/events".to_string()),
            (
                "proposal",
                format!("approval needed: restart on {host}: {title}"),
                format!("/remediations/{id}"),
            ),
            (
                "auto",
                format!("auto-executed: restart on {host}: {title}"),
                format!("/remediations/{id}"),
            ),
        ] {
            let (method, headers, body) = rx.try_recv().unwrap();
            assert_eq!(method, Method::POST);
            assert_eq!(headers["content-type"], "application/json");
            assert!(!headers.contains_key("authorization") && !headers.contains_key("actions"));
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&body).unwrap(),
                serde_json::json!({
                    "text": format!("Ravn {kind} error — {host}: {summary}\nhttps://portal.example{path}")
                })
            );
        }
        assert!(rx.try_recv().is_err());
        assert_eq!(metrics.notifications.with_label_values(&["sent"]).get(), 3);
    }

    #[test]
    fn slack_checks_credentials_and_sink_fields() {
        let url = format!("https://hooks.example/{SECRET_PATH}");
        let invalid = |config: &str, credential: &str, field: &str| {
            let err = load_slack(config, credential).err().expect("invalid sink");
            let text = format!("{err:#}");
            assert!(
                text.contains("sink \"ops\"") && text.contains(field),
                "{text}"
            );
            assert!(
                !text.contains(&url) && !text.contains(SECRET_PATH),
                "{text}"
            );
        };
        for (key, value) in [
            ("url", url.as_str()),
            ("token_file", "token"),
            ("approver", "oncall"),
        ] {
            invalid(&format!("{SLACK}{key}='{value}'\n"), &url, key);
        }
        invalid(
            &SLACK.replace("url_file='{dir}/hook'\n", ""),
            &url,
            "url_file",
        );
        invalid(&SLACK.replace("{dir}/hook", &url), &url, "reading url_file");
        invalid(
            &SLACK.replace("portal_url='https://portal.example/'\n", ""),
            &url,
            "portal_url",
        );
        for bad in [
            " \n",
            "relative",
            "https://",
            "https:hooks.example/path",
            "ftp://h/path",
            "http://hooks.example/path",
            "https://user:pass@hooks.example/path",
        ] {
            invalid(SLACK, &bad.replace("path", SECRET_PATH), "url_file");
        }
        for origin in [
            "relative",
            "https://",
            "ftp://p",
            "http://p",
            "https://p/path",
            "https://p/a/..",
            "https://p/?query",
            "https://p/#fragment",
            "https://user@p",
            "https://user:pass@p",
            "https://@p",
        ] {
            invalid(
                &SLACK.replace("https://portal.example/", origin),
                &url,
                "portal_url",
            );
        }
        for origin in ["https://p:8443", "http://localhost:8080/", "http://[::1]"] {
            assert!(load_slack(&SLACK.replace("https://portal.example/", origin), &url).is_ok());
        }
        for kind in ["webhook", "ntfy"] {
            let config = format!("[[sink]]\nname='ops'\nkind='{kind}'\n");
            invalid(&config, &url, "url");
            let config = format!("{config}url='{url}'\n");
            for field in ["url_file", "portal_url"] {
                invalid(&format!("{config}{field}='{url}'\n"), &url, field);
            }
        }
    }

    #[tokio::test]
    async fn slack_delivery_error_hides_url() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for send_status in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/{SECRET_PATH}", listener.local_addr().unwrap());
            let peer = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0; 4096];
                assert!(socket.read(&mut request).await.unwrap() > 0);
                if send_status {
                    let response = format!(
                        "HTTP/1.1 429 Too Many Requests\r\nContent-Length: {}\r\n\r\n{SECRET_PATH}",
                        SECRET_PATH.len()
                    );
                    socket.write_all(response.as_bytes()).await.unwrap();
                }
            });
            let config = load_slack(SLACK, &url).unwrap();
            let n = Notification::event(&event(Severity::Error, "host"));
            let err = deliver(&client(), &config.sinks[0], &n, None)
                .await
                .unwrap_err();
            peer.await.unwrap();
            assert!(!err.is_empty() && !err.contains(&url) && !err.contains(SECRET_PATH));
            if send_status {
                assert_eq!(err, "HTTP 429 Too Many Requests");
            }
        }
    }

    #[test]
    fn chat_config_is_checked() {
        let sink = "[[sink]]\nname='ops'\nkind='ntfy'\nurl='https://ntfy.example/topic'\n";
        let mapped = format!("{sink}approver='alice'\n");
        assert!(load_err(&mapped).contains("sink \"ops\""));
        assert!(load_err(&format!(
            "chat_callback_url='https://ravn.example/chat/callback'\n{sink}approver='  '\n"
        ))
        .contains("sink \"ops\""));
        for bad in [
            "ftp://h/x",
            "http://h/x",
            "https://h/x,y",
            "https://h/x;y",
            "bad",
        ] {
            let config = format!("chat_callback_url='{bad}/secret-path-231'\n{mapped}");
            assert!(load_err(&config).contains("sink \"ops\""));
        }
        let insecure_sink = mapped.replace("https://ntfy.example", "http://ntfy.example");
        assert!(
            load_err(&format!("chat_callback_url='https://h/x'\n{insecure_sink}"))
                .contains("https")
        );
        for good in ["https://h/x", "http://localhost/x", "http://[::1]/x"] {
            let prefix = format!("chat_callback_url='{good}'\n");
            assert!(load(&format!("{prefix}{mapped}")).0.unwrap().chat_enabled());
            assert!(!load(&format!("{prefix}{sink}")).0.unwrap().chat_enabled());
        }
    }

    #[tokio::test]
    async fn ntfy_carries_actions() {
        let (url, mut rx) = capture(StatusCode::OK).await;
        let callback = reqwest::Url::parse("https://ravn.example/chat/callback").unwrap();
        let (approve, reject) = ("ab".repeat(32), "cd".repeat(32));
        let n = Notification::remediation(
            Kind::Proposal,
            &event(Severity::Error, "h"),
            Uuid::now_v7(),
            "t",
        );
        deliver(
            &client(),
            &sink(&url, SinkKind::Ntfy, None),
            &n,
            Some((&callback, &approve, &reject)),
        )
        .await
        .unwrap();
        let (_, headers, _) = rx.recv().await.unwrap();
        assert_eq!(headers["actions"].to_str().unwrap(), format!(
            "http, Approve, {callback}, method=POST, body={approve}, clear=true; http, Reject, {callback}, method=POST, body={reject}, clear=true"
        ));
    }

    #[tokio::test]
    async fn webhook_carries_callback() {
        let (url, mut rx) = capture(StatusCode::OK).await;
        let callback = reqwest::Url::parse("https://ravn.example/chat/callback").unwrap();
        let (approve, reject) = ("ab".repeat(32), "cd".repeat(32));
        let n = Notification::remediation(
            Kind::Proposal,
            &event(Severity::Error, "h"),
            Uuid::now_v7(),
            "t",
        );
        deliver(
            &client(),
            &sink(&url, SinkKind::Webhook, None),
            &n,
            Some((&callback, &approve, &reject)),
        )
        .await
        .unwrap();
        let (_, _, body) = rx.recv().await.unwrap();
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            v["callback"],
            serde_json::json!({"url": callback.as_str(), "approve": approve, "reject": reject})
        );
    }

    async fn check_without_actions(prefix: &str) {
        let (url, mut rx) = capture(StatusCode::OK).await;
        let config = load(&format!(
            "{prefix}[[sink]]\nname='w'\nkind='webhook'\nurl='{url}'\n\
            [[sink]]\nname='n'\nkind='ntfy'\nurl='{url}'\n\
            [[route]]\nsink='w'\n[[route]]\nsink='n'\n"
        ))
        .0
        .unwrap();
        let (notifier, delivery) = channel(config, None);
        let metrics = Arc::new(Metrics::new());
        notifier.notify(
            Notification::remediation(
                Kind::Proposal,
                &event(Severity::Error, "h"),
                Uuid::now_v7(),
                "t",
            ),
            &metrics,
        );
        drop(notifier);
        run(Arc::new(Mutex::new(delivery)), metrics).await;
        let (_, _, body) = rx.try_recv().unwrap();
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(v.get("callback").is_none());
        let (_, headers, _) = rx.try_recv().unwrap();
        assert!(headers.get("actions").is_none());
    }

    #[tokio::test]
    async fn unmapped_sink_gets_no_actions() {
        check_without_actions("chat_callback_url='https://ravn.example/chat/callback'\n").await;
    }

    #[tokio::test]
    async fn chat_off_sends_no_actions() {
        check_without_actions("").await;
    }

    // ── load_ ──────────────────────────────────────────────────────────────

    #[test]
    fn load_example_file() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/notify.toml");
        let config = load_file(&path).expect("example loads as is");
        assert_eq!(config.sinks.len(), 2);
        assert!(!config.routes.is_empty());

        let example = std::fs::read_to_string(path).unwrap();
        let (_, github) = example.split_once("# GitHub issues for unresolved incidents. Uncomment the sink and its route together.\n").unwrap();
        let (github, _) = github
            .split_once("# Uncomment both tables to enable email.")
            .unwrap();
        let github = github
            .lines()
            .map(|line| line.strip_prefix("# ").unwrap_or(line))
            .collect::<Vec<_>>()
            .join("\n")
            .replace(
                "/run/credentials/ravn-server.service/github-issues",
                "{dir}/credential",
            );
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("credential"), token()).unwrap();
        let (enabled, _) = channel(load_fixture(dir.path(), &github).unwrap(), None);
        assert_eq!(
            enabled
                .destination("prod-db", Severity::Error)
                .unwrap()
                .name,
            "github-ops"
        );
        assert!(enabled.destination("prod-db", Severity::Warning).is_none());
        let (active, email) = example
            .split_once("# Uncomment both tables to enable email.\n")
            .expect("commented email sink");
        let email = email
            .lines()
            .map(|line| line.strip_prefix("# ").unwrap_or(line))
            .collect::<Vec<_>>()
            .join("\n");
        let enabled = format!("{active}{email}").replace(
            "/run/credentials/ravn-server.service/smtp-password",
            "{dir}/password",
        );
        let enabled =
            mail_config(&enabled, Some(token().as_bytes())).expect("enabled email example");
        let mail = enabled
            .sinks
            .iter()
            .position(|s| matches!(s.transport, Transport::Email(_)))
            .unwrap();
        assert_eq!(enabled.sinks.len(), 3);
        assert!(enabled
            .routes
            .iter()
            .any(|r| r.sink == mail && r.min_severity == Some(Severity::Error)));
    }

    #[test]
    fn load_missing_file_is_an_error() {
        assert!(load_file(Path::new("/nonexistent/ravn231/notify.toml")).is_err());
    }

    #[test]
    fn load_unknown_field_is_an_error() {
        let text = load_err(
            "[[sink]]\nname = \"a\"\nkind = \"ntfy\"\nurl = \"https://h/secret-path-231\"\n\
             [[route]]\nsink = \"a\"\nmin_severty = \"error\"\n",
        );
        assert!(text.contains("min_severty"), "{text}");
    }

    #[test]
    fn load_unknown_sink_is_an_error() {
        let text = load_err(
            "[[sink]]\nname = \"a\"\nkind = \"ntfy\"\nurl = \"https://h/secret-path-231\"\n\
             [[route]]\nsink = \"b\"\n",
        );
        assert!(
            text.contains("route 1") && text.contains("[[sink]]"),
            "{text}"
        );
    }

    #[test]
    fn load_duplicate_sink_is_an_error() {
        let one = "[[sink]]\nname = \"a\"\nkind = \"ntfy\"\nurl = \"https://h/secret-path-231\"\n";
        let text = load_err(&format!("{one}{one}"));
        assert!(
            text.contains("sink \"a\"") && text.contains("duplicate"),
            "{text}"
        );
    }

    #[test]
    fn load_bad_scheme_is_an_error() {
        let text = load_err(
            "[[sink]]\nname = \"a\"\nkind = \"webhook\"\nurl = \"ftp://h/secret-path-231\"\n",
        );
        assert!(
            text.contains("sink \"a\"") && text.contains("scheme"),
            "{text}"
        );
        load_err(
            "[[sink]]\nname = \"a\"\nkind = \"webhook\"\nurl = \"not a url secret-path-231\"\n",
        );
    }

    #[test]
    fn load_token_on_http_is_refused() {
        let Err(e) = load_with_token("http://relay.example/secret-path-231", &token()) else {
            panic!("token over plain http to a remote host must be refused")
        };
        let text = format!("{e:#}");
        assert!(
            text.contains("https") && !text.contains("secret-path-231"),
            "{text}"
        );
        assert!(!text.contains(&token()), "{text}");
        for ok in [
            "http://127.0.0.1:8080/x",
            "http://[::1]:8080/x",
            "http://localhost/x",
            "https://relay.example/x",
        ] {
            let config = load_with_token(ok, &format!("{}\n", token())).expect(ok);
            let Transport::Webhook(target) = &config.sinks[0].transport else {
                panic!("expected webhook")
            };
            assert_eq!(target.token.as_deref(), Some(token().as_str()), "{ok}");
        }
    }

    #[test]
    fn load_empty_token_file_is_an_error() {
        let Err(e) = load_with_token("https://h/secret-path-231", " \n") else {
            panic!("empty token file must be refused")
        };
        assert!(format!("{e:#}").contains("empty"));
    }

    #[test]
    fn load_bad_token_value_is_an_error() {
        let bad = format!("{}\u{7}{}", token(), token());
        let Err(e) = load_with_token("https://h/secret-path-231", &bad) else {
            panic!("a token with a control character must be refused")
        };
        let text = format!("{e:#}");
        assert!(
            text.contains("header") && !text.contains(&token()),
            "{text}"
        );
    }

    #[test]
    fn load_empty_kinds_is_an_error() {
        let text = load_err(
            "[[sink]]\nname = \"a\"\nkind = \"ntfy\"\nurl = \"https://h/secret-path-231\"\n\
             [[route]]\nsink = \"a\"\nkinds = []\n",
        );
        assert!(text.contains("route 1") && text.contains("kinds"), "{text}");
    }

    #[test]
    fn load_malformed_url_line_hides_source() {
        let text = load_err(
            "[[sink]]\nname = \"a\"\nkind = \"webhook\"\nurl = \"https://h/secret-path-231\n",
        );
        assert!(text.contains("line 4"), "{text}");
        load_err(
            "[[sink]]\nname = \"a\"\nkind = \"webhook\"\nurl = [\"https://h/secret-path-231\"]\n",
        );
    }

    #[test]
    fn load_url_in_wrong_field_is_hidden() {
        let sink = "[[sink]]\nname = \"a\"\nkind = \"ntfy\"\nurl = \"https://h/x\"\n";
        load_err(&format!(
            "{sink}[[route]]\nsink = \"https://h/secret-path-231\"\n"
        ));
        load_err(&format!(
            "{sink}[[route]]\nsink = \"a\"\nkinds = \"https://h/secret-path-231\"\n"
        ));
        let text = load_err(
            "[[sink]]\nname = \"a\"\nkind = \"https://h/secret-path-231\"\nurl = \"https://h/x\"\n",
        );
        assert!(text.contains("line 3"), "{text}");
    }

    // ── route_ ─────────────────────────────────────────────────────────────

    #[test]
    fn route_min_severity() {
        let r = route(Some(Severity::Error), vec![], None);
        assert!(r.matches_notification(&Notification::event(&event(Severity::Error, "web-01"))));
        assert!(r.matches_notification(&Notification::event(&event(Severity::Critical, "web-01"))));
        assert!(!r.matches_notification(&Notification::event(&event(Severity::Warning, "web-01"))));
    }

    #[test]
    fn route_kinds() {
        let e = event(Severity::Info, "web-01");
        let r = route(None, vec![Kind::Proposal, Kind::Auto], None);
        assert!(!r.matches_notification(&Notification::event(&e)));
        assert!(r.matches_notification(&Notification::remediation(
            Kind::Proposal,
            &e,
            Uuid::now_v7(),
            "t"
        )));
        assert!(r.matches_notification(&Notification::remediation(
            Kind::Auto,
            &e,
            Uuid::now_v7(),
            "t"
        )));
    }

    #[test]
    fn route_host_glob() {
        let r = route(None, vec![], Some("web-*"));
        assert!(r.matches_notification(&Notification::event(&event(Severity::Info, "web-01"))));
        assert!(!r.matches_notification(&Notification::event(&event(Severity::Info, "db-01"))));
    }

    fn notifier(routes: Vec<Route>, sinks: usize) -> (Notifier, Delivery) {
        let sinks = (0..sinks)
            .map(|_| sink("https://h/x", SinkKind::Webhook, None))
            .collect();
        channel(
            NotifyConfig {
                chat_url: None,
                sinks,
                routes,
            },
            None,
        )
    }

    #[test]
    fn route_unmatched_sends_nothing() {
        let (n, mut d) = notifier(vec![route(Some(Severity::Critical), vec![], None)], 1);
        n.notify(
            Notification::event(&event(Severity::Error, "web-01")),
            &Metrics::new(),
        );
        assert!(d.rx.try_recv().is_err());
    }

    #[test]
    fn route_one_copy_per_sink() {
        let mut second = route(None, vec![Kind::Event], None);
        second.sink = 1;
        let routes = vec![
            route(None, vec![], None),
            route(Some(Severity::Error), vec![], Some("web-*")),
            second,
        ];
        let (n, mut d) = notifier(routes, 2);
        n.notify(
            Notification::event(&event(Severity::Error, "web-01")),
            &Metrics::new(),
        );
        let mut got = vec![d.rx.try_recv().unwrap().0, d.rx.try_recv().unwrap().0];
        got.sort();
        assert_eq!(got, vec![0, 1]);
        assert!(d.rx.try_recv().is_err());
    }

    // ── queue ──────────────────────────────────────────────────────────────

    #[test]
    fn queue_full_drops() {
        let (n, _d) = notifier(vec![route(None, vec![], None)], 1);
        let metrics = Metrics::new();
        let e = event(Severity::Error, "web-01");
        let started = std::time::Instant::now();
        for _ in 0..=QUEUE {
            n.notify(Notification::event(&e), &metrics);
        }
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "notify must not wait"
        );
        let dropped = metrics.notifications.with_label_values(&["dropped"]).get();
        assert_eq!(dropped, 1);
    }

    // ── secret_ ────────────────────────────────────────────────────────────

    #[test]
    fn secret_title_is_redacted() {
        let mut e = event(Severity::Error, "web-01 password=Fixture-Pw-231");
        e.title = "nginx failed password=Fixture-Pw-231".into();
        for n in [
            Notification::event(&e),
            Notification::remediation(Kind::Proposal, &e, Uuid::now_v7(), "restart"),
        ] {
            assert!(!n.title.contains("Fixture-Pw-231"), "{}", n.title);
            assert!(!n.host.contains("Fixture-Pw-231"), "{}", n.host);
            assert!(n.title.contains("[REDACTED]"), "{}", n.title);
        }
    }

    #[tokio::test]
    async fn secret_error_has_no_url() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let url = format!("http://127.0.0.1:{port}/secret-path-231");
        let s = sink(&url, SinkKind::Webhook, Some(token()));
        let n = Notification::event(&event(Severity::Error, "web-01"));
        let err = deliver(&client(), &s, &n, None).await.unwrap_err();
        assert_eq!(err, "could not connect");
        assert!(!err.contains(&port.to_string()), "{err}");
        assert!(!err.contains("secret-path-231"), "{err}");
        assert!(!err.contains(&token()), "{err}");
    }

    #[tokio::test]
    async fn secret_redirect_is_not_followed() {
        let (target, mut target_rx) = capture(StatusCode::OK).await;
        let app = axum::Router::new().fallback(move || {
            let target = target.clone();
            async move { (StatusCode::TEMPORARY_REDIRECT, [("location", target)]) }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        // The client `channel` builds, not a default one.
        let (_, d) = channel(
            NotifyConfig {
                chat_url: None,
                sinks: vec![],
                routes: vec![],
            },
            None,
        );
        let s = sink(
            &format!("http://{addr}/x"),
            SinkKind::Webhook,
            Some(token()),
        );
        let n = Notification::event(&event(Severity::Error, "web-01"));
        let err = deliver(&d.http, &s, &n, None).await.unwrap_err();
        assert!(err.contains("307"), "{err}");
        assert!(target_rx.try_recv().is_err(), "the redirect was followed");
    }

    #[tokio::test]
    async fn timeout_is_named() {
        // Bound but never accepted: the connect completes, the request hangs.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/x", listener.local_addr().unwrap());
        let http = reqwest::Client::builder()
            .timeout(Duration::from_millis(200))
            .build()
            .unwrap();
        let s = sink(&url, SinkKind::Webhook, None);
        let n = Notification::event(&event(Severity::Error, "web-01"));
        assert_eq!(deliver(&http, &s, &n, None).await.unwrap_err(), "timed out");
    }

    // ── webhook_ / ntfy_ ───────────────────────────────────────────────────

    #[tokio::test]
    async fn webhook_posts_json_with_bearer() {
        let (url, mut rx) = capture(StatusCode::OK).await;
        let config = NotifyConfig {
            chat_url: None,
            sinks: vec![sink(&url, SinkKind::Webhook, Some(token()))],
            routes: vec![route(None, vec![], None)],
        };
        let (notifier, delivery) = channel(config, None);
        let metrics = Arc::new(Metrics::new());
        tokio::spawn(run(Arc::new(Mutex::new(delivery)), metrics.clone()));
        let e = event(Severity::Error, "web-01");
        notifier.notify(Notification::event(&e), &metrics);

        let (method, headers, body) = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(method, Method::POST);
        assert_eq!(
            headers["authorization"].to_str().unwrap(),
            format!("Bearer {}", token())
        );
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["source"], "ravn");
        assert_eq!(v["kind"], "event");
        assert_eq!(v["severity"], "error");
        assert_eq!(v["host"], "web-01");
        assert_eq!(v["title"], "nginx.service failed");
        assert_eq!(v["event_id"], e.id.to_string());
        assert!(v["proposal_id"].is_null());
        assert!(v["incident_id"].is_null());
        assert!(v["occurred_at"].is_string());

        for _ in 0..50 {
            if metrics.notifications.with_label_values(&["sent"]).get() == 1 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("sent was not counted");
    }

    #[tokio::test]
    async fn webhook_carries_incident_id() {
        let (url, mut rx) = capture(StatusCode::OK).await;
        let s = sink(&url, SinkKind::Webhook, None);
        let id = Uuid::now_v7();
        let n = Notification::event(&event(Severity::Error, "web-01")).incident(id);
        deliver(&client(), &s, &n, None).await.unwrap();
        let (_, _, body) = rx.recv().await.unwrap();
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["incident_id"], id.to_string());
    }

    #[tokio::test]
    async fn webhook_non_2xx_is_failed() {
        let (url, _rx) = capture(StatusCode::INTERNAL_SERVER_ERROR).await;
        let s = sink(&url, SinkKind::Webhook, None);
        let n = Notification::event(&event(Severity::Error, "web-01"));
        let err = deliver(&client(), &s, &n, None).await.unwrap_err();
        assert!(err.contains("500"), "{err}");
    }

    #[tokio::test]
    async fn ntfy_posts_title_and_priority() {
        let (url, mut rx) = capture(StatusCode::OK).await;
        let s = sink(&url, SinkKind::Ntfy, None);
        let e = event(Severity::Critical, "web-01");
        let n = Notification::remediation(Kind::Proposal, &e, Uuid::now_v7(), "restart-unit");
        deliver(&client(), &s, &n, None).await.unwrap();
        let (method, headers, body) = rx.recv().await.unwrap();
        assert_eq!(method, Method::POST);
        assert_eq!(headers["title"], "Ravn proposal critical");
        assert_eq!(headers["priority"], "5");
        assert_eq!(headers["tags"], "ravn,proposal");
        assert!(headers.get("authorization").is_none());
        assert_eq!(
            body,
            "web-01: approval needed: restart-unit on web-01: nginx.service failed"
        );
    }
}
