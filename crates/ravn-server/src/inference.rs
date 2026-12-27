//! Control-plane inference (#58): request a plain-language explanation for a
//! Kubernetes event from a shared, configurable, OpenAI-compatible inference
//! endpoint.
//!
//! This is the LLM "last mile" for K8s signals. The K8s controller and
//! node-agent are detection-only (no per-pod/per-node model), so their events
//! arrive without an explanation; the control plane fills it in **off the
//! detection path** (the alert has already fired) by calling a shared service.
//! If inference is slow or unreachable the event simply keeps its deterministic
//! title — safe failure.

use std::time::Duration;

use anyhow::Context;
use chrono::Utc;
use ravn_core::{changes_prompt, redact, Event, Explanation, Payload, RecentChange};
use serde::Deserialize;

/// System prompt: constrains the model to a short explanation + one check,
/// returned as JSON so we can split the two reliably.
const SYSTEM_PROMPT: &str = "You are Ravn, a Kubernetes operations assistant. Given a \
single already-detected cluster event, explain in 2-3 plain sentences what it most \
likely means and why it matters. Then suggest one concrete kubectl command or check an \
operator could run. You never decide whether something is wrong — the event is already \
flagged; you only explain it. Reply ONLY with a JSON object: \
{\"explanation\": \"...\", \"suggested_check\": \"...\"}.";

/// A configured client for an OpenAI-compatible chat-completions endpoint.
pub struct InferenceClient {
    endpoint: String,
    model: String,
    api_key: Option<String>,
    http: reqwest::Client,
}

#[derive(Deserialize)]
struct ChatResponse {
    choices: Vec<Choice>,
}

#[derive(Deserialize)]
struct Choice {
    message: ChatMessage,
}

#[derive(Deserialize)]
struct ChatMessage {
    content: String,
}

impl InferenceClient {
    /// Build a client. `endpoint` is the OpenAI-compatible base URL (e.g.
    /// `http://inference.svc/v1`); `/chat/completions` is appended per request.
    pub fn new(
        endpoint: String,
        model: String,
        api_key: Option<String>,
        timeout: Duration,
    ) -> Self {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .expect("building HTTP client");
        Self {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            model,
            api_key,
            http,
        }
    }

    /// Request an explanation for an event. Returns `Err` on any transport or
    /// parse failure so the caller can log and move on (the alert already fired).
    /// `changes` are the fault's recent changes (#253), given as context only.
    pub async fn explain(
        &self,
        event: &Event,
        changes: &[RecentChange],
    ) -> anyhow::Result<Explanation> {
        let body = serde_json::json!({
            "model": self.model,
            "messages": [
                { "role": "system", "content": SYSTEM_PROMPT },
                { "role": "user", "content": build_user_prompt(event, changes) },
            ],
            "max_tokens": 512,
            "temperature": 0.2,
        });

        let mut req = self
            .http
            .post(format!("{}/chat/completions", self.endpoint))
            .json(&body);
        if let Some(key) = &self.api_key {
            req = req.bearer_auth(key);
        }

        let resp = req.send().await.context("calling inference endpoint")?;
        let status = resp.status();
        if !status.is_success() {
            anyhow::bail!("inference endpoint returned {status}");
        }
        let parsed: ChatResponse = resp.json().await.context("parsing inference response")?;
        let content = parsed
            .choices
            .into_iter()
            .next()
            .map(|c| c.message.content)
            .context("inference response had no choices")?;

        let (text, suggested_check) = parse_explanation(&content);
        Ok(Explanation {
            text,
            suggested_check,
            model: self.model.clone(),
            generated_at: Utc::now(),
        })
    }
}

/// Build the user prompt describing a K8s event or an alert (#232) for the model.
fn build_user_prompt(event: &Event, changes: &[RecentChange]) -> String {
    let head = format!("Event: {} (severity: {:?}).", event.title, event.severity);
    let detail = match &event.payload {
        Payload::KubeWorkload(p) => {
            let container = p
                .container
                .as_deref()
                .map(|c| format!(", container {c}"))
                .unwrap_or_default();
            let msg = p.message.as_deref().unwrap_or("");
            format!(
                "Kubernetes workload signal: {} {}/{}{} — reason {}. {}",
                if p.object_kind.is_empty() {
                    "object"
                } else {
                    &p.object_kind
                },
                p.namespace,
                p.name,
                container,
                p.reason,
                msg
            )
        }
        Payload::KubeNode(p) => format!(
            "Kubernetes node signal: node {} condition {}. {}",
            p.node,
            p.condition,
            p.message.as_deref().unwrap_or("")
        ),
        Payload::Alert(p) => {
            let mut line = format!("Alert {} ({:?}) on {}.", p.alertname, p.status, event.host);
            for (label, key) in [("Summary", "summary"), ("Description", "description")] {
                if let Some(text) = p.annotations.get(key) {
                    line.push_str(&format!(" {label}: {text}."));
                }
            }
            let labels: Vec<String> = p.labels.iter().map(|(k, v)| format!("{k}={v}")).collect();
            format!(
                "{line} Labels: {}.\nThis alert comes from monitoring and may concern a host or \
                 service rather than a Kubernetes cluster; the check need not be a kubectl command.",
                labels.join(", ")
            )
        }
        // Non-K8s events are explained on the host agent; we only reach here for
        // K8s sources and alerts, but degrade gracefully.
        _ => event.title.clone(),
    };
    let evidence = ravn_core::evidence_prompt(event.payload.evidence());
    let changes = changes_prompt(changes);
    if changes.is_empty() {
        return redact(&format!(
            "{head}
{detail}{evidence}"
        ));
    }
    // The block redacts each change; the whole prompt is redacted again (#213).
    redact(&format!(
        "{head}
{detail}{evidence}
{changes}"
    ))
}

/// Parse the model's reply into (explanation, suggested_check), tolerating a
/// bare JSON object, JSON embedded in prose, or plain text.
pub fn parse_explanation(content: &str) -> (String, Option<String>) {
    let from_json = |v: &serde_json::Value| -> Option<(String, Option<String>)> {
        let text = v.get("explanation")?.as_str()?.trim().to_string();
        let check = v
            .get("suggested_check")
            .and_then(|c| c.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        Some((text, check))
    };

    if let Ok(v) = serde_json::from_str::<serde_json::Value>(content) {
        if let Some(parsed) = from_json(&v) {
            return parsed;
        }
    }
    if let (Some(start), Some(end)) = (content.find('{'), content.rfind('}')) {
        if start < end {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&content[start..=end]) {
                if let Some(parsed) = from_json(&v) {
                    return parsed;
                }
            }
        }
    }
    // Lenient last resort: a verbose small model can hit max_tokens and emit
    // *truncated* JSON that won't parse. Pull the string fields out by hand so
    // the portal shows the sentence, not raw `{"explanation": ...`.
    if let Some(text) = extract_string_field(content, "explanation") {
        let check = extract_string_field(content, "suggested_check").filter(|s| !s.is_empty());
        return (text.trim().to_string(), check);
    }
    (content.trim().to_string(), None)
}

/// Extract a JSON string field's value by name, tolerating a truncated object
/// (returns what was read so far if the closing quote is missing). Handles the
/// common backslash escapes.
fn extract_string_field(content: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let rest = &content[content.find(&needle)? + needle.len()..];
    let after_colon = rest[rest.find(':')? + 1..].trim_start();
    let mut chars = after_colon.chars();
    if chars.next()? != '"' {
        return None;
    }
    let mut out = String::new();
    let mut escaped = false;
    for c in chars {
        if escaped {
            out.push(match c {
                'n' => '\n',
                't' => '\t',
                'r' => '\r',
                other => other, // covers " \ / and anything else
            });
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '"' {
            return Some(out);
        } else {
            out.push(c);
        }
    }
    // Truncated before the closing quote — return the partial value.
    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ravn_core::{AgentId, KubeNodePayload, KubeWorkloadPayload, Severity};
    use uuid::Uuid;

    fn event(payload: Payload, title: &str) -> Event {
        let now = Utc::now();
        Event {
            id: Uuid::now_v7(),
            occurred_at: now,
            observed_at: now,
            agent_id: AgentId(Uuid::nil()),
            host: "ravn-dev".into(),
            severity: Severity::Error,
            title: title.into(),
            category_hints: vec![],
            payload,
        }
    }

    /// Fixture secrets (#213): none may reach the inference endpoint.
    const SECRETS: [&str; 3] = ["Fixture-K8s-213", "Fixture-Tok-213", "Fixture-Change-213"];

    /// A config drift change whose title holds a secret (#253).
    fn secret_change(secret: &str) -> RecentChange {
        RecentChange {
            at: Utc::now() - chrono::Duration::minutes(5),
            kind: "config_drift".into(),
            summary: format!("config drift: /etc/app/env DB_PASSWORD={secret}"),
            event_id: None,
        }
    }

    #[test]
    fn prompt_lists_recent_changes_redacted() {
        let e = event(
            Payload::KubeWorkload(KubeWorkloadPayload {
                namespace: "shop".into(),
                object_kind: "Pod".into(),
                name: "api-0".into(),
                reason: "CrashLoopBackOff".into(),
                message: Some("back-off".into()),
                ..Default::default()
            }),
            "CrashLoopBackOff: Pod shop/api-0",
        );
        let prompt = build_user_prompt(&e, &[secret_change("Fixture-Title-213")]);
        for want in ["Context only", "/etc/app/env", "[REDACTED]"] {
            assert!(prompt.contains(want), "{want} missing: {prompt}");
        }
        assert!(!prompt.contains("Fixture-Title-213"), "{prompt}");
        // Without changes the prompt is today's, byte for byte.
        assert_eq!(
            build_user_prompt(&e, &[]),
            "Event: CrashLoopBackOff: Pod shop/api-0 (severity: Error).\n\
             Kubernetes workload signal: Pod shop/api-0 — reason CrashLoopBackOff. back-off"
        );
    }

    fn secret_event() -> Event {
        event(
            Payload::KubeWorkload(KubeWorkloadPayload {
                namespace: "shop".into(),
                object_kind: "Pod".into(),
                name: "api-0".into(),
                reason: "CrashLoopBackOff".into(),
                message: Some(
                    "FATAL: dial postgres://shop:Fixture-K8s-213@pg.shop.svc:5432/shop: API_TOKEN=Fixture-Tok-213 rejected"
                        .into(),
                ),
                ..Default::default()
            }),
            "CrashLoopBackOff: Pod shop/api-0",
        )
    }

    #[test]
    fn alert_prompt_names_alert_and_redacts() {
        let alert = |status| {
            event(
                Payload::Alert(ravn_core::AlertPayload {
                    alertname: "DiskFull".into(),
                    status,
                    fingerprint: "fp".into(),
                    labels: [("instance".to_string(), "web-01:9100".to_string())].into(),
                    annotations: [
                        ("summary".to_string(), "/ is 97% full".to_string()),
                        (
                            "description".to_string(),
                            format!("token API_TOKEN={} in the log", SECRETS[1]),
                        ),
                    ]
                    .into(),
                    starts_at: Utc::now(),
                    ..Default::default()
                }),
                "DiskFull: / is 97% full",
            )
        };
        for (status, word) in [
            (ravn_core::AlertStatus::Firing, "Firing"),
            (ravn_core::AlertStatus::Resolved, "Resolved"),
        ] {
            let prompt = build_user_prompt(&alert(status), &[]);
            for want in [
                "Alert DiskFull",
                word,
                "/ is 97% full",
                "instance=web-01:9100",
            ] {
                assert!(prompt.contains(want), "{want} missing: {prompt}");
            }
            assert!(!prompt.contains(SECRETS[1]), "secret leaked: {prompt}");
        }
    }

    #[tokio::test]
    async fn request_body_carries_no_fixture_secret() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let app = axum::Router::new().route(
            "/chat/completions",
            axum::routing::post(move |body: String| {
                let _ = tx.send(body);
                async { r#"{"choices":[{"message":{"content":"{\"explanation\":\"x\"}"}}]}"# }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let client = InferenceClient::new(
            endpoint,
            "m".into(),
            Some("k".into()),
            Duration::from_secs(5),
        );
        client
            .explain(&secret_event(), &[secret_change(SECRETS[2])])
            .await
            .unwrap();
        let body = rx.recv().await.unwrap();
        let leaked: Vec<&str> = SECRETS.into_iter().filter(|s| body.contains(s)).collect();
        assert!(
            leaked.is_empty() && body.contains("[REDACTED]") && body.contains("/etc/app/env"),
            "left the control plane: {leaked:?}"
        );
    }

    #[test]
    fn parses_bare_json() {
        let (text, check) =
            parse_explanation(r#"{"explanation":"It crashed.","suggested_check":"kubectl logs"}"#);
        assert_eq!(text, "It crashed.");
        assert_eq!(check.as_deref(), Some("kubectl logs"));
    }

    #[test]
    fn parses_json_embedded_in_prose() {
        let (text, check) = parse_explanation(
            "Sure!\n{\"explanation\": \"OOM.\", \"suggested_check\": \"free -m\"} hope that helps",
        );
        assert_eq!(text, "OOM.");
        assert_eq!(check.as_deref(), Some("free -m"));
    }

    #[test]
    fn recovers_explanation_from_truncated_json() {
        // A verbose model hit max_tokens mid-object: the explanation closed but
        // suggested_check was cut off. We must still show the sentence.
        let content = r#"{"explanation": "The pod is crash-looping because the container keeps exiting.", "s"#;
        let (text, check) = parse_explanation(content);
        assert_eq!(
            text,
            "The pod is crash-looping because the container keeps exiting."
        );
        assert!(check.is_none());
        assert!(
            !text.starts_with('{'),
            "must not leak raw JSON into the text"
        );
    }

    #[test]
    fn recovers_both_fields_from_unterminated_object() {
        // Whole object never closed (no final }), both string values intact.
        let content = r#"{"explanation": "OOMKilled.", "suggested_check": "kubectl top pod"#;
        let (text, check) = parse_explanation(content);
        assert_eq!(text, "OOMKilled.");
        assert_eq!(check.as_deref(), Some("kubectl top pod"));
    }

    #[test]
    fn falls_back_to_plain_text() {
        let (text, check) = parse_explanation("just some prose, no json");
        assert_eq!(text, "just some prose, no json");
        assert!(check.is_none());
    }

    #[test]
    fn empty_suggested_check_becomes_none() {
        let (_t, check) = parse_explanation(r#"{"explanation":"x","suggested_check":""}"#);
        assert!(check.is_none());
    }

    #[test]
    fn workload_prompt_mentions_namespace_reason_container() {
        let p = Payload::KubeWorkload(KubeWorkloadPayload {
            namespace: "ravn-test".into(),
            object_kind: "Pod".into(),
            name: "crasher".into(),
            reason: "CrashLoopBackOff".into(),
            message: Some("back-off restarting".into()),
            container: Some("boom".into()),
            ..Default::default()
        });
        let prompt = build_user_prompt(&event(p, "CrashLoopBackOff: Pod ravn-test/crasher"), &[]);
        assert!(prompt.contains("ravn-test"));
        assert!(prompt.contains("CrashLoopBackOff"));
        assert!(prompt.contains("boom"));
    }

    #[test]
    fn workload_prompt_carries_evidence_redacted() {
        let p = Payload::KubeWorkload(KubeWorkloadPayload {
            namespace: "ravn-test".into(),
            object_kind: "Pod".into(),
            name: "crasher".into(),
            reason: "CrashLoopBackOff".into(),
            evidence: vec![ravn_core::EvidenceItem {
                check: ravn_core::EvidenceCheck::PreviousLogs {
                    namespace: "ravn-test".into(),
                    pod: "crasher".into(),
                    container: None,
                },
                ok: true,
                output: "password=Fixture-Pw-251\ncrashing".into(),
                truncated: false,
            }],
            ..Default::default()
        });
        let prompt = build_user_prompt(&event(p, "CrashLoopBackOff: Pod ravn-test/crasher"), &[]);
        // The block starts on its own line, never joined to the detail.
        assert!(prompt.contains("\nEvidence (read-only checks"), "{prompt}");
        assert!(
            prompt.contains("- previous log of ravn-test/crasher (ok):"),
            "{prompt}"
        );
        assert!(prompt.contains("crashing"), "{prompt}");
        assert!(!prompt.contains("Fixture-Pw-251"), "{prompt}");
    }

    #[test]
    fn node_prompt_mentions_node_and_condition() {
        let p = Payload::KubeNode(KubeNodePayload {
            node: "k3d-agent-0".into(),
            condition: "MemoryPressure".into(),
            message: Some("kubelet under pressure".into()),
            ..Default::default()
        });
        let prompt = build_user_prompt(&event(p, "MemoryPressure on node k3d-agent-0"), &[]);
        assert!(prompt.contains("k3d-agent-0"));
        assert!(prompt.contains("MemoryPressure"));
    }
}
