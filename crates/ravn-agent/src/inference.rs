//! Reactive inference (#16).
//!
//! Turns a flagged [`Event`] into a plain-language [`Explanation`] plus a
//! suggested check by calling a local `llama-server` over its OpenAI-compatible
//! API. The prompt is tight and asks for JSON output. This is best-effort and
//! off the detection decision: if the model is slow or unreachable the event is
//! still emitted, just without an explanation.

use std::time::Duration;

use chrono::Utc;
use ravn_core::{changes_prompt, redact, Event, Explanation, Payload, RecentChange};
use serde::Deserialize;

/// System prompt sent with every explanation request. Public so the eval
/// harness (#38) benchmarks the production system prompt verbatim.
pub const SYSTEM_PROMPT: &str = "You are Ravn, a Linux operations assistant. Given a \
flagged system event, explain in 2-3 plain sentences what most likely happened \
and why it matters, then suggest ONE concrete command or check an operator can \
run. Be factual and concise; do not invent details not supported by the event. \
Respond ONLY as a JSON object: {\"explanation\": string, \"suggested_check\": string}.";

/// Calls a local llama-server to explain events.
pub struct InferenceClient {
    endpoint: String,
    model: String,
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
    pub fn new(endpoint: String, model: String, timeout: Duration) -> Self {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .unwrap_or_default();
        Self {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            model,
            http,
        }
    }

    /// Best-effort explanation for a single event (#16), with the fault's
    /// recent changes as context (#253). `None` on any failure.
    pub async fn explain(&self, event: &Event, changes: &[RecentChange]) -> Option<Explanation> {
        self.chat(SYSTEM_PROMPT, user_prompt(event, changes), 320)
            .await
    }

    /// Best-effort batched digest over a window of events (#17). A single
    /// inference call covers the whole batch — bounding CPU and hiding
    /// per-event latency. `None` if there's nothing to summarize or on failure.
    pub async fn digest(&self, events: &[Event]) -> Option<Explanation> {
        if events.is_empty() {
            return None;
        }
        self.chat(DIGEST_SYSTEM_PROMPT, build_digest_prompt(events), 512)
            .await
    }

    /// Shared completion path: POST a system+user prompt and parse the reply.
    async fn chat(&self, system: &str, user: String, max_tokens: u32) -> Option<Explanation> {
        let body = serde_json::json!({
            "model": self.model,
            "messages": [
                { "role": "system", "content": system },
                { "role": "user", "content": user },
            ],
            "temperature": 0.2,
            "max_tokens": max_tokens,
            "response_format": { "type": "json_object" },
        });

        let resp = self
            .http
            .post(format!("{}/v1/chat/completions", self.endpoint))
            .json(&body)
            .send()
            .await
            .ok()?;

        if !resp.status().is_success() {
            tracing::warn!(status = %resp.status(), "inference request failed");
            return None;
        }

        let content = resp
            .json::<ChatResponse>()
            .await
            .ok()?
            .choices
            .into_iter()
            .next()?
            .message
            .content;

        let (text, suggested_check) = parse_explanation(&content);
        if text.trim().is_empty() {
            return None;
        }
        Some(Explanation {
            text,
            suggested_check,
            model: self.model.clone(),
            generated_at: Utc::now(),
        })
    }
}

/// System prompt for the batched periodic digest (#17).
pub const DIGEST_SYSTEM_PROMPT: &str = "You are Ravn, a Linux operations assistant. \
You are given a batch of system events observed over a time window. In 3-5 plain \
sentences, summarize what changed and what looks off, calling out the most \
important items; group similar events rather than listing each. Then suggest ONE \
concrete command or check. Be factual; do not invent details not in the events. \
Respond ONLY as a JSON object: {\"explanation\": string, \"suggested_check\": string}.";

/// Build a compact batched prompt over a window of events (#17). One line per
/// event keeps the prompt bounded even for large windows.
pub fn build_digest_prompt(events: &[Event]) -> String {
    use std::fmt::Write;
    let mut s = format!("{} events in this window:\n", events.len());
    for e in events {
        let _ = writeln!(
            s,
            "- [{:?}] {:?} {}: {}",
            e.severity,
            e.source(),
            e.host,
            e.title
        );
    }
    redact(&s)
}

/// Build the user prompt from an event, including a bounded slice of context.
///
/// Public so the eval harness (#38) benchmarks the exact prompt the agent
/// sends, not a copy.
pub fn build_user_prompt(event: &Event) -> String {
    let mut s = format!(
        "Severity: {:?}\nSource: {:?}\nHost: {}\nTitle: {}\n",
        event.severity,
        event.source(),
        event.host,
        event.title,
    );
    match &event.payload {
        Payload::Journald(p) => {
            if let Some(u) = &p.unit {
                s.push_str(&format!("Unit: {u}\n"));
            }
            s.push_str(&format!("Message: {}\n", p.message));
        }
        Payload::FailedUnit(p) => {
            s.push_str(&format!("Failed unit: {} (result: {})\n", p.unit, p.result));
            if !p.recent_log.is_empty() {
                s.push_str("Recent log:\n");
                for line in p.recent_log.iter().take(10) {
                    s.push_str(&format!("  {line}\n"));
                }
            }
        }
        Payload::ConfigDrift(p) => {
            s.push_str(&format!("Changed file: {}\n", p.path));
            if let Some(diff) = &p.diff {
                s.push_str("Diff:\n");
                // Redact before the cut: half a secret matches no rule.
                s.push_str(&truncate(&redact(diff), 1500));
                s.push('\n');
            }
        }
        Payload::Auth(p) => {
            s.push_str(&format!(
                "Action: {} (succeeded: {})\n",
                p.action, p.succeeded
            ));
            if let Some(u) = &p.user {
                s.push_str(&format!("User: {u}\n"));
            }
            if let Some(r) = &p.remote_addr {
                s.push_str(&format!("Remote: {r}\n"));
            }
        }
        Payload::Update(p) => {
            s.push_str(&format!(
                "Update via {}: {:?} -> {:?}\n",
                p.mechanism, p.from, p.to
            ));
            if !p.changes.is_empty() {
                s.push_str("Changes:\n");
                for line in p.changes.iter().take(20) {
                    s.push_str(&format!("  {line}\n"));
                }
            }
        }
        Payload::KubeWorkload(p) => {
            let obj = if p.object_kind.is_empty() {
                String::new()
            } else {
                format!("{}/", p.object_kind)
            };
            s.push_str(&format!(
                "K8s workload: {}/{obj}{} reason={}\n",
                p.namespace, p.name, p.reason
            ));
            if let Some(container) = &p.container {
                s.push_str(&format!("Container: {container}\n"));
            }
            if let Some(count) = p.count {
                s.push_str(&format!("Count: {count}\n"));
            }
            if let Some(msg) = &p.message {
                s.push_str(&format!("Message: {msg}\n"));
            }
        }
        Payload::KubeNode(p) => {
            s.push_str(&format!("K8s node: {} condition={}\n", p.node, p.condition));
            if let Some(msg) = &p.message {
                s.push_str(&format!("Message: {msg}\n"));
            }
        }
        // Self-observability event (#149): synthetic, control-plane-originated,
        // never inferred on by the agent — but the arm keeps the match total.
        Payload::CircuitBreakerTrip(p) => {
            s.push_str(&format!(
                "Ravn circuit breaker tripped for template {} on {}\n",
                p.template_id, p.host
            ));
        }
        // Control-plane event (#212): the arm keeps the match total.
        Payload::AgentSilence(p) => {
            let what = if p.recovered { "back" } else { "silent" };
            s.push_str(&format!("Ravn agent {what}, last seen {}\n", p.last_seen));
        }
        Payload::HostCheck(p) => {
            s.push_str(&format!(
                "Host check {} on {}: {}\n",
                p.check, p.target, p.detail
            ));
        }
        Payload::OomKill(p) => {
            let pid = p.pid.map(|n| n.to_string()).unwrap_or_else(|| "?".into());
            s.push_str(&format!(
                "Kernel OOM killer killed {} (pid {pid})\nMessage: {}\n",
                p.process, p.message
            ));
        }
        // Control-plane event (#232): the arm keeps the match total.
        Payload::Alert(p) => s.push_str(&format!("Alert {} ({:?})\n", p.alertname, p.status)),
    }
    s.push_str(&ravn_core::evidence_prompt(event.payload.evidence()));
    redact(&s)
}

/// The prompt the explainer sends: [`build_user_prompt`] plus the recent
/// changes block (#253); exactly [`build_user_prompt`] without changes.
pub fn user_prompt(event: &Event, changes: &[RecentChange]) -> String {
    let block = changes_prompt(changes);
    if block.is_empty() {
        return build_user_prompt(event);
    }
    // `changes_prompt` redacts each summary before its cut (#213).
    format!("{}\n{block}", build_user_prompt(event))
}

/// Parse the model's content into (explanation, suggested_check), tolerating
/// JSON wrapped in prose or missing fields.
///
/// Public so the eval harness (#38) scores responses with the same parser the
/// agent uses in production.
pub fn parse_explanation(content: &str) -> (String, Option<String>) {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(content) {
        if let Some(parsed) = extract(&v) {
            return parsed;
        }
    }
    // Find the first {...} block and try that.
    if let (Some(start), Some(end)) = (content.find('{'), content.rfind('}')) {
        if end > start {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&content[start..=end]) {
                if let Some(parsed) = extract(&v) {
                    return parsed;
                }
            }
        }
    }
    // Fall back to treating the whole thing as the explanation.
    (content.trim().to_string(), None)
}

fn extract(v: &serde_json::Value) -> Option<(String, Option<String>)> {
    let text = v.get("explanation")?.as_str()?.trim().to_string();
    let check = v
        .get("suggested_check")
        .and_then(|c| c.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Some((text, check))
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}…", &s[..max])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use ravn_core::{AgentId, ConfigDriftPayload, FailedUnitPayload, Severity};
    use uuid::Uuid;

    fn event() -> Event {
        let now = Utc::now();
        Event {
            id: Uuid::now_v7(),
            occurred_at: now,
            observed_at: now,
            agent_id: AgentId(Uuid::now_v7()),
            host: "web-01".into(),
            severity: Severity::Error,
            title: "unit failed: nginx.service".into(),
            category_hints: vec![],
            payload: Payload::FailedUnit(FailedUnitPayload {
                unit: "nginx.service".into(),
                result: "exit-code".into(),
                recent_log: vec!["bind() to 0.0.0.0:80 failed".into()],
                ..Default::default()
            }),
        }
    }

    /// Fixture secrets (#213): none may reach the model.
    #[test]
    fn prompts_carry_no_fixture_secret() {
        let mut unit = event();
        unit.title = "unit failed: app.service".into();
        unit.payload = Payload::FailedUnit(FailedUnitPayload {
            unit: "app.service".into(),
            result: "exit-code".into(),
            recent_log: vec![
                "connect postgres://app:Fixture-Pw-213@db.internal:5432/app failed".into(),
                "curl -H 'Authorization: Bearer fixture213fixture213fixture213' https://api".into(),
            ],
            ..Default::default()
        });
        let mut drift = event();
        drift.title = "config drift: /etc/app/env DB_PASSWORD=Fixture-Title-213".into();
        drift.payload = Payload::ConfigDrift(ConfigDriftPayload {
            path: "/etc/app/env".into(),
            diff: Some("+DB_PASSWORD=Fixture-Diff-213\n".into()),
            ..Default::default()
        });

        let prompts = [
            build_user_prompt(&unit),
            build_user_prompt(&drift),
            build_digest_prompt(std::slice::from_ref(&drift)),
        ];
        let secrets = [
            "Fixture-Pw-213",
            "fixture213fixture213fixture213",
            "Fixture-Diff-213",
            "Fixture-Title-213",
        ];
        let leaked: Vec<&str> = secrets
            .into_iter()
            .filter(|s| prompts.iter().any(|p| p.contains(s)))
            .collect();
        assert!(leaked.is_empty(), "secrets in prompts: {leaked:?}");
        assert!(prompts.iter().all(|p| p.contains("[REDACTED]")));
        assert!(prompts[0].contains("db.internal:5432/app") && prompts[0].contains("app.service"));
    }

    #[test]
    fn prompt_carries_evidence_redacted() {
        let mut unit = event();
        if let Payload::FailedUnit(p) = &mut unit.payload {
            p.evidence = vec![ravn_core::EvidenceItem {
                check: ravn_core::EvidenceCheck::JournalTail {
                    unit: "nginx.service".into(),
                    lines: 50,
                },
                ok: true,
                output: "password=Fixture-Pw-251\nbind failed".into(),
                truncated: false,
            }];
        }
        let prompt = build_user_prompt(&unit);
        assert!(prompt.contains("Evidence (read-only checks"), "{prompt}");
        assert!(
            prompt.contains("- journal of nginx.service (last 50) (ok):"),
            "{prompt}"
        );
        assert!(prompt.contains("bind failed"), "{prompt}");
        assert!(!prompt.contains("Fixture-Pw-251"), "{prompt}");
    }

    /// A token that straddles the 1500-byte cut is too short for its rule
    /// once cut, so the diff is redacted first (#213).
    #[test]
    fn diff_is_redacted_before_it_is_cut() {
        let mut drift = event();
        drift.payload = Payload::ConfigDrift(ConfigDriftPayload {
            path: "/etc/app/env".into(),
            diff: Some(format!("{}ghp_{}\n", "+a\n".repeat(496), "Ab1".repeat(12))),
            ..Default::default()
        });
        let prompt = build_user_prompt(&drift);
        assert!(
            !prompt.contains("ghp_"),
            "half a token in the prompt: {}",
            &prompt[prompt.len() - 40..]
        );
        assert!(prompt.contains("[REDACTED]"));
    }

    #[test]
    fn prompt_lists_recent_changes_redacted() {
        let unit = event();
        let change = RecentChange {
            at: unit.occurred_at - chrono::Duration::minutes(5),
            kind: "config_drift".into(),
            summary: "config drift: /etc/app/env DB_PASSWORD=Fixture-Title-213".into(),
            event_id: None,
        };
        let p = user_prompt(&unit, &[change]);
        for want in ["Context only", "/etc/app/env", "[REDACTED]"] {
            assert!(p.contains(want), "{want} missing: {p}");
        }
        assert!(!p.contains("Fixture-Title-213"), "{p}");
        assert!(p.starts_with(&build_user_prompt(&unit)));
        assert_eq!(user_prompt(&unit, &[]), build_user_prompt(&unit));
    }

    #[test]
    fn prompt_includes_event_context() {
        let p = build_user_prompt(&event());
        assert!(p.contains("web-01"));
        assert!(p.contains("nginx.service"));
        assert!(p.contains("exit-code"));
        assert!(p.contains("bind() to 0.0.0.0:80 failed"));
    }

    #[test]
    fn digest_prompt_lists_events_compactly() {
        let events = vec![event(), event()];
        let p = build_digest_prompt(&events);
        assert!(p.starts_with("2 events in this window:"));
        assert_eq!(p.lines().filter(|l| l.starts_with("- ")).count(), 2);
        assert!(p.contains("FailedUnit"));
        assert!(p.contains("web-01"));
    }

    #[test]
    fn parses_clean_json() {
        let (text, check) = parse_explanation(
            r#"{"explanation":"nginx died","suggested_check":"systemctl status nginx"}"#,
        );
        assert_eq!(text, "nginx died");
        assert_eq!(check.as_deref(), Some("systemctl status nginx"));
    }

    #[test]
    fn parses_json_wrapped_in_prose() {
        let (text, check) = parse_explanation("Sure!\n{\"explanation\": \"port in use\", \"suggested_check\": \"ss -ltnp\"}\nHope that helps.");
        assert_eq!(text, "port in use");
        assert_eq!(check.as_deref(), Some("ss -ltnp"));
    }

    #[test]
    fn falls_back_to_plain_text() {
        let (text, check) = parse_explanation("just a sentence, no json");
        assert_eq!(text, "just a sentence, no json");
        assert!(check.is_none());
    }

    // ---- Golden prompt-regression fixtures (#39) ----------------------------
    //
    // These scan `tests/fixtures/` so contributors can add cases by dropping in
    // data files (see that directory's README). `RAVN_BLESS=1` regenerates the
    // `*.prompt.txt` goldens from the current `build_user_prompt`.

    use std::path::{Path, PathBuf};

    fn fixtures_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
    }

    /// Sorted base names of files in `dir` whose name ends with `suffix`.
    fn case_names(dir: &Path, suffix: &str) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap_or_else(|e| panic!("read fixtures dir {}: {e}", dir.display()))
            .filter_map(|entry| entry.ok())
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter_map(|name| name.strip_suffix(suffix).map(str::to_string))
            .collect();
        names.sort();
        names
    }

    #[test]
    fn fixture_prompts_render_to_golden() {
        let dir = fixtures_dir().join("prompts");
        let bless = std::env::var_os("RAVN_BLESS").is_some();
        let names = case_names(&dir, ".event.json");
        assert!(
            !names.is_empty(),
            "no prompt fixtures found in {}",
            dir.display()
        );

        for name in names {
            let event_json = std::fs::read_to_string(dir.join(format!("{name}.event.json")))
                .unwrap_or_else(|e| panic!("read {name}.event.json: {e}"));
            let event: Event = serde_json::from_str(&event_json)
                .unwrap_or_else(|e| panic!("parse {name}.event.json as Event: {e}"));
            let rendered = build_user_prompt(&event);

            let golden_path = dir.join(format!("{name}.prompt.txt"));
            if bless {
                std::fs::write(&golden_path, &rendered)
                    .unwrap_or_else(|e| panic!("bless {name}.prompt.txt: {e}"));
                continue;
            }
            let expected = std::fs::read_to_string(&golden_path).unwrap_or_else(|e| {
                panic!("missing golden {name}.prompt.txt ({e}); run with RAVN_BLESS=1")
            });
            assert_eq!(
                rendered, expected,
                "prompt for fixture '{name}' drifted from golden; \
                 if intended, re-bless with RAVN_BLESS=1"
            );
        }
    }

    #[test]
    fn fixture_explanations_parse_as_expected() {
        let dir = fixtures_dir().join("explanations");
        let names = case_names(&dir, ".response.txt");
        assert!(
            !names.is_empty(),
            "no explanation fixtures found in {}",
            dir.display()
        );

        for name in names {
            let response = std::fs::read_to_string(dir.join(format!("{name}.response.txt")))
                .unwrap_or_else(|e| panic!("read {name}.response.txt: {e}"));
            let expected_json = std::fs::read_to_string(dir.join(format!("{name}.expected.json")))
                .unwrap_or_else(|e| panic!("read {name}.expected.json: {e}"));
            let expected: serde_json::Value = serde_json::from_str(&expected_json)
                .unwrap_or_else(|e| panic!("parse {name}.expected.json: {e}"));

            let (text, check) = parse_explanation(&response);
            assert_eq!(
                text,
                expected["explanation"].as_str().unwrap_or_default(),
                "explanation for fixture '{name}' did not match"
            );
            let expected_check = expected["suggested_check"].as_str();
            assert_eq!(
                check.as_deref(),
                expected_check,
                "suggested_check for fixture '{name}' did not match"
            );
        }
    }
}
