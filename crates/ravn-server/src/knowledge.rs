//! Remediation knowledge base (#118) — the *Reflect* half of the PARR loop.
//!
//! A per-environment markdown wiki, one file per fault signature, that the
//! control plane writes deterministically as remediations resolve and reads back
//! to bias the next proposal. There is **no embedding model and no vector store**
//! (in-doctrine, CPU-light): recall is an exact-signature lookup, and the
//! retrospective body is templated, never LLM-authored.
//!
//! Each entry is a markdown file with a hand-rolled YAML front-matter block:
//!
//! ```markdown
//! ---
//! fault_signature: "FailedUnit:nginx.service:failed"
//! template_used: failed-unit-restart@3
//! params: { unit: nginx.service }
//! outcomes:
//!   - { ts: 2026-06-05T10:02:00Z, result: succeeded, ttr_s: 8, approver: "olaf" }
//! occurrences: 14
//! last_seen: 2026-06-05T10:02:00Z
//! ---
//! # FailedUnit:nginx.service:failed
//! ...templated retrospective...
//! ```
//!
//! The KB is disabled (a no-op) when `RAVN_KB_DIR` is unset, so P1 behaviour is
//! unchanged. Writes use a temp-file + rename so a crash never leaves a partial
//! entry; no real git is required (operators commit the directory out of band).

use std::path::PathBuf;

use chrono::{DateTime, Utc};
use ravn_core::{ActionStatus, Event, Payload, RemediationProposal};

/// The `result` field recorded per outcome, mirroring [`ActionStatus`] in the
/// lowercase form used elsewhere on the wire.
fn status_str(status: ActionStatus) -> &'static str {
    match status {
        ActionStatus::Succeeded => "succeeded",
        ActionStatus::Failed => "failed",
        ActionStatus::Rejected => "rejected",
        ActionStatus::PreconditionFailed => "precondition_failed",
        ActionStatus::Frozen => "frozen",
    }
}

/// A deterministic fault signature, `"<Source>:<unit-or-key>:<state>"`, reused
/// for both writing entries and recall. The middle key identifies the affected
/// object (a unit, path, or workload) and the trailing state describes the
/// fault, so recurrences of the same fault share one entry.
pub fn fault_signature(event: &Event) -> String {
    let source = format!("{:?}", event.source());
    let (key, state) = match &event.payload {
        Payload::FailedUnit(p) => (p.unit.clone(), p.result.clone()),
        Payload::Journald(p) => (
            p.unit.clone().unwrap_or_else(|| "-".into()),
            "journal".into(),
        ),
        Payload::ConfigDrift(p) => (p.path.clone(), "drift".into()),
        Payload::Auth(p) => (
            p.user.clone().unwrap_or_else(|| "-".into()),
            p.action.clone(),
        ),
        Payload::Update(p) => (p.mechanism.clone(), "update".into()),
        Payload::KubeWorkload(p) => {
            let key = if p.namespace.is_empty() {
                p.name.clone()
            } else {
                format!("{}/{}", p.namespace, p.name)
            };
            (key, p.reason.clone())
        }
        Payload::KubeNode(p) => (p.node.clone(), p.condition.clone()),
        // Self-observability events (#149): keyed by host + template.
        Payload::CircuitBreakerTrip(p) => (p.host.clone(), p.template_id.clone()),
        // Agent silence (#212): keyed by host + direction.
        Payload::AgentSilence(p) => (
            event.host.clone(),
            if p.recovered { "recovered" } else { "silent" }.into(),
        ),
        // Host checks (#249): keyed by check + target + direction.
        Payload::HostCheck(p) => (
            format!("{}:{}", p.check, p.target),
            if p.recovered { "recovered" } else { "raised" }.into(),
        ),
        Payload::OomKill(p) => (p.process.clone(), "oom_kill".into()),
        // Alert (#232): keyed by alert name + status.
        Payload::Alert(p) => (
            p.alertname.clone(),
            format!("{:?}", p.status).to_lowercase(),
        ),
    };
    format!("{source}:{key}:{state}")
}

/// Slugify a fault signature into a safe markdown filename stem (no path
/// separators, colons, or whitespace). Distinct signatures map to distinct
/// slugs because every non-alphanumeric run collapses to a single `-` and the
/// original separators (`:`, `/`) are all replaced uniformly.
fn slug(signature: &str) -> String {
    let mut out = String::with_capacity(signature.len());
    let mut last_dash = false;
    for ch in signature.chars() {
        if ch.is_ascii_alphanumeric() || ch == '.' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    out.trim_matches('-').to_string()
}

/// A single recorded outcome appended to an entry's `outcomes` list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub ts: DateTime<Utc>,
    /// Lowercase [`ActionStatus`], e.g. `succeeded`.
    pub result: String,
    /// Time-to-recover in seconds (approval → reported finish), when known.
    pub ttr_s: Option<i64>,
    /// Who approved the remediation (operator id, or `policy:auto`).
    pub approver: String,
}

/// A parsed knowledge-base entry: front-matter plus the markdown body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub fault_signature: String,
    /// `template-id@version`, or `gap` for an unhandled fault.
    pub template_used: String,
    /// Resolved parameters of the remediation (empty for gap entries).
    pub params: std::collections::BTreeMap<String, String>,
    pub outcomes: Vec<Outcome>,
    pub occurrences: u64,
    pub last_seen: DateTime<Utc>,
    /// Templated, human-readable retrospective.
    pub body: String,
}

impl Entry {
    /// Render the entry to its on-disk markdown form (front-matter + body).
    pub fn to_markdown(&self) -> String {
        let mut s = String::new();
        s.push_str("---\n");
        s.push_str(&format!("fault_signature: \"{}\"\n", self.fault_signature));
        s.push_str(&format!("template_used: {}\n", self.template_used));
        s.push_str(&format!("params: {{ {} }}\n", render_params(&self.params)));
        if self.outcomes.is_empty() {
            s.push_str("outcomes: []\n");
        } else {
            s.push_str("outcomes:\n");
            for o in &self.outcomes {
                let ttr = o
                    .ttr_s
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "null".into());
                s.push_str(&format!(
                    "  - {{ ts: {}, result: {}, ttr_s: {}, approver: \"{}\" }}\n",
                    o.ts.to_rfc3339(),
                    o.result,
                    ttr,
                    o.approver,
                ));
            }
        }
        s.push_str(&format!("occurrences: {}\n", self.occurrences));
        s.push_str(&format!("last_seen: {}\n", self.last_seen.to_rfc3339()));
        s.push_str("---\n");
        s.push_str(&self.body);
        if !self.body.ends_with('\n') {
            s.push('\n');
        }
        s
    }

    /// Parse an entry from its on-disk markdown form. Tolerant of the exact
    /// shape [`Entry::to_markdown`] produces; unknown front-matter keys are
    /// ignored so the format can grow.
    pub fn from_markdown(text: &str) -> anyhow::Result<Self> {
        Self::parse(text, Some(Utc::now()))
    }

    fn parse(text: &str, fallback_seen: Option<DateTime<Utc>>) -> anyhow::Result<Self> {
        let rest = text
            .strip_prefix("---\n")
            .ok_or_else(|| anyhow::anyhow!("entry missing front-matter opener"))?;
        let (front, body) = rest
            .split_once("\n---\n")
            .ok_or_else(|| anyhow::anyhow!("entry missing front-matter closer"))?;

        let mut fault_signature = String::new();
        let mut template_used = String::new();
        let mut params = std::collections::BTreeMap::new();
        let mut outcomes = Vec::new();
        let mut occurrences = 0u64;
        let mut last_seen = fallback_seen;

        let mut lines = front.lines().peekable();
        while let Some(line) = lines.next() {
            let line = line.trim_end();
            if let Some(v) = line.strip_prefix("fault_signature:") {
                fault_signature = unquote(v.trim());
            } else if let Some(v) = line.strip_prefix("template_used:") {
                template_used = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("params:") {
                params = parse_params(v.trim());
            } else if let Some(v) = line.strip_prefix("occurrences:") {
                occurrences = v.trim().parse().unwrap_or(0);
            } else if let Some(v) = line.strip_prefix("last_seen:") {
                if let Ok(ts) = DateTime::parse_from_rfc3339(v.trim()) {
                    last_seen = Some(ts.with_timezone(&Utc));
                }
            } else if line.trim() == "outcomes:" {
                // Block list: consume the indented `- { ... }` lines.
                while let Some(peek) = lines.peek() {
                    let t = peek.trim_start();
                    if let Some(item) = t.strip_prefix("- ") {
                        if let Some(o) = parse_outcome(item.trim()) {
                            outcomes.push(o);
                        }
                        lines.next();
                    } else {
                        break;
                    }
                }
            } else if let Some(v) = line.strip_prefix("outcomes: [") {
                // Empty inline list `outcomes: []`.
                let _ = v;
            }
        }

        Ok(Entry {
            fault_signature,
            template_used,
            params,
            outcomes,
            occurrences,
            last_seen: last_seen.ok_or_else(|| anyhow::anyhow!("missing valid last_seen"))?,
            body: body.to_string(),
        })
    }
}

/// Render a params map as the inline `k: v, k: v` form used in front-matter.
fn render_params(params: &std::collections::BTreeMap<String, String>) -> String {
    params
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Parse the inline `{ k: v, k: v }` params form back into a map.
fn parse_params(raw: &str) -> std::collections::BTreeMap<String, String> {
    let inner = raw
        .trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .trim();
    let mut map = std::collections::BTreeMap::new();
    if inner.is_empty() {
        return map;
    }
    for pair in inner.split(',') {
        if let Some((k, v)) = pair.split_once(':') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

/// Parse one `{ ts: ..., result: ..., ttr_s: ..., approver: "..." }` outcome.
fn parse_outcome(raw: &str) -> Option<Outcome> {
    let inner = raw
        .trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .trim();
    let mut ts = None;
    let mut result = None;
    let mut ttr_s = None;
    let mut approver = String::new();
    for pair in split_top_level(inner) {
        let (k, v) = pair.split_once(':')?;
        let (k, v) = (k.trim(), v.trim());
        match k {
            "ts" => {
                ts = DateTime::parse_from_rfc3339(v)
                    .ok()
                    .map(|t| t.with_timezone(&Utc))
            }
            "result" => result = Some(v.to_string()),
            "ttr_s" => ttr_s = if v == "null" { None } else { v.parse().ok() },
            "approver" => approver = unquote(v),
            _ => {}
        }
    }
    Some(Outcome {
        ts: ts?,
        result: result?,
        ttr_s,
        approver,
    })
}

/// Split on top-level commas (the RFC3339 timestamp itself contains none, but
/// this keeps the parser robust to any future quoted commas).
fn split_top_level(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    let bytes = s.as_bytes();
    let mut in_quote = false;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'"' => in_quote = !in_quote,
            b'{' | b'[' if !in_quote => depth += 1,
            b'}' | b']' if !in_quote => depth -= 1,
            b',' if depth == 0 && !in_quote => {
                parts.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&s[start..]);
    parts
}

fn unquote(s: &str) -> String {
    s.trim().trim_matches('"').to_string()
}

#[derive(serde::Serialize, utoipa::ToSchema)]
pub struct KnowledgeSummary {
    pub id: String,
    pub fault_signature: String,
    pub template_used: String,
    pub last_seen: DateTime<Utc>,
}

#[derive(serde::Serialize, utoipa::ToSchema)]
pub struct KnowledgeDetail {
    pub id: String,
    pub markdown: String,
}

/// The knowledge base: a directory of markdown entries, or disabled (`None`).
#[derive(Default)]
pub struct KnowledgeBase {
    dir: Option<PathBuf>,
}

impl KnowledgeBase {
    /// Open the KB rooted at `dir`, creating it if needed. `None` disables the
    /// KB entirely (every method becomes a no-op), preserving P1 behaviour.
    pub fn open(dir: Option<&str>) -> anyhow::Result<Self> {
        match dir {
            None => Ok(Self::default()),
            Some(dir) => {
                let path = PathBuf::from(dir);
                std::fs::create_dir_all(&path)
                    .map_err(|e| anyhow::anyhow!("creating KB dir {dir}: {e}"))?;
                tracing::info!(dir = %path.display(), "remediation knowledge base enabled");
                Ok(Self { dir: Some(path) })
            }
        }
    }

    /// Whether the KB is enabled.
    pub fn is_enabled(&self) -> bool {
        self.dir.is_some()
    }

    pub fn summaries(&self) -> anyhow::Result<Vec<KnowledgeSummary>> {
        let mut rows = self.read_entries(None, |id, entry, _| KnowledgeSummary {
            id,
            fault_signature: entry.fault_signature,
            template_used: entry.template_used,
            last_seen: entry.last_seen,
        })?;
        rows.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(rows)
    }

    pub fn detail(&self, id: &str) -> anyhow::Result<Option<KnowledgeDetail>> {
        if id.len() != 64
            || !id
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            return Ok(None);
        }
        Ok(self
            .read_entries(Some(id), |id, _, markdown| KnowledgeDetail { id, markdown })?
            .pop())
    }

    fn read_entries<T>(
        &self,
        wanted: Option<&str>,
        project: impl Fn(String, Entry, String) -> T,
    ) -> anyhow::Result<Vec<T>> {
        use rustix::fs::{open, openat, Dir, FileType, Mode, OFlags};
        use rustix::io::Errno;
        use sha2::{Digest, Sha256};
        use std::io::Read;
        const MAX_KB_BYTES: u64 = 64 * 1024;
        let mut rows = Vec::new();
        let Some(path) = &self.dir else {
            return Ok(rows);
        };
        let dir = open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        for item in Dir::read_from(&dir)? {
            let item = item?;
            if !matches!(item.file_type(), FileType::RegularFile | FileType::Unknown) {
                continue;
            }
            let basename = item.file_name();
            let Some(stem) = basename.to_bytes().strip_suffix(b".md") else {
                continue;
            };
            let id = format!("{:x}", Sha256::digest(basename.to_bytes()));
            if wanted.is_some_and(|w| w != id) {
                continue;
            }
            let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
            let file = match openat(&dir, basename, flags, Mode::empty()) {
                Ok(fd) => std::fs::File::from(fd),
                Err(Errno::LOOP | Errno::NOENT | Errno::NXIO) => continue,
                Err(error) => return Err(error.into()),
            };
            if !file.metadata()?.is_file() {
                continue;
            }
            let mut bytes = Vec::new();
            file.take(MAX_KB_BYTES + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_KB_BYTES {
                tracing::warn!(%id, "ignoring oversized KB entry");
                continue;
            }
            let Ok(markdown) = String::from_utf8(bytes) else {
                continue;
            };
            let Ok(entry) = Entry::parse(&markdown, None) else {
                continue;
            };
            if !entry.fault_signature.trim().is_empty()
                && slug(&entry.fault_signature).as_bytes() == stem
            {
                rows.push(project(id, entry, markdown));
                if wanted.is_some() {
                    break;
                }
            }
        }
        Ok(rows)
    }

    /// Path of the entry file for a fault signature.
    fn entry_path(&self, signature: &str) -> Option<PathBuf> {
        self.dir
            .as_ref()
            .map(|d| d.join(format!("{}.md", slug(signature))))
    }

    /// Read the entry for a signature, if one exists.
    pub fn load(&self, signature: &str) -> Option<Entry> {
        let path = self.entry_path(signature)?;
        let text = std::fs::read_to_string(&path).ok()?;
        match Entry::from_markdown(&text) {
            Ok(e) => Some(e),
            Err(e) => {
                tracing::warn!(%e, path = %path.display(), "ignoring unparseable KB entry");
                None
            }
        }
    }

    /// Atomically write an entry (temp file + rename).
    fn store(&self, entry: &Entry) -> anyhow::Result<()> {
        let Some(path) = self.entry_path(&entry.fault_signature) else {
            return Ok(());
        };
        let tmp = path.with_extension("md.tmp");
        std::fs::write(&tmp, entry.to_markdown())?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// A short, deterministic recall note for a fault signature, or `None` when
    /// the KB is disabled or has no prior (successful) record. Surfaced in the
    /// proposal rationale to bias the operator's decision.
    pub fn recall(&self, signature: &str) -> Option<String> {
        let entry = self.load(signature)?;
        if entry.template_used == "gap" || entry.outcomes.is_empty() {
            return None;
        }
        let successes = entry
            .outcomes
            .iter()
            .filter(|o| o.result == "succeeded")
            .collect::<Vec<_>>();
        if successes.is_empty() {
            return None;
        }
        let ttrs: Vec<i64> = successes.iter().filter_map(|o| o.ttr_s).collect();
        let avg = if ttrs.is_empty() {
            String::new()
        } else {
            format!(", avg {}s", ttrs.iter().sum::<i64>() / ttrs.len() as i64)
        };
        Some(format!(
            "Recall: last {} time(s) this fault fired, template {} succeeded {}/{}{}.",
            entry.occurrences,
            entry.template_used,
            successes.len(),
            entry.outcomes.len(),
            avg,
        ))
    }

    /// Record a resolved remediation: create or update the entry for the fault,
    /// appending the outcome and bumping occurrences. No-op when disabled.
    pub fn record_outcome(
        &self,
        signature: &str,
        proposal: &RemediationProposal,
        status: ActionStatus,
        ttr_s: Option<i64>,
        approver: &str,
    ) {
        if !self.is_enabled() {
            return;
        }
        let now = Utc::now();
        let template_used = format!("{}@{}", proposal.template_id, proposal.template_version);
        let outcome = Outcome {
            ts: now,
            result: status_str(status).to_string(),
            ttr_s,
            approver: approver.to_string(),
        };

        let mut entry = self.load(signature).unwrap_or_else(|| Entry {
            fault_signature: signature.to_string(),
            template_used: template_used.clone(),
            params: proposal.params.clone(),
            outcomes: Vec::new(),
            occurrences: 0,
            last_seen: now,
            body: String::new(),
        });
        entry.template_used = template_used;
        entry.params = proposal.params.clone();
        entry.outcomes.push(outcome);
        entry.occurrences += 1;
        entry.last_seen = now;
        entry.body = retrospective_body(signature, &entry);

        if let Err(e) = self.store(&entry) {
            tracing::warn!(%e, signature, "failed to write KB entry");
        } else {
            tracing::info!(
                signature,
                occurrences = entry.occurrences,
                "knowledge base updated"
            );
        }
    }

    /// Record that a remediated fault came back inside its soak window (#234):
    /// a `recurred` outcome counts against the template in `recall`. No-op when
    /// disabled, or when there is no entry or only a gap for the fault.
    pub fn record_recurrence(&self, signature: &str) {
        if !self.is_enabled() {
            return;
        }
        let Some(mut entry) = self.load(signature) else {
            return;
        };
        if entry.template_used == "gap" {
            return;
        }
        let now = Utc::now();
        entry.outcomes.push(Outcome {
            ts: now,
            result: "recurred".into(),
            ttr_s: None,
            approver: "system".into(),
        });
        entry.last_seen = now;
        entry.body = retrospective_body(signature, &entry);
        if let Err(e) = self.store(&entry) {
            tracing::warn!(%e, signature, "failed to write KB entry");
        } else {
            tracing::info!(signature, "knowledge base recorded a recurrence");
        }
    }

    /// Record a `gap`: an event with no matching template. Operators read these
    /// to see which faults still need a template authored. Does not call any
    /// external API. No-op when disabled.
    pub fn record_gap(&self, event: &Event) {
        if !self.is_enabled() {
            return;
        }
        let signature = fault_signature(event);
        let now = Utc::now();
        let mut entry = self.load(&signature).unwrap_or_else(|| Entry {
            fault_signature: signature.clone(),
            template_used: "gap".to_string(),
            params: std::collections::BTreeMap::new(),
            outcomes: Vec::new(),
            occurrences: 0,
            last_seen: now,
            body: String::new(),
        });
        // Don't clobber a real entry that later regressed to no-match.
        if entry.template_used.is_empty() {
            entry.template_used = "gap".to_string();
        }
        entry.occurrences += 1;
        entry.last_seen = now;
        if entry.body.is_empty() {
            entry.body = gap_body(&signature, event);
        }

        if let Err(e) = self.store(&entry) {
            tracing::warn!(%e, signature, "failed to write KB gap entry");
        } else {
            tracing::info!(
                signature,
                "knowledge base gap recorded (no matching template)"
            );
        }
    }
}

/// Deterministic, templated retrospective body for a resolved fault. (No LLM.)
fn retrospective_body(signature: &str, entry: &Entry) -> String {
    let succeeded = entry
        .outcomes
        .iter()
        .filter(|o| o.result == "succeeded")
        .count();
    format!(
        "# {signature}\n\n\
         **Reflect:** template `{}` has been applied {} time(s) to this fault, \
         succeeding {}/{}. Recurrence may indicate an upstream cause worth a deeper look.\n",
        entry.template_used,
        entry.occurrences,
        succeeded,
        entry.outcomes.len(),
    )
}

/// Deterministic, templated body for a gap (unhandled fault) entry.
fn gap_body(signature: &str, event: &Event) -> String {
    let mut body = format!(
        "# {signature}\n\n\
         **Gap:** no remediation template matched this fault on `{}`. \
         Author a template so the control plane can remediate it next time.\n\n\
         Event title: {}\n",
        event.host, event.title,
    );
    let evidence = event.payload.evidence();
    if !evidence.is_empty() {
        const LINE_CHARS: usize = 300;
        body.push_str("\nEvidence at first sight:\n");
        for item in evidence {
            let state = if item.ok { "ok" } else { "failed" };
            let last = item.output.lines().rev().find(|l| !l.trim().is_empty());
            let line = format!(
                "- {} ({state}): {}",
                item.check.label(),
                last.unwrap_or("").trim()
            );
            // Items arrive over the wire: redact the whole line again, then cap it, before the KB keeps it (#213).
            let line: String = ravn_core::redact(&line).chars().take(LINE_CHARS).collect();
            body.push_str(&line);
            body.push('\n');
        }
    }
    body
}

#[cfg(test)]
mod tests {
    use super::*;
    use ravn_core::{AgentId, FailedUnitPayload, RiskTier, Severity};
    use std::path::Path;
    use uuid::Uuid;

    /// A unique temp directory under the system temp dir, removed on drop. Keeps
    /// the KB tests off any real git checkout and free of a `tempfile` dep.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("ravn-kb-test-{}", Uuid::now_v7()));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn failed_unit_event(unit: &str) -> Event {
        let now = Utc::now();
        Event {
            id: Uuid::now_v7(),
            occurred_at: now,
            observed_at: now,
            agent_id: AgentId(Uuid::now_v7()),
            host: "host-1".into(),
            severity: Severity::Error,
            title: format!("{unit} failed"),
            category_hints: vec![],
            payload: Payload::FailedUnit(FailedUnitPayload {
                unit: unit.into(),
                result: "exit-code".into(),
                ..Default::default()
            }),
        }
    }

    fn proposal_for(event: &Event) -> RemediationProposal {
        let mut params = std::collections::BTreeMap::new();
        params.insert("unit".to_string(), "nginx.service".to_string());
        RemediationProposal {
            id: Uuid::now_v7(),
            event_id: event.id,
            agent_id: event.agent_id,
            host: event.host.clone(),
            template_id: "failed-unit-restart".into(),
            template_version: 3,
            runbook_url: None,
            policy_decision: None,
            risk_tier: RiskTier::Safe,
            params,
            rationale: "test".into(),
            created_at: Utc::now(),
        }
    }

    #[test]
    fn portal_knowledge_confines_list_and_detail_to_valid_files() {
        use sha2::{Digest, Sha256};
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("kb");
        let kb = KnowledgeBase::open(root.to_str()).unwrap();
        let markdown = "---\nfault_signature: \"Fault:unit\"\ntemplate_used: fix@3\nlast_seen: 2026-01-01T00:00:00Z\n---\n<script>literal</script>\n";
        let name = "fault-unit.md";
        let id = |name: &str| format!("{:x}", Sha256::digest(name.as_bytes()));
        std::fs::write(root.join(name), markdown).unwrap();
        std::fs::create_dir(root.join("nested")).unwrap();
        std::fs::write(root.join("nested").join(name), markdown).unwrap();
        for (file, text) in [
            ("unrelated.md", markdown.to_string()),
            ("empty.md", markdown.replace("Fault:unit", "")),
            (
                "undated.md",
                markdown
                    .replace("Fault:unit", "undated")
                    .replace("2026-01-01T00:00:00Z", "bad"),
            ),
            (
                "large.md",
                markdown.replace("Fault:unit", "large") + &"x".repeat(65536),
            ),
            ("broken.md", "unrelated Markdown".into()),
            ("fault-unit.md.tmp", markdown.into()),
        ] {
            std::fs::write(root.join(file), text).unwrap();
        }
        let secret = tmp.path().join("outside");
        std::fs::write(&secret, markdown.replace("Fault:unit", "link") + "secret").unwrap();
        std::os::unix::fs::symlink(&secret, root.join("link.md")).unwrap();
        let disabled = KnowledgeBase::default();
        assert!(disabled.summaries().unwrap().is_empty());
        assert!(disabled.detail(&id(name)).unwrap().is_none());
        let rows = kb.summaries().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, id(name));
        assert_eq!(rows[0].fault_signature, "Fault:unit");
        assert_eq!(rows[0].template_used, "fix@3");
        assert_eq!(rows[0].last_seen.to_rfc3339(), "2026-01-01T00:00:00+00:00");
        let detail = kb.detail(&rows[0].id).unwrap().unwrap();
        assert_eq!(detail.id, id(name));
        assert_eq!(detail.markdown, markdown);
        for invalid in [
            id("link.md"),
            id("large.md"),
            id("missing.md"),
            id("unrelated.md"),
            id("undated.md"),
            id(name).to_uppercase(),
            "../outside".into(),
        ] {
            assert!(kb.detail(&invalid).unwrap().is_none(), "{invalid}");
        }
        assert!(!serde_json::to_string(&rows)
            .unwrap()
            .contains(tmp.path().to_str().unwrap()));
    }

    #[test]
    fn fault_signature_is_source_key_state() {
        let event = failed_unit_event("nginx.service");
        assert_eq!(
            fault_signature(&event),
            "FailedUnit:nginx.service:exit-code"
        );
    }

    #[test]
    fn entry_front_matter_round_trips() {
        let now = Utc::now();
        let mut params = std::collections::BTreeMap::new();
        params.insert("unit".to_string(), "nginx.service".to_string());
        let entry = Entry {
            fault_signature: "FailedUnit:nginx.service:exit-code".into(),
            template_used: "failed-unit-restart@3".into(),
            params,
            outcomes: vec![Outcome {
                ts: now,
                result: "succeeded".into(),
                ttr_s: Some(8),
                approver: "olaf".into(),
            }],
            occurrences: 14,
            last_seen: now,
            body: "# FailedUnit:nginx.service:exit-code\n\nbody text\n".into(),
        };
        let md = entry.to_markdown();
        let back = Entry::from_markdown(&md).expect("parse");
        assert_eq!(back.fault_signature, entry.fault_signature);
        assert_eq!(back.template_used, entry.template_used);
        assert_eq!(back.params, entry.params);
        assert_eq!(back.occurrences, 14);
        assert_eq!(back.outcomes.len(), 1);
        assert_eq!(back.outcomes[0].result, "succeeded");
        assert_eq!(back.outcomes[0].ttr_s, Some(8));
        assert_eq!(back.outcomes[0].approver, "olaf");
        assert_eq!(back.body, entry.body);
    }

    #[test]
    fn disabled_kb_is_a_noop() {
        let kb = KnowledgeBase::open(None).unwrap();
        assert!(!kb.is_enabled());
        let event = failed_unit_event("nginx.service");
        kb.record_gap(&event);
        kb.record_outcome(
            &fault_signature(&event),
            &proposal_for(&event),
            ActionStatus::Succeeded,
            Some(5),
            "olaf",
        );
        assert!(kb.recall(&fault_signature(&event)).is_none());
    }

    #[test]
    fn record_outcome_then_recall_biases_rationale() {
        let dir = TempDir::new();
        let kb = KnowledgeBase::open(Some(dir.path().to_str().unwrap())).unwrap();
        let event = failed_unit_event("nginx.service");
        let sig = fault_signature(&event);
        let proposal = proposal_for(&event);

        // No prior — no recall.
        assert!(kb.recall(&sig).is_none());

        kb.record_outcome(&sig, &proposal, ActionStatus::Succeeded, Some(8), "olaf");
        kb.record_outcome(
            &sig,
            &proposal,
            ActionStatus::Succeeded,
            Some(12),
            "policy:auto",
        );

        let note = kb.recall(&sig).expect("recall after outcomes");
        assert!(note.contains("failed-unit-restart@3"), "note: {note}");
        assert!(note.contains("succeeded 2/2"), "note: {note}");
        assert!(note.contains("avg 10s"), "note: {note}");

        // Entry persisted with bumped occurrences.
        let entry = kb.load(&sig).unwrap();
        assert_eq!(entry.occurrences, 2);
        assert_eq!(entry.outcomes.len(), 2);
    }

    #[test]
    fn record_recurrence_lowers_recall() {
        let dir = TempDir::new();
        let kb = KnowledgeBase::open(Some(dir.path().to_str().unwrap())).unwrap();
        let event = failed_unit_event("nginx.service");
        let sig = fault_signature(&event);
        kb.record_outcome(
            &sig,
            &proposal_for(&event),
            ActionStatus::Succeeded,
            None,
            "policy:auto",
        );
        assert!(kb.recall(&sig).unwrap().contains("succeeded 1/1"));
        kb.record_recurrence(&sig);
        let note = kb.recall(&sig).unwrap();
        assert!(note.contains("succeeded 1/2"), "note: {note}");
        assert_eq!(kb.load(&sig).unwrap().occurrences, 1);

        // A gap entry and an unknown fault are left alone.
        let gap = failed_unit_event("mystery.service");
        kb.record_gap(&gap);
        kb.record_recurrence(&fault_signature(&gap));
        assert!(kb.load(&fault_signature(&gap)).unwrap().outcomes.is_empty());
        kb.record_recurrence("FailedUnit:unknown.service:failed");
        assert!(kb.load("FailedUnit:unknown.service:failed").is_none());
    }

    #[test]
    fn gap_entry_written_for_unmatched_fault() {
        let dir = TempDir::new();
        let kb = KnowledgeBase::open(Some(dir.path().to_str().unwrap())).unwrap();
        let event = failed_unit_event("mystery.service");
        let sig = fault_signature(&event);

        kb.record_gap(&event);

        let entry = kb.load(&sig).expect("gap entry exists");
        assert_eq!(entry.template_used, "gap");
        assert_eq!(entry.occurrences, 1);
        assert!(entry.body.contains("Gap:"), "body: {}", entry.body);
        // A gap produces no recall (nothing to suggest).
        assert!(kb.recall(&sig).is_none());

        // A second occurrence bumps the counter.
        kb.record_gap(&event);
        assert_eq!(kb.load(&sig).unwrap().occurrences, 2);
    }

    #[test]
    fn gap_entry_lists_evidence() {
        let dir = TempDir::new();
        let kb = KnowledgeBase::open(Some(dir.path().to_str().unwrap())).unwrap();
        let mut event = failed_unit_event("mystery.service");
        if let Payload::FailedUnit(p) = &mut event.payload {
            p.evidence = vec![
                ravn_core::EvidenceItem::new(
                    ravn_core::EvidenceCheck::UnitStatus {
                        unit: "mystery.service".into(),
                    },
                    true,
                    "Id=mystery.service\nResult=signal\n\n",
                ),
                ravn_core::EvidenceItem {
                    check: ravn_core::EvidenceCheck::JournalTail {
                        unit: "mystery.service".into(),
                        lines: 50,
                    },
                    ok: false,
                    output: "password=Fixture-Pw-251".into(),
                    truncated: false,
                },
                // A wire item: a secret in the label and an uncapped line.
                ravn_core::EvidenceItem {
                    check: ravn_core::EvidenceCheck::DiskUsage {
                        path: "password=Label-Pw-251".into(),
                    },
                    ok: true,
                    output: "x".repeat(5000),
                    truncated: false,
                },
            ];
        }
        kb.record_gap(&event);
        let body = kb.load(&fault_signature(&event)).unwrap().body;
        assert!(!body.contains("Label-Pw-251"), "{body}");
        assert!(body.lines().all(|l| l.chars().count() <= 300), "{body}");
        assert!(body.contains("Evidence at first sight:"), "{body}");
        assert!(
            body.contains("- systemctl show mystery.service (ok): Result=signal"),
            "{body}"
        );
        assert!(
            body.contains("- journal of mystery.service (last 50) (failed): password=[REDACTED]"),
            "{body}"
        );
        assert!(!body.contains("Fixture-Pw-251"), "{body}");
    }
}
