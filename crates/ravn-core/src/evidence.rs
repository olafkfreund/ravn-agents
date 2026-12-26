//! A fixed, read-only evidence bundle collected when a fault fires (#251).
//!
//! Each check is a typed variant; [`checks_for`] is the one list of checks per
//! fault kind. Nothing received over the network chooses a check.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::event::Severity;
use crate::payload::{kube_severity_for_reason, Payload};
use crate::redact::redact;

/// Journal lines read for a failed unit.
pub const JOURNAL_LINES: u16 = 50;
/// Lines of the previous container log read for a pod fault.
pub const LOG_TAIL_LINES: i64 = 50;
/// Cap on one item's output, in bytes.
pub const MAX_OUTPUT_BYTES: usize = 4096;
/// Cap on the evidence block in an explainer prompt, in chars.
pub const MAX_PROMPT_CHARS: usize = 1500;

/// One read-only check.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EvidenceCheck {
    UnitStatus {
        unit: String,
    },
    JournalTail {
        unit: String,
        lines: u16,
    },
    DiskUsage {
        path: String,
    },
    PodStatus {
        namespace: String,
        pod: String,
    },
    PreviousLogs {
        namespace: String,
        pod: String,
        container: Option<String>,
    },
    OwnerRollout {
        namespace: String,
        pod: String,
    },
}

impl EvidenceCheck {
    /// A short human label.
    pub fn label(&self) -> String {
        match self {
            Self::UnitStatus { unit } => format!("systemctl show {unit}"),
            Self::JournalTail { unit, lines } => format!("journal of {unit} (last {lines})"),
            Self::DiskUsage { path } => format!("disk usage of {path}"),
            Self::PodStatus { namespace, pod } => format!("pod {namespace}/{pod}"),
            Self::PreviousLogs {
                namespace,
                pod,
                container,
            } => match container {
                Some(c) => format!("previous log of {namespace}/{pod} container {c}"),
                None => format!("previous log of {namespace}/{pod}"),
            },
            Self::OwnerRollout { namespace, pod } => {
                format!("rollout of the owner of {namespace}/{pod}")
            }
        }
    }
}

/// The result of one check.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct EvidenceItem {
    pub check: EvidenceCheck,
    /// The check ran and answered; `false` for a timeout, a refusal or a failed command.
    pub ok: bool,
    /// Redacted, at most [`MAX_OUTPUT_BYTES`].
    pub output: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

impl EvidenceItem {
    /// Redact `raw`, then keep its newest (last) bytes within [`MAX_OUTPUT_BYTES`].
    /// Redact before the cut: half a secret matches no rule (#213).
    pub fn new(check: EvidenceCheck, ok: bool, raw: &str) -> Self {
        let text = redact(raw);
        if text.len() <= MAX_OUTPUT_BYTES {
            return Self {
                check,
                ok,
                output: text,
                truncated: false,
            };
        }
        let mut start = text.len() - (MAX_OUTPUT_BYTES - '…'.len_utf8());
        while !text.is_char_boundary(start) {
            start += 1;
        }
        Self {
            check,
            ok,
            output: format!("…{}", &text[start..]),
            truncated: true,
        }
    }
}

/// The checks to run for a fault: the one declared list.
pub fn checks_for(payload: &Payload) -> Vec<EvidenceCheck> {
    match payload {
        Payload::FailedUnit(p) => vec![
            EvidenceCheck::UnitStatus {
                unit: p.unit.clone(),
            },
            EvidenceCheck::JournalTail {
                unit: p.unit.clone(),
                lines: JOURNAL_LINES,
            },
            // `/var` holds logs, state and the journal.
            EvidenceCheck::DiskUsage {
                path: "/var".into(),
            },
        ],
        Payload::KubeWorkload(p)
            if p.object_kind == "Pod"
                && kube_severity_for_reason(&p.reason) >= Severity::Warning =>
        {
            let (namespace, pod) = (p.namespace.clone(), p.name.clone());
            vec![
                EvidenceCheck::PodStatus {
                    namespace: namespace.clone(),
                    pod: pod.clone(),
                },
                EvidenceCheck::PreviousLogs {
                    namespace: namespace.clone(),
                    pod: pod.clone(),
                    container: p.container.clone(),
                },
                EvidenceCheck::OwnerRollout { namespace, pod },
            ]
        }
        _ => Vec::new(),
    }
}

/// The evidence block for an explainer prompt: `""` when empty, else a block
/// starting with `\n`, redacted and then cut to [`MAX_PROMPT_CHARS`]. Items
/// read from the wire did not pass [`EvidenceItem::new`], so redact here too.
pub fn evidence_prompt(items: &[EvidenceItem]) -> String {
    if items.is_empty() {
        return String::new();
    }
    let mut s = String::from("\nEvidence (read-only checks run when the fault fired):\n");
    for item in items {
        let state = if item.ok { "ok" } else { "failed" };
        s.push_str(&format!("- {} ({state}):\n", item.check.label()));
        for line in item.output.lines() {
            s.push_str("  ");
            s.push_str(line);
            s.push('\n');
        }
    }
    let s = redact(&s);
    if s.chars().count() <= MAX_PROMPT_CHARS {
        return s;
    }
    let mut cut: String = s.chars().take(MAX_PROMPT_CHARS - 1).collect();
    cut.push('…');
    cut
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FailedUnitPayload, JournaldPayload, KubeWorkloadPayload};

    fn unit_check() -> EvidenceCheck {
        EvidenceCheck::UnitStatus { unit: "x".into() }
    }

    #[test]
    fn evidence_is_redacted_before_the_cut() {
        // `password=` ends before the tail cut and its value starts after it:
        // cutting first would keep `Pw-251…` with no key left to match.
        let keep = MAX_OUTPUT_BYTES - '…'.len_utf8();
        let raw_cut = 6000 - keep;
        let mut raw = "a".repeat(raw_cut - 16);
        raw.push_str("\npassword=Fixture-Pw-251\n");
        assert!(raw.len() - "Fixture-Pw-251\n".len() < raw_cut && raw.len() > raw_cut);
        raw.push_str(&"b".repeat(6000 - raw.len()));
        assert_eq!(raw.len(), 6000);

        let item = EvidenceItem::new(unit_check(), true, &raw);
        assert!(
            item.output.len() <= MAX_OUTPUT_BYTES,
            "{}",
            item.output.len()
        );
        assert!(item.truncated);
        assert!(item.output.starts_with('…'));
        assert!(!item.output.contains("Fixture"));
        assert!(!item.output.contains("Pw-251"));
    }

    #[test]
    fn short_output_is_kept_whole() {
        let item = EvidenceItem::new(unit_check(), false, "Result=signal\n");
        assert_eq!(item.output, "Result=signal\n");
        assert!(!item.truncated);
        assert!(!item.ok);
    }

    #[test]
    fn checks_for_failed_unit() {
        let p = Payload::FailedUnit(FailedUnitPayload {
            unit: "dummy.service".into(),
            result: "signal".into(),
            ..Default::default()
        });
        assert_eq!(
            checks_for(&p),
            vec![
                EvidenceCheck::UnitStatus {
                    unit: "dummy.service".into()
                },
                EvidenceCheck::JournalTail {
                    unit: "dummy.service".into(),
                    lines: JOURNAL_LINES
                },
                EvidenceCheck::DiskUsage {
                    path: "/var".into()
                },
            ]
        );
    }

    fn kube(kind: &str, reason: &str) -> Payload {
        Payload::KubeWorkload(KubeWorkloadPayload {
            namespace: "ravn-test".into(),
            object_kind: kind.into(),
            name: "crasher".into(),
            reason: reason.into(),
            container: Some("app".into()),
            ..Default::default()
        })
    }

    #[test]
    fn checks_for_pod_fault() {
        let checks = checks_for(&kube("Pod", "CrashLoopBackOff"));
        assert_eq!(checks.len(), 3);
        assert_eq!(
            checks[1],
            EvidenceCheck::PreviousLogs {
                namespace: "ravn-test".into(),
                pod: "crasher".into(),
                container: Some("app".into())
            }
        );
        assert!(checks_for(&kube("Deployment", "CrashLoopBackOff")).is_empty());
        assert!(checks_for(&kube("Pod", "Started")).is_empty());
    }

    #[test]
    fn checks_for_other_payloads_is_empty() {
        let p = Payload::Journald(JournaldPayload {
            message: "boom".into(),
            ..Default::default()
        });
        assert!(checks_for(&p).is_empty());
        assert!(p.evidence().is_empty());
    }

    #[test]
    fn evidence_prompt_is_bounded() {
        assert_eq!(evidence_prompt(&[]), "");
        let big = EvidenceItem::new(unit_check(), true, &"line\n".repeat(1000));
        let prompt = evidence_prompt(&[big.clone(), big.clone(), big]);
        assert!(prompt.starts_with("\nEvidence (read-only checks"));
        assert!(prompt.contains("- systemctl show x (ok):"));
        assert!(prompt.chars().count() <= MAX_PROMPT_CHARS);
    }

    #[test]
    fn evidence_prompt_redacts_before_the_cut() {
        // A wire item skips `EvidenceItem::new`; a shaped token cut short by
        // the prompt cap would match no rule, so redaction must come first.
        let token = format!("sk-{}", "Ab1".repeat(10));
        let empty = EvidenceItem {
            check: unit_check(),
            ok: true,
            output: String::new(),
            truncated: false,
        };
        // The block for an empty output ends `:\n`; one output line adds `  `.
        let head = evidence_prompt(std::slice::from_ref(&empty))
            .chars()
            .count()
            + 2;
        let start = MAX_PROMPT_CHARS - 1 - 10; // 10 chars of the token survive a raw cut
        let wire = EvidenceItem {
            output: format!("{} {token}", "a".repeat(start - head - 1)),
            ..empty
        };
        let prompt = evidence_prompt(&[wire]);
        assert!(prompt.chars().count() <= MAX_PROMPT_CHARS);
        assert!(!prompt.contains("sk-Ab1"), "{prompt}");
    }

    #[test]
    fn item_serde_round_trip() {
        let item = EvidenceItem::new(unit_check(), true, "ok");
        let json = serde_json::to_value(&item).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"check": {"kind": "unit_status", "unit": "x"}, "ok": true, "output": "ok"})
        );
        let back: EvidenceItem = serde_json::from_value(json).unwrap();
        assert_eq!(back, item);
    }
}
