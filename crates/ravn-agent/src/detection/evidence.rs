//! Host evidence for a failed unit (#251): the fixed, read-only checks that
//! `ravn_core::checks_for` declares, run when the fault fires.
//!
//! No shell; the unit name is only ever after `--` or inside `--unit=`, so it
//! cannot become an option. Each command is killed after [`TIMEOUT`].

use std::time::Duration;

use ravn_core::{checks_for, Event, EvidenceCheck, EvidenceItem, Payload};
use tokio::process::Command;

/// Per-check limit.
const TIMEOUT: Duration = Duration::from_secs(3);

/// Unit properties read for `UnitStatus`: state, not command lines.
const UNIT_PROPERTIES: &str = "Id,LoadState,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus,NRestarts,StateChangeTimestamp";

/// Run the declared checks for `event` and store them in its payload.
pub async fn attach(event: &mut Event, user: bool) {
    let mut items = Vec::new();
    for check in checks_for(&event.payload) {
        let (ok, raw) = match &check {
            EvidenceCheck::DiskUsage { path } => disk_text(path),
            _ => match argv(&check, user) {
                Some((program, args)) => run(program, &args, TIMEOUT).await,
                None => continue, // not a host check
            },
        };
        items.push(EvidenceItem::new(check, ok, &raw));
    }
    if let Payload::FailedUnit(p) = &mut event.payload {
        p.evidence = items;
    }
}

/// The command for a host check; `None` for checks that run no process.
fn argv(check: &EvidenceCheck, user: bool) -> Option<(&'static str, Vec<String>)> {
    let mut args: Vec<String> = Vec::new();
    if user {
        args.push("--user".into());
    }
    let program = match check {
        EvidenceCheck::UnitStatus { unit } => {
            args.extend([
                "show".into(),
                "--no-pager".into(),
                format!("--property={UNIT_PROPERTIES}"),
                "--".into(),
                unit.clone(),
            ]);
            "systemctl"
        }
        EvidenceCheck::JournalTail { unit, lines } => {
            args.extend([
                format!("--unit={unit}"),
                "-n".into(),
                lines.to_string(),
                "-o".into(),
                "short-iso".into(),
                "--no-pager".into(),
            ]);
            "journalctl"
        }
        _ => return None,
    };
    Some((program, args))
}

/// Run `program` with `args`; `ok` is the exit status, the text stdout then stderr.
async fn run(program: &str, args: &[String], timeout: Duration) -> (bool, String) {
    let child = Command::new(program).args(args).kill_on_drop(true).output();
    match tokio::time::timeout(timeout, child).await {
        Err(_) => (false, format!("timed out after {}s", timeout.as_secs_f32())),
        Ok(Err(error)) => (false, format!("could not run {program}: {error}")),
        Ok(Ok(out)) => {
            let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
            text.push_str(&String::from_utf8_lossy(&out.stderr));
            (out.status.success(), text)
        }
    }
}

/// Disk usage of `path` from `statfs`, like the disk tap computes it.
fn disk_text(path: &str) -> (bool, String) {
    let st = match nix::sys::statfs::statfs(path) {
        Ok(st) => st,
        Err(error) => return (false, format!("statfs {path}: {error}")),
    };
    let (bytes, inodes) = super::disk::usage(
        st.blocks(),
        st.blocks_free(),
        st.blocks_available(),
        st.files(),
        st.files_free(),
    );
    let gib = |blocks: u64| blocks as f64 * st.block_size() as f64 / (1u64 << 30) as f64;
    let inodes = inodes
        .map(|p| format!("{p:.1}% used"))
        .unwrap_or_else(|| "not reported".into());
    let text = format!(
        "{path}: {bytes:.1}% of {:.1} GiB used ({:.1} GiB available); inodes {inodes}",
        gib(st.blocks()),
        gib(st.blocks_available()),
    );
    (true, text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argv_puts_the_unit_after_double_dash_or_in_unit_flag() {
        let unit = "--help.service".to_string();
        let (program, args) =
            argv(&EvidenceCheck::UnitStatus { unit: unit.clone() }, false).unwrap();
        assert_eq!(program, "systemctl");
        assert_eq!(args[0], "show");
        let dash = args.iter().position(|a| a == "--").unwrap();
        assert_eq!(&args[dash + 1..], std::slice::from_ref(&unit));

        let (program, args) = argv(
            &EvidenceCheck::JournalTail {
                unit: unit.clone(),
                lines: 50,
            },
            true,
        )
        .unwrap();
        assert_eq!(program, "journalctl");
        assert_eq!(args[0], "--user");
        assert!(args.contains(&"--unit=--help.service".to_string()));
        assert!(!args.contains(&unit));

        let (_, args) = argv(
            &EvidenceCheck::UnitStatus {
                unit: "a.service".into(),
            },
            true,
        )
        .unwrap();
        assert_eq!(args[0], "--user");
        assert!(argv(
            &EvidenceCheck::DiskUsage {
                path: "/var".into()
            },
            false
        )
        .is_none());
    }

    #[tokio::test]
    async fn run_times_out() {
        let started = std::time::Instant::now();
        let (ok, text) = run("sleep", &["10".into()], Duration::from_millis(200)).await;
        assert!(!ok);
        assert!(text.contains("timed out"), "{text}");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn run_reports_a_missing_program() {
        let (ok, text) = run("ravn-no-such-program-251", &[], TIMEOUT).await;
        assert!(!ok);
        assert!(
            text.starts_with("could not run ravn-no-such-program-251"),
            "{text}"
        );
    }

    #[test]
    fn disk_text_names_the_path() {
        let (ok, text) = disk_text("/");
        assert!(ok);
        assert!(text.starts_with("/: ") && text.contains("% of "), "{text}");
        let (ok, text) = disk_text("/ravn-no-such-path-251");
        assert!(!ok);
        assert!(text.contains("/ravn-no-such-path-251"));
    }
}
