//! Update / NixOS-generation detection (#13).
//!
//! On NixOS, a system update means a new system-profile generation: the
//! `/nix/var/nix/profiles/system` symlink re-points to `system-<N>-link`. We
//! poll that symlink and, when the generation changes, emit an event with the
//! from/to generation and a `nix store diff-closures` of what changed.
//!
//! Off NixOS, `/etc/os-release` picks apt (Debian/Ubuntu: `apt-get -s
//! dist-upgrade` plus `/run/reboot-required`) or dnf (Fedora/RHEL: cache-only
//! `updateinfo list --security` plus core packages installed since boot). The
//! tap only simulates and queries; on any other host it stays idle.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use chrono::Utc;
use ravn_core::{AgentId, Event, Message, Payload, Severity, UpdatePayload};
use tokio::process::Command;
use tokio::sync::mpsc::Sender;
use uuid::Uuid;

/// Polls the NixOS system profile for generation changes.
pub struct UpdateTap {
    pub agent_id: Uuid,
    pub host: String,
    /// The system profile symlink (default `/nix/var/nix/profiles/system`).
    pub profile: PathBuf,
    pub poll_interval: Duration,
}

impl UpdateTap {
    pub async fn run(&self, tx: Sender<Message>) -> anyhow::Result<()> {
        let Some(mut current) = read_generation(&self.profile) else {
            let os_release = System
                .read("/etc/os-release")
                .or_else(|| System.read("/usr/lib/os-release"))
                .unwrap_or_default();
            if let Some(family) = family(&os_release) {
                return self.watch_packages(family, &System, tx).await;
            }
            tracing::info!(
                profile = %self.profile.display(),
                "no NixOS system profile; update tap idle"
            );
            return Ok(());
        };

        let dir = self
            .profile
            .parent()
            .unwrap_or(Path::new("."))
            .to_path_buf();
        let mut ticker = tokio::time::interval(self.poll_interval);
        tracing::info!(generation = current, "update tap watching system profile");

        loop {
            ticker.tick().await;
            if tx.is_closed() {
                return Ok(());
            }

            let Some(latest) = read_generation(&self.profile) else {
                continue;
            };
            if latest == current {
                continue;
            }

            let changes = closure_diff(&dir, current, latest).await;
            let event = self.build_event(current, latest, changes);
            if tx.send(Message::new(event)).await.is_err() {
                return Ok(());
            }
            current = latest;
        }
    }

    fn build_event(&self, from: u64, to: u64, changes: Vec<String>) -> Event {
        let now = Utc::now();
        Event {
            id: Uuid::now_v7(),
            occurred_at: now,
            observed_at: now,
            agent_id: AgentId(self.agent_id),
            host: self.host.clone(),
            severity: Severity::Notice,
            title: format!("system updated: generation {from} → {to}"),
            category_hints: Vec::new(),
            payload: Payload::Update(UpdatePayload {
                mechanism: "nixos".to_string(),
                from: Some(from.to_string()),
                to: Some(to.to_string()),
                changes,
                extra: Default::default(),
            }),
        }
    }

    /// Poll the package manager; report each new non-empty [`Pending`].
    async fn watch_packages(
        &self,
        family: Family,
        host: &impl Host,
        tx: Sender<Message>,
    ) -> anyhow::Result<()> {
        let mechanism = family.mechanism();
        let mut ticker = tokio::time::interval(self.poll_interval.max(PACKAGE_POLL_FLOOR));
        let mut last = Pending::default();
        tracing::info!(mechanism, "update tap watching package manager");

        loop {
            ticker.tick().await;
            if tx.is_closed() {
                return Ok(());
            }
            let now = check(host, family).await;
            if now.is_none() {
                tracing::warn!(mechanism, "update check failed; skipping this tick");
            }
            let Some(pending) = report(&mut last, now) else {
                continue;
            };
            let event = self.build_pkg_event(mechanism, &pending);
            if tx.send(Message::new(event)).await.is_err() {
                return Ok(());
            }
        }
    }

    fn build_pkg_event(&self, mechanism: &str, p: &Pending) -> Event {
        let n = p.security.len();
        let mut title = Vec::new();
        if n > 0 {
            title.push(format!("{n} pending security updates"));
        }
        if p.reboot {
            title.push("reboot required".to_string());
        }
        let extra = [
            ("security_updates".to_string(), serde_json::json!(n)),
            ("reboot_required".to_string(), serde_json::json!(p.reboot)),
        ]
        .into_iter()
        .collect();
        let now = Utc::now();
        Event {
            id: Uuid::now_v7(),
            occurred_at: now,
            observed_at: now,
            agent_id: AgentId(self.agent_id),
            host: self.host.clone(),
            severity: if n > 0 {
                Severity::Warning
            } else {
                Severity::Notice
            },
            title: title.join("; "),
            category_hints: Vec::new(),
            payload: Payload::Update(UpdatePayload {
                mechanism: mechanism.to_string(),
                from: None,
                to: None,
                changes: p.security.iter().take(50).cloned().collect(),
                extra,
            }),
        }
    }
}

/// Current generation number from the profile symlink, if it points at one.
fn read_generation(profile: &Path) -> Option<u64> {
    let target = std::fs::read_link(profile).ok()?;
    let name = target.file_name()?.to_str()?;
    parse_generation(name)
}

/// `system-142-link` -> `142`. Works for any `<name>-<N>-link`.
fn parse_generation(target: &str) -> Option<u64> {
    target
        .strip_suffix("-link")?
        .rsplit('-')
        .next()?
        .parse()
        .ok()
}

/// Best-effort `nix store diff-closures` between two generations.
async fn closure_diff(dir: &Path, from: u64, to: u64) -> Vec<String> {
    let a = dir.join(format!("system-{from}-link"));
    let b = dir.join(format!("system-{to}-link"));
    let output = Command::new("nix")
        .args([
            "--extra-experimental-features",
            "nix-command",
            "store",
            "diff-closures",
        ])
        .arg(&a)
        .arg(&b)
        .output()
        .await;
    match output {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .take(50)
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

/// Package caches change at most hourly; the 30 s default would run dnf 120
/// times an hour.
const PACKAGE_POLL_FLOOR: Duration = Duration::from_secs(3600);

/// Core packages whose install after boot means a reboot is due (dnf4's
/// `needs-restarting -r` list).
const REBOOT_PACKAGES: &[&str] = &[
    "kernel",
    "kernel-core",
    "kernel-rt",
    "kernel-rt-core",
    "glibc",
    "linux-firmware",
    "systemd",
    "dbus",
    "dbus-broker",
    "dbus-daemon",
    "microcode_ctl",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    Apt,
    Dnf,
}

impl Family {
    fn mechanism(self) -> &'static str {
        match self {
            Family::Apt => "apt",
            Family::Dnf => "dnf",
        }
    }
}

/// What one check found: sorted security update lines and a pending reboot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Pending {
    security: Vec<String>,
    reboot: bool,
}

/// Package family from os-release `ID` and `ID_LIKE` (Rocky and Mint follow
/// from `ID_LIKE`).
fn family(os_release: &str) -> Option<Family> {
    let words: Vec<&str> = os_release
        .lines()
        .filter_map(|l| l.strip_prefix("ID=").or_else(|| l.strip_prefix("ID_LIKE=")))
        .flat_map(|v| v.trim().trim_matches(['"', '\'']).split_whitespace())
        .collect();
    let any = |names: &[&str]| words.iter().any(|w| names.contains(w));
    if any(&["debian", "ubuntu"]) {
        Some(Family::Apt)
    } else if any(&["fedora", "rhel", "centos"]) {
        Some(Family::Dnf)
    } else {
        None
    }
}

/// `Inst` lines of `apt-get -s dist-upgrade` whose origin names a `-security`
/// suite, without the `Inst ` prefix.
fn apt_security(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|l| l.strip_prefix("Inst "))
        .filter(|l| {
            l.split_once(" (")
                .is_some_and(|(_, origin)| origin.contains("-security"))
        })
        .map(str::to_string)
        .collect()
}

/// Advisory rows of `dnf updateinfo list --security`: an advisory id, then the
/// type `<severity>/Sec.` (dnf4) or `security` (dnf5). Headers and notices drop out.
fn dnf_security(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter(|l| {
            let mut w = l.split_whitespace();
            matches!((w.next(), w.next()), (Some(id), Some(kind))
                if id.contains('-') && (kind.ends_with("/Sec.") || kind == "security"))
        })
        .map(|l| l.trim_end().to_string())
        .collect()
}

/// True when any `<name> <installtime>` line is later than `btime` in
/// `/proc/stat`. `package x is not installed` lines do not parse and are skipped.
fn rpm_reboot(rpm_stdout: &str, proc_stat: &str) -> bool {
    let Some(btime) = proc_stat
        .lines()
        .find_map(|l| l.strip_prefix("btime ")?.trim().parse::<u64>().ok())
    else {
        return false;
    };
    rpm_stdout
        .lines()
        .filter_map(|l| l.split_once(' ')?.1.trim().parse::<u64>().ok())
        .any(|t| t > btime)
}

/// The commands and files a check reads; faked in tests.
trait Host {
    /// `None` when the program cannot be started; else (exit 0, stdout).
    async fn run(&self, program: &str, args: &[&str]) -> Option<(bool, String)>;
    fn read(&self, path: &str) -> Option<String>;
}

struct System;

impl Host for System {
    async fn run(&self, program: &str, args: &[&str]) -> Option<(bool, String)> {
        let output = Command::new(program)
            .args(args)
            .env("LC_ALL", "C")
            // dnf5 writes its log under XDG_STATE_HOME; the unit's PrivateTmp is writable.
            .env("XDG_STATE_HOME", std::env::temp_dir())
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output();
        match tokio::time::timeout(Duration::from_secs(120), output).await {
            Err(_) => {
                tracing::warn!(program, "update command timed out after 120 s");
                Some((false, String::new()))
            }
            Ok(Err(e)) => {
                tracing::debug!(program, error = %e, "update command did not start");
                None
            }
            Ok(Ok(o)) => {
                if !o.status.success() {
                    // debug, not warn: `rpm -q` exits nonzero for each absent package.
                    let stderr = String::from_utf8_lossy(&o.stderr);
                    let stderr = stderr.lines().next().unwrap_or("");
                    tracing::debug!(program, status = %o.status, stderr, "update command failed");
                }
                Some((
                    o.status.success(),
                    String::from_utf8_lossy(&o.stdout).into_owned(),
                ))
            }
        }
    }

    fn read(&self, path: &str) -> Option<String> {
        std::fs::read_to_string(path).ok()
    }
}

/// One read-only check. `None` when the security query failed.
async fn check(host: &impl Host, family: Family) -> Option<Pending> {
    let mut pending = match family {
        Family::Apt => {
            let (ok, out) = host.run("apt-get", &["-s", "dist-upgrade"]).await?;
            if !ok {
                return None;
            }
            // shortcut: plain Debian without update-notifier-common or
            // unattended-upgrades never writes this file, so reports no reboot.
            let reboot = host.read("/run/reboot-required").is_some();
            Pending {
                security: apt_security(&out),
                reboot,
            }
        }
        Family::Dnf => {
            let dnf5 = [
                "-q",
                "-C",
                "--setopt=cachedir=/var/cache/libdnf5",
                "updateinfo",
                "list",
                "--security",
            ];
            let (ok, out) = match host.run("dnf5", &dnf5).await {
                Some(r) => r,
                None => {
                    host.run("dnf", &["-q", "-C", "updateinfo", "list", "--security"])
                        .await?
                }
            };
            if !ok {
                return None;
            }
            // shortcut: advisories flagged reboot_suggested are not read; the
            // core-package rule covers kernels and glibc.
            let mut args = vec!["-q", "--qf", "%{NAME} %{INSTALLTIME}\n"];
            args.extend_from_slice(REBOOT_PACKAGES);
            let rpm = host.run("rpm", &args).await.map(|(_, o)| o);
            let stat = host.read("/proc/stat").unwrap_or_default();
            Pending {
                security: dnf_security(&out),
                reboot: rpm_reboot(&rpm.unwrap_or_default(), &stat),
            }
        }
    };
    pending.security.sort();
    Some(pending)
}

/// What to report for a new check result: a failed check (`None`) leaves
/// `last` alone; a change is reported unless it is empty (then it only resets).
fn report(last: &mut Pending, now: Option<Pending>) -> Option<Pending> {
    let now = now?;
    if now == *last {
        return None;
    }
    *last = now.clone();
    (!now.is_empty()).then_some(now)
}

impl Pending {
    fn is_empty(&self) -> bool {
        self.security.is_empty() && !self.reboot
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    const APT: &str = include_str!("../../tests/fixtures/updates/apt-dist-upgrade.txt");
    const DNF4: &str = include_str!("../../tests/fixtures/updates/dnf4-updateinfo-security.txt");
    const DNF5: &str = include_str!("../../tests/fixtures/updates/dnf5-updateinfo-security.txt");

    /// Answers `run` from a table by program name and records every call.
    struct Fake {
        runs: Vec<(&'static str, Option<(bool, String)>)>,
        files: Vec<(&'static str, &'static str)>,
        calls: Mutex<Vec<String>>,
    }

    impl Fake {
        fn new(
            runs: Vec<(&'static str, Option<(bool, &str)>)>,
            files: Vec<(&'static str, &'static str)>,
        ) -> Self {
            let runs = runs
                .into_iter()
                .map(|(p, r)| (p, r.map(|(ok, out)| (ok, out.to_string()))))
                .collect();
            Fake {
                runs,
                files,
                calls: Mutex::new(Vec::new()),
            }
        }
    }

    impl Host for Fake {
        async fn run(&self, program: &str, args: &[&str]) -> Option<(bool, String)> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("{program} {}", args.join(" ")));
            self.runs
                .iter()
                .find(|(p, _)| *p == program)
                .and_then(|(_, r)| r.clone())
        }

        fn read(&self, path: &str) -> Option<String> {
            self.files
                .iter()
                .find(|(p, _)| *p == path)
                .map(|(_, c)| c.to_string())
        }
    }

    fn tap() -> UpdateTap {
        UpdateTap {
            agent_id: Uuid::nil(),
            host: "h".into(),
            profile: PathBuf::from("/nonexistent"),
            poll_interval: Duration::from_secs(30),
        }
    }

    #[test]
    fn os_release_ubuntu_rocky_fedora_debian() {
        assert_eq!(family("ID=ubuntu\nID_LIKE=debian\n"), Some(Family::Apt));
        assert_eq!(
            family("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n"),
            Some(Family::Dnf)
        );
        assert_eq!(
            family("NAME=\"Fedora Linux\"\nID=fedora\n"),
            Some(Family::Dnf)
        );
        assert_eq!(family("ID=debian\n"), Some(Family::Apt));
        assert_eq!(family("ID=linuxmint\nID_LIKE=ubuntu\n"), Some(Family::Apt));
    }

    #[test]
    fn os_release_other_is_none() {
        assert_eq!(family("ID=nixos\n"), None);
        assert_eq!(family("ID=arch\n"), None);
        assert_eq!(family(""), None);
    }

    #[test]
    fn apt_security_from_fixture() {
        let rows = apt_security(APT);
        assert_eq!(rows.len(), 3, "{rows:?}");
        assert!(rows
            .iter()
            .all(|r| !r.starts_with("apt ") && !r.starts_with("libapt")));
        assert!(
            rows[0].starts_with("libc-gconv-modules-extra ") && rows[0].ends_with("[libc6:amd64 ]")
        );
    }

    #[test]
    fn apt_security_debian_origin() {
        let line = "Inst libssl3t64 [3.5.1-1] (3.5.1-1+deb13u1 Debian-Security:13/stable-security [amd64])";
        assert_eq!(
            apt_security(line),
            vec![line.strip_prefix("Inst ").unwrap()]
        );
    }

    #[test]
    fn dnf_security_dnf4_fixture() {
        let rows = dnf_security(DNF4);
        assert_eq!(rows.len(), 5);
        assert!(rows[3].contains("Moderate/Sec.  glib2"));
    }

    #[test]
    fn dnf_security_dnf5_fixture() {
        let rows = dnf_security(DNF5);
        assert_eq!(rows.len(), 1);
        assert!(rows[0].starts_with("FEDORA-2026-61d65ce769 "));
    }

    #[test]
    fn rpm_reboot_after_boot() {
        let rpm = "package systemd is not installed\nglibc 1798223807\nkernel-core 1798000000\n";
        assert!(rpm_reboot(rpm, "cpu 1 2 3\nbtime 1798074078\n"));
    }

    #[test]
    fn rpm_reboot_before_boot() {
        let rpm = "package dbus is not installed\nglibc 1798000000\n";
        assert!(!rpm_reboot(rpm, "btime 1798074078\n"));
        assert!(!rpm_reboot("glibc 1798223807\n", "no btime here\n"));
    }

    #[tokio::test]
    async fn check_apt_reports_reboot() {
        let host = Fake::new(
            vec![("apt-get", Some((true, APT)))],
            vec![("/run/reboot-required", "")],
        );
        let p = check(&host, Family::Apt).await.unwrap();
        assert_eq!(p.security.len(), 3);
        assert!(p.reboot);
        assert_eq!(host.calls.lock().unwrap()[0], "apt-get -s dist-upgrade");
    }

    #[tokio::test]
    async fn check_apt_failure_is_none() {
        let host = Fake::new(vec![("apt-get", Some((false, "")))], vec![]);
        assert_eq!(check(&host, Family::Apt).await, None);
        let host = Fake::new(vec![], vec![]);
        assert_eq!(check(&host, Family::Apt).await, None);
    }

    #[tokio::test]
    async fn check_dnf_falls_back_to_dnf4() {
        let host = Fake::new(
            vec![
                ("dnf5", None),
                ("dnf", Some((true, DNF4))),
                ("rpm", Some((false, "glibc 1\n"))),
            ],
            vec![("/proc/stat", "btime 1798074078\n")],
        );
        let p = check(&host, Family::Dnf).await.unwrap();
        assert_eq!(p.security.len(), 5);
        assert!(!p.reboot);
        let calls = host.calls.lock().unwrap();
        assert!(calls[0].starts_with("dnf5 ") && calls[0].contains("--setopt"));
        assert_eq!(calls[1], "dnf -q -C updateinfo list --security");
        assert!(calls[2].starts_with("rpm -q --qf"));
    }

    #[tokio::test]
    async fn check_dnf5_used_without_fallback() {
        let rpm = "package kernel-rt is not installed\nglibc 1798223807\n";
        let host = Fake::new(
            vec![
                ("dnf5", Some((true, DNF5))),
                ("dnf", Some((true, DNF4))),
                ("rpm", Some((false, rpm))),
            ],
            vec![("/proc/stat", "btime 1798074078\n")],
        );
        let p = check(&host, Family::Dnf).await.unwrap();
        assert_eq!(p.security.len(), 1);
        assert!(p.reboot);
        assert!(!host.calls.lock().unwrap()[1].starts_with("dnf "));

        // dnf5 ran and failed: no dnf4 fallback, the check fails.
        let host = Fake::new(
            vec![("dnf5", Some((false, ""))), ("dnf", Some((true, DNF4)))],
            vec![],
        );
        assert_eq!(check(&host, Family::Dnf).await, None);
        assert_eq!(host.calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn dnf_security_ignores_notices() {
        let out = "Updating Subscription Management repositories.\n\
                   No security updates needed, but 2 updates available\n\
                   Last metadata expiration check: 0:01:02 ago\n\n";
        assert_eq!(dnf_security(out), Vec::<String>::new());
    }

    #[test]
    fn report_once_per_change() {
        let a = Pending {
            security: vec!["a".into()],
            reboot: false,
        };
        let b = Pending {
            security: vec!["a".into()],
            reboot: true,
        };
        let mut last = Pending::default();
        assert_eq!(report(&mut last, Some(a.clone())), Some(a.clone()));
        assert_eq!(report(&mut last, Some(a.clone())), None);
        assert_eq!(report(&mut last, None), None);
        assert_eq!(last, a);
        assert_eq!(report(&mut last, Some(Pending::default())), None);
        assert_eq!(report(&mut last, Some(a.clone())), Some(a));
        assert_eq!(report(&mut last, Some(b.clone())), Some(b));
    }

    #[test]
    fn pkg_event_title_and_severity() {
        let p = Pending {
            security: vec!["x".into(), "y".into(), "z".into()],
            reboot: true,
        };
        let e = tap().build_pkg_event("apt", &p);
        assert_eq!(e.title, "3 pending security updates; reboot required");
        assert_eq!(e.severity, Severity::Warning);
        let Payload::Update(u) = &e.payload else {
            panic!("not an update payload")
        };
        assert_eq!(u.mechanism, "apt");
        assert_eq!((u.from.clone(), u.to.clone()), (None, None));
        assert_eq!(u.extra["security_updates"], 3);
        assert_eq!(u.extra["reboot_required"], true);

        let e = tap().build_pkg_event(
            "dnf",
            &Pending {
                security: vec![],
                reboot: true,
            },
        );
        assert_eq!(e.title, "reboot required");
        assert_eq!(e.severity, Severity::Notice);
    }

    #[test]
    fn parses_system_generation() {
        assert_eq!(parse_generation("system-142-link"), Some(142));
        assert_eq!(parse_generation("system-1-link"), Some(1));
    }

    #[test]
    fn parses_arbitrary_profile_name() {
        assert_eq!(parse_generation("nixos-system-host-3-link"), Some(3));
    }

    #[test]
    fn rejects_non_generation_targets() {
        assert_eq!(parse_generation("not-a-generation"), None);
        assert_eq!(parse_generation("system-x-link"), None);
        assert_eq!(parse_generation("garbage"), None);
    }
}
