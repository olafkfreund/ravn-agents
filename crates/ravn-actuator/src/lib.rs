//! The privileged actuator (#113).
//!
//! This is the *only* component that holds privilege on the host. It exposes the
//! fixed [`ravn_core::Capability`] set over a local Unix socket, checks the peer's
//! credentials, **independently re-verifies the signed [`CommandEnvelope`]**
//! (defence-in-depth: even a compromised, unprivileged `ravnd` cannot fabricate a
//! call), executes the typed steps, and reports an [`ActionResult`]. There is no
//! arbitrary-shell path by construction.
//!
//! The execution logic is split behind [`CapabilityExecutor`] so the command
//! handling — verification, validation, step sequencing, post-verify — is unit
//! tested without root or a real socket; the socket/peer-credential wiring in
//! [`serve`] is exercised by the NixOS VM end-to-end test (#121).
//!
//! # Concurrency model (fix #144)
//!
//! Each accepted connection is handled on its own `tokio::spawn`'d task, bounded
//! by a shared [`tokio::sync::Semaphore`]. This means a long-running verify-poll
//! on one connection cannot starve any other inbound command.
//!
//! The verify post-condition is polled asynchronously with
//! `tokio::time::sleep` (500 ms interval) up to the envelope's `timeout_s` budget,
//! so there is **no `std::thread::sleep` in the command path**.
//!
//! The real [`SystemctlExecutor`] uses `tokio::task::spawn_blocking` to offload the
//! blocking `std::process::Command` calls to the dedicated blocking-thread pool,
//! eliminating any `block_in_place` hazard on a shared runtime.

mod cleanup;

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use chrono::Utc;
use ravn_core::{
    is_valid_k8s_label, is_valid_k8s_subdomain, ActionResult, ActionStatus, Capability,
    CommandEnvelope, Rollback,
};
use ravn_crypto::{verify_envelope_with, Keyring};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use uuid::Uuid;

/// Maximum number of in-flight command connections handled concurrently.
const MAX_CONCURRENT_COMMANDS: usize = 64;

/// Polling interval used when waiting for a verify post-condition to become true.
const VERIFY_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Boxed, pinned future returned by [`CapabilityExecutor::run`]. Using a boxed
/// future makes the trait dyn-compatible so callers can accept
/// `&dyn CapabilityExecutor` without monomorphising the entire call chain.
pub type ExecFuture<'a, T = Option<String>> =
    Pin<Box<dyn std::future::Future<Output = Result<T, ExecError>> + Send + 'a>>;

/// Status and operator detail from one deadline-bound node drain.
pub type DrainFuture<'a> =
    Pin<Box<dyn std::future::Future<Output = (ActionStatus, String)> + Send + 'a>>;

/// Executes a single capability asynchronously. Read-only checks return their
/// observation. Cleanup returns its totals. Other mutations return `Ok(None)`.
///
/// Implementors that call blocking system APIs (e.g. `systemctl`) must
/// offload the blocking work to [`tokio::task::spawn_blocking`] rather than
/// calling it directly on the async runtime thread.
pub trait CapabilityExecutor: Send + Sync {
    /// Locally enabled cleanup roots. Executors must opt in individually.
    fn cleanup_enabled(&self, _root: ravn_core::CleanupRoot) -> bool {
        false
    }

    fn run<'a>(&'a self, cap: &'a Capability) -> ExecFuture<'a>;

    /// Capture the validated mutation's recovery target before any step runs.
    fn prepare_previous_revision<'a>(&'a self, _step: &'a Capability) -> ExecFuture<'a, ()> {
        Box::pin(async { Err(ExecError("previous_revision unsupported".into())) })
    }
    /// Consume the capture and report the disposition of one conditional restore.
    fn restore_previous_revision(&self) -> ExecFuture<'_, String> {
        Box::pin(async { Err(ExecError("previous_revision unsupported".into())) })
    }

    fn drain<'a>(
        &'a self,
        _node: &'a str,
        _allow_empty_dir: bool,
        _deadline: tokio::time::Instant,
    ) -> DrainFuture<'a> {
        Box::pin(async {
            (
                ActionStatus::Rejected,
                "evicted=0 skipped=0 blocked=0 reason=unsupported_executor".into(),
            )
        })
    }
}

/// A capability execution failure (non-zero exit, spawn error, invalid input).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecError(pub String);

impl std::fmt::Display for ExecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for ExecError {}

/// Validate a systemd unit name; lives in `ravn-core` since #247.
pub use ravn_core::is_valid_unit;

/// The unit a capability targets, if any. `nix_rollback` targets no unit.
fn capability_unit(cap: &Capability) -> Option<&str> {
    match cap {
        Capability::ResetFailed { unit }
        | Capability::RestartUnit { unit }
        | Capability::UnitState { unit }
        | Capability::ReloadUnit { unit } => Some(unit),
        Capability::NixRollback
        | Capability::CleanupTmp { .. }
        | Capability::VacuumJournal { .. }
        | Capability::DeletePod { .. }
        | Capability::RestartDeployment { .. }
        | Capability::RolloutUndo { .. }
        | Capability::ScaleDeployment { .. }
        | Capability::DrainNode { .. }
        | Capability::CordonNode { .. }
        | Capability::UncordonNode { .. }
        | Capability::NodeUnschedulable { .. }
        | Capability::DeploymentState { .. }
        | Capability::PodState { .. } => None,
    }
}

/// Kubernetes identifiers targeted by a capability, as `(field_name, value)` pairs.
/// Returns an empty slice for capabilities that carry no K8s identifiers.
fn capability_kube_ids(cap: &Capability) -> Vec<(&'static str, &str)> {
    match cap {
        Capability::DeletePod { namespace, pod } => {
            vec![("namespace", namespace.as_str()), ("pod", pod.as_str())]
        }
        Capability::RestartDeployment {
            namespace,
            deployment,
        }
        | Capability::RolloutUndo {
            namespace,
            deployment,
        }
        | Capability::ScaleDeployment {
            namespace,
            deployment,
            ..
        }
        | Capability::DeploymentState {
            namespace,
            deployment,
        } => {
            vec![
                ("namespace", namespace.as_str()),
                ("deployment", deployment.as_str()),
            ]
        }
        Capability::PodState {
            namespace,
            pod_prefix,
        } => {
            vec![
                ("namespace", namespace.as_str()),
                ("pod_prefix", pod_prefix.as_str()),
            ]
        }
        Capability::DrainNode { node, .. }
        | Capability::CordonNode { node }
        | Capability::UncordonNode { node }
        | Capability::NodeUnschedulable { node } => vec![("node", node)],
        _ => Vec::new(),
    }
}

/// Whether any step or check in the envelope is a Kubernetes capability. The host
/// actuator cannot execute these — they belong to the in-cluster executor (#146),
/// which calls [`handle_command`] directly. The host actuator therefore rejects
/// such envelopes at its socket boundary (see [`handle_connection`]).
fn envelope_contains_kube_capability(env: &CommandEnvelope) -> bool {
    let is_kube = |c: &Capability| {
        matches!(
            c,
            Capability::DeletePod { .. }
                | Capability::RestartDeployment { .. }
                | Capability::PodState { .. }
                | Capability::RolloutUndo { .. }
                | Capability::ScaleDeployment { .. }
                | Capability::DrainNode { .. }
                | Capability::CordonNode { .. }
                | Capability::UncordonNode { .. }
                | Capability::NodeUnschedulable { .. }
                | Capability::DeploymentState { .. }
        )
    };
    matches!(env.rollback, Rollback::PreviousRevision { .. })
        || env.preconditions.iter().any(|c| is_kube(&c.check))
        || env.steps.iter().any(is_kube)
        || env.verify.as_ref().is_some_and(|v| is_kube(&v.check))
}

/// Handle one command end-to-end: verify the envelope, validate inputs, check
/// the preconditions, run the steps in order, poll the verify post-condition
/// asynchronously, and — if verify fails — perform the declared rollback. Pure
/// with respect to the injected [`CapabilityExecutor`], so it is fully
/// unit-testable.
///
/// The verify post-condition is polled every [`VERIFY_POLL_INTERVAL`] until
/// either the expected state is observed or the envelope's `timeout_s` budget
/// is exhausted — using `tokio::time::sleep` with no blocking thread involved.
pub async fn handle_command(
    executor: &dyn CapabilityExecutor,
    ring: &Keyring,
    env: &CommandEnvelope,
) -> ActionResult {
    let reject = |detail: String| ActionResult {
        command_id: env.command_id,
        status: ActionStatus::Rejected,
        detail: Some(detail),
        observed_state: None,
        finished_at: Utc::now(),
    };
    let make_result =
        |status: ActionStatus, detail: Option<String>, observed: Option<String>| ActionResult {
            command_id: env.command_id,
            status,
            detail,
            observed_state: observed,
            finished_at: Utc::now(),
        };
    let fail = |detail: String, observed: Option<String>| {
        make_result(ActionStatus::Failed, Some(detail), observed)
    };

    // 1. Independent signature + expiry verification against the trusted keyring
    //    (#150): even a compromised, unprivileged `ravnd` cannot fabricate a call,
    //    and the actuator honours the same rotation overlap the agent does.
    if let Err(e) = verify_envelope_with(ring, env, Utc::now()) {
        return reject(e.to_string());
    }

    if let Err(e) = env.rollback.validate(
        env.risk_tier,
        &env.preconditions,
        &env.steps,
        env.verify.as_ref(),
    ) {
        return reject(e.to_string());
    }
    let recovery = matches!(env.rollback, Rollback::PreviousRevision { .. });
    let skipped = if recovery {
        "; restore not attempted"
    } else {
        ""
    };

    // 2. Validate every targeted identifier before doing anything (preconditions,
    //    steps, and the verify check). Covers both systemd unit names and
    //    Kubernetes RFC 1123 identifiers; `nix_rollback` targets nothing.
    let precondition_checks = env.preconditions.iter().map(|c| &c.check);
    let verify_check = env.verify.as_ref().map(|v| &v.check);
    for cap in precondition_checks
        .chain(env.steps.iter())
        .chain(verify_check)
    {
        if let Some(unit) = capability_unit(cap) {
            if !is_valid_unit(unit) {
                return reject(format!("invalid unit name: {unit:?}"));
            }
        }
        for (field, value) in capability_kube_ids(cap) {
            let valid = match field {
                "node" => is_valid_k8s_subdomain(value),
                _ => is_valid_k8s_label(value),
            };
            if !valid {
                return reject(format!(
                    "invalid Kubernetes identifier for {field}: {value:?}"
                ));
            }
        }
        // A signed envelope can still carry an out-of-bounds literal (#247).
        if let Err(e) = cap.check_bounds() {
            return reject(e.to_string());
        }
    }

    match env.validated_drain() {
        Err(e) => return reject(e.to_string()),
        Ok(Some((node, allow_empty_dir))) => {
            if !matches!(env.approval_ref, ravn_core::ApprovalRef::Human { .. }) {
                return reject("drain requires human approval".into());
            }
            let now = tokio::time::Instant::now();
            let budget = (env.expires_at - Utc::now() - chrono::Duration::seconds(1))
                .to_std()
                .unwrap_or_default();
            let deadline = now + budget.min(Duration::from_secs(120));
            if tokio::time::Instant::now() >= deadline {
                return reject("evicted=0 skipped=0 blocked=0 reason=insufficient_ttl".into());
            }
            let (status, detail) = executor.drain(node, allow_empty_dir, deadline).await;
            return make_result(status, Some(detail), None);
        }
        Ok(None) => {}
    }

    match ravn_core::cleanup_root(
        &env.preconditions,
        &env.steps,
        env.verify.as_ref(),
        &env.rollback,
    ) {
        Err(e) => return reject(e.to_string()),
        Ok(Some(root)) => {
            if env.risk_tier < env.steps[0].min_risk_tier()
                || !matches!(env.approval_ref, ravn_core::ApprovalRef::Human { .. })
            {
                return reject(
                    "cleanup_tmp requires guarded risk or higher and human approval".into(),
                );
            }
            if !executor.cleanup_enabled(root) {
                return reject(format!("cleanup disabled for {}", root.path()));
            }
        }
        Ok(None) => {}
    }

    // 3. Check preconditions BEFORE running any step; a failed precondition
    //    means the world is not in the expected state, so we do nothing (#117).
    for cond in &env.preconditions {
        match executor.run(&cond.check).await {
            Ok(observed) => {
                let observed = observed.unwrap_or_default();
                if observed != cond.equals {
                    return make_result(
                        ActionStatus::PreconditionFailed,
                        Some(format!(
                            "precondition failed: expected {:?}, observed {:?}{skipped}",
                            cond.equals, observed
                        )),
                        Some(observed),
                    );
                }
            }
            Err(e) => return fail(format!("precondition check errored: {e}{skipped}"), None),
        }
    }

    if recovery {
        let step = env
            .steps
            .iter()
            .find(|step| !step.is_read_only())
            .expect("validated recovery scope");
        if let Err(e) = executor.prepare_previous_revision(step).await {
            return fail(format!("preparation failed: {e}{skipped}"), None);
        }
    }

    // 4. Run the steps in order.
    for step in &env.steps {
        match executor.run(step).await {
            Ok(detail) if matches!(step, Capability::CleanupTmp { .. }) => {
                return make_result(ActionStatus::Succeeded, detail, None)
            }
            Ok(_) => {}
            Err(e) => return fail(format!("step failed: {e}{skipped}"), None),
        }
    }

    // 5. Verify post-condition, if declared. Poll asynchronously up to the
    //    envelope's `timeout_s` budget with VERIFY_POLL_INTERVAL ticks.
    //    On final failure, perform the declared rollback before reporting (#117).
    if let Some(verify) = &env.verify {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(verify.timeout_s);

        let mut last = String::new();
        loop {
            match executor.run(&verify.check).await {
                Ok(observed) => {
                    let observed = observed.unwrap_or_default();
                    if observed == verify.equals {
                        return make_result(ActionStatus::Succeeded, None, Some(observed));
                    }
                    // Not yet the desired state — check whether we have time left.
                    if tokio::time::Instant::now() >= deadline {
                        let detail = format!(
                            "verify failed: expected {:?}, observed {:?}",
                            verify.equals, observed
                        );
                        return perform_rollback(executor, env, detail, observed).await;
                    }
                    if recovery {
                        last = observed;
                    }
                    tokio::time::sleep(VERIFY_POLL_INTERVAL).await;
                }
                Err(e) => {
                    let detail = format!("verify check errored: {e}");
                    return perform_rollback(executor, env, detail, last).await;
                }
            }
        }
    }

    make_result(ActionStatus::Succeeded, None, None)
}

/// Verification has failed; perform the envelope's declared rollback. If there is
/// no rollback the outcome is plain [`ActionStatus::Failed`]; if a rollback runs
/// but itself fails, the target is left in an unknown state and we return
/// [`ActionStatus::Frozen`] so upstream stops auto-acting on it (#117).
async fn perform_rollback(
    executor: &dyn CapabilityExecutor,
    env: &CommandEnvelope,
    verify_detail: String,
    observed: String,
) -> ActionResult {
    let observed = (!observed.is_empty()).then_some(observed);
    let finished = |status: ActionStatus, detail: String| ActionResult {
        command_id: env.command_id,
        status,
        detail: Some(detail),
        observed_state: observed.clone(),
        finished_at: Utc::now(),
    };

    match env.rollback {
        Rollback::PreviousRevision { .. } => {
            let (status, outcome) = match executor.restore_previous_revision().await {
                Ok(detail) => (ActionStatus::Failed, detail),
                Err(e) => (ActionStatus::Frozen, e.0),
            };
            let detail: String = verify_detail.chars().take(256).collect();
            let outcome: String = outcome.chars().take(512).collect();
            finished(status, format!("{detail}; {outcome}"))
        }
        Rollback::None => finished(ActionStatus::Failed, verify_detail),
        Rollback::NixGeneration => match executor.run(&Capability::NixRollback).await {
            Ok(_) => finished(
                ActionStatus::Failed,
                format!("{verify_detail}; rolled back to the previous NixOS generation"),
            ),
            Err(e) => finished(
                ActionStatus::Frozen,
                format!(
                    "{verify_detail}; rollback FAILED ({e}) — target frozen, escalate to a human"
                ),
            ),
        },
    }
}

/// The real executor: drives `systemctl` via [`tokio::task::spawn_blocking`] so
/// the blocking `std::process::Command` calls are offloaded to the dedicated
/// blocking-thread pool and never stall the async runtime.
///
/// Mutating verbs treat a non-zero exit as an error; `is-active` returns the
/// printed state regardless of exit code (it exits non-zero for inactive/failed
/// units while still naming the state).
///
/// Kubernetes capabilities ([`Capability::DeletePod`],
/// [`Capability::RestartDeployment`], [`Capability::PodState`]) are not handled
/// by this executor — they require a separate in-cluster executor that holds a
/// kubeconfig or ServiceAccount token. The host actuator rejects such envelopes
/// at its socket boundary, so reaching these arms is a programmer error and
/// returns an [`ExecError`].
#[derive(Default)]
pub struct SystemctlExecutor {
    cleanup_roots: Vec<ravn_core::CleanupRoot>,
}

impl SystemctlExecutor {
    pub fn from_cleanup_roots(value: Option<std::ffi::OsString>) -> anyhow::Result<Self> {
        use ravn_core::CleanupRoot;
        let mut executor = Self::default();
        if let Some(raw) = value.filter(|s| !s.is_empty()) {
            let list = raw
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("RAVN_CLEANUP_ROOTS requires UTF-8"))?;
            for item in list.split(':') {
                let root = [CleanupRoot::Tmp, CleanupRoot::VarTmp]
                    .into_iter()
                    .find(|r| r.path() == item)
                    .ok_or_else(|| anyhow::anyhow!("invalid RAVN_CLEANUP_ROOTS entry: {item:?}"))?;
                executor.cleanup_roots.push(root);
            }
        }
        Ok(executor)
    }
}

impl CapabilityExecutor for SystemctlExecutor {
    fn cleanup_enabled(&self, root: ravn_core::CleanupRoot) -> bool {
        self.cleanup_roots.contains(&root)
    }

    fn run<'a>(&'a self, cap: &'a Capability) -> ExecFuture<'a> {
        if let Capability::CleanupTmp { root, .. } = cap {
            if !self.cleanup_enabled(*root) {
                return Box::pin(async { Err(ExecError("cleanup disabled".into())) });
            }
            if let Err(e) = cap.check_bounds() {
                return Box::pin(async move { Err(ExecError(e.to_string())) });
            }
        }
        // Clone the capability so it can be moved into the blocking closure.
        let cap = cap.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || run_systemctl_sync(&cap))
                .await
                .map_err(|e| ExecError(format!("spawn_blocking panicked: {e}")))?
        })
    }
}

/// Build the `systemctl` command for a unit-targeted capability.
///
/// Always inserts `--` before the unit name so a unit beginning with `-`
/// (e.g. `-.mount`, which systemd allows) is never interpreted as an option.
fn systemctl(verb: &str, unit: &str) -> std::process::Command {
    let mut cmd = std::process::Command::new("systemctl");
    cmd.arg(verb).arg("--").arg(unit);
    cmd
}

/// The synchronous systemctl implementation, called from within `spawn_blocking`.
fn run_systemctl_sync(cap: &Capability) -> Result<Option<String>, ExecError> {
    use std::process::Command;
    match cap {
        Capability::ResetFailed { unit } => {
            run_ok(&mut systemctl("reset-failed", unit))?;
            Ok(None)
        }
        Capability::RestartUnit { unit } => {
            run_ok(&mut systemctl("restart", unit))?;
            Ok(None)
        }
        Capability::ReloadUnit { unit } => {
            run_ok(&mut systemctl("reload", unit))?;
            Ok(None)
        }
        Capability::CleanupTmp { .. } => cleanup::execute(cap),
        Capability::VacuumJournal { max_size_mb } => {
            run_vacuum(&mut journal_vacuum_cmd(*max_size_mb))?;
            Ok(None)
        }
        Capability::UnitState { unit } => {
            let out = systemctl("is-active", unit)
                .output()
                .map_err(|e| ExecError(format!("spawning systemctl: {e}")))?;
            Ok(Some(
                String::from_utf8_lossy(&out.stdout).trim().to_string(),
            ))
        }
        // Roll the system back to its previous NixOS generation, then activate
        // it — the universal safety net. Two direct-argv steps, no shell. Not
        // hermetically unit-testable (needs a real NixOS host); the rollback
        // *logic* in `handle_command` is covered via the MockExecutor.
        Capability::NixRollback => {
            const SYSTEM_PROFILE: &str = "/nix/var/nix/profiles/system";
            run_ok(
                Command::new("nix-env")
                    .arg("--rollback")
                    .arg("-p")
                    .arg(SYSTEM_PROFILE),
            )?;
            run_ok(
                Command::new(concat!(
                    "/nix/var/nix/profiles/system",
                    "/bin/switch-to-configuration"
                ))
                .arg("switch"),
            )?;
            Ok(None)
        }
        // Kubernetes capabilities require a separate in-cluster executor; they
        // must never reach the systemd executor on a non-K8s host.
        Capability::DeletePod { namespace, pod } => Err(ExecError(format!(
            "DeletePod ({namespace}/{pod}) reached systemctl executor — \
             K8s capabilities require an in-cluster executor"
        ))),
        Capability::RestartDeployment {
            namespace,
            deployment,
        } => Err(ExecError(format!(
            "RestartDeployment ({namespace}/{deployment}) reached systemctl executor — \
             K8s capabilities require an in-cluster executor"
        ))),
        Capability::PodState {
            namespace,
            pod_prefix,
        } => Err(ExecError(format!(
            "PodState ({namespace}/{pod_prefix}) reached systemctl executor — \
             K8s capabilities require an in-cluster executor"
        ))),
        Capability::RolloutUndo { .. }
        | Capability::ScaleDeployment { .. }
        | Capability::DrainNode { .. }
        | Capability::CordonNode { .. }
        | Capability::UncordonNode { .. }
        | Capability::NodeUnschedulable { .. }
        | Capability::DeploymentState { .. } => Err(ExecError(format!(
            "{cap:?} reached systemctl executor — \
             K8s capabilities require an in-cluster executor"
        ))),
    }
}

/// `journalctl --vacuum-size=<N>M`: fixed arguments, only the bounded integer
/// comes from the envelope.
fn journal_vacuum_cmd(max_size_mb: u32) -> std::process::Command {
    let mut cmd = std::process::Command::new("journalctl");
    cmd.arg(format!("--vacuum-size={max_size_mb}M"));
    cmd
}

/// journalctl logs `Failed to delete …` and can still exit 0 when it cannot
/// unlink an archived file, so that text on stderr is a failure.
fn vacuum_stderr_ok(stderr: &str) -> Result<(), ExecError> {
    match stderr.lines().find(|l| l.contains("Failed to delete")) {
        Some(line) => Err(ExecError(format!("journal vacuum: {}", line.trim()))),
        None => Ok(()),
    }
}

/// Run a journal vacuum: a non-zero exit or a failed delete is an error.
fn run_vacuum(cmd: &mut std::process::Command) -> Result<(), ExecError> {
    let out = cmd
        .output()
        .map_err(|e| ExecError(format!("spawning {cmd:?}: {e}")))?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        return Err(ExecError(format!(
            "{cmd:?} exited {}: {}",
            out.status,
            stderr.trim()
        )));
    }
    vacuum_stderr_ok(&stderr)
}

fn run_ok(cmd: &mut std::process::Command) -> Result<(), ExecError> {
    let out = cmd
        .output()
        .map_err(|e| ExecError(format!("spawning {cmd:?}: {e}")))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(ExecError(format!(
            "{cmd:?} exited {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

/// File name of the replay ledger inside the actuator's state directory.
const LEDGER_FILE: &str = "command-ledger";

/// Commands already admitted for execution, on disk so that a command runs once
/// across restarts too (#180). Entries live until their envelope expires.
pub struct ReplayLedger {
    path: PathBuf,
    seen: Mutex<HashMap<Uuid, i64>>,
}

impl ReplayLedger {
    /// Load the ledger in `dir` and rewrite it, so that a ledger that cannot be
    /// read or written is found at startup.
    pub fn open(dir: &Path) -> std::io::Result<Self> {
        let path = dir.join(LEDGER_FILE);
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e),
        };
        // Writes are atomic, so a bad line is damage, not a partial write: refuse
        // it rather than forget what already ran.
        let seen = text
            .lines()
            .map(|line| {
                let (id, expires_at) = line.split_once(' ')?;
                Some((id.parse().ok()?, expires_at.parse().ok()?))
            })
            .collect::<Option<HashMap<Uuid, i64>>>()
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("unparseable replay ledger {}", path.display()),
                )
            })?;
        let ledger = Self {
            path,
            seen: Mutex::new(seen),
        };
        ledger.persist(&ledger.seen.lock().expect("ledger mutex poisoned"))?;
        Ok(ledger)
    }

    /// Admit `id` once. `Ok(false)`: already claimed, or expired. An `Err` means
    /// the claim was not recorded, so the command must not run.
    pub fn claim(&self, id: Uuid, expires_at: i64) -> std::io::Result<bool> {
        let mut seen = self.seen.lock().expect("ledger mutex poisoned");
        // Read the clock under the lock: with a caller's earlier `now`, an id that
        // another claim has just pruned could be admitted again.
        let now = Utc::now().timestamp();
        if expires_at < now {
            return Ok(false);
        }
        seen.retain(|_, expires| *expires >= now);
        if seen.contains_key(&id) {
            return Ok(false);
        }
        seen.insert(id, expires_at);
        if let Err(e) = self.persist(&seen) {
            seen.remove(&id);
            return Err(e);
        }
        Ok(true)
    }

    /// Replace the file atomically and durably (temp, sync, rename, sync dir).
    fn persist(&self, seen: &HashMap<Uuid, i64>) -> std::io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let tmp = self.path.with_extension("tmp");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        for (id, expires_at) in seen {
            writeln!(file, "{id} {expires_at}")?;
        }
        file.sync_all()?;
        std::fs::rename(&tmp, &self.path)?;
        // Without this a power cut can lose the rename after the command has run.
        let dir = self.path.parent().expect("ledger path has a directory");
        std::fs::File::open(dir)?.sync_all()
    }
}

/// The uid of the process on the other end of a Unix socket, via `SO_PEERCRED`.
fn peer_uid(stream: &UnixStream) -> anyhow::Result<u32> {
    use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
    let creds = getsockopt(stream, PeerCredentials)?;
    Ok(creds.uid())
}

/// Serve the actuator socket: accept connections, enforce the peer uid, and
/// handle one newline-delimited JSON [`CommandEnvelope`] → [`ActionResult`] per
/// connection.
///
/// Each accepted connection is spawned onto its own Tokio task (bounded by
/// [`MAX_CONCURRENT_COMMANDS`]). A long-running verify-poll on one connection
/// **cannot** starve any other inbound command.
///
/// When `allowed_uid` is `Some`, only that uid may connect. Only commands
/// addressed to `agent_id` run, each at most once (`ledger`).
///
/// `ring` is the trusted command-signing keyring (#150). When `keyring_path` is
/// `Some`, the actuator reloads that root-managed file (uid 0, not group/world
/// writable — never `ravnd`'s own credential dir) before each connection, so a
/// host-managed key rotation reaches the actuator without trusting `ravnd` to
/// vouch for the key.
pub async fn serve(
    socket_path: &Path,
    ring: Keyring,
    keyring_path: Option<&Path>,
    executor: impl CapabilityExecutor + 'static,
    allowed_uid: Option<u32>,
    agent_id: Uuid,
    ledger: ReplayLedger,
) -> anyhow::Result<()> {
    if socket_path.exists() {
        std::fs::remove_file(socket_path)?;
    }
    let listener = UnixListener::bind(socket_path)?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o660))?;
    }
    tracing::info!(path = %socket_path.display(), "actuator listening");

    let executor = Arc::new(executor);
    let ledger = Arc::new(ledger);
    let ring = RwLock::new(ring);
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_COMMANDS));

    loop {
        let (stream, _addr) = listener.accept().await?;
        match peer_uid(&stream) {
            Ok(uid) if allowed_uid.is_none_or(|allowed| allowed == uid) => {}
            Ok(uid) => {
                tracing::warn!(uid, "rejecting connection from unauthorized peer");
                continue;
            }
            Err(e) => {
                tracing::warn!(%e, "could not read peer credentials; rejecting");
                continue;
            }
        }

        // Pick up a rotated root-managed keyring updated since the last command.
        if let Some(path) = keyring_path {
            reload_keyring(path, &ring);
        }
        // Snapshot the keyring (cheap clone) so the lock is not held across the
        // connection's async IO, and the snapshot can move into the spawned task.
        let snapshot = ring.read().expect("keyring lock poisoned").clone();

        let executor = Arc::clone(&executor);
        let ledger = Arc::clone(&ledger);
        // Acquire a permit before spawning — back-pressures callers if all
        // MAX_CONCURRENT_COMMANDS slots are busy, without blocking the accept loop.
        let permit = Arc::clone(&semaphore).acquire_owned().await?;

        tokio::spawn(async move {
            if let Err(e) =
                handle_connection(stream, &snapshot, executor.as_ref(), agent_id, &ledger).await
            {
                tracing::warn!(%e, "actuator connection error");
            }
            drop(permit); // release the semaphore slot when done
        });
    }
}

/// Whether a keyring file's Unix owner and mode satisfy the actuator trust
/// policy: owned by root (`uid == 0`) and not writable by group or others
/// (`mode & 0o022 == 0`).
fn is_trusted_keyring_metadata(uid: u32, mode: u32) -> bool {
    uid == 0 && (mode & 0o022) == 0
}

/// Open and read the actuator's command keyring file only if the opened handle
/// is owned by root and not group/world writable.
///
/// Follows symlinks (required on NixOS where `/etc` entries symlink into the
/// read-only store) and inspects metadata on the open file handle so the
/// permission check and the read apply to the same inode.
pub fn read_trusted_keyring(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;

    let mut file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    let uid = meta.uid();
    let mode = meta.mode();
    if !is_trusted_keyring_metadata(uid, mode) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "untrusted keyring file {}: uid={uid}, mode={:#o} (expected uid 0 and mode & 0o022 == 0)",
                path.display(),
                mode & 0o7777,
            ),
        ));
    }
    let mut json = String::new();
    file.read_to_string(&mut json)?;
    Ok(json)
}

/// Reload the trusted keyring from disk, swapping it in only when the file
/// passes [`read_trusted_keyring`] and parses to a non-empty ring. A missing,
/// untrusted, or garbled file is non-fatal: the actuator warns (except when
/// missing) and keeps the last good keyring (fail safe, never fail open).
fn reload_keyring(path: &Path, ring: &RwLock<Keyring>) {
    let json = match read_trusted_keyring(path) {
        Ok(j) => j,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return, // not yet written — keep current
        Err(e) => {
            tracing::warn!(%e, path = %path.display(), "refusing to reload keyring; keeping current");
            return;
        }
    };
    match Keyring::from_json(&json) {
        Ok(fresh) if !fresh.is_empty() => {
            let changed = {
                let cur = ring.read().expect("keyring lock poisoned");
                cur.kids() != fresh.kids() || cur.default_kid() != fresh.default_kid()
            };
            if changed {
                let kids = fresh.kids();
                *ring.write().expect("keyring lock poisoned") = fresh;
                tracing::info!(?kids, "actuator reloaded rotated command keyring");
            }
        }
        Ok(_) => tracing::warn!(path = %path.display(), "keyring file is empty; keeping current"),
        Err(e) => {
            tracing::warn!(%e, path = %path.display(), "keyring file unparseable; keeping current")
        }
    }
}

/// Whether this host may execute `env` now. Claims the command id last, so that
/// only a verified command addressed to this agent is recorded.
fn admit(
    env: &CommandEnvelope,
    ring: &Keyring,
    agent_id: Uuid,
    ledger: &ReplayLedger,
) -> Result<(), String> {
    if envelope_contains_kube_capability(env) {
        return Err(
            "command contains Kubernetes capabilities; route to the in-cluster K8s executor (#146)"
                .into(),
        );
    }
    verify_envelope_with(ring, env, Utc::now()).map_err(|e| e.to_string())?;
    if env.agent_id.0 != agent_id {
        return Err("command is addressed to another agent".into());
    }
    match ledger.claim(env.command_id, env.expires_at.timestamp()) {
        Ok(true) => Ok(()),
        Ok(false) => Err("command already executed or expired".into()),
        Err(e) => {
            tracing::warn!(%e, "replay ledger write failed; rejecting command");
            Err(format!("replay ledger write failed: {e}"))
        }
    }
}

async fn handle_connection(
    stream: UnixStream,
    ring: &Keyring,
    executor: &dyn CapabilityExecutor,
    agent_id: Uuid,
    ledger: &Arc<ReplayLedger>,
) -> anyhow::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if reader.read_line(&mut line).await? == 0 {
        return Ok(());
    }
    let env: CommandEnvelope = serde_json::from_str(line.trim())?;
    // The host actuator cannot execute Kubernetes capabilities — those belong to
    // the in-cluster executor (#146), which invokes `handle_command` directly.
    // Reject at this boundary rather than inside `handle_command` so the K8s
    // executor's own path is never short-circuited.
    // The claim writes and syncs the ledger: keep that off the async workers.
    let admitted = {
        let (env, ring, ledger) = (env.clone(), ring.clone(), Arc::clone(ledger));
        tokio::task::spawn_blocking(move || admit(&env, &ring, agent_id, &ledger)).await?
    };
    let result = match admitted {
        Ok(()) => handle_command(executor, ring, &env).await,
        Err(detail) => ActionResult {
            command_id: env.command_id,
            status: ActionStatus::Rejected,
            detail: Some(detail),
            observed_state: None,
            finished_at: Utc::now(),
        },
    };
    let mut out = serde_json::to_vec(&result)?;
    out.push(b'\n');
    reader.into_inner().write_all(&out).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use ravn_core::{AgentId, ApprovalRef, Condition, RiskTier, Rollback, Verify};
    use ravn_crypto::{generate_signing_key, sign_envelope, SigningKey};

    /// A single-key keyring trusting `key`'s public half.
    fn ring_of(key: &SigningKey) -> Keyring {
        Keyring::single(key.verifying_key())
    }

    /// Records the capabilities run, and returns scripted outputs for checks.
    struct MockExecutor {
        ran: Mutex<Vec<Capability>>,
        unit_state: String,
        fail_on_restart: bool,
        fail_on_rollback: bool,
    }

    impl MockExecutor {
        fn new(unit_state: &str) -> Self {
            Self {
                ran: Mutex::new(vec![]),
                unit_state: unit_state.into(),
                fail_on_restart: false,
                fail_on_rollback: false,
            }
        }
    }

    impl CapabilityExecutor for MockExecutor {
        fn cleanup_enabled(&self, root: ravn_core::CleanupRoot) -> bool {
            root == ravn_core::CleanupRoot::Tmp
        }

        fn run<'a>(&'a self, cap: &'a Capability) -> ExecFuture<'a> {
            // Push to ran synchronously before returning the future so the
            // ordering is deterministic regardless of await scheduling.
            self.ran.lock().unwrap().push(cap.clone());
            let unit_state = self.unit_state.clone();
            let fail_on_restart = self.fail_on_restart;
            let fail_on_rollback = self.fail_on_rollback;
            let cap = cap.clone();
            Box::pin(async move {
                match &cap {
                    Capability::RestartUnit { .. } if fail_on_restart => {
                        Err(ExecError("unit refused to start".into()))
                    }
                    Capability::NixRollback if fail_on_rollback => {
                        Err(ExecError("switch-to-configuration failed".into()))
                    }
                    Capability::CleanupTmp { .. }
                    | Capability::UnitState { .. }
                    | Capability::NodeUnschedulable { .. } => Ok(Some(unit_state)),
                    _ => Ok(None),
                }
            })
        }
    }

    /// A signed `reset_failed` + `restart_unit` envelope, optionally with a verify
    /// post-condition, a precondition, and a declared rollback.
    struct EnvelopeOpts<'a> {
        verify_equals: Option<&'a str>,
        precondition_equals: Option<&'a str>,
        rollback: Rollback,
        /// Verify timeout in seconds (kept short in tests so polling exits fast).
        verify_timeout_s: u64,
    }

    impl Default for EnvelopeOpts<'_> {
        fn default() -> Self {
            Self {
                verify_equals: None,
                precondition_equals: None,
                rollback: Rollback::None,
                verify_timeout_s: 1,
            }
        }
    }

    fn signed_restart_envelope(key: &SigningKey, verify_equals: Option<&str>) -> CommandEnvelope {
        signed_envelope(
            key,
            EnvelopeOpts {
                verify_equals,
                ..Default::default()
            },
        )
    }

    fn signed_envelope(key: &SigningKey, opts: EnvelopeOpts<'_>) -> CommandEnvelope {
        let now = Utc::now();
        let mut env = CommandEnvelope {
            command_id: Uuid::now_v7(),
            agent_id: AgentId(Uuid::now_v7()),
            template_id: "failed-unit-restart".into(),
            template_version: 3,
            risk_tier: RiskTier::Safe,
            preconditions: opts
                .precondition_equals
                .map(|eq| {
                    vec![Condition {
                        check: Capability::UnitState {
                            unit: "nginx.service".into(),
                        },
                        equals: eq.into(),
                    }]
                })
                .unwrap_or_default(),
            steps: vec![
                Capability::ResetFailed {
                    unit: "nginx.service".into(),
                },
                Capability::RestartUnit {
                    unit: "nginx.service".into(),
                },
            ],
            verify: opts.verify_equals.map(|eq| Verify {
                check: Capability::UnitState {
                    unit: "nginx.service".into(),
                },
                equals: eq.into(),
                timeout_s: opts.verify_timeout_s,
            }),
            rollback: opts.rollback,
            approval_ref: ApprovalRef::PolicyAuto,
            nonce: "n1".into(),
            issued_at: now,
            expires_at: now + chrono::Duration::minutes(5),
            kid: None,
            sig: None,
        };
        sign_envelope(key, &mut env);
        env
    }

    #[derive(Default)]
    struct RecoveryRecorder {
        calls: Mutex<Vec<&'static str>>,
        reads: Mutex<std::collections::VecDeque<Result<&'static str, &'static str>>>,
        fail: Option<&'static str>,
    }

    impl RecoveryRecorder {
        fn call(&self, phase: &'static str) -> Result<(), ExecError> {
            self.calls.lock().unwrap().push(phase);
            if self.fail == Some(phase) {
                return Err(ExecError(phase.into()));
            }
            Ok(())
        }
    }

    impl CapabilityExecutor for RecoveryRecorder {
        fn prepare_previous_revision<'a>(&'a self, _: &'a Capability) -> ExecFuture<'a, ()> {
            Box::pin(async { self.call("prepare") })
        }
        fn restore_previous_revision(&self) -> ExecFuture<'_, String> {
            Box::pin(async {
                self.call("restore")?;
                Ok("restore applied".into())
            })
        }
        fn run<'a>(&'a self, cap: &'a Capability) -> ExecFuture<'a> {
            Box::pin(async move {
                if cap.is_read_only() {
                    self.call("read")?;
                    self.reads
                        .lock()
                        .unwrap()
                        .pop_front()
                        .expect("unexpected read")
                        .map(|s| Some(s.into()))
                        .map_err(|s| ExecError(s.into()))
                } else {
                    self.call("write")?;
                    Ok(None)
                }
            })
        }
    }

    fn recovery_command(key: &SigningKey) -> CommandEnvelope {
        let mut env = signed_restart_envelope(key, None);
        env.risk_tier = RiskTier::Guarded;
        env.rollback = Rollback::PreviousRevision {
            namespace: "test".into(),
            deployment: "web".into(),
        };
        env.steps = vec![Capability::RestartDeployment {
            namespace: "test".into(),
            deployment: "web".into(),
        }];
        env.verify = Some(Verify {
            check: Capability::DeploymentState {
                namespace: "test".into(),
                deployment: "web".into(),
            },
            equals: "Available".into(),
            timeout_s: 0,
        });
        sign_envelope(key, &mut env);
        env
    }

    #[tokio::test]
    async fn previous_revision_restores_on_terminal_mismatch() {
        let key = generate_signing_key();
        let env = recovery_command(&key);
        let exec = RecoveryRecorder::default();
        exec.reads.lock().unwrap().push_back(Ok("Progressing"));
        let result = handle_command(&exec, &ring_of(&key), &env).await;
        assert_eq!(result.status, ActionStatus::Failed, "{:?}", result.detail);
        assert_eq!(result.observed_state.as_deref(), Some("Progressing"));
        assert_eq!(
            *exec.calls.lock().unwrap(),
            ["prepare", "write", "read", "restore"]
        );
    }

    #[tokio::test]
    async fn previous_revision_only_terminal_verify_can_restore() {
        use ActionStatus::*;
        let key = generate_signing_key();
        for (precondition, fail, reads, expected, calls) in [
            (
                true,
                None,
                vec![Ok("Progressing")],
                PreconditionFailed,
                vec!["read"],
            ),
            (true, None, vec![Err("unavailable")], Failed, vec!["read"]),
            (
                true,
                Some("prepare"),
                vec![Ok("Available")],
                Failed,
                vec!["read", "prepare"],
            ),
            (
                false,
                Some("write"),
                vec![],
                Failed,
                vec!["prepare", "write"],
            ),
            (
                false,
                None,
                vec![Ok("Progressing"), Ok("Available")],
                Succeeded,
                vec!["prepare", "write", "read", "read"],
            ),
            (
                false,
                None,
                vec![Err("unavailable")],
                Failed,
                vec!["prepare", "write", "read", "restore"],
            ),
            (
                false,
                Some("restore"),
                vec![Err("unavailable")],
                Frozen,
                vec!["prepare", "write", "read", "restore"],
            ),
        ] {
            let mut env = recovery_command(&key);
            let verify = env.verify.as_mut().unwrap();
            verify.timeout_s = 3;
            if precondition {
                env.preconditions.push(Condition {
                    check: verify.check.clone(),
                    equals: verify.equals.clone(),
                });
            }
            sign_envelope(&key, &mut env);
            let exec = RecoveryRecorder {
                reads: Mutex::new(reads.into()),
                fail,
                ..Default::default()
            };
            let result = handle_command(&exec, &ring_of(&key), &env).await;
            assert_eq!(result.status, expected, "{:?}", result.detail);
            assert_eq!(*exec.calls.lock().unwrap(), calls);
        }
    }

    #[tokio::test]
    async fn previous_revision_read_error_retains_last_verify_observation() {
        let key = generate_signing_key();
        let mut env = recovery_command(&key);
        env.verify.as_mut().unwrap().timeout_s = 3;
        sign_envelope(&key, &mut env);
        let exec = RecoveryRecorder::default();
        exec.reads
            .lock()
            .unwrap()
            .extend([Ok("Progressing"), Err("read failed")]);
        let result = handle_command(&exec, &ring_of(&key), &env).await;
        assert_eq!(result.status, ActionStatus::Failed);
        assert_eq!(result.observed_state.as_deref(), Some("Progressing"));
        assert_eq!(
            *exec.calls.lock().unwrap(),
            ["prepare", "write", "read", "read", "restore"]
        );
    }

    #[tokio::test]
    async fn previous_revision_rejects_invalid_signed_scope_before_reads() {
        let key = generate_signing_key();
        let base = recovery_command(&key);
        let mut cases = Vec::new();
        for rollback in [
            Rollback::PreviousRevision {
                namespace: "test".into(),
                deployment: "other".into(),
            },
            Rollback::PreviousRevision {
                namespace: "".into(),
                deployment: "web".into(),
            },
        ] {
            cases.push(CommandEnvelope {
                rollback,
                ..base.clone()
            });
        }
        cases.push(CommandEnvelope {
            risk_tier: RiskTier::Safe,
            ..base.clone()
        });
        cases.push(CommandEnvelope {
            steps: vec![base.steps[0].clone(); 2],
            ..base.clone()
        });
        cases.push(CommandEnvelope {
            steps: vec![Capability::ScaleDeployment {
                namespace: "test".into(),
                deployment: "web".into(),
                replicas: 2,
            }],
            ..base.clone()
        });
        cases.push(CommandEnvelope {
            verify: None,
            ..base.clone()
        });
        cases.push(CommandEnvelope {
            preconditions: vec![Condition {
                check: base.steps[0].clone(),
                equals: "".into(),
            }],
            ..base.clone()
        });
        cases.push(CommandEnvelope {
            expires_at: Utc::now() - chrono::Duration::seconds(1),
            ..base.clone()
        });
        for mut env in cases {
            sign_envelope(&key, &mut env);
            let exec = RecoveryRecorder::default();
            assert_eq!(
                handle_command(&exec, &ring_of(&key), &env).await.status,
                ActionStatus::Rejected
            );
            assert!(exec.calls.lock().unwrap().is_empty());
        }
        let exec = RecoveryRecorder::default();
        assert_eq!(
            handle_command(&exec, &ring_of(&generate_signing_key()), &base)
                .await
                .status,
            ActionStatus::Rejected
        );
        assert!(exec.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn happy_path_runs_steps_and_verifies() {
        let key = generate_signing_key();
        let env = signed_restart_envelope(&key, Some("active"));
        let exec = MockExecutor::new("active");
        let result = handle_command(&exec, &ring_of(&key), &env).await;
        assert_eq!(result.status, ActionStatus::Succeeded);
        assert_eq!(result.observed_state.as_deref(), Some("active"));
        let ran = exec.ran.lock().unwrap();
        assert_eq!(ran.len(), 3); // reset_failed, restart, unit_state
    }

    #[tokio::test]
    async fn verify_mismatch_is_failed() {
        let key = generate_signing_key();
        let env = signed_restart_envelope(&key, Some("active"));
        let exec = MockExecutor::new("failed"); // unit did not come back
        let result = handle_command(&exec, &ring_of(&key), &env).await;
        assert_eq!(result.status, ActionStatus::Failed);
        assert_eq!(result.observed_state.as_deref(), Some("failed"));
    }

    #[tokio::test]
    async fn step_failure_is_failed_and_skips_verify() {
        let key = generate_signing_key();
        let env = signed_restart_envelope(&key, Some("active"));
        let mut exec = MockExecutor::new("active");
        exec.fail_on_restart = true;
        let result = handle_command(&exec, &ring_of(&key), &env).await;
        assert_eq!(result.status, ActionStatus::Failed);
        // unit_state check must NOT have run after the failed restart.
        let ran = exec.ran.lock().unwrap();
        assert!(!ran
            .iter()
            .any(|c| matches!(c, Capability::UnitState { .. })));
    }

    #[tokio::test]
    async fn forged_signature_is_rejected() {
        let key = generate_signing_key();
        let attacker = generate_signing_key();
        let env = signed_restart_envelope(&attacker, Some("active")); // signed by the wrong key
        let exec = MockExecutor::new("active");
        let result = handle_command(&exec, &ring_of(&key), &env).await;
        assert_eq!(result.status, ActionStatus::Rejected);
        assert!(
            exec.ran.lock().unwrap().is_empty(),
            "nothing runs on a bad signature"
        );
    }

    // #150: during a rotation overlap the actuator's keyring trusts both keys, so
    // commands signed by either the old or the new key execute.
    #[tokio::test]
    async fn actuator_accepts_both_keys_during_overlap() {
        let old = generate_signing_key();
        let new = generate_signing_key();
        let mut ring = Keyring::single(old.verifying_key());
        ring.insert(new.verifying_key());

        for signing in [&old, &new] {
            let env = signed_restart_envelope(signing, Some("active"));
            let exec = MockExecutor::new("active");
            let result = handle_command(&exec, &ring, &env).await;
            assert_eq!(result.status, ActionStatus::Succeeded);
        }
    }

    // After retirement the old key is dropped from the actuator's ring; a command
    // it signed is rejected and never runs.
    #[tokio::test]
    async fn actuator_rejects_retired_key() {
        let old = generate_signing_key();
        let new = generate_signing_key();
        let env = signed_restart_envelope(&old, Some("active"));
        let ring = Keyring::single(new.verifying_key()); // old retired

        let exec = MockExecutor::new("active");
        let result = handle_command(&exec, &ring, &env).await;
        assert_eq!(result.status, ActionStatus::Rejected);
        assert!(
            exec.ran.lock().unwrap().is_empty(),
            "a retired-key command must not run"
        );
    }

    #[tokio::test]
    async fn invalid_unit_name_is_rejected_before_execution() {
        let key = generate_signing_key();
        let now = Utc::now();
        let mut env = CommandEnvelope {
            command_id: Uuid::now_v7(),
            agent_id: AgentId(Uuid::now_v7()),
            template_id: "t".into(),
            template_version: 1,
            risk_tier: RiskTier::Safe,
            preconditions: vec![],
            steps: vec![Capability::RestartUnit {
                unit: "nginx.service; rm -rf /".into(),
            }],
            verify: None,
            rollback: Rollback::None,
            approval_ref: ApprovalRef::PolicyAuto,
            nonce: "n".into(),
            issued_at: now,
            expires_at: now + chrono::Duration::minutes(5),
            kid: None,
            sig: None,
        };
        sign_envelope(&key, &mut env);
        let exec = MockExecutor::new("active");
        let result = handle_command(&exec, &ring_of(&key), &env).await;
        assert_eq!(result.status, ActionStatus::Rejected);
        assert!(exec.ran.lock().unwrap().is_empty());
    }

    #[test]
    fn valid_unit_names_accepted_bad_ones_rejected() {
        assert!(is_valid_unit("nginx.service"));
        assert!(is_valid_unit("getty@tty1.service"));
        assert!(!is_valid_unit("nginx.service rm -rf"));
        assert!(!is_valid_unit("a/b.service"));
        assert!(!is_valid_unit(""));
    }

    #[test]
    fn systemctl_separates_unit_with_double_dash() {
        assert!(
            is_valid_unit("-.mount"),
            "leading-dash systemd units like -.mount stay valid"
        );
        for (verb, unit) in [
            ("reset-failed", "nginx.service"),
            ("restart", "-.mount"),
            ("is-active", "--help"),
        ] {
            let cmd = systemctl(verb, unit);
            assert_eq!(cmd.get_program(), "systemctl");
            let args: Vec<_> = cmd.get_args().collect();
            assert_eq!(args, vec![verb, "--", unit]);
        }
    }

    // ── K8s identifier validation in handle_command (issue #145) ─────────

    fn signed_kube_pod_restart_envelope(
        key: &SigningKey,
        namespace: &str,
        pod: &str,
    ) -> CommandEnvelope {
        let now = Utc::now();
        let mut env = CommandEnvelope {
            command_id: Uuid::now_v7(),
            agent_id: AgentId(Uuid::now_v7()),
            template_id: "k8s-pod-restart".into(),
            template_version: 1,
            risk_tier: RiskTier::Guarded,
            preconditions: vec![],
            steps: vec![Capability::DeletePod {
                namespace: namespace.into(),
                pod: pod.into(),
            }],
            verify: None,
            rollback: Rollback::None,
            approval_ref: ApprovalRef::PolicyAuto,
            nonce: "k8s-nonce".into(),
            issued_at: now,
            expires_at: now + chrono::Duration::minutes(5),
            kid: None,
            sig: None,
        };
        sign_envelope(key, &mut env);
        env
    }

    /// A signed envelope that runs `steps` only.
    fn signed_steps_envelope(key: &SigningKey, steps: Vec<Capability>) -> CommandEnvelope {
        let mut env = signed_kube_pod_restart_envelope(key, "payments", "api");
        env.steps = steps;
        env.sig = None;
        sign_envelope(key, &mut env);
        env
    }

    pub(super) fn cleanup_command(key: &SigningKey, dry_run: bool) -> CommandEnvelope {
        let mut env = signed_steps_envelope(
            key,
            vec![Capability::CleanupTmp {
                root: ravn_core::CleanupRoot::Tmp,
                min_age_secs: 604800,
                max_files: 128,
                max_bytes: 67108864,
                dry_run,
            }],
        );
        env.risk_tier = RiskTier::Guarded;
        env.approval_ref = ApprovalRef::Human {
            user: "operator".into(),
            approved_at: Utc::now(),
        };
        sign_envelope(key, &mut env);
        env
    }

    fn signed_cordon(key: &SigningKey) -> CommandEnvelope {
        let node = "worker-1.eu.example";
        let mut env =
            signed_steps_envelope(key, vec![Capability::CordonNode { node: node.into() }]);
        env.verify = Some(Verify {
            check: Capability::NodeUnschedulable { node: node.into() },
            equals: "true".into(),
            timeout_s: 0,
        });
        sign_envelope(key, &mut env);
        env
    }

    #[tokio::test]
    async fn signed_drain_requires_human_shape_and_remaining_budget() {
        struct RecordingDrain {
            calls: Mutex<Vec<Duration>>,
            refused: bool,
        }
        impl CapabilityExecutor for RecordingDrain {
            fn run<'a>(&'a self, _: &'a Capability) -> ExecFuture<'a> {
                panic!("unexpected ordinary dispatch");
            }
            fn drain<'a>(
                &'a self,
                node: &'a str,
                local: bool,
                end: tokio::time::Instant,
            ) -> DrainFuture<'a> {
                assert_eq!(node, "worker.test");
                assert!(!local);
                self.calls
                    .lock()
                    .unwrap()
                    .push(end - tokio::time::Instant::now());
                Box::pin(async move {
                    if self.refused {
                        (
                            ActionStatus::Rejected,
                            "evicted=1 skipped=0 blocked=1 reason=eviction_429 retryable=true"
                                .into(),
                        )
                    } else {
                        (
                            ActionStatus::Succeeded,
                            "evicted=1 skipped=0 blocked=0 reason=complete".into(),
                        )
                    }
                })
            }
        }
        let key = generate_signing_key();
        let ring = ring_of(&key);
        let cap = Capability::DrainNode {
            node: "worker.test".into(),
            allow_empty_dir: false,
        };
        let mut env = signed_steps_envelope(&key, vec![cap.clone()]);
        env.approval_ref = ApprovalRef::Human {
            user: "operator".into(),
            approved_at: Utc::now(),
        };
        env.risk_tier = RiskTier::Dangerous;
        env.preconditions = vec![Condition {
            check: Capability::NodeUnschedulable {
                node: "worker.test".into(),
            },
            equals: "true".into(),
        }];
        let mut exec = RecordingDrain {
            calls: Mutex::new(vec![]),
            refused: false,
        };
        for change in 0..13 {
            let mut e = env.clone();
            match change {
                0 => e.preconditions.clear(),
                1 => e.steps.push(Capability::NixRollback),
                2 => {
                    e.preconditions[0].check = Capability::NodeUnschedulable {
                        node: "other".into(),
                    }
                }
                3 => e.approval_ref = ApprovalRef::PolicyAuto,
                4 => e.risk_tier = RiskTier::Guarded,
                5 => {
                    e.steps[0] = Capability::DrainNode {
                        node: "a..b".into(),
                        allow_empty_dir: true,
                    }
                }
                6 => e.expires_at = Utc::now() + chrono::Duration::milliseconds(700),
                7 => e.expires_at = Utc::now() - chrono::Duration::seconds(1),
                8 => e.rollback = Rollback::NixGeneration,
                9 => e.preconditions[0].check = cap.clone(),
                10 => {
                    e.verify = Some(Verify {
                        check: cap.clone(),
                        equals: "true".into(),
                        timeout_s: 2,
                    })
                }
                11 => e.preconditions[0].equals = "false".into(),
                _ => {}
            }
            sign_envelope(&key, &mut e);
            if change == 12 {
                e.steps[0] = Capability::DrainNode {
                    node: "worker.test".into(),
                    allow_empty_dir: true,
                };
            }
            assert_eq!(
                handle_command(&exec, &ring, &e).await.status,
                ActionStatus::Rejected
            );
            assert!(exec.calls.lock().unwrap().is_empty());
        }
        // Isolate the drain variant from its Kubernetes precondition at the host guard.
        let mut host = env.clone();
        host.preconditions.clear();
        assert!(envelope_contains_kube_capability(&host));
        sign_envelope(&key, &mut env);
        let result = handle_command(&exec, &ring, &env).await;
        assert_eq!(result.status, ActionStatus::Succeeded);
        assert_eq!(
            result.detail.as_deref(),
            Some("evicted=1 skipped=0 blocked=0 reason=complete")
        );
        assert!(exec.calls.lock().unwrap()[0] <= Duration::from_secs(120));
        exec.refused = true;
        env.expires_at = Utc::now() + chrono::Duration::seconds(3);
        sign_envelope(&key, &mut env);
        let result = handle_command(&exec, &ring, &env).await;
        assert_eq!(result.status, ActionStatus::Rejected);
        assert_eq!(
            result.detail.as_deref(),
            Some("evicted=1 skipped=0 blocked=1 reason=eviction_429 retryable=true")
        );
        assert!(exec.calls.lock().unwrap()[1] <= Duration::from_secs(2));
        assert!(handle_command(&SystemctlExecutor::default(), &ring, &env)
            .await
            .detail
            .unwrap()
            .contains("unsupported_executor"));
    }

    #[tokio::test]
    async fn signed_cleanup_returns_executor_totals() {
        let key = generate_signing_key();
        let env = cleanup_command(&key, true);
        let detail = "mode=dry_run files=2 bytes=7";
        let result = handle_command(&MockExecutor::new(detail), &ring_of(&key), &env).await;
        assert_eq!(result.status, ActionStatus::Succeeded);
        assert_eq!(result.detail.as_deref(), Some(detail));
    }

    #[tokio::test]
    async fn signed_cleanup_admission_precedes_every_executor_call() {
        let key = generate_signing_key();
        for dry in [true, false] {
            let base = cleanup_command(&key, dry);
            let exec = MockExecutor::new("active");
            assert_eq!(
                handle_command(&exec, &ring_of(&key), &base).await.status,
                ActionStatus::Succeeded
            );
            for case in [
                "before", "after", "mixed", "rollback", "tier", "auto", "age", "files", "bytes",
                "disabled", "pre", "verify",
            ] {
                let mut env = base.clone();
                let check = env.steps[0].clone();
                match case {
                    "before" => {
                        env.steps.clear();
                        env.preconditions.push(Condition {
                            check,
                            equals: "".into(),
                        });
                    }
                    "after" => {
                        env.steps = vec![Capability::NixRollback];
                        env.verify = Some(Verify {
                            check,
                            equals: "".into(),
                            timeout_s: 0,
                        });
                    }
                    "pre" => env.preconditions.push(Condition {
                        check: Capability::UnitState { unit: "a".into() },
                        equals: "active".into(),
                    }),
                    "verify" => {
                        env.verify = Some(Verify {
                            check: Capability::UnitState { unit: "a".into() },
                            equals: "active".into(),
                            timeout_s: 0,
                        })
                    }
                    "mixed" => env
                        .steps
                        .insert(0, Capability::RestartUnit { unit: "a".into() }),
                    "rollback" => env.rollback = Rollback::NixGeneration,
                    "tier" => env.risk_tier = RiskTier::Safe,
                    "auto" => env.approval_ref = ApprovalRef::PolicyAuto,
                    _ => {
                        let Capability::CleanupTmp {
                            root,
                            min_age_secs,
                            max_files,
                            max_bytes,
                            ..
                        } = &mut env.steps[0]
                        else {
                            unreachable!()
                        };
                        match case {
                            "age" => *min_age_secs = 604799,
                            "files" => *max_files = 129,
                            "bytes" => *max_bytes = 0,
                            "disabled" => *root = ravn_core::CleanupRoot::VarTmp,
                            _ => unreachable!(),
                        }
                    }
                }
                sign_envelope(&key, &mut env);
                let exec = MockExecutor::new("active");
                let result = handle_command(&exec, &ring_of(&key), &env).await;
                assert_eq!(result.status, ActionStatus::Rejected, "{case}: {result:?}");
                assert!(exec.ran.lock().unwrap().is_empty(), "{case}");
            }
        }
    }

    #[tokio::test]
    async fn rejected_node_commands_run_nothing() {
        let key = generate_signing_key();
        let ring = ring_of(&key);
        let mut tampered = signed_cordon(&key);
        tampered.steps[0] = Capability::CordonNode {
            node: "other.eu".into(),
        };
        let mut expired = signed_cordon(&key);
        expired.issued_at -= chrono::Duration::minutes(10);
        expired.expires_at -= chrono::Duration::minutes(10);
        sign_envelope(&key, &mut expired);

        let bad_check = Capability::NodeUnschedulable {
            node: "a..b".into(),
        };
        let mut pre = signed_cordon(&key);
        pre.preconditions.push(Condition {
            check: bad_check.clone(),
            equals: "false".into(),
        });
        let mut step = signed_cordon(&key);
        step.steps.push(Capability::UncordonNode {
            node: "a..b".into(),
        });
        let mut verify = signed_cordon(&key);
        verify.verify.as_mut().unwrap().check = bad_check;
        for env in [&mut pre, &mut step, &mut verify] {
            sign_envelope(&key, env);
        }
        let exec = MockExecutor::new("false");
        for env in [tampered, expired, pre, step, verify] {
            let result = handle_command(&exec, &ring, &env).await;
            assert_eq!(result.status, ActionStatus::Rejected, "{result:?}");
            assert!(exec.ran.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn cordon_verify_mismatch_fails_without_undo() {
        let key = generate_signing_key();
        let env = signed_cordon(&key);
        let exec = MockExecutor::new("false");
        let result = handle_command(&exec, &ring_of(&key), &env).await;
        assert_eq!(result.status, ActionStatus::Failed);
        assert_eq!(result.observed_state.as_deref(), Some("false"));
        assert_eq!(
            *exec.ran.lock().unwrap(),
            [env.steps[0].clone(), env.verify.unwrap().check]
        );
    }

    #[tokio::test]
    async fn out_of_bounds_scale_rejected_before_steps() {
        let key = generate_signing_key();
        for steps in [
            vec![Capability::ScaleDeployment {
                namespace: "payments".into(),
                deployment: "api".into(),
                replicas: 0,
            }],
            vec![Capability::ScaleDeployment {
                namespace: "payments".into(),
                deployment: "api".into(),
                replicas: 21,
            }],
            vec![Capability::VacuumJournal { max_size_mb: 100 }],
        ] {
            let env = signed_steps_envelope(&key, steps);
            let exec = MockExecutor::new("active");
            let result = handle_command(&exec, &ring_of(&key), &env).await;
            assert_eq!(result.status, ActionStatus::Rejected, "{result:?}");
            assert!(exec.ran.lock().unwrap().is_empty(), "no step may run");
        }
    }

    #[test]
    fn journal_vacuum_cmd_is_fixed_argv() {
        let cmd = journal_vacuum_cmd(512);
        assert_eq!(cmd.get_program(), "journalctl");
        assert_eq!(
            cmd.get_args().collect::<Vec<_>>(),
            vec!["--vacuum-size=512M"]
        );
        let reload = systemctl("reload", "nginx.service");
        assert_eq!(
            reload.get_args().collect::<Vec<_>>(),
            vec!["reload", "--", "nginx.service"]
        );
    }

    #[test]
    fn vacuum_stderr_guard() {
        vacuum_stderr_ok("Vacuuming done, freed 0B of archived journals from /var/log/journal.")
            .unwrap();
        let err = vacuum_stderr_ok(
            "Failed to delete archived journal /var/log/journal/x/system@y.journal: Read-only file system",
        )
        .unwrap_err();
        assert!(err.0.contains("Read-only file system"), "{err}");
    }

    #[test]
    fn run_vacuum_fails_on_failed_delete_with_exit_zero() {
        let sh = |script: &str| {
            let mut cmd = std::process::Command::new("sh");
            cmd.arg("-c").arg(script);
            cmd
        };
        run_vacuum(&mut sh("echo 'Vacuuming done' >&2")).unwrap();
        let err = run_vacuum(&mut sh(
            "echo 'Failed to delete x: Read-only file system' >&2",
        ))
        .unwrap_err();
        assert!(err.0.contains("Failed to delete"), "{err}");
        assert!(run_vacuum(&mut sh("exit 1")).is_err());
    }

    #[tokio::test]
    async fn bad_reload_unit_rejected_before_steps() {
        let key = generate_signing_key();
        let env = signed_steps_envelope(
            &key,
            vec![Capability::ReloadUnit {
                unit: "-x;rm".into(),
            }],
        );
        let exec = MockExecutor::new("active");
        let result = handle_command(&exec, &ring_of(&key), &env).await;
        assert_eq!(result.status, ActionStatus::Rejected);
        assert!(exec.ran.lock().unwrap().is_empty());
    }

    #[test]
    fn host_actuator_guard_flags_new_kube_capabilities() {
        let key = generate_signing_key();
        for step in [
            Capability::CordonNode {
                node: "worker.eu".into(),
            },
            Capability::UncordonNode {
                node: "worker.eu".into(),
            },
            Capability::NodeUnschedulable {
                node: "worker.eu".into(),
            },
            Capability::RolloutUndo {
                namespace: "ns".into(),
                deployment: "web".into(),
            },
            Capability::ScaleDeployment {
                namespace: "ns".into(),
                deployment: "web".into(),
                replicas: 2,
            },
            Capability::DeploymentState {
                namespace: "ns".into(),
                deployment: "web".into(),
            },
        ] {
            assert!(envelope_contains_kube_capability(&signed_steps_envelope(
                &key,
                vec![step]
            )));
        }
        let host =
            signed_steps_envelope(&key, vec![Capability::VacuumJournal { max_size_mb: 512 }]);
        assert!(!envelope_contains_kube_capability(&host));
    }

    #[tokio::test]
    async fn valid_k8s_pod_restart_passes_validation() {
        let key = generate_signing_key();
        let env = signed_kube_pod_restart_envelope(&key, "payments", "api-7d9f");
        let exec = MockExecutor::new("active");
        // `handle_command` itself does not reject K8s capabilities (the in-cluster
        // executor relies on it). The MockExecutor returns Ok(None) for DeletePod,
        // so a well-formed identifier passes validation and is not rejected.
        let result = handle_command(&exec, &ring_of(&key), &env).await;
        assert_ne!(
            result.status,
            ActionStatus::Rejected,
            "valid K8s identifiers must pass"
        );
    }

    #[test]
    fn host_actuator_guard_flags_kube_capabilities() {
        let key = generate_signing_key();
        // An envelope with a K8s step is flagged for host-actuator rejection.
        let kube = signed_kube_pod_restart_envelope(&key, "payments", "api-7d9f");
        assert!(envelope_contains_kube_capability(&kube));
        // A systemd envelope is not.
        let systemd = signed_envelope(&key, EnvelopeOpts::default());
        assert!(!envelope_contains_kube_capability(&systemd));
        let policy_only = CommandEnvelope {
            rollback: recovery_command(&key).rollback,
            ..systemd
        };
        assert!(envelope_contains_kube_capability(&policy_only));
    }

    #[tokio::test]
    async fn injection_namespace_is_rejected_before_execution() {
        let key = generate_signing_key();
        let env = signed_kube_pod_restart_envelope(&key, "payments; rm -rf /", "api");
        let exec = MockExecutor::new("active");
        let result = handle_command(&exec, &ring_of(&key), &env).await;
        assert_eq!(
            result.status,
            ActionStatus::Rejected,
            "injection namespace must be rejected"
        );
        assert!(
            exec.ran.lock().unwrap().is_empty(),
            "no step must run on rejection"
        );
    }

    #[tokio::test]
    async fn uppercase_namespace_is_rejected() {
        let key = generate_signing_key();
        let env = signed_kube_pod_restart_envelope(&key, "Payments", "api");
        let exec = MockExecutor::new("active");
        let result = handle_command(&exec, &ring_of(&key), &env).await;
        assert_eq!(result.status, ActionStatus::Rejected);
        assert!(result.detail.as_deref().unwrap().contains("namespace"));
    }

    #[tokio::test]
    async fn path_traversal_pod_name_is_rejected() {
        let key = generate_signing_key();
        let env = signed_kube_pod_restart_envelope(&key, "payments", "../etc/passwd");
        let exec = MockExecutor::new("active");
        let result = handle_command(&exec, &ring_of(&key), &env).await;
        assert_eq!(result.status, ActionStatus::Rejected);
        assert!(result.detail.as_deref().unwrap().contains("pod"));
    }

    #[tokio::test]
    async fn empty_namespace_is_rejected() {
        let key = generate_signing_key();
        let env = signed_kube_pod_restart_envelope(&key, "", "api");
        let exec = MockExecutor::new("active");
        let result = handle_command(&exec, &ring_of(&key), &env).await;
        assert_eq!(result.status, ActionStatus::Rejected);
    }

    #[tokio::test]
    async fn overly_long_pod_name_is_rejected() {
        let key = generate_signing_key();
        let long_name = "a".repeat(64);
        let env = signed_kube_pod_restart_envelope(&key, "payments", &long_name);
        let exec = MockExecutor::new("active");
        let result = handle_command(&exec, &ring_of(&key), &env).await;
        assert_eq!(result.status, ActionStatus::Rejected);
    }

    #[tokio::test]
    async fn whitespace_in_k8s_id_is_rejected() {
        let key = generate_signing_key();
        let env = signed_kube_pod_restart_envelope(&key, "pay ments", "api");
        let exec = MockExecutor::new("active");
        let result = handle_command(&exec, &ring_of(&key), &env).await;
        assert_eq!(result.status, ActionStatus::Rejected);
    }

    #[tokio::test]
    async fn failed_precondition_skips_all_steps() {
        let key = generate_signing_key();
        // Precondition demands "failed", but the unit is already "active": the
        // remediation is unnecessary, so nothing should run.
        let env = signed_envelope(
            &key,
            EnvelopeOpts {
                precondition_equals: Some("failed"),
                ..Default::default()
            },
        );
        let exec = MockExecutor::new("active");
        let result = handle_command(&exec, &ring_of(&key), &env).await;
        assert_eq!(result.status, ActionStatus::PreconditionFailed);
        assert_eq!(result.observed_state.as_deref(), Some("active"));
        let ran = exec.ran.lock().unwrap();
        // Only the precondition check ran — no reset_failed/restart.
        assert_eq!(ran.len(), 1);
        assert!(matches!(ran[0], Capability::UnitState { .. }));
    }

    #[tokio::test]
    async fn met_precondition_runs_steps() {
        let key = generate_signing_key();
        let env = signed_envelope(
            &key,
            EnvelopeOpts {
                precondition_equals: Some("failed"),
                verify_equals: Some("active"),
                ..Default::default()
            },
        );
        let exec = MockExecutor::new("failed"); // precondition holds; verify will see this too
                                                // Precondition sees "failed" (holds). After restart, verify also reads the
                                                // mock's fixed state "failed", so verify fails — but the precondition phase
                                                // itself must have let the steps run.
        let result = handle_command(&exec, &ring_of(&key), &env).await;
        let ran = exec.ran.lock().unwrap();
        assert!(ran
            .iter()
            .any(|c| matches!(c, Capability::RestartUnit { .. })));
        assert_ne!(result.status, ActionStatus::PreconditionFailed);
    }

    #[tokio::test]
    async fn verify_failure_triggers_nix_rollback() {
        let key = generate_signing_key();
        let env = signed_envelope(
            &key,
            EnvelopeOpts {
                verify_equals: Some("active"),
                rollback: Rollback::NixGeneration,
                ..Default::default()
            },
        );
        let exec = MockExecutor::new("failed"); // unit never recovers → verify fails
        let result = handle_command(&exec, &ring_of(&key), &env).await;
        // Rollback ran and succeeded, so the outcome is Failed (not Frozen).
        assert_eq!(result.status, ActionStatus::Failed);
        let ran = exec.ran.lock().unwrap();
        assert!(ran.iter().any(|c| matches!(c, Capability::NixRollback)));
        assert!(result.detail.as_deref().unwrap().contains("rolled back"));
    }

    #[tokio::test]
    async fn rollback_failure_freezes_the_target() {
        let key = generate_signing_key();
        let env = signed_envelope(
            &key,
            EnvelopeOpts {
                verify_equals: Some("active"),
                rollback: Rollback::NixGeneration,
                ..Default::default()
            },
        );
        let mut exec = MockExecutor::new("failed"); // verify fails
        exec.fail_on_rollback = true; // and the rollback itself fails
        let result = handle_command(&exec, &ring_of(&key), &env).await;
        assert_eq!(result.status, ActionStatus::Frozen);
        assert!(result.detail.as_deref().unwrap().contains("frozen"));
    }

    #[tokio::test]
    async fn verify_failure_without_rollback_is_plain_failed() {
        let key = generate_signing_key();
        // Default rollback is None.
        let env = signed_restart_envelope(&key, Some("active"));
        let exec = MockExecutor::new("failed");
        let result = handle_command(&exec, &ring_of(&key), &env).await;
        assert_eq!(result.status, ActionStatus::Failed);
        let ran = exec.ran.lock().unwrap();
        assert!(!ran.iter().any(|c| matches!(c, Capability::NixRollback)));
    }

    // -------------------------------------------------------------------------
    // Issue #144 — concurrency test
    //
    // Prove that a second command executes to completion while the first is
    // still in its verify-polling loop. We use two executors:
    //
    //   • `SlowVerifyExecutor` — the verify check always returns the wrong
    //     state, so `handle_command` keeps polling until `timeout_s` expires.
    //     The timeout is set to 2 s so the test stays fast but gives clear
    //     headroom.
    //
    //   • `FastExecutor` — no verify; completes immediately.
    //
    // Both tasks are spawned concurrently. If the async path were still
    // blocking (e.g. `std::thread::sleep`), the fast task would not complete
    // until the slow one timed out. We assert the fast task finishes well
    // before the slow task's deadline.
    // -------------------------------------------------------------------------

    /// Always returns the wrong unit state so verify polling runs until timeout.
    struct SlowVerifyExecutor;

    impl CapabilityExecutor for SlowVerifyExecutor {
        fn run<'a>(&'a self, _cap: &'a Capability) -> ExecFuture<'a> {
            // Simulate a tiny async delay without blocking the thread.
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                Ok(Some("failed".to_string())) // always "failed" → verify never passes
            })
        }
    }

    /// Completes immediately with no verify step.
    struct FastExecutor;

    impl CapabilityExecutor for FastExecutor {
        fn run<'a>(&'a self, _cap: &'a Capability) -> ExecFuture<'a> {
            Box::pin(async { Ok(None) })
        }
    }

    fn make_slow_envelope(key: &SigningKey) -> CommandEnvelope {
        // verify_timeout_s = 2 s, verify always fails → polling runs for ~2 s.
        signed_envelope(
            key,
            EnvelopeOpts {
                verify_equals: Some("active"), // SlowVerifyExecutor returns "failed" → mismatch
                verify_timeout_s: 2,
                ..Default::default()
            },
        )
    }

    fn make_fast_envelope(key: &SigningKey) -> CommandEnvelope {
        // No verify step — finishes as soon as the two steps succeed.
        signed_envelope(key, EnvelopeOpts::default())
    }

    #[tokio::test]
    async fn second_command_completes_while_first_is_in_verify_polling() {
        let key = generate_signing_key();
        let slow_env = make_slow_envelope(&key);
        let fast_env = make_fast_envelope(&key);
        let ring = ring_of(&key);

        let start = std::time::Instant::now();

        // Spawn both concurrently. The slow task polls verify for ~2 s.
        // The fast task should finish in well under 500 ms. Each task gets its
        // own keyring clone (the keyring is not `Copy`).
        let slow_handle = tokio::spawn({
            let ring = ring.clone();
            async move { handle_command(&SlowVerifyExecutor, &ring, &slow_env).await }
        });

        let fast_handle = tokio::spawn({
            let ring = ring.clone();
            async move { handle_command(&FastExecutor, &ring, &fast_env).await }
        });

        // Wait for the fast task first with a tight deadline well under the
        // slow task's 2 s timeout.
        let fast_result = tokio::time::timeout(Duration::from_millis(800), fast_handle)
            .await
            .expect("fast command timed out — the async path is blocking!")
            .expect("task panicked");

        let fast_elapsed = start.elapsed();

        // Fast command must have completed successfully in under 800 ms.
        assert_eq!(
            fast_result.status,
            ActionStatus::Succeeded,
            "fast command should succeed"
        );
        assert!(
            fast_elapsed < Duration::from_millis(800),
            "fast command took {fast_elapsed:?}, expected < 800 ms"
        );

        // Now wait for the slow one to finish naturally.
        let slow_result = slow_handle.await.expect("slow task panicked");
        assert_eq!(
            slow_result.status,
            ActionStatus::Failed,
            "slow command should fail after verify timeout"
        );
    }

    /// Verify polling eventually succeeds when the executor transitions state.
    ///
    /// The executor returns "activating" for the first two checks, then "active".
    /// `handle_command` must succeed once the correct state is observed.
    #[tokio::test]
    async fn verify_polling_succeeds_after_state_transition() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct TransitioningExecutor {
            check_count: AtomicUsize,
        }

        impl CapabilityExecutor for TransitioningExecutor {
            fn run<'a>(&'a self, cap: &'a Capability) -> ExecFuture<'a> {
                let n = self.check_count.fetch_add(1, Ordering::SeqCst);
                let is_state_check = matches!(cap, Capability::UnitState { .. });
                Box::pin(async move {
                    if is_state_check {
                        // First two checks return "activating"; third returns "active".
                        if n < 2 {
                            Ok(Some("activating".to_string()))
                        } else {
                            Ok(Some("active".to_string()))
                        }
                    } else {
                        Ok(None)
                    }
                })
            }
        }

        let key = generate_signing_key();
        // Use a 5-second timeout — plenty of room for 2-3 polls at 500 ms each.
        let env = signed_envelope(
            &key,
            EnvelopeOpts {
                verify_equals: Some("active"),
                verify_timeout_s: 5,
                ..Default::default()
            },
        );
        let exec = TransitioningExecutor {
            check_count: AtomicUsize::new(0),
        };
        let result = handle_command(&exec, &ring_of(&key), &env).await;
        assert_eq!(result.status, ActionStatus::Succeeded);
        assert_eq!(result.observed_state.as_deref(), Some("active"));
    }

    #[test]
    fn trusted_keyring_metadata_predicate_table() {
        let cases = [
            (0, 0o600, true),
            (0, 0o644, true),
            (0, 0o400, true),
            (0, 0o444, true),
            (0, 0o100644, true),
            (0, 0o100444, true),
            (0, 0o664, false),
            (0, 0o646, false),
            (0, 0o666, false),
            (0, 0o620, false),
            (0, 0o602, false),
            (1000, 0o600, false),
            (1000, 0o444, false),
            (1, 0o400, false),
        ];
        for (uid, mode, expected) in cases {
            assert_eq!(
                is_trusted_keyring_metadata(uid, mode),
                expected,
                "uid={uid}, mode={mode:#o}"
            );
        }
    }

    #[test]
    fn reload_keyring_refuses_world_writable_file() {
        use std::os::unix::fs::PermissionsExt;

        let original = generate_signing_key();
        let attacker = generate_signing_key();
        let orig_ring = ring_of(&original);
        let orig_kids = orig_ring.kids();
        let ring = RwLock::new(orig_ring);

        let path =
            std::env::temp_dir().join(format!("ravn-untrusted-keyring-{}.json", Uuid::now_v7()));
        std::fs::write(&path, ring_of(&attacker).to_json()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();

        reload_keyring(&path, &ring);

        let _ = std::fs::remove_file(&path);
        assert_eq!(
            ring.read().unwrap().kids(),
            orig_kids,
            "reload_keyring must keep the current ring when the file is group/world writable"
        );

        // Symlinks are followed via File::open (NixOS /etc links into the store),
        // so a dangling symlink reports NotFound rather than PermissionDenied on
        // the symlink's own 0o777 mode.
        let dangling_target =
            std::env::temp_dir().join(format!("ravn-dangling-target-{}.json", Uuid::now_v7()));
        let symlink_path =
            std::env::temp_dir().join(format!("ravn-dangling-link-{}.json", Uuid::now_v7()));
        std::os::unix::fs::symlink(&dangling_target, &symlink_path).unwrap();
        let err = read_trusted_keyring(&symlink_path).unwrap_err();
        let _ = std::fs::remove_file(&symlink_path);
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }

    fn state_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ravn-actuator-state-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Send `env` through the socket boundary and return the answer.
    pub(super) async fn submit(
        env: &CommandEnvelope,
        ring: &Keyring,
        executor: &dyn CapabilityExecutor,
        agent_id: Uuid,
        ledger: &Arc<ReplayLedger>,
    ) -> ActionResult {
        let (mut client, server) = UnixStream::pair().unwrap();
        let mut line = serde_json::to_vec(env).unwrap();
        line.push(b'\n');
        client.write_all(&line).await.unwrap();
        handle_connection(server, ring, executor, agent_id, ledger)
            .await
            .unwrap();
        let mut out = String::new();
        BufReader::new(client).read_line(&mut out).await.unwrap();
        serde_json::from_str(&out).unwrap()
    }

    #[tokio::test]
    async fn command_for_another_agent_runs_nothing() {
        let key = generate_signing_key();
        let env = signed_restart_envelope(&key, None);
        let executor = MockExecutor::new("active");
        let dir = state_dir();
        let ledger = Arc::new(ReplayLedger::open(&dir).unwrap());

        let r = submit(&env, &ring_of(&key), &executor, Uuid::now_v7(), &ledger).await;
        assert_eq!(r.status, ActionStatus::Rejected);
        assert!(executor.ran.lock().unwrap().is_empty());
        // It claimed nothing: the addressee may still run it.
        assert!(ledger
            .claim(env.command_id, env.expires_at.timestamp())
            .unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn command_runs_once_also_after_a_restart() {
        let key = generate_signing_key();
        let env = signed_restart_envelope(&key, None);
        let executor = MockExecutor::new("active");
        let dir = state_dir();
        let ledger = Arc::new(ReplayLedger::open(&dir).unwrap());
        let me = env.agent_id.0;

        let first = submit(&env, &ring_of(&key), &executor, me, &ledger).await;
        assert_eq!(first.status, ActionStatus::Succeeded);
        let ran = executor.ran.lock().unwrap().len();

        let again = submit(&env, &ring_of(&key), &executor, me, &ledger).await;
        assert_eq!(
            again.status,
            ActionStatus::Rejected,
            "replay on the same process"
        );
        let reopened = Arc::new(ReplayLedger::open(&dir).unwrap());
        let after = submit(&env, &ring_of(&key), &executor, me, &reopened).await;
        assert_eq!(
            after.status,
            ActionStatus::Rejected,
            "replay after a restart"
        );
        assert_eq!(executor.ran.lock().unwrap().len(), ran, "nothing ran again");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn bad_signature_claims_nothing() {
        let key = generate_signing_key();
        let env = signed_restart_envelope(&generate_signing_key(), None);
        let executor = MockExecutor::new("active");
        let dir = state_dir();
        let ledger = Arc::new(ReplayLedger::open(&dir).unwrap());

        let r = submit(&env, &ring_of(&key), &executor, env.agent_id.0, &ledger).await;
        assert_eq!(r.status, ActionStatus::Rejected);
        assert!(executor.ran.lock().unwrap().is_empty());
        assert!(ledger
            .claim(env.command_id, env.expires_at.timestamp())
            .unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ledger_prunes_expired_entries_and_refuses_expired_claims() {
        use std::os::unix::fs::PermissionsExt;

        let dir = state_dir();
        let path = dir.join(LEDGER_FILE);
        let (old, live, fresh) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let later = Utc::now().timestamp() + 300;
        std::fs::write(&path, format!("{old} 1\n{live} {later}\n")).unwrap();
        let ledger = Arc::new(ReplayLedger::open(&dir).unwrap());

        assert!(
            !ledger.claim(Uuid::now_v7(), 1).unwrap(),
            "an expired claim is refused"
        );
        assert!(ledger.claim(fresh, later).unwrap());
        assert!(!ledger.claim(live, later).unwrap(), "a live entry survives");

        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains(&old.to_string()), "expired entry pruned");
        assert!(text.contains(&format!("{live} {later}")));
        assert!(text.contains(&format!("{fresh} {later}")));
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unusable_ledger_is_an_error() {
        let missing = std::env::temp_dir().join(format!("ravn-no-state-{}", Uuid::now_v7()));
        assert!(
            ReplayLedger::open(&missing).is_err(),
            "unwritable state directory"
        );
        let dir = state_dir();
        std::fs::write(dir.join(LEDGER_FILE), "garbage\n").unwrap();
        assert!(
            ReplayLedger::open(&dir).is_err(),
            "unparseable ledger must not be discarded"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
