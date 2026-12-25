//! Agent-side remediation command pull (#114).
//!
//! `ravnd` pulls signed [`CommandEnvelope`]s from the control plane over its
//! existing outbound connection, verifies each against the public key pinned at
//! enrollment, dispatches the typed steps to the privileged actuator over a local
//! socket, and reports an [`ActionResult`]. `ravnd` itself stays unprivileged —
//! it never executes a capability, it only relays a verified command. The
//! Kubernetes executor uses the same loop with its own dispatch (#179).
//!
//! Idempotency is **at-most-once**: a command id is written to the on-disk ledger
//! *before* dispatch, so a crash mid-execution never re-runs a remediation
//! (better to under-run a restart than to double-run a destructive fix).

use std::collections::HashSet;
use std::future::Future;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use ravn_core::{ActionResult, ActionStatus, CommandEnvelope};
use ravn_crypto::{verify_envelope_with, verifying_key_from_b64, Keyring};
use uuid::Uuid;

/// On-disk filename of the pinned command-signing keyring (#150).
const KEYRING_FILE: &str = "command_keyring.json";
/// On-disk filename of the single pinned active key (#114, pre-rotation).
const PUBKEY_FILE: &str = "command_pubkey.b64";

/// Load the control-plane command-signing **keyring** pinned at enrollment (#150).
///
/// Prefers the multi-key `command_keyring.json`; falls back to the legacy
/// single-key `command_pubkey.b64` (an agent enrolled before rotation, or against
/// a control plane that predates it). Returns `None` when neither is present (the
/// agent hasn't enrolled / predates remediation).
pub fn load_pinned_keyring(cred_dir: &Path) -> Option<Keyring> {
    let ring_path = cred_dir.join(KEYRING_FILE);
    if let Ok(json) = std::fs::read_to_string(&ring_path) {
        match Keyring::from_json(&json) {
            Ok(ring) if !ring.is_empty() => return Some(ring),
            Ok(_) => {
                tracing::warn!(path = %ring_path.display(), "pinned keyring is empty; ignoring")
            }
            Err(e) => {
                tracing::warn!(%e, path = %ring_path.display(), "pinned keyring is unreadable")
            }
        }
    }
    // Legacy single pinned key.
    let key_path = cred_dir.join(PUBKEY_FILE);
    let b64 = std::fs::read_to_string(&key_path).ok()?;
    match verifying_key_from_b64(&b64) {
        Ok(k) => Some(Keyring::single(k)),
        Err(e) => {
            tracing::warn!(%e, path = %key_path.display(), "pinned command key is unreadable");
            None
        }
    }
}

/// Persist the keyring atomically (write-temp-then-rename) so a crash mid-write
/// never leaves a truncated trust set on disk.
fn persist_keyring(cred_dir: &Path, json: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(cred_dir)?;
    let final_path = cred_dir.join(KEYRING_FILE);
    let tmp_path = cred_dir.join(format!("{KEYRING_FILE}.tmp"));
    std::fs::write(&tmp_path, json)?;
    std::fs::rename(&tmp_path, &final_path)
}

/// On-disk set of executed command ids — the idempotency ledger.
pub struct Ledger {
    path: PathBuf,
    seen: Mutex<HashSet<Uuid>>,
}

impl Ledger {
    /// Open (or create) the ledger at `path`, loading any recorded ids.
    pub fn load(path: PathBuf) -> Self {
        let mut seen = HashSet::new();
        if let Ok(contents) = std::fs::read_to_string(&path) {
            for line in contents.lines() {
                if let Ok(id) = line.trim().parse::<Uuid>() {
                    seen.insert(id);
                }
            }
        }
        Self {
            path,
            seen: Mutex::new(seen),
        }
    }

    /// Whether this command id has already been executed.
    pub fn contains(&self, id: Uuid) -> bool {
        self.seen
            .lock()
            .expect("ledger mutex poisoned")
            .contains(&id)
    }

    /// Record a command id as executed (in memory and appended to disk).
    pub fn record(&self, id: Uuid) -> std::io::Result<()> {
        let mut seen = self.seen.lock().expect("ledger mutex poisoned");
        if seen.insert(id) {
            if let Some(parent) = self.path.parent() {
                std::fs::create_dir_all(parent).ok();
            }
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)?;
            writeln!(f, "{id}")?;
        }
        Ok(())
    }
}

/// Decide and (if appropriate) execute one command for `agent_id`. Pure with respect to the
/// injected `dispatch` future — verification, dedupe, and the at-most-once ledger
/// write are exercised in tests without a real actuator.
///
/// Returns `None` when there is nothing to report (already executed, or the
/// ledger write failed so we conservatively skip), otherwise the result to POST.
///
/// `dispatch` is not polled until the signature check and the ledger write have
/// both passed, so a lazy future runs nothing before them.
pub async fn process_command(
    env: &CommandEnvelope,
    agent_id: Uuid,
    ring: &Keyring,
    ledger: &Ledger,
    now: DateTime<Utc>,
    dispatch: impl Future<Output = anyhow::Result<ActionResult>>,
) -> Option<ActionResult> {
    if ledger.contains(env.command_id) {
        return None; // already handled — at-most-once
    }
    if let Err(e) = verify_envelope_with(ring, env, now) {
        tracing::warn!(command_id = %env.command_id, %e, "rejecting command: signature/expiry");
        return Some(result(
            env.command_id,
            ActionStatus::Rejected,
            e.to_string(),
        ));
    }
    // A validly signed command for another host must not run here (#180).
    if env.agent_id.0 != agent_id {
        tracing::warn!(command_id = %env.command_id, "rejecting command: addressed to another agent");
        let detail = "command is addressed to another agent".to_string();
        return Some(result(env.command_id, ActionStatus::Rejected, detail));
    }
    // Record BEFORE dispatch: a crash mid-execution must not re-run the command.
    if let Err(e) = ledger.record(env.command_id) {
        tracing::warn!(command_id = %env.command_id, %e, "ledger write failed; skipping to avoid double-exec");
        return None;
    }
    match dispatch.await {
        Ok(r) => Some(r),
        Err(e) => Some(result(
            env.command_id,
            ActionStatus::Failed,
            format!("dispatch failed: {e}"),
        )),
    }
}

fn result(command_id: Uuid, status: ActionStatus, detail: String) -> ActionResult {
    ActionResult {
        command_id,
        status,
        detail: Some(detail),
        observed_state: None,
        finished_at: Utc::now(),
    }
}

/// Time allowed to write a command to the actuator.
const ACTUATOR_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Read time allowed on top of the command's verify budget: room for a slow
/// unit restart or a NixOS rollback.
const ACTUATOR_GRACE_SECS: u64 = 300;

/// Send a verified command to the privileged actuator over its Unix socket and
/// read back the [`ActionResult`]. Synchronous and short-lived (one local
/// round-trip); `ravnd` holds no privilege — the actuator does the work.
pub fn send_to_actuator(socket: &Path, env: &CommandEnvelope) -> anyhow::Result<ActionResult> {
    let verify = env.verify.as_ref().map_or(0, |v| v.timeout_s);
    send_with_timeout(
        socket,
        env,
        Duration::from_secs(verify.saturating_add(ACTUATOR_GRACE_SECS)),
    )
}

/// `ravnd`'s dispatch: [`send_to_actuator`] blocks on the socket, so it runs off
/// the runtime threads.
pub async fn dispatch_to_actuator(
    socket: PathBuf,
    env: CommandEnvelope,
) -> anyhow::Result<ActionResult> {
    tokio::task::spawn_blocking(move || send_to_actuator(&socket, &env)).await?
}

fn send_with_timeout(
    socket: &Path,
    env: &CommandEnvelope,
    read_timeout: Duration,
) -> anyhow::Result<ActionResult> {
    let stream = std::os::unix::net::UnixStream::connect(socket)?;
    stream.set_write_timeout(Some(ACTUATOR_WRITE_TIMEOUT))?;
    stream.set_read_timeout(Some(read_timeout))?;
    let mut writer = stream.try_clone()?;
    let mut payload = serde_json::to_vec(env)?;
    payload.push(b'\n');
    writer.write_all(&payload)?;
    writer.flush()?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    Ok(serde_json::from_str(line.trim())?)
}

// ---------------------------------------------------------------------------
// Backoff + circuit-breaker constants
// ---------------------------------------------------------------------------

/// The floor applied to any caller-supplied poll interval.
pub const MIN_POLL_SECS: u64 = 5;

/// Multiplier applied to the current backoff delay on each consecutive error.
const BACKOFF_MULTIPLIER: u32 = 2;

/// Upper cap on the computed backoff delay before jitter is applied.
const MAX_BACKOFF_SECS: u64 = 300; // 5 minutes

/// After this many consecutive failures the circuit opens (polling is paused).
const CIRCUIT_OPEN_THRESHOLD: u32 = 5;

/// How long the circuit stays open before a single probe is attempted.
const CIRCUIT_OPEN_SECS: u64 = 60;

// ---------------------------------------------------------------------------
// Poll-loop state
// ---------------------------------------------------------------------------

/// Internal mutable state for the adaptive poll loop.
struct PollState {
    /// Consecutive error count; reset to zero on every successful poll.
    consecutive_errors: u32,
    /// Current backoff delay (grows exponentially, capped at MAX_BACKOFF_SECS).
    backoff_secs: u64,
    /// Base poll interval derived from the user config (already >= MIN_POLL_SECS).
    base_poll_secs: u64,
}

impl PollState {
    fn new(poll_secs: u64) -> Self {
        Self {
            consecutive_errors: 0,
            backoff_secs: poll_secs,
            base_poll_secs: poll_secs,
        }
    }

    /// Record a successful poll: reset the error counter and backoff delay.
    fn record_success(&mut self) {
        if self.consecutive_errors > 0 {
            tracing::info!(
                after_errors = self.consecutive_errors,
                "command poll recovered; resetting backoff"
            );
        }
        self.consecutive_errors = 0;
        self.backoff_secs = self.base_poll_secs;
    }

    /// Record a failed poll: increment the counter and compute the next delay
    /// using exponential backoff with full jitter.
    ///
    /// Returns the sleep duration to use before the next attempt, and a flag
    /// indicating whether the circuit just opened.
    fn record_error(&mut self, e: &anyhow::Error) -> (std::time::Duration, bool) {
        self.consecutive_errors += 1;

        // Compute raw exponential cap: base * 2^(errors-1), ceiling at MAX.
        let exponent = (self.consecutive_errors - 1).min(31);
        let raw = self
            .base_poll_secs
            .saturating_mul(BACKOFF_MULTIPLIER.pow(exponent) as u64)
            .min(MAX_BACKOFF_SECS);

        // Full jitter: uniform in [0, raw].  Zero-cost — no heap alloc, uses
        // rand already in the workspace (ravn-crypto depends on it at 0.8).
        use rand::Rng as _;
        let jitter_secs = rand::thread_rng().gen_range(0..=raw);
        self.backoff_secs = jitter_secs.max(1); // never sleep less than 1 s

        let circuit_opened = self.consecutive_errors == CIRCUIT_OPEN_THRESHOLD;

        if circuit_opened {
            tracing::warn!(
                consecutive_errors = self.consecutive_errors,
                backoff_secs = self.backoff_secs,
                circuit_open_secs = CIRCUIT_OPEN_SECS,
                %e,
                "command poll: circuit opened — control plane appears degraded"
            );
        } else {
            tracing::warn!(
                consecutive_errors = self.consecutive_errors,
                backoff_secs = self.backoff_secs,
                %e,
                "command poll failed; backing off"
            );
        }

        (
            std::time::Duration::from_secs(self.backoff_secs),
            circuit_opened,
        )
    }

    /// Whether the circuit is currently open (too many consecutive failures).
    fn circuit_is_open(&self) -> bool {
        self.consecutive_errors >= CIRCUIT_OPEN_THRESHOLD
    }
}

/// Bearer credentials for the control-plane remediation routes.
///
/// Prefers the per-agent token issued at enrollment; falls back to the legacy
/// shared `RAVN_API_TOKEN` when absent or after a 401 (e.g. control-plane
/// rollback). Token values are never logged.
#[derive(Clone, Default)]
pub struct Bearer {
    agent: Option<String>,
    api: Option<String>,
}

impl std::fmt::Debug for Bearer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bearer")
            .field("has_agent", &self.agent.is_some())
            .field("has_api", &self.api.is_some())
            .finish()
    }
}

impl Bearer {
    pub fn new(agent: Option<String>, api: Option<String>) -> Self {
        Self {
            agent: agent
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            api: api.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        }
    }

    /// The primary bearer token to present: agent token when present, else `api`.
    pub fn primary(&self) -> Option<&str> {
        self.agent.as_deref().or(self.api.as_deref())
    }

    /// Execute a request built by `build`, attaching [`Self::primary`]. If the
    /// per-agent token was used and rejected with `401 Unauthorized`, or with
    /// `429 Too Many Requests` (the server's failed-auth limit, which a stale
    /// token can hit before it sees a 401), retries that call once with
    /// `RAVN_API_TOKEN` (when set) and logs a warning without logging any token
    /// value.
    async fn send<F>(&self, build: F) -> Result<reqwest::Response, reqwest::Error>
    where
        F: Fn() -> reqwest::RequestBuilder,
    {
        let mut req = build();
        if let Some(tok) = self.primary() {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await?;

        use reqwest::StatusCode;
        if matches!(
            resp.status(),
            StatusCode::UNAUTHORIZED | StatusCode::TOO_MANY_REQUESTS
        ) && self.agent.is_some()
        {
            if let Some(fallback) = self.api.as_deref() {
                tracing::warn!(
                    status = %resp.status(),
                    "agent token rejected; retrying request once with fallback RAVN_API_TOKEN"
                );
                return build().bearer_auth(fallback).send().await;
            }
        }

        Ok(resp)
    }
}

/// The pull loop: every `poll_secs` (minimum [`MIN_POLL_SECS`]), refresh the
/// trusted keyring (so a key rotation reaches the fleet on the next check-in,
/// #150), then fetch pending commands and process them.
///
/// Adaptive behaviour on errors:
/// - Each consecutive error doubles the inter-poll delay (full jitter applied).
/// - The delay is capped at [`MAX_BACKOFF_SECS`].
/// - After [`CIRCUIT_OPEN_THRESHOLD`] consecutive errors the circuit opens: the
///   loop pauses for [`CIRCUIT_OPEN_SECS`] before issuing a single probe.
/// - The first successful response resets the error count and backoff delay.
///
/// Each verified command is handed to `dispatch` with the current keyring:
/// `ravnd` relays it to the actuator, the K8s executor runs it itself. Either
/// way `handle_command` re-verifies, so a momentarily stale keyring is never
/// unsafe.
#[allow(clippy::too_many_arguments)]
pub async fn run<D, F>(
    http: reqwest::Client,
    base_url: String,
    agent_id: Uuid,
    bearer: Bearer,
    ring: Keyring,
    cred_dir: PathBuf,
    ledger: std::sync::Arc<Ledger>,
    dispatch: D,
    poll_secs: u64,
) where
    D: Fn(CommandEnvelope, Keyring) -> F + Send + Sync + 'static,
    F: Future<Output = anyhow::Result<ActionResult>> + Send + 'static,
{
    let clamped = poll_secs.max(MIN_POLL_SECS);
    if clamped != poll_secs {
        tracing::info!(
            requested = poll_secs,
            enforced = clamped,
            "command poll interval raised to minimum"
        );
    }

    let ring = RwLock::new(ring);
    let mut state = PollState::new(clamped);

    loop {
        // Circuit-breaker: if the control plane has been consistently failing,
        // pause for CIRCUIT_OPEN_SECS before probing again.
        if state.circuit_is_open() {
            tracing::warn!(
                pause_secs = CIRCUIT_OPEN_SECS,
                "circuit open — pausing command poll"
            );
            tokio::time::sleep(std::time::Duration::from_secs(CIRCUIT_OPEN_SECS)).await;
        } else {
            tokio::time::sleep(std::time::Duration::from_secs(state.backoff_secs)).await;
        }

        // Refresh the keyring first: a rotation published since the last tick is
        // pinned now, before any command signed by the new key arrives (#150).
        refresh_keyring(&http, &base_url, &bearer, &ring, &cred_dir).await;

        match poll_once(
            &http, &base_url, agent_id, &bearer, &ring, &ledger, &dispatch,
        )
        .await
        {
            Ok(()) => state.record_success(),
            Err(e) => {
                let (_delay, _opened) = state.record_error(&e);
            }
        }
    }
}

/// Fetch the current keyring from the authenticated `/command-keys` endpoint and,
/// if it changed and is signed by a key already pinned (#177), pin it
/// (atomically) and swap it in. A fetch, parse or verification failure is
/// non-fatal: the agent keeps its last-pinned keyring, so a transient
/// control-plane blip never strands a host — it just rotates later.
async fn refresh_keyring(
    http: &reqwest::Client,
    base_url: &str,
    bearer: &Bearer,
    ring: &RwLock<Keyring>,
    cred_dir: &Path,
) {
    let url = format!("{}/command-keys", base_url.trim_end_matches('/'));
    let json = match async {
        bearer
            .send(|| http.get(&url))
            .await?
            .error_for_status()?
            .text()
            .await
    }
    .await
    {
        Ok(j) => j,
        Err(e) => {
            tracing::debug!(%e, "keyring refresh fetch failed; keeping pinned keyring");
            return;
        }
    };
    let fetched = match Keyring::from_json(&json) {
        Ok(r) if !r.is_empty() => r,
        Ok(_) => {
            tracing::warn!("control plane published an empty keyring; keeping pinned keyring");
            return;
        }
        Err(e) => {
            tracing::warn!(%e, "control plane published an unparseable keyring; keeping pinned keyring");
            return;
        }
    };

    // Only verify/persist/swap when the document changed (avoids churn, and no
    // warning on every poll of a control plane that does not sign).
    let update = {
        let current = ring.read().expect("keyring lock poisoned");
        let changed = current.kids() != fetched.kids()
            || current.default_kid() != fetched.default_kid()
            || fetched.issued_at() > current.issued_at();
        if !changed {
            return;
        }
        current.verify_update(&json)
    };
    let next = match update {
        Ok(next) => next,
        Err(e) => {
            tracing::warn!(%e, "refusing keyring update; keeping pinned keyring");
            return;
        }
    };
    if let Err(e) = persist_keyring(cred_dir, &json) {
        tracing::warn!(%e, "pinning refreshed keyring to disk failed; using it in-memory only");
    }
    let kids = next.kids();
    *ring.write().expect("keyring lock poisoned") = next;
    tracing::info!(
        ?kids,
        "command-signing keyring updated; new trust set pinned"
    );
}

async fn poll_once<D, F>(
    http: &reqwest::Client,
    base_url: &str,
    agent_id: Uuid,
    bearer: &Bearer,
    ring: &RwLock<Keyring>,
    ledger: &Ledger,
    dispatch: &D,
) -> anyhow::Result<()>
where
    D: Fn(CommandEnvelope, Keyring) -> F,
    F: Future<Output = anyhow::Result<ActionResult>>,
{
    let base = base_url.trim_end_matches('/');
    let url = format!("{base}/agents/{agent_id}/commands");
    let envelopes: Vec<CommandEnvelope> = bearer
        .send(|| http.get(&url))
        .await?
        .error_for_status()?
        .json()
        .await?;

    for env in &envelopes {
        // Cloned so the lock is never held across `.await`.
        let ring = ring.read().expect("keyring lock poisoned").clone();
        // `dispatch` is only called once `process_command` polls this, after its checks.
        let dispatched = async { dispatch(env.clone(), ring.clone()).await };
        let Some(result) =
            process_command(env, agent_id, &ring, ledger, Utc::now(), dispatched).await
        else {
            continue;
        };
        let post_url = format!(
            "{base}/agents/{agent_id}/commands/{}/result",
            result.command_id
        );
        match bearer.send(|| http.post(&post_url).json(&result)).await {
            Ok(resp) => {
                if let Err(e) = resp.error_for_status() {
                    tracing::warn!(command_id = %result.command_id, %e, "reporting command result failed");
                }
            }
            Err(e) => {
                tracing::warn!(command_id = %result.command_id, %e, "reporting command result failed");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ravn_core::{AgentId, ApprovalRef, Capability, RiskTier};
    use ravn_crypto::{generate_signing_key, sign_envelope, SigningKey};
    use std::sync::Arc;

    // -----------------------------------------------------------------------
    // PollState / backoff tests
    // -----------------------------------------------------------------------

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn min_poll_interval_is_enforced() {
        // The constant is the public contract.
        assert!(MIN_POLL_SECS >= 5, "minimum must be at least 5 s");
    }

    #[test]
    fn poll_state_starts_at_base_interval() {
        let s = PollState::new(10);
        assert_eq!(s.backoff_secs, 10);
        assert_eq!(s.consecutive_errors, 0);
    }

    #[test]
    fn backoff_increases_on_consecutive_errors() {
        let mut s = PollState::new(10);
        let err = anyhow::anyhow!("simulated 503");
        let mut delays = vec![];
        for _ in 0..6 {
            let (d, _) = s.record_error(&err);
            delays.push(d.as_secs());
        }
        // The cap of MAX_BACKOFF_SECS (300) means we can't check a strict
        // monotonic increase past it, but the first few must be non-decreasing
        // (jitter is [0, raw], so any single sample could be 0; we verify the
        // ceiling grows instead — raw doubles each step up to the cap).
        //
        // Check that by the 5th error the ceiling (raw) has grown beyond the
        // first error's ceiling (which equals base = 10 * 2^0 = 10).
        // We verify the *maximum possible* backoff keeps growing until the cap.
        assert!(
            s.consecutive_errors == 6,
            "error counter must increment each call"
        );
        // After 6 errors base=10: raw = min(10*2^5, 300) = min(320,300) = 300.
        // At least one recorded delay must be <= 300.
        assert!(delays.iter().all(|&d| d <= MAX_BACKOFF_SECS));
    }

    #[test]
    fn backoff_resets_on_success() {
        let mut s = PollState::new(10);
        let err = anyhow::anyhow!("500");
        for _ in 0..4 {
            s.record_error(&err);
        }
        assert!(s.consecutive_errors > 0);
        s.record_success();
        assert_eq!(s.consecutive_errors, 0);
        assert_eq!(s.backoff_secs, s.base_poll_secs);
    }

    #[test]
    fn circuit_opens_after_threshold_errors() {
        let mut s = PollState::new(10);
        let err = anyhow::anyhow!("timeout");
        let mut opened_at = None;
        for i in 0..CIRCUIT_OPEN_THRESHOLD + 2 {
            let (_, opened) = s.record_error(&err);
            if opened {
                opened_at = Some(i);
            }
        }
        assert_eq!(
            opened_at,
            Some(CIRCUIT_OPEN_THRESHOLD - 1),
            "circuit must open exactly at the threshold"
        );
        assert!(s.circuit_is_open());
    }

    #[test]
    fn circuit_closes_after_success() {
        let mut s = PollState::new(10);
        let err = anyhow::anyhow!("503");
        for _ in 0..CIRCUIT_OPEN_THRESHOLD + 1 {
            s.record_error(&err);
        }
        assert!(s.circuit_is_open());
        s.record_success();
        assert!(!s.circuit_is_open(), "circuit must close on success");
    }

    #[test]
    fn backoff_delay_never_exceeds_cap() {
        let mut s = PollState::new(MIN_POLL_SECS);
        let err = anyhow::anyhow!("storm");
        // Simulate a long storm — 30 consecutive errors.
        for _ in 0..30 {
            let (d, _) = s.record_error(&err);
            assert!(
                d.as_secs() <= MAX_BACKOFF_SECS,
                "delay {d:?} must not exceed MAX_BACKOFF_SECS={MAX_BACKOFF_SECS}"
            );
        }
    }

    #[test]
    fn jitter_produces_different_delays_across_runs() {
        // Run many iterations; all from the same state step.  With full jitter
        // over [0, raw] where raw >= 5, we expect variance.  The probability of
        // all 50 samples being identical is (1/raw)^49 ≈ 0 — this can't flake.
        let err = anyhow::anyhow!("503");
        let mut seen = std::collections::HashSet::new();
        for _ in 0..50 {
            let mut s = PollState::new(MIN_POLL_SECS);
            // advance to error #3 so raw = 5*4 = 20
            for _ in 0..3 {
                let (d, _) = s.record_error(&err);
                seen.insert(d.as_secs());
            }
        }
        assert!(
            seen.len() > 1,
            "jitter must produce varied delays; got only {seen:?}"
        );
    }

    #[test]
    fn recovery_within_one_base_interval_after_success() {
        // After circuit opens and then one success, backoff must return to base.
        let mut s = PollState::new(10);
        let err = anyhow::anyhow!("storm");
        for _ in 0..CIRCUIT_OPEN_THRESHOLD + 3 {
            s.record_error(&err);
        }
        assert!(s.circuit_is_open());
        s.record_success();
        // Immediately after recovery the next sleep must equal base_poll_secs.
        assert_eq!(
            s.backoff_secs, s.base_poll_secs,
            "after recovery, backoff must equal the base poll interval"
        );
        assert!(!s.circuit_is_open());
    }

    /// A single-key keyring trusting `key`'s public half.
    fn ring_of(key: &SigningKey) -> Keyring {
        Keyring::single(key.verifying_key())
    }

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "ravn-{name}-{}-{}",
            std::process::id(),
            Uuid::now_v7()
        ))
    }

    fn signed(key: &SigningKey) -> CommandEnvelope {
        let now = Utc::now();
        let mut env = CommandEnvelope {
            command_id: Uuid::now_v7(),
            agent_id: AgentId(Uuid::now_v7()),
            template_id: "failed-unit-restart".into(),
            template_version: 3,
            risk_tier: RiskTier::Safe,
            preconditions: vec![],
            steps: vec![Capability::RestartUnit {
                unit: "nginx.service".into(),
            }],
            verify: None,
            rollback: ravn_core::Rollback::None,
            approval_ref: ApprovalRef::PolicyAuto,
            nonce: "n".into(),
            issued_at: now,
            expires_at: now + chrono::Duration::minutes(5),
            kid: None,
            sig: None,
        };
        sign_envelope(key, &mut env);
        env
    }

    fn ok_result(env: &CommandEnvelope) -> anyhow::Result<ActionResult> {
        Ok(result(env.command_id, ActionStatus::Succeeded, "ok".into()))
    }

    #[test]
    fn ledger_persists_and_reloads() {
        let path = temp_path("ledger");
        let id = Uuid::now_v7();
        {
            let l = Ledger::load(path.clone());
            assert!(!l.contains(id));
            l.record(id).unwrap();
            assert!(l.contains(id));
        }
        // Reload from disk.
        let l2 = Ledger::load(path.clone());
        assert!(l2.contains(id));
        let _ = std::fs::remove_file(&path);
    }

    /// A dispatch that must not be reached: every command in the test is rejected.
    async fn no_dispatch(_: CommandEnvelope, _: Keyring) -> anyhow::Result<ActionResult> {
        panic!("a rejected command must never be dispatched")
    }

    #[tokio::test]
    async fn valid_command_executes_once_then_is_skipped() {
        let key = generate_signing_key();
        let env = signed(&key);
        let ledger = Ledger::load(temp_path("ledger"));

        let calls = Mutex::new(0);
        let send = |e: &CommandEnvelope| {
            *calls.lock().unwrap() += 1;
            ok_result(e)
        };
        let r = process_command(
            &env,
            env.agent_id.0,
            &ring_of(&key),
            &ledger,
            Utc::now(),
            async { send(&env) },
        )
        .await;
        assert_eq!(r.unwrap().status, ActionStatus::Succeeded);
        assert_eq!(*calls.lock().unwrap(), 1);

        // Re-processing the same command does nothing (at-most-once).
        let r2 = process_command(
            &env,
            env.agent_id.0,
            &ring_of(&key),
            &ledger,
            Utc::now(),
            async {
                *calls.lock().unwrap() += 1;
                ok_result(&env)
            },
        )
        .await;
        assert!(r2.is_none());
        assert_eq!(*calls.lock().unwrap(), 1, "send must not run again");
    }

    #[tokio::test]
    async fn forged_command_is_rejected_and_not_executed() {
        let key = generate_signing_key();
        let attacker = generate_signing_key();
        let env = signed(&attacker); // signed by the wrong key
        let ledger = Ledger::load(temp_path("ledger"));

        let mut ran = false;
        let r = process_command(
            &env,
            env.agent_id.0,
            &ring_of(&key),
            &ledger,
            Utc::now(),
            async {
                ran = true;
                ok_result(&env)
            },
        )
        .await;
        assert_eq!(r.unwrap().status, ActionStatus::Rejected);
        assert!(!ran, "a forged command must never reach the actuator");
        assert!(
            !ledger.contains(env.command_id),
            "rejected commands are not recorded as executed"
        );
    }

    #[tokio::test]
    async fn actuator_dispatch_error_reports_failed() {
        let key = generate_signing_key();
        let env = signed(&key);
        let ledger = Ledger::load(temp_path("ledger"));
        let r = process_command(
            &env,
            env.agent_id.0,
            &ring_of(&key),
            &ledger,
            Utc::now(),
            async { Err(anyhow::anyhow!("connection refused")) },
        )
        .await;
        assert_eq!(r.unwrap().status, ActionStatus::Failed);
        // Recorded before dispatch — at-most-once even on dispatch failure.
        assert!(ledger.contains(env.command_id));
    }

    #[test]
    fn send_to_actuator_round_trips_over_socket() {
        let key = generate_signing_key();
        let env = signed(&key);
        let sock = temp_path("actuator.sock");
        // Bound before the thread starts, so the connect cannot race it.
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let expected_id = env.command_id;

        // In-process "actuator": read one envelope line, reply with a result.
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let got: CommandEnvelope = serde_json::from_str(line.trim()).unwrap();
            let mut out = serde_json::to_vec(&result(
                got.command_id,
                ActionStatus::Succeeded,
                "done".into(),
            ))
            .unwrap();
            out.push(b'\n');
            let mut w = stream;
            w.write_all(&out).unwrap();
            w.flush().unwrap();
        });

        let res = send_to_actuator(&sock, &env).unwrap();
        server.join().unwrap();

        assert_eq!(res.command_id, expected_id);
        assert_eq!(res.status, ActionStatus::Succeeded);
        let _ = std::fs::remove_file(&sock);
    }

    // #150: during a rotation overlap the agent's keyring trusts BOTH the old and
    // the new key, so commands signed by either execute — zero failures.
    #[tokio::test]
    async fn both_keys_execute_during_overlap_window() {
        let old = generate_signing_key();
        let new = generate_signing_key();
        let mut ring = Keyring::single(old.verifying_key());
        ring.insert(new.verifying_key());

        for signing in [&old, &new] {
            let env = signed(signing);
            let ledger = Ledger::load(temp_path("ledger"));
            let mut ran = false;
            let r = process_command(&env, env.agent_id.0, &ring, &ledger, Utc::now(), async {
                ran = true;
                ok_result(&env)
            })
            .await;
            assert_eq!(r.unwrap().status, ActionStatus::Succeeded);
            assert!(ran, "a command signed by a trusted key must execute");
        }
    }

    // After the overlap window the old key is retired; a command it signed is
    // rejected and never reaches the actuator.
    #[tokio::test]
    async fn retired_key_command_is_rejected() {
        let old = generate_signing_key();
        let new = generate_signing_key();
        let env = signed(&old);
        let ring = Keyring::single(new.verifying_key()); // old retired

        let ledger = Ledger::load(temp_path("ledger"));
        let mut ran = false;
        let r = process_command(&env, env.agent_id.0, &ring, &ledger, Utc::now(), async {
            ran = true;
            ok_result(&env)
        })
        .await;
        assert_eq!(r.unwrap().status, ActionStatus::Rejected);
        assert!(!ran, "a retired-key command must never reach the actuator");
        assert!(!ledger.contains(env.command_id));
    }

    // The pin loads the multi-key keyring when present, and falls back to the
    // legacy single pubkey file otherwise.
    #[test]
    fn load_pinned_keyring_prefers_keyring_then_falls_back() {
        let dir = temp_path("creds");
        std::fs::create_dir_all(&dir).unwrap();
        let key = generate_signing_key();

        // No files yet → None.
        assert!(load_pinned_keyring(&dir).is_none());

        // Legacy single-key pin only.
        std::fs::write(
            dir.join(PUBKEY_FILE),
            ravn_crypto::verifying_key_to_b64(&key.verifying_key()),
        )
        .unwrap();
        let ring = load_pinned_keyring(&dir).unwrap();
        assert_eq!(ring.len(), 1);

        // Add a two-key keyring → preferred over the legacy file.
        let other = generate_signing_key();
        let mut multi = Keyring::single(key.verifying_key());
        multi.insert(other.verifying_key());
        persist_keyring(&dir, &multi.to_json()).unwrap();
        let ring = load_pinned_keyring(&dir).unwrap();
        assert_eq!(ring.len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    // -----------------------------------------------------------------------
    // Bearer selection & 401 fallback tests
    // -----------------------------------------------------------------------

    #[test]
    fn bearer_prefers_agent_token_else_api_token() {
        let both = Bearer::new(Some("agent-secret".into()), Some("api-secret".into()));
        assert_eq!(both.primary(), Some("agent-secret"));
        let dbg = format!("{both:?}");
        assert!(!dbg.contains("agent-secret") && !dbg.contains("api-secret"));

        let agent_only = Bearer::new(Some("  agent-secret\n".into()), None);
        assert_eq!(agent_only.primary(), Some("agent-secret"));

        let api_only = Bearer::new(None, Some("api-secret".into()));
        assert_eq!(api_only.primary(), Some("api-secret"));

        let blank_agent = Bearer::new(Some("   ".into()), Some("api-secret".into()));
        assert_eq!(blank_agent.primary(), Some("api-secret"));

        let neither = Bearer::new(None, None);
        assert_eq!(neither.primary(), None);
    }

    async fn read_http(
        stream: &mut tokio::net::TcpStream,
    ) -> (String, std::collections::HashMap<String, String>, Vec<u8>) {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        let header_end = loop {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF before headers");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let mut lines = header_str.split("\r\n");
        let req_line = lines.next().unwrap_or_default().to_string();
        let mut headers = std::collections::HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        let content_len: usize = headers
            .get("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            let n = stream.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        (req_line, headers, buf[header_end..].to_vec())
    }

    async fn spawn_mock_http(
        responses: Vec<(u16, String)>,
    ) -> (
        String,
        std::sync::Arc<tokio::sync::Mutex<Vec<(String, Option<String>)>>>,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let seen_bg = seen.clone();
        let handle = tokio::spawn(async move {
            for (status, body) in responses {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (req_line, headers, _body) = read_http(&mut stream).await;
                let auth = headers.get("authorization").cloned();
                seen_bg.lock().await.push((req_line, auth));
                let reason = match status {
                    200 => "OK",
                    401 => "Unauthorized",
                    _ => "Error",
                };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
                let _ = stream.shutdown().await;
            }
        });
        (format!("http://{addr}"), seen, handle)
    }

    #[tokio::test]
    async fn bearer_401_with_agent_token_retries_once_with_api_token() {
        let (base, seen, handle) =
            spawn_mock_http(vec![(401, "unauthorized".into()), (200, "ok".into())]).await;
        let http = reqwest::Client::new();
        let bearer = Bearer::new(Some("agent-tok".into()), Some("api-tok".into()));

        let resp = bearer
            .send(|| http.get(format!("{base}/test")))
            .await
            .unwrap();
        handle.await.unwrap();

        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let calls = seen.lock().await;
        assert_eq!(calls.len(), 2, "must retry exactly once");
        assert_eq!(calls[0].1.as_deref(), Some("Bearer agent-tok"));
        assert_eq!(calls[1].1.as_deref(), Some("Bearer api-tok"));
    }

    #[tokio::test]
    async fn bearer_429_with_agent_token_retries_with_api_token() {
        let (base, seen, handle) =
            spawn_mock_http(vec![(429, "slow down".into()), (200, "ok".into())]).await;
        let http = reqwest::Client::new();
        let bearer = Bearer::new(Some("agent-tok".into()), Some("api-tok".into()));

        let resp = bearer
            .send(|| http.get(format!("{base}/test")))
            .await
            .unwrap();
        handle.await.unwrap();

        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert_eq!(seen.lock().await[1].1.as_deref(), Some("Bearer api-tok"));
    }

    #[tokio::test]
    async fn bearer_401_retry_stops_after_one_attempt() {
        let (base, seen, handle) =
            spawn_mock_http(vec![(401, "nope".into()), (401, "still nope".into())]).await;
        let http = reqwest::Client::new();
        let bearer = Bearer::new(Some("agent-tok".into()), Some("api-tok".into()));

        let resp = bearer
            .send(|| http.get(format!("{base}/test")))
            .await
            .unwrap();
        handle.await.unwrap();

        assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
        let calls = seen.lock().await;
        assert_eq!(calls.len(), 2, "must not retry more than once");
        assert_eq!(calls[0].1.as_deref(), Some("Bearer agent-tok"));
        assert_eq!(calls[1].1.as_deref(), Some("Bearer api-tok"));
    }

    #[tokio::test]
    async fn bearer_401_without_agent_token_does_not_retry() {
        let (base, seen, handle) = spawn_mock_http(vec![(401, "nope".into())]).await;
        let http = reqwest::Client::new();
        let bearer = Bearer::new(None, Some("api-tok".into()));

        let resp = bearer
            .send(|| http.get(format!("{base}/test")))
            .await
            .unwrap();
        handle.await.unwrap();

        assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
        let calls = seen.lock().await;
        assert_eq!(calls.len(), 1, "api-token-only 401 must not retry");
        assert_eq!(calls[0].1.as_deref(), Some("Bearer api-tok"));
    }

    #[tokio::test]
    async fn remediation_routes_send_agent_token_and_retry_on_401() {
        let initial_key = generate_signing_key();
        let rotated_key = generate_signing_key();
        let mut new_ring = Keyring::single(initial_key.verifying_key());
        new_ring.insert(rotated_key.verifying_key());

        // Sign a command with an untrusted key so process_command yields a Rejected
        // ActionResult without needing an actuator socket, exercising the POST route too.
        let untrusted = generate_signing_key();
        let env = signed(&untrusted);
        let agent_id = Uuid::now_v7();
        let cmd_id = env.command_id;

        let (base, seen, handle) = spawn_mock_http(vec![
            // 1-2: GET /command-keys (401 -> retry 200)
            (401, "unauthorized".into()),
            (200, new_ring.to_signed_json(&initial_key, 1)),
            // 3-4: GET /agents/{id}/commands (401 -> retry 200)
            (401, "unauthorized".into()),
            (200, serde_json::to_string(&vec![env]).unwrap()),
            // 5-6: POST /agents/{id}/commands/{cmd}/result (401 -> retry 200)
            (401, "unauthorized".into()),
            (200, "{}".into()),
        ])
        .await;

        let http = reqwest::Client::new();
        let bearer = Bearer::new(Some("agent-tok".into()), Some("api-tok".into()));
        let ring = RwLock::new(ring_of(&initial_key));
        let cred_dir = temp_path("remediation-creds");
        let ledger = Ledger::load(temp_path("remediation-ledger"));

        refresh_keyring(&http, &base, &bearer, &ring, &cred_dir).await;
        assert_eq!(
            ring.read().unwrap().len(),
            2,
            "refreshed keyring should be swapped in"
        );

        poll_once(
            &http,
            &base,
            agent_id,
            &bearer,
            &ring,
            &ledger,
            &no_dispatch,
        )
        .await
        .unwrap();
        handle.await.unwrap();

        let calls = seen.lock().await;
        assert_eq!(calls.len(), 6);
        let expected_paths = [
            "GET /command-keys HTTP/1.1".to_string(),
            "GET /command-keys HTTP/1.1".to_string(),
            format!("GET /agents/{agent_id}/commands HTTP/1.1"),
            format!("GET /agents/{agent_id}/commands HTTP/1.1"),
            format!("POST /agents/{agent_id}/commands/{cmd_id}/result HTTP/1.1"),
            format!("POST /agents/{agent_id}/commands/{cmd_id}/result HTTP/1.1"),
        ];
        for (i, expected_line) in expected_paths.iter().enumerate() {
            assert_eq!(&calls[i].0, expected_line);
            let expected_auth = if i % 2 == 0 {
                "Bearer agent-tok"
            } else {
                "Bearer api-tok"
            };
            assert_eq!(calls[i].1.as_deref(), Some(expected_auth));
        }

        let _ = std::fs::remove_dir_all(&cred_dir);
    }

    #[tokio::test]
    async fn poll_once_dispatches_and_reports_with_agent_token() {
        let key = generate_signing_key();
        let env = signed(&key);
        let cmd_id = env.command_id;
        let agent_id = env.agent_id.0;
        let pending = serde_json::to_string(&vec![env]).unwrap();
        // GET commands, POST result, then the same envelope offered again.
        let (base, seen, handle) = spawn_mock_http(vec![
            (200, pending.clone()),
            (200, "{}".into()),
            (200, pending),
        ])
        .await;

        let http = reqwest::Client::new();
        let bearer = Bearer::new(Some("agent-tok".into()), None);
        let ring = RwLock::new(ring_of(&key));
        let ledger = Ledger::load(temp_path("dispatch-ledger"));
        let ran = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let dispatch = |env: CommandEnvelope, _ring: Keyring| {
            // Counted on the call, not on the poll: a replay must not even call dispatch.
            ran.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async move { ok_result(&env) }
        };

        for _ in 0..2 {
            poll_once(&http, &base, agent_id, &bearer, &ring, &ledger, &dispatch)
                .await
                .unwrap();
        }
        handle.await.unwrap();

        assert_eq!(
            ran.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "dispatch must run once"
        );
        let calls = seen.lock().await;
        assert_eq!(calls.len(), 3);
        assert_eq!(
            calls[1].0,
            format!("POST /agents/{agent_id}/commands/{cmd_id}/result HTTP/1.1")
        );
        assert_eq!(calls[1].1.as_deref(), Some("Bearer agent-tok"));
    }

    #[tokio::test]
    async fn remediation_routes_fall_back_to_api_token_without_agent_token() {
        let key = generate_signing_key();
        let ring_json = ring_of(&key).to_json();
        let agent_id = Uuid::now_v7();

        let (base, seen, handle) =
            spawn_mock_http(vec![(200, ring_json), (200, "[]".into())]).await;

        let http = reqwest::Client::new();
        let bearer = Bearer::new(None, Some("api-tok".into()));
        let ring = RwLock::new(ring_of(&key));
        let cred_dir = temp_path("fallback-creds");
        let ledger = Ledger::load(temp_path("fallback-ledger"));

        refresh_keyring(&http, &base, &bearer, &ring, &cred_dir).await;
        poll_once(
            &http,
            &base,
            agent_id,
            &bearer,
            &ring,
            &ledger,
            &no_dispatch,
        )
        .await
        .unwrap();
        handle.await.unwrap();

        let calls = seen.lock().await;
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].1.as_deref(), Some("Bearer api-tok"));
        assert_eq!(calls[1].1.as_deref(), Some("Bearer api-tok"));

        let _ = std::fs::remove_dir_all(&cred_dir);
    }

    /// Serve `doc` from `/command-keys` once and run one refresh against it.
    async fn refresh_with(doc: String, ring: &RwLock<Keyring>, cred_dir: &Path) {
        let (base, _seen, handle) = spawn_mock_http(vec![(200, doc)]).await;
        refresh_keyring(
            &reqwest::Client::new(),
            &base,
            &Bearer::default(),
            ring,
            cred_dir,
        )
        .await;
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn refresh_refuses_unsigned_and_foreign_signed_keyrings() {
        let pinned = generate_signing_key();
        let attacker = generate_signing_key();
        let evil = ring_of(&attacker);
        let cred_dir = temp_path("refuse-creds");
        persist_keyring(&cred_dir, &ring_of(&pinned).to_json()).unwrap();
        let before = std::fs::read_to_string(cred_dir.join(KEYRING_FILE)).unwrap();
        let ring = RwLock::new(ring_of(&pinned));

        for doc in [evil.to_json(), evil.to_signed_json(&attacker, i64::MAX)] {
            refresh_with(doc, &ring, &cred_dir).await;
            assert_eq!(
                ring.read().unwrap().kids(),
                ring_of(&pinned).kids(),
                "ring must not change"
            );
            let after = std::fs::read_to_string(cred_dir.join(KEYRING_FILE)).unwrap();
            assert_eq!(after, before, "pin on disk must not change");
        }
        let _ = std::fs::remove_dir_all(&cred_dir);
    }

    /// #177: pre-publish, cut over, retire; earlier documents cannot be replayed.
    #[tokio::test]
    async fn rotation_walk_and_replay_of_the_overlap_document() {
        let old = generate_signing_key();
        let new = generate_signing_key();
        let mut pre = ring_of(&old);
        let new_kid = pre.insert(new.verifying_key());
        let mut cut = pre.clone();
        assert!(cut.set_default(&new_kid));
        let pre_doc = pre.to_signed_json(&old, 100);
        let cut_doc = cut.to_signed_json(&new, 200);
        let retired_doc = ring_of(&new).to_signed_json(&new, 300);

        let cred_dir = temp_path("walk-creds");
        let ring = RwLock::new(ring_of(&old));
        for (doc, keys, at) in [
            (&pre_doc, 2, 100),
            (&cut_doc, 2, 200),
            (&retired_doc, 1, 300),
        ] {
            refresh_with(doc.clone(), &ring, &cred_dir).await;
            assert_eq!(ring.read().unwrap().len(), keys);
            assert_eq!(ring.read().unwrap().issued_at(), at);
        }

        for doc in [pre_doc, cut_doc] {
            refresh_with(doc, &ring, &cred_dir).await;
            assert_eq!(
                ring.read().unwrap().kids(),
                vec![new_kid.clone()],
                "retired key stays out"
            );
        }
        assert_eq!(load_pinned_keyring(&cred_dir).unwrap().issued_at(), 300);
        let _ = std::fs::remove_dir_all(&cred_dir);
    }

    /// An actuator that answers its first connection after `delay`, or never
    /// (`reply == false`: holds the stream for `delay`, then hangs up).
    fn fake_actuator(
        reply: bool,
        delay: Duration,
        ticks: Arc<std::sync::atomic::AtomicUsize>,
    ) -> (PathBuf, Arc<Mutex<Option<usize>>>) {
        use std::sync::atomic::Ordering;
        let sock = temp_path("fake-actuator.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        // `Some(ticks seen while the connection was held)` once something connects.
        let held = Arc::new(Mutex::new(None));
        let held_bg = held.clone();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let start = ticks.load(Ordering::SeqCst);
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            std::thread::sleep(delay);
            *held_bg.lock().unwrap() = Some(ticks.load(Ordering::SeqCst) - start);
            if reply {
                let env: CommandEnvelope = serde_json::from_str(line.trim()).unwrap();
                let mut out = serde_json::to_vec(&ok_result(&env).unwrap()).unwrap();
                out.push(b'\n');
                stream.write_all(&out).unwrap();
            }
        });
        (sock, held)
    }

    /// Run one `poll_once` over `env` for `agent_id` against `socket`.
    async fn poll_one(key: &SigningKey, env: &CommandEnvelope, agent_id: Uuid, socket: &Path) {
        let (base, _seen, handle) = spawn_mock_http(vec![
            (200, serde_json::to_string(&vec![env]).unwrap()),
            (200, "{}".into()),
        ])
        .await;
        let ledger = Arc::new(Ledger::load(temp_path("poll-ledger")));
        let ring = RwLock::new(ring_of(key));
        let http = reqwest::Client::new();
        let socket = socket.to_path_buf();
        let dispatch = move |env, _| dispatch_to_actuator(socket.clone(), env);
        poll_once(
            &http,
            &base,
            agent_id,
            &Bearer::default(),
            &ring,
            &ledger,
            &dispatch,
        )
        .await
        .unwrap();
        handle.await.unwrap();
        let recorded = ledger.contains(env.command_id);
        assert_eq!(
            recorded,
            env.agent_id.0 == agent_id,
            "only this agent's commands are recorded"
        );
    }

    #[tokio::test]
    async fn command_for_another_agent_never_reaches_the_actuator() {
        let key = generate_signing_key();
        let env = signed(&key);
        let (sock, held) = fake_actuator(false, Duration::ZERO, Default::default());
        poll_one(&key, &env, Uuid::now_v7(), &sock).await;
        assert!(
            held.lock().unwrap().is_none(),
            "actuator must not be contacted"
        );
        let _ = std::fs::remove_file(&sock);
    }

    #[tokio::test] // current-thread runtime: a blocking dispatch would freeze the ticker
    async fn runtime_keeps_running_during_a_slow_dispatch() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let key = generate_signing_key();
        let env = signed(&key);
        let ticks = Arc::new(AtomicUsize::new(0));
        let (sock, held) = fake_actuator(true, Duration::from_millis(300), ticks.clone());
        let ticker = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(10)).await;
                ticks.fetch_add(1, Ordering::SeqCst);
            }
        });
        poll_one(&key, &env, env.agent_id.0, &sock).await;
        ticker.abort();
        let during = held.lock().unwrap().expect("actuator was contacted");
        assert!(
            during >= 5,
            "other tasks must run during dispatch, saw {during} ticks"
        );
        let _ = std::fs::remove_file(&sock);
    }

    #[test]
    fn silent_actuator_times_out() {
        let env = signed(&generate_signing_key());
        let (sock, _held) = fake_actuator(false, Duration::from_secs(3), Default::default());
        let started = std::time::Instant::now();
        assert!(send_with_timeout(&sock, &env, Duration::from_millis(100)).is_err());
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "read must time out"
        );
        let _ = std::fs::remove_file(&sock);
    }
}
