//! Remediation command signing and the per-agent command channel (#114).
//!
//! The control plane holds an Ed25519 signing key. The orchestrator (#115)
//! resolves a [`CommandEnvelope`], signs it with [`CommandSigner`], and queues
//! it; the agent pulls it from [`CommandQueue`] over its outbound connection,
//! verifies the signature against the pinned public key (delivered at enrollment),
//! executes via the actuator, and POSTs an [`ActionResult`] back.
//!
//! The queue is a Postgres table (#169): a command is delivered until the agent
//! reports a result or it expires.

use anyhow::Context;
use ravn_core::CommandEnvelope;
use ravn_crypto::{
    generate_signing_key, key_id, signing_key_from_b64, signing_key_to_b64, verifying_key_from_b64,
    verifying_key_to_b64, Keyring, SigningKey,
};
use sqlx::PgPool;
use uuid::Uuid;

/// Holds the control plane's *active* Ed25519 signing key plus the set of
/// previous keys still trusted during a rotation overlap window (#150).
///
/// The active key signs new commands and is the keyring's default; previous keys
/// only verify (commands they signed while in flight) and are dropped once the
/// overlap window passes. Agents fetch the whole keyring on check-in and pin it,
/// so a key rotates with zero verification failures and no re-enrollment.
pub struct CommandSigner {
    key: SigningKey,
    pubkey_b64: String,
    /// The trusted keyring advertised to agents: the active key (default) plus
    /// any previous keys still inside their overlap window. JSON, precomputed.
    keyring_json: String,
    /// Key ids in that keyring.
    kids: Vec<String>,
}

impl CommandSigner {
    /// Load the signing key from `path` (base64), generating and persisting one
    /// (mode `0600`) if the file is absent. With `path = None`, generate an
    /// ephemeral key that does not survive a restart (logged as a warning) —
    /// acceptable for dev, never for a real fleet.
    #[allow(dead_code)] // kept as the no-rotation convenience; exercised by tests
    pub fn load_or_generate(path: Option<&str>) -> anyhow::Result<Self> {
        Self::load_or_generate_with_previous(path, None)
    }

    /// As [`Self::load_or_generate`], plus `previous_keys_dir`: a directory of
    /// retiring **public** keys (each file one base64 Ed25519 pubkey) that the
    /// control plane should keep trusting during a rotation overlap window (#150).
    ///
    /// Rotation is then operational, no code change: generate a new signing key,
    /// point `RAVN_COMMAND_KEY` at it, drop the *old* pubkey into this directory,
    /// restart. Agents pick up the new active key and keep trusting the old one
    /// until you remove its file after the window.
    pub fn load_or_generate_with_previous(
        path: Option<&str>,
        previous_keys_dir: Option<&str>,
    ) -> anyhow::Result<Self> {
        let key = match path {
            Some(p) if std::path::Path::new(p).exists() => {
                let b64 = std::fs::read_to_string(p)
                    .with_context(|| format!("reading command signing key at {p}"))?;
                signing_key_from_b64(&b64)
                    .map_err(|e| anyhow::anyhow!("invalid command signing key at {p}: {e}"))?
            }
            Some(p) => {
                let key = generate_signing_key();
                persist_key(p, &key)
                    .with_context(|| format!("persisting command signing key to {p}"))?;
                tracing::info!(path = %p, "generated new command signing key");
                key
            }
            None => {
                tracing::warn!(
                    "no RAVN_COMMAND_KEY set — using an ephemeral command signing key that will \
                     not survive a restart; agents must re-enroll to re-pin. Set RAVN_COMMAND_KEY \
                     for a real deployment."
                );
                generate_signing_key()
            }
        };
        let pubkey_b64 = verifying_key_to_b64(&key.verifying_key());

        // The active key is the keyring default (verifies legacy no-kid
        // envelopes and is advertised as the active signing key).
        let active = key.verifying_key();
        let mut ring = Keyring::single(active);
        let active_kid = key_id(&active);

        if let Some(dir) = previous_keys_dir {
            for (file, b64) in read_previous_pubkeys(dir)? {
                match verifying_key_from_b64(&b64) {
                    Ok(prev) => {
                        let kid = ring.insert(prev);
                        if kid != active_kid {
                            tracing::info!(%kid, "trusting previous command key during rotation overlap");
                        }
                    }
                    Err(e) => {
                        anyhow::bail!("invalid previous command key in {file}: {e}");
                    }
                }
            }
        }
        ring.set_default(&active_kid);
        let keyring_json = ring.to_signed_json(&key, chrono::Utc::now().timestamp());
        let kids = ring.kids();

        Ok(Self {
            key,
            pubkey_b64,
            keyring_json,
            kids,
        })
    }

    /// Sign an envelope in place. Called by the orchestrator (#115) when a
    /// remediation is approved/auto-approved. Stamps the active key's `kid`.
    #[allow(dead_code)] // wired in by the orchestrator (#115)
    pub fn sign(&self, env: &mut CommandEnvelope) {
        ravn_crypto::sign_envelope(&self.key, env);
    }

    /// The base64 *active* public key advertised to agents at enrollment.
    /// (Backward-compat: pre-#150 agents pin just this one key.)
    pub fn pubkey_b64(&self) -> &str {
        &self.pubkey_b64
    }

    /// The full trusted keyring as a JSON document (#150): the active key plus
    /// any previous keys inside their overlap window. Agents fetch this on
    /// check-in and pin it, so a rotation needs no re-enrollment.
    pub fn keyring_json(&self) -> &str {
        &self.keyring_json
    }

    /// Ids of every key agents are told to trust.
    pub fn kids(&self) -> &[String] {
        &self.kids
    }
}

/// Read every regular file in `dir` as a base64 public key, returning
/// `(filename, contents)` pairs. A missing directory is not an error (no
/// previous keys configured); other IO errors propagate.
fn read_previous_pubkeys(dir: &str) -> anyhow::Result<Vec<(String, String)>> {
    let path = std::path::Path::new(dir);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in std::fs::read_dir(path).with_context(|| format!("reading keys dir {dir}"))? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        // Follows symlinks: Kubernetes Secret and ConfigMap mounts are symlinks (#244).
        let meta =
            std::fs::metadata(entry.path()).with_context(|| format!("reading key file {name}"))?;
        if meta.is_file() {
            let contents = std::fs::read_to_string(entry.path())
                .with_context(|| format!("reading key file {name}"))?;
            out.push((name, contents));
        }
    }
    Ok(out)
}

/// The public keys trusted to sign templates and the policy file
/// (`RAVN_TEMPLATE_KEYS_DIR`, #244). Fails closed: a missing or empty directory,
/// or a file that is not a key, is an error naming it.
pub(crate) fn load_trusted_keys(dir: &str) -> anyhow::Result<Keyring> {
    if !std::path::Path::new(dir).exists() {
        anyhow::bail!("trusted template keys directory {dir} not found");
    }
    let mut ring = Keyring::new();
    for (file, b64) in read_previous_pubkeys(dir)? {
        let key = verifying_key_from_b64(&b64)
            .map_err(|e| anyhow::anyhow!("invalid template key in {file}: {e}"))?;
        ring.insert(key);
    }
    if ring.is_empty() {
        anyhow::bail!("no keys in {dir}");
    }
    Ok(ring)
}

/// The template keyring from `RAVN_TEMPLATE_KEYS_DIR`, `None` when unset (#244).
/// Refuses a ring that trusts a command-signing key: templates need an offline key.
pub(crate) fn template_keyring(
    dir: Option<&str>,
    command_kids: &[String],
) -> anyhow::Result<Option<Keyring>> {
    let Some(dir) = dir else { return Ok(None) };
    let ring = load_trusted_keys(dir).context("loading RAVN_TEMPLATE_KEYS_DIR")?;
    anyhow::ensure!(
        !ring.kids().iter().any(|k| command_kids.contains(k)),
        "RAVN_TEMPLATE_KEYS_DIR trusts a command-signing key; sign templates with a separate offline key"
    );
    Ok(Some(ring))
}

/// Check `bytes` (read once from `path`) against `<path>.sig` when `keys` is
/// set, then return them as text (#244). The caller parses these same bytes.
pub(crate) fn verified_text(
    path: &std::path::Path,
    bytes: Vec<u8>,
    domain: &[u8],
    keys: Option<&Keyring>,
) -> anyhow::Result<String> {
    if let Some(ring) = keys {
        let sig_path = format!("{}.sig", path.display());
        let sig = match std::fs::read_to_string(&sig_path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                anyhow::bail!("{}: no signature file {sig_path}", path.display())
            }
            Err(e) => return Err(anyhow::Error::new(e).context(format!("reading {sig_path}"))),
        };
        ravn_crypto::verify_detached(ring, domain, &bytes, &sig).map_err(|_| {
            anyhow::anyhow!(
                "{}: signature does not verify against any trusted template key",
                path.display()
            )
        })?;
    }
    String::from_utf8(bytes).with_context(|| format!("{} is not UTF-8", path.display()))
}

/// Write a signing key as base64 with owner-only (`0600`) permissions.
fn persist_key(path: &str, key: &SigningKey) -> anyhow::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(parent) = std::path::Path::new(path).parent() {
        std::fs::create_dir_all(parent).ok();
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(signing_key_to_b64(key).as_bytes())?;
    Ok(())
}

/// The per-agent command channel: signed commands queued in Postgres (#169), so
/// an approved command survives a restart and is visible to every replica.
pub struct CommandQueue {
    pool: PgPool,
}

impl CommandQueue {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Outstanding commands for an agent — the pull endpoint. Not destructive.
    pub async fn pending_for(&self, agent_id: Uuid) -> anyhow::Result<Vec<CommandEnvelope>> {
        crate::db::pending_commands_for(&self.pool, agent_id).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ravn_core::{AgentId, ApprovalRef, Capability, RiskTier};
    use ravn_crypto::{verify_envelope, verifying_key_from_b64};

    #[test]
    fn trusted_keys_dir_fails_closed() {
        let err = |d: &std::path::Path| {
            format!("{:#}", load_trusted_keys(&d.to_string_lossy()).unwrap_err())
        };
        let tmp = tempfile::tempdir().unwrap();
        assert!(err(&tmp.path().join("nope")).contains("not found"));
        assert!(err(tmp.path()).contains("no keys"));
        let bad = tempfile::tempdir().unwrap();
        std::fs::write(bad.path().join("bad.pub"), "nope").unwrap();
        assert!(err(bad.path()).contains("bad.pub"));
        let pubkey = || verifying_key_to_b64(&generate_signing_key().verifying_key());
        std::fs::write(tmp.path().join("a.pub"), pubkey()).unwrap();
        let other = tempfile::tempdir().unwrap();
        std::fs::write(other.path().join("b.pub"), pubkey()).unwrap();
        std::os::unix::fs::symlink(other.path().join("b.pub"), tmp.path().join("b.pub")).unwrap();
        let ring = load_trusted_keys(&tmp.path().to_string_lossy()).unwrap();
        assert_eq!(ring.len(), 2);
    }

    #[test]
    fn template_keyring_refuses_a_command_key() {
        let key = generate_signing_key().verifying_key();
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("a.pub"), verifying_key_to_b64(&key)).unwrap();
        let dir = tmp.path().to_string_lossy();
        assert!(template_keyring(None, &[key_id(&key)]).unwrap().is_none());
        let err = template_keyring(Some(&dir), &[key_id(&key)]).unwrap_err();
        assert!(format!("{err:#}").contains("command-signing key"));
        let ring = template_keyring(Some(&dir), &["other".into()])
            .unwrap()
            .unwrap();
        assert_eq!(ring.kids(), vec![key_id(&key)]);
    }

    fn envelope(agent: Uuid) -> CommandEnvelope {
        let now = chrono::Utc::now();
        CommandEnvelope {
            command_id: Uuid::now_v7(),
            agent_id: AgentId(agent),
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
        }
    }

    #[test]
    fn ephemeral_signer_signs_verifiably() {
        let signer = CommandSigner::load_or_generate(None).unwrap();
        let mut env = envelope(Uuid::now_v7());
        signer.sign(&mut env);
        let pubkey = verifying_key_from_b64(signer.pubkey_b64()).unwrap();
        verify_envelope(&pubkey, &env, chrono::Utc::now()).unwrap();
    }

    #[test]
    fn signer_persists_and_reloads_the_same_key() {
        let dir = std::env::temp_dir().join(format!("ravn-cmdkey-{}", std::process::id()));
        let path = dir.join("command.key");
        let path_str = path.to_str().unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        let first = CommandSigner::load_or_generate(Some(path_str)).unwrap();
        let pubkey_b64 = first.pubkey_b64().to_string();
        // Reload from the persisted file — same public key.
        let second = CommandSigner::load_or_generate(Some(path_str)).unwrap();
        assert_eq!(second.pubkey_b64(), pubkey_b64);

        // A command signed by the reloaded key verifies against the original pubkey.
        let mut env = envelope(Uuid::now_v7());
        second.sign(&mut env);
        let pubkey = verifying_key_from_b64(&pubkey_b64).unwrap();
        verify_envelope(&pubkey, &env, chrono::Utc::now()).unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn keyring_advertises_active_plus_previous_keys() {
        use ravn_crypto::{key_id, signing_key_to_b64, verifying_key_to_b64, Keyring};

        let dir = std::env::temp_dir().join(format!("ravn-prevkeys-{}", Uuid::now_v7()));
        // Keep the active signing key and the previous-keys directory separate:
        // every file in the previous-keys dir is treated as a trusted pubkey.
        let prev_dir = dir.join("previous");
        std::fs::create_dir_all(&prev_dir).unwrap();

        // An "old" key to retire, written into the previous-keys dir as a pubkey.
        let old = generate_signing_key();
        std::fs::write(
            prev_dir.join("old.b64"),
            verifying_key_to_b64(&old.verifying_key()),
        )
        .unwrap();

        // A fresh active signing key persisted at its own path (outside prev_dir).
        let active = generate_signing_key();
        let keypath = dir.join("active.key");
        std::fs::write(&keypath, signing_key_to_b64(&active)).unwrap();

        let signer = CommandSigner::load_or_generate_with_previous(
            Some(keypath.to_str().unwrap()),
            Some(prev_dir.to_str().unwrap()),
        )
        .unwrap();

        let ring = Keyring::from_json(signer.keyring_json()).unwrap();
        assert_eq!(ring.len(), 2, "ring holds active + previous");
        assert_eq!(
            ring.default_kid(),
            Some(key_id(&active.verifying_key()).as_str())
        );
        assert!(
            ring.get(&key_id(&old.verifying_key())).is_some(),
            "old key still trusted"
        );

        // A command signed by the active key carries the active kid and verifies
        // against the advertised ring.
        let mut env = envelope(Uuid::now_v7());
        signer.sign(&mut env);
        assert_eq!(
            env.kid.as_deref(),
            Some(key_id(&active.verifying_key()).as_str())
        );
        ravn_crypto::verify_envelope_with(&ring, &env, chrono::Utc::now()).unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #177: an agent pinning only the signing key accepts the published keyring,
    /// which carries the pre-published next key.
    #[test]
    fn published_keyring_is_a_signed_update_for_a_pinned_agent() {
        use ravn_crypto::{key_id, signing_key_to_b64, verifying_key_to_b64, Keyring};

        let dir = std::env::temp_dir().join(format!("ravn-prepublish-{}", Uuid::now_v7()));
        let prev_dir = dir.join("previous");
        std::fs::create_dir_all(&prev_dir).unwrap();
        let current = generate_signing_key();
        let next = generate_signing_key();
        std::fs::write(
            prev_dir.join("next.b64"),
            verifying_key_to_b64(&next.verifying_key()),
        )
        .unwrap();
        let keypath = dir.join("active.key");
        std::fs::write(&keypath, signing_key_to_b64(&current)).unwrap();

        let signer = CommandSigner::load_or_generate_with_previous(
            Some(keypath.to_str().unwrap()),
            Some(prev_dir.to_str().unwrap()),
        )
        .unwrap();

        let pinned = Keyring::single(current.verifying_key());
        let updated = pinned.verify_update(signer.keyring_json()).unwrap();
        assert!(
            updated.get(&key_id(&next.verifying_key())).is_some(),
            "next key is pinned"
        );
        assert!(updated.issued_at() > 0);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
