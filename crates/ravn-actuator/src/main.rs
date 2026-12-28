//! `ravn-actuator` entrypoint (#113).
//!
//! Configuration is environment-driven (set by the systemd unit, #120):
//! - `RAVN_ACTUATOR_SOCKET` — socket path (default `/run/ravn/actuator.sock`)
//! - `RAVN_COMMAND_KEYRING` — path to a root-managed command-signing keyring
//!   JSON (#150, #177), owned by uid 0 and not group/world writable (not
//!   `ravnd`'s writable credential dir). When set, the actuator trusts the
//!   whole keyring and reloads it on each command, so it honours rotation
//!   overlaps.
//! - `RAVN_COMMAND_PUBKEY`  — base64 Ed25519 public key the control plane signs
//!   with. Used as the initial/fallback trust when `RAVN_COMMAND_KEYRING` is
//!   unset or not yet written. At least one of the two must be provided.
//! - `RAVN_ALLOWED_UID`     — the only uid permitted to connect (ravnd's uid)
//! - `RAVN_AGENT_ID`        — required: this host's agent UUID, the same value
//!   `ravnd` has; commands for any other agent are rejected (#180)
//! - `RAVN_CLEANUP_ROOTS`    — colon-separated, root-managed selection of compiled
//!   cleanup directories, read once at startup. Unset or empty disables cleanup.
//! - `STATE_DIRECTORY`      — set by systemd; holds the replay ledger (default
//!   `/var/lib/ravn-actuator`)

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use anyhow::Context;
use ravn_actuator::{read_trusted_keyring, serve, ReplayLedger, SystemctlExecutor};
use ravn_crypto::{verifying_key_from_b64, Keyring};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let executor = SystemctlExecutor::from_cleanup_roots(std::env::var_os("RAVN_CLEANUP_ROOTS"))?;
    let socket =
        std::env::var("RAVN_ACTUATOR_SOCKET").unwrap_or_else(|_| "/run/ravn/actuator.sock".into());
    let allowed_uid = parse_allowed_uid(std::env::var_os("RAVN_ALLOWED_UID"))?;

    // Prefer the pinned keyring file (rotation-aware, #150); fall back to the
    // single advertised pubkey for backward compatibility.
    let keyring_path: Option<PathBuf> = std::env::var("RAVN_COMMAND_KEYRING")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let pubkey_b64 = std::env::var("RAVN_COMMAND_PUBKEY").ok();
    let initial = load_initial_keyring(keyring_path.as_deref(), pubkey_b64.as_deref())?;

    let agent_id = std::env::var("RAVN_AGENT_ID")
        .context("set RAVN_AGENT_ID to this host's agent UUID (the same as ravnd's)")?
        .parse()
        .context("invalid RAVN_AGENT_ID: not a UUID")?;
    let state_dir = std::env::var_os("STATE_DIRECTORY")
        .map_or_else(|| PathBuf::from("/var/lib/ravn-actuator"), PathBuf::from);
    let ledger = ReplayLedger::open(&state_dir)
        .with_context(|| format!("opening the replay ledger in {}", state_dir.display()))?;

    serve(
        Path::new(&socket),
        initial,
        keyring_path.as_deref(),
        executor,
        allowed_uid,
        agent_id,
        ledger,
    )
    .await
}

fn load_initial_keyring(
    keyring_path: Option<&Path>,
    pubkey_b64: Option<&str>,
) -> anyhow::Result<Keyring> {
    if let Some(path) = keyring_path {
        match read_trusted_keyring(path) {
            Ok(json) => {
                return Keyring::from_json(&json)
                    .map_err(|e| anyhow::anyhow!("invalid RAVN_COMMAND_KEYRING: {e}"));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("refusing RAVN_COMMAND_KEYRING {}", path.display()));
            }
        }
    }

    let key_b64 = pubkey_b64.context(
        "set RAVN_COMMAND_KEYRING (preferred) or RAVN_COMMAND_PUBKEY (base64 Ed25519 public key)",
    )?;
    let key = verifying_key_from_b64(key_b64)
        .map_err(|e| anyhow::anyhow!("invalid RAVN_COMMAND_PUBKEY: {e}"))?;
    Ok(Keyring::single(key))
}

fn parse_allowed_uid(raw: Option<OsString>) -> anyhow::Result<Option<u32>> {
    match raw {
        None => Ok(None),
        Some(v) => {
            let s = v.to_str().ok_or_else(|| {
                anyhow::anyhow!("invalid RAVN_ALLOWED_UID: not valid UTF-8 ({v:?})")
            })?;
            let uid = s.parse::<u32>().with_context(|| {
                format!("invalid RAVN_ALLOWED_UID {s:?}: expected an unsigned 32-bit integer")
            })?;
            Ok(Some(uid))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn parse_allowed_uid_handles_unset_valid_and_invalid() {
        assert_eq!(parse_allowed_uid(None).unwrap(), None);
        assert_eq!(
            parse_allowed_uid(Some(OsString::from("0"))).unwrap(),
            Some(0)
        );
        assert_eq!(
            parse_allowed_uid(Some(OsString::from("1000"))).unwrap(),
            Some(1000)
        );

        for bad in ["", "ravn", "-1", "4294967296", " 1000"] {
            assert!(
                parse_allowed_uid(Some(OsString::from(bad))).is_err(),
                "expected error for RAVN_ALLOWED_UID={bad:?}"
            );
        }

        let non_utf8 = OsString::from_vec(vec![0xff]);
        assert!(
            parse_allowed_uid(Some(non_utf8)).is_err(),
            "expected error for non-UTF-8 RAVN_ALLOWED_UID"
        );
    }

    #[test]
    fn load_initial_keyring_falls_back_only_on_not_found() {
        use ravn_crypto::{generate_signing_key, key_id, verifying_key_to_b64};
        use std::os::unix::fs::PermissionsExt;
        use uuid::Uuid;

        let fallback = generate_signing_key();
        let fallback_b64 = verifying_key_to_b64(&fallback.verifying_key());
        let missing =
            std::env::temp_dir().join(format!("ravn-missing-keyring-{}.json", Uuid::now_v7()));

        // Missing file falls back to RAVN_COMMAND_PUBKEY.
        let ring = load_initial_keyring(Some(&missing), Some(&fallback_b64)).unwrap();
        assert_eq!(
            ring.default_kid(),
            Some(key_id(&fallback.verifying_key()).as_str())
        );

        // Untrusted (0o666) file fails startup instead of falling back.
        let attacker = generate_signing_key();
        let untrusted =
            std::env::temp_dir().join(format!("ravn-startup-untrusted-{}.json", Uuid::now_v7()));
        std::fs::write(
            &untrusted,
            Keyring::single(attacker.verifying_key()).to_json(),
        )
        .unwrap();
        std::fs::set_permissions(&untrusted, std::fs::Permissions::from_mode(0o666)).unwrap();

        let err = load_initial_keyring(Some(&untrusted), Some(&fallback_b64));
        let _ = std::fs::remove_file(&untrusted);
        assert!(
            err.is_err(),
            "untrusted keyring file must fail startup instead of falling back"
        );
    }
}
