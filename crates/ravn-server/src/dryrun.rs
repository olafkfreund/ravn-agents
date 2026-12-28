//! `ravn-server templates test` (#235): run a fixture event through the
//! templates offline — match, parameters, policy decision and the exact steps
//! approval would sign — with no database, NATS, signing key or network.
//!
//! `templates keygen`, `sign` and `sign-policy` (#244) make an offline key and
//! sign templates and the policy file with it; `test --keys <dir>` checks the
//! signatures. None of them reads the command-signing key.

use std::path::Path;

use anyhow::Context;
use serde_json::{json, Value};

use crate::policy::{BlastLimits, Policy, PolicyDecision, PolicyEngine, Target};
use crate::remediation::{event_field, preview_steps, resolve_params, TemplateRegistry};

const USAGE: &str =
    "usage: ravn-server templates test <dir> <event.json> [--policy <file>] [--auto] [--keys <dir>]
       ravn-server templates keygen <key-file>
       ravn-server templates sign <key-file> <template.toml>...
       ravn-server templates sign-policy <key-file> <policy.toml>";

/// Entry point for `ravn-server templates ...`; `test` exits 1 when no proposal would be made.
pub fn main(args: Vec<String>) -> anyhow::Result<()> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words[..] {
        ["test", ..] => test(&words[1..]),
        ["keygen", path] => keygen(path),
        ["sign", key, ref files @ ..] if !files.is_empty() => {
            sign(key, files, ravn_crypto::TEMPLATE_SIG_DOMAIN)
        }
        ["sign-policy", key, file] => sign(key, &[file], ravn_crypto::POLICY_SIG_DOMAIN),
        _ => anyhow::bail!("{USAGE}"),
    }
}

/// Write a new offline signing key (`0600`) and print its public key. Never
/// overwrites: `create_new` refuses any existing path, a dangling symlink too.
fn keygen(path: &str) -> anyhow::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            anyhow::bail!("{path} exists; refusing to overwrite a signing key")
        }
        r => r.with_context(|| format!("creating {path}"))?,
    };
    let key = ravn_crypto::generate_signing_key();
    f.write_all(ravn_crypto::signing_key_to_b64(&key).as_bytes())?;
    println!(
        "{}",
        ravn_crypto::verifying_key_to_b64(&key.verifying_key())
    );
    Ok(())
}

/// Write `<file>.sig` for each file, signed with the key in `key_file`.
fn sign(key_file: &str, files: &[&str], domain: &[u8]) -> anyhow::Result<()> {
    let text = std::fs::read_to_string(key_file).with_context(|| format!("reading {key_file}"))?;
    let key =
        ravn_crypto::signing_key_from_b64(&text).map_err(|e| anyhow::anyhow!("{key_file}: {e}"))?;
    for file in files {
        let bytes = std::fs::read(file).with_context(|| format!("reading {file}"))?;
        let sig_path = format!("{file}.sig");
        let sig = ravn_crypto::sign_detached(&key, domain, &bytes);
        std::fs::write(&sig_path, sig + "\n").with_context(|| format!("writing {sig_path}"))?;
        println!("{sig_path}");
    }
    Ok(())
}

fn test(args: &[&str]) -> anyhow::Result<()> {
    let mut rest = args.iter().copied();
    let (mut positional, mut policy, mut auto, mut keys) = (Vec::new(), None, false, None);
    while let Some(arg) = rest.next() {
        match arg {
            "--auto" => auto = true,
            "--policy" => policy = Some(rest.next().context(USAGE)?),
            "--keys" => keys = Some(rest.next().context(USAGE)?),
            a if a.starts_with('-') => anyhow::bail!("unknown flag {a}\n{USAGE}"),
            a => positional.push(a),
        }
    }
    let [dir, event] = positional[..] else {
        anyhow::bail!("{USAGE}");
    };
    if keys.is_none() {
        eprintln!("note: signatures not checked; pass --keys <dir> to check them");
    }
    let out = run(
        Path::new(dir),
        Path::new(event),
        policy.map(Path::new),
        auto,
        keys,
    )?;
    println!("{}", serde_json::to_string_pretty(&out)?);
    if !proposes(&out) {
        std::process::exit(1);
    }
    Ok(())
}

/// Whether the server would record or execute a proposal for this output.
fn proposes(out: &Value) -> bool {
    !out["template"].is_null() && out["policy"] != "forbid"
}

/// Build the dry-run report for one event.
fn run(
    dir: &Path,
    event: &Path,
    policy: Option<&Path>,
    auto: bool,
    keys: Option<&str>,
) -> anyhow::Result<Value> {
    // The loaders turn a missing path into an empty default; here that would hide a typo.
    if !dir.is_dir() {
        anyhow::bail!("templates directory {} not found", dir.display());
    }
    let ring = keys.map(crate::command::load_trusted_keys).transpose()?;
    let policy = match policy {
        Some(p) if !p.is_file() => anyhow::bail!("policy file {} not found", p.display()),
        Some(p) => Policy::load_file(p, ring.as_ref())?,
        None => Policy::default(),
    };
    let registry = TemplateRegistry::load_dir(dir, ring.as_ref())?;
    let text =
        std::fs::read_to_string(event).with_context(|| format!("reading {}", event.display()))?;
    let event: ravn_core::Event =
        serde_json::from_str(&text).with_context(|| format!("parsing {}", event.display()))?;

    let Some(template) = registry.match_event(&event) else {
        return Ok(json!({ "template": null }));
    };
    let params = resolve_params(template, &event)?;
    // Blast-radius limits (#229) live in Postgres and are not simulated here.
    let engine = PolicyEngine::new(auto, BlastLimits::default());
    // Host labels live in the control plane's database; the dry-run has none (#230).
    let labels = std::collections::BTreeMap::new();
    let target = Target {
        host: &event.host,
        template_id: &template.id,
        namespace: event_field(&event, "payload.namespace"),
        labels: &labels,
    };
    let decision = engine.evaluate(&policy, &target, template.risk_tier);
    let preview = preview_steps(template, &params)?;
    Ok(json!({
        "template": {
            "id": template.id,
            "version": template.version,
            "title": template.title,
            "risk_tier": template.risk_tier,
        },
        "params": params,
        "policy": match decision {
            PolicyDecision::Auto => "auto",
            PolicyDecision::Approve => "approve",
            PolicyDecision::Forbid => "forbid",
        },
        "note": "freeze, the stored kill switch and the blast-radius limits (breaker, fleet and group caps) are not simulated; rules scoped by host labels see no labels",
        "preconditions": preview.preconditions,
        "steps": preview.steps,
        "verify": preview.verify,
        "rollback": preview.rollback,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn repo(p: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(p)
    }

    fn fixture(name: &str) -> PathBuf {
        repo(&format!("templates/fixtures/{name}.event.json"))
    }

    fn test(event: &Path, policy: Option<&Path>, auto: bool) -> Value {
        run(&repo("templates"), event, policy, auto, None).unwrap()
    }

    #[test]
    fn dryrun_fixtures_match_their_templates() {
        let pairs = [
            ("failed-unit-nginx", "failed-unit-restart"),
            ("k8s-pod-crashloop", "k8s-pod-restart"),
            ("k8s-pod-backoff", "k8s-pod-log-restart"),
            ("k8s-deployment-stuck", "k8s-deployment-rollout-undo"),
            ("disk-high", "journal-vacuum-disk-high"),
        ];
        for (fixture_name, id) in pairs {
            let out = test(&fixture(fixture_name), None, false);
            assert_eq!(out["template"]["id"], id, "{fixture_name}");
            assert_eq!(out["policy"], "approve", "default policy");
            assert!(proposes(&out));
        }
        // Every shipped template needs a fixture above (D3).
        for entry in std::fs::read_dir(repo("templates")).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) != Some("toml") {
                continue;
            }
            let tpl: toml::Value =
                toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            let id = tpl["id"].as_str().unwrap();
            assert!(
                pairs.iter().any(|(_, i)| *i == id),
                "{} has no fixture in templates/fixtures",
                path.display()
            );
        }
        let out = test(&fixture("failed-unit-nginx"), None, false);
        assert_eq!(out["params"]["unit"], "nginx.service");
        assert_eq!(out["steps"][0]["capability"], "reset_failed");
        assert_eq!(out["steps"][1]["unit"], "nginx.service");
        let out = test(&fixture("k8s-deployment-stuck"), None, false);
        assert_eq!(out["steps"][0]["capability"], "rollout_undo");
        assert_eq!(out["params"]["deployment"], "worker");
    }

    #[test]
    fn dryrun_cleanup_matches_only_active_pressure_on_its_target() {
        use crate::command::CommandSigner;
        use crate::remediation::{build_command, build_proposal};
        use ravn_core::ApprovalRef;

        let dir = tempfile::tempdir().unwrap();
        let tpl = repo("examples/remediation-templates/host-tmp-cleanup.toml");
        std::fs::copy(tpl, dir.path().join("cleanup.toml")).unwrap();
        let registry = TemplateRegistry::load_dir(dir.path(), None).unwrap();
        let source: Value =
            serde_json::from_slice(&std::fs::read(fixture("disk-high")).unwrap()).unwrap();
        let path = dir.path().join("event.json");
        let expected = json!([{
            "capability": "cleanup_tmp", "root": "/var/tmp/ravn-cleanup", "min_age_secs": 604800,
            "max_files": 128, "max_bytes": 67108864, "dry_run": true
        }]);
        let signer = CommandSigner::load_or_generate(None).unwrap();
        for (check, target, recovered, matches) in [
            ("disk", "/var/tmp", false, true),
            ("inodes", "/var/tmp", false, true),
            ("disk", "/var/tmp", true, false),
            ("inodes", "/var/tmp", true, false),
            ("disk", "/var", false, false),
            ("inodes", "/var/tmp/other", false, false),
            ("load", "/var/tmp", false, false),
        ] {
            let mut event = source.clone();
            event["payload"]["check"] = json!(check);
            event["payload"]["target"] = json!(target);
            event["payload"]["recovered"] = json!(recovered);
            std::fs::write(&path, event.to_string()).unwrap();
            let preview = run(dir.path(), &path, None, true, None).unwrap();
            let shipped = test(&path, None, true);
            if check == "disk" && !recovered {
                assert_eq!(shipped["template"]["id"], "journal-vacuum-disk-high");
            } else {
                assert!(shipped["template"].is_null());
            }
            if !matches {
                assert_eq!(preview, json!({"template": null}));
                continue;
            }
            assert_eq!(preview["template"]["id"], "host-tmp-cleanup");
            assert_eq!(preview["template"]["risk_tier"], "guarded");
            assert_eq!(preview["policy"], "approve");
            assert_eq!(preview["steps"], expected);
            let event = serde_json::from_value(event).unwrap();
            let tpl = registry.match_event(&event).unwrap();
            let proposal = build_proposal(tpl, &event, resolve_params(tpl, &event).unwrap());
            let signed = build_command(
                &proposal,
                tpl,
                &signer,
                ApprovalRef::Human {
                    user: "operator".into(),
                    approved_at: chrono::Utc::now(),
                },
                60,
            )
            .unwrap();
            let ring = ravn_crypto::Keyring::from_json(signer.keyring_json()).unwrap();
            ravn_crypto::verify_envelope_with(&ring, &signed, chrono::Utc::now()).unwrap();
            assert_eq!(serde_json::to_value(signed.steps).unwrap(), expected);
        }
    }

    #[test]
    fn dryrun_node_actions_require_approval_in_examples_only() {
        let node = "worker-1.eu.example";
        for (id, action, expected) in [
            ("alert-node-cordon", "cordon_node", "true"),
            ("alert-node-uncordon", "uncordon_node", "false"),
        ] {
            let event = fixture(id);
            for auto in [false, true] {
                assert_eq!(test(&event, None, auto), json!({"template": null}));
                let out = run(
                    &repo("examples/remediation-templates"),
                    &event,
                    None,
                    auto,
                    None,
                )
                .unwrap();
                assert_eq!(out["template"]["id"], id);
                assert_eq!(out["template"]["risk_tier"], "guarded");
                assert_eq!(out["params"], json!({"node": node}));
                assert_eq!(out["policy"], "approve");
                assert_eq!(out["preconditions"], json!([]));
                assert_eq!(out["steps"], json!([{"capability": action, "node": node}]));
                assert_eq!(
                    out["verify"],
                    json!({
                        "check": {"capability": "node_unschedulable", "node": node},
                        "equals": expected, "timeout_s": 30
                    })
                );
                assert_eq!(out["rollback"], "none");
            }
        }
    }

    #[test]
    fn dryrun_drain_requires_mapped_opt_in_and_human_approval() {
        let event = fixture("alert-node-drain");
        let examples = repo("examples/remediation-templates");
        let node = "worker-1.eu.example";
        assert_eq!(test(&event, None, true), json!({"template":null}));
        let out = run(&examples, &event, None, true, None).unwrap();
        assert_eq!(out["template"]["id"], "alert-node-drain");
        assert_eq!(out["template"]["risk_tier"], "dangerous");
        assert_eq!(out["policy"], "approve");
        assert_eq!(out["params"], json!({"node":node}));
        assert_eq!(
            out["preconditions"],
            json!([{"check":{"capability":"node_unschedulable","node":node},"equals":"true"}])
        );
        assert_eq!(
            out["steps"],
            json!([{"capability":"drain_node","node":node,"allow_empty_dir":false}])
        );
        assert!(out["verify"].is_null());
        assert_eq!(out["rollback"], "none");
        let original: Value = serde_json::from_slice(&std::fs::read(event).unwrap()).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("event.json");
        for (field, value) in [
            ("/agent_id", "00000000-0000-0000-0000-000000000000"),
            ("/payload/labels/ravn_remediate", "false"),
        ] {
            let mut event = original.clone();
            *event.pointer_mut(field).unwrap() = json!(value);
            std::fs::write(&path, event.to_string()).unwrap();
            assert_eq!(
                run(&examples, &path, None, true, None).unwrap(),
                json!({"template":null})
            );
        }
    }

    #[test]
    fn dryrun_recovered_disk_check_is_no_proposal() {
        let tmp = tempfile::tempdir().unwrap();
        let event = tmp.path().join("disk-ok.json");
        let mut v: Value =
            serde_json::from_str(&std::fs::read_to_string(fixture("disk-high")).unwrap()).unwrap();
        v["payload"]["recovered"] = json!(true);
        std::fs::write(&event, v.to_string()).unwrap();
        assert_eq!(test(&event, None, false), json!({ "template": null }));
    }

    #[test]
    fn dryrun_matcher_fixtures() {
        for (name, id) in [
            ("host-check-disk", Some("host-disk-full")),
            ("host-check-disk-low", None),
            ("host-check-disk-recovered", None),
            ("failed-unit-nginx", Some("unit-one-of")),
            ("failed-unit-sshd", None),
            ("alert-disk", Some("alert-label-glob")),
        ] {
            let out = run(
                &repo("templates/fixtures/matchers"),
                &fixture(name),
                None,
                false,
                None,
            )
            .unwrap();
            assert_eq!(out["template"]["id"].as_str(), id, "{name}");
            assert_eq!(proposes(&out), id.is_some(), "{name}");
        }
    }

    #[test]
    fn dryrun_policy_auto_and_forbid() {
        let tmp = tempfile::tempdir().unwrap();
        let policy = tmp.path().join("policy.toml");
        let event = fixture("failed-unit-nginx");

        std::fs::write(&policy, "[[rule]]\ntier = \"safe\"\ndecision = \"auto\"\n").unwrap();
        assert_eq!(test(&event, Some(&policy), true)["policy"], "auto");
        // Kill switch off: auto falls back to approval, as on the server.
        assert_eq!(test(&event, Some(&policy), false)["policy"], "approve");

        std::fs::write(
            &policy,
            "[[rule]]\ntier = \"safe\"\ndecision = \"forbid\"\n",
        )
        .unwrap();
        let out = test(&event, Some(&policy), true);
        assert_eq!(out["policy"], "forbid");
        assert!(!proposes(&out), "forbid makes no proposal");
    }

    #[test]
    fn dryrun_no_match_is_no_proposal() {
        let tmp = tempfile::tempdir().unwrap();
        let event = tmp.path().join("node.json");
        let mut v: Value =
            serde_json::from_str(&std::fs::read_to_string(fixture("failed-unit-nginx")).unwrap())
                .unwrap();
        v["payload"] = json!({ "kind": "kube_node", "node": "n1", "condition": "Ready" });
        std::fs::write(&event, v.to_string()).unwrap();
        let out = test(&event, None, false);
        assert_eq!(out, json!({ "template": null }));
        assert!(!proposes(&out));
    }

    #[test]
    fn dryrun_missing_paths_are_errors() {
        let event = fixture("failed-unit-nginx");
        let err = run(&repo("no-such-dir"), &event, None, false, None).unwrap_err();
        assert!(err.to_string().contains("not found"), "{err}");
        let err = run(
            &repo("templates"),
            &event,
            Some(&repo("no-such-policy.toml")),
            false,
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("policy file"), "{err}");
    }

    #[test]
    fn dryrun_args_are_strict() {
        assert!(main(vec![]).is_err());
        assert!(main(vec!["test".into(), "a".into()]).is_err());
        assert!(main(vec![
            "test".into(),
            "a".into(),
            "b".into(),
            "--bogus".into()
        ])
        .is_err());
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        for bad in [
            &["sign"][..],
            &["sign", "k"],
            &["sign-policy", "k", "a", "b"],
            &["keygen"],
            &["bogus"],
        ] {
            assert!(main(args(bad)).is_err(), "{bad:?}");
        }
        let existing = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(existing.path(), "keep").unwrap();
        let path = existing.path().to_str().unwrap();
        assert!(main(args(&["keygen", path])).is_err());
        assert_eq!(std::fs::read_to_string(existing.path()).unwrap(), "keep");
    }

    #[test]
    fn dryrun_server_ignores_fixtures_dir() {
        assert!(repo("templates/fixtures").is_dir());
        let reg = TemplateRegistry::load_dir(&repo("templates"), None).unwrap();
        for id in [
            "failed-unit-restart",
            "k8s-pod-restart",
            "k8s-pod-log-restart",
            "k8s-deployment-rollout-undo",
            "journal-vacuum-disk-high",
        ] {
            assert!(reg.get(id).is_some(), "{id}");
        }
    }
}
