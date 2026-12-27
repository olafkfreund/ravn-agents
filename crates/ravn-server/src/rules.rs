use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use crate::{db, state::AppState};
use crate::{policy::Policy, remediation::TemplateRegistry};
use anyhow::Context;
use serde_json::{json, Value};

#[derive(Default)]
pub struct Rules {
    pub templates: TemplateRegistry,
    pub policy: Policy,
}

#[derive(Default)]
pub struct LiveRules(RwLock<Arc<Rules>>);

impl LiveRules {
    pub fn snapshot(&self) -> Arc<Rules> {
        self.0.read().expect("rules lock poisoned").clone()
    }

    pub fn replace(&self, rules: Rules) {
        *self.0.write().expect("rules lock poisoned") = Arc::new(rules);
    }
}

pub struct RuleSources {
    pub templates_dir: PathBuf,
    pub policy_file: Option<PathBuf>,
    pub keys: Option<ravn_crypto::Keyring>,
}

impl RuleSources {
    pub fn load(&self, strict: bool) -> anyhow::Result<Rules> {
        let templates =
            TemplateRegistry::load_dir_with_mode(&self.templates_dir, self.keys.as_ref(), strict)
                .with_context(|| {
                format!(
                    "loading remediation templates from {}",
                    self.templates_dir.display()
                )
            })?;
        let policy = match &self.policy_file {
            Some(path) => Policy::load_file_with_mode(path, self.keys.as_ref(), strict)
                .with_context(|| format!("loading remediation policy from {}", path.display()))?,
            None => Policy::default(),
        };
        Ok(Rules { templates, policy })
    }
}

/// Audit errors include field names and positions, but never TOML source lines.
pub(crate) fn parse_file<T: serde::de::DeserializeOwned>(
    kind: &str,
    path: &Path,
    text: &str,
) -> anyhow::Result<T> {
    let table: toml::Table = toml::from_str(text).map_err(|e| {
        let offset = e.span().map_or(0, |s| s.start);
        anyhow::anyhow!(
            "parsing {kind} {}: invalid TOML at byte {offset}",
            path.display()
        )
    })?;
    table.try_into().map_err(|e: toml::de::Error| {
        let message = e.message();
        let location = e.to_string();
        let field = location.strip_prefix(message).unwrap_or("").trim();
        let reason = if message.starts_with("unknown field") || message.starts_with("missing field")
        {
            message
        } else {
            "invalid field value"
        };
        anyhow::anyhow!("parsing {kind} {}: {reason} {field}", path.display())
    })
}

impl Rules {
    fn summary(&self) -> Value {
        let templates: Vec<_> = self
            .templates
            .iter()
            .map(|t| format!("{}@{}", t.id, t.version))
            .collect();
        json!({"rules": {"templates": templates, "policy": self.policy}})
    }
}

/// The signal loop awaits each reload before starting the next one.
pub async fn reload(state: &AppState, sources: &Arc<RuleSources>, actor: &str) {
    let old = state.rules.snapshot();
    let before = old.summary();
    let sources = Arc::clone(sources);
    let result = async {
        let new = tokio::task::spawn_blocking(move || sources.load(true))
            .await
            .context("joining rule loader")??;
        for template in new.templates.iter() {
            if old.templates.iter().any(|prev| {
                prev.id == template.id && prev.version == template.version && prev != template
            }) {
                anyhow::bail!(
                    "template {} changed without bumping version {}",
                    template.id,
                    template.version
                );
            }
        }
        db::insert_control_audit(&state.pool, actor, &before, &new.summary()).await?;
        Ok::<_, anyhow::Error>(new)
    }
    .await;
    match result {
        Ok(new) => {
            let templates = new.templates.iter().len();
            let policy_rules = new.policy.rule_count();
            state.rules.replace(new);
            state.metrics.rules_reloads.with_label_values(&["ok"]).inc();
            tracing::info!(
                actor,
                templates,
                policy_rules,
                "templates and policy reloaded"
            );
        }
        Err(e) => {
            let chain = format!("{e:#}");
            state
                .metrics
                .rules_reloads
                .with_label_values(&["error"])
                .inc();
            tracing::error!(actor, error = %chain, "templates and policy reload failed");
            if let Err(error) =
                db::insert_control_audit(&state.pool, actor, &before, &json!({"rules_error":chain}))
                    .await
            {
                tracing::error!(actor, error = %format!("{error:#}"), "could not audit failed reload");
            }
        }
    }
}

#[cfg(test)]
mod snapshot {
    use super::*;
    use crate::remediation::tests::alert_registry;
    use std::sync::Barrier;

    fn generation(tag: bool) -> Rules {
        if tag {
            Rules {
                templates: alert_registry(),
                policy: toml::from_str(
                    r#"[[rule]]
labels = { generation = "odd" }
tier = "safe"
decision = "approve""#,
                )
                .unwrap(),
            }
        } else {
            Rules::default()
        }
    }

    #[test]
    fn snapshot_never_mixes() {
        let live = LiveRules::default();
        let start = Barrier::new(9);
        std::thread::scope(|threads| {
            for _ in 0..8 {
                threads.spawn(|| {
                    start.wait();
                    for _ in 0..1000 {
                        let rules = live.snapshot();
                        assert_eq!(
                            rules.templates.get("alert-unit-restart").is_some(),
                            rules.policy.uses_labels()
                        );
                    }
                });
            }
            start.wait();
            for i in 0..1000 {
                live.replace(generation(i % 2 == 1));
            }
        });
    }
}

#[cfg(test)]
mod reload_tests {
    use super::*;
    use crate::api::tests::test_state;
    use crate::policy::ControlSnapshot;
    use crate::remediation::tests::{drop_scratch_db, fault, migrated_scratch_db};
    use ravn_crypto::{
        generate_signing_key, sign_detached, Keyring, POLICY_SIG_DOMAIN, TEMPLATE_SIG_DOMAIN,
    };
    use serde_json::Value;
    use std::fs;

    const DISK: &str = include_str!("../../../templates/fixtures/matchers/host-disk-full.toml");
    const POLICY: &str = "[[rule]]\ntier = \"safe\"\ndecision = \"forbid\"\n";

    #[tokio::test]
    #[ignore = "requires live Postgres — run with DATABASE_URL set"]
    async fn reload_signed_rules_fail_closed_and_audit_before_swap() {
        let (admin, pool, name) = migrated_scratch_db().await;
        let state = test_state(pool.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let templates = dir.path().join("templates");
        let file = templates.join("disk.toml");
        let policy = dir.path().join("policy.toml");
        let key = generate_signing_key();
        let sources = Arc::new(RuleSources {
            templates_dir: templates.clone(),
            policy_file: Some(policy.clone()),
            keys: Some(Keyring::single(key.verifying_key())),
        });
        let signed = |path: &std::path::Path, data: &str, domain: &[u8]| {
            fs::write(path, data).unwrap();
            fs::write(
                path.with_extension("toml.sig"),
                sign_detached(&key, domain, data.as_bytes()),
            )
            .unwrap();
        };
        fs::create_dir(&templates).unwrap();
        signed(&file, DISK, TEMPLATE_SIG_DOMAIN);
        signed(&policy, "", POLICY_SIG_DOMAIN);
        state.rules.replace(sources.load(false).unwrap());
        let old = state.rules.snapshot();
        let controls = ControlSnapshot {
            auto_remediation: true,
            freeze: true,
            version: 7,
        };
        state.apply_control(controls);
        let pending = fault();
        state
            .remediations
            .insert(pending.clone(), "pending".into())
            .await
            .unwrap();

        let bumped = DISK.replace("version = 1", "version = 2");
        for (i, (case, expected)) in [
            ("parse", "parsing template"),
            ("bounds", "gte exceeds lte"),
            ("template unsigned", "no signature file"),
            ("template tampered", "does not verify"),
            ("policy unsigned", "no signature file"),
            ("policy tampered", "does not verify"),
            ("missing dir", "loading remediation templates"),
            ("missing policy", "loading remediation policy"),
            ("no bump", "host-disk-full"),
        ]
        .into_iter()
        .enumerate()
        {
            fs::create_dir_all(&templates).unwrap();
            signed(&file, &bumped, TEMPLATE_SIG_DOMAIN);
            signed(&policy, POLICY, POLICY_SIG_DOMAIN);
            match case {
                "parse" => signed(&file, "[broken # PRIVATE_FILE_TEXT", TEMPLATE_SIG_DOMAIN),
                "bounds" => signed(
                    &file,
                    &bumped.replace("gte = 90", "gte = 110"),
                    TEMPLATE_SIG_DOMAIN,
                ),
                "template unsigned" => fs::remove_file(file.with_extension("toml.sig")).unwrap(),
                "template tampered" => {
                    fs::write(file.with_extension("toml.sig"), "tampered").unwrap()
                }
                "policy unsigned" => fs::remove_file(policy.with_extension("toml.sig")).unwrap(),
                "policy tampered" => {
                    fs::write(policy.with_extension("toml.sig"), "tampered").unwrap()
                }
                "missing dir" => fs::remove_dir_all(&templates).unwrap(),
                "missing policy" => fs::remove_file(&policy).unwrap(),
                "no bump" => signed(
                    &file,
                    &DISK.replace("Host disk full", "Changed"),
                    TEMPLATE_SIG_DOMAIN,
                ),
                _ => unreachable!(),
            }
            reload(&state, &sources, case).await;
            assert!(Arc::ptr_eq(&old, &state.rules.snapshot()), "{case}");
            assert_eq!(
                state
                    .metrics
                    .rules_reloads
                    .with_label_values(&["error"])
                    .get(),
                i as u64 + 1
            );
            let (old_row, new_row): (Value, Value) =
                sqlx::query_as("SELECT old, new FROM control_state_audit WHERE actor=$1")
                    .bind(case)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            assert_eq!(
                old_row["rules"]["templates"],
                serde_json::json!(["host-disk-full@1"])
            );
            let err = new_row["rules_error"].as_str().unwrap();
            assert!(
                err.contains(expected) && !err.contains("PRIVATE_FILE_TEXT"),
                "{case}: {err}"
            );
        }

        signed(&file, &bumped, TEMPLATE_SIG_DOMAIN);
        reload(&state, &sources, "success").await;
        assert_eq!(
            state
                .rules
                .snapshot()
                .templates
                .get("host-disk-full")
                .unwrap()
                .version,
            2
        );
        assert_eq!(
            state.metrics.rules_reloads.with_label_values(&["ok"]).get(),
            1
        );
        let (before, after): (Value, Value) =
            sqlx::query_as("SELECT old, new FROM control_state_audit WHERE actor='success'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            before["rules"]["templates"],
            serde_json::json!(["host-disk-full@1"])
        );
        assert_eq!(
            after["rules"]["templates"],
            serde_json::json!(["host-disk-full@2"])
        );
        assert_eq!(after["rules"]["policy"]["rule"][0]["decision"], "forbid");
        assert_eq!(state.policy.control(), controls);
        let pending_records = state.remediations.list(10, None, true).await.unwrap();
        assert_eq!(pending_records.len(), 1);
        assert_eq!(pending_records[0].proposal, pending);

        let before_failure = state.rules.snapshot();
        signed(
            &file,
            &DISK.replace("version = 1", "version = 3"),
            TEMPLATE_SIG_DOMAIN,
        );
        pool.close().await;
        reload(&state, &sources, "audit unavailable").await;
        assert!(Arc::ptr_eq(&before_failure, &state.rules.snapshot()));
        assert_eq!(
            state
                .metrics
                .rules_reloads
                .with_label_values(&["error"])
                .get(),
            10
        );
        assert_eq!(
            state.metrics.rules_reloads.with_label_values(&["ok"]).get(),
            1
        );
        drop_scratch_db(admin, pool, name).await;
    }
}
