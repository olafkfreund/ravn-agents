//! ravn-k8s-executor (#146, #179): the in-cluster Kubernetes remediation
//! executor, the K8s equivalent of `ravnd` plus `ravn-actuator` on a host.
//!
//! It enrolls with the control plane for its own per-agent token and command
//! keyring, then pulls approved commands over HTTP with the same loop as
//! `ravnd` ([`ravn_agent::remediation`]). Each command is verified, run against
//! the cluster by [`ravn_actuator::handle_command`] (preconditions, typed K8s
//! steps, verification) and its result posted back.
//!
//! ## Environment variables
//!
//! | Variable               | Default                  | Notes |
//! |------------------------|--------------------------|-------|
//! | `RAVN_EXECUTOR_ID`     | *required*               | The cluster UUID; equals the controller's `RAVN_CONTROLLER_ID` |
//! | `RAVN_ENROLL_ENDPOINT` | *required*               | Control plane base URL |
//! | `RAVN_BOOTSTRAP_TOKEN` | —                        | Needed until enrolled |
//! | `RAVN_CRED_DIR`        | `/var/lib/ravn-executor` | Credentials and the at-most-once ledger; keep it on a PVC |
//! | `RAVN_CLUSTER`         | `kubernetes`             | Cluster name |
//! | `RAVN_LOG`             | `info`                   | Log filter |
//!
//! ## RBAC
//!
//! Deploy with the ServiceAccount bound to the Role / RoleBindings in
//! `k8s/rbac/`. The executor needs only:
//! - `pods/delete` in the namespaces it acts on.
//! - `deployments/get,patch` in the namespaces it acts on.
//! - `pods/list,get` in the namespaces it acts on.
//! - `replicasets/get,list` in the namespaces it acts on (`rollout_undo`, #247).
//! - `deployments/scale` `get,patch` in the namespaces it acts on
//!   (`scale_deployment`, #247).
//! - Optional cluster-wide `nodes/get,patch` for cordon and uncordon, including
//!   read-back. Raw installs opt in with `k8s/rbac/optional/executor-node-cordon.yaml`.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use kube::Client;
use ravn_actuator::{handle_command, ReplayLedger};
use ravn_agent::{enrollment, remediation};
use ravn_core::{ActionResult, ActionStatus, Rollback};
use ravn_k8s::{executor::KubeExecutor, metrics::Metrics};
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

/// How often pending commands are pulled.
const POLL_SECS: u64 = 10;

/// A non-empty environment variable, trimmed.
fn env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

// The pull loop checks the signature and agent identity before polling dispatch.
async fn claim_and_run(
    ledger: Arc<ReplayLedger>,
    id: Uuid,
    expiry: i64,
    run: impl std::future::Future<Output = ActionResult>,
) -> anyhow::Result<ActionResult> {
    match tokio::task::spawn_blocking(move || ledger.claim(id, expiry)).await?? {
        true => Ok(run.await),
        false => Ok(ActionResult {
            command_id: id,
            status: ActionStatus::Frozen,
            detail: Some("already claimed or expired; prior outcome unknown".into()),
            observed_state: None,
            finished_at: chrono::Utc::now(),
        }),
    }
}

async fn open_recovery_ledger(cred_dir: PathBuf) -> anyhow::Result<Arc<ReplayLedger>> {
    Ok(tokio::task::spawn_blocking(move || {
        let dir = cred_dir.join("previous-revision");
        std::fs::create_dir_all(&dir)?;
        std::fs::File::open(cred_dir)?.sync_all()?;
        ReplayLedger::open(&dir).map(Arc::new)
    })
    .await??)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_env("RAVN_LOG").unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let agent_id = env("RAVN_EXECUTOR_ID").context("RAVN_EXECUTOR_ID is required")?;
    let agent_id = Uuid::parse_str(&agent_id).context("RAVN_EXECUTOR_ID must be a UUID")?;
    let endpoint = env("RAVN_ENROLL_ENDPOINT").context("RAVN_ENROLL_ENDPOINT is required")?;
    let cred_dir =
        PathBuf::from(env("RAVN_CRED_DIR").unwrap_or_else(|| "/var/lib/ravn-executor".into()));
    let cluster = env("RAVN_CLUSTER").unwrap_or_else(|| "kubernetes".into());

    // Without its own token and pinned keys the executor must not run at all.
    let bootstrap_token = env("RAVN_BOOTSTRAP_TOKEN");
    let identity = enrollment::ensure_enrolled(&enrollment::EnrollParams {
        cred_dir: &cred_dir,
        endpoint: Some(&endpoint),
        bootstrap_token: bootstrap_token.as_deref(),
        agent_id,
        host: &cluster,
    })
    .await
    .context("enrolling with the control plane")?
    .context("not enrolled: set RAVN_BOOTSTRAP_TOKEN")?;
    let token = identity
        .agent_token()
        .context("no agent token: set RAVN_BOOTSTRAP_TOKEN to enroll again")?;
    let ring = remediation::load_pinned_keyring(&cred_dir)
        .context("no pinned command keyring in the credential directory")?;
    let ledger = Arc::new(remediation::Ledger::load(cred_dir.join("command-ledger")));
    let recovery_ledger = open_recovery_ledger(cred_dir.clone())
        .await
        .context("opening durable recovery ledger")?;
    let kube_client = Client::try_default()
        .await
        .context("building Kubernetes client (in-cluster or kubeconfig)")?;

    let (metrics, commands) = Metrics::executor()?;
    metrics.serve_from_env().await?;

    tracing::info!(executor_id = %agent_id, %cluster, %endpoint, "ravn-k8s-executor pulling commands");

    remediation::run(
        reqwest::Client::new(),
        endpoint,
        agent_id,
        remediation::Bearer::new(Some(token), None),
        ring,
        cred_dir,
        ledger,
        move |env, ring| {
            // One executor per command: it remembers what that command deleted.
            let executor = KubeExecutor::new(kube_client.clone());
            let ledger = recovery_ledger.clone();
            commands.clone().dispatch(async move {
                let run = handle_command(&executor, &ring, &env);
                if matches!(env.rollback, Rollback::PreviousRevision { .. }) {
                    claim_and_run(ledger, env.command_id, env.expires_at.timestamp(), run).await
                } else {
                    Ok(run.await)
                }
            })
        },
        POLL_SECS,
    )
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn durable_recovery_claim_refuses_replay_expiry_and_io_failure_before_dispatch() {
        let dir = std::env::temp_dir().join(format!("ravn-{}", Uuid::now_v7()));
        let id = Uuid::now_v7();
        let expiry = chrono::Utc::now().timestamp() + 600;
        let calls = AtomicUsize::new(0);
        let run = || async {
            calls.fetch_add(1, Ordering::SeqCst);
            ActionResult {
                command_id: id,
                status: ActionStatus::Failed,
                detail: Some("restore applied".into()),
                observed_state: None,
                finished_at: chrono::Utc::now(),
            }
        };
        let ledger = open_recovery_ledger(dir.clone()).await.unwrap();
        assert_eq!(
            claim_and_run(ledger, id, expiry, run())
                .await
                .unwrap()
                .status,
            ActionStatus::Failed
        );
        let reopened = open_recovery_ledger(dir.clone()).await.unwrap();
        for (id, end) in [(id, expiry), (Uuid::now_v7(), 0)] {
            let result = claim_and_run(reopened.clone(), id, end, run())
                .await
                .unwrap();
            assert_eq!(result.status, ActionStatus::Frozen);
            assert!(result.detail.unwrap().contains("prior outcome unknown"));
        }
        let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/previous-revision");
        let env: ravn_core::CommandEnvelope =
            serde_json::from_slice(&std::fs::read(fixtures.join("restart.json")).unwrap()).unwrap();
        let ring = remediation::load_pinned_keyring(&fixtures).unwrap();
        let upstream = remediation::Ledger::load(dir.join("command-ledger"));
        std::fs::remove_dir_all(dir.join("previous-revision")).unwrap();
        for (agent, status) in [
            (Uuid::now_v7(), ActionStatus::Rejected),
            (env.agent_id.0, ActionStatus::Failed),
        ] {
            let result = remediation::process_command(
                &env,
                agent,
                &ring,
                &upstream,
                chrono::Utc::now(),
                claim_and_run(
                    reopened.clone(),
                    env.command_id,
                    env.expires_at.timestamp(),
                    run(),
                ),
            )
            .await
            .unwrap();
            assert_eq!(result.status, status);
        }
        std::fs::remove_dir_all(dir).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
