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
use ravn_actuator::handle_command;
use ravn_agent::{enrollment, remediation};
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
            commands
                .clone()
                .dispatch(async move { Ok(handle_command(&executor, &ring, &env).await) })
        },
        POLL_SECS,
    )
    .await;
    Ok(())
}
