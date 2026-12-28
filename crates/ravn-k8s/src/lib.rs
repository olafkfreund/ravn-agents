//! Shared internals for the Ravn Kubernetes binaries.
//!
//! Three binaries build on this crate:
//! - `ravn-controller` (#55) — a cluster-wide Deployment that watches core/v1
//!   Events for workload failures ([`mapping`] + [`watcher`]) and polls object
//!   status for faults that raise no Event ([`health`], #248);
//! - `ravn-node-agent` (#56) — a DaemonSet that watches its own Node's status
//!   conditions ([`node`]);
//! - `ravn-k8s-executor` (#146) — pulls signed [`ravn_core::CommandEnvelope`]s
//!   from the control plane over HTTP (`ravn_agent::remediation`, #179),
//!   re-verifies Ed25519 signatures, and executes typed K8s capabilities
//!   ([`executor`]).
//!
//! All three reuse [`config`] (env-driven settings) and classify with
//! `ravn_core::kube_severity_for_reason` so signals stay consistent across
//! sources. The controller and the node-agent queue every event in the outbox
//! they share with `ravnd` (`ravn_agent::buffer`) until the control plane has
//! it ([`publish`], #202).

pub mod config;
pub mod evidence;
pub mod executor;
pub mod health;
pub mod http;
pub mod logs;
pub mod mapping;
pub mod metrics;
pub mod nats;
pub mod node;
pub mod publish;
pub mod watcher;
