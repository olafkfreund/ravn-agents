//! Shared library surface of the Ravn agent.
//!
//! The `ravnd` binary keeps its operational modules (config, detection,
//! transport) private. Exposed here: [`inference`], so the model eval
//! harness (#38) benchmarks the *real* prompt and response parsing,
//! [`enrollment`] and [`remediation`], the control-plane pull client shared with
//! the Kubernetes executor (#179), and [`buffer`], the outbox and its drain,
//! shared with the `ravn-k8s` publishers (#202).

pub mod buffer;
pub mod enrollment;
pub mod inference;
pub mod remediation;
