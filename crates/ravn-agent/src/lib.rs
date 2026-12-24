//! Shared library surface of the Ravn agent.
//!
//! The `ravnd` binary keeps its operational modules (config, detection,
//! transport, buffer) private. Exposed here: [`inference`], so the model eval
//! harness (#38) benchmarks the *real* prompt and response parsing, and
//! [`enrollment`] and [`remediation`], the control-plane pull client shared with
//! the Kubernetes executor (#179).

pub mod enrollment;
pub mod inference;
pub mod remediation;
