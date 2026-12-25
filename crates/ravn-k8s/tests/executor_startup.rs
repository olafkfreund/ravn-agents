//! The executor exits rather than run without its own agent token.

use std::process::Command;

fn refusal(cred_dir: &std::path::Path) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_ravn-k8s-executor"))
        .env_clear()
        .env("RAVN_EXECUTOR_ID", "018f0000-0000-7000-8000-000000000001")
        .env("RAVN_ENROLL_ENDPOINT", "http://127.0.0.1:1")
        .env("RAVN_CRED_DIR", cred_dir)
        .output()
        .expect("running ravn-k8s-executor");
    assert!(!out.status.success(), "the executor must not start");
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn exits_without_an_agent_token() {
    let dir = std::env::temp_dir().join(format!("ravn-executor-startup-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();

    let err = refusal(&dir);
    assert!(err.contains("not enrolled"), "no credentials: {err}");

    // An mTLS identity without a per-agent token is not enough either.
    let id = ravn_agent::enrollment::Identity::in_dir(&dir);
    for path in [&id.key_path, &id.cert_path, &id.ca_path] {
        std::fs::write(path, "x").unwrap();
    }
    let err = refusal(&dir);
    assert!(err.contains("no agent token"), "no token: {err}");

    std::fs::remove_dir_all(&dir).unwrap();
}
