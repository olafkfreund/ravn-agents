---
status: approved
issue: 273
author: olafkfreund
spec: spec/2026-12-28-273-token-rotation.md
tiers:
  1: "heavy — authentication, credential secrecy and concurrent refresh at the Kubernetes TokenReview boundary"
coders:
  1: codex # Owner requested implementation through agent-mcp with Codex.
reviewers:
  - agy (plan) # Owner requested a plan review.
  - agy (diff) # Owner requested a diff review.
files:
  - intent/2026-12-28-273-token-rotation.md
  - spec/2026-12-28-273-token-rotation.md
  - plan/2026-12-28-273-token-rotation.md
  - crates/ravn-server/src/config.rs
  - crates/ravn-server/src/auth.rs
  - crates/ravn-server/src/main.rs
  - crates/ravn-server/src/api.rs
dependencies: []
---

# Plan: handle rotation of the server's TokenReview credential (#273)

At `3178750` the chart projects the reviewer token at `/var/run/secrets/kubernetes.io/serviceaccount/token` with a requested lifetime of 3607 seconds. The validator keeps its startup bearer indefinitely. Refresh the cache on a Kubernetes HTTP 401 and retry once with a changed credential. This keeps the ordinary successful path free of filesystem I/O and avoids a polling task or mtime assumptions.

## Done when

| Outcome | Proven by | When |
|---|---|---|
| O1 A running server authenticates the same agent request across file rotation, including concurrent requests | Loopback stub verifies the replacement Authorization header, unchanged agent identity and body, bounded concurrent retries and reuse on the next call | pre-merge |
| O2 Static credentials retain precedence, failures grant no identity and each validation sends at most two POSTs | Source selection, startup, failure/recovery and request-count tests plus existing ingest limiter test | pre-merge |
| O3 Reviewer and agent credentials stay out of logs and error diagnostics | Sentinel checks on captured debug output, error chains and credential debug formatting | pre-merge |

## Steps

1. **Refresh and test the file-backed reviewer credential** → verify by `cargo test -p ravn-server token_review` and the existing ingest test listed below.
   Deps: none.
   Traps: The reviewer authenticates the HTTP POST. The agent token is the subject in its JSON body. HTTP 401 from Kubernetes and HTTP success with `authenticated: false` have different meanings. Projected tokens can change file identity behind a stable path.
   Skills: none.

   - **Red first.** In the test module at `crates/ravn-server/src/config.rs:802`, add `token_review_rotated_file`. Use the existing private `Config::token_review_from_env` with an injected lookup, a temporary projected-volume directory and a loopback Axum POST stub, following the listener pattern at `auth.rs:841`. Construct the validator from the resulting config as `main.rs:193` does today. This fixture must compile against the existing startup code. Use synthetic reviewer A/B and a distinct agent token. Create generation directories A and B containing their respective token files, with symlinks `token -> ..data/token` and `..data -> A`. Configure the validator with the stable `token` path and first validate with A. Create a sibling symlink `..data_tmp -> B`, atomically rename it over `..data` and make the stub return 401 for A and an authenticated identity for B. Call the **same validator** again. Require success and assert that the stub saw A on the first validation and A then B on the second, with identical agent token and audience. Keep assertions from printing bearer values. Record the behavioral failure of `cargo test -p ravn-server token_review_rotated_file` as `1 red` before editing production code. Today the second validation returns an error after one POST.
   - At `config.rs:196,603`, represent inline and file sources explicitly. Preserve URL gating, nonempty inline env precedence, CA and audience. File configuration retains the operator's path and the trimmed initial bearer. Reject unreadable, empty or invalid-header files at startup and refresh with a safe diagnostic. Implement redacted debug formatting for the credential source, since its containing config derives Debug.
   - At `auth.rs:214,243,276`, keep the inline source static. For a file, snapshot its cached bearer under a Tokio mutex, release the guard and POST. On HTTP 401 only, reacquire the guard. If the cache still holds the rejected bearer, clone the configured path and reopen it with `tokio::task::spawn_blocking(move || std::fs::read_to_string(path)).await` using the existing Tokio features, validate the contents and replace the cache only on a usable change. If a concurrent request already changed it, use that cached credential. Release the guard before sending. Retry only with a different bearer, once, using the existing endpoint, client, agent token and audience. Return the normal error on reread failure, denial or exhausted retry. Never log either credential, headers or bodies. Map response decoding failures to a fresh fixed error with `.map_err(|_| anyhow::anyhow!("parsing TokenReview response"))?` so the decoder source cannot expose response values. Discard remote `status.error` and return a fixed agent rejection reason.
   - At `main.rs:193` pass the source to the shared validator. Adapt the inline constructor fixture at `api.rs:4438` and the red fixture to the final constructor. Preserve JWKS-first validation, the pre-review token bucket, the allowlist and ingest status handling at `api.rs:1219`. Add the config and validator checks below alongside their existing tests. Exercise the rejection log through the ingest handler in the API tests.

## Post-merge

During the next normal server rollout, an operator can confirm that agent events continue to reach ingest across a projected-token rotation with the same server pod. Use event timestamps and pod restart counts. The deterministic acceptance checks run pre-merge.

## Tests

- Run `cargo test -p ravn-server token_review_rotated_file` before and after the fix. Require one matching test. After recovery, have the stub accept a third validation in a single B-authenticated POST.
- Run `cargo test -p ravn-server token_review` for the rotation and boundary cases. Synchronize two initial A requests before releasing their 401 responses. Require both to authenticate as the expected agent with exactly one B retry each and the next call to start with B. Use barriers or channels instead of sleeps.
- Cover inline plus an unusable file path (inline wins, single POST on 401), missing URL (disabled), missing credential and unreadable or blank startup file (startup error). After startup, an unchanged, unreadable, blank or invalid-header replacement gets no retry. Restoring a usable replacement recovers on the same instance. With a changed token and a second 401, require exactly two POSTs and no identity. A 403, transport failure, malformed response, or HTTP success with an unauthenticated agent must never trigger refresh or retry.
- Use synthetic markers for reviewer and agent. Have the stub echo both in a denial and in a wrong-type string for the boolean `status.authenticated`. For both cases check the full validator error chain for either marker, and check the reviewer config’s Debug output. In an `api.rs` test named with the `token_review` prefix, attach the stub-backed validator to `test_state(dead_pool()).await` and POST to `/ingest` with the agent marker. Capture the handler’s existing DEBUG output with a test-local writer (see `auth.rs:863`) and a DEBUG-level subscriber. For each response require HTTP 401 and the log message `TokenReview rejected token`, and assert that neither marker appears in the capture.
- Run `cargo test -p ravn-server ingest_rate_limit_is_per_sender_and_after_auth` and `cargo fmt --all -- --check`. The focused stub tests need neither a Kubernetes cluster nor a database.

## Rollback

Revert the server change and redeploy the preceding server image. It reads the file once again, so restarting that version's pod reloads the current token if rotation interrupts ingest.

## Deviations

None.

## Evidence

- 1 red: `cargo test -p ravn-server token_review_rotated_file` → 1 test ran and failed at the second validation: `rotated reviewer should authenticate` (0 passed, 1 failed).
- 1: `cargo test -p ravn-server token_review` → 10 passed, including projected-file rotation, concurrent refresh, failure boundaries and ingest log redaction.
- 1: `cargo test -p ravn-server ingest_rate_limit_is_per_sender_and_after_auth` → 1 passed.
- 1: `cargo fmt --all -- --check` → passed.
- 1: `cargo clippy --workspace --all-targets -- -D warnings` → passed.
- 1: `cargo test --workspace` → 716 passed, 0 failed, 112 ignored.
- O1: `cargo test -p ravn-server token_review_rotated_file` → 1 passed. The same validator sent reviewer generations A, A, B, B across three successful validations with the same agent identity, token and audience.
- O1: `cargo test -p ravn-server token_review` → the synchronized requests each retried once with B. The delayed 401 reused B after the file was removed, and the next request started with B.
- O2: `cargo test -p ravn-server token_review` → inline precedence, startup failures, unusable replacements, recovery, second 401, 403, redirect, transport failure, malformed response and agent denial passed the identity and request-count checks.
- O2: `cargo test -p ravn-server ingest_rate_limit_is_per_sender_and_after_auth` → 1 passed, covering the pre-review limit and JWKS bypass.
- O3: `cargo test -p ravn-server token_review` → both echoed markers were absent from the validator error chains and captured DEBUG rejection logs for both ingest 401s. Inline and file configuration Debug output passed the marker checks.

## Review triage

- agy-plan r1: 4 findings
- agy-plan r1 F1 Tokio file read uses the existing blocking pool => fixed (plan step 1)
- agy-plan r1 F2 Capture the rejection log through the ingest handler => fixed (plan step 1)
- agy-plan r1 F3 Discard the response decoder error source => fixed (plan step 1)
- agy-plan r1 F4 Exercise an atomic projected-volume `..data` symlink swap => fixed (plan step 1)
- agy-diff r1: 0 findings
