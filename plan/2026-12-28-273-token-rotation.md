---
status: draft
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

   - **Red first.** In the test module at `crates/ravn-server/src/config.rs:802`, add `token_review_rotated_file`. Use the existing private `Config::token_review_from_env` with an injected lookup, a temporary token file and a loopback Axum POST stub, following the listener pattern at `auth.rs:841`. Construct the validator from the resulting config as `main.rs:193` does today. This fixture must compile against the existing startup code. Use synthetic reviewer A/B and a distinct agent token. First validate with A. Atomically rename a B file over the configured path and make the stub return 401 for A and an authenticated identity for B. Call the **same validator** again. Require success and assert that the stub saw A on the first validation and A then B on the second, with identical agent token and audience. Keep assertions from printing bearer values. Record the behavioral failure of `cargo test -p ravn-server token_review_rotated_file` as `1 red` before editing production code. Today the second validation returns an error after one POST.
   - At `config.rs:196,603`, represent inline and file sources explicitly. Preserve URL gating, nonempty inline env precedence, CA and audience. File configuration retains the operator's path and the trimmed initial bearer. Reject unreadable, empty or invalid-header files at startup and refresh with a safe diagnostic. Implement redacted debug formatting for the credential source, since its containing config derives Debug.
   - At `auth.rs:214,243,276`, keep the inline source static. For a file, snapshot its cached bearer under a Tokio mutex, release the guard and POST. On HTTP 401 only, reacquire the guard. If the cache still holds the rejected bearer, asynchronously reopen the configured path, validate the contents and replace the cache only on a usable change. If a concurrent request already changed it, use that cached credential. Release the guard before sending. Retry only with a different bearer, once, using the existing endpoint, client, agent token and audience. Return the normal error on reread failure, denial or exhausted retry. Never log either credential, headers or bodies. Use safe error text for malformed responses and agent rejection, including when the remote `status.error` contains a token.
   - At `main.rs:193` pass the source to the shared validator. Adapt the inline constructor fixture at `api.rs:4438` and the red fixture to the final constructor. Preserve JWKS-first validation, the pre-review token bucket, the allowlist and ingest status handling at `api.rs:1219`. Add the remaining checks below alongside the existing config/auth tests.

## Post-merge

During the next normal server rollout, an operator can confirm that agent events continue to reach ingest across a projected-token rotation with the same server pod. Use event timestamps and pod restart counts. The deterministic acceptance checks run pre-merge.

## Tests

- Run `cargo test -p ravn-server token_review_rotated_file` before and after the fix. Require one matching test. After recovery, have the stub accept a third validation in a single B-authenticated POST.
- Run `cargo test -p ravn-server token_review` for the rotation and boundary cases. Synchronize two initial A requests before releasing their 401 responses. Require both to authenticate as the expected agent with exactly one B retry each and the next call to start with B. Use barriers or channels instead of sleeps.
- Cover inline plus an unusable file path (inline wins, single POST on 401), missing URL (disabled), missing credential and unreadable or blank startup file (startup error). After startup, an unchanged, unreadable, blank or invalid-header replacement gets no retry. Restoring a usable replacement recovers on the same instance. With a changed token and a second 401, require exactly two POSTs and no identity. A 403, transport failure, malformed response, or HTTP success with an unauthenticated agent must never trigger refresh or retry.
- Use synthetic markers for reviewer and agent. Make the stub echo them in a denial and malformed response. Check the full returned error, captured DEBUG rejection log (see the log writer at `auth.rs:863`) and reviewer config's Debug output. Require a known safe diagnostic in the capture so an empty log cannot pass.
- Run `cargo test -p ravn-server ingest_rate_limit_is_per_sender_and_after_auth` and `cargo fmt --all -- --check`. The focused stub tests need neither a Kubernetes cluster nor a database.

## Rollback

Revert the server change and redeploy the preceding server image. It reads the file once again, so restarting that version's pod reloads the current token if rotation interrupts ingest.

## Deviations

None yet.

## Evidence

Pending implementation. Record the baseline failure, passing step check and evidence for O1–O3 when run.

## Review triage

Pending the agy plan review and subsequent agy diff review.
