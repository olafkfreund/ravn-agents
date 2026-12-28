---
status: approved
issue: 273
author: olafkfreund
intent: intent/2026-12-28-273-token-rotation.md
---

# Spec: refresh the reviewer credential after a Kubernetes HTTP 401

## Design

At baseline `3178750`, `deploy/helm/ravn/templates/server.yaml` mounts the read-only `kube-api-access` projected volume in the server container and requests `expirationSeconds: 3607`. It sets `RAVN_INGEST_TOKENREVIEW_TOKEN_FILE` to `/var/run/secrets/kubernetes.io/serviceaccount/token`. Pod-wide automount is disabled. The chart already supplies the rotating file.

1. **Retain the credential source.** In `config.rs`, keep the existing selection order (URL unset disables TokenReview, inline token first, otherwise file required). For file mode keep the configured pathname and the initially read, trimmed bearer. Fail startup on an unreadable or blank file. An inline value stays static even if a file is also configured. Give credential-bearing configuration redacted debug formatting.
2. **Retry once after HTTP 401 in file mode.** In `auth.rs`, POST using a snapshot of the current reviewer bearer. Only an HTTP 401 from the Kubernetes API triggers refresh. Reopen the original pathname so projected-volume replacements are visible, trim the contents and require a nonempty, header-usable value. If the bearer changed, retry the same POST once with it. Use the same HTTP client, URL, CA, agent token in `spec.token`, and audience. A successful TokenReview response with `authenticated: false` is an agent denial. A 403, network error or malformed response also ends the call. An unchanged bearer, failed file read or second 401 ends validation without an identity. A later validation may try again.
3. **Share refreshes across requests.** The validator already lives in an `Arc`. In file mode protect the cached bearer with a Tokio mutex. Snapshot it before each initial POST. On a 401, acquire the mutex and compare the rejected bearer to the current cache. If another call refreshed it, use that value for the one retry. Otherwise serialize the asynchronous file read and cache replacement under that lock. Publish only a successfully read, usable value. Release the lock before either network call. A delayed 401 cannot restore an older cache entry.
4. **Keep both credentials out of diagnostics.** The ingest handler debug-logs validator errors. Return fixed rejection or parse reasons and HTTP status codes. Discard free-form TokenReview `status.error`, which currently reaches that log and could echo a token. Exclude request headers, bodies, token file contents and raw response text from traces and error chains.

## Alternatives rejected

- **Check mtime on every review and reread on change.** This adds filesystem access on healthy requests. Checking only mtime can miss replacements with equal timestamps. A 401 already signals when the accepted credential needs attention.
- **Periodically refresh.** Polling introduces a background task and an interval during which a retired bearer can still fail validation. A bounded retry recovers within the request that encounters retirement.

## Risks

The first review using a retired bearer costs one extra API round trip. Concurrent calls already in flight can each receive a 401, but share the refreshed value and each has one retry. A missing or invalid file denies affected requests until the operator or kubelet restores it. The existing limiter in `api.rs` still runs before the logical validation, bounding attempts to two POSTs per admitted request.

## Verification

- O1: Use one validator and a loopback TokenReview endpoint. Atomically replace the token file, retire the old bearer at the stub, and require the same validation to send the new bearer and return the agent identity. Synchronize concurrent old-bearer 401s and check that subsequent calls use the replacement immediately.
- O2: Count requests for inline precedence, unchanged/unreadable/blank files, a second 401, a 403 and a successful HTTP response denying the agent. Check startup file errors, recovery after restoring the file and the existing ingest limiter test.
- O3: Put distinct synthetic token markers in both roles and in a rejected response's error text. Exercise the logged error path, including malformed response data, and check captured debug logs, errors and credential debug formatting for either marker.
