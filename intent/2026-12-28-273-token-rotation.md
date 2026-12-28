---
status: approved
issue: 273
author: olafkfreund
---

# Intent: keep agent validation working across reviewer token rotation

## Problem

The chart gives the server a projected ServiceAccount token to call the Kubernetes TokenReview API. The server reads that file at startup and keeps sending the same bearer. Once Kubernetes rejects the old bearer, a healthy agent with a valid token can receive HTTP 401 from Ravn until the server restarts. The roadmap tracks this follow-up to #259 in [issue #273](https://github.com/olafkfreund/ravn-agents/issues/273).

## Proposed outcome

- **O1.** With a valid replacement reviewer token at the configured path, a running server can authenticate the same agent request across rotation, including concurrent requests.
- **O2.** Static reviewer credentials keep their existing precedence, and a failed review or unusable replacement grants no identity. Each validation makes at most two TokenReview calls.
- **O3.** Neither the server's reviewer token nor the agent token appears in Ravn logs or error diagnostics, including when Kubernetes rejects a request.

## Affected users and systems

Kubernetes agents submitting to the server's authenticated ingest endpoint, operators of the #259 Helm release, and other installations using file-backed TokenReview credentials.

## Constraints

Use the existing token path, CA, audience, RBAC and ingest allowlist. Preserve the JWKS-first ingest flow and its TokenReview rate limit. Rotation must work without a pod restart, a new Secret, or an operator-managed refresh schedule.

## Open questions

None.
