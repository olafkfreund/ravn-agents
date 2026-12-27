---
status: approved
issue: 254
author: olafkfreund
---

# Intent: approve or reject from chat, with a single-use callback bound to the proposal (#254)

From the gap review of 2026-12-25 (Wave C, G22, F3 in the earlier review).
Builds on #231 (outbound notifications) and #245 (operator role, second
approver). Refs #158.

## Problem

A remediation waiting for approval can be decided in two places only: the
portal and the gated MCP tool (`crates/ravn-mcp/src/tools.rs:490-542`). Both
need a bearer credential. The #231 notification that tells an operator a
proposal is waiting carries no way to act on it: the operator has to open
the portal, sign in and find the proposal.

Evidence, run on `feat/254-chat-approvals` at `5348fec`:

```text
$ sed -n 1201,1213p crates/ravn-server/src/api.rs | tr -s ' ' | tr '\n' ' '
fn is_public(path: &str) -> bool {  matches!(  path,  "/ready"  | "/metrics"  | "/enroll"
  | "/ingest"  | "/auth/config"  | "/api/system/health"  | "/webhooks/alertmanager"
  | "/webhooks/generic"  ) }
$ grep -rnE '"/chat|callback|chat_token' crates/ravn-server/src crates/ravn-server/migrations
crates/ravn-server/src/inference.rs:371:            "/chat/completions",
$ sed -n 306,315p crates/ravn-server/src/notify.rs | grep -oE '"[a-z_]+":' | tr '\n' ' '
"source": "kind": "severity": "host": "title": "event_id": "proposal_id": "occurred_at":
$ sed -n 317,324p crates/ravn-server/src/notify.rs | grep -oE 'header\("[A-Za-z]+"' | tr '\n' ' '
header("Priority" header("Tags"
$ grep -c "Slack" crates/ravn-server/src/notify.rs
0
$ sed -n 1327,1330p crates/ravn-server/src/api.rs | tr -s ' ' | tr '\n' ' '
const OPERATOR_ROUTES: [&str; 2] = [  "/api/remediations/{id}/approve",  "/api/remediations/{id}/reject", ];
```

So: no public callback route exists (the one `/chat` hit is the LLM
inference endpoint); the webhook body and the ntfy headers carry no action;
approve and reject are reachable only through the bearer-authenticated
`OPERATOR_ROUTES`. There is no Slack sink at all: #240 (a Slack sink, no
buttons) is still open.

A naive fix is dangerous. A link that approves on click is a bearer
credential in a chat message: link-preview bots fetch it, it can be replayed,
it can be used for a different proposal than the one shown, and it can
bypass the two-person rule and the freeze.

## Proposed outcome

- **O1.** With the feature not configured (the default), notifications are
  unchanged and the callback endpoint answers 404 without a database lookup.
- **O2.** A proposal notification to a sink that names an approver carries
  an Approve and a Reject action for that proposal; a sink without an
  approver carries none; the server stores only a digest of each token and
  never logs one.
- **O3.** A valid callback decides its own proposal exactly once, recorded as
  `chat:<approver>`; a reused, expired, unknown or mismatched token changes
  nothing, and of concurrent uses of one token exactly one succeeds.
- **O4.** Every check of the portal approval applies to a chat decision
  (freeze, proposal expiry, changed template, signed command), and a chat
  approval can never be one of the two approvals that
  `RAVN_SECOND_APPROVER_TIER` requires.
- **O5.** Unauthenticated callers are throttled, and a malformed callback
  body is refused before any database lookup.
- **O6.** The example routing file and the docs say how to turn it on, what
  the link holder can do, and that Slack buttons wait for #240.

## Affected users and systems

- `ravn-server`: `notify.rs` (sink config, delivery), `api.rs` (a public
  callback route, the approve and reject handlers), `db.rs` and one new
  migration, `main.rs` (wiring), `state.rs` (one flag).
- Operators who receive ntfy or webhook notifications; the admin who writes
  `RAVN_NOTIFY_FILE`.
- No agent, actuator, portal, Helm or NixOS change: the feature lives in the
  existing routing file.

## Constraints

- Off by default; turning it on needs an explicit callback URL and a named
  approver per sink. Fail closed: a sink with no approver gets no actions.
- The decision must go through the same code as the portal: roles, freeze,
  expiry (#208), template version check, the signed command, the row lock
  and the two-person rule (#245).
- Tokens: single use, short expiry, bound to the proposal, the action and
  the approver; only a digest at rest; never in a URL, a log line or an
  error message. A GET must never decide anything (link unfurlers).
- No new dependency. No change to the command-signing key or its domain.
- Redaction and the never-log rules of #231 stay.

## Open questions

None for the owner. The owner delegated open decisions to the manager; the
lead settled them with the safest small option, recorded in the spec:
an opaque random token with a database row instead of an HMAC or Ed25519
signature (D2), the sink as the chat-user-to-identity map (D7), chat
approvals barred from two-person tiers (D8), a 15-minute expiry (D3), and
Slack interactive buttons deferred until #240 ships a Slack sink (D10).
