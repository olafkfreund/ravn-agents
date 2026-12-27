---
status: approved
issue: 254
intent: intent/2026-12-27-254-chat-approvals.md
---

# Spec: approve or reject from chat, with a single-use callback bound to the proposal (#254)

## Root cause (proven)

No chat path exists. `is_public` (`crates/ravn-server/src/api.rs:1201-1213`)
has no callback route; approve and reject exist only as the
bearer-authenticated `OPERATOR_ROUTES` (`api.rs:1327-1330`); the #231 webhook
body (`notify.rs:306-315`) and ntfy headers (`notify.rs:317-324`) carry no
action; there is no Slack sink (#240 open). The commands and output are in
the intent.

## Design

### D1. Off by default, configured in the routing file

`RAVN_NOTIFY_FILE` (`notify.rs:31-56`) gains:

- a top-level `chat_callback_url` (optional): the public URL of
  `POST /chat/callback` as the phone or bot reaches it, e.g.
  `https://ravn.example.com/chat/callback`. It must parse as a URL, be
  `https`, or `http` on a loopback host (`is_loopback`, `notify.rs:198-208`),
  and contain no `,` or `;` (they would split the ntfy `Actions` header).
- an `approver` field on a `[[sink]]` (optional, non-empty): the identity
  the sink's reader acts as.

Load errors, naming the sink and never the URL: `approver` without
`chat_callback_url`; an empty `approver`; a bad `chat_callback_url`.
`NotifyConfig::chat_enabled()` is true when the URL is set and at least one
sink has an approver. `AppState` gains `chat_callbacks: bool` from it
(false without `RAVN_NOTIFY_FILE`). No new environment variable, no Helm or
NixOS change.

### D2. Token: opaque random, digest at rest

A token is `ravn_crypto::new_agent_token()` (`crates/ravn-crypto/src/lib.rs:31-35`:
256 bits from `OsRng`, 64 hex characters). The database stores only
`ravn_crypto::agent_token_hash(token)` (SHA-256, `lib.rs:38-40`), as agent
tokens already are. The binding lives in the row, not in the token: single
use needs a row anyway, and a row needs no signing key.

### D3. One table, one migration

`crates/ravn-server/migrations/0019_chat_tokens.sql`:

```sql
-- Single-use chat approval tokens (#254). Only the SHA-256 of a token is stored.
CREATE TABLE chat_tokens (
    token_hash          BYTEA       PRIMARY KEY,
    proposal_id         UUID        NOT NULL,
    proposal_created_at TIMESTAMPTZ NOT NULL,
    action              TEXT        NOT NULL CHECK (action IN ('approve', 'reject')),
    approver            TEXT        NOT NULL,
    expires_at          TIMESTAMPTZ NOT NULL,
    used_at             TIMESTAMPTZ
);
CREATE INDEX chat_tokens_expires_at_idx ON chat_tokens (expires_at);
```

Expiry: `CHAT_TOKEN_TTL_SECS = 900` (15 minutes), a constant. Rows expired
for over a day are deleted at the next mint (bounded growth, #193).

### D4. Minting, in the delivery worker

Only for a `Kind::Proposal` notification to a sink with an approver, when
chat is enabled. `Delivery` (`notify.rs:259-263`) gains `pool:
Option<PgPool>` and `chat_url: Option<reqwest::Url>`; `channel()`
(`notify.rs:265`) takes the pool. Before `deliver`, the worker calls
`db::mint_chat_tokens(pool, proposal_id, approver, ttl) ->
anyhow::Result<Option<(String, String)>>` (approve, reject), one
transaction:

1. `DELETE FROM chat_tokens WHERE expires_at < now() - interval '1 day'`.
2. Twice (approve, reject): `INSERT INTO chat_tokens (...) SELECT $hash,
   proposal_id, proposal_created_at, $action, $approver, now() + $ttl
   FROM remediation_records WHERE proposal_id = $1 AND decision_state =
   'pending'`. The created-at comes from the record row itself.
3. Zero rows inserted (decided or gone): `Ok(None)`.

`Ok(None)` or `Err` sends the notification without actions (`Err` logs a
warning without the token). Minting stays out of `Notifier::notify`, which
runs on the ingest path and must never wait.

### D5. Delivery format

- ntfy: an `Actions` header, ntfy's short form (default method of an `http`
  action is POST):
  `http, Approve, <url>, method=POST, body=<approve>, clear=true; http, Reject, <url>, method=POST, body=<reject>, clear=true`.
  The ntfy app sends the POST itself; there is no link to unfurl.
- webhook: a `callback` object, present only when tokens were minted:
  `"callback": {"url": "<url>", "approve": "<token>", "reject": "<token>"}`.
  The receiver POSTs one token as the body to `url`.

The token travels only in the outbound request. `Sink` keeps no `Debug`;
error paths keep `without_url()` and print no body.

### D6. The callback

`POST /chat/callback`, listed in `is_public`, body = the token (text,
trimmed). In order:

1. `chat_callbacks` false → 404, no database access.
2. Body not exactly 64 lowercase hex characters → 400, no database access.
3. `auth_throttle.take(peer)` false → 429 (peer read as in `auth_mw`,
   `api.rs:1351-1354`, with the same fallback).
4. `db::consume_chat_token(pool, hash)`: one statement, atomic single use,
   and the binding to the record checked on the stored column, never in
   Rust:

   ```sql
   UPDATE chat_tokens t SET used_at = now()
   FROM remediation_records r
   WHERE t.token_hash = $1 AND t.used_at IS NULL AND t.expires_at > now()
     AND r.proposal_id = t.proposal_id
     AND r.proposal_created_at = t.proposal_created_at
   RETURNING t.proposal_id, t.action, t.approver
   ```

   No row → 403 `invalid, expired or used token` (one message for every
   cause: no oracle). A row → refund the throttle token.
5. `approve` → `approve_as(&state, proposal_id, format!("chat:{approver}"))`;
   `reject` → `reject_as(...)` with the same actor (D7, D8).

GET and other methods get axum's 405. The token is consumed before the
decision; a decision that then fails (frozen, expired, refused) leaves it
used: fail closed, the operator uses the portal. Log line at info: proposal,
action, approver, outcome; never the token.

### D7. Same approve path; the sink is the identity map

`approve_remediation` and `reject_remediation` (`api.rs:636-702`) lose their
bodies to `async fn approve_as(state: &AppState, id: Uuid, actor: String) ->
Response` and `async fn reject_as(state: &AppState, id: Uuid, actor: String)
-> Response`; the API handlers call them with `principal.actor()`, unchanged
in behaviour. The chat callback calls them with `chat:<approver>`. So the
freeze, the proposal expiry (#208), the template version check
(`loaded_template`), the signed command, the row lock and the transition
history are the portal's own code.

The chat user is mapped to a Ravn identity by the routing file: the admin
who writes `approver = "alice@example.com"` on a sink grants that sink's
reader the right to decide as `chat:alice@example.com`, an operator right.
The identity comes from the token row, never from the request. A sink
without `approver` gets no tokens: unmapped is refused by construction.

### D8. Separation of duties: chat never counts toward two approvers

`db::approve_remediation` (`db.rs:1595`) already refuses any actor that does
not start with `user:` where two approvers are needed
(`Decided::NamedApproverRequired`, 403), before it records a first approval.
The `chat:` prefix therefore bars chat from both approvals at or above
`RAVN_SECOND_APPROVER_TIER`, with no new code: a chat link is a bearer
credential, like the shared tokens that rule already excludes. Rejecting
from chat stays allowed at every tier (it is the safe direction). The
Approve action is still sent for such proposals; the callback answers 403
`two named users must approve this; a shared token cannot`.

### D9. Throttle and size

The existing `auth_throttle` (per-IP token bucket, IPv6 /64) guards the one
database lookup, as for agent credentials. The 400 check bounds work before
it. A 256-bit token cannot be guessed; the throttle is for load.

### D10. Slack: deferred to after #240

There is no Slack sink to post buttons from (#240, open, scoped to a plain
`text` webhook without buttons). Slack interactive buttons need a Slack app
with an interactivity URL, `X-Slack-Signature` verification (HMAC-SHA256 of
`v0:<timestamp>:<body>` with the signing secret, timestamp within 5
minutes) and a Slack user id to Ravn identity map. That is a follow-up
issue once #240 lands; it reuses D3, D6 step 4 and D7, with the token as the
button `value` and the approver bound to the mapped Slack user.

## Alternatives rejected

- **HMAC- or Ed25519-signed tokens** (the issue's wording). Single use needs
  a database row regardless; once a row exists it carries the binding, and a
  signature only adds a secret to provision, rotate and keep out of logs.
  Reusing the command-signing key (`ravn-crypto`) would put chat tokens in
  the same trust domain as agent commands. Rejected for the opaque random
  token plus row (D2, D3).
- **Links that act on GET.** Slack, Teams and mail scanners fetch links to
  preview them; a GET would approve. POST only.
- **Token in the URL.** URLs land in proxy and access logs. The token goes in
  the body.
- **A confirmation web page for GET.** Needed only for receivers that can
  only open links; the ntfy app POSTs, and a webhook receiver is a bot that
  can POST. Not built; a follow-up if someone needs it.
- **Portal sign-in behind the link** (OIDC, then the token). Strongest
  identity, but it is the portal flow with extra steps and defeats approving
  from a phone notification.
- **Chat as a named approver for the two-person rule.** Two links can land
  in one shared channel; one person could then click both. Barred (D8).
- **Minting in `Notifier::notify`.** It runs on the ingest path without
  I/O by design (#231). Minted in the worker (D4).
- **Skipping the Approve action at two-person tiers.** Needs the tier and
  the setting in the worker; the callback already refuses it (D8).
- **A configurable expiry.** One more knob; 15 minutes matches a paging
  response window, and the portal remains for anything later.

## Risks

- **The sink is the trust boundary.** Whoever can read the sink's topic or
  the webhook receiver's output can decide as its approver for 15 minutes.
  Docs say: use a private ntfy topic with an access token, one approver per
  sink, and an https callback. The ntfy server sees the tokens.
- **Public endpoint.** `/chat/callback` is reachable without credentials;
  it answers 404 when off, refuses bad bodies before the database and is
  throttled per IP. Behind a reverse proxy every caller may share one IP;
  the same holds for agent lookups today.
- **Burned tokens.** A decision refused after the token is consumed (freeze,
  expiry) leaves it used. Fail closed; the portal still works.
- **Migration.** One new table, no change to existing ones. An older binary
  refuses to start on an applied migration it does not know (see Rollback in
  the plan).
- **No re-check of group membership.** The routing file asserts the
  approver's right; removing the `approver` line and restarting revokes it.
  Tokens already sent expire within 15 minutes, and freezing the fleet
  (`PUT /api/control`) stops every approval at once.

## Verification

- O1: unit test `chat_off_sends_no_actions` (a file without
  `chat_callback_url` delivers the #231 body and headers unchanged, no
  `Actions` header, no `callback` key); live test `chat_callback_off_is_404`
  (a valid minted token, `chat_callbacks: false` → 404 and the row stays
  unused).
- O2: unit tests `chat_config_is_checked` (each load error of D1),
  `ntfy_carries_actions` and `webhook_carries_callback` (the #231 `capture`
  listener, `notify.rs:438-460`, records the request), and
  `unmapped_sink_gets_no_actions`; live test `mint_stores_only_digests`
  (the table holds the SHA-256, not the token; a decided proposal mints
  nothing).
- O3: live tests `chat_callback_approves_once` (approve, then the same token
  → 403 and the record unchanged; transition actor `chat:<approver>`),
  `chat_callback_rejects`, `chat_token_expired_or_unknown` (403, nothing
  changed), `chat_token_bound_to_record` (a row whose `proposal_created_at`
  differs from the record → 403) and `chat_token_single_use_concurrent`
  (8 concurrent POSTs of one token: one 200, seven 403, one command
  queued).
- O4: live tests `chat_callback_respects_freeze` (423),
  `chat_callback_respects_expiry` (409) and
  `chat_cannot_be_a_second_approver` (with `second_approver = guarded` a
  guarded proposal: chat approve → 403, no `first_approval` transition;
  after a portal `user:` first approval, chat approve → 403, still pending;
  chat reject → 200); the existing approve and rbac tests pass unchanged.
- O5: live test `chat_callback_bad_body_and_throttle` (a 63-character or
  non-hex body → 400 with no row consumed; after the burst of 20 failed
  lookups from one IP → 429).
- O6: `grep` for `chat_callback_url`, `approver` and `#240` in
  `examples/notify.toml`, `docs/architecture.md` and `docs/upgrading.md`;
  `scripts/techdocs-sync.sh` then `git status --short docs-techdocs` shows
  only the synced copies of the changed docs (the TechDocs CI drift check).
