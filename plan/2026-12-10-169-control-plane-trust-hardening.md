---
status: approved
issue: 169
spec: spec/2026-12-10-169-control-plane-trust-hardening.md
coders:
  1: codex   # independent within PR A (no deps), passes its own tests alone; owner asked for Codex
  2: agy     # independent within PR A (no deps), passes its own handler tests alone; owner asked for agy
  4: codex   # heavy and long (token helpers, enrollment, migration); owner asked for Codex
  5: codex   # heavy and long; same Codex session as step 4 (resume) to keep context
  6: agy     # independent once 4 is done (agent crate only); owner asked for agy
  7: codex   # heavy migration with backfill and triggers; owner asked for Codex
  8: codex   # heavy and long (transactions, concurrency); same session as 7
  9: codex   # heavy (kill switch, ordering); same session as 7-8
  10: agy    # independent once 8-9 land (portal only); owner asked for agy
tiers:
  1: "heavy — security: startup auth gate and NixOS token options"
  2: "heavy — secrets: redaction, atomic 0600 write"
  3: "heavy — security policy guardrail, small (manager)"
  4: "heavy — credential issuance and storage, migration 0006"
  5: "heavy — authentication and authorization of agent routes"
  6: "heavy — agent credential storage and fallback"
  7: "heavy — migration with backfill, triggers, stop-the-world cutover"
  8: "heavy — concurrency: atomic approval, durable queue, DB dedup, audit"
  9: "heavy — kill switch and freeze, versioned cross-replica state"
  10: "standard — portal UI over the new endpoints; build + manual authenticated check"
  11: "light — documentation and release note (manager)"
reviewers:
  - codex   # plan review (agent-team default plan reviewer)
  - claude  # diff review per PR: implementers are Codex and agy, so a fresh Claude (opus) reviews
files:
  - plan/2026-12-10-169-control-plane-trust-hardening.md
  - spec/2026-12-10-169-control-plane-trust-hardening.md   # amendments A1-A12
  - crates/ravn-server/src/config.rs
  - crates/ravn-server/src/main.rs
  - crates/ravn-server/src/api.rs
  - crates/ravn-server/src/auth.rs
  - crates/ravn-server/src/state.rs
  - crates/ravn-server/src/command.rs
  - crates/ravn-server/src/remediation.rs
  - crates/ravn-server/src/policy.rs
  - crates/ravn-server/src/db.rs
  - crates/ravn-server/src/metrics.rs
  - crates/ravn-server/src/knowledge.rs   # only if the approver string needs formatting
  - crates/ravn-server/migrations/0006_agent_tokens.sql
  - crates/ravn-server/migrations/0007_commands_control_audit.sql
  - crates/ravn-server/tests/**           # live Postgres tests
  - crates/ravn-crypto/src/lib.rs         # agent token generate/hash helpers
  - crates/ravn-crypto/Cargo.toml         # sha2
  - Cargo.lock
  - crates/ravn-core/src/enrollment.rs
  - crates/ravn-agent/src/enrollment.rs
  - crates/ravn-agent/src/remediation.rs
  - crates/ravn-agent/src/config.rs
  - crates/ravn-agent/src/main.rs
  - portal/src/pages/Settings.tsx
  - portal/src/pages/Remediations.tsx
  - portal/src/lib/**                     # API client helpers and types
  - docker-compose.yml
  - demo/docker-compose.airgapped.yml
  - dist/docker-compose/docker-compose.quickstart.yml
  - flake.nix                             # demo container + reference control-plane configs only
  - nixos/modules/control-plane.nix
  - nixos/configurations/airgapped.nix
  - policy/example.toml
  - policy/dev.toml
  - README.md
  - docs/architecture.md
  - docs/host-quickstart.md
  - docs/airgapped-install.md
  - docs/roadmap.md
  - docs/upgrading.md                     # new: release note, upgrade order, rollback
dependencies:
  - crates/ravn-crypto/Cargo.toml         # adds sha2 0.10 (already in Cargo.lock via ed25519-dalek)
  - Cargo.lock
---

# Plan: Control-plane trust-chain hardening

Issue #169, part of epic #158. Implements the spec, including its amendments
A1–A12 from the round-1 plan review. Everything needed to implement is in this
file.

## Approved decisions (carried from the spec)

- **Delivery:** three PRs, strictly sequential. **PR A** = steps 1–3 (O1, O5,
  O6) on `fix/169-control-plane-trust-hardening`. **PR B** = steps 4–6 (O2),
  branched from main after PR A merges. **PR C** = steps 7–10 (O3, O4, O7, O8),
  branched after PR B merges. Step 11's sections land with the PR they document.
- **Principal.** `auth_mw` (`api.rs:649`) inserts a `Principal` extension:
  `User { subject, role }` (OIDC; subject = `email`, else `preferred_username`,
  else `sub`), `Token { name: "admin-token" | "viewer-token", role }`,
  `Agent { id }`, `Insecure` (dev mode, acts as admin). `UserAuth::authorize`
  (`auth.rs:213`) also returns the subject. An `Agent` principal may call only
  the agent routes; human principals may not call them (except
  `GET /command-keys`). Actor strings: `user:<subject>`, `token:admin-token`,
  `agent:<uuid>`, `policy:auto`, `insecure`, `backfill`.
- **O1.** Non-loopback bind + no admin/viewer token + no user OIDC → startup
  error naming the fixes, unless `RAVN_INSECURE_NO_AUTH=1` (then `WARN` at
  startup and every 10 min). Loopback without auth stays allowed. The server
  also reads `RAVN_ADMIN_TOKEN_FILE`/`RAVN_VIEWER_TOKEN_FILE`. NixOS module:
  `adminTokenFile`, `viewerTokenFile` (via `LoadCredential`), `insecureNoAuth`,
  and an assertion. Shipped configs: `flake.nix` demo container →
  `insecureNoAuth = true`; `flake.nix` reference control plane and
  `nixos/configurations/airgapped.nix` → `adminTokenFile`; quickstart compose →
  `RAVN_ADMIN_TOKEN: ${RAVN_ADMIN_TOKEN:?set RAVN_ADMIN_TOKEN}`; dev compose
  files → `RAVN_INSECURE_NO_AUTH: "1"`. Helm does not deploy the server.
- **O2.** `/enroll` issues a random 32-byte token (hex), returned once in
  optional `EnrollResponse.agent_token`; SHA-256 stored in
  `agents.agent_token_hash` (unique index). If the agent ID already has a hash,
  `/enroll` also requires the current agent token (`X-Ravn-Agent-Token`), else
  401; deleting the agent clears the hash. Every agent request looks the hash
  up in Postgres (authoritative, no cache). Agent routes require
  `Agent { id }` matching the path, else 403. Result POST also requires
  `result.command_id == {cmd}` and that `remediation_records.command_id = {cmd}`
  has `agent_id = {id}` (PR B; PR C reads `remediation_commands`).
  `RAVN_LEGACY_AGENT_AUTH=1` (default off) admits the admin static token on
  agent routes with a `WARN` once per agent per hour. A `WARN` is logged when a
  bearer for a known agent ID fails. With auth disabled, agent routes stay
  open. Agent: stores `agent-token` (0600), re-enrolls once at startup if it
  has a cert but no token, sends the token as bearer on the three routes, and
  on a 401 retries that call once with `RAVN_API_TOKEN`. Limit (documented): a
  bootstrap-token holder can still enroll new agent IDs (S7).
- **O3.** `remediation_commands (command_id uuid PK, proposal_id uuid UNIQUE,
  proposal_created_at, agent_id, envelope jsonb, created_at, expires_at,
  last_delivered_at, delivery_count int default 0, completed_at, outcome text)`.
  Approve: 404 if the proposal does not exist; sign; one transaction: read
  `control_state` `FOR SHARE` (frozen → 423), `UPDATE remediation_records …
  WHERE proposal_id=$1 AND decision_state='pending' RETURNING proposal` (0 rows
  → 409), insert command, release the dedup claim, append transitions, commit;
  respond after commit; DB error → 500. Auto path: record insert; only if it
  affected a row, insert command and transitions, same transaction. Delivery:
  rows with `completed_at IS NULL AND expires_at > now()` and not frozen (in
  SQL), bumping `last_delivered_at`/`delivery_count`; not removed on read. A
  result sets `completed_at`. At startup, outstanding commands whose `kid` is
  not in the current keyring are completed as `unverifiable` with a transition.
  In-memory `CommandQueue.pending`/`results` removed.
- **O4.** `pending_faults (dedup_key text PK, proposal_id, proposal_created_at)`.
  Proposal insert claims the key in its transaction (`ON CONFLICT DO NOTHING` →
  duplicate, no proposal); approve/reject/auto release it in theirs. In-memory
  `pending_keys` removed.
- **O5.** `GET /api/settings` returns `"__redacted__"` for non-empty
  `backstage_token`, `confluence_token`, `notion_api_key`; `PUT` keeps the
  stored value on the sentinel. Writes go to a temp file (0600) in the same
  dir, renamed into place, under a `tokio::sync::Mutex` in `AppState`.
  Hardcoded `/home/olafkfreund/...` defaults → `""`. `auto_remediation` and
  `risk_tier` removed from `SystemSettings` (serde ignores them in old files).
- **O6.** `PolicyEngine::evaluate`: `auto` for any tier other than `safe` →
  `approve` with a warning; one warning per such rule at load.
- **O7.** `control_state (id int PK CHECK (id=1), auto_remediation bool,
  freeze bool, version bigint, updated_at, updated_by)` and append-only
  `control_state_audit (id bigserial, changed_at, actor, old jsonb, new jsonb)`.
  Seed row: `auto_remediation` from `RAVN_REMEDIATION_AUTO`, `freeze` false;
  after that the DB wins (log once if the env disagrees). `PUT /api/control`
  (admin): `UPDATE … SET …, version = version + 1 RETURNING *` + audit row, one
  transaction; then publish. In-process `ControlSnapshot` (behind a mutex with
  its version) is replaced only by a newer version, from PUT or the 5 s
  refresh. `GET /api/control` (viewer) returns `auto_remediation`, `freeze`,
  `version`, `updated_at`, `updated_by`. Metrics: `kill_switch_active`, new
  `ravn_fleet_frozen`. Frozen: approve → 423 (in-transaction check), delivery
  → `[]` (SQL), `prepare` downgrades `auto` → `approve`.
- **O8.** `remediation_transitions (id bigserial PK, proposal_id,
  proposal_created_at, at default now(), kind, actor, detail jsonb)`; kinds
  `proposed | approved | rejected | command_issued | result | duplicate_result |
  unverifiable`. A shared trigger function raises on UPDATE, DELETE (row
  triggers) and TRUNCATE (statement trigger) for this table and
  `control_state_audit`. Every `remediation_records` write appends a transition
  in the same transaction. Reject only `WHERE decision_state='pending'` (else
  409). Result sets `result_json` only `WHERE result_json IS NULL`; a second
  result appends `duplicate_result` and returns 200. `ApprovalRef::Human.user`
  = the actor string. Migration 0007 aborts if any `proposal_id` is duplicated,
  then backfills transitions with `actor='backfill'` using historical times
  (`inserted_at`, `updated_at`, the result's `finished_at`). New
  `GET /api/remediations/{id}/transitions` (viewer).
- **PR C cutover:** stop every server replica, migrate, start (documented).
- **Rollback:** revert code, never migration files (sqlx refuses to start if
  an applied migration is missing). Before reverting PR C: freeze, wait one
  command TTL, then revert.
- **Not in scope:** actuator recipient/ledger (S5), key rotation (S6),
  enrollment identity and cert renewal beyond A2 (S7), K8s transport (S10),
  mTLS termination, shared breaker state.

## Done when

| Outcome | Proven by | When |
|---|---|---|
| O1 the server refuses to start on a public bind without auth unless the insecure override is set | `cargo test -p ravn-server config::` (4 cases + token files); `nix flake check` evaluates the updated configs; assertion test fails on a public bind with no token | pre-merge |
| O2 only the target agent can fetch its commands and report results; agents need no admin credential | `cargo test -p ravn-server agent_routes` (router matrix) + live `-- --ignored agent_tokens` (GET→POST, wrong agent, rotation seen by a second server state, re-enroll hijack refused) + `cargo test -p ravn-agent` | pre-merge |
| O3 one approval yields exactly one command; approved commands survive restart | live `-- --ignored concurrent_approve auto_retry_single_command command_survives_restart` + `nix build .#remediation-e2e` | pre-merge |
| O4 a transient DB error during approve or reject leaves no stale dedup key | live `-- --ignored dedup_` (second store re-admits after approve/reject; rollback keeps the claim; two stores cannot both propose) | pre-merge |
| O5 no API response gives a viewer an integration secret | `cargo test -p ravn-server settings_redact` (legacy 0644 file, three secrets) | pre-merge |
| O6 guarded or dangerous templates are never auto-approved | `cargo test -p ravn-server policy::` | pre-merge |
| O7 admin can flip the kill switch at runtime; it survives restart and is audited | live `-- --ignored control_state` + router test viewer PUT → 403 + manual portal check | pre-merge |
| O8 every remediation state change is appended, never overwritten, with the real actor | live `-- --ignored transitions migration_0007_backfill` | pre-merge |

## Steps

1. **O1 startup auth gate** (PR A). `crates/ravn-server/src/config.rs:178-240`:
   read `RAVN_ADMIN_TOKEN_FILE`/`RAVN_VIEWER_TOKEN_FILE` (same pattern as the
   existing `_FILE` vars, `config.rs:90-150`) when the plain vars are unset;
   add `insecure_no_auth` from `RAVN_INSECURE_NO_AUTH`; add a pure
   `validate_auth(bind, has_admin, has_viewer, has_oidc, insecure) ->
   anyhow::Result<()>` called at the end of `from_env`. `main.rs`: `WARN` at
   startup and every 10 min when insecure. Callers:
   `docker-compose.yml:31` and `demo/docker-compose.airgapped.yml:85` →
   `RAVN_INSECURE_NO_AUTH: "1"` (dev stack comment);
   `dist/docker-compose/docker-compose.quickstart.yml:48` →
   `RAVN_ADMIN_TOKEN: ${RAVN_ADMIN_TOKEN:?set RAVN_ADMIN_TOKEN}`;
   `nixos/modules/control-plane.nix:63-180` → options `adminTokenFile`,
   `viewerTokenFile` (nullable paths, `LoadCredential`, env
   `RAVN_*_TOKEN_FILE=%d/...`), `insecureNoAuth`, and an assertion;
   `flake.nix:255` demo container → `insecureNoAuth = true`;
   `flake.nix:282` and `nixos/configurations/airgapped.nix:73` →
   `adminTokenFile = "/run/secrets/ravn-admin-token";` with a comment.
   Tests: the four spec cases plus token-file read.
   → verify `cargo test -p ravn-server config::`, `nix flake check`,
   `docker compose -f dist/docker-compose/docker-compose.quickstart.yml config`
   fails without `RAVN_ADMIN_TOKEN` and passes with it.
   Deps: none.
   Traps: tests must not mutate process env (keep validation pure). The VM test
   binds `127.0.0.1` and must keep passing. Never log token values.

2. **O5 settings redaction** (PR A). `crates/ravn-server/src/api.rs:743-833`:
   drop `auto_remediation`/`risk_tier`; empty the hardcoded defaults; GET
   redacts the three secrets; PUT merges sentinel values from the current file;
   write via temp file (mode 0600, `OpenOptionsExt::mode`) + `rename`, under a
   `settings_lock: Arc<tokio::sync::Mutex<()>>` added to `AppState`
   (`state.rs`). Make the path injectable (`fn settings_path(&AppState)` or a
   helper taking `&Path`) for tests. Tests `settings_redact_*`: start from a
   populated 0644 legacy file; GET redacts all three; PUT with sentinels keeps
   them; PUT with a new value replaces it; resulting mode is 0600.
   → verify `cargo test -p ravn-server settings_redact`.
   Deps: none.
   Traps: no `deny_unknown_fields` (old files and the current portal send
   extra fields). `state.rs` is also touched by step 4 later, not in PR A.

3. **O6 safe-only auto** (PR A, manager). `crates/ravn-server/src/policy.rs:157-200`:
   guardrail `tier != RiskTier::Safe` → approve; warn per non-safe auto rule in
   `Policy::load_file`; update the module doc (lines 15-25),
   `policy/example.toml`, `policy/dev.toml` comments. Tests: guarded → approve,
   safe → auto, dangerous → approve.
   → verify `cargo test -p ravn-server policy::`.
   Deps: none.
   Traps: `kill_switch_forces_approve_but_keeps_forbid` must still pass.

4. **O2 issue agent tokens** (PR B). `crates/ravn-crypto/src/lib.rs`:
   `new_agent_token() -> String` (32 bytes from `rand::rngs::OsRng`, hex) and
   `agent_token_hash(&str) -> [u8; 32]` (SHA-256; add `sha2 = "0.10"` to
   `crates/ravn-crypto/Cargo.toml`). `crates/ravn-core/src/enrollment.rs:29-55`:
   `#[serde(default, skip_serializing_if = "Option::is_none")] pub agent_token: Option<String>`.
   `crates/ravn-server/migrations/0006_agent_tokens.sql`:
   `ALTER TABLE agents ADD COLUMN IF NOT EXISTS agent_token_hash bytea;` +
   `CREATE UNIQUE INDEX IF NOT EXISTS agents_token_hash_idx ON agents (agent_token_hash) WHERE agent_token_hash IS NOT NULL;`.
   `db.rs`: `agent_token_hash_for(id)`, `set_agent_token_hash(id, hash)`,
   `agent_for_token_hash(hash)`; `delete_agent` (`db.rs:416`) clears it with the
   row. `api.rs:332 enroll`: if a hash exists for the ID, require
   `X-Ravn-Agent-Token` to match (constant-time compare of hashes) else 401;
   issue, store, return the token.
   → verify `cargo test -p ravn-crypto`, `cargo test -p ravn-core`, live
   `cargo test -p ravn-server -- --ignored agent_tokens_enroll`.
   Deps: 1, 2, 3 (PR A merged).
   Traps: never log tokens. `Cargo.lock` must not gain a new `sha2` version
   (`cargo tree -i sha2` shows one).

5. **O2 principal and agent-route auth** (PR B). `api.rs:592-700`,
   `auth.rs:213`: `Principal` as decided; `authorize` returns
   `(Role, subject)`; `auth_mw` resolves static tokens → OIDC → agent-token DB
   lookup (`agent_for_token_hash`) → else 401, logging a `WARN` when the path's
   agent ID is known but the bearer failed. Agent-route guard in
   `get_commands`, `post_command_result` (plus `command_id` match and owner from
   `remediation_records`), `get_command_keys` (also human principals). Legacy
   flag in `config.rs` (`RAVN_LEGACY_AGENT_AUTH`), rate-limited `WARN`. Human
   principals on agent routes → 403. `/api/me` reads the principal.
   Router tests `agent_routes_*` (lazy pool, injected lookup): viewer → 403,
   other agent → 403, own agent → 200, admin → 403, admin + legacy → 200,
   mismatched `command_id` → 403. Live tests `agent_tokens_*`: enroll → GET →
   POST result succeeds; wrong agent POST → 403; rotation on server state A is
   honoured by server state B on the same DB; re-enroll without the current
   token → 401.
   → verify `cargo test -p ravn-server agent_routes` and live
   `-- --ignored agent_tokens`.
   Deps: 4.
   Traps: `/ws/events` takes its bearer from the query string; keep it working.
   Make the token lookup injectable (trait or fn pointer in `AppState`) so the
   router tests do not need Postgres.

6. **O2 agent side** (PR B). `crates/ravn-agent/src/enrollment.rs:46-100`:
   `Identity.token_path` (`agent-token`), written with `write_private` (0600);
   cert present + no token + bootstrap token configured → re-enroll once
   (sending `X-Ravn-Agent-Token` only if a token exists).
   `remediation.rs:268-420`: the three calls send the agent token when
   present, else `RAVN_API_TOKEN`; on 401 with the agent token, retry once with
   `RAVN_API_TOKEN` and `WARN`. Tests: token written 0600; bearer selection;
   old-server response without `agent_token` → fallback; 401 → one retry.
   → verify `cargo test -p ravn-agent`.
   Deps: 4.
   Traps: `Identity::complete()` must not start failing for agents with no
   enrollment configured (VM test path). Do not touch the actuator.

7. **O3/O4/O7/O8 schema** (PR C). `crates/ravn-server/migrations/0007_commands_control_audit.sql`:
   abort (`DO $$ … RAISE EXCEPTION`) if `remediation_records` has a duplicated
   `proposal_id`; create `remediation_commands` (unique `proposal_id`, index
   `(agent_id) WHERE completed_at IS NULL`), `pending_faults` (backfilled from
   rows with `decision_state='pending'`, dedup key computed the same way as
   `DedupKey::from_proposal`: `template_id|agent_id|params JSON` — the step
   must match the Rust encoding exactly, see Traps), `remediation_transitions`
   (index `(proposal_id, id)`), `control_state` (+ seed row deferred to the
   server, see step 9), `control_state_audit`; shared trigger function
   `ravn_append_only()` with row UPDATE/DELETE and statement TRUNCATE triggers
   on both append-only tables; backfill transitions with historical times and
   `actor='backfill'`. Live test `migration_0007_backfill`: seed 0005-shape
   rows (pending, approved, rejected, with result), run migrations, assert
   transitions in order with the historical times, `pending_faults` has the
   pending row, and `UPDATE`, `DELETE`, `TRUNCATE` on a non-empty
   `remediation_transitions` all error.
   → verify `sqlx migrate run --source crates/ravn-server/migrations` against
   the devenv Postgres, then live `-- --ignored migration_0007_backfill`.
   Deps: 4, 5, 6 (PR B merged).
   Traps: `remediation_records` is partitioned, so no FK to it. Migrations are
   idempotent (`IF NOT EXISTS`). If computing the dedup key in SQL cannot match
   Rust's `serde_json` encoding of `params`, backfill `pending_faults` from Rust
   at startup instead (a one-time `INSERT … ON CONFLICT DO NOTHING` per pending
   record) and record that under Deviations.

8. **O3/O4/O8 transactional store** (PR C). `db.rs:600-800`: rewrite
   `insert_remediation` (claim `pending_faults`, append `proposed`),
   `insert_auto_approved_remediation` (check `rows_affected`; only then insert
   the command, release the claim, append transitions),
   `approve_remediation`, `reject_remediation`, `record_remediation_result` to
   run in one `sqlx::Transaction` each with guarded updates and transitions.
   Add `enqueue_command`, `pending_commands_for` (frozen filter in SQL),
   `complete_command`, `list_transitions`, `expire_unverifiable(keyring_kids)`.
   `command.rs:170-210`: `CommandQueue` wraps the pool; remove `pending` and
   `results` (and the `queue_records_results` test). `remediation.rs:470-620`:
   remove `pending_keys`; `RemediationStore` delegates to `db`. `api.rs:463-520`:
   approve and reject per the decisions (404/409/423/500), actor from
   `Principal`; `post_command_result` ownership from `remediation_commands`;
   duplicate → 200. `remediation.rs:800-835`: auto path via the transactional
   insert. `main.rs`: call `expire_unverifiable` after the signer loads. New
   route `GET /api/remediations/{id}/transitions`.
   Live tests (persisted `RAVN_COMMAND_KEY` in a temp file): `concurrent_approve`
   (two tasks → one command, one 409), `auto_retry_single_command` (same
   proposal inserted twice → one command, one transition set),
   `command_survives_restart` (enqueue, drop all server state, rebuild from the
   pool and the same key file, GET returns the command, the envelope verifies
   against the agent's keyring, repeated GET returns it, POST result completes
   it, then GET is empty; an expired command is not returned),
   `unverifiable_on_key_change`, `dedup_*` (second store re-admits after
   approve and after reject; a rolled-back approval keeps the claim; two stores
   proposing the same fault → one proposal), `transitions_*` (approve then
   reject → 409 and state unchanged; two results → first kept +
   `duplicate_result`; actor `user:alice@example.com` from a `Principal::User`
   lands in both the transition and `ApprovalRef::Human.user`).
   → verify `cargo test --workspace`, live `cargo test -p ravn-server -- --ignored`,
   `nix build .#remediation-e2e`.
   Deps: 7.
   Traps: knowledge-base `record_outcome` reads the approver
   (`api.rs:425`); check `knowledge.rs` renders the actor string sensibly. Keep
   the #149 metric calls. `prepare` runs in spawned tasks; errors are logged,
   never panicked.

9. **O7 runtime kill switch and freeze** (PR C). `policy.rs:135-160`: replace
   `auto_enabled` with a shared `ControlSnapshot { auto_remediation, freeze,
   version }` behind a `std::sync::Mutex`, with `apply_if_newer(snapshot)`;
   `evaluate` reads it (auto off or frozen → never auto). `db.rs`:
   `seed_control_state(env_auto)`, `load_control_state`,
   `update_control_state(actor, patch)` (version bump + audit, one
   transaction). `main.rs:180-215`: seed, load, publish, spawn the 5 s refresh
   (apply only if newer); log once if `RAVN_REMEDIATION_AUTO` disagrees with
   the DB. `api.rs`: `GET/PUT /api/control` (metadata per the decisions).
   `metrics.rs`: `ravn_fleet_frozen`; update both gauges on apply. Tests:
   unit `control_snapshot_ignores_older_version`; router viewer `PUT` → 403;
   live `control_state_*`: PUT flips and a second state built from the DB sees
   it (restart and replica convergence); audit row has actor and old/new;
   frozen → approve 423 and delivery `[]`; unfreeze → the held command is
   delivered; an approval transaction that read `freeze=false` `FOR SHARE`
   blocks a concurrent freeze `UPDATE` until it commits.
   → verify `cargo test -p ravn-server control_`, live
   `-- --ignored control_state`.
   Deps: 7, 8.
   Traps: never await the DB inside `evaluate`; never hold the snapshot mutex
   across an `.await`.

10. **Portal** (PR C). `portal/src/pages/Settings.tsx:13-230`: replace the
    bare `fetch` calls (`Settings.tsx:60,138`) with the authenticated helper
    in `portal/src/lib/api.ts:178`; auto toggle and new freeze toggle (with a
    confirm step) on `GET/PUT /api/control`, disabled for viewers (role from
    `/api/me`), showing `updated_by`/`updated_at`; stop sending
    `auto_remediation`/`risk_tier`; secret inputs show "unchanged" for
    `__redacted__` and send the sentinel back unless edited.
    `portal/src/pages/Remediations.tsx`: the detail drawer lists
    `/api/remediations/{id}/transitions` (kind, actor, time); approve/reject
    show the 409/423 messages.
    → verify `pnpm -C portal build`, `pnpm -C portal exec tsc --noEmit`, and a
    manual check against the devenv stack with an admin and a viewer token:
    save + reload settings (secrets stay redacted and unchanged), toggle auto,
    freeze with confirmation, viewer sees disabled controls, a transition list
    renders. Record screenshots as evidence.
    Deps: 8, 9.
    Traps: reuse `portal/src/components/ui`; no new UI library.

11. **Docs and release note** (manager; each PR carries its part). New
    `docs/upgrading.md` (Jekyll front matter like `docs/roadmap.md`): O1
    breaking change and fixes (token, token file, OIDC, insecure override);
    O2 upgrade order (server with `RAVN_LEGACY_AGENT_AUTH=1` → agents → flag
    off), the re-enroll rule and lost-token recovery, the S7 limit; O6
    behaviour change; O7 env var now only seeds; PR C stop-the-world upgrade;
    rollback (keep migrations; freeze, wait TTL, revert). `README.md` policy
    paragraph, `docs/architecture.md` auth/audit, `docs/host-quickstart.md`
    and `docs/airgapped-install.md` token setup; roadmap M6.5 ticks.
    → verify `grep -n "RAVN_INSECURE_NO_AUTH\|RAVN_LEGACY_AGENT_AUTH\|stop every" docs/upgrading.md`.
    Deps: the step whose behaviour each section documents.
    Traps: no claims ahead of the code.

## Post-merge

1. After PR C merges: run `nix build .#remediation-e2e` and
   `nix build .#airgapped-e2e` on main; comment the results on #169 and tick
   the M6.5 items in the roadmap.

## Tests

- Every PR: `cargo test --workspace`,
  `cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --check`,
  `pnpm -C portal build`, `nix flake check`, `nix build .#remediation-e2e`.
- PR B, PR C: live `cargo test -p ravn-server -- --ignored` against the devenv
  Postgres (`devenv up`).
- PR C rollback rehearsal: on a devenv DB migrated by PR C, start the PR B
  server binary built with migrations 0006 and 0007 present → it starts.

## Rollback

Revert the PR's code commits but keep every migration file: the server runs
embedded migrations and refuses to start if an applied migration is missing.
0006 and 0007 are additive, so older code ignores the new column and tables.
PR B: agents with a token get 401 from a reverted server, retry once with
`RAVN_API_TOKEN`, and keep working. PR C: before reverting, freeze through
`PUT /api/control`, wait one command TTL so no command is outstanding, then
revert and unfreeze is moot (the old code reads `RAVN_REMEDIATION_AUTO`).
Proposals approved but never executed stay approved with no result; a recurring
fault will produce a new proposal.

## Deviations

- Tests section: `cargo fmt --check` is not a usable gate. The workspace was
  never rustfmt-clean (e.g. `policy.rs` at `2949053` already has 20 rustfmt
  diffs) and CI does not run it (`.github/workflows/ci.yml`, `flake.nix:182`).
  Replaced by: no reformatting of untouched code, and `cargo clippy` + tests as
  the gates. Found while executing step 3.
- `cargo clippy -p ravn-server --all-targets -- -D warnings` fails at
  `2949053` with two pre-existing `result_large_err` errors in
  `get_settings`/`put_settings` (`api.rs:793,825`); step 2 rewrites those
  handlers and must leave clippy clean. (It does: see step 2 evidence.)
- `cargo clippy --workspace --all-targets -- -D warnings` also fails at
  `2949053` in `ravn-eval` (`backend.rs:42`, `#[must_use]` from
  `#[async_trait]`), a crate this plan does not touch. Gate used instead:
  clippy on `ravn-server ravn-core ravn-crypto ravn-agent` with `-D warnings`.
- Owner request after PR A (2026-12-10): update the devenv shell and docs for
  the new auth behaviour. Adds files outside `files:`: `devenv.nix`
  (`RAVN_BIND=127.0.0.1:8080`, persistent `RAVN_COMMAND_KEY`, scripts
  `ravn-server-dev` and `test-live`), `CONTRIBUTING.md` (devenv workflow, API
  auth, tests), `portal/vite.config.ts` (comment only). Reason: with
  `RAVN_BIND` unset the server defaults to `0.0.0.0:8080`, which step 1 makes
  refuse to start without auth, so `cargo run -p ravn-server` in the dev shell
  broke.
- PR A CI: the TechDocs drift check failed because `docs-techdocs/` was not
  re-synced after the doc changes. Ran `scripts/techdocs-sync.sh` and
  committed the copies (`419325d`); `docs-techdocs/**` is outside `files:`.
  Every later PR that touches `docs/` or `CONTRIBUTING.md` re-runs the sync.
- The pre-existing `ravn-eval` clippy failure is fixed separately in #173
  (one-line `#[allow(clippy::double_must_use)]`), outside this plan.
- Delivery: the owner asked to continue before PR A merged, so PR B is
  stacked on the PR A branch (`fix/169-pr-b-agent-tokens`, base
  `fix/169-control-plane-trust-hardening`) and is retargeted to `main` after
  PR A merges. Step content and order are unchanged.
- PR B: after step 5 the quickstart's agents (no enrollment, `RAVN_API_TOKEN`
  = admin token) would get 403 on the command routes. The quickstart now
  enables enrollment: `dist/docker-compose/docker-compose.quickstart.yml`
  turns on the CA and bootstrap-token secrets, and `docs/host-quickstart.md`
  generates them (RSA CA, as in the air-gapped guide) and gives ravnd the
  bootstrap token as a systemd credential instead of the admin token.
  `nixos/modules/agent.nix` `remediation.apiToken` description updated
  (text only). Found: an openssl EC (SEC1) CA key fails to load ("Could not
  parse key pair"), pre-existing; the docs use RSA.
- PR B review follow-up: fixed the quickstart's pre-existing problems (#170):
  `/healthz` → `/health` in the docs and the compose healthcheck (which also
  used `wget`, absent from the runtime image; now bash `/dev/tcp`), NATS 4222
  published with a firewall warning (#175 tracks NATS auth), and step 1 clones
  the repository because the compose file builds from source.
- Step 7: the backfill takes decision times from `decision_json`
  (`approved_at` / `at`), not from `updated_at`, which a later result
  overwrites and which would order an approval after its own result. A policy
  approval records no time and uses `inserted_at`. `pending_faults` is
  backfilled in SQL (it matches Rust's encoding, asserted by
  `migration_0007_backfill`), so there is no startup backfill; `DedupKey`
  became that single string (`remediation.rs`) so the test compares against
  the code's own encoding.
- Step 8: the `unverifiable` transition written at startup has actor `system`.
  No principal or policy causes it, and the decided actor strings have none for
  the server itself.
- Step 8: `GET /agents/{id}/commands` now reads Postgres, so the database-free
  router test `agent_routes_permissions` asserts "passed the guard" as 500 from
  an unreachable pool instead of 200. The 200 path is covered by the live tests.
- Step 9: the seeded `control_state` row has `updated_by = 'system'`, the same
  server-itself actor as step 8's `unverifiable` transition. Seeding writes no
  audit row (only `PUT /api/control` does).
- Step 11: the rollback notes go beyond the plan's Rollback section. A proposal
  decided by a reverted server leaves its `pending_faults` row, which would
  suppress that fault after a second upgrade, so `docs/upgrading.md` gives the
  SQL that removes stale claims before upgrading again (not rehearsed).

## Evidence

- 1 red: `cargo test -p ravn-server config::` before the change → error[E0425] cannot find function `validate_auth`/`auth_token` (reported by Codex run 27ca1910; not re-run by the manager)
- 1: `cargo test -p ravn-server config::` → 3 passed; 0 failed
- 1: `nix eval …demo-control-plane / airgap-control-plane …toplevel.drvPath` → both evaluate
- 1: demo-control-plane with `insecureNoAuth = lib.mkForce false` → "Failed assertions: A public services.ravn.controlPlane.bind requires adminTokenFile, viewerTokenFile, user OIDC, or insecureNoAuth."
- 1: `docker compose -f dist/docker-compose/docker-compose.quickstart.yml config` → fails without RAVN_ADMIN_TOKEN, passes with it
- O1: same commands as step 1
- 2 red: `cargo test -p ravn-server settings_redact` before the change → 0 passed; 3 failed (path default, secret not redacted, mode 0644) (reported by agy run 4347232c; not re-run by the manager)
- 2: `cargo test -p ravn-server settings_redact` → 4 passed; 0 failed
- 2: `cargo test --workspace` → all suites ok, 0 failed
- 2: `cargo clippy -p ravn-server -p ravn-core -p ravn-crypto -p ravn-agent --all-targets -- -D warnings` → Finished, no errors
- O5: `cargo test -p ravn-server settings_redact` → 4 passed
- O6: `cargo test -p ravn-server policy::` → 12 passed
- 11: `devenv shell -- …` → `RAVN_BIND=127.0.0.1:8080`, `RAVN_COMMAND_KEY=.devenv/state/ravn/command.key`, scripts `ravn-server-dev` and `test-live` on PATH
- 11: in the devenv shell, `ravn-server` on loopback passes config and stops at the DB connect (services not up); with `RAVN_BIND=0.0.0.0:8080` → "Error: non-loopback RAVN_BIND 0.0.0.0:8080 requires RAVN_ADMIN_TOKEN …"
- 4: `cargo test -p ravn-crypto -p ravn-core -p ravn-server` → 18, 28, 83 passed (2 ignored)
- 4: `cargo test -p ravn-server -- --ignored agent_tokens_enroll` (throwaway Postgres 17) → 1 passed: issue, 401 without token, concurrent rotation one 200 + one 401, old hash gone, delete clears hash
- 4: `cargo clippy -p ravn-server -p ravn-core -p ravn-crypto --all-targets -- -D warnings` → clean; `cargo tree -i sha2` → single sha2 v0.10.9
- 4 red: `cargo test -p ravn-crypto agent_tokens` on pre-step code → error[E0425]: cannot find function `new_agent_token`
- 5: `cargo test -p ravn-server` → 85 passed (3 ignored), incl. `agent_routes_permissions` (viewer/admin 403, other agent 403, own agent 200, admin+legacy 200 with one WARN, mismatched command_id 403, insecure 200)
- 5: `cargo test -p ravn-server -- --ignored` (throwaway Postgres 17) → 3 passed: `agent_tokens_enroll`, `agent_tokens_routes_and_replica_rotation`, durable remediation round-trip
- 5: real server with RAVN_ADMIN_TOKEN + RAVN_VIEWER_TOKEN: `curl -H "Authorization: Bearer <viewer>" /agents/<id>/commands` → 403; admin → 403; viewer `/command-keys` → 200; no token → 401 with WARN "agent request denied" (no token in log)
- 5: `cargo clippy -p ravn-server --all-targets -- -D warnings` → clean
- 5 red: same server probe on pre-step code (ad01b26): viewer `GET /agents/<id>/commands` → 200, admin → 200
- 6: `cargo test -p ravn-agent` → 7 + 64 passed (token file 0600, old-server response → no token file, cert without token re-enrolls once, X-Ravn-Agent-Token on re-enroll, bearer selection, one retry on 401 across the three routes)
- 6: `cargo clippy -p ravn-agent --all-targets -- -D warnings` → clean
- 6 red: `cargo test -p ravn-agent enrollment` with the token write removed from `ensure_enrolled` → panicked in `complete_cert_without_token_reenrolls_once_when_bootstrap_configured` and `reenroll_with_existing_token_sends_header_and_rotates`
- 11 (PR B): real server with enrollment and an openssl RSA CA: `curl POST /enroll` → 200 with a 64-char token (not in the server log); own commands 200, other agent 403, `/api/events` 403, `/command-keys` 200; re-enroll without token 401, with token 200; old token after rotation 401
- 11 (PR B): `RAVN_ADMIN_TOKEN=x docker compose -f dist/docker-compose/docker-compose.quickstart.yml config` → ok; `nix eval` of all four nixosConfigurations → ok
- 11 (PR B): `grep -n "RAVN_INSECURE_NO_AUTH\|RAVN_LEGACY_AGENT_AUTH" docs/upgrading.md` → present
- O2: steps 4-6 evidence above; real-server probes in 5 and 11 (PR B)
- 11 (PR B): compose healthcheck command `bash -c "exec 3<>/dev/tcp/127.0.0.1/<port> && printf 'GET /health ...' >&3 && head -1 <&3 | grep -q ' 200 '"` against the real ravn-server → healthy; against a stopped port → unhealthy
- 3 red: `cargo test -p ravn-server policy::` → `guarded_never_auto_executes` FAILED (left: Auto, right: Approve)
- 3: `cargo test -p ravn-server policy::` → 12 passed; 0 failed

- 8 red (pre-step code, throwaway Postgres): `concurrent_approve` → 8 approvals all 200 and 8 commands queued (left: 8, right: 1); `transitions_approve_then_reject_conflicts` → reject after approve returned 200 (right: 409)
- 8: `cargo test -p ravn-server -- --ignored` (throwaway Postgres 17) → 15 passed; `cargo test --workspace` → 306 passed, 0 failed, 15 ignored; `cargo clippy --workspace --all-targets -- -D warnings` → clean
- 8: `nix build .#remediation-e2e` (from a copy of the worktree, because 0007 was still untracked) → test script finished in 113s, passed

- 7 red (pre-step code, throwaway Postgres): `cargo test -p ravn-server -- --ignored migration_0007` → FAILED, 0 passed; 2 failed (`relation "remediation_transitions" does not exist`)
- 7: `cargo test -p ravn-server -- --ignored migration_0007` (manager, Postgres 17) → ok. 2 passed; 0 failed
- 7: crates/ravn-server/migrations/0007_commands_control_audit.sql
- 8: `cargo test -p ravn-server -- --ignored concurrent` (manager) → ok. 3 passed; 0 failed
- 9: `cargo test -p ravn-server -- --include-ignored control` (manager) → ok. 3 passed; 0 failed
- 9 red (worker, pre-change code): `cargo test -p ravn-server control_` → test api::tests::control_viewer_cannot_write ... FAILED; 0 passed; 1 failed
- 10: `tsc --noEmit && vite build` in portal/ (manager) → ✓ built in 2.39s
- 10: manual authenticated portal check (worker, devenv stack, admin + viewer tokens) → viewer controls disabled, freeze confirm shown, 409/423 messages shown
- 11: docs/upgrading.md
- 7-11: `cargo clippy --workspace --all-targets -- -D warnings` (manager) → clean
- 7-11: `cargo test --workspace` (manager) → 308 passed, 0 failed, 17 ignored
- 7-11: `cargo test -p ravn-server -- --include-ignored` (manager, Postgres 17) → ok. 102 passed; 0 failed
- O3: `cargo test -p ravn-server -- --ignored concurrent` → ok. 3 passed; 0 failed
- O4: `cargo test -p ravn-server -- --ignored dedup_` → ok. 3 passed; 0 failed
- O7: `cargo test -p ravn-server -- --include-ignored control` → ok. 3 passed; 0 failed
- O8: `cargo test -p ravn-server -- --ignored migration_0007` → ok. 2 passed; 0 failed

## Review triage

- codex r1: 12 findings
- codex r1 F1 [blocker] PR B ownership check used the in-memory queue, which drains on GET and has no agent ID => fixed (plan step 5, spec A3)
- codex r1 F2 [blocker] per-replica token cache does not propagate rotation or deletion => fixed (DB-authoritative lookup, spec A1; re-enroll hijack closed, spec A2)
- codex r1 F3 [blocker] rollback fails: sqlx rejects missing applied migrations, agent keeps its token, approved commands cannot be re-approved => fixed (Rollback section, spec A4 and A12)
- codex r1 F4 shipped public-bind configs (flake demo, reference, airgapped, quickstart) break under O1, and the NixOS module has no token option => fixed (step 1, spec A11)
- codex r1 F5 auto-path retry can enqueue a second command; 404 vs 409 vs DB error conflated => fixed (step 8, spec A6)
- codex r1 F6 restart test can pass with a command signed by an ephemeral key => fixed (persisted key in tests, unverifiable expiry, spec A7)
- codex r1 F7 dedup key can still go stale on lost commit acks or other replicas => fixed (pending_faults in Postgres, spec A5)
- codex r1 F8 no ordering rule for control updates; stale refresh can undo a freeze => fixed (versioned single row, SQL-enforced freeze, spec A8)
- codex r1 F9 migration 0007 lacks cutover, proposal_id ambiguity check, seeded-history test, TRUNCATE guard => fixed (step 7, spec A9)
- codex r1 F10 mode(0o600) does not change an existing 0644 file; overlapping saves => fixed (atomic rename under a lock, spec A10)
- codex r1 F11 missing actor test, control metadata, 401 warning, authenticated portal check, narrowed build matrix => fixed (steps 5, 8, 9, 10; Tests)
- codex r1 F12 step 4 not self-contained (no random/SHA-256 crate declared) and PR A→B dependency implicit => fixed (ravn-crypto helpers + sha2 in dependencies, Deps 1-3)
- claude-diff r1: 7 findings (PR A diff review, Claude opus, run 7eaa6c8b)
- claude-diff r1 F1 [blocker] docs/airgapped-install.md does not provision /run/secrets/ravn-admin-token, which the reference configs now load => fixed (docs/airgapped-install.md)
- claude-diff r1 F2 [blocker] quickstart 5a/5c break under the token requirement: ravnd has no RAVN_API_TOKEN, and the portal cannot send a static token => fixed (docs/host-quickstart.md, docs/upgrading.md); portal token sign-in deferred: #171
- claude-diff r1 F3 a legacy 0644 settings.json keeps its mode until the next save => fixed (docs/upgrading.md chmod note)
- claude-diff r1 F4 policy.rs evaluate doc comment still says dangerous-never-auto => fixed (crates/ravn-server/src/policy.rs)
- claude-diff r1 F5 NixOS loopback regex disagrees with Rust is_loopback (rejects 127.0.0.2, accepts localhost) => fixed (nixos/modules/control-plane.nix)
- claude-diff r1 F6 LoadCredential comment deleted rather than updated => fixed (nixos/modules/control-plane.nix)
- claude-diff r1 F7 quickstart probes /healthz, the server serves /health and /ready (pre-existing) => deferred: #170
- claude-diff r2: 4 findings (PR B diff review, Claude opus; verdict READY)
- claude-diff r2 F1 docs/upgrading.md "Limit" understates the bootstrap-token claim window: any existing agent ID without a token hash (heartbeat-only, mid-upgrade, deleted for recovery) can be claimed => fixed (docs/upgrading.md)
- claude-diff r2 F2 token committed before the agent saves it; lost response, failed write or a pre-#169 ravnd enrolling against the new server leaves the agent locked out => fixed (docs/upgrading.md lost-in-transit note)
- claude-diff r2 F3 failed bearer causes an unthrottled DB lookup and WARN on /agents/<uuid> => deferred: #174
- claude-diff r2 F4 quickstart pre-existing: /healthz probe, NATS 4222 not published, tarball download but compose builds from source => fixed (docs/host-quickstart.md, dist/docker-compose/docker-compose.quickstart.yml); NATS has no auth, deferred: #175
- claude-diff r3: 10 findings
- claude-diff r3 F1 [blocker] no evidence for the manual portal check, portal build, PR C rollback rehearsal or `nix flake check` => fixed (all run on the fixed tree: headless Chromium against a local server on Postgres 17.10 and NATS showed viewer approve/reject/freeze disabled, admin freeze confirm, "the fleet is frozen" (423) and "this remediation was already decided" (409), with screenshots; `tsc` + `vite build` pass; rehearsal with the pre-PR C server plus migration 0007 started on the migrated database, its reject left a stale claim, the documented DELETE removed 1 and the new server restarted; `nix flake check` passed on a copy that includes 0007, x86_64-linux only)
- claude-diff r3 F2 auto path trusted the replica's stale control snapshot => fixed (crates/ravn-server/src/db.rs reads the controls `FOR SHARE` and leaves the proposal pending; remediation.rs test; docs/upgrading.md)
- claude-diff r3 F3 unbounded `duplicate_result` rows => fixed (db.rs keeps one per command; api.rs test; narrows O8: later repeats are not appended)
- claude-diff r3 F4 each replica auto-ran the same event => fixed (db.rs `claim_fault` allows one record per event and template; index in migration 0007; remediation.rs concurrent test; extends O4)
- claude-diff r3 F5 missing reject rollback, reject-then-approve, frozen auto insert and transitions role tests => fixed (crates/ravn-server/src/remediation.rs, api.rs)
- claude-diff r3 F6 reject held one pool connection while taking a second => fixed (db.rs rolls back first; one-connection test in remediation.rs)
- claude-diff r3 F7 no-op `PUT /api/control` bumped the version and audited => fixed (db.rs; api.rs test)
- claude-diff r3 F8 pending proposal's `proposed` actor was `policy:auto` => fixed (db.rs uses `system`; api.rs test)
- claude-diff r3 F9 stale kill-switch comment and dangling docs fragment => fixed (policy/example.toml, docs/architecture.md, docs-techdocs/architecture.md)
- claude-diff r3 F10 migration 0007 is untracked => rejected: no code change needed; the manager must `git add` it with the commit
