---
status: draft
issue: 169
spec: spec/2026-12-10-169-control-plane-trust-hardening.md
coders:
  1: codex   # independent (no deps), passes its own unit tests alone; owner asked for Codex
  2: agy     # independent (no deps), passes its own handler test alone; owner asked for agy
  4: codex   # heavy and long (enrollment + token store + auth); owner asked for Codex
  5: codex   # heavy and long; same Codex session as step 4 (resume) to keep context
  6: agy     # independent once 4 is done (agent crate only); owner asked for agy
  7: codex   # heavy migration; owner asked for Codex
  8: codex   # heavy and long (transactions, concurrency); same session as 7
  9: codex   # heavy (kill switch); same session as 7-8
  10: agy    # independent once 8-9 land (portal only); owner asked for agy
tiers:
  1: "heavy — security: startup auth gate"
  2: "heavy — secrets: redaction and file mode"
  3: "heavy — security policy guardrail, small (manager)"
  4: "heavy — credential issuance and storage, migration 0006"
  5: "heavy — authentication and authorization of agent routes"
  6: "heavy — agent credential storage"
  7: "heavy — migration with backfill and DB trigger"
  8: "heavy — concurrency: atomic approval, durable queue, audit"
  9: "heavy — kill switch and freeze, cross-replica state"
  10: "standard — portal UI over existing endpoints, checked by pnpm build + tsc"
  11: "light — documentation and release note (manager)"
reviewers:
  - codex   # plan review (agent-team default plan reviewer)
  - claude  # diff review per PR: the implementers are Codex and agy, so a fresh Claude (opus) reviews
files:
  - plan/2026-12-10-169-control-plane-trust-hardening.md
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
  - crates/ravn-server/src/knowledge.rs   # only if the approver string type changes
  - crates/ravn-server/migrations/0006_agent_tokens.sql
  - crates/ravn-server/migrations/0007_commands_control_audit.sql
  - crates/ravn-server/tests/**           # new live tests, if placed as integration tests
  - crates/ravn-core/src/enrollment.rs
  - crates/ravn-agent/src/enrollment.rs
  - crates/ravn-agent/src/remediation.rs
  - crates/ravn-agent/src/config.rs
  - crates/ravn-agent/src/main.rs
  - crates/ravn-mcp/src/tools.rs          # only if the reject response shape changes
  - portal/src/pages/Settings.tsx
  - portal/src/pages/Remediations.tsx
  - portal/src/lib/**                     # API client types
  - docker-compose.yml
  - demo/docker-compose.airgapped.yml
  - nixos/modules/control-plane.nix
  - policy/example.toml
  - policy/dev.toml
  - README.md
  - docs/architecture.md
  - docs/host-quickstart.md
  - docs/roadmap.md
  - docs/upgrading.md                     # new: release note and upgrade order
dependencies: []
---

# Plan: Control-plane trust-chain hardening

Issue #169, part of epic #158. Implements the approved spec. Everything needed
to implement is in this file.

## Approved decisions (carried from the spec)

- **Delivery:** three PRs off `fix/169-control-plane-trust-hardening`:
  **PR A** = steps 1–3 (O1, O5, O6), **PR B** = steps 4–6 (O2),
  **PR C** = steps 7–10 (O3, O4, O7, O8). Step 11 lands with the PR whose
  behaviour it documents.
- **Principal.** `auth_mw` (`api.rs:649`) inserts a `Principal` extension:
  `User { subject, role }` (OIDC; subject = `email`, else
  `preferred_username`, else `sub`), `Token { name: "admin-token" | "viewer-token", role }`,
  `Agent { id }`, `Insecure` (dev mode, acts as admin). `UserAuth::authorize`
  (`auth.rs:213`) also returns the subject. Agents have no role; an `Agent`
  principal may call only the agent routes, human principals may not call them.
  Actor strings: `user:<subject>`, `token:admin-token`, `agent:<uuid>`,
  `policy:auto`, `insecure`.
- **O1.** Non-loopback bind + no admin/viewer token + no user OIDC → startup
  error naming both fixes, unless `RAVN_INSECURE_NO_AUTH=1` (then `WARN` at
  startup and every 10 min). Loopback without auth stays allowed.
- **O2.** `/enroll` issues a random 32-byte agent token (returned once, in a
  new optional `EnrollResponse.agent_token`), stores its SHA-256 in
  `agents.agent_token_hash`; re-enroll rotates it. Agent stores it as
  `agent-token` (0600) in the credential dir, re-enrolls once at startup if it
  has a certificate but no token, sends it as bearer on the three agent routes,
  and falls back to `RAVN_API_TOKEN` when it has none. The server maps the hash
  to `Agent { id }` via an in-memory cache filled from Postgres and invalidated
  on enroll/delete. Agent routes require `Agent { id }` with the path id, else
  403; `GET /command-keys` also accepts human principals. Result POST also
  requires `result.command_id == {cmd}` and that the command belongs to the
  agent. `RAVN_LEGACY_AGENT_AUTH=1` (default off) lets the admin static token
  call agent routes, `WARN` once per agent per hour. With auth disabled, agent
  routes stay open.
- **O3.** Table `remediation_commands (command_id uuid PK, proposal_id uuid,
  agent_id uuid, envelope jsonb, created_at, expires_at, last_delivered_at,
  delivery_count int default 0, completed_at)`. Approve: sign, then one
  transaction: `UPDATE remediation_records … WHERE proposal_id=$1 AND
  decision_state='pending' RETURNING proposal` (0 rows → 409), insert the
  command, append transitions, commit, then respond. Auto path: record + command
  in one transaction. Delivery returns `completed_at IS NULL AND expires_at >
  now()` rows for the agent without removing them, bumping
  `last_delivered_at`/`delivery_count`; a result sets `completed_at`.
  `CommandQueue`'s in-memory `pending` and `results` are removed.
- **O4.** Approve/reject compute the dedup key from the `RETURNING proposal` of
  the transition itself; no separate prior fetch.
- **O5.** `GET /api/settings` returns `"__redacted__"` for non-empty
  `backstage_token`, `confluence_token`, `notion_api_key`; `PUT` keeps the stored
  value on the sentinel. `settings.json` written mode 0600. Hardcoded
  `/home/olafkfreund/...` defaults → `""`. `auto_remediation` and `risk_tier`
  removed from `SystemSettings` (serde ignores them in old files).
- **O6.** `PolicyEngine::evaluate`: `auto` for any tier other than `safe` →
  `approve` with a warning; one warning per such rule at policy load.
- **O7.** Tables `control_settings (key text PK, value jsonb, updated_at,
  updated_by)` and append-only `control_settings_audit (id bigserial,
  changed_at, actor, key, old jsonb, new jsonb)`. Missing `auto_remediation`
  seeded from `RAVN_REMEDIATION_AUTO`, `freeze` seeded false; after that the DB
  wins (log once if the env var disagrees). `PolicyEngine.auto_enabled` →
  `AtomicBool`, new `frozen: AtomicBool`. `GET /api/control` (viewer), `PUT
  /api/control` (admin) writes value + audit row in one transaction, updates
  atomics, `kill_switch_active` metric and new `ravn_fleet_frozen` gauge. Each
  replica re-reads `control_settings` every 5 s. Frozen: approve → 423, prepare
  downgrades `auto` → `approve`, delivery returns `[]`.
- **O8.** Table `remediation_transitions (id bigserial PK, proposal_id uuid,
  at timestamptz default now(), kind text, actor text, detail jsonb)`, kinds
  `proposed | approved | rejected | command_issued | result | duplicate_result`,
  trigger raising on UPDATE/DELETE. Every `remediation_records` write appends a
  transition in the same transaction. Reject only `WHERE
  decision_state='pending'` (else 409). Result sets `result_json` only `WHERE
  result_json IS NULL`; a second result appends `duplicate_result` and returns
  200. `ApprovalRef::Human.user` = the actor string. Migration backfills
  transitions from existing rows with `actor='backfill'`. New `GET
  /api/remediations/{id}/transitions` (viewer).
- **Not in scope:** actuator recipient/ledger (S5), key rotation (S6),
  enrollment identity and cert renewal (S7), K8s transport (S10), mTLS
  termination, shared breaker state.

## Done when

| Outcome | Proven by | When |
|---|---|---|
| O1 the server refuses to start on a public bind without auth unless the insecure override is set | `cargo test -p ravn-server config::` (4 cases) | pre-merge |
| O2 only the target agent can fetch its commands and report results; agents need no admin credential | `cargo test -p ravn-server agent_routes` auth matrix + `cargo test -p ravn-agent enrollment` | pre-merge |
| O3 one approval yields exactly one command; approved commands survive restart | live tests `cargo test -p ravn-server -- --ignored concurrent_approve command_survives_restart` + `nix build .#remediation-e2e` | pre-merge |
| O4 a transient DB error during approve/reject leaves no stale dedup key | live test `cargo test -p ravn-server -- --ignored dedup_evicted` | pre-merge |
| O5 no API response gives a viewer an integration secret | `cargo test -p ravn-server settings_redact` | pre-merge |
| O6 guarded or dangerous templates are never auto-approved | `cargo test -p ravn-server policy::` | pre-merge |
| O7 admin can flip the kill switch at runtime; it survives restart and is audited | live test `cargo test -p ravn-server -- --ignored control_settings` | pre-merge |
| O8 every remediation state change is appended, never overwritten, with the real actor | live tests `cargo test -p ravn-server -- --ignored transitions` | pre-merge |

## Steps

1. **O1 startup auth gate** (PR A). `crates/ravn-server/src/config.rs:178-240`:
   add `insecure_no_auth: bool` from `RAVN_INSECURE_NO_AUTH`, and a
   `validate_auth(&self) -> anyhow::Result<()>` that errors when
   `!bind.ip().is_loopback()` and no `admin_token`/`viewer_token`/user OIDC is
   configured and not `insecure_no_auth`. Call it at the end of `from_env`.
   `main.rs`: when `insecure_no_auth`, `WARN` at startup and from a 10-minute
   `tokio::time::interval` task. Set `RAVN_INSECURE_NO_AUTH: "1"` with a
   "dev stack only" comment in `docker-compose.yml:31` and
   `demo/docker-compose.airgapped.yml:85`. `nixos/modules/control-plane.nix`:
   add `insecureNoAuth` (bool, default false) mapped to the env var, and an
   assertion that a non-loopback `bind` has a token or OIDC configured or
   `insecureNoAuth`. Unit tests for the four cases in the spec.
   → verify `cargo test -p ravn-server config::` and
   `docker compose -f docker-compose.yml config | grep RAVN_INSECURE_NO_AUTH`.
   Deps: none.
   Traps: `from_env` is read by tests through env vars; build the validation as
   a pure function over the parsed fields so tests don't mutate process env.
   The VM test binds `127.0.0.1` and must keep passing.

2. **O5 settings redaction** (PR A). `crates/ravn-server/src/api.rs:743-833`:
   remove `auto_remediation` and `risk_tier` from `SystemSettings`; empty the
   hardcoded `/home/olafkfreund/...` defaults; on GET replace non-empty
   secret fields with `"__redacted__"`; on PUT, for each secret field equal to
   the sentinel, keep the value from the existing file; write the file with
   mode 0600 (`std::os::unix::fs::OpenOptionsExt::mode`, then write). Handler
   tests named `settings_redact_*` using a temp dir (make the settings path
   injectable through a small helper taking `&Path`).
   → verify `cargo test -p ravn-server settings_redact`.
   Deps: none.
   Traps: the portal still sends `auto_remediation`; serde ignores unknown
   fields by default, keep it that way (no `deny_unknown_fields`). Portal
   rewiring is step 10.

3. **O6 safe-only auto** (PR A, manager). `crates/ravn-server/src/policy.rs:157-200`:
   change the `dangerous` guardrail to `tier != RiskTier::Safe`; in
   `Policy::load_file` warn once per rule with `decision = auto` and a non-safe
   tier. Update the module doc (lines 15-25), `policy/example.toml` and
   `policy/dev.toml` comments. Tests: auto rule for guarded → approve, safe →
   auto, dangerous → approve.
   → verify `cargo test -p ravn-server policy::`.
   Deps: none.
   Traps: existing test `kill_switch_forces_approve_but_keeps_forbid` must
   still pass; check `policy/dev.toml` for a guarded auto rule the demo relies
   on and note it in step 11's release note.

4. **O2 issue agent tokens** (PR B). `crates/ravn-core/src/enrollment.rs:29-55`:
   add `#[serde(default, skip_serializing_if = "Option::is_none")] pub agent_token: Option<String>`.
   New `crates/ravn-server/migrations/0006_agent_tokens.sql`:
   `ALTER TABLE agents ADD COLUMN IF NOT EXISTS agent_token_hash bytea;`
   plus a unique index on it. `api.rs:332 enroll`: generate 32 random bytes
   (`rand`/`getrandom`, whichever the workspace already uses), hex-encode, store
   SHA-256 via a new `db::set_agent_token_hash`, return it. New
   `AgentTokenCache` in `state.rs` (`RwLock<HashMap<[u8;32], Uuid>>`), loaded at
   startup in `main.rs`, updated on enroll and on `delete_agent`.
   → verify `cargo test -p ravn-server enroll` and `cargo test -p ravn-core`.
   Deps: none (PR B start).
   Traps: `sha2` may not be a dependency yet; prefer one the workspace already
   has (check `Cargo.lock`) before adding — if one is added, record it under
   Deviations and in `dependencies:` by re-approval. The token is never logged.

5. **O2 principal and agent-route auth** (PR B). `api.rs:592-700` and
   `auth.rs:213`: introduce `Principal` as in the decisions; `authorize`
   returns `(Role, subject)`. In `auth_mw`: static tokens → `Token`; agent-token
   cache hit → `Agent`; OIDC → `User`; auth disabled → `Insecure`. A
   `require_agent(principal, path_id)` check in `get_commands`,
   `post_command_result` (plus `command_id` match and ownership via the stored
   command) and `get_command_keys` (also accepts human principals). Admin
   static token on agent routes only with `RAVN_LEGACY_AGENT_AUTH=1`
   (`config.rs`), rate-limited `WARN`. Human principals on agent routes → 403.
   `/api/me` reads the role from the principal. Router tests `agent_routes_*`
   with `PgPool::connect_lazy` and a seeded cache: viewer → 403, other agent →
   403, own agent → 200, admin → 403, admin + legacy → 200, mismatched
   `command_id` → 403.
   → verify `cargo test -p ravn-server agent_routes`.
   Deps: 4.
   Traps: `/ws/events` takes the bearer from the query string; keep that path
   working. Until step 8 the ownership check uses the in-memory queue; step 8
   moves it to the DB.

6. **O2 agent side** (PR B). `crates/ravn-agent/src/enrollment.rs:46-100`:
   `Identity` gains `token_path` (`agent-token`); write it with the existing
   `write_private` (0600). If the cert exists but the token file does not and
   a bootstrap token is configured, re-enroll once. `remediation.rs:268-420`:
   the poll/result/keyring calls send the agent token when present, else
   `RAVN_API_TOKEN`. Unit tests: token file written 0600; bearer chosen
   correctly; an old-server response without `agent_token` leaves the fallback.
   → verify `cargo test -p ravn-agent`.
   Deps: 4.
   Traps: `Identity::complete()` must not start failing for agents with no
   enrollment configured (VM test path). Do not touch the actuator.

7. **O3/O7/O8 schema** (PR C). New
   `crates/ravn-server/migrations/0007_commands_control_audit.sql`:
   `remediation_commands`, `remediation_transitions` + `BEFORE UPDATE OR
   DELETE` trigger raising an exception, backfill (`proposed` for every row;
   `approved`/`rejected` from `decision_state`; `result` where `result_json IS
   NOT NULL`; actor `backfill`), `control_settings`, `control_settings_audit`
   (also append-only via the same trigger function). Indexes:
   `remediation_commands (agent_id) WHERE completed_at IS NULL`,
   `remediation_transitions (proposal_id, id)`.
   → verify `sqlx migrate run` against the devenv Postgres, then
   `psql -c "update remediation_transitions set kind='x'"` → error.
   Deps: none for the SQL; PR C starts after PR B merges.
   Traps: `remediation_records` is partitioned; `proposal_id` alone is not
   unique there, so `remediation_commands.proposal_id` has no FK. Migrations
   must be idempotent (`IF NOT EXISTS`) like 0001–0005.

8. **O3/O4/O8 transactional store** (PR C). `db.rs:600-800`: rewrite
   `approve_remediation`, `reject_remediation`, `insert_remediation`,
   `insert_auto_approved_remediation`, `record_remediation_result` to take a
   transaction, use the guarded `UPDATE … RETURNING proposal`, and append
   transitions with the actor. Add `enqueue_command`, `pending_commands_for`,
   `complete_command`, `list_transitions`. `command.rs:170-210`: `CommandQueue`
   wraps the pool. `remediation.rs:600-700` (`RemediationStore::approve/reject`):
   evict the dedup key from the returned proposal. `api.rs:463-520`: approve →
   sign, one transaction, 409 on already decided, respond after commit; reject
   → 409 when not pending; actor from `Principal`. `remediation.rs:800-835`
   auto path → one transaction. `post_command_result`: duplicate → 200 +
   `duplicate_result`. New route `GET /api/remediations/{id}/transitions`.
   Live tests (`#[ignore]`): `concurrent_approve` (two tasks, one command row,
   one 409), `command_survives_restart`, `dedup_evicted`,
   `transitions_append_only`, `reject_after_approve_conflicts`,
   `duplicate_result_kept`.
   → verify `cargo test -p ravn-server -- --ignored` against the devenv
   Postgres, `cargo test --workspace`, then `nix build .#remediation-e2e`.
   Deps: 5, 7.
   Traps: knowledge-base `record_outcome` reads the approver from
   `ApprovalRef::Human.user` (`api.rs:425`); it now gets the actor string —
   check `knowledge.rs` formats it sensibly. Keep the `#149` metrics calls in
   place.

9. **O7 runtime kill switch and freeze** (PR C). `policy.rs:135-160`:
   `auto_enabled` → `AtomicBool`, add `frozen`; `evaluate` reads them. `db.rs`:
   `load_control_settings`, `set_control_setting` (value + audit row, one
   transaction). `main.rs:180-215`: seed rows, load, spawn the 5 s refresh
   task; log once if `RAVN_REMEDIATION_AUTO` disagrees with the DB. `api.rs`:
   `GET/PUT /api/control`; approve → 423 when frozen; `get_commands` → `[]`
   when frozen. `metrics.rs`: `ravn_fleet_frozen` gauge; update
   `kill_switch_active` on change. Live test `control_settings_*`: flip,
   rebuild engine from DB sees it, audit row has actor, frozen → 423 and empty
   delivery, unfreeze → delivered.
   → verify `cargo test -p ravn-server -- --ignored control_settings`.
   Deps: 7, 8.
   Traps: `prepare` runs in spawned tasks; read atomics, never block on the DB
   in `evaluate`.

10. **Portal** (PR C). `portal/src/pages/Settings.tsx:13-230`: the auto toggle
    reads/writes `GET/PUT /api/control`; add a freeze toggle with a confirm
    dialog; both disabled for viewers (use the existing role from `/api/me`);
    stop sending `auto_remediation`/`risk_tier`; secret inputs show
    "unchanged" for `__redacted__` and send the sentinel back unless edited.
    `portal/src/pages/Remediations.tsx`: the detail drawer lists
    `/api/remediations/{id}/transitions` (kind, actor, time). Show the 409/423
    messages from approve/reject.
    → verify `pnpm -C portal build` and `pnpm -C portal exec tsc --noEmit`.
    Deps: 8, 9.
    Traps: the portal has its own components (`portal/src/components/ui`);
    reuse them, no new UI library.

11. **Docs and release note** (manager; each PR carries its part). New
    `docs/upgrading.md`: O1 breaking change and both fixes; O2 upgrade order
    (server with `RAVN_LEGACY_AGENT_AUTH=1` → agents → flag off); O6 behaviour
    change; O7 env var now only seeds the DB. `README.md` policy paragraph and
    `docs/architecture.md` auth/audit sections match the code; roadmap M6.5
    ticks S1–S4, S8, S9.
    → verify `grep -n "RAVN_INSECURE_NO_AUTH\|RAVN_LEGACY_AGENT_AUTH" docs/upgrading.md`
    and the Jekyll front matter matches other `docs/*.md`.
    Deps: the step whose behaviour each section documents.
    Traps: no claims ahead of the code (the review's honesty finding).

## Post-merge

1. After PR C merges: run `nix build .#remediation-e2e` and
   `nix build .#airgapped-e2e` on main; comment the result on #169 and tick
   the M6.5 items in the roadmap.

## Tests

- Every PR: `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo fmt --check`.
- PR B, PR C: `cargo test -p ravn-server -- --ignored` against the devenv
  Postgres (`devenv up` provides it), and `nix build .#remediation-e2e`.
- PR C: `pnpm -C portal build`.

## Rollback

Each PR reverts with `git revert`. Migrations 0006 and 0007 are additive
(new column, new tables); after a revert the old code ignores them, so no
down-migration is needed. If PR B is reverted after agents were upgraded,
agents fall back to `RAVN_API_TOKEN` because the server stops issuing and
checking agent tokens. If PR C is reverted, approved commands still sitting in
`remediation_commands` are not delivered by the old in-memory queue; approve
them again after the revert.

## Deviations

None yet.

## Evidence

None yet.

## Review triage

None yet.
