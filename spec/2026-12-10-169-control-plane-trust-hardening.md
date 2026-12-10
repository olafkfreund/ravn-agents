---
status: approved
issue: 169
intent: intent/2026-12-10-169-control-plane-trust-hardening.md
---

# Spec: Control-plane trust-chain hardening

## Amendments after plan review (round 1)

The Codex plan review (recorded in the plan's Review triage) found design gaps.
These amendments **supersede** the matching parts of the Design below.

- **A1 — O2 token lookup is authoritative in Postgres** (supersedes "in-memory
  cache … invalidated on enroll/delete"). `auth_mw` looks the token hash up in
  `agents` on each agent request (unique index), so a rotation or deletion on
  one replica takes effect on all replicas immediately.
- **A2 — O2 re-enrollment cannot hijack an enrolled agent.** When an agent ID
  already has a token hash, `/enroll` for that ID also requires its current
  agent token. An agent with no hash yet (first enrollment, or upgrading)
  needs only the bootstrap token. A lost token is recovered by an admin
  deleting the agent, which clears the hash. Remaining limit, stated in the
  docs: a bootstrap-token holder can still enroll *new* agent IDs (S7).
- **A3 — O2 ownership in PR B comes from `remediation_records`**
  (`agent_id`, `command_id`), not the in-memory queue, which drains on read.
- **A4 — O2 agent fallback.** An agent whose token gets a 401 retries that call
  once with `RAVN_API_TOKEN` and logs a warning, so a server rollback does not
  strand it.
- **A5 — O4 dedup moves into Postgres** (supersedes "evict from RETURNING").
  New table `pending_faults (dedup_key text PK, proposal_id uuid,
  proposal_created_at timestamptz)`. The proposal insert claims the key in the
  same transaction (`ON CONFLICT DO NOTHING` → duplicate); approve, reject and
  the auto path release it in their transaction. The in-memory `pending_keys`
  set is removed. This also closes the multi-replica duplicate-proposal race.
- **A6 — O3 retries and conflicts.** `remediation_commands` has a unique index
  on `proposal_id`. The auto path inserts the command only if its record insert
  affected a row. Approve: 404 only when the proposal does not exist, 409 when it
  exists but is not pending, 500 on a DB error.
- **A7 — O3 signer changes.** At startup the server completes, as
  `unverifiable`, every outstanding command whose `kid` is not in the current
  keyring, and appends a transition. Restart tests use a persisted
  `RAVN_COMMAND_KEY`.
- **A8 — O7 is one versioned row** (supersedes the key/value
  `control_settings`). `control_state (id int PK CHECK (id = 1),
  auto_remediation bool, freeze bool, version bigint, updated_at, updated_by)`.
  PUT updates it with `version = version + 1` and writes the audit row (old and
  new snapshot) in one transaction. A replica applies a snapshot to its
  in-process copy only if its version is newer, so a stale refresh can never
  undo a newer change. Freeze is enforced in SQL at the boundary: the approve
  transaction reads `control_state` `FOR SHARE`, and the delivery query filters
  on it. The in-process copy only steers `prepare`'s auto decision.
- **A9 — PR C is a stop-the-world upgrade.** All server replicas stop before
  migration 0007 runs, so no old writer can skip transitions after the
  backfill. Transitions and commands carry `proposal_created_at` as well as
  `proposal_id`. The migration aborts if any `proposal_id` is duplicated in
  `remediation_records`. The append-only trigger also fires on `TRUNCATE`.
- **A10 — O5 writes atomically.** The settings file is written to a temp file
  with mode 0600 in the same directory and renamed into place, under a process
  lock, so a legacy 0644 file is replaced and overlapping saves cannot restore
  an old secret.
- **A11 — O1 needs a NixOS token option.** The NixOS module gains
  `adminTokenFile`/`viewerTokenFile` (via `LoadCredential`), and the server
  reads `RAVN_ADMIN_TOKEN_FILE`/`RAVN_VIEWER_TOKEN_FILE`. The module asserts
  that a non-loopback bind has one of those, OIDC, or `insecureNoAuth`. Every
  shipped public-bind config is updated: the demo container in `flake.nix` sets
  `insecureNoAuth`; the reference control plane in `flake.nix` and
  `nixos/configurations/airgapped.nix` set `adminTokenFile`; the quickstart
  compose requires `RAVN_ADMIN_TOKEN` from the environment.
- **A12 — rollback keeps migrations.** A revert removes code, never migration
  files, because the server refuses to start when an applied migration is
  missing. Before reverting PR C: freeze, wait out the command TTL, then revert.

## Decisions on the intent's open questions

The owner approved the intent without overriding the recommendations, so they
stand:

1. **Kill switch:** two runtime settings. `auto_remediation` (off = everything
   needs a human; today's `RAVN_REMEDIATION_AUTO`) and `freeze` (on = nothing is
   dispatched, human-approved included).
2. **Breaking change for O1:** accepted, with a release note.
3. **Agent credential:** decided here, see O2. A per-agent token issued at
   enrollment; mTLS termination is rejected below.
4. **Delivery:** one intent/spec/plan, landed as three PRs:
   **A** = O1, O5, O6 · **B** = O2 · **C** = O3, O4, O7, O8.

## Facts the design rests on

- The server serves plain HTTP (no TLS listener); the enrolled client
  certificate is never presented on the API. Agents authenticate with the
  shared `RAVN_API_TOKEN` bearer (`agent/config.rs:349`,
  `agent/remediation.rs:386-409`), and posting a result needs the admin role.
- The agent writes its at-most-once ledger entry **before** dispatching to the
  actuator (`agent/remediation.rs:131`), so the server may deliver a command
  more than once without it running twice on that host.
- `CommandQueue.results` (`command.rs:176`) is only read by its own unit test.
- The portal's `auto_remediation` and `risk_tier` settings write
  `settings.json`, which nothing in the policy path reads
  (`api.rs:770-833`, `policy.rs:140`).
- CI has no Postgres; DB tests are `#[ignore]` live tests. The NixOS VM test
  `nix build .#remediation-e2e` runs the full heal loop on loopback with no auth
  (`nixos/tests/remediation.nix:29-52`).

## Design

### Principal (shared by O1, O2, O8)

`auth_mw` (`api.rs:649`) resolves the caller to a `Principal` request extension
in place of the bare `Role`:

```rust
enum Principal {
    User { subject: String, role: Role },   // OIDC: `email`, else `preferred_username`, else `sub`
    Token { name: &'static str, role: Role }, // "admin-token" | "viewer-token"
    Agent { id: Uuid },                     // per-agent token (O2)
    Insecure,                               // RAVN_INSECURE_NO_AUTH dev mode, acts as admin
}
```

`UserAuth::authorize` (`auth.rs:213`) returns the subject string alongside the
role. `/api/me` and the RBAC check read the role from the principal. Agents
have no role: an `Agent` principal may call only the agent routes (below), and
human principals may not call them.

### O1 — refuse to start without auth on a public bind

In `Config::from_env` (`config.rs:181`), after parsing: if the bind address is
not loopback and none of `admin_token`, `viewer_token` or user OIDC is set,
fail with an error naming the fix, unless `RAVN_INSECURE_NO_AUTH=1`. In that
case log a `WARN` at startup and every 10 minutes. Loopback binds without auth
keep working (the VM test and local dev use this).

Callers to update: `docker-compose.yml` and `demo/docker-compose.airgapped.yml`
set `RAVN_INSECURE_NO_AUTH=1` with a comment that it is a dev stack;
`nixos/modules/control-plane.nix` gets an `insecureNoAuth` option (default
false) plus an assertion matching the server check; Helm values the same if the
chart deploys the server.

### O2 — per-agent credentials for the agent routes

- **Issue.** `/enroll` (`api.rs:332`) generates a 32-byte random token, stores
  its SHA-256 in a new `agents.agent_token_hash` column, and returns it in
  `EnrollResponse.agent_token` (new optional field in `ravn-core`). Enrollment
  stays idempotent; re-enrolling rotates the token.
- **Store.** The agent writes it to `agent-token` in its credential directory,
  mode 0600, next to the certificate. An agent with a certificate but no token
  file re-enrolls once at startup (enrollment is idempotent).
- **Present.** The agent sends `Authorization: Bearer <agent token>` on
  `GET /agents/{id}/commands`, `POST /agents/{id}/commands/{cmd}/result` and
  `GET /command-keys`. If it has no agent token it falls back to
  `RAVN_API_TOKEN` (old servers, legacy mode).
- **Check.** `auth_mw` hashes the bearer and looks it up (in-memory cache keyed
  by hash, filled from Postgres, invalidated on enroll/delete) → `Agent { id }`.
  The three agent routes require `Agent { id }` with `id == {id}` in the path,
  else 403. `GET /command-keys` also stays open to human principals (public keys
  only). `post_command_result` additionally requires
  `result.command_id == {cmd}` and that the stored command belongs to that agent.
- **Rolling upgrade.** `RAVN_LEGACY_AGENT_AUTH=1` (default off) lets the admin
  static token call the agent routes, with a `WARN` per agent per hour. Upgrade
  order, in the release note: server with the flag on → agents (they re-enroll
  and get tokens) → flag off.
- **Auth disabled** (loopback or `RAVN_INSECURE_NO_AUTH`): agent routes stay
  open, as today, so the VM test and demo keep working.

Bootstrap-token sharing and caller-chosen UUIDs stay as they are (S7, a later
slice); the token is bound to the UUID that enrolled.

### O3 — durable command queue, atomic approval

New table `remediation_commands`:
`command_id uuid PK, proposal_id uuid, agent_id uuid, envelope jsonb,
created_at, expires_at, last_delivered_at, delivery_count int, completed_at`.

- **Approve** (`api.rs:463`): sign first (pure), then in one transaction:
  `UPDATE remediation_records … WHERE proposal_id=$1 AND decision_state='pending'
  RETURNING proposal` → zero rows means 409 `already decided`; else
  `INSERT INTO remediation_commands`, append the transitions (O8), commit.
  Respond only after commit. The row lock makes concurrent approvals produce
  one command and one 409.
- **Auto path** (`remediation.rs:800`): the auto-approved record insert and the
  command insert share one transaction the same way.
- **Delivery:** `GET /agents/{id}/commands` returns rows with
  `agent_id = $1 AND completed_at IS NULL AND expires_at > now()`, updating
  `last_delivered_at` and `delivery_count`. Commands are **not** removed on
  read; they leave the queue when a result arrives (`completed_at`) or they
  expire. Redelivery is safe because the agent's ledger is written before
  execution. This also means a lost GET response no longer loses work.
- `CommandQueue` (`command.rs:170-210`) becomes a thin wrapper over these
  queries; the in-memory `pending` and `results` go away.

### O4 — no stale dedup keys (#163)

`RemediationStore::approve` and `reject` (`remediation.rs`) compute the dedup
key from the proposal returned by the same `UPDATE … RETURNING` that performs
the transition, instead of a separate prior fetch. If the update finds the row,
the key is evicted; a fetch error can no longer skip eviction.

### O5 — no secrets in API responses

- `GET /api/settings` replaces every non-empty secret field
  (`backstage_token`, `confluence_token`, `notion_api_key`) with the sentinel
  `"__redacted__"`. `PUT` keeps the stored value when it receives the sentinel.
- `settings.json` is written with mode 0600.
- The hardcoded `/home/olafkfreund/...` defaults in `get_settings`
  (`api.rs:800-801`) become empty strings.
- `auto_remediation` and `risk_tier` are removed from `SystemSettings`; the
  portal reads and writes the kill switch through O7's endpoint. Unknown fields
  in an existing `settings.json` are ignored by serde, so old files still load.

### O6 — only `safe` can auto-execute

In `PolicyEngine::evaluate` (`policy.rs:157`) the guardrail changes from "auto
for `dangerous` → approve" to "auto for anything not `safe` → approve", with
the same warning log. `policy/example.toml` and the policy docs say so. A
`guarded` auto rule loads without error but has no effect; the server logs one
warning per such rule at load.

### O7 — runtime kill switch and freeze

- New table `control_settings (key text PK, value jsonb, updated_at,
  updated_by)` with rows `auto_remediation` and `freeze`, and an append-only
  `control_settings_audit (id bigserial, changed_at, actor, key, old, new)`.
- At startup, a missing `auto_remediation` row is seeded from
  `RAVN_REMEDIATION_AUTO` (current default off); `freeze` is seeded false. After
  that the DB value wins and the env var is ignored (logged once).
- `PolicyEngine.auto_enabled` becomes an `AtomicBool`; a new `frozen:
  AtomicBool` sits beside it. Both are updated by the endpoint below.
- `GET /api/control` (viewer) returns both values with `updated_by`/`updated_at`.
  `PUT /api/control` (admin) changes them in one transaction with the audit row,
  then updates the atomics and the `kill_switch_active` metric, plus a new
  `ravn_fleet_frozen` gauge.
- **While frozen:** `approve` returns 423 Locked; `prepare` downgrades `auto`
  to `approve` (proposals still queue for later); command delivery returns an
  empty list (queued commands are held, and expire on their TTL as usual).
- Portal Settings page: the existing auto toggle moves to `/api/control`, plus a
  freeze toggle with a confirmation step, both admin-only. The MCP server gains
  no new tool in this slice.
- Multi-replica: each replica reads `control_settings` every 5 s, so a change
  reaches all replicas within 5 s. (Shared breaker state is E6, out of scope.)

### O8 — append-only audit with the real actor

- New table `remediation_transitions (id bigserial PK, proposal_id uuid,
  at timestamptz default now(), kind text, actor text, detail jsonb)`. `kind` is
  one of `proposed | approved | rejected | command_issued | result |
  duplicate_result`. A trigger raises on any `UPDATE` or `DELETE` of this table.
- Every write to `remediation_records` appends a transition in the same
  transaction. `remediation_records` stays as the current-state view the
  portal reads.
- Guards that stop overwrites: `reject` only `WHERE decision_state='pending'`
  (409 otherwise); a result sets `result_json` only `WHERE result_json IS NULL`.
  A second result is appended as `duplicate_result` and answered 200, so a
  retrying agent is not stuck.
- `actor` is taken from the principal: `user:<subject>`, `token:admin-token`,
  `agent:<uuid>`, `policy:auto`, or `insecure`. `ApprovalRef::Human.user`
  carries the same string, so the knowledge base and portal show the person.
- The migration backfills one transition per existing state (proposed, plus
  approved/rejected/result where set) with `actor='backfill'`, so existing
  history reads the same.
- `GET /api/remediations/{id}/transitions` (viewer) returns the log; the portal
  remediation drawer lists it.

### Migrations

- `0006_agent_tokens.sql` (PR B): `agents.agent_token_hash`.
- `0007_commands_control_audit.sql` (PR C): `remediation_commands`,
  `remediation_transitions` + trigger + backfill, `control_settings`,
  `control_settings_audit`.

## Alternatives rejected

- **mTLS termination in `ravn-server`** for O2: the right end state, but it
  changes every deployment (TLS at the server vs. at a proxy), the portal's
  origin, and the Helm/NixOS modules. Per-agent bearer tokens close the hole now
  and can later be bound to the certificate.
- **Keep `GET /commands` drain semantics, guarded by RBAC only:** fixes the
  viewer case but not lost responses or restart loss (O3).
- **Leased, exactly-once delivery from the server:** more state and timeouts;
  unnecessary because the agent ledger already makes redelivery safe.
- **Replace `remediation_records` with an event-sourced log only:** every read
  path and the portal would need rewriting. The transitions table plus guarded
  updates gives append-only history at a fraction of the change.
- **Kill switch in `settings.json`:** a file per replica, no audit, and the
  current file is not read by anything.
- **OPA/Rego for O6:** larger than needed; tracked as D3 in the review.

## Risks

- **Upgrades lock out agents (O2)** if the server is upgraded without
  `RAVN_LEGACY_AGENT_AUTH=1`: commands stop flowing (agents still detect and
  report). Mitigation: release note, `WARN` on every 401 from a known agent ID,
  and the flag.
- **Unauthenticated deployments stop starting (O1).** Intended; release note
  and an error message that names both fixes.
- **Redelivery noise (O3):** an agent sees the same command each poll until its
  result lands; the ledger skips it. Cost: a few extra rows per poll. If the
  result POST is lost, the command stays undelivered-complete until it expires
  and shows as "no result" (agent result retry is R1, a later slice).
- **Migration 0007** runs a backfill over `remediation_records`; at current
  scale this is seconds. It is additive; rollback leaves the new tables unused.
- **Behaviour change (O6):** a deployment that relies on auto-approving
  `guarded` templates will see them wait for a human. This is the documented
  behaviour; called out in the release note.
- Hosts: all of this is code in this repo. No deploy to shared hosts is part
  of this task.

## Verification

- **O1:** unit tests on `Config` validation: `0.0.0.0` + no auth → error;
  `127.0.0.1` + no auth → ok; `0.0.0.0` + no auth + `RAVN_INSECURE_NO_AUTH=1` →
  ok; `0.0.0.0` + admin token → ok. `nix build .#remediation-e2e` still passes
  (loopback). `docker compose config` shows the override set.
- **O2:** router tests through `auth_mw` with a lazy pool and a seeded token
  cache: viewer token → 403 on `GET /agents/{id}/commands`; agent A's token on
  agent B's path → 403; agent A on its own path → 200; admin token → 403 unless
  `RAVN_LEGACY_AGENT_AUTH=1`; result with mismatched `command_id` → 400/403.
  Agent unit test: token file written 0600 and sent as bearer.
- **O3:** live Postgres tests (`#[ignore]`, run with `cargo test -- --ignored`
  against the devenv Postgres): two concurrent approvals → exactly one command
  row and one 409; enqueue, drop the `RemediationStore`/queue, rebuild from the
  pool, `GET` → command still delivered; repeated `GET` returns it until a
  result is posted. `nix build .#remediation-e2e` passes (full heal loop over
  the DB queue).
- **O4:** live test with an injected failure on the fetch path no longer
  applies (the fetch is gone); test instead that approve and reject evict the
  key on success and that a new proposal for the same fault is admitted
  immediately after.
- **O5:** handler test: settings with a token → GET returns `__redacted__`;
  PUT with the sentinel keeps the stored token; file mode is 0600.
- **O6:** `policy.rs` unit tests: auto rule for `guarded` → `approve`; for
  `safe` → `auto`; for `dangerous` → `approve`.
- **O7:** live test: `PUT /api/control` flips `auto_remediation`; a new
  `PolicyEngine` built from the same DB sees the new value (restart survival);
  one audit row per change with the actor. Frozen: approve → 423, delivery
  returns `[]`, unfreezing delivers the held command.
- **O8:** live tests: approve then reject → 409 and the approved state
  unchanged; two results → the first kept, a `duplicate_result` transition
  appended; `UPDATE remediation_transitions` raises; an OIDC-authenticated
  approval records `user:<email>` in both the transition and
  `ApprovalRef::Human.user`.
- All PRs: `cargo test --workspace`, `cargo clippy --workspace -- -D warnings`,
  `pnpm -C portal build`, and `nix build .#remediation-e2e`.
