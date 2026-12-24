---
status: approved
issue: 177
author: olafkfreund
spec: spec/2026-12-24-177-command-trust.md
coders:
  1: agy   # independent (no deps), a separate crate that passes its own tests; owner asked for agy
  5: agy   # independent (no deps), actuator crate with its own tests; owner asked for agy
  6: agy   # independent once 5 is done, same files and same agy session; owner asked for agy
  9: agy   # independent docs (names are fixed below), checked by the techdocs drift check; owner asked for agy
tiers:
  1: "heavy — crypto: keyring signature and verification"
  2: "heavy — crypto: what the control plane publishes as the trust set"
  3: "heavy — security: the agent's pinned trust root"
  4: "heavy — concurrency and authorization: blocking dispatch, agent binding"
  5: "heavy — security: privileged argv and peer check"
  6: "heavy — security: the actuator's trust root"
  7: "heavy — security and concurrency: replay ledger, agent binding"
  8: "heavy — deployment: NixOS module, units, new required settings"
  9: "standard — docs incl. a changed rotation procedure; drift check"
reviewers:
  - agy   # plan review (owner asked for agy)
  - claude   # diff review by Fable (owner asked)
files:
  - intent/2026-12-24-177-command-trust.md
  - spec/2026-12-24-177-command-trust.md
  - plan/2026-12-24-177-command-trust.md
  - crates/ravn-crypto/src/lib.rs
  - crates/ravn-server/src/command.rs
  - crates/ravn-agent/src/remediation.rs
  - crates/ravn-agent/src/enrollment.rs
  - crates/ravn-agent/src/main.rs
  - crates/ravn-actuator/src/lib.rs
  - crates/ravn-actuator/src/main.rs
  - crates/ravn-actuator/Cargo.toml   # uuid moves to [dependencies]
  - Cargo.lock
  - nixos/modules/agent.nix
  - nixos/tests/remediation.nix
  - nixos/tests/airgapped.nix
  - nixos/configurations/airgapped.nix
  - flake.nix
  - demo/host-agent/units/ravn-actuator.service
  - dist/systemd/ravn-actuator.service
  - dist/systemd/ravnd.service
  - docs/key-rotation-runbook.md
  - docs/upgrading.md
  - docs/host-quickstart.md
  - docs-techdocs/key-rotation-runbook.md   # generated copy
  - docs-techdocs/upgrading.md              # generated copy
  - docs-techdocs/host-quickstart.md        # generated copy
dependencies:
  - crates/ravn-actuator/Cargo.toml   # uuid 1, already a dev-dependency and in Cargo.lock
---

# Plan: Close the gaps in the command trust chain

Issues #177 and #180. One PR. Everything needed to implement is in this file.

## Approved decisions (carried from the spec)

- **Signed keyring.** Document: `{active_kid, keys, issued_at, sig}`. Signed
  bytes: `b"ravn-keyring-v1\n"` + `serde_json` of a struct
  `{active_kid, keys: BTreeMap (re-encoded), issued_at}` (a struct, not
  `json!`, so field order is fixed). Signed by the server's active key,
  `issued_at` = server start in unix seconds. A verifier accepts an update only
  if `sig` verifies under any **pinned** key and `issued_at >=` the pinned one.
  `from_json` rejects `kid != key_id(key)`; `issued_at` defaults to 0.
- **Rotation** is pre-publish (new public key into
  `RAVN_COMMAND_PREVIOUS_KEYS_DIR` while the old key signs), then cut over,
  then retire. Compromise or a host that missed the pre-publish: re-pin by hand.
  No cross-signing, no kept private keys.
- **Enrollment** never overwrites an existing pin.
- **Actuator keyring file** must be uid 0 and `mode & 0o022 == 0`, checked on
  the open handle. Startup: untrusted or unreadable → exit; missing → fall back
  to `RAVN_COMMAND_PUBKEY`. Reload: untrusted → warn, keep current.
- **Agent binding.** `ravnd` and the actuator reject `env.agent_id` other than
  their own. The actuator requires `RAVN_AGENT_ID` (UUID) or exits. NixOS gets
  `services.ravn.agent.agentId`, required non-empty when remediation is on.
- **Replay ledger.** `$STATE_DIRECTORY/command-ledger` (default dir
  `/var/lib/ravn-actuator`), lines `<uuid> <expires_at unix>`. A claim reads the
  clock under the ledger lock, refuses `expires_at < now` and prunes only those
  lines (strict `<`); rewritten via temp (mode `0600`) + `sync_all` + rename.
  State directory mode `0700` in every actuator unit. Fail closed.
- **Unit argv** gets `--`; `is_valid_unit` unchanged (`-.mount` is legal).
- **`RAVN_ALLOWED_UID`** set but unparseable → exit. Unset: unchanged.
- **Dispatch** runs in `spawn_blocking` on a cloned keyring; write timeout 10 s,
  read timeout `verify.timeout_s + 300 s`.
- **Out of scope:** `ravn-k8s`, envelope format, new dependencies.

## Done when

| Outcome | Proven by | When |
|---|---|---|
| O1 agent accepts only a newer keyring signed by a trusted key; bad kid refused | tests of steps 1 and 3 | pre-merge |
| O2 planned rotation works without re-enrollment | rotation walk test (step 3) | pre-merge |
| O3 actuator trusts only a root-owned, non-writable keyring file | tests of step 6 | pre-merge |
| O4 a command for another agent does not run | tests of steps 4 and 7 | pre-merge |
| O5 actuator executes a command once, across restarts | replay test (step 7) | pre-merge |
| O6 unit names are never options | argv test (step 5) | pre-merge |
| O7 bad RAVN_ALLOWED_UID stops the actuator | parse test (step 5) | pre-merge |
| O8 a hung actuator does not stall the agent | tests of step 4 | pre-merge |
| O9 shipped configs work; upgrade and rotation documented | nix flake check, both VM tests, techdocs drift check | pre-merge |

## Steps

For every heavy step, write the test first, see it fail, record it as the red
line. Where a test needs a new signature, add the signature without the check
first, so that the red run is a failing assertion.

1. `crates/ravn-crypto/src/lib.rs:156-160` (`Keyring`), `:230-259`
   (`to_json`/`from_json`), `:284-310` (`VerifyError`), tests from `:314`:
   add field `issued_at: i64` (default 0, getter); `from_json` reads it and
   returns `KeyError::BadKey` when `kid != key_id(key)`; add
   `pub fn to_signed_json(&self, key: &SigningKey, issued_at: i64) -> String`
   and `pub fn verify_update(&self, json: &str) -> Result<Keyring, VerifyError>`
   as in the decisions; add `VerifyError::Stale` (with `Display` text) for an
   older `issued_at`; no `sig` → `MissingSignature`, unparseable →
   `BadEncoding`. Tests: round trip; unsigned, foreign-signed, tampered and
   older documents refused; mismatched kid refused; old `from_json` input still
   parses. → verify by `cargo test -p ravn-crypto`
   Deps: none
   Traps: `to_json()` stays as is (tests and agents use it); no new dependency.
   Skills: none
2. `crates/ravn-server/src/command.rs:105-109`: build `keyring_json` with
   `ring.to_signed_json(&key, chrono::Utc::now().timestamp())`. Test beside
   `keyring_advertises_active_plus_previous_keys` (`:270-311`): a ring holding
   only the previous key, with the new public key pre-published, accepts the
   published document via `verify_update` (red before the change:
   `MissingSignature`). → verify by `cargo test -p ravn-server command::`
   Deps: 1
   Traps: `/command-keys` and enrollment (`api.rs:389`, `:405-413`) serve this
   string; no change there.
   Skills: none
3. `crates/ravn-agent/src/remediation.rs:389-436` (`refresh_keyring`): change =
   kids differ, active kid differs, or higher `issued_at`; when changed, pin
   only the result of `current.verify_update(&json)`, else `warn!` and keep.
   Parse errors and empty rings keep their branches.
   `crates/ravn-agent/src/enrollment.rs:121-136`: write `command_pubkey.b64` and
   `command_keyring.json` only when
   `crate::remediation::load_pinned_keyring(&config.cred_dir)` is `None`.
   Tests: unsigned and attacker-signed documents from a mock server leave ring
   and disk unchanged (red today); re-enrollment keeps an existing pin (red
   today); a walk through pre-publish → cutover → retire succeeds and replaying
   the overlap document afterwards is refused.
   → verify by `cargo test -p ravn-agent`
   Deps: 1
   Traps: the test near `remediation.rs:975-1030` serves `to_json()` and expects
   a swap: serve a signed document instead. A warning on every poll is wrong
   when nothing changed (old server).
   Skills: none
4. `crates/ravn-agent/src/remediation.rs:112-140` (`process_command`): take
   `agent_id: Uuid`; after `verify_envelope_with`, return `Rejected` when
   `env.agent_id.0 != agent_id`, without recording it. `:149-161`
   (`send_to_actuator`): compute the read timeout and call an inner function
   that takes it and sets `set_read_timeout`/`set_write_timeout`. `:438-473`
   (`poll_once`): take `&Arc<Ledger>`, clone ring, envelope, ledger and socket
   path, and run `process_command` in `tokio::task::spawn_blocking`; hold no
   lock across the await. Update callers and tests (`main.rs:179-192` only if
   types require it). Tests on `poll_once` with a mock HTTP server: an envelope
   for another agent never connects to the socket (red today); on a
   current-thread runtime a ticker task advances while a socket that answers
   late holds the dispatch (red today); the inner send against a silent socket
   errors within its timeout. → verify by `cargo test -p ravn-agent`
   Deps: 3
   Traps: the ledger write must stay before dispatch (at-most-once).
   Skills: none
5. `crates/ravn-actuator/src/lib.rs:325-343`: build the three unit commands with
   one helper `fn systemctl(verb, unit) -> Command` adding `--`; test its
   `get_args()`. `crates/ravn-actuator/src/main.rs:27`: a function
   `parse_allowed_uid(Option<OsString>) -> anyhow::Result<Option<u32>>` using
   `var_os`; set but not a `u32` (including empty) is an error; unit test.
   → verify by `cargo test -p ravn-actuator`
   Deps: none
   Traps: do not reject a leading `-` in `is_valid_unit`; `NixRollback` takes no
   unit.
   Skills: none
6. `crates/ravn-actuator/src/lib.rs`: add `pub fn read_trusted_keyring(path)`
   (open, `metadata()` on the handle via `std::os::unix::fs::MetadataExt`,
   require uid 0 and `mode & 0o022 == 0`, read from the same handle; the rule as
   a small predicate function) and use it in `reload_keyring` (`:466-489`) and
   in `main.rs:34-45`, where only `NotFound` falls back to
   `RAVN_COMMAND_PUBKEY` and every other error exits. Fix the module docs
   (`main.rs:5-8`, `lib.rs:403-408`): the file is root-managed, not `ravnd`'s.
   Tests: predicate table; `reload_keyring` on a `0o666` file holding another
   key keeps the current ring (red today). → verify by
   `cargo test -p ravn-actuator`
   Deps: 5
   Traps: follow symlinks (NixOS `/etc` files point into the store); tests may
   run as non-root or root, so the refusal test uses mode, not owner.
   Skills: none
7. `crates/ravn-actuator/src/lib.rs`: add `ReplayLedger` (mutex around
   `HashMap<Uuid, i64>`, `open(dir)`, `claim(id, expires_at) ->
   io::Result<bool>`) as in the decisions (`now` is read inside the lock;
   connections run concurrently, so a caller's earlier `now` could re-admit an
   id another claim just pruned; create the temp file with
   `OpenOptionsExt::mode(0o600)`); `serve` (`:409-464`) takes the local
   agent id and the ledger and passes them to `handle_connection` (`:491-524`),
   which after the Kubernetes check does: `verify_envelope_with` → agent id →
   `claim` → `handle_command`, answering `Rejected` for each failure.
   `main.rs`: require `RAVN_AGENT_ID` (parse as UUID), open the ledger in
   `$STATE_DIRECTORY` or `/var/lib/ravn-actuator`, fail to start if it cannot be
   opened or written. `Cargo.toml`: move `uuid` to `[dependencies]`.
   Tests over `handle_connection` with a socket pair and `MockExecutor`: wrong
   agent runs nothing; second submission rejected, also with a reopened ledger;
   expired entries are pruned and an expired claim is refused; the ledger file
   mode is `0600`; a bad signature claims nothing.
   → verify by `cargo test -p ravn-actuator` and
   `cargo clippy --workspace --all-targets -- -D warnings`
   Deps: 6
   Traps: `handle_command`'s signature stays (the k8s executor calls it,
   `crates/ravn-k8s/src/command_loop.rs:108`); claim only verified commands.
   Skills: none
8. Deployment. `nixos/modules/agent.nix`: option `agentId`
   (`types.nullOr types.str`, default null) near `:75-105`; assertion beside
   `:382-389` that `agentId != null && agentId != ""` when `remediation.enable`
   (an empty value makes `ravnd` generate an id and the actuator exit); set `RAVN_AGENT_ID`
   through `environment` on `ravnd` (`:544-569`, whenever non-null) and on
   `ravn-actuator` (`:605-615`); add `StateDirectory = "ravn-actuator"` and
   `StateDirectoryMode = "0700"` to the actuator (`:616-649`). Set `agentId` in
   `nixos/tests/remediation.nix:54`, `nixos/tests/airgapped.nix:121` (fixed test
   UUIDs), `nixos/configurations/airgapped.nix:189` and `flake.nix:351`
   (`"REPLACE_WITH_A_STABLE_UUID"`, like the pubkey placeholder).
   `demo/host-agent/units/ravn-actuator.service:6-10`: `RAVN_AGENT_ID` equal to
   the one in `ravnd.service:12`, `StateDirectory=ravn-actuator`,
   `StateDirectoryMode=0700`.
   `dist/systemd/ravn-actuator.service:21-55`: document and add `RAVN_AGENT_ID`,
   `StateDirectory=ravn-actuator` and `StateDirectoryMode=0700` (the unit is
   `Group=ravn` with `UMask=0007`, so the default `0755` would let group `ravn`
   write the ledger);
   `dist/systemd/ravnd.service:40-45`: commented `RAVN_AGENT_ID` with the
   remediation lines.
   → verify by `nix flake check -L`, `nix build .#remediation-e2e -L` and
   `nix build .#airgapped-e2e -L`
   (red: the VM test before the `.nix` edits, where the actuator exits for lack
   of `RAVN_AGENT_ID`)
   Deps: 7
   Traps: `ProtectSystem=strict` makes only `StateDirectory` writable; the manager
   runs the builds; no deploy.
   Skills: nixos-standards
9. Docs. `docs/key-rotation-runbook.md`: keyring row and check-in text
   (`:30-50`) say signed, with `issued_at`; routine rotation (`:88-135`) becomes
   pre-publish → cut over → retire, including rollback; compromise (`:138-175`)
   and offline hosts re-pin by writing the control plane's `/command-keys`
   output, fetched over a trusted channel, to
   `<cred_dir>/command_keyring.json` and updating the actuator's pubkey; the
   reference table (`:188-199`) says the actuator file must be root-owned and
   is not `ravnd`'s, and lists `RAVN_AGENT_ID`. `docs/upgrading.md`: a new
   section for #177/#180 with the mix table and upgrade order from the spec,
   and the `agent-token`/`agent.crt` note. `docs/host-quickstart.md:197-240`:
   one stable `RAVN_AGENT_ID` for both units. Then run
   `./scripts/techdocs-sync.sh` and keep only the three listed copies' changes.
   → verify by `./scripts/techdocs-sync.sh && git status --porcelain` showing
   only listed files
   Deps: none
   Traps: CI fails on docs-techdocs drift; never edit `docs-techdocs/` by hand.
   Skills: none

## Post-merge

1. Confirm the `vmtest` workflow is green on main.
2. Tell the owner to follow the new section of `docs/upgrading.md` before
   upgrading any host with remediation enabled, and offer a follow-up issue for
   `ravn-k8s-executor` (static key, in-memory replay set, no agent binding).

## Tests

- `cargo test --workspace` → all pass (live Postgres tests as CI runs them).
- `cargo clippy --workspace --all-targets -- -D warnings` → clean.
- `nix flake check -L`, `nix build .#remediation-e2e -L` and
  `nix build .#airgapped-e2e -L` → succeed.

## Rollback

Revert the PR. Old binaries ignore the extra fields in a pinned
`command_keyring.json` and the actuator's state directory. Remove
`services.ravn.agent.agentId` from any host configuration that set it.

## Deviations

- Step 8: `dist/systemd/ravn-actuator.service` and `ravnd.service` carry
  `RAVN_AGENT_ID` as a commented line (like the pubkey): a shipped unit cannot
  hold a real host UUID.
- Diff review F3: the ledger also syncs its directory after the rename.
- Diff review F4: `admit` (and so the ledger write) runs in `spawn_blocking`;
  `handle_connection` takes `&Arc<ReplayLedger>`.
- Diff review F5: `agentId` is `nullOr (strMatching uuid)`, not `nullOr str`.
  The pattern also admits `REPLACE_WITH_A_STABLE_UUID`, which the template
  configs ship and `nix flake check` evaluates; both binaries still refuse it.
- Diff review F6: `nixos/tests/remediation.nix` now gives the actuator a wrong
  `RAVN_COMMAND_PUBKEY` and a store-symlinked `RAVN_COMMAND_KEYRING` written
  after start.

## Evidence

- 1: `cargo test -p ravn-crypto` → test result: ok. 26 passed; 0 failed
- 1 red: `cargo test -p ravn-crypto` (kid, signature and age checks disabled) → test result: FAILED. 22 passed; 4 failed (mismatched kid, foreign-signed, tampered, older)
- 2: `cargo test -p ravn-server command::` → test result: ok. 4 passed; 0 failed
- 2 red: `cargo test -p ravn-server command::` → `called Result::unwrap() on an Err value: MissingSignature`; FAILED. 3 passed; 1 failed
- 3: `cargo test -p ravn-agent` → test result: ok. 67 passed; 0 failed
- 3 red: `cargo test -p ravn-agent` → FAILED. 64 passed; 3 failed (`ring must not change`, `retired key stays out`, pin overwritten on re-enrollment)
- 4: `cargo test -p ravn-agent` → test result: ok. 70 passed; 0 failed
- 4 red: `cargo test -p ravn-agent` → FAILED. 67 passed; 3 failed (`saw 0 ticks`, `read must time out`, other-agent command recorded and dispatched)
- 5: `cargo test -p ravn-actuator` → test result: ok. 24 passed (lib), 1 passed (bin)
- 5 red: `cargo test -p ravn-actuator --no-fail-fast` (`--` and strict parse removed) → `left: ["reset-failed", "nginx.service"]`; `expected error for RAVN_ALLOWED_UID=""`
- 6: `cargo test -p ravn-actuator` → test result: ok. 26 passed (lib), 2 passed (bin)
- 6 red: `cargo test -p ravn-actuator --no-fail-fast` (trust predicate disabled) → `reload_keyring must keep the current ring when the file is group/world writable`; `untrusted keyring file must fail startup instead of falling back`
- 7: `cargo test -p ravn-actuator` → test result: ok. 31 passed (lib), 2 passed (bin); `cargo clippy --workspace --all-targets -- -D warnings` → Finished, clean
- 7 red: `cargo test -p ravn-actuator --no-fail-fast` (ledger claims everything, no agent check) → FAILED. 27 passed; 4 failed
- 8: `nix build .#remediation-e2e -L` → exit 0, test script finished in 590.17s; `nix build .#airgapped-e2e -L` → exit 0; `nix flake check -L` → all checks passed!
- 8 red: `nix build .#remediation-e2e -L` before the `.nix` edits → `ravn-actuator: Error: set RAVN_AGENT_ID to this host's agent UUID`; `RequestedAssertionFailed: action timed out after 60.05 seconds`
- 9: `./scripts/techdocs-sync.sh && git status --porcelain` → only the listed docs and their three copies changed by this step
- O1: `cargo test -p ravn-crypto`, `cargo test -p ravn-agent` → 26 passed; 70 passed (unsigned, foreign-signed, older, bad kid refused)
- O2: `cargo test -p ravn-agent` (`rotation_walk_and_replay_of_the_overlap_document`) → ok
- O3: `cargo test -p ravn-actuator` (`reload_keyring_refuses_world_writable_file`, predicate table, startup fallback) → ok
- O4: tests of steps 4 and 7 (`command_for_another_agent_never_reaches_the_actuator`, `command_for_another_agent_runs_nothing`) → ok
- O5: `cargo test -p ravn-actuator` (`command_runs_once_also_after_a_restart`) → ok
- O6: `systemctl_separates_unit_with_double_dash` → ok
- O7: `parse_allowed_uid_handles_unset_valid_and_invalid` → ok
- O8: `runtime_keeps_running_during_a_slow_dispatch`, `silent_actuator_times_out` → ok
- O9: `nix flake check -L` → all checks passed!; both VM tests exit 0; techdocs sync leaves no further drift
- all: `cargo test --workspace` with a throwaway PostgreSQL 17 → exit 0; `cargo test -p ravn-server -- --ignored --test-threads=1` → 17 passed; 0 failed
- After the diff review fixes: `cargo clippy --workspace --all-targets -- -D
  warnings` → clean; `cargo test --workspace` (PostgreSQL 17) → 333 passed, 0
  failed, 17 ignored; `cargo test -p ravn-server -- --ignored
  --test-threads=1` → 17 passed.
- After the diff review fixes: `nix build .#remediation-e2e`,
  `.#airgapped-e2e` and `nix flake check -L` → pass (x86_64-linux). Red:
  `remediation-e2e` without the keyring symlink times out waiting for the heal.
  `nix eval` of a truncated `agentId` → type error.

## Review triage

- agy-plan r1: 3 findings
- agy-plan r1 F1 [blocker] actuator state directory and ledger group-writable on dist units => fixed (/mnt/code/Source-home/GitHub/ravn-agents-wt/177/plan/2026-12-24-177-command-trust.md)
- agy-plan r1 F2 ledger pruning boundary unspecified => fixed (/mnt/code/Source-home/GitHub/ravn-agents-wt/177/plan/2026-12-24-177-command-trust.md)
- agy-plan r1 F3 empty agentId passes the NixOS assertion => fixed (/mnt/code/Source-home/GitHub/ravn-agents-wt/177/plan/2026-12-24-177-command-trust.md)
- claude-diff r1: 7 findings
- claude-diff r1 F1 [blocker] routine rotation has no actuator step => fixed (docs/key-rotation-runbook.md, docs-techdocs/key-rotation-runbook.md)
- claude-diff r1 F2 upgrade order omits the ledger StateDirectory lines => fixed (docs/upgrading.md, docs-techdocs/upgrading.md)
- claude-diff r1 F3 ledger directory not synced after rename => fixed (crates/ravn-actuator/src/lib.rs; durability has no test)
- claude-diff r1 F4 ledger fsync on a tokio worker => fixed (crates/ravn-actuator/src/lib.rs)
- claude-diff r1 F5 agentId not validated as a UUID => fixed (nixos/modules/agent.nix)
- claude-diff r1 F6 no test accepts and swaps in a trusted keyring => fixed (nixos/tests/remediation.nix)
- claude-diff r1 F7 stray blank line at end of file => fixed (crates/ravn-agent/src/enrollment.rs)
