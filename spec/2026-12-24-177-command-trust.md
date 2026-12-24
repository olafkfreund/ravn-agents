---
status: approved
issue: 177
author: olafkfreund
intent: intent/2026-12-24-177-command-trust.md
---

# Spec: Close the gaps in the command trust chain

## Design

### 1. Signed keyring (O1, O2)

`ravn-crypto` gains two operations on `Keyring`:

- `to_signed_json(key, issued_at)` produces today's document plus two fields:
  `{ "active_kid", "keys", "issued_at", "sig" }`. The signed bytes are
  `b"ravn-keyring-v1\n"` followed by the canonical JSON of `active_kid`, `keys`
  (a sorted map, public keys re-encoded) and `issued_at`, serialized from a
  struct so the order is fixed. The prefix keeps a keyring signature from being
  usable as a command signature.
- `verify_update(json)` on the **pinned** keyring returns the new keyring only
  if `sig` verifies under some pinned key and `issued_at` is not lower than the
  pinned one.

`from_json` rejects any entry with `kid != key_id(key)` and reads `issued_at`
(0 when absent).

The server signs with the active key when it builds the document at startup
(`crates/ravn-server/src/command.rs:105-109`), with the start time as
`issued_at`. `/command-keys` and `EnrollResponse.command_keyring` serve that
document unchanged otherwise.

The agent's `refresh_keyring` treats a document as a change when the kids or the
active kid differ, or its `issued_at` is higher. A change is pinned only through
`verify_update`; otherwise the agent warns and keeps what it has. Enrollment no
longer overwrites an existing pin (`crates/ravn-agent/src/enrollment.rs:121-136`):
without this, a re-enrollment would be an unsigned way to replace it. The first
enrollment still pins on trust.

**Rotation changes (deviation from the review's recommendation).** The review
suggested signing with the current default key. That alone breaks rotation:
after a cutover the active key is the new one, which no agent has pinned, and
the server no longer holds the old private key. The smallest fix is procedural:

1. Put the **new** public key in `RAVN_COMMAND_PREVIOUS_KEYS_DIR` while the old
   key still signs, and restart. Agents accept it, signed by the old key.
2. After at least one poll on every host, switch `RAVN_COMMAND_KEY` to the new
   key, move the old public key into the directory, remove the new one from it,
   and restart. The document is signed by the new key, which agents now trust.
3. After the overlap window, remove the old public key and restart.

A compromised key is not rotated this way. Operators re-pin hosts out of band:
a signature by a compromised key proves nothing. The same applies to a host
that was offline for the whole of step 1.

### 2. Actuator keyring file (O3)

The actuator opens `RAVN_COMMAND_KEYRING`, checks the open handle (`uid == 0`,
`mode & 0o022 == 0`) and reads from that handle. At startup an existing but
untrusted or unreadable file stops the actuator; a missing file falls back to
`RAVN_COMMAND_PUBKEY` as today. On reload an untrusted file is ignored with a
warning. So the actuator no longer follows rotation through `ravnd`'s file;
its trust is changed by root (config management). The NixOS module only sets
`RAVN_COMMAND_PUBKEY`, so it behaves as before.

### 3. Agent binding (O4)

- `ravnd`: `process_command` rejects an envelope whose `agent_id` differs from
  its own, after signature verification and before the ledger.
- Actuator: a new required `RAVN_AGENT_ID` (same variable as `ravnd`). Missing
  or not a UUID stops the actuator. `handle_connection` rejects other ids.
- NixOS: new option `services.ravn.agent.agentId`, set on both units, asserted
  non-empty when `remediation.enable` is on, like `commandSigningPublicKey`. A host
  without a stable id already loses its token binding on restart (#169), because
  `ravnd` otherwise generates a new id per start.

### 4. Actuator replay ledger (O5)

A file `command-ledger` in the actuator's state directory (`$STATE_DIRECTORY`,
default `/var/lib/ravn-actuator`), one `<command_id> <expires_at unix>` per
line. `handle_connection` verifies the signature and agent id, then claims the
id under one mutex. The clock is read inside the lock: an id with
`expires_at < now` is rejected, only such lines are dropped (strict `<`, so no
entry goes while the envelope still verifies), a present id is rejected,
otherwise the file is rewritten by temp file (mode `0600`), `sync_all`, rename.
Only then does it execute. A ledger that cannot be opened stops the actuator; a
failed write rejects the command. Units gain `StateDirectory=ravn-actuator` and
`StateDirectoryMode=0700`: with `Group=ravn` and `UMask=0007` the defaults would
let group `ravn` rewrite the ledger.

### 5. Small fixes (O6, O7, O8)

- `.arg("--")` before the unit in the three `systemctl` calls. `is_valid_unit`
  is unchanged.
- `RAVN_ALLOWED_UID` set but not a `u32` is a startup error. Unset keeps
  today's behaviour (socket permissions only).
- `ravnd` runs `process_command` in `spawn_blocking` with a cloned keyring, so
  no lock is held during dispatch. The socket gets a 10 s write timeout and a
  read timeout of `verify.timeout_s + 300 s` (room for a slow restart or a
  NixOS rollback).

### Wire compatibility and upgrade order (O9)

| Mix | Behaviour |
|---|---|
| old agent, new server | Ignores the new fields; works as before. |
| new agent, old server | Commands verify as before; a changed keyring is refused with a warning. |
| new actuator, old agent | Works, given `RAVN_AGENT_ID` and a trusted keyring source. |

Order: (1) on each host, set a stable agent id and make sure any
`RAVN_COMMAND_KEYRING` file is root-owned; (2) upgrade the control plane;
(3) upgrade `ravnd` and the actuator; (4) only then rotate keys, by the
procedure above. A host that enrolled under a different, generated id must have
`agent-token` and `agent.crt` removed so that it enrolls again.

## Alternatives rejected

- **Keep the old private key on the server and cross-sign.** No procedure
  change, but it keeps a retired signing key online and needs a new setting.
- **Signature by the new active key only.** Cannot rotate at all.
- **Actuator verifies the signed keyring itself and keeps its own copy.** Keeps
  automatic rotation, at the cost of a second pinned state with its own recovery
  path. A root-owned file is enough.
- **Fail open when the actuator has no `RAVN_AGENT_ID`.** Leaves the replay to
  another host open on exactly the installs that did not change anything.
- **Actuator learns the id from the first command or from a `ravnd` file.** The
  unprivileged side would choose the binding.
- **Reject unit names with a leading `-`.** `-.mount` is a real unit.
- **A database for the ledger.** It holds a few minutes of ids.

## Risks

- Rotating with the old procedure (no pre-publish) makes every upgraded agent
  refuse the new keyring. Recovery is a manual re-pin; the runbook says so.
- Without `RAVN_COMMAND_KEY` the server's key changes on each restart, and
  upgraded agents refuse it. It was already documented as development only.
- A server clock that jumps backwards yields a lower `issued_at`, refused until
  the clock passes the pinned value.
- Residual: any still-pinned key, including a retiring one inside the overlap,
  can sign a keyring. It can already sign commands there.
- Upgraded actuators without `RAVN_AGENT_ID`, or with a `ravnd`-owned keyring
  file, refuse to start. This is intended; upgrade notes come first.
- A dispatch timeout reports `Failed` while the actuator may still finish.
- A full disk stops remediation on that host (fail closed).
- Not covered: `ravn-k8s-executor` still has a static key, an in-memory replay
  set and no `agent_id` check (the server does not publish to it today). Worth a
  follow-up issue.

## Verification

- O1: agent tests: an unsigned, an attacker-signed and an older signed keyring
  leave the pin unchanged; re-enrollment keeps an existing pin. `ravn-crypto`
  tests: mismatched `kid` is refused.
- O2: agent/crypto test walking pre-publish, cutover and retirement.
- O3: actuator test: a group/world-writable file is not loaded; a predicate
  test for owner and mode.
- O4: agent test: an envelope for another id never reaches the socket. Actuator
  test: the same is rejected and nothing runs.
- O5: actuator test: the second submission is rejected, also with a freshly
  loaded ledger.
- O6: test on the built argv.
- O7: test on the parse function.
- O8: agent tests: another task keeps running during dispatch; a silent socket
  ends in a timeout error.
- O9: `nix flake check`, the `remediation-e2e` and `airgapped-e2e` VM tests, the
  techdocs drift check.
