---
status: approved
issue: 177
author: olafkfreund
---

# Intent: Close the gaps in the command trust chain

Covers #177 and #180, both from the 2026-12-24 review.

## Problem

A signed command is meant to be the only thing that can make a host act. Today
that does not hold:

- The agent replaces its pinned keyring with whatever `GET /command-keys`
  returns, unsigned (`crates/ravn-agent/src/remediation.rs:393-436`). Whoever
  can answer that endpoint can install their own key and sign commands.
- A keyring entry's `kid` is never checked against its key
  (`crates/ravn-crypto/src/lib.rs:242-259`).
- The actuator may be pointed at a keyring file that `ravnd` can write, and
  re-reads it before each command (`crates/ravn-actuator/src/lib.rs:444-447`,
  `:469-489`).
- Nothing compares a command's `agent_id` with the local host
  (`ravn-crypto/src/lib.rs:118-132`, `remediation.rs:112-140`,
  `ravn-actuator/src/lib.rs:175`), and the actuator keeps no record of executed
  commands. A valid command runs on any host and can be replayed to the socket
  until it expires (300 s by default).
- Unit names reach `systemctl` without a `--` separator, so a name such as
  `-.mount` is read as an option (`ravn-actuator/src/lib.rs:328-340`).
- An unparseable `RAVN_ALLOWED_UID` silently disables the peer check
  (`ravn-actuator/src/main.rs:27`).
- The agent calls the actuator with blocking socket I/O and no timeout, inside
  its async loop, holding the keyring lock (`remediation.rs:149-161`,
  `:452-456`).

## Proposed outcome

- **O1.** An agent accepts a changed keyring only if a key it already trusts
  signed it and it is not older than the pinned one; otherwise it keeps the
  pinned keyring and warns. A keyring whose `kid` does not match its key is
  refused.
- **O2.** A planned key rotation still works with no re-enrollment, by
  publishing the new public key before signing with it.
- **O3.** The actuator trusts a keyring file only if root owns it and neither
  group nor others can write it.
- **O4.** A command signed for another agent runs neither in `ravnd` nor in the
  actuator.
- **O5.** The actuator executes a given command at most once, also across its
  own restarts.
- **O6.** `systemctl` never reads a unit name as an option.
- **O7.** An actuator given an unparseable `RAVN_ALLOWED_UID` does not start.
- **O8.** A silent or hung actuator does not stall the agent, and the dispatch
  ends with a timeout.
- **O9.** The shipped NixOS module, tests, demo and systemd units work with the
  new requirements, and operators have a documented upgrade order and rotation
  procedure.

## Affected users and systems

Every host with remediation enabled (`ravnd`, `ravn-actuator`), the control
plane (`ravn-server`, the keyring it publishes), the NixOS module, the demo
host agent, the systemd units in `dist/`, and operators who rotate keys.

## Constraints

- Command signatures stay mandatory at every hop.
- The command envelope format does not change. An old agent keeps working
  against a new control plane.
- A leading `-` stays a legal unit name (`-.mount`).
- No new third-party dependency.
- The Kubernetes executor (`ravn-k8s`) is not changed here.

## Open questions

None. The owner asked for the manager's recommendations; the decisions are
recorded in the spec.
