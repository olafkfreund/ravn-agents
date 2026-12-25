---
status: approved
issue: 207
author: olafkfreund
---

# Intent: the shipped ravn-server unit denies `@resources` as it says

Covers #207, found by the diff review of #201 (finding F8 in
`plan/2026-12-24-201-ravnd-dbus.md`).

## Problem

`dist/systemd/ravn-server.service` says it mirrors the NixOS module's sandbox
exactly, and `SECURITY.md` says the control plane runs with
`SystemCallFilter=@system-service` minus `@privileged` and `@resources`. For
the shipped unit that is not true.

- Line 77 reads `SystemCallFilter=~@privileged ~@resources`. One `~` at the
  start of the line negates the whole list. systemd reads the second token as
  a group named `~@resources`, which does not exist, and ignores it.
- The effect: a host that runs the control plane from this unit allows the 13
  `@resources` calls (`setrlimit`, `setpriority`, `sched_setaffinity` and the
  rest), and systemd logs `System call ~@resources is not known, ignoring.`
  every time it loads the unit.
- #201 fixed the same line in `dist/systemd/ravnd.service`. The server unit
  was outside that task.
- The NixOS modules are not affected: they write one group per list entry,
  NixOS renders one `SystemCallFilter=` line per entry, and each line is
  valid. The evidence is in the spec.

## Proposed outcome

- **O1.** `dist/systemd/ravn-server.service` loads without a warning about an unknown system call, and its filter denies the `@resources` calls.
- **O2.** A `ravn-server` started from the shipped unit on Ubuntu 24.04, with the kind of static binary a release ships, becomes ready against Postgres and NATS and stays active: the tighter filter does not kill it.
- **O3.** No unit in `dist/systemd/` and no NixOS module in `nixos/modules/` has a filter token that systemd ignores, and the NixOS VM tests and the compose smoke test still pass.
- **O4.** The upgrade notes tell an operator that the server unit now denies `@resources` and how to pick the change up.

## Affected users and systems

- Hosts that run the control plane from `dist/systemd/ravn-server.service`
  (shipped in `ravn-systemd-units.tar.gz` by
  `.github/workflows/release-static.yml`). They get the tighter filter when
  the operator installs the new unit and restarts the service.
- Not affected: NixOS hosts (`nixos/modules/control-plane.nix` already denies
  `@resources`), the compose stack and the Kubernetes deployment (no systemd
  unit), `ravnd.service` (fixed in #201) and `ravn-actuator.service` (its
  filter is `@system-service` only, by design).

## Constraints

- A system call filter kills the process on a denied call (`SIGSYS`), and the
  unit has `Restart=on-failure`. A filter that denies a call the server needs
  takes the control plane down in a restart loop on every host that installs
  the unit. The change needs proof that the server runs under it.
- No hardening directive is removed or weakened; the server code does not
  change.
- Smallest correct change: no new dependency, no new option, no new CI job.

## Open questions

None. The owner delegated open decisions to the manager; they are recorded in
the spec.
