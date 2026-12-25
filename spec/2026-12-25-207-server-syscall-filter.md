---
status: approved
issue: 207
author: olafkfreund
intent: intent/2026-12-25-207-server-syscall-filter.md
---

# Spec: the shipped ravn-server unit denies `@resources` as it says

## Root cause (proven)

`dist/systemd/ravn-server.service:77` is
`SystemCallFilter=~@privileged ~@resources`. In a `SystemCallFilter=` line a
leading `~` negates the whole list; a second `~` is read as part of a group
name. All commands below ran on 2026-12-25 from the worktree, on systemd 262
unless a container is named.

1. systemd ignores the token:

   ```
   $ systemd-analyze verify dist/systemd/ravn-server.service 2>&1 | grep 'not known'
   .../ravn-server.service:77: System call ~@resources is not known, ignoring.
   ```

2. So the calls stay allowed. `systemd-analyze security --offline=true` on the
   file marks `SystemCallFilter=~@resources` with `✗` and gives exposure 3.1;
   with the line changed to `~@privileged @resources` it marks it `✓` and
   gives 3.0.
3. The NixOS modules are correct. NixOS writes one line per list entry:

   ```
   $ nix eval --raw '.#remediation-e2e.nodes.machine.systemd.units."ravn-server.service".text' | grep SystemCallFilter
   SystemCallFilter=@system-service
   SystemCallFilter=~@privileged
   SystemCallFilter=~@resources
   ```

   `systemd-analyze verify` prints no `not known` line for the rendered
   `ravn-server.service`, `ravnd.service` and `ravn-actuator.service` of both
   VM tests, and `security --offline` marks `~@resources` with `✓` (3.0) for
   that three-line form.
4. Every filter in the repository (`grep -rn SystemCallFilter`):

   | Place | Value | State |
   |---|---|---|
   | `dist/systemd/ravn-server.service:76-77` | `@system-service`, then `~@privileged ~@resources` | **broken** |
   | `dist/systemd/ravnd.service:73-74` | `@system-service`, then `~@privileged @resources` | correct (#201) |
   | `dist/systemd/ravn-actuator.service:87` | `@system-service` | correct; runs as root by design |
   | `nixos/modules/control-plane.nix:254` | `[ "@system-service" "~@privileged" "~@resources" ]` | correct |
   | `nixos/modules/agent.nix:528, 557, 637, 696` | lists, one group per entry | correct |

   No compose file and no Kubernetes manifest sets a system call filter.
   `grep -n -E '^SystemCallFilter=.*[[:space:]]~' dist/systemd/*.service`
   finds line 77 only; `grep -n -E 'SystemCallFilter.*"[^"]*[[:space:]]~'
   nixos/modules/*.nix` finds nothing.

## The server does not need `@resources` (proven)

`@resources` holds `ioprio_set`, `mbind`, `migrate_pages`, `move_pages`,
`nice`, `sched_setaffinity`, `sched_setattr`, `sched_setparam`,
`sched_setscheduler`, `set_mempolicy`, `set_mempolicy_home_node`,
`setpriority` and `setrlimit` (systemd 262; systemd 239 has the same list
without `set_mempolicy_home_node`).

1. The container check in the plan: Ubuntu 24.04 (systemd 255), the shipped
   unit with all its directives, a static musl `ravn-server` built from this
   tree as the release builds it, Postgres 17 and NATS with JetStream.

   | | unit today | unit with the fix |
   |---|---|---|
   | `verify:` | `1 warnings` | `0 warnings` |
   | `resources calls allowed:` | `3` | `0` |
   | `/ready`, at start and 20 s later | `200` | `200` |
   | unit state | `Result=success NRestarts=0 ActiveState=active` | the same |
   | exposure | `3.1` | `3.0` |
   | `journal SIGSYS lines:` | `0` | `0` |

2. The check can fail: the same run with `@network-io` added to the denied
   list printed `Result=signal NRestarts=9`, no answer from `/ready` and
   `journal SIGSYS lines: 10`.
3. The NixOS module has denied `@resources` for the server all along (point 3
   above), and `nix build .#remediation-e2e -L` passes on this tree
   (`test script finished in 51.83s`). That test runs the whole heal loop
   (ingest, inference, remediation, command) with a glibc build. CI runs it
   and `airgapped-e2e` only for pull requests that touch `crates/**`,
   `templates/**`, `nixos/**`, `flake.nix`, `flake.lock` or the workflow
   itself (`.github/workflows/vmtest.yml:20-27`). This pull request touches
   none of them, so both VM tests are run by hand (`## Tests` in the plan).
4. `grep -rn -E 'setrlimit|rlimit|sched_setaffinity|setpriority|set_mempolicy|mbind|ioprio'
   crates --include='*.rs'` finds nothing, and `Cargo.lock` has no `rlimit`,
   `core_affinity` or `thread-priority` crate.

## Design

- **D1.** `dist/systemd/ravn-server.service:77` becomes
  `SystemCallFilter=~@privileged @resources`, the form
  `dist/systemd/ravnd.service:74` has since #201. Above line 76 goes the
  comment `ravnd.service:71-72` carries: equivalent to `@system-service`
  minus `@privileged` and `@resources`; one `~` negates the whole list, a
  second one is not a known group and is ignored. Nothing else in the unit
  changes.
- **D2.** The NixOS modules do not change. Their filters are valid and
  already deny `@resources`.
- **D3.** `docs/upgrading.md` gets one section at the top (the file is
  newest first): hosts that run the control plane from
  `dist/systemd/ravn-server.service` install the new unit, reload and restart;
  the unit now denies `@resources`; NixOS, compose and Kubernetes installs
  need nothing. `docs-techdocs/` is regenerated by `scripts/techdocs-sync.sh`.
- **D4.** `SECURITY.md` does not change: its sentence ("minus
  `@privileged`/`@resources`") becomes true for the shipped unit.
- **D5.** Decisions the owner delegated, settled with the safest small option:
  - The tier is heavy (a system call filter in a shipped unit is a security
    and deployment change), as #201 graded the same line.
  - The check uses a static musl binary, because that is what a release
    ships; the glibc build is covered by the VM tests.
  - The install line in the unit's header
    (`useradd -r -s /sbin/nologin -G ravn ravn`) fails on Ubuntu 24.04 with
    `useradd: group 'ravn' does not exist`. It is not part of #207 and is not
    changed here; the manager opens an issue for it. The check creates the
    group and the user itself.

## Alternatives rejected

- **Three lines, as NixOS renders them** (`~@privileged` and `~@resources` on
  their own lines). The same filter, but a different form from `ravnd.service`
  one file away; one form in both shipped units is easier to compare.
- **Add `SystemCallErrorNumber=EPERM`** so a denied call returns an error
  instead of killing the service. It would hide a regression that the kill
  makes visible, and the NixOS module does not have it; the unit must mirror
  the module.
- **A CI job that runs `systemd-analyze verify` over `dist/systemd/`.** Not
  asked. `verify` also reports the missing binary and unrelated host units, so
  it needs filtering to be useful. It can be its own issue.
- **Fix the header's `useradd` line here.** A different defect; see D5.
- **Change the NixOS modules to one string per filter.** Nothing is wrong
  with them.

## Risks

- **A denied call kills the control plane.** If `ravn-server`, or a
  dependency added later, calls one of the 13 `@resources` calls, the kernel
  kills it with `SIGSYS` and `Restart=on-failure` loops, on every host that
  installed the new unit. Today's evidence is above. A later regression in the
  glibc build fails the VM tests, which CI starts for a pull request that
  touches `crates/**`, `nixos/**`, `flake.nix` or `flake.lock`; a change to
  the root `Cargo.lock` alone does not start them. The musl build is not
  covered by CI, only by the container check in this plan.
- **No host changes at merge.** The unit reaches a host only when an operator
  installs it from a release archive and restarts the service. Rollback on a
  host is the previous unit file, a reload and a restart.
- **Not tested:** aarch64 (the release ships it; the filter names calls, and
  the server code is the same) and systemd older than 255 (the group list of
  239 was read, not run).
- **Hosts the owner runs:** none is touched by this change; NixOS hosts use
  the module.

## Verification

- **O1.** `systemd-analyze verify dist/systemd/ravn-server.service 2>&1 |
  grep -c 'not known'` prints `0` (today `1`). The container check prints
  `verify: 0 warnings`, `resources calls allowed: 0` and exposure `3.0`
  (today `1 warnings`, `3`, `3.1`).
- **O2.** The container check prints `ready: HTTP/1.0 200 OK`, `ready after
  20 s: HTTP/1.0 200 OK`, `Result=success NRestarts=0 ActiveState=active
  SubState=running` and `journal SIGSYS lines: 0`.
- **O3.** The two `grep` commands of point 4 find nothing;
  `systemd-analyze verify` prints no `not known` line for any file in
  `dist/systemd/`; `nix build .#remediation-e2e -L` and
  `nix build .#airgapped-e2e -L` pass, run by hand (CI does not start them
  for this pull request); the pull request's `e2e smoke (docker compose)` job
  is green.
- **O4.** `grep -c 'issues/207' docs/upgrading.md` prints `1`, and
  `./scripts/techdocs-sync.sh` leaves `docs-techdocs/upgrading.md` identical
  to `docs/upgrading.md`.
