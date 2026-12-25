---
status: approved
issue: 244
author: olafkfreund
---

# Intent: sign remediation templates and the policy file, and verify them at load

Covers #244 (gap review of 2026-12-25, Wave C, G03; refs #158). The owner
pre-approved the Wave C artifacts and delegated open decisions to the manager.
Those decisions are recorded in the spec.

## Problem

Templates and the policy file decide what may run and what runs without a
human. Command envelopes are signed, but these two inputs are not. Whoever can
write the templates directory or the policy file can widen auto-execution, and
the signed envelope that follows looks legitimate.

Proven on the base commit (`ae98ca2`):

- No load path checks a signature. `TemplateRegistry::load_dir`
  (`crates/ravn-server/src/remediation.rs:264-292`) reads each `*.toml` with
  `read_to_string` and parses it; `Policy::load_file`
  (`crates/ravn-server/src/policy.rs:126-159`) does the same.
  `grep -nE "verify|signature|ravn_crypto"` over both files finds only
  template `verify` steps, fault signatures and test code, nothing on the
  load path. `policy.rs:32-34` says policy signing "is a follow-up", and
  `SECURITY.md:88-91` lists "Policy and template files are not signed".
- An unsigned policy written by anyone with file access is accepted and turns
  on auto-execution. A scratch copy of `templates/failed-unit-restart.toml`
  and a three-line policy (`[[rule]] tier = "safe" decision = "auto"`), run
  through the server's own loaders with the offline dry-run:

  ```text
  $ ravn-server templates test $S/tpl templates/fixtures/failed-unit-nginx.event.json \
        --policy $S/policy.toml --auto
    "policy": "auto",
    "template": {
      "id": "failed-unit-restart",
  exit=0
  ```

  No signature file exists in `$S`, and nothing asked for one.

The README already claims reviewed templates decide what runs
(`README.md:33-34`). Today that holds only as far as file permissions do.

## Proposed outcome

- **O1.** With a trusted template key directory configured, the control plane
  refuses to start when a template `*.toml` or the policy file has no valid
  signature from a trusted key (no signature file, changed bytes, or a key not
  in the directory). The error names the file. A configured directory that is
  missing, empty or holds a bad key also stops the start.
- **O2.** With keys configured and every file signed, the control plane starts
  and loads the same templates and makes the same policy decisions as today.
- **O3.** Without the key directory, behaviour is unchanged, and the start logs
  one warning that templates and policy are not signature-checked.
- **O4.** An operator can create an offline signing key, sign templates and the
  policy file, and check the signatures offline with `ravn-server templates`
  subcommands. None of them reads the command-signing key, and the control
  plane refuses a trusted template key that is also a command-signing key.
- **O5.** `SECURITY.md`, the upgrade notes and the template library README
  describe the signing, the new setting and the remaining limits.

## Affected users and systems

- `crates/ravn-crypto` (the single home of Ed25519 code).
- `crates/ravn-server`: template and policy loaders, startup, configuration,
  the `ravn-server templates` CLI.
- Operators who deploy templates and policy (NixOS module, Helm chart, compose
  demos). They change nothing unless they opt in.
- #260 (template and policy hot reload, open): a reload must verify too.

## Constraints

- Ed25519 through `ravn-crypto` only; no new crate dependency.
- The signing key stays offline. The CLI must never need `RAVN_COMMAND_KEY`;
  a compromised control plane must not be able to sign templates.
- Fail closed when signing is on: no partial load, no "warn and continue".
- Opt-in: an unset setting keeps every current deployment and test working.
- Verify the exact bytes that are parsed (no read-twice window).
- Smallest correct change; no deploy-module options unless needed.

## Open questions

None open. Decided by the manager under the owner's delegation, recorded in the
spec: detached signature per file rather than a manifest; a directory of
trusted public keys; domain-separated signatures per file kind; no rollback
protection in this change; no NixOS or Helm options (both pass environment
through).
