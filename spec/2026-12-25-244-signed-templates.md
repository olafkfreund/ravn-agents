---
status: approved
issue: 244
author: olafkfreund
intent: intent/2026-12-25-244-signed-templates.md
---

# Spec: sign remediation templates and the policy file, and verify them at load

## Design

Each decision below is settled by the manager under the owner's delegation.

- **D1. A detached signature per file.** `<file>.sig` beside each template
  `<name>.toml` and beside the policy file. It holds one line: the base64
  Ed25519 signature (64 bytes). The template loader already reads only
  `*.toml`, so `.sig` files never parse as templates. Adding or changing one
  template means signing one file.
- **D2. Domain-separated signed bytes.** The signature covers
  `b"ravn-template-v1\n" + file bytes` for a template and
  `b"ravn-policy-v1\n" + file bytes` for the policy file, like the keyring's
  `ravn-keyring-v1\n` (`crates/ravn-crypto/src/lib.rs:331`). A template
  signature never verifies as a policy signature, or as a command or keyring
  signature, whatever the parsers accept. (`Template` does not set
  `deny_unknown_fields`, so parse strictness alone is not a safe guard.)
- **D3. ravn-crypto gains two functions** after `verify_signature`
  (`lib.rs:153`), plus the two domain constants:
  - `pub fn sign_detached(key: &SigningKey, domain: &[u8], data: &[u8]) -> String`
    returns the base64 signature over `domain ‖ data`.
  - `pub fn verify_detached(ring: &Keyring, domain: &[u8], data: &[u8], sig_b64: &str) -> Result<(), VerifyError>`
    decodes the signature (`BadEncoding` on bad base64 or length) and accepts
    it when **any** key in the ring verifies it, as `Keyring::verify_update`
    does (`lib.rs:317-323`); otherwise `BadSignature`. An empty ring always
    fails. No `kid` in the file: the ring is small and pinned.
- **D4. Trusted keys: `RAVN_TEMPLATE_KEYS_DIR`.** A directory of public keys,
  one base64 Ed25519 key per regular file, the same format as
  `RAVN_COMMAND_PREVIOUS_KEYS_DIR`. Several files allow rotation: add the new
  key, re-sign, remove the old key. Read by a new
  `command::load_trusted_keys(dir) -> anyhow::Result<Keyring>` built on the
  existing `read_previous_pubkeys` (`crates/ravn-server/src/command.rs:147-165`),
  whose error contexts become neutral (`reading keys dir`, `reading key file
  <name>`) since both key directories use it.
  Set but missing, empty, or with a file that is not a key: the start fails
  and names the file.
- **D5. Follow symlinks when listing key files.** `read_previous_pubkeys`
  filters with `entry.file_type()?.is_file()`, which does not follow symlinks.
  Kubernetes mounts Secret and ConfigMap files as symlinks, so a mounted keys
  directory would read as empty. The shared helper changes to
  `std::fs::metadata(entry.path())?.is_file()` (follows the link; `..data`
  is a directory and stays skipped). This also fixes the same latent skip for
  `RAVN_COMMAND_PREVIOUS_KEYS_DIR`.
- **D6. Verify the parsed bytes, fail closed.** Each loader reads its file
  once with `std::fs::read` (in place of `read_to_string`) and hands the bytes
  to a new
  `command::verified_text(path: &Path, bytes: Vec<u8>, domain: &[u8], keys: Option<&Keyring>) -> anyhow::Result<String>`.
  With keys it reads `<path>.sig` and calls `verify_detached` on those same
  bytes; then it returns them as UTF-8 (an error naming the file if they are
  not). Errors name the file: `<path>: no signature file <path>.sig` or
  `<path>: signature does not verify against any trusted template key`.
  `TemplateRegistry::load_dir(dir, keys)` and `Policy::load_file(path, keys)`
  take the keyring as a required `Option<&Keyring>` parameter. The policy
  loader keeps its `NotFound` arm on the `std::fs::read` result. One bad file
  aborts the whole load. A missing templates directory or policy file keeps today's meaning
  (no templates, default-deny policy): both narrow what runs, so they need no
  signature.
- **D7. Startup** (`crates/ravn-server/src/main.rs`, between the command signer
  at `:195-201` and the templates at `:214-218`): with `RAVN_TEMPLATE_KEYS_DIR`
  set, load the ring and refuse to start when any of its key ids is also in
  `command_signer.kids()` (active or previous command key): the template key
  must be a separate, offline key. Log at info the number of trusted keys.
  Unset: log one warning that templates and policy are not signature-checked,
  and pass `None`. Both loaders get the same `Option<&Keyring>`.
- **D8. CLI under `ravn-server templates`** (`crates/ravn-server/src/dryrun.rs`,
  which already dispatches `templates test`):
  - `templates keygen <key-file>` writes a new private key (base64, mode
    `0600`) and prints the public key on stdout. It opens the file with
    `create_new`, so it refuses any existing path (a dangling symlink too) and
    never overwrites an offline key; `command::persist_key` truncates and is
    not reused.
  - `templates sign <key-file> <template.toml>...` writes `<file>.sig` for each
    file with the template domain; `templates sign-policy <key-file> <policy.toml>`
    does the same with the policy domain. The key comes only from the named
    file; nothing reads `RAVN_COMMAND_KEY`.
  - `templates test ... --keys <dir>` verifies templates and the policy with
    that directory through the same loaders, so an operator checks signatures
    offline before shipping.
- **D9. Hot reload (#260) later.** The required `keys` parameter on both
  loaders makes a reload path pass the keyring. A comment on #260 records that
  a reload must verify and keep the old set on failure.
- **D10. Docs.** `SECURITY.md:88-91` changes from "not signed" to "signed when
  `RAVN_TEMPLATE_KEYS_DIR` is set", with the limits below. Upgrade notes get a
  section; `examples/remediation-templates/README.md` gets "Sign templates and
  the policy". `policy.rs:32-34` and the `config.rs` field docs follow. No
  NixOS or Helm option: the Helm chart has `server.extraEnv`, and NixOS users
  set `systemd.services.ravn-server.environment` (the module has no templates
  or policy option either).

## Alternatives rejected

- **A signed manifest of sha256 digests for the whole directory.** One
  signature, and it would detect a removed template. But a removed template or
  policy only narrows what runs, every template change needs a manifest
  rebuild, and it adds a format. Per-file signatures are smaller and enough.
- **Signing with the command-signing key.** That key is online on the control
  plane; a host compromise could then sign templates. Rejected, and enforced
  at start (D7).
- **One keyring JSON file (`Keyring::to_json`).** Needs a tool to edit it; a
  directory of `.pub` files matches the existing previous-keys convention.
- **Warn and skip a bad template.** A partial load is silent drift; the issue
  asks for fail closed.
- **Rollback protection (`issued_at` or version in the signature).** An old,
  once-signed policy could be put back. That needs persisted state; deferred.
  Mitigation: rotate the template key to retire everything signed with the
  old one.
- **A separate binary for signing.** `ravn-server templates` already is the
  offline toolbox (#235).

## Risks

- **Operators lock themselves out.** Setting the directory without signing
  stops the start. Intended; the error names the file and the upgrade notes
  give the commands. Unset keeps today's behaviour.
- **Rollback to an older signed file** (see above). Documented in
  `SECURITY.md`.
- **Key file permissions on the signing host** are the operator's job; keygen
  writes `0600` and refuses to overwrite.
- **D5 changes previous-keys listing**: a symlink to a non-key file in
  `RAVN_COMMAND_PREVIOUS_KEYS_DIR` now stops the start instead of being
  skipped. Correct, and visible.
- **Hosts:** none deployed by this change. No p510 build; throwaway containers
  only (`ravn244-` prefix).

## Verification

- O1: unit tests in `remediation.rs` and `policy.rs` (unsigned, tampered,
  wrong key, policy-domain signature on a template, each fails and names the
  file); `command.rs` tests for missing, empty and bad keys directory; the
  offline CLI check in the plan's Tests; the container start check: an unsigned
  template with `RAVN_TEMPLATE_KEYS_DIR` set exits non-zero with
  `loading remediation templates` and the file name.
- O2: unit tests load the shipped `templates/` and `policy/example.toml`
  signed with a test key and assert the same count and decisions; the CLI check
  prints `"policy": "auto"` for the signed pair; the container check answers
  `/health` with everything signed.
- O3: the existing test suite passes with `None`; the container check without
  the variable logs `not signature-checked` once and answers `/health`.
- O4: the CLI check (keygen, sign, sign-policy, test `--keys`); `grep` shows
  the CLI code never names `RAVN_COMMAND_KEY`; the container check with the
  command key's public key in the template keys directory refuses to start.
- O5: `grep` checks on `SECURITY.md`, `docs/upgrading.md`,
  `examples/remediation-templates/README.md`; `scripts/techdocs-sync.sh`
  leaves no drift.
