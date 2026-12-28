---
status: approved
issue: 279
author: olafkfreund
intent: intent/2026-12-28-279-helm-template-keys.md
---

# Spec: mount trusted template-signing keys in the Helm server

## Design

Add one string, `server.templateKeysConfigMap`, beside `server.templatesConfigMap` in `deploy/helm/ravn/values.yaml`. Its default is `""`. A nonempty value names an existing dedicated ConfigMap in the release namespace. Its entries are public verification keys, one file per signer containing the base64 Ed25519 public key printed by `ravn-server templates keygen`. Operators who keep keys with other material export only the public entries into this object. Permission to change it grants the power to authorize signers, so restrict writes separately from the templates ConfigMap.

In `deploy/helm/ravn/templates/server.yaml`, use the same nonempty value for all three additions: a required ConfigMap volume named `template-keys` with `defaultMode: 0440`, a `readOnly: true` directory mount at `/etc/ravn/template-keys` in container `server`, and `RAVN_TEMPLATE_KEYS_DIR` set to that path. The pod's existing `fsGroup` (default 65532) permits the non-root server to read the group-readable files. Set no `subPath` or `items` filter. Leave the keys independent of `server.templatesConfigMap`, so a server using another template source can opt in too.

The existing templates volume projects every ConfigMap entry at `/etc/ravn/templates` and sets `RAVN_TEMPLATES_DIR`. Sign the final TOML bytes offline with `ravn-server templates sign offline.key <name>.toml`. Create the templates ConfigMap from the files, preserving their basenames and bytes as two entries, `<name>.toml` and `<name>.toml.sig`. The server enumerates only `*.toml` and reads each signature by appending `.sig` to the full path. If a policy file is configured, it also needs its adjacent signature from `templates sign-policy`.

`crates/ravn-server/src/config.rs` reads both directory settings. At startup `main.rs` constructs the trusted keyring and calls `RuleSources::load(false)` in `rules.rs` before serving. `command.rs` follows projected file symlinks and rejects empty or invalid keyrings and command-signing keys. `remediation.rs` passes each template's bytes to `verified_text` before parsing. A missing or invalid signature propagates out of startup. The chart needs no server changes.

## Alternatives rejected

- **Existing Secret.** It can carry public data, but mounting a mixed Secret would also expose its other entries to the server. Selecting individual entries introduces another value to maintain. A dedicated public-only ConfigMap has the single-reference interface already used for templates.
- **Store keys in the templates ConfigMap.** Anyone allowed to publish a template could also replace its trust anchor.

## Risks

An absent key ConfigMap prevents the volume from mounting. A mounted empty keyring, an unsigned template or a changed byte in signed TOML prevents startup. Stage signed files and a server image containing #244 before enabling the value. Keyring changes require a server restart because the server captures trusted keys at startup.

## Verification

- O1: Render the unmodified chart defaults and a server-enabled release with only the existing auth/database prerequisites and a templates ConfigMap. Check absence of the signing env, volume and mount in both.
- O2: Render with the key reference and check its source, mode, container scope and env/mount path. Render once with the templates reference and once without it.
- O3: Use the disposable k3d server setup from #259 to exercise real ConfigMap projection and server startup. A signed fixture must load and become Ready. An otherwise identical fixture missing only the signature must exit with the filename and `no signature file`. The controller e2e in `scripts/e2e-k8s.sh` runs the server under Compose and cannot prove the Helm mount.
