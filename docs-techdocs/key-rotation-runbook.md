---
layout: page
title: Command-Signing Key Rotation & Compromise Response
permalink: /key-rotation-runbook/
---

# Command-Signing Key Rotation & Compromise Response

This runbook covers the Ed25519 key that the control plane uses to sign every
remediation `CommandEnvelope`. Agents and the privileged actuator verify that
signature before any self-healing action runs, so this key is the trust anchor
for the whole remediation path.

As of #150 the key is **versioned** (each key has a `kid`) and verifiers trust a
**keyring** — a set of public keys — rather than a single pinned key. That lets
you rotate the signing key with **zero command-verification failures and no fleet
re-enrollment**: publish the new key alongside the old, let agents pin it on their
next check-in, then retire the old key after an overlap window.

> Founding doctrine: signatures stay **mandatory** at every hop. Nothing in this
> runbook weakens verification — rotation only changes *which* keys are trusted,
> never *whether* a signature is required.

---

## How it works (the moving parts)

| Piece | Where | Role |
| --- | --- | --- |
| `kid` | `CommandEnvelope.kid` (ravn-core) | First 16 base64 chars of the signing key's public half. Stamped at signing, covered by the signature. |
| Active signing key | control plane, `RAVN_COMMAND_KEY` | Signs new commands; advertised as the keyring's default. |
| Previous keys | control plane, `RAVN_COMMAND_PREVIOUS_KEYS_DIR` | Public keys still trusted during the overlap window. |
| Keyring document | `GET /command-keys` and `EnrollResponse.command_keyring` | `{ "active_kid": "...", "keys": { kid: pubkey_b64, ... }, "issued_at": <unix>, "sig": "..." }` (signed by the active key). |
| Pinned keyring | agent, `<cred_dir>/command_keyring.json` | What the agent verifies against; refreshed every poll. |
| Actuator trust | actuator, `RAVN_COMMAND_KEYRING` (path) | Independently re-verifies; reloads a root-owned, non-writable keyring file (not `ravnd`'s). |

**Verification rule.** A verifier selects the key by the envelope's `kid`. If the
`kid` is unknown (forged or retired) the command is rejected (`UnknownKey`). A
legacy envelope with **no** `kid` (minted before #150) verifies against the
keyring's default key, so in-flight pre-rotation commands keep working.

**Fetch-on-check-in.** On every command poll the agent first fetches
`GET /command-keys` over its authenticated channel. The document carries
`issued_at` and a `sig` over the keyring; if the trust set changed, the agent
atomically re-pins `command_keyring.json` only if `sig` verifies under a
currently pinned key and `issued_at` is not older than the pinned one, then
swaps it in *before* processing commands. A fetch/parse/verification failure is
non-fatal: the agent keeps its last good keyring (fail safe, never fail open).

---

## Symptoms

Use this runbook when you see any of:

- **Routine rotation due.** Key age exceeds policy (e.g. 90 days), or an operator
  with key access has off-boarded.
- **Suspected compromise.** The signing key file (`RAVN_COMMAND_KEY`) may have
  leaked: host breach on the control plane, key in a backup/snapshot that left the
  trust boundary, or a secret accidentally committed/logged.
- **Verification failures after a change.** Agents logging
  `command signed by an untrusted or retired key` (`UnknownKey`) or
  `command signature does not verify` — usually a botched rotation (old key
  retired too early, or the keyring not published).

---

## Diagnostics (safe, read-only)

```bash
# 1. What keyring is the control plane currently advertising?
curl -fsS -H "Authorization: Bearer $RAVN_ADMIN_TOKEN" \
  "$CONTROL_PLANE/command-keys" | jq .
# → { "active_kid": "<kid>", "keys": { "<kid>": "<pubkey_b64>", ... } }

# 2. What keyring has an agent pinned? (on the host)
sudo cat "$RAVN_CRED_DIR/command_keyring.json" | jq .

# 3. Derive the kid of a key file you hold (active or a previous pubkey):
#    kid = first 16 chars of base64(public key). For a *public* key file:
head -c 64 "$PUBKEY_FILE" | cut -c1-16

# 4. Recent verification rejections on a host:
journalctl -u ravnd | grep -E "untrusted or retired key|signature does not verify"
```

A healthy mid-rotation state: `GET /command-keys` lists **two** keys, `active_kid`
points at the **new** one, and agents' pinned `command_keyring.json` matches.

---

## Remediation — routine rotation (zero downtime)

Run these in order. The overlap window must be longer than one agent poll interval
(`RAVN_COMMAND_POLL_SECS`, default 10s) plus the longest in-flight command TTL
(`RAVN_COMMAND_TTL_SECS`, default 300s). A window of **24h** is a safe default.

1. **Generate the new signing key** (base64 Ed25519 private key, mode `0600`)
   and extract its public half:

   ```bash
   (umask 077; head -c 32 /dev/urandom | base64 > command.key.new)
   { printf '\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20'
     base64 -d command.key.new; } \
     | openssl pkey -inform DER -pubout -outform DER | tail -c 32 | base64 > command.pub.new
   ```

2. **Pre-publish the new public key.** Put the **new** public key into
   `RAVN_COMMAND_PREVIOUS_KEYS_DIR` while the **old** key still signs
   (`RAVN_COMMAND_KEY` unchanged), and restart the control plane. Agents accept
   the updated keyring because it is signed by the old pinned key.

3. **Let the fleet converge.** Wait at least one poll interval so every online
   agent pins the new public key. Spot-check a few hosts' `command_keyring.json`
   against `GET /command-keys` (both should list two keys).

4. **Give every actuator both keys** (hosts with remediation). The actuator
   does not follow `ravnd`'s pinned keyring; it trusts only what root gives it.
   Fetch the document, which now lists both keys, over a trusted channel and
   install it root-owned on each host:

   ```bash
   curl -fsS -H "Authorization: Bearer $RAVN_ADMIN_TOKEN" "$CONTROL_PLANE/command-keys" \
     > command-keyring.json
   # on each host
   sudo install -D -m 0644 -o root command-keyring.json /etc/ravn/command-keyring.json
   ```

   The first time, also set
   `RAVN_COMMAND_KEYRING=/etc/ravn/command-keyring.json` for `ravn-actuator` and
   restart it (on NixOS the module has no option for it; use
   `systemd.services.ravn-actuator.environment.RAVN_COMMAND_KEYRING`). Later
   changes to the file apply on the next command, without a restart.

5. **Cut over the active key.** Point `RAVN_COMMAND_KEY` at the new key file,
   move the **old** public key into `RAVN_COMMAND_PREVIOUS_KEYS_DIR`, remove the
   **new** public key from `RAVN_COMMAND_PREVIOUS_KEYS_DIR`, and restart the
   control plane. It now signs with the new `kid` (which agents already trust)
   and advertises both keys. Save the old public key before the restart, while
   it is still the active one:

   ```bash
   curl -fsS -H "Authorization: Bearer $RAVN_ADMIN_TOKEN" "$CONTROL_PLANE/command-keys" \
     | jq -r '.keys[.active_kid]' > "$RAVN_COMMAND_PREVIOUS_KEYS_DIR/old-$(date +%F).b64"
   ```

6. **Retire the old key** after the overlap window: remove the old public key
   from `RAVN_COMMAND_PREVIOUS_KEYS_DIR` and restart the control plane. The
   published keyring now holds only the new key; agents drop the old key on
   their next poll. Any command still signed by the old key is now rejected.
   Actuators do not drop it by themselves: repeat the fetch and install from
   step 4 on every host, and set `RAVN_COMMAND_PUBKEY` (NixOS:
   `commandSigningPublicKey`) to the new public key so that no fallback still
   trusts the old one.

**Rollback.** Before step 6, the old key is still in the keyring during the
overlap window, so reverting `RAVN_COMMAND_KEY` to the old key (and keeping the
new public key in `RAVN_COMMAND_PREVIOUS_KEYS_DIR`) restores the prior state
with no action on the hosts: agents and actuators already hold both keys.

---

## Remediation — suspected or confirmed compromise (emergency)

A compromise means the **old key must be distrusted as fast as the fleet can
converge** — you cannot afford a long overlap, because the attacker can forge
valid commands until the old key is retired everywhere.

1. **Contain first.** Treat the control-plane host as compromised: rotate its
   other secrets (`RAVN_ADMIN_TOKEN`, enrollment bootstrap token, enrollment CA key if
   exposed) per their own runbooks. Revoke access for any party who may hold the
   leaked signing key.

2. **Generate a new signing key on a clean host** and deploy it as
   `RAVN_COMMAND_KEY`.

3. **Do _not_ add the compromised key to `RAVN_COMMAND_PREVIOUS_KEYS_DIR`.**
   Skipping the overlap means the published keyring contains **only** the new
   key. No agent accepts that keyring by itself: an agent takes a keyring
   update only when a key it already pinned signed it, and this one is signed
   by the new key alone. Until a host is re-pinned (step 4) it still trusts the
   compromised key and rejects every command signed by the new one. The other
   trade-off: any *legitimate* in-flight command signed by the old
   key is also rejected — acceptable under compromise (it will simply be
   re-proposed and re-signed with the new key).

4. **Restart the control plane** and re-pin every host out of band. Restarting
   `ravnd` is not enough: it reads the same pinned file again. On each host,
   stop `ravnd`, write the control plane's `/command-keys` output (fetched over
   a trusted channel) to `<cred_dir>/command_keyring.json` and start `ravnd`.
   The commands, also for the Kubernetes executor, are under "The signing key
   is lost" in [Backup and Restore](./operations-backup.md#the-signing-key-is-lost).
   On every host with remediation, update the actuator too: replace the
   `RAVN_COMMAND_KEYRING` file
   if one is set (it takes precedence), set `RAVN_COMMAND_PUBKEY` to the new
   key, and restart `ravn-actuator`.

5. **Confirm the compromised `kid` is gone** from `GET /command-keys` and from a
   sample of hosts' pinned `command_keyring.json`. Grep for the old `kid` in
   `command signed by an untrusted or retired key` rejections to confirm any
   replayed old-key commands are being refused.

6. **Audit.** Review the command/result ledger and `RemediationRecord` history for
   the compromise window for any command you did not authorise. The actuator's
   independent re-verification and the at-most-once ledger bound the blast radius,
   but assume the attacker could sign anything the old key could until retirement.

7. **Post-incident.** If the compromise reached an agent's pinned keyring or the
   actuator, also rotate the agent's enrollment credentials (re-enroll). An agent
   reuses the credentials it holds, so remove its stored certificate first: the
   commands are under "The CA key is lost" in
   [Backup and Restore](./operations-backup.md#the-ca-key-is-lost). Key rotation
   itself never requires re-enrollment.

---

## Verification (done when)

- `GET /command-keys` shows the intended trust set with the correct `active_kid`.
- A new remediation signs with the new `kid` (check a fresh `RemediationRecord`).
- No `untrusted or retired key` / `signature does not verify` rejections on a
  representative sample of hosts after convergence.
- For routine rotation: at no point during the window did any host log a
  verification failure (zero-downtime goal met).
- For compromise: the old `kid` is absent from every sampled host and is actively
  rejected if presented.

---

## Reference — configuration

| Variable | Component | Meaning |
| --- | --- | --- |
| `RAVN_COMMAND_KEY` | control plane | Path to the **active** Ed25519 signing key (base64, `0600`). |
| `RAVN_COMMAND_PREVIOUS_KEYS_DIR` | control plane | Directory of **previous public** keys trusted during the overlap window (one base64 pubkey per file). |
| `RAVN_COMMAND_TTL_SECS` | control plane | Signed-command validity window (default 300s). Sets the minimum safe overlap. |
| `RAVN_COMMAND_POLL_SECS` | agent | How often the agent re-fetches the keyring and commands (default 10s). |
| `RAVN_COMMAND_KEYRING` | actuator | Path to a root-owned (`uid 0`, non-group/world-writable) keyring JSON; not `ravnd`'s file. |
| `RAVN_COMMAND_PUBKEY` | actuator | Single-key fallback when no keyring file is present (backward compatibility). |
| `RAVN_AGENT_ID` | agent, actuator | Stable UUID binding commands to this host (required by the actuator). |

See also: [Backup and Restore](./operations-backup.md), [Architecture](./architecture.md), [Runbook Authoring Guide](./runbook-authoring-guide.md).
