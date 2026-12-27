---
layout: page
title: Air-Gapped Install Guide
permalink: /airgapped-install/
nav_order: 6
---

# Air-Gapped Install Guide

This document covers deploying Ravn in a network-isolated ("air-gapped")
environment — one where hosts have **no outbound internet access**.  Local
inference is where Ravn earns its keep in this scenario: detection, explanation,
and remediation all run from local binaries and model weights, with zero calls to
any external API.

---

## What "air-gapped" means for Ravn

Every component in the default Ravn path is already offline-capable **except**
for the optional JWKS fetch: when OIDC/JWKS authentication is configured with
a URL source (`RAVN_OIDC_JWKS_URL` or `RAVN_INGEST_OIDC_JWKS_URL`), the control
plane fetches the IdP's JWKS document over HTTPS when it starts, every five
minutes after that, and when a token names a signing key it does not know (at
most once a minute).

Setting `RAVN_AIRGAPPED=1` refuses a URL source at startup with a clear error,
so none of these fetches happens, forcing the operator to supply the JWKS as a
local file instead.

### Full audit of network calls

The following table lists every place in the Ravn codebase that can make an
outbound network call, and how each is gated in air-gapped mode.

| Component | Call | Trigger | Air-gapped gate |
|---|---|---|---|
| `ravn-server` | Fetch JWKS document | `RAVN_OIDC_JWKS_URL` or `RAVN_INGEST_OIDC_JWKS_URL` set | **Blocked at startup** when `RAVN_AIRGAPPED=1` (the server does not start, so it never fetches later either); use `_FILE` variant instead |
| `ravn-server` | Kubernetes TokenReview | `RAVN_INGEST_TOKENREVIEW_URL` set | Optional; disabled by default; not needed in air-gapped K8s when JWKS file is provided |
| `ravn-server` | OpenAI-compatible inference | `RAVN_INFERENCE_ENDPOINT` set | Operator-controlled URL — point at the internal llama-server, not an external API |
| `ravn-agent` | Enrollment | `RAVN_ENROLL_ENDPOINT` + `RAVN_ENROLL_TOKEN_FILE` set | Calls the **internal** control plane, not the internet; idempotent after first boot |
| `ravn-agent` | Inference explanations | `RAVN_INFERENCE_ENDPOINT` set | Calls the **local** llama-server on 127.0.0.1; loopback only |
| `ravn-agent` | Command pull (remediation) | `RAVN_REMEDIATION=1` set | Calls the **internal** control plane; no external endpoint |
| `ravn-agent` | Event and heartbeat publishing | Always; target is `RAVN_SERVER_URL` (default `nats://127.0.0.1:14222`) | Calls the **internal** control plane or its NATS; no external endpoint. An enrolled agent must use the control plane's `http(s)://` URL (#246) |
| `ravn-agent` | NixOS generation diff | `nix store diff-closures` subprocess | Reads local Nix store only; no downloads |
| `ravn-agent` | Pending security updates and reboot (apt/dnf hosts) | `apt-get -s dist-upgrade`, `dnf5`/`dnf -C updateinfo list --security`, `rpm -q` subprocesses, hourly | Read the local package caches only; no downloads |
| `ravn-k8s` | Event ingest: HTTP when `RAVN_INGEST_URL` is set, otherwise NATS (`NATS_URL`) | Always | Points at the internal control plane or its NATS |
| `ravn-k8s` executor | Enrollment and command pull | `RAVN_ENROLL_ENDPOINT` (required) | Calls the **internal** control plane |
| `ravn-k8s` controller, node-agent, executor | Kubernetes API: watches, and for the executor pod and deployment calls | Always (in-cluster ServiceAccount) | The cluster's own API server; no external endpoint |
| `ravn-mcp` | Control-plane API calls | When a tool is called; target is `RAVN_MCP_URL` (default `http://127.0.0.1:8080`) | Calls the **internal** control plane |
| `ravn-server` | NATS and PostgreSQL connections | Always; `NATS_URL` (default `nats://127.0.0.1:4222`) and `DATABASE_URL` | Operator-controlled internal addresses |
| Portal (the operator's browser) | Google Fonts stylesheet and font files (`fonts.googleapis.com`, `fonts.gstatic.com`) | Every page load (`portal/index.html`) | **Not gated:** `RAVN_AIRGAPPED` does not change the page. From a workstation that can reach the internet the browser contacts Google; otherwise the page falls back to system fonts |
| Portal (the operator's browser) | OIDC discovery and token exchange | OIDC login enabled | Calls the issuer the control plane is configured with; use an internal identity provider |
| `ravn-eval` | Benchmark inference | CLI tool, not a daemon | Calls local llama-server endpoint |
| NixOS module | Model fetch | `services.ravn.agent.inference.model.url` set | Use `model.path` instead — the `url` field triggers `pkgs.fetchurl` at Nix **eval time**, not runtime, but it requires internet on the build host |
| Nix flake | `nixpkgs` input | `nix flake update` | Locked in `flake.lock`; transfers via `nix copy`, not live internet |

No telemetry, update-check, or phone-home calls exist in the Ravn codebase.

---

## Prerequisites

### 1. Build host (has internet access)

You need one machine that can reach the internet to build the closure and
download model weights.  This machine never joins the air-gapped network.

Install Nix with flake support:

```bash
curl -fsSL https://install.determinate.systems/nix | sh -s -- install
```

### 2. Model weights

Ravn uses GGUF models served by `llama-server` (from
[llama.cpp](https://github.com/ggerganov/llama.cpp)).  Download the model on
your build host:

```bash
# Example: Qwen3 1.7B Q4_K_M (good quality/speed trade-off for CPU inference)
wget https://huggingface.co/bartowski/Qwen3-1.7B-GGUF/resolve/main/Qwen3-1.7B-Q4_K_M.gguf \
     -O qwen3-1.7b-q4_k_m.gguf
```

The model file is **not** managed by Nix in the air-gapped path — it is a large
binary artifact that you transfer separately (see step 4 below).

---

## Step 1 — Generate secrets (on the build host)

All secrets are generated on the build host and transferred to the air-gapped
hosts out-of-band.  They are **never** stored in the Nix store.

```bash
mkdir -p airgap-secrets
cd airgap-secrets

# 1a. Internal CA keypair. The control plane signs a client certificate for
#     each agent at enrollment.
openssl genrsa -out ca.key 4096
openssl req -x509 -new -nodes -key ca.key -sha256 -days 3650 \
    -subj "/CN=Ravn Internal CA" -out ca.crt

# 1b. Bootstrap token — agents present this once to receive their API token
#     and certificate.
openssl rand -base64 32 | tr -d '\n' > bootstrap-token

# 1c. Control-plane command-signing key (Ed25519).
#     The public key is advertised to agents at enrollment; the server signs
#     every remediation command with the private key. The file is the
#     base64 of 32 random bytes (the Ed25519 seed), not a PEM file.
(umask 077; head -c 32 /dev/urandom | base64 > command.key)
```

> **Security note:** `ca.key` and `bootstrap-token` must never be stored in
> the Nix store, in version control, or in environment variables visible to
> unprivileged processes.  Use systemd credentials, agenix, or a hardware HSM.

> **Note:** the later steps of this guide do not install `command.key`, and
> the NixOS module has no option for it.  Until `RAVN_COMMAND_KEY` on the
> control plane points at the file, `ravn-server` generates a signing key at
> each start that does not survive a restart.

---

## Step 2 — Build the Nix closure (on the build host)

```bash
# Clone the repo on the build host.
git clone https://github.com/olafkfreund/ravn-agents
cd ravn-agents

# Build all binaries and the NixOS system closures for your target architecture.
nix build .#ravn-server .#ravn-agent .#ravn-actuator

# Build the system closures for your air-gapped hosts.
# Adjust the configuration names to match what you have in flake.nix.
nix build .#nixosConfigurations.airgap-control-plane.config.system.build.toplevel
nix build .#nixosConfigurations.airgap-agent.config.system.build.toplevel
```

---

## Step 3 — Transfer the closure to the air-gapped hosts

Use a USB drive, a one-way data diode, or an approved transfer mechanism:

```bash
# Export to a single archive on the build host.
nix copy --to "file:///media/usbdrive/nix-export" \
    .#nixosConfigurations.airgap-control-plane.config.system.build.toplevel \
    .#nixosConfigurations.airgap-agent.config.system.build.toplevel

# On the air-gapped control-plane host (USB mounted at /media/usb):
nix copy --from "file:///media/usb/nix-export" \
    /run/current-system   # or the specific store path

# Alternatively, use `nix-store --export` / `--import` for older setups:
nix-store --export $(nix-store -qR result) | gzip > ravn-closure.nar.gz
# Transfer and on the target:
gunzip < ravn-closure.nar.gz | nix-store --import
```

### For Docker/OCI deployments

```bash
# On the build host (with internet access):
docker compose -f demo/docker-compose.airgapped.yml build
docker save \
    postgres:17-alpine \
    nats:2-alpine \
    ravn-server:airgap \
    ravn-agent:airgap \
    | gzip > ravn-airgap-images.tar.gz

# Transfer ravn-airgap-images.tar.gz to the air-gapped host, then:
docker load < ravn-airgap-images.tar.gz
```

---

## Step 4 — Transfer model weights

```bash
# On the build host: copy the GGUF file to the transfer medium.
cp qwen3-1.7b-q4_k_m.gguf /media/usbdrive/

# On the air-gapped agent host:
mkdir -p /var/lib/ravn/models
cp /media/usb/qwen3-1.7b-q4_k_m.gguf /var/lib/ravn/models/
chmod 644 /var/lib/ravn/models/qwen3-1.7b-q4_k_m.gguf
```

The NixOS module option `services.ravn.agent.inference.model.path` points at
this file.  Do **not** set `model.url` — it would trigger a download attempt on
the next `nixos-rebuild`.

---

## Step 5 — Deploy secrets to the hosts

Transfer the secrets from `airgap-secrets/` to each host using your approved
out-of-band mechanism (USB, hardware HSM, etc.):

### Control plane

```bash
# On the control-plane host:
mkdir -p /run/secrets
install -m 0400 -o root ca.key    /run/secrets/ravn-ca-key
install -m 0400 -o root bootstrap-token /run/secrets/ravn-bootstrap-token
# API admin token: required because the control plane binds a public address.
openssl rand -hex 32 | install -m 0400 -o root /dev/stdin /run/secrets/ravn-admin-token
install -m 0444 -o root ca.crt    /etc/ravn/ca.crt
```

With systemd credentials (recommended — secrets never land on disk):

```ini
# In the unit override:
[Service]
LoadCredential=ca-key:/run/secrets/ravn-ca-key
LoadCredential=enroll-token:/run/secrets/ravn-bootstrap-token
LoadCredential=admin-token:/run/secrets/ravn-admin-token
Environment=RAVN_ADMIN_TOKEN_FILE=%d/admin-token
```

The NixOS control-plane module already wires `LoadCredential` when
`enrollment.caKeyFile`, `enrollment.bootstrapTokenFile` and `adminTokenFile`
are set. The reference configuration sets
`adminTokenFile = "/run/secrets/ravn-admin-token"`; without that file systemd
will not start `ravn-server`.

### Agent hosts

```bash
# On each agent host (bootstrap-token is only needed until enrolled):
mkdir -p /run/secrets
install -m 0400 -o root bootstrap-token /run/secrets/ravn-bootstrap-token
```

After the first successful enrollment the agent stores its credentials (API token,
certificate and pinned command keyring) in
its `StateDirectory` and never contacts the enrollment endpoint again unless the
credentials are deleted.

---

## Step 6 — Configure and switch

### NixOS (recommended)

Reference `nixos/configurations/airgapped.nix` in your flake.  The two
`nixosConfigurations` entries there (`airgap-control-plane` and `airgap-agent`)
are the canonical starting points:

```nix
# In your flake.nix outputs:
nixosConfigurations = (import ./nixos/configurations/airgapped.nix {
  inherit self nixpkgs;
});
```

Then on each host:

```bash
nixos-rebuild switch --flake .#airgap-control-plane   # on the control-plane
nixos-rebuild switch --flake .#airgap-agent           # on each agent
```

### Docker Compose

```bash
cd ravn-agents

# Create the isolated network (no gateway).
docker network create --internal ravn-airgap

# Place secrets (or use Docker secrets).
mkdir -p secrets
cp airgap-secrets/ca.crt airgap-secrets/ca.key \
   airgap-secrets/bootstrap-token secrets/

# Place the model.
mkdir -p demo/models
cp qwen3-1.7b-q4_k_m.gguf demo/models/

# Start the stack.
docker compose -f demo/docker-compose.airgapped.yml up -d

# Verify the control plane is up.
docker compose -f demo/docker-compose.airgapped.yml exec control-plane \
    curl -sf http://127.0.0.1:8080/health

# Verify no outbound connectivity (should time out).
docker compose -f demo/docker-compose.airgapped.yml exec control-plane \
    curl -m 5 https://example.com || echo "correctly blocked"
```

---

## Internal CA for enrollment

In an air-gapped deployment, the internal CA signs all agent certificates.
There is no external PKI dependency.  The `ravn-server` CA module (`crates/ravn-server/src/ca.rs`)
implements the signing logic; the control plane is the only entity that holds
the CA private key.

The trust chain:

```
Internal CA (ca.crt / ca.key)
  └── Agent certificate (signed by control plane at enrollment)
```

The certificate is issued and stored, but nothing presents or verifies it yet:
there is no mTLS.  Over HTTP an agent authenticates with the per-agent API
token it received at enrollment; over NATS there is no per-agent credential,
and an enrolled agent refuses NATS (#246).  `ravn-server` serves plain HTTP, so put a TLS
reverse proxy in front of it.  Rotating the CA therefore does not lock agents
out today.

---

## OIDC / JWKS in an air-gapped environment

If you use an **internal IdP** (e.g. Keycloak, Dex, or Zitadel running inside
the air-gapped network):

1. Export the IdP's JWKS endpoint on a machine that can reach it:
   ```bash
   curl -sf https://idp.internal.example.com/realms/ravn/protocol/openid-connect/certs \
       > oidc-jwks.json
   ```

2. Transfer `oidc-jwks.json` to the control-plane host.

3. Configure the control plane with the file path, **not** a URL:
   ```bash
   RAVN_AIRGAPPED=1
   RAVN_OIDC_ISSUER=https://idp.internal.example.com/realms/ravn
   RAVN_OIDC_JWKS_FILE=/etc/ravn/oidc-jwks.json   # NOT RAVN_OIDC_JWKS_URL
   RAVN_OIDC_AUDIENCE=ravn-portal
   ```

4. When the IdP rotates signing keys, copy the updated JWKS file over the old
   one. `ravn-server` re-reads the file every five minutes and when a token
   names a signing key it does not know, so no restart is needed. A file it
   cannot parse is ignored with the warning
   `JWKS reload failed; keeping the last good set`.

With `RAVN_AIRGAPPED=1`, the server will **refuse to start** if a `_URL`
variant is set, giving the operator a clear error message rather than a silent
timeout.

---

## Verify a release

Each GitHub Release carries, next to the three tarballs:

| File | What it is |
|---|---|
| `ravn-vX.Y.Z.spdx.json` | SPDX JSON SBOM of the Rust dependencies |
| `SHA256SUMS` | SHA-256 of the three tarballs and the SBOM |
| `<file>.sigstore.json` | Keyless cosign signature bundle of `<file>` |
| `ravn-vX.Y.Z-provenance.jsonl` | SLSA build provenance for every file in `SHA256SUMS` |
| `ravn-vX.Y.Z-offline.tar.gz` | All of the above in one archive, for the air gap |

Replace `vX.Y.Z` with the release tag. You need `cosign` v3, `gh` 2.107 or
later (the version these commands were tested with; older releases may lack
`gh attestation trusted-root` or `--custom-trusted-root`), `jq` and
`sha256sum`; carry the `cosign` and `gh` binaries across the air gap too.

The SBOM lists every crate in the workspace `Cargo.lock`, a superset of the
Rust crates the three binaries link: a vulnerability scan of it can flag a
crate the binaries do not contain, but never misses a Rust crate they do. It
does not list what the static binaries link from outside `Cargo.lock`: musl
libc, the Rust standard library and the SQLite C code that `ravnd` bundles
through `libsqlite3-sys`.
Track those through the Rust toolchain and crate versions of the release.

The trusted root is what every offline check trusts. Fetch it on the
connected machine from Sigstore through `gh`, never from inside the bundle:
an archive cannot vouch for itself.

### 1. On a connected machine

```bash
TAG=vX.Y.Z
ID="https://github.com/olafkfreund/ravn-agents/.github/workflows/release-static.yml@refs/tags/${TAG}"
ISSUER=https://token.actions.githubusercontent.com
BASE="https://github.com/olafkfreund/ravn-agents/releases/download/${TAG}"

curl -fsSLO "${BASE}/ravn-${TAG}-offline.tar.gz"
curl -fsSLO "${BASE}/ravn-${TAG}-offline.tar.gz.sigstore.json"

# Both Sigstore roots for gh; the public-good line alone for cosign.
gh attestation trusted-root > trusted_root.jsonl
jq -c 'select(any(.tlogs[]?; .baseUrl=="https://rekor.sigstore.dev"))' \
  trusted_root.jsonl > trusted_root.json

cosign verify-blob --bundle "ravn-${TAG}-offline.tar.gz.sigstore.json" \
  --certificate-identity "$ID" --certificate-oidc-issuer "$ISSUER" \
  "ravn-${TAG}-offline.tar.gz"
```

Carry `ravn-${TAG}-offline.tar.gz`, its `.sigstore.json`,
`trusted_root.json` and `trusted_root.jsonl` across.

### 2. On the air-gapped host

Set `TAG`, `ID` and `ISSUER` as above, then:

```bash
cosign verify-blob --trusted-root trusted_root.json \
  --bundle "ravn-${TAG}-offline.tar.gz.sigstore.json" \
  --certificate-identity "$ID" --certificate-oidc-issuer "$ISSUER" \
  "ravn-${TAG}-offline.tar.gz"

mkdir "ravn-${TAG}" && tar -xzf "ravn-${TAG}-offline.tar.gz" -C "ravn-${TAG}"
cd "ravn-${TAG}"

sha256sum -c SHA256SUMS

for b in *.sigstore.json; do
  cosign verify-blob --trusted-root ../trusted_root.json --bundle "$b" \
    --certificate-identity "$ID" --certificate-oidc-issuer "$ISSUER" \
    "${b%.sigstore.json}"
done

for f in $(awk '{print $2}' SHA256SUMS); do
  gh attestation verify "$f" --bundle "ravn-${TAG}-provenance.jsonl" \
    --custom-trusted-root ../trusted_root.jsonl \
    --repo olafkfreund/ravn-agents --cert-identity "$ID"
done
```

Every `sha256sum` line must say `OK`, every `cosign` call `Verified OK`, and
every `gh` call must exit 0. `--cert-identity` matches the whole signing
identity, tag included, so a test run from a branch never passes.

### 3. Online

On a connected machine the same checks work without the trusted-root files:
drop `--trusted-root` from `cosign verify-blob`, and drop `--bundle` and
`--custom-trusted-root` from `gh attestation verify` (gh then fetches the
attestation from GitHub and needs `gh auth login`).

---

## Verification checklist

After deployment, verify the following:

- [ ] `systemctl is-active ravn-server` (or Docker service) is `active`
- [ ] `curl -sf http://<control-plane>:8080/health` returns `{"status":"ok"}`
- [ ] Agent appears in the portal under Agents (enrollment succeeded)
- [ ] Inference: `curl -sf http://127.0.0.1:18181/health` on the agent host
- [ ] No outbound connections from any Ravn process:
      `ss -tnp | grep -E 'ravn|llama'` shows only loopback and internal addresses
- [ ] `RAVN_AIRGAPPED=1` appears in `ravn-server` logs on startup
- [ ] Triggering a healable failure produces a remediation proposal in the portal

---

## Troubleshooting

### "RAVN_AIRGAPPED=1 is set but JWKS source is a URL"

You have `RAVN_OIDC_JWKS_URL` or `RAVN_INGEST_OIDC_JWKS_URL` set.  Replace
them with their `_FILE` equivalents pointing at a locally-copied JWKS document.

### "enrollment rejected (403)"

The bootstrap token on the agent does not match the one on the control plane.
Re-copy the token and restart the agent.

### "inference request failed" in agent logs

The model file is missing or the llama-server service failed to start.  Check:

```bash
systemctl status ravn-llama.service
ls -lh /var/lib/ravn/models/
```

### Agent credentials exist but the control plane rejects the agent (401 or 403)

The agent's API token no longer matches the one the control plane stored.
Delete the agent's credential directory (`/var/lib/ravn-agent/credentials/`)
and restart `ravnd` with the bootstrap token in place.  If the agent runs with
a fixed `RAVN_AGENT_ID`, an admin must first delete that agent
(`DELETE /api/agents/{id}`), or re-enrollment is refused with 401.

---

## Related files

| File | Purpose |
|---|---|
| `nixos/configurations/airgapped.nix` | NixOS configuration examples |
| `demo/docker-compose.airgapped.yml` | Docker Compose air-gapped profile |
| `nixos/tests/airgapped.nix` | CI/VM test with outbound networking blocked |
| `crates/ravn-server/src/config.rs` | `is_airgapped()` helper |
| `crates/ravn-server/src/main.rs` | `load_jwks()` guard |
| `nixos/modules/agent.nix` | `inference.model.path` vs `.url` |
| `nixos/modules/control-plane.nix` | Enrollment CA wiring |
| `.github/workflows/release-static.yml` | Release: SBOM, checksums, signatures, provenance, offline bundle |
