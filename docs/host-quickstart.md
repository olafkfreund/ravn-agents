---
layout: page
title: Host Quickstart (non-NixOS)
permalink: /host-quickstart/
---

# 5-minute quickstart — standalone Linux host

This guide gets you from a fresh Debian/Ubuntu/RHEL machine to a running Ravn
agent that can detect and heal a failed systemd unit, using:

- **docker-compose** for the control plane (PostgreSQL + NATS + ravn-server)
- **static musl binary + systemd** for the host agent (`ravnd`)

No NixOS, no container runtime on the monitored host, no package manager magic.

---

## Prerequisites

| Component | Requirement |
|-----------|-------------|
| Control-plane host | Any Linux VM with Docker + Compose v2 |
| Agent host | Any Linux host with systemd ≥ 232 and kernel ≥ 5.10 |
| Architecture | x86_64 or aarch64 |
| Outbound network | Agent host must reach control-plane port 18090 |

The control plane and the agent can run on the same machine (fine for a demo)
or on separate servers (production topology).

---

## Step 1 — Start the control plane

On the **control-plane host**, fetch the compose file and start the stack:

```bash
# The compose file builds the server and portal images from source, so it
# needs a checkout of the repository.
git clone https://github.com/olafkfreund/ravn-agents && cd ravn-agents

# The API requires a token on a public address (#169). Keep this value: API
# clients (curl, ravn-mcp) send it as `Authorization: Bearer <token>`.
export RAVN_ADMIN_TOKEN="$(openssl rand -hex 32)"
echo "admin token: $RAVN_ADMIN_TOKEN"

# NATS requires a password in the quickstart compose file (#178). Keep this
# value too: every later `docker compose` command needs it.
export NATS_PASSWORD="$(openssl rand -hex 32)"

# Enrollment secrets: an internal CA that signs agent certificates, and the
# bootstrap token agents present once to enroll. Enrolled agents get their own
# API token; they never need the admin token.
mkdir -p dist/docker-compose/secrets
(
  cd dist/docker-compose/secrets
  umask 077
  openssl genrsa -out ca.key 4096
  openssl req -x509 -new -nodes -key ca.key -sha256 -days 3650 \
    -subj "/CN=Ravn Internal CA" -out ca.crt
  openssl rand -base64 32 | tr -d '\n' > enroll-token.txt
)

docker compose \
  -f dist/docker-compose/docker-compose.quickstart.yml \
  up -d

# Verify the control plane is healthy (may take ~30 s on first run):
curl -sf http://localhost:18090/health && echo "control plane OK"
```

The stack exposes:

| Port | Service |
|------|---------|
| `18090` | ravn-server REST API (agents + portal API) |
| `18088` | Ravn portal UI |

> **Tip:** in production, put nginx/Caddy with TLS in front of port 18090 and
> block direct access. Over plain `http://`, agent tokens are readable on the
> network. The `RAVN_BIND` variable in the compose file controls what address
> ravn-server listens on.

---

## Step 2 — Install the static agent binary

On the **agent host**, download the pre-built musl binary for your architecture
and install it:

```bash
# Detect architecture
ARCH=$(uname -m)
case "${ARCH}" in
  x86_64)  ARCH_LABEL="x86_64" ;;
  aarch64) ARCH_LABEL="aarch64" ;;
  *)       echo "Unsupported architecture: ${ARCH}"; exit 1 ;;
esac

# Fetch the latest release tarball
curl -fsSL \
  "https://github.com/olafkfreund/ravn-agents/releases/latest/download/ravn-${ARCH_LABEL}-static.tar.gz" \
  | sudo tar -xz -C /usr/local/bin \
      "ravnd-${ARCH_LABEL}" \
      "ravn-actuator-${ARCH_LABEL}"

# Rename to canonical names
sudo mv /usr/local/bin/ravnd-${ARCH_LABEL}        /usr/local/bin/ravnd
sudo mv /usr/local/bin/ravn-actuator-${ARCH_LABEL} /usr/local/bin/ravn-actuator
sudo chmod 755 /usr/local/bin/ravnd /usr/local/bin/ravn-actuator
```

Verify the binaries are static (no dynamic library dependencies):

```bash
ldd /usr/local/bin/ravnd        # expected: "not a dynamic executable"
ldd /usr/local/bin/ravn-actuator
```

### No published release yet

Until the first release is published, the download above fails. Copy the
agent out of the server image you built in Step 1 instead. Run this in the
repository checkout, on the control-plane host, with the stack up. It needs
the same architecture and Debian 12 / Ubuntu 24.04 or newer, and covers
detection only: the image has no `ravn-actuator`, so Step 5a needs a release.
If the agent runs on a separate host, copy `ravnd` and
`dist/systemd/ravnd.service` there after the first command, and run the `sudo`
commands on that host with the copied paths.

```bash
docker compose -f dist/docker-compose/docker-compose.quickstart.yml \
  cp ravn-server:/usr/local/bin/ravnd ./ravnd
sudo install -m 0755 ravnd /usr/local/bin/ravnd
sudo cp dist/systemd/ravnd.service /etc/systemd/system/
```

In Step 4, skip the `curl` command: the unit file is already in place.

---

## Step 3 — Create a minimal agent config

```bash
sudo mkdir -p /etc/ravn

# Replace CONTROL_PLANE_IP with the IP or hostname of your control-plane host.
# The HTTP transport does not follow redirects and only 202 counts as stored,
# so use the final URL (for example https:// when behind a TLS proxy).
CONTROL_PLANE="http://CONTROL_PLANE_IP:18090"

sudo tee /etc/ravn/ravn-agent.toml >/dev/null <<EOF
[server]
url = "${CONTROL_PLANE}"

[log]
level = "info"

[detection]
journald.enable = true
failed_units.enable = true
auth.enable = true
updates.enable = true

[enrollment]
endpoint = "${CONTROL_PLANE}"
EOF
```

`updates.enable` reports pending security updates and a pending reboot on apt
and dnf hosts, from the caches the distro's timers refresh; it never installs
anything.

Give the agent the bootstrap token from Step 1 as a systemd credential. Copy
`dist/docker-compose/secrets/enroll-token.txt` from the control-plane host
first; this example assumes it is in the current directory:

```bash
sudo install -m 0400 -o root enroll-token.txt /etc/ravn/bootstrap-token
sudo mkdir -p /etc/systemd/system/ravnd.service.d
sudo tee /etc/systemd/system/ravnd.service.d/enroll.conf >/dev/null <<'EOF'
[Service]
LoadCredential=bootstrap-token:/etc/ravn/bootstrap-token
EOF
```

On first start `ravnd` enrolls: it receives its certificate and its own API
token, stored under `/var/lib/ravn-agent/credentials/` (mode 0600). After
that the bootstrap token is only needed to enroll new agents.

### Host checks (#249)

Five more taps watch the host itself. Disk, clock and OOM detection are on by
default; certificates and probes stay idle until you list something. Add any of
these tables to `/etc/ravn/ravn-agent.toml` (on NixOS, under
`services.ravn.agent.settings.detection`):

```toml
[detection.disk]
enable = true                              # default
paths = ["/", "/boot", "/nix", "/var"]     # default; missing paths and read-only images (squashfs, erofs, composefs) are skipped
threshold_percent = 90                     # default, 6 to 100; bytes and inodes
[detection.certs]
files = []                                 # PEM files; default none
endpoints = []                             # "host:port", HTTPS; default none
warn_days = 14                             # default
[detection.clock]
enable = true                              # default
[detection.probes]
targets = []                               # "host:port"; default none
[detection.oom]
enable = true                              # default
[detection.evidence]
enable = true                              # default; read-only checks on a failed unit (#251)
```

| Tap | Event | Raised when | Cleared when |
|-----|-------|-------------|--------------|
| disk | `host_check`, check `disk` / `inodes` | usage at or above `threshold_percent` (`Error`) | usage 5 points below the threshold (`Info`) |
| certs | `host_check`, check `cert` | fewer than `warn_days` left (`Warning`), expired (`Critical`), unreadable or unreachable (`Warning`) | renewed (`Info`) |
| clock | `host_check`, check `clock` | timedated reports `NTPSynchronized=false` for two polls, 5 min apart (`Warning`) | synchronized for two polls (`Info`) |
| probes | `host_check`, check `probe` | DNS or TCP connect fails for two polls, 1 min apart (`Error`) | succeeds for two polls (`Info`) |
| oom | `oom_kill` | each kernel OOM kill in the journal (`Error`) | point event, no recovery |

The `ravnd` sandbox is unchanged, so each tap works within it:

- `ProtectHome=yes` hides `/home`, `/root` and `/run/user`: the disk tap
  cannot watch them.
- A certificate file the `ravnd` user cannot read (for example under
  `/var/lib/acme`, mode 0750) reports `certificate check failed`. Give
  `ravnd` the file's group with a drop-in:

  ```bash
  sudo mkdir -p /etc/systemd/system/ravnd.service.d
  sudo tee /etc/systemd/system/ravnd.service.d/certs.conf >/dev/null <<'EOF'
  [Service]
  SupplementaryGroups=acme
  EOF
  sudo systemctl daemon-reload && sudo systemctl restart ravnd
  ```

  On NixOS: `systemd.services.ravnd.serviceConfig.SupplementaryGroups = [ "acme" ];`
  (keep the groups the module already sets).
- Endpoints are read over HTTPS without verifying trust (the tap only reads
  the leaf certificate's expiry, so an expired one must still be readable).
  A TLS service on another protocol (SMTPS, LDAPS) reports an error.
- `ProtectClock=yes` blocks `adjtimex`, so the clock tap asks timedated over
  the system bus instead; it reports sync state, not the offset.
- OOM kills come from the journal; `RAVN_JOURNALD_SKIP_KERNEL` and
  `journald.enable = false` turn them off too.

### Evidence on a failed unit (#251)

When a unit fails, `ravnd` runs a fixed set of read-only checks and attaches
the results to the event as `payload.evidence`: the unit's state from
`systemctl show` (a fixed list of properties, never command lines), the last
50 lines of its journal, and the disk usage of `/var`. No shell runs; each
check stops after 3 s. Each output is redacted, then cut to its last 4 KiB.
The portal's event drawer shows them, and the explainer prompts and the
knowledge base's gap entry include them.

Redaction is best-effort pattern matching (#213): a secret in a form it does
not know leaves the host with the journal lines. `recent_log` is now redacted
the same way. To stop collecting evidence:

```toml
[detection.evidence]
enable = false
```

---

## Step 4 — Install and start the systemd unit

```bash
# Create a fixed system user for the agent; dbus-daemon (the system bus on
# Debian and Ubuntu) refuses the transient user systemd would otherwise
# allocate, and failed-unit detection needs the bus.
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin ravnd

# Install the unit file
sudo curl -fsSL \
  "https://github.com/olafkfreund/ravn-agents/releases/latest/download/ravn-systemd-units.tar.gz" \
  | sudo tar -xz --strip-components=2 \
      -C /etc/systemd/system \
      dist/systemd/ravnd.service

# Reload systemd and enable the agent
sudo systemctl daemon-reload
sudo systemctl enable --now ravnd.service

# Confirm it started cleanly
sudo systemctl status ravnd.service
journalctl -u ravnd.service -n 30 --no-pager
```

If the service is active and the log shows `failed-unit tap polling`, you're done.
`failed-unit tap stopped; retrying` means the agent cannot reach systemd over
D-Bus; see [Troubleshooting](#troubleshooting).

---

## Step 5 — Trigger a test failure and watch it heal

This confirms the full detection + remediation loop works end-to-end.

### 5a — Enable remediation on the agent (optional but recommended)

```bash
# Create the "ravn" group that the actuator socket is owned by
sudo groupadd -r ravn 2>/dev/null || true

# Install the actuator unit
sudo curl -fsSL \
  "https://github.com/olafkfreund/ravn-agents/releases/latest/download/ravn-systemd-units.tar.gz" \
  | sudo tar -xz --strip-components=2 \
      -C /etc/systemd/system \
      dist/systemd/ravn-actuator.service

# Tell the actuator the signing key (printed during enrollment) and the host's
# stable agent UUID (shared with ravnd).
# Replace the placeholders with your values.
sudo mkdir -p /etc/ravn
sudo tee /etc/ravn/actuator.env >/dev/null <<'EOF'
RAVN_ACTUATOR_SOCKET=/run/ravn/actuator.sock
RAVN_COMMAND_PUBKEY=REPLACE_WITH_BASE64_ED25519_PUBKEY
RAVN_AGENT_ID=REPLACE_WITH_A_STABLE_UUID
EOF
sudo chmod 600 /etc/ravn/actuator.env

# Add an EnvironmentFile line to the actuator unit (drop-in)
sudo mkdir -p /etc/systemd/system/ravn-actuator.service.d
sudo tee /etc/systemd/system/ravn-actuator.service.d/env.conf >/dev/null <<'EOF'
[Service]
EnvironmentFile=/etc/ravn/actuator.env
EOF

# ravnd pulls commands with the per-agent token it received at enrollment
# (Step 3); it needs no admin token.

# Enable ravnd to reach the actuator socket via the ravn group
sudo mkdir -p /etc/systemd/system/ravnd.service.d
sudo tee /etc/systemd/system/ravnd.service.d/remediation.conf >/dev/null <<'EOF'
[Service]
Environment=RAVN_REMEDIATION=1
Environment=RAVN_ACTUATOR_SOCKET=/run/ravn/actuator.sock
Environment=RAVN_COMMAND_POLL_SECS=10
Environment=RAVN_AGENT_ID=REPLACE_WITH_A_STABLE_UUID
SupplementaryGroups=systemd-journal ravn
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now ravn-actuator.service
sudo systemctl restart ravnd.service
```

### 5b — Create a crasher unit

```bash
sudo tee /etc/systemd/system/ravn-crasher.service >/dev/null <<'EOF'
[Unit]
Description=Ravn demo crasher — fails immediately

[Service]
ExecStart=/bin/false
Restart=no
EOF

sudo systemctl daemon-reload
sudo systemctl start ravn-crasher.service || true  # it will fail by design
systemctl is-failed ravn-crasher.service && echo "unit is in failed state — expected"
```

### 5c — Watch the portal

Open `http://CONTROL_PLANE_IP:18088` in your browser.  Within a few seconds:

1. The agent detects `ravn-crasher.service` entering the **failed** state.
2. The event appears in the **Events** view with an AI-generated explanation.
3. If remediation is enabled and the control plane approves a `systemctl reset-failed ravn-crasher` command, the unit's failed state is cleared — visible in the **Remediations** tab.

> **Portal and the static token.** Open the portal and paste `RAVN_ADMIN_TOKEN`
> (or a viewer token). The token is kept for the browser tab only. Put TLS in
> front of the portal; the token is sent in the `/ws/events` URL, so a proxy of
> your own should not log that query, and a proxy of your own must forward
> `/auth/config`. Use only letters, digits and `- _ . ~ + / =` in a token.

---

## Upgrading

Read the [upgrade notes](./upgrading.md) first: a release may need more than a
new binary, such as the `ravnd` user of Step 4.

To upgrade the agent binary in place:

```bash
sudo systemctl stop ravnd.service
sudo mv /usr/local/bin/ravnd /usr/local/bin/ravnd.bak
# download + install new binary as in Step 2
sudo systemctl start ravnd.service
```

---

## Uninstall

```bash
sudo systemctl disable --now ravnd.service ravn-actuator.service
sudo rm -f /etc/systemd/system/ravnd.service \
           /etc/systemd/system/ravn-actuator.service \
           /etc/systemd/system/ravn-crasher.service
sudo rm -rf /etc/systemd/system/ravnd.service.d \
            /etc/systemd/system/ravn-actuator.service.d
sudo rm -f /usr/local/bin/ravnd /usr/local/bin/ravn-actuator
sudo rm -rf /etc/ravn
sudo userdel ravnd
sudo systemctl daemon-reload
```

---

## Troubleshooting

| Symptom | Check |
|---------|-------|
| `ravnd` fails to start | `journalctl -u ravnd -n 50` — config parse errors appear here |
| Agent not visible in portal | Verify `server.url` is the final URL (no redirects) and port 18090 is reachable; check `journalctl -u ravnd` for enrollment or HTTP errors |
| `ProtectSystem=strict` blocks a write | Add a `ReadWritePaths=` drop-in for the specific path |
| Portal shows `clock not NTP-synchronized` on a host without time sync (a VM synced by its hypervisor, for example) | `timedatectl` shows `System clock synchronized: no`. Enable timesyncd or chrony, or set `detection.clock.enable = false` |
| Actuator not healing | Confirm `RAVN_COMMAND_PUBKEY` matches the key on the control plane; check `journalctl -u ravn-actuator` |
| The log shows `failed-unit tap stopped; retrying ... connecting to D-Bus: I/O error: failed to read from socket` or the portal shows `failed-unit detection is down` | Usually the `ravnd` user is missing (`grep '^ravnd:' /etc/passwd` prints nothing): stop `ravnd`, run the `useradd` line of Step 4, and start `ravnd`. Otherwise the system bus is unreachable; the error in `journalctl -u ravnd` names the cause. When the tap reaches systemd again without a restart, the portal shows `failed-unit detection recovered`. After a restart of `ravnd` no recovery event is sent; `failed-unit tap polling` in the log with no `failed-unit tap stopped` after it confirms that detection works |

---

## Next steps

- [Architecture overview](./architecture.md) — how the detection and remediation pipeline works
- [Runbook authoring guide](./runbook-authoring-guide.md) — write per-service remediation playbooks
- [NixOS module](../nixos/modules/agent.nix) — the declarative equivalent of this guide
