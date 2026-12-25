# Security

Ravn is built to be safe-by-default. This is the current security posture and
the known gaps.

## Reporting

Please report vulnerabilities privately via a GitHub security advisory on
[ravn-agents](https://github.com/olafkfreund/ravn-agents/security/advisories),
not a public issue.

## Posture

### systemd sandboxing (NixOS modules)

Both `services.ravn.agent` and `services.ravn.controlPlane` run under a strict
sandbox:

- `DynamicUser` with a fixed unprivileged `ravnd` user (agent) / a dedicated least-privilege `ravn` user (control
  plane); `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`,
  `PrivateTmp`, `PrivateDevices`, `Protect{Kernel*,ControlGroups,Proc,Clock,Hostname}`.
- `RestrictSUIDSGID`, `RestrictRealtime`, `RestrictNamespaces`,
  `LockPersonality`, `SystemCallFilter=@system-service` (minus `@privileged`/`@resources`),
  `RestrictAddressFamilies` limited to UNIX/INET.
- `MemoryDenyWriteExecute` on `ravnd` and the control plane; relaxed **only** for
  the `llama-server` inference unit (ggml needs executable memory), which is
  additionally confined to its own resource-capped slice and bound loopback-only
  (`IPAddressDeny=any` + `IPAddressAllow=localhost`).
- The agent gets just `systemd-journal` supplementary group access for the
  journald/auth taps — nothing more.

### Secret handling

- The enrollment bootstrap token is delivered via systemd `LoadCredential`,
  read at runtime — **never** written to the world-readable Nix store or the
  generated TOML config.
- Generated config (`pkgs.formats.toml`) is for non-secret settings only.
- State (the SQLite offline buffer) lives under a `0700` `StateDirectory`.

### Least privilege & network

- The Kubernetes controller and node-agent use a **read-only** ClusterRole
  (`get`, `list`, `watch`). The optional executor may `get`, `list` and `delete`
  pods and `get` and `patch` deployments. The Helm chart
  (`executor.enabled=true`) grants this **cluster-wide** through a ClusterRole,
  `kube-system` included; the raw manifests in `k8s/rbac/executor-rbac.yaml`
  grant it per namespace through Roles.
- With the NixOS modules the control plane and inference bind **loopback** by
  default. The `ravn-server` binary on its own defaults `RAVN_BIND` to
  `0.0.0.0:8080` and refuses to start on a non-loopback address unless an admin
  or viewer token or OIDC is configured (or `RAVN_INSECURE_NO_AUTH=1`). It
  serves plain HTTP: put a TLS reverse proxy in front.
- Inference is off the detection hot path: a slow or compromised model degrades
  wording, never the alerting.
- The control-plane API sends no CORS headers by default; the portal reaches it
  on its own origin through its proxy. `RAVN_CORS_ORIGINS` lists the exact
  origins that may call it from a browser. A wildcard is refused at startup and
  credentials are never allowed (#210).

## Known gaps

- **Publisher identity limits (#178):** host agents publish over HTTP(S) with
  per-agent tokens (recommend a TLS proxy, as plain `http://` exposes tokens on
  the network); Kubernetes components use ServiceAccount tokens bound by
  `RAVN_INGEST_ALLOW` (a compromised ServiceAccount can still invent
  non-enrolled agent IDs for its allowed hosts, and report as any enrolled ID an
  admin listed for it with `id:<uuid>`, and all node-agent pods share
  one rate-limit bucket); holders of the NATS password—or local processes on a
  NixOS control plane with default loopback NATS—can still publish as anyone.
- **CORS is not CSRF protection** (follow-up to
  [#210](https://github.com/olafkfreund/ravn-agents/issues/210)). With no admin
  or viewer token and no OIDC configured, a web page on any origin, opened in a
  browser that can reach the API, can still open `/ws/events` and read the live
  feed: WebSockets are outside CORS and the upgrade does not check `Origin`.
  Such a page can also send a request that needs no preflight, for example a
  body-less `POST /api/remediations/{id}/approve`, without reading the answer.
  With a token or OIDC configured, both need the credential.
- **No mTLS.** Enrollment issues each agent a client certificate, but nothing
  presents or verifies it. Over HTTP, agents authenticate with their per-agent
  bearer token; over NATS, the agent's default transport, there is no per-agent
  credential (see #178 above). Not implemented; no issue yet.
- **Policy and template files are not signed.** Only command envelopes are.
  Whoever can write the control plane's policy file or templates directory
  decides what may run; protect them with file permissions. Not implemented; no
  issue yet.
- **One shared bootstrap token** enrols every agent, and issued certificates
  are never renewed or revoked. No issue yet.
- **Release artifacts** are built on a `v*` tag with no checksums, no SBOM and
  no signatures. No release has been tagged yet. No issue yet.
- Pending remediation proposals do not expire, and the fault is not re-checked
  at approval ([#208](https://github.com/olafkfreund/ravn-agents/issues/208)).
- Event text reaches the inference endpoint unredacted, and the Backstage,
  Confluence and Notion settings store credentials nothing uses
  ([#213](https://github.com/olafkfreund/ravn-agents/issues/213)).
- The OIDC JWKS is loaded once at startup; a rotated key needs a restart
  ([#215](https://github.com/olafkfreund/ravn-agents/issues/215)).

## CI

`nix flake check` (build + clippy `--deny warnings` + tests + NixOS toplevels +
OCI image evals) and an end-to-end smoke test run on every push and pull request.
