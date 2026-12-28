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
- The remediation actuator (`ravn-actuator`) runs as root under
  `ProtectSystem=strict` with no network. Besides its own state and runtime
  directories its default write exceptions are `/var/log/journal` and `/run/log/journal`
  (`ReadWritePaths`), so the typed `vacuum_journal` capability can delete
  archived journal files (#247).

### Host file cleanup

`cleanup_tmp` requires a signed, human-approved command at guarded tier or higher, with a single step and no checks or rollback. Both dry run and apply require an enabled root. The root-managed `RAVN_CLEANUP_ROOTS` list accepts only `/tmp/ravn-cleanup` and `/var/tmp/ravn-cleanup`, separated by colons. Unset or empty disables cleanup. NixOS exposes the selection through `services.ravn.agent.remediation.cleanupRoots`. Opt-in sets `PrivateTmp=no` for the actuator and adds only the selected directories to its existing journal write exceptions under `ProtectSystem=strict`. The Kubernetes executor refuses cleanup.

Create each dedicated directory as UID 0 with mode 0700 from the outset. Stop if a name is already occupied. Require root-owned ancestors with sticky protection wherever group or others can write. Keep the root's placement fixed, exclude independent cleaners, and reserve its contents for trusted producers of disposable files. Producers must hold an exclusive flock on the directory through every entry, content and metadata change and close files before unlocking. This contract protects the interval between the final identity check and unlinking the current name.

Both modes take the same nonblocking directory lock. Descriptor-relative lookup excludes symlinks and mount crossings, including same-device bind mounts. Only immediate regular files with UID 0, one link, no group/other write permission and mtime strictly older than the cutoff qualify. The minimum age is seven days. Each command can select at most 128 files and 64 MiB of logical data. An empty file consumes one file and a sparse file consumes its logical length. A partial failure reports only work completed so far.

Upgrade the actuator and relay before installing the example, check the tap's filesystem target and eliminate overlap with journal vacuum. A server preview shows what will be signed. An approved actuator dry run counts live candidates. Apply needs a new approval, rescans current files and deletes irreversibly. To disable, remove the server template and reload, then clear the host allowlist and restore the private-tmp sandbox. Previously deleted data requires an independent copy. [Operator procedure](examples/remediation-templates/README.md#enable-bounded-cleanup-for-disk-or-inode-pressure)

### Secret handling

- The enrollment bootstrap token is delivered via systemd `LoadCredential`,
  read at runtime — **never** written to the world-readable Nix store or the
  generated TOML config.
- Generated config (`pkgs.formats.toml`) is for non-secret settings only.
- State (the SQLite offline buffer) lives under a `0700` `StateDirectory`.

### Least privilege & network

- The Kubernetes controller and node-agent use a **read-only** ClusterRole
  (`get`, `list`, `watch`). The controller also reads Deployments, PVCs and
  HPAs for its health checks (#248). The opt-in TLS expiry check
  (`controller.healthChecks.tlsSecrets=true`, or
  `k8s/rbac/controller-tls-secrets-rbac.yaml`) adds `list` on Secrets, which
  RBAC cannot narrow to `kubernetes.io/tls`: the controller can then read every
  Secret **cluster-wide** (both grants are ClusterRoles, even with
  `RAVN_K8S_NAMESPACE` set). It requests only TLS Secrets, parses only
  `tls.crt` and never logs or sends Secret data. The optional executor may
  `get`, `list` and `delete` pods, `get` and `patch` deployments, `get` and
  `list` replicasets, and `get` and `patch` `deployments/scale` (#247). The Helm chart
  (`executor.enabled=true`) grants this **cluster-wide** through a ClusterRole,
  `kube-system` included; the raw manifests in `k8s/rbac/executor-rbac.yaml`
  grant it per namespace through Roles. The opt-in previous-log evidence
  (`controller.podLogs=true`, or `k8s/rbac/controller-pod-logs-rbac.yaml`)
  adds `get` on `pods/log` **cluster-wide**; it also lets the log scraper
  read logs, so it starts sending log-line events.
- **Node scheduling** is a separate, default-off grant. Upgrade the executor first,
  then enable the grant and load the cordon/uncordon examples. Raw installs use
  `kubectl apply -f k8s/rbac/optional/executor-node-cordon.yaml` for
  `ravn-system/ravn-k8s-executor` and
  `kubectl delete -f k8s/rbac/optional/executor-node-cordon.yaml` to revoke it.
  With the executor and ServiceAccount enabled, Helm's `executor.nodeCordon=true`
  binds `ravn-executor` in the release namespace. Set it to `false` on upgrade
  to revoke it. Both grants allow GET and PATCH on **all Nodes**. A compromised
  ServiceAccount could patch other writable Node fields even though the executor
  patches only `spec.unschedulable` with a resource-version check.
  Before approving either direction, confirm the target cluster and compare the
  preview's action and verify node with the maintenance request and
  `kubectl --context "$context" get node "$node" -o wide`. Uncordon requires
  separate approval under default policy. Confirm maintenance is complete with
  the owner first. Revoking the grant leaves previous cordons in place.
- **Node drain** has an independent default-off ClusterRole. Upgrade the
  executor before loading the dangerous template. Enable `executor.nodeDrain`
  for the Helm executor and chart-managed ServiceAccount, or apply
  `k8s/rbac/optional/executor-node-drain.yaml` for the raw executor. These
  bind the release namespace's `ravn-executor` and `ravn-system/ravn-k8s-executor`
  respectively. Set the Helm flag to false or delete the raw manifest to revoke.
  Node GET is a separate prerequisite. The grant exposes pod specs and allows
  cluster-wide eviction requests. RBAC cannot enforce the executor's node
  selector, deadline or human approval. Kubernetes admission enforces PDBs.
  One signed command covers up to 32 pods and 120 seconds, preserves 1–60
  seconds of native grace, and stops on 429. A retry requires fresh approval.
  Inspect acknowledged evictions, skipped workloads, refusals and any
  unconfirmed UID before maintenance. Skipped pods may retain local data.
  Separately approved uncordon restores scheduling only. Revocation cannot
  undo an admitted eviction or recover emptyDir data.
- Evidence (#251) leaves the host and the cluster with a fault's event: on a
  host, a failed unit's `systemctl show` properties (no command lines), its
  last 50 journal lines and the disk usage of `/var`; in a cluster, a faulting
  pod's status and events, its Deployment's rollout and, with the opt-in
  grant, its previous log. Each check is a fixed, typed, read-only check; none
  is chosen by the network or a model. Each output is redacted before it is
  cut to 4 KiB, best effort as below; `[detection.evidence] enable = false`
  turns host evidence off.
- With the NixOS modules the control plane and inference bind **loopback** by
  default. The `ravn-server` binary on its own defaults `RAVN_BIND` to
  `0.0.0.0:8080` and refuses to start on a non-loopback address unless an admin
  or viewer token or OIDC is configured (or `RAVN_INSECURE_NO_AUTH=1`). It
  serves plain HTTP: put a TLS reverse proxy in front.
- API roles (#245): a **viewer** reads; an **operator** also approves and
  rejects remediations; an **admin** also changes settings, the kill switch and
  freeze, and agents. OIDC users get a role from their groups:
  `RAVN_OIDC_ADMIN_GROUP`, `RAVN_OIDC_OPERATOR_GROUP` and
  `RAVN_OIDC_VIEWER_GROUP` (Helm `server.oidc.adminGroup`, `operatorGroup`,
  `viewerGroup`); a member of several groups gets the highest role. The static
  admin token is a break-glass admin and the viewer token a viewer; there is no
  operator token.
- Second approver (#245): with `RAVN_SECOND_APPROVER_TIER` set to `guarded` or
  `dangerous`, a proposal whose signed command is at or above that tier needs
  two different named users. The first approval answers 202
  (`awaiting_second_approver`) and records a `first_approval` row in
  `remediation_transitions`; the same identity again gets 409; a different one
  queues the command and records the `approved` row. Unset or empty is off (one
  approval); any other value stops the server at start. Only named OIDC users
  count: the static tokens and `insecure` (no auth) are shared, so they get 403
  on such a proposal, and so does `ravn-mcp` with a static token, since all its
  callers share it. A user's name is the token's `email`, else
  `preferred_username`, else `sub`: use an identity provider where users cannot
  change these, or one person could approve under two names. Policy
  auto-approval is not affected. No human requests or authors a
  proposal today; any future path that adds a requester or author must refuse
  that identity as an approver.
- Inference is off the detection hot path: a slow or compromised model degrades
  wording, never the alerting.
- Event text is redacted before it is sent to an inference endpoint, on the
  agent and on the control plane: `[REDACTED]` replaces private keys, URL
  credentials, `Authorization` headers, `key=value` secrets, password hashes
  and tokens of known formats. This is best-effort pattern matching, not a
  guarantee. The stored event, the portal and `ravn-mcp` show the original
  text ([#213](https://github.com/olafkfreund/ravn-agents/issues/213)).
- The control-plane API sends no CORS headers by default; the portal reaches it
  on its own origin through its proxy. `RAVN_CORS_ORIGINS` lists the exact
  origins that may call it from a browser. A wildcard is refused at startup and
  credentials are never allowed (#210).
- `ravn-mcp --listen` (Streamable HTTP, #257) binds loopback for a bare port,
  refuses a non-loopback address without `--allowed-hosts`, requires a listed
  bearer token on every request (compared in constant time; `read` or `mutate`
  scope, and `mutate` still needs `--allow-mutations`), answers 403 to an
  unlisted `Origin` or `Host`, and serves plain HTTP: put a TLS reverse proxy
  in front.
- `GET /api/audit/export` (#255) is admin only and returns the whole
  remediation and control history, agent-written `detail` text included. The
  hash chain has no key: someone who can write the database can rebuild it, so
  `ravn-server audit verify` proves a change only against a head kept off the
  host (`--expect`, see `docs/operations-backup.md`).

## Known gaps

- **`ravn-mcp` over HTTP (#257):** no throttle on failed authentication; the
  control plane attributes every HTTP caller's action to `ravn-mcp`'s own
  token, so the caller's name is only in `ravn-mcp`'s log; the binary does not
  check the tokens file's mode (keep it `chmod 600`).

- **Publisher identity limits (#178):** host agents publish over HTTP(S) with
  per-agent tokens (recommend a TLS proxy, as plain `http://` exposes tokens on
  the network); Kubernetes components use ServiceAccount tokens bound by
  `RAVN_INGEST_ALLOW` (a compromised ServiceAccount can still invent
  non-enrolled agent IDs for its allowed hosts, and report as any enrolled ID an
  admin listed for it with `id:<uuid>`, and all node-agent pods share
  one rate-limit bucket). NATS ingest refuses enrolled agent ids (#246)
  unless an admin lists them in `RAVN_NATS_TRUSTED_IDS`; holders of the NATS
  credential—or local processes on a control plane with the default loopback
  NATS—can still publish as any id that is not enrolled, with any host.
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
  bearer token; over NATS there is no per-agent credential, and an enrolled
  agent refuses NATS (#246; see #178 above). Not implemented; no issue yet.
- **Templates and the policy file are signed only when you opt in** (#244).
  With `RAVN_TEMPLATE_KEYS_DIR` set, the control plane verifies each template
  and the policy file against an offline key at load and refuses to start on an
  unsigned or changed file. Without it they are not checked, and file
  permissions are the only guard. Limits: an older file that was once signed
  still verifies (rotate the template key to retire it); a removed policy file
  is not detected; and a removed or renamed template is not detected, which can
  let another signed template, matched in directory order, handle its events.
- **One shared bootstrap token** enrols every agent, and issued certificates
  are never renewed or revoked. No issue yet.
- **Release artifacts** are built on a `v*` tag with no checksums, no SBOM and
  no signatures. No release has been tagged yet. No issue yet.
- Pending remediation proposals do not expire, and the fault is not re-checked
  at approval ([#208](https://github.com/olafkfreund/ravn-agents/issues/208)).
- Redaction before inference matches patterns. It misses a short flag
  (`mysql -pSecret`), a secret in a sentence, a session cookie, a signed-URL
  signature, JSON escaped inside a string, and a secret with no key name and
  no known format. A length limit can cut a secret before the prompt is built
  (an event title keeps 80 to 100 characters of a log line, a Kubernetes log
  line 512): a cut URL or quoted value is hidden, the first characters of a
  cut token are not. Harmless values after a key name that holds a word such
  as `password`, `secret` or `token` are hidden too
  (`PasswordAuthentication=no`, the old version in
  `libsecret: 0.20.5 -> 0.21.1`). The Backstage, Confluence and Notion
  credentials of the Settings page stay in `settings.json` (mode `0600`,
  masked by the API) for `scripts/knowledge-mcp.py`.
- The OIDC JWKS is loaded once at startup; a rotated key needs a restart
  ([#215](https://github.com/olafkfreund/ravn-agents/issues/215)).

## CI

`nix flake check` (build + clippy `--deny warnings` + tests + NixOS toplevels +
OCI image evals) and an end-to-end smoke test run on every push and pull request.
