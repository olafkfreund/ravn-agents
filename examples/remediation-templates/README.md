# Remediation template library

Copy-paste starting points for common remediation scenarios. **These are
examples — they are NOT auto-loaded.** Copy the ones you want into your control
plane's templates directory (the dir passed to `TemplateRegistry::load_dir`,
e.g. `RAVN_TEMPLATES_DIR` / the `templates/` mount) and run
`systemctl reload ravn-server`. The server validates every template. A bad
condition path or an undeclared `{{placeholder}}` stops startup or, on
reload, leaves the previous templates and policy in force.

## How a template works

A template binds a **detected fault** to a sequence of **typed capabilities**:

```
match (source + field conditions)  ──▶  proposal
  parameters   (pull values from the event)
  preconditions (read-only checks that must ALL hold before acting)
  steps         (the mutating actions, in order)
  verify        (read-only check + expected value, within timeout_s)
  rollback      (none | nix_generation)
```

Everything the actuator runs is **Ed25519-signed, policy-gated, and audited**.
There is no arbitrary-shell capability by design.

## The capability set (the "approved list")

| Capability | Kind | Fields | Notes |
|---|---|---|---|
| `unit_state` | read | `unit` | systemd `is-active` state — use in preconditions/verify |
| `reset_failed` | mutate | `unit` | `systemctl reset-failed` |
| `restart_unit` | mutate | `unit` | `systemctl restart` |
| `nix_rollback` | mutate | — | roll the host to its previous NixOS generation |
| `pod_state` | read | `namespace`, `pod_prefix` | K8s pod phase/reason — preconditions/verify |
| `delete_pod` | mutate | `namespace`, `pod` | delete a controller-owned pod so it's recreated |
| `restart_deployment` | mutate | `namespace`, `deployment` | `kubectl rollout restart` equivalent |
| `deployment_state` | read | `namespace`, `deployment` | `Progressing` / `ProgressDeadlineExceeded` / `Available` (`kubectl rollout status`) |
| `rollout_undo` | mutate | `namespace`, `deployment` | undo to the previous revision only; tier at least `guarded` |
| `scale_deployment` | mutate | `namespace`, `deployment`, `replicas` (1–20) | scale up only; tier at least `guarded` |
| `cordon_node` | mutate | `node` | prevent new scheduling on the named node, minimum tier `guarded` |
| `drain_node` | mutate | `node`, `allow_empty_dir` | require a cordoned node and human approval at tier `dangerous`, evict through Kubernetes admission |
| `uncordon_node` | mutate | `node` | restore scheduling on the named node, minimum tier `guarded` |
| `node_unschedulable` | read | `node` | return the scheduling flag as `"true"` or `"false"` |
| `reload_unit` | mutate | `unit` | `systemctl reload`; tier at least `guarded` |
| `cleanup_tmp` | mutate | `root`, `min_age_secs`, `max_files`, `max_bytes`, `dry_run` | host-only, standalone, human approval in both modes |
| `vacuum_journal` | mutate | `max_size_mb` (≥ 256) | `journalctl --vacuum-size`; tier `dangerous` |

A template whose `risk_tier` is below the floor of one of its steps fails to
load (#247). `replicas` and `max_size_mb` are literal numbers, never
`{{placeholders}}`.

## Match sources and conditions

| `source` | useful `payload.*` paths |
|---|---|
| `failed_unit` | `payload.unit`, `payload.result` |
| `journald` | `payload.unit`, `payload.message`, `severity` |
| `config_drift` | `payload.path`, `payload.new_hash` |
| `auth` | `payload.action`, `payload.user`, `payload.remote_addr` |
| `kube_workload` | `payload.reason`, `payload.namespace`, `payload.name`, `payload.object_kind` |
| `kube_node` | `payload.condition`, `payload.node` |
| `host_check` | `payload.check`, `payload.target`, `payload.detail`, `payload.recovered`, `payload.value` |
| `alert` | `payload.labels.<name>`, for example `payload.labels.alertname` |

All conditions must match. Quote dotted paths so TOML treats each as one key.

```toml
[match]
source = "host_check"

[match.conditions]
"payload.check" = "disk"
"payload.target" = { one_of = ["/var", "/var/log"] }
"payload.detail" = { glob = "*used*" }
"payload.recovered" = "false"
"payload.value" = { gte = 90, lte = 100 }
```

A plain string matches exactly. `one_of` takes 1–64 exact strings. A `glob`
takes 1–128 bytes and matches the whole field. `*` matches any run of bytes,
including the empty string, and `?` matches one byte. Use `*text*` for a
contains match. Alert labels support all three text forms. An alert needs
`ravn_remediate="true"` and a mapped agent before it can start a remediation.
Use policy rules for host labels.

Only `payload.value` accepts numeric bounds. Use `gte` for a minimum,
`lte` for a maximum, or both for an inclusive range. Bounds must be finite.
A missing field or NaN measurement fails the condition. Parameters take
string fields, including `payload.recovered` as `"true"` or `"false"`.

## Risk tiers control automation

- `safe` — idempotent, no data loss. **Eligible for auto** where policy allows.
- `guarded` — requires human approval, including for bounded file deletion. Use to **force manual approval**
  per-service even where Safe-tier is auto-approved.
- `dangerous` — wide blast radius. **Never auto-executes** — always manual.

## What you CANNOT express today (be honest with your teams)

- **Auth remediation** — there's no "block IP" / "lock user" capability, so auth
  events are detect-only.
- **Scaling down** — Deployment scaling can only increase the replica count.
- **Arbitrary scripts/commands** — by design. Adding a new action means adding a
  *typed* capability (Rust change), so it stays signed and auditable.

## Test a template before you ship it

Run an event through a directory of templates, offline (no database, NATS,
signing key or network):

```sh
ravn-server templates test templates templates/fixtures/failed-unit-nginx.event.json
```

It prints, as JSON, the matching template, the resolved `params`, the
`policy` decision (`approve` unless you pass `--policy <file>`, and `auto`
only with `--auto`, as `RAVN_REMEDIATION_AUTO` would allow) and the exact
`preconditions`, `steps`, `verify` and `rollback` approval would sign:

```json
{
  "params": { "unit": "nginx.service" },
  "policy": "approve",
  "steps": [
    { "capability": "reset_failed", "unit": "nginx.service" },
    { "capability": "restart_unit", "unit": "nginx.service" }
  ],
  "template": { "id": "failed-unit-restart", "risk_tier": "safe", "version": 1, ... },
  ...
}
```

It exits 1 when the server would make no proposal: no template matches
(`{"template": null}`), a parameter does not resolve, or the policy says
`forbid`. A missing directory or policy file is an error. Freeze, the stored
kill switch and the blast-radius limits (#229: breaker, fleet and group caps)
are not simulated, and rules scoped by host labels (#230) see no labels. Sample events for
the shipped templates are in `templates/fixtures/`.

## Enable bounded cleanup for disk or inode pressure

1. Upgrade the actuator and the host relay first. Verify with `findmnt -T /var/tmp` that the example targets the filesystem under pressure. The disk tap reports the first configured path for each device. Put `/var/tmp` first for its device, or adjust the exact target match after checking the reported event and cleanup filesystem.
2. Reserve a new directory for disposable files. As root, run `mkdir -m 0700 -- /var/tmp/ravn-cleanup` and stop if the name already exists. Provision the directory outside the actuator. Its ancestors must belong to root and any group- or other-writable ancestor must have the sticky bit. Keep the root and its mounts fixed during use. Exclude the directory from independent tmp cleaners.
3. Give write access only to trusted root producers. Every producer must take an exclusive `flock` on the directory itself before changing entries, contents or metadata, finish and close the files, then release the lock. The actuator takes the same lock without waiting. A busy root fails the command. Live cleanup permanently unlinks files. Restore from an independent copy if recovery is needed.
4. Set `services.ravn.agent.remediation.cleanupRoots = [ "/var/tmp/ravn-cleanup" ];` and apply the NixOS configuration. The only other compiled choice is `/tmp/ravn-cleanup`. On a distribution install use the documented unit drop-in, reload systemd and restart the actuator. Its root-managed `RAVN_CLEANUP_ROOTS` is a colon-separated list of exact paths. Opt-in gives the actuator host tmp visibility and adds only selected roots to its journal write paths under `ProtectSystem=strict`.
5. Install `host-tmp-cleanup.toml` in the server registry. Exclude overlapping disk events from the journal vacuum matcher or remove that template first. The registry picks the first matching filename in sorted order. Sign templates where required and reload the server.
6. The server CLI previews the steps that approval will sign. Approve the example with `dry_run = true` to inspect the live directory. It counts immediate root-owned, single-link regular files without group/other write permission, skipping links, subdirectories and mount points. Files must be strictly older than `min_age_secs` (at least 604800). Both modes stop at `max_files` (1–128), skip files larger than the remaining `max_bytes` (1–67108864), and charge sparse files their logical length. Empty files consume one file. The result reports mode, files and logical bytes, including completed work on failure.
7. To apply, change the literal to `dry_run = false`, bump the template version, re-sign if required and reload. Review and approve a **new** proposal. It rescans current contents and may find a different eligible set. The disk tap reports recovery independently.

To disable cleanup, remove the template and reload the server, then clear `cleanupRoots` and apply the configuration. For a distribution install, remove the drop-in, reload systemd and restart the actuator. The default uses private tmp and an empty allowlist.

## Sign templates and the policy

With `RAVN_TEMPLATE_KEYS_DIR` set on the control plane (#244), every template
and the policy file need a `<file>.sig` from a trusted offline key, or the start
fails. Make the key and sign on an offline host; the key is never the command
key:

```bash
# On an offline host: make the key; the public key goes to stdout.
ravn-server templates keygen offline.key > keys/offline.pub
# Sign every template, and the policy file with its own command.
ravn-server templates sign offline.key templates/*.toml
ravn-server templates sign-policy offline.key policy.toml
```

Put `keys/offline.pub` in the directory `RAVN_TEMPLATE_KEYS_DIR` names; the
server's user must not be able to write to it. Check the signatures before you
ship with
`ravn-server templates test <dir> <event.json> --policy policy.toml --keys keys`.
Without `--keys` the dry-run does not check signatures and says so on stderr.
Restart each server after changing the trusted key directory. For rotation, add
the new public key and restart, re-sign and reload the files, then remove the
old public key and restart.

## Files here

| File | Source | Tier | Action |
|---|---|---|---|
| `nginx-restart.toml` | failed_unit (nginx) | safe | reset-failed + restart, verify active |
| `postgresql-restart.toml` | failed_unit (postgres) | guarded | restart, long verify, **manual** |
| `app-restart-dependency-gated.toml` | failed_unit (my-app) | guarded | restart only if a dependency is healthy, **manual** |
| `k8s-oomkilled-pod-restart.toml` | kube_workload (OOMKilled) | safe | delete pod, verify Running |
| `critical-config-drift-rollback.toml` | config_drift | dangerous | nix_rollback, **manual** |
| `alert-deployment-scale-up.toml` | alert (DeploymentSaturated) | guarded | scale up to 4, verify Available, **manual** |
| `host-tmp-cleanup.toml` | host_check (active disk/inodes on /var/tmp) | guarded | count eligible disposable files in a signed dry run |
| `alert-unit-reload.toml` | alert (UnitConfigChanged) | guarded | reload the named unit, verify active, **manual** |
| `alert-node-cordon.toml` | alert (NodeCordonRequested) | guarded | cordon the named node and verify the flag is true |
| `alert-node-drain.toml` | alert (NodeDrainRequested) | dangerous | evict eligible pods under their disruption budgets, preserve emptyDir pods |
| `alert-node-uncordon.toml` | alert (NodeUncordonRequested) | guarded | restore scheduling and verify the flag is false |

For node scheduling, enable the optional executor grant and map the alert's
`host` label to the cluster executor. Set `ravn_remediate="true"` and put the
exact node name in the `node` label. Check both the action and verify target
against the maintenance request before approval. Undo uses a separately
approved uncordon once the maintenance owner confirms scheduling can resume.
A failed verify leaves scheduling as observed. Both actions accept repeats.
[Executor installation and permissions](../../docs/kubernetes-install.md#enable-cordon-and-uncordon)

For drain, upgrade the executor first and enable its independent eviction grant
and node GET. Preview the same node in the cordon precondition and the sole
step. The literal `allow_empty_dir=false` keeps pods with local scratch data.
A 429 stops the command. Inspect the result and approve a fresh proposal once
the disruption budget or throttling recovers. Skipped workloads can remain
even on success. Separately approving uncordon restores scheduling only.
[Drain setup, exclusions, limits and result fields](../../docs/kubernetes-install.md#enable-node-drain)

Each is a pattern — change the unit/namespace/path and tier to fit your services.
