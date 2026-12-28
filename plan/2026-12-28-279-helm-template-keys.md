---
status: approved
issue: 279
author: olafkfreund
spec: spec/2026-12-28-279-helm-template-keys.md
tiers:
  1: "heavy — the server mount supplies a trust anchor whose permissions and fail-closed startup need a runtime check"
coders:
  1: codex # Owner requested Codex implementation through agent-mcp.
reviewers:
  - agy (plan) # Owner requested review of the trust boundary and verification plan.
  - agy (diff) # Owner requested review of the implementation and evidence.
files:
  - intent/2026-12-28-279-helm-template-keys.md
  - spec/2026-12-28-279-helm-template-keys.md
  - plan/2026-12-28-279-helm-template-keys.md
  - deploy/helm/ravn/Chart.yaml
  - deploy/helm/ravn/values.yaml
  - deploy/helm/ravn/templates/server.yaml
  - scripts/test-helm-template-keys.sh
  - docs/kubernetes-install.md
  - docs-techdocs/kubernetes-install.md
dependencies: []
---

# Plan: mount trusted template-signing keys in the Helm server

Use one opt-in string, `server.templateKeysConfigMap`, to reference a dedicated, existing ConfigMap of base64 Ed25519 public keys. The server loads every key file at startup. Template publishers should have write access only to the templates object. Operators using a mixed Secret publish just its public keys in the separate trust object.

## Done when

| Outcome | Proven by | When |
|---|---|---|
| O1 Default releases omit the signing env, volume and mount | Chart-default and server-enabled default render assertions | pre-merge |
| O2 Only the server receives the named key directory, read-only and group-readable | Enabled render assertions check volume source, numeric mode, mount and env, with and without a templates ConfigMap | pre-merge |
| O3 Signed template loads and the identical unsigned template stops startup | Disposable k3d release, one loaded template and Ready, then nonzero server exit naming the missing signature | pre-merge |

## Steps

1. Write the render assertions below in `scripts/test-helm-template-keys.sh` first. Run `bash scripts/test-helm-template-keys.sh` against the unmodified chart and record the enabled render’s missing `template-keys` volume failure under `- 1 red:` in Evidence. In `deploy/helm/ravn/values.yaml`, add `server.templateKeysConfigMap: ""` next to `templatesConfigMap`. In `templates/server.yaml` inside that chart, guard the env, mount and volume with the new value alone. Set `RAVN_TEMPLATE_KEYS_DIR=/etc/ravn/template-keys` in container `server`, and mount volume `template-keys` there with `readOnly: true`. Set `configMap.name` to the supplied name and `configMap.defaultMode: 0440`. Keep the ConfigMap required, project all entries and retain the existing pod fsGroup. Bump `Chart.yaml` from 0.3.0 to 0.4.0 for the new value. In the in-cluster section of `docs/kubernetes-install.md`, show the two ConfigMap creation commands from the signed fixture below, the Helm values, and the image prerequisite. Explain offline signing, separate write access, adjacent policy signatures when a policy file is used, and the restart needed after a key change. Regenerate the TechDocs copy with `scripts/techdocs-sync.sh` → verify by `helm lint deploy/helm/ravn`, `bash scripts/test-helm-template-keys.sh`, and the signed/unsigned k3d check below.
   Deps: none.
   Traps: A whole-directory mount makes every entry visible. Keep private material out of both objects. The templates volume must continue to project all filenames including `.toml.sig`. Avoid a duplicate `RAVN_TEMPLATE_KEYS_DIR` in `server.extraEnv`.
   Skills: none.

## Tests

**Render regression (O1, O2).** Use `helm template ravn deploy/helm/ravn`. For server-on renders, pass `--set server.enabled=true --set server.auth.existingSecret=ravn-auth --set server.database.existingSecret=ravn-db`. Parse the rendered objects and inspect the named containers and volumes. A missing server Deployment must fail a server-on test.

| Render | Assertions |
|---|---|
| Chart defaults | No server Deployment. No workload has the signing env, key volume or mount. |
| Server on, `server.templatesConfigMap=ravn-templates`, keys at default | Templates still mount read-only at `/etc/ravn/templates` with the matching `RAVN_TEMPLATES_DIR`. No signing env, volume or mount. |
| Same, plus `server.templateKeysConfigMap=ravn-template-keys` | Exactly one `template-keys` volume references the named required ConfigMap with numeric mode 288 (0440) and no `configMap.items` field. The server Deployment has `spec.template.spec.securityContext.fsGroup` equal to the chart default of 65532. Only the server gets the mount and env, each exactly once at `/etc/ravn/template-keys`. The key mount is read-only and has no `subPath` field. The templates volume still projects the entire templates ConfigMap. |
| Keys set, templates value empty | Apply all key volume, mount, env and fsGroup assertions from the preceding row. No chart-provided templates volume, mount or env. |

**Server startup (O3).** Reuse the [#259 disposable k3d procedure, step 5](2026-12-25-259-helm-grafana.md) with its isolated kubeconfig, a chart-compatible server image built from this checkout, healthy Postgres and the DB/auth Secrets. Use the default NATS sidecar. Disable the controller and node agent for this test. The existing `scripts/e2e-k8s.sh` deploys a controller against Compose and is outside this check.

- In a scratch directory copy `templates/failed-unit-restart.toml` from the repository. Use the matching local CLI to run `ravn-server templates keygen offline.key > release.pub` and `ravn-server templates sign offline.key failed-unit-restart.toml`. Keep the private file on the test host.
- In the disposable cluster run `kubectl -n ravn-system create configmap ravn-template-keys --from-file=release.pub` and `kubectl -n ravn-system create configmap ravn-templates --from-file=failed-unit-restart.toml --from-file=failed-unit-restart.toml.sig`. Explicit filenames preserve the signed bytes. Install with the enabled render's values and the local image override. Check `kubectl -n ravn-system rollout status deployment/ravn-server --timeout=180s` succeeds and the server log reports one trusted key and one loaded remediation template.
- Create `ravn-templates-unsigned` using only `--from-file=failed-unit-restart.toml` from that directory. Upgrade the same release with `--reuse-values --set server.templatesConfigMap=ravn-templates-unsigned`. This changes the pod spec and forces a fresh startup. Within 180 seconds inspect the replacement pod's `server` container for a nonzero exit and `ready: false`; its startup log (use `kubectl logs --previous -c server` after a restart) must contain `no signature file /etc/ravn/templates/failed-unit-restart.toml.sig`. A readiness timeout or an unrelated startup error alone fails this check. Remove the disposable cluster and scratch files.

## Rollback

For a failed rollout, restore the last correctly signed templates ConfigMap and trusted public keys and recreate the server pod. Reverting to the old chart removes the key mount and disables verification on installs that relied on it.

## Deviations

O3 was closed by the manager on a disposable k3d cluster (see Evidence).

## Evidence

- 1 red: `bash scripts/test-helm-template-keys.sh` → exit 1 on the enabled render: expected one template-keys volume, found 0
- 1: `helm lint deploy/helm/ravn` → 1 chart linted, 0 failed
- 1: `scripts/techdocs-sync.sh && cmp docs/kubernetes-install.md docs-techdocs/kubernetes-install.md` → 23 generated files copied, installation pages identical
- 1: `nix build --no-link --print-out-paths --max-jobs 1 --cores 4 .#ravn-server .#ravn-server-image` → checkout CLI and server image built successfully.
- O1: `bash scripts/test-helm-template-keys.sh` → chart defaults omit the server. The templates-only server keeps its read-only templates mount. Both renders omit the key volume, mount and env.
- O2: `bash scripts/test-helm-template-keys.sh` → both key-enabled renders pass the required whole-ConfigMap projection, mode 0440, fsGroup 65532, server-only read-only mount and env assertions.
- O3: `ravn-server templates test signed "$event" --keys keys` → partial offline check matched failed-unit-restart. The client-side ConfigMap renders preserved the key, TOML and signature bytes.
- O3: `ravn-server templates test unsigned "$event" --keys keys` → partial offline check exited 1 with `no signature file unsigned/failed-unit-restart.toml.sig`. Kubernetes startup and readiness remain unverified.

- O3: manager, disposable k3d `ravn279-e2e`, image `nix build .#ravn-server-image` from this checkout, signed `failed-unit-restart.toml` + `.sig`, `server.templateKeysConfigMap=ravn-template-keys` → `rollout status deployment/ravn-server` succeeded; log `templates and the policy file must be signed keys=1` and `loaded remediation templates count=1`
- O3: same release, `helm upgrade --set server.templatesConfigMap=ravn-templates-unsigned` → server container CrashLoopBackOff, exit 1, `no signature file /etc/ravn/templates/failed-unit-restart.toml.sig`
- O3 cleanup: `k3d cluster delete ravn279-e2e`, image `ravn-server:e2e279` removed, scratch removed

## Review triage

- agy-plan r1: 2 findings
- agy-plan r1 F1 Assert whole-directory key projection and the default server pod fsGroup in both enabled renders => fixed (plan step 1)
- agy-plan r1 F2 Write and run the render test before editing the chart to capture the missing key volume failure => fixed (plan step 1)
- agy-diff r1: 1 finding
- agy-diff r1 F1 [blocker] O3 k3d signed/unsigned startup check not run => fixed (manager ran it on a disposable k3d cluster; see Evidence O3)
