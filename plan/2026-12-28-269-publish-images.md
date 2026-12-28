---
status: approved
issue: 269
spec: spec/2026-12-28-269-publish-images.md
tiers:
  1: "heavy — build provenance and the boundary between PR inputs and release artifacts"
  2: "heavy — GHCR publishing, OIDC signing and release permissions"
  3: "standard — chart defaulting across three workloads with render regression checks"
coders:
  1: codex  # Independent read-only build path with its own PR check.
  2: codex  # Heavy release integration with independent verification of the privilege boundary.
  3: codex  # Independent chart change with its own render checks.
reviewers:
  - agy (plan)  # Review the tag boundary, signing identity and release ordering.
  - agy (diff)  # Check the implemented permissions and evidence against the plan.
files:
  - intent/2026-12-28-269-publish-images.md
  - spec/2026-12-28-269-publish-images.md
  - plan/2026-12-28-269-publish-images.md
  - .github/workflows/release-images.yml
  - .github/workflows/release-static.yml
  - docker/portal.Dockerfile
  - deploy/helm/ravn/Chart.yaml
  - deploy/helm/ravn/values.yaml
  - deploy/helm/ravn/templates/_helpers.tpl
  - deploy/helm/ravn/templates/controller.yaml
  - deploy/helm/ravn/templates/node-agent.yaml
  - deploy/helm/ravn/templates/executor.yaml
  - scripts/helm-ci.sh
  - deploy/README.md
dependencies:
  - .github/workflows/release-images.yml  # External actions pinned by full commit SHA.
  - .github/workflows/release-static.yml  # Release action pins and same-commit local workflow call.
  - docker/portal.Dockerfile  # Existing Node and nginx base images pinned by manifest digest.
---

# Plan: publish four signed GHCR images for #269

Use the existing Linux/amd64 image builds and #243's tag release as the delivery path. #259 already selected the GHCR repositories for the chart. The owner controls the first publishing event after merge.

## Done when

| Outcome | Proven by | When |
|---|---|---|
| O1 PR builds all four images, generates unsigned SBOMs and provenance, signs nothing and pushes nothing | Successful read-only PR dry-run with four complete metadata pairs and skipped image publisher | pre-merge |
| O2 Release actions and image credentials are scoped to the intended inputs and jobs | actionlint, full-SHA check, event and permission inspection of both workflows | pre-merge |
| O3 Ravn chart images default to GHCR at appVersion and support overrides | Chart CI renders default, full, changed appVersion and override cases | pre-merge |
| O4 All four images are pullable and verifiable by digest from the owner's first release notes | First tag run, anonymous pulls, signatures, SPDX and SLSA verification for each image | post-merge |

## Steps

1. `.github/workflows/release-images.yml` (new) and `docker/portal.Dockerfile:3` onwards. Implement the read-only build shared by `pull_request` and `workflow_call` → verify by `actionlint .github/workflows/release-images.yml` and the PR dry-run checks below.
   - Deps: none
   - Traps: Nix emits Docker archives with local `latest` tags. A Docker image ID, archive checksum or OCI layout's index-file hash can differ from the manifest digest GHCR serves. BuildKit may add extra manifests by default. Select one linux/amd64 image manifest per output before generating the evidence.
   - Skills: none
   - Before editing, run `test "$(rg -c '^FROM +[^ ]+@sha256:[0-9a-f]{64}( |$)' docker/portal.Dockerfile)" = 2`. Record the failing result under `1 red` in Evidence. Repeat after pinning both bases and require success.
   - Build `.#ravn-server-image`, `.#ravn-agent-image` and `.#ravn-k8s-image` together using flake.lock. Build `ravn-portal` with `docker build -f docker/portal.Dockerfile .` after pinning both existing FROM lines by verified upstream index digest. Limit the package list to these four.
   - Use a GitHub-hosted amd64 runner, `contents: read` and checkout with `persist-credentials: false`. Reuse the checkout, Syft and artifact action SHAs from #243. Resolve any additional external actions, including the Nix installer, to a reviewed upstream 40-hex commit and annotate the version. Keep the scanner and all build commands in this job.
   - Convert each build to a local OCI layout with skopeo. Hash the raw selected manifest. Generate an SPDX JSON inventory of this layout using Syft v1.57.2 and an unsigned in-toto SLSA v1 statement with the fully qualified image name and this SHA-256 subject. Record the checked-out commit, build inputs (flake lock or portal recipe/base digests), build type, builder and run URL. Assert these fields, the subject and a nonempty SPDX package list for all four distinct images. Retain the metadata for PR inspection. Include the exact layouts as same-run artifacts on tag builds only. Name the artifacts `ravn-image-metadata` and `ravn-image-layouts`. The called workflow shares the static release's artifact namespace, so keep both outside its download pattern `{ravn-*-static,ravn-sbom}` and its output prefix `ravn-release-`.

2. `.github/workflows/release-images.yml` (publish job and outputs) and `.github/workflows/release-static.yml:8` onwards (tag trigger, job dependencies and release body). Publish the checked images, sign their digests and add the verified references to the existing release → verify by `actionlint .github/workflows/release-{images,static}.yml`, the permissions and pin audit, and the skipped publish job on the PR. Live cryptographic verification belongs to O4.
   - Deps: 1
   - Traps: the static workflow currently filters numeric tags and also accepts manual dispatch. A manual run can target a tag. A skipped dependency ordinarily skips its dependent. Two release writers can overwrite the body on retry.
   - Skills: none
   - Before editing the caller, run `rg -F 'uses: ./.github/workflows/release-images.yml' .github/workflows/release-static.yml`. Record the failing result under `2 red` in Evidence. Repeat after wiring the call and require success.
   - Change the static push filter to `v*`. Call `./.github/workflows/release-images.yml` only for a non-deletion push of `refs/tags/v*`. Give that caller job only the permissions it must delegate. In the called workflow repeat the event/ref guard on `publish`, require a successful build and declare only `contents: read`, `packages: write` and `id-token: write`. Only this image job receives write credentials. The local call resolves at the tag commit. Keep #243's existing static signing permissions scoped to its own publish job.
   - Consume only the four named inputs from this tag run, validate image names and manifest hashes, and sign no files supplied by a PR. Use the ephemeral GitHub token for GHCR and the pinned #243 cosign installer/release. Read the tag name via an environment variable, strip one leading `v` and validate the result before publication. Copy each checked manifest with digest preservation to `ghcr.io/olafkfreund/<image>:<version>` and `:sha-<full git commit>`. Validate existing tags before writing. On retries accept matching digests, refuse conflicts, and verify the remote digest of both tags.
   - Keylessly sign `repository@sha256:…` with cosign and attach signed SPDX JSON and SLSA v1 predicates with `cosign attest`. Extract the provenance predicate from the validated build statement. Verify the image signature and both attestations with the exact tag identity and GitHub issuer under Post-merge. Require the verified subjects and source revision to match. Export a release-body fragment with the four fully qualified digest references only after all checks pass.
   - Make the existing static publish job depend on the image call as well as its present jobs. Explicitly require successful static prerequisites and either a successful image call on tag push or a skipped call on static dispatch. Gate GitHub Release creation on a live tag push. Include the verified digest references under Container images in the existing body, retaining static assets, notes and branch rehearsal. Under Verify, link to the container verification commands in the tagged revision of `deploy/README.md#verify-container-images` alongside the static verification instructions. One job owns release creation and edits.

3. `deploy/helm/ravn/values.yaml:38`, `templates/_helpers.tpl:155`, and the image fields in `controller.yaml:51`, `node-agent.yaml:52` and `executor.yaml:70` under the chart. Align shared image defaulting and update `Chart.yaml`, `scripts/helm-ci.sh` and `deploy/README.md` → verify by `./scripts/helm-ci.sh` including the image render checks below.
   - Deps: none
   - Traps: the shared tag coincidentally equals appVersion today. Server and portal already default correctly. The opt-in executor has a separate image override, and `ravn-agent` is a host image outside the chart.
   - Skills: none
   - Keep the existing GHCR repositories, clear the fixed shared tag and render via the existing `ravn.image` helper. Shared workloads use `image.tag` or appVersion. Executor precedence is component repository/tag, then shared values, then appVersion for an empty tag. Preserve server and portal overrides, pull policies and the upstream NATS version.
   - Bump chart version from 0.4.0 to 0.4.1. Keep appVersion 0.2.0. Update the guide to show when published images become available, version tags, digest references, linux/amd64 support and how to retain mirror overrides. Show a digest-pinned Helm override with the image repository in `repository` and `<version>@sha256:<64 hex>` in `tag`, which renders as `<repository>:<version>@sha256:<64 hex>`.
   - Add a “Verify container images” section to the guide. Provide copyable commands that set `image` to a release digest reference, `tag` to its Git tag (including `v`), and a Bash array `trust=(--certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-identity "https://github.com/olafkfreund/ravn-agents/.github/workflows/release-images.yml@refs/tags/${tag}")`. Show all three checks:
     ```bash
     cosign verify "${trust[@]}" "$image"
     cosign verify-attestation "${trust[@]}" --type spdxjson "$image"
     cosign verify-attestation "${trust[@]}" --type https://slsa.dev/provenance/v1 "$image"
     ```
   - Extend the Helm CI script's existing renders. Check both default workloads and all five Ravn containers in the full profile. Render a temporary chart copy with a distinct appVersion and require the new tag for each. Check explicit shared, executor, server and portal repository/tag overrides, including an executor repository override with tag inherited from the shared image. Render the documented digest-pinned tag and assert the complete image reference.

## Post-merge

1. The implementation PR references #269. Leave O4 open until the owner chooses and pushes the first `v*` tag on the merged revision. To exercise chart defaults, use `v<appVersion>`.
2. Read the four digest references from the GitHub Release. Check one section with four unique packages, each pinned to `@sha256:<64 hex>`, alongside the static assets and notes. Confirm each GHCR version tag and commit tag resolves to its listed digest. Check public package visibility and pull each reference with a clean, unauthenticated client.
3. For every reference, use `cosign verify` and `cosign verify-attestation` for SPDX JSON and `https://slsa.dev/provenance/v1`. Supply `--certificate-oidc-issuer https://token.actions.githubusercontent.com` and `--certificate-identity https://github.com/olafkfreund/ravn-agents/.github/workflows/release-images.yml@refs/tags/<tag>` with the actual tag. Check subjects against the release digests, SBOM packages and the provenance source commit against the tagged build. A different tag identity must fail verification. Record the release URL and results for O4.

## Tests

- Run actionlint on both release workflow files. Check that each external `uses:` ref ends in a full 40-hex commit before its optional comment. Check the local workflow call resolves from the caller revision.
- Inspect event and permission declarations, including job overrides. Exercise the implementation PR with GitHub's actual `pull_request` event. Inspect the build job permissions and artifact contents. Require four distinct, validated SBOM/statement pairs, a skipped publisher and zero registry uploads, signatures, signed attestations or GitHub Releases.
- Run the chart CI script with its Helm, kubeconform and promtool dependencies. Check appVersion drift and the override cases from step 3.

## Rollback

Before the first tag, revert the workflow and chart implementation. For a partial tag run, finish from the original artifacts only if the recorded digests match. A published digest or signature may already be in use. Correct a bad release with a new owner-issued version and point consumers to its verified digests.

## Deviations

None recorded.
- Merging main brought chart 0.5.0 (#272), so this change bumps the chart to 0.5.1 instead of 0.4.1. Main's Monitoring section in `deploy/README.md` is kept; its stale "No workflow publishes the images yet" paragraph is removed, because this change publishes them.

## Evidence

- 1 red: `test "$(rg -c '^FROM +[^ ]+@sha256:[0-9a-f]{64}( |$)' docker/portal.Dockerfile)" = 2` → exit 1, no pinned FROM lines (no stdout).
- 1: `test "$(rg -c '^FROM +[^ ]+@sha256:[0-9a-f]{64}( |$)' docker/portal.Dockerfile)" = 2` → exit 0, both upstream index digests also matched their raw SHA-256 and contained linux/amd64.
- 1: `actionlint .github/workflows/release-images.yml` → passed.
- 2 red: `rg -F 'uses: ./.github/workflows/release-images.yml' .github/workflows/release-static.yml` → exit 1, no matching caller (no stdout).
- 2: `rg -F 'uses: ./.github/workflows/release-images.yml' .github/workflows/release-static.yml` → found the same-revision call.
- 2: `actionlint .github/workflows/release-{images,static}.yml` → passed with shellcheck enabled.
- 2: Local fixtures exercised the workflow inventory and publisher preflight. Four fixture SBOM/statement pairs passed. Eight missing tags were queued, matching tags were skipped, and conflicts, denied reads, invalid tags, wrong revisions and swapped SBOMs failed before publication.
- 3: `./scripts/helm-ci.sh` → Helm lint and render passed for both profiles. Kubeconform validated all 9 default and 25 full resources. Promtool validated 12 alert rules.
- 3: `scripts/techdocs-sync.sh` → synced 23 generated files with no tracked TechDocs drift.
- O1: `.github/workflows/release-images.yml` retains the four unsigned pairs and gates layout transfer and publishing on a live tag push. GitHub runner evidence is pending the PR dry-run job.
- O2: `actionlint .github/workflows/release-{images,static}.yml` → passed. A separate YAML assertion checked event guards, effective permissions and the local call. All external uses carry a full SHA checked against its upstream tag or the stable branch.
- O3: `./scripts/helm-ci.sh` → passed both default workloads and all five full-profile Ravn containers, changed appVersion, shared/component overrides, executor tag inheritance and the documented digest pin.
- O4: Pending the owner's first post-merge tag, anonymous pulls and live signature and attestation verification.

## Review triage

- agy-plan r1: 5 findings
- agy-plan r1 F1 [blocker] Missing pre-fix checks for both heavy steps => fixed (plan step 1)
- agy-plan r1 F2 Missing operator commands for image and attestation verification => fixed (plan step 3)
- agy-plan r1 F3 Digest-pinned Helm tag syntax unspecified => fixed (plan step 3)
- agy-plan r1 F4 Image artifacts share the static release namespace => fixed (plan step 1)
- agy-plan r1 F5 Shared image tag reference points to the start of the mapping instead of line 38 => fixed (plan step 3)
- agy-diff r1: 1 finding
- agy-diff r1 F1 [blocker] PR dry-run job not yet run => fixed (the PR's dry-run job is the proof; merged only when green)
