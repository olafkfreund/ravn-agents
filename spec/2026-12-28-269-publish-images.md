---
status: approved
issue: 269
intent: intent/2026-12-28-269-publish-images.md
---

# Spec: GHCR images for the host agent and Kubernetes installation

## Design

| GHCR package under `ghcr.io/olafkfreund/` | Build at the checked-out revision | Consumer |
|---|---|---|
| `ravn-server` | `nix build .#ravn-server-image` | Control plane |
| `ravn-portal` | `docker build -f docker/portal.Dockerfile .` from the repo root | nginx and the built portal |
| `ravn-agent` | `nix build .#ravn-agent-image` | Host agent running ravnd |
| `ravn-k8s` | `nix build .#ravn-k8s-image` | Controller, node-agent and optional executor |

The first release targets native Linux/amd64. The flake also exports `ravn-mcp-image` for a separate product. NATS uses its upstream image. Neither is in the release set. Pin both existing portal base images (Node builder and nginx runtime) by upstream multi-platform manifest digest while keeping their tag labels. The Nix builds use the checked-in flake.lock.

**Events and permissions.** Add `.github/workflows/release-images.yml` with `pull_request` and `workflow_call`. On push of `v*`, the existing `release-static.yml` calls the same-revision image workflow using its local path. The tag-only caller job delegates `contents: read`, `packages: write` and `id-token: write`. Inside the image workflow, default to `contents: read` and grant the two writes only to its publish job. Guard both caller and publisher on a push, a tag ref under `refs/tags/v`, and a live tag (exclude deletions). The image workflow has no dispatch, branch push or privileged PR trigger. Pin each external action in both workflows to its verified 40-hex commit with a version comment. The local workflow reference loads from the caller's commit. [GitHub reusable workflows](https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows)

**Build once per run.** In the read-only job, build the three flake outputs together to share compilation. Export them and the local Docker build to single-manifest OCI layouts (for example, with skopeo); finish conversion before calculating the SHA-256 of each manifest. Record the repository and digest for each layout. Use Syft with #243's pinned version to scan each final layout into SPDX JSON. Generate an unsigned in-toto statement per image with SLSA v1 predicate, digest subject, build definition, build inputs (source commit and flake lock or portal recipe/base digests), builder identity and GitHub run URL. Validate the subject against the manifest and the source revision against the checkout. Keep the SBOM and statement as CI artifacts on PRs. On tags also transfer the four layouts from this run to the publisher. [SLSA provenance](https://slsa.dev/spec/v1.0/provenance)

**Publish and verify.** Strip the leading `v` for the package tag so `v0.2.0` can serve chart appVersion `0.2.0`. Validate the resulting OCI tag before the first write. Also tag the same manifest with `sha-<full git commit>`. Use the job token for GHCR, copy with digest preservation, and compare the remote manifest digest to the recorded subject. For each exact `repository@sha256:…`, use keyless `cosign sign` and `cosign attest` for the SPDX JSON and the SLSA predicate from the build statement. Cosign supplies the signed statement envelope. Verify all three with issuer `https://token.actions.githubusercontent.com` and exact certificate identity `https://github.com/olafkfreund/ravn-agents/.github/workflows/release-images.yml@refs/tags/<tag>`. Check predicate types, subjects and provenance source commit. This puts the evidence beside each GHCR image using package writes alone. [Sigstore attestation verification](https://docs.sigstore.dev/cosign/verifying/attestation/)

**Release notes.** Return the four verified digest references as a reusable-workflow output. The existing static release job remains the sole release-body writer. On a tag, require successful static builds, static SBOM and image publication, then include a Container images section in its existing body. Keep the #243 branch rehearsal operational when the image job is skipped. Require a tag *push* for the actual GitHub Release step, including on reruns, so dispatch against an existing tag cannot replace the release notes.

**Chart.** The three Ravn repositories already match GHCR. Server and portal already render empty tags as `.Chart.AppVersion`. Clear the hard-coded shared `image.tag` and use the existing `ravn.image` helper for all three Kubernetes workloads. Resolve an executor override first, shared values second, then appVersion for an empty tag. Preserve pull policies, the NATS version and mirror overrides. Bump the chart patch version. Update the deployment guide's local-build workaround and default tag description.

## Alternatives rejected

A dispatch rehearsal with signing, as used for the static binaries in #243, would issue credentials during image testing. Two independent workflows editing the same release body could discard either the static notes or the digest list. Scanning Cargo.lock alone would miss the portal runtime and the final image layers.

## Risks

- GHCR updates span four packages. On retry, reuse the same build artifacts, accept an existing matching digest and fail on a conflicting version or commit tag. Complete missing signatures and attestations before exposing the release notes.
- New GHCR packages may require the owner to enable public reads. Anonymous pulls on the first tag are the acceptance check.
- A chart release needs a corresponding image version. The owner should tag the chart's appVersion with a leading `v` for the first release. Only linux/amd64 is covered.

## Verification

- O1: inspect a successful PR build. Require four distinct manifest subjects, four nonempty SPDX inventories and four matching provenance statements at the checked-out commit. The publish job must be skipped.
- O2: run actionlint on both release workflows. Inspect all external action refs, effective job permissions and event conditions, including the manual static rehearsal.
- O3: render the default and full chart profiles, repeat with a different appVersion in a temporary chart copy, then check explicit component and shared overrides.
- O4: after the owner's first tag, confirm four digest references in the release body alongside #243's assets. Pull anonymously by digest and verify each signature and both predicate types at the tag identity. Repeat with another tag identity and require rejection.
