---
status: approved
issue: 269
author: olafkfreund
---

# Intent: publish verifiable Ravn images

## Problem

The chart delivered by #259 points at GHCR, but installing its defaults still requires someone to build and publish the images. #243 gave static-binary consumers a way to verify a release. Container consumers need a pullable image, a record of its contents and build, and an immutable reference they can verify. [Issue #269](https://github.com/olafkfreund/ravn-agents/issues/269)

## Proposed outcome

- **O1.** A pull request builds the server, portal, host agent and Kubernetes agent images and generates an inspectable SPDX SBOM and unsigned build provenance for each. It pushes nothing and signs nothing.
- **O2.** All external actions on the image release path have full commit SHA pins. Only the tag-push image publisher can write packages or request an image signing identity.
- **O3.** The chart renders GHCR images for the server, portal, controller, node-agent and optional executor at its appVersion by default. Operators can still supply their own repositories and tags.
- **O4.** After the owner pushes the first release tag, an operator can pull all four images by digest from the release notes and verify each image signature, SBOM and provenance against the tagged workflow's GitHub OIDC identity.

## Affected users and systems

Helm operators use the shared Kubernetes image. Host operators use the separate ravnd image. The release owner and CI maintainers share responsibility for the tag, GHCR packages and GitHub Release.

## Constraints

Only a push of a Git tag matching `v*` can publish images. The owner decides when to cut the first tag after merge. The PR exercises the actual build with read-only repository access. Signing uses ephemeral GitHub OIDC credentials. Existing static release assets and their verification instructions must keep working.

## Open questions

None for drafting. The first release date belongs to the owner.
