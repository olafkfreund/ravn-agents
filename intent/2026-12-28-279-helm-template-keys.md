---
status: approved
issue: 279
author: olafkfreund
---

# Intent: mount trusted template-signing keys in the Helm server

## Problem

The server can verify remediation templates against offline signing keys. The Helm chart can mount a templates ConfigMap and pass an environment variable, but it has no value that supplies the directory of public keys the verifier reads. An operator currently has to patch the Deployment to enable verification. [Issue #279](https://github.com/olafkfreund/ravn-agents/issues/279) follows the [server signing work](../plan/2026-12-25-244-signed-templates.md) and the [control-plane chart](../plan/2026-12-25-259-helm-grafana.md).

## Proposed outcome

- **O1.** An agent-only release and a server release using default signing settings both render without a template-key volume, mount or environment variable.
- **O2.** An operator can name an existing Kubernetes object to give only the server container a read-only directory of trusted public keys with restrictive file permissions and a matching `RAVN_TEMPLATE_KEYS_DIR`.
- **O3.** The server becomes Ready with a correctly signed template from the templates ConfigMap. With the same keys and template bytes, removing its detached signature causes startup to fail and identifies the unsigned file.

## Affected users and systems

Helm operators managing the in-cluster control plane, the people who publish templates, and the administrators who decide which signers to trust.

## Constraints

The private signing key stays offline. The trust anchor and the templates must be independently writable by their respective owners. Use the existing server verifier and retain compatibility with installations that have not opted in.

## Open questions

None.
