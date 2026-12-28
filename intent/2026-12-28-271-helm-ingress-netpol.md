---
status: approved
issue: 271
author: olafkfreund
---

# Intent: expose the portal over TLS and isolate Helm workloads

Follows the [whole-product Helm chart plan (#259)](../plan/2026-12-25-259-helm-grafana.md). Tracked in [issue #271](https://github.com/olafkfreund/ravn-agents/issues/271).

## Problem

The chart installs the portal and server as ClusterIP Services. An operator who wants browser access has to write an Ingress and know which paths the UI uses. The chart also leaves pod traffic to cluster defaults. In a cluster without other policies, an unrelated pod can connect to the server's HTTP port, including its unauthenticated metrics endpoint.

## Proposed outcome

- **O1.** Existing agent-only and whole-product releases render zero Ingress and NetworkPolicy objects until the operator enables each feature independently.
- **O2.** An operator can serve the portal, authenticated API, sign-in configuration, API schema and live event stream on the same HTTPS host using an existing TLS Secret and the chosen Ingress class.
- **O3.** On an enforcing cluster, release pods accept and initiate only the configured connections. The controller, node agent, optional executor, portal and server can perform their jobs, and unrelated pods cannot connect directly to the server.
- **O4.** Operators can identify the actual peers for their database, ingress controller, DNS, Kubernetes API, monitoring and optional integrations, and can configure each without granting general network access.
- **O5.** Maintainers can detect broken routes or overly broad policy with repeatable Helm render checks and positive and negative network probes on k3d. The install guide explains enforcement prerequisites and rollback.

## Affected users and systems

Helm and GitOps operators, browser users, cluster networking and monitoring teams. The release namespace contains the Ravn workloads. The Ingress controller, DNS, API server, Prometheus, Postgres and optional external endpoints can belong to other teams or run outside the cluster.

## Constraints

Both features default off. Preserve existing authentication, ClusterIP Services, portal upstream overrides and the loopback-only NATS sidecar. Scope policies to the release. Use standard Kubernetes resources and an operator-provisioned TLS Secret. The raw manifests and existing GitOps example values continue to work as shipped. CNIs or clusters that ignore NetworkPolicy are outside the isolation guarantee.

## Open questions

None for drafting. Each cluster supplies its own controller class, certificate, peer identities and endpoint ports.
