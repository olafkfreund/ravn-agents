---
status: approved
issue: 319
author: olafkfreund
---

# Suggest a policy change after a fix repeatedly holds

## Problem

An operator can inspect one command's approval, verification and recurrence history. Deciding whether to let the same template run automatically on the same target still requires assembling that history by hand. A count of successful executions alone includes commands that never checked the postcondition and fixes whose fault returned during soak. [Issue #319](https://github.com/olafkfreund/ravn-agents/issues/319) · [Background in #261, G21](https://github.com/olafkfreund/ravn-agents/issues/261)

## Proposed outcome

- **O1.** A viewer can see a suggestion when a single template version in a specific scope has enough distinct human-approved, verified commands whose fixes held. The default is 10 in 30 days. Operators can configure both thresholds.
- **O2.** A failure, frozen result, rollback or recurrence in the window vetoes that scope. Suggestions respect current policy order, risk tiers and capability restrictions.
- **O3.** The read API and Remediations page show the exact policy TOML and where it belongs, the time window, and the command IDs behind the count. Each command can be traced to its remediation record.
- **O4.** Reading a suggestion leaves the queue, controls, policy and audit chains intact. A human reviews the evidence, edits and signs the policy offline, then uses the existing deployment or reload procedure.

## Affected users and systems

Portal viewers inspect the evidence. Policy owners decide whether to adopt a rule. The control plane reads existing PostgreSQL remediation, event and transition records. Agents continue to receive commands through their existing path.

## Constraints

Advice only. Use PostgreSQL as the sole source of historical evidence. Keep the signed-template and signed-policy workflow, first-match policy semantics, safe-only execution, freeze and blast-radius limits. Prove eligibility and vetoes against live PostgreSQL.

## Open questions

None for this draft. The proposed scope is a literal host and template, additionally pinned to the literal namespace for a Kubernetes workload. The optional MCP read tool is deferred.
