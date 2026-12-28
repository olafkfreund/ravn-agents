---
status: approved
issue: 311
author: olafkfreund
tiers:
  1: "light — one function in one script, checked by the script itself and the PR's helm-ci job"
reviewers:
  - agy (diff) # agent-team mode: one diff review
files:
  - plan/2026-12-28-311-kubeconform-retry.md
  - scripts/helm-ci.sh
dependencies: []
---

# Plan: retry kubeconform schema downloads in helm-ci (#311)

## Why

`scripts/helm-ci.sh` downloads its pinned schemas from raw.githubusercontent.com on every run. A transient download failure fails the job although the manifests are valid (PR #309).

## Proposed outcome

- **O1.** A schema download failure is retried up to 3 times; a real validation error still fails on the first run.

## Design

Run kubeconform with `-cache` in the script's temporary directory, so schemas that downloaded once are reused. Retry the whole call, at most 3 attempts with a 5 s pause, only when its output contains `failed downloading schema`. Print the output of every attempt. Rejected: vendoring the schemas (large, needs a refresh process).

## Done when

| Outcome | Proven by | When |
|---|---|---|
| O1 download failures retried, validation errors not | `bash scripts/helm-ci.sh` passes locally; a manifest with an unknown field still fails at once; the PR's helm-ci job passes | pre-merge |

## Steps

1. `scripts/helm-ci.sh:44-47`: wrap the kubeconform call as in Design.
   → verify by the Done-when checks
   Deps: none
   Traps: keep `set -euo pipefail` semantics; capture output without losing the exit code.
   Skills: none

## Post-merge

None.

## Tests

The Done-when checks.

## Rollback

Revert the commit.

## Deviations

None yet.

## Evidence

- 1: `nix shell nixpkgs#kubeconform nixpkgs#kubernetes-helm -c bash scripts/helm-ci.sh` → default 9 valid, full 25 valid, 0 errors; `promtool check rules deploy/helm/ravn/rules/ravn-alerts.yaml` → SUCCESS: 12 rules; `shellcheck scripts/helm-ci.sh` → clean
- O1: `kubeconform -strict` on a ConfigMap with an unknown field → output has no `failed downloading schema` (count 0), so it fails without a retry; download retries are proven by the PR's helm-ci job

## Review triage
- agy-diff r1: 0 findings
