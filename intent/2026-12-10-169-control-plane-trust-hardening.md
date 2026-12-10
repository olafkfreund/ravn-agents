---
status: approved
issue: 169
author: olafkfreund
---

# Intent: Control-plane trust-chain hardening

Part of epic #158. Source: [feature-gap review](../docs/feature-gap-review.md),
items S1, S2, S3, S4, S8 and S9. Absorbs #163.

## Problem

Ravn's core promise is that only signed, approved, audited commands ever run.
The control plane (`crates/ravn-server`) does not fully keep that promise today:

- **No auth by default.** With no token or OIDC configured, the auth middleware
  lets every request through and the server binds `0.0.0.0:8080`, so anyone who
  can reach the port can approve a privileged remediation
  (`config.rs:181`, `api.rs:649`).
- **Agents hold fleet-wide power.** Agents pull commands and post results with a
  shared bearer token. Posting a result needs the admin role, so every agent
  effectively holds admin. In the other direction, a *viewer* can call
  `GET /agents/{id}/commands`, which is a "safe" method but drains the queue, so
  a read-only user can make any agent miss its commands. Result reports are not
  matched to the agent or command they claim to be for
  (`api.rs:398-409`, `command.rs:192`, `agent/remediation.rs:386-409`).
- **Approval and delivery can diverge.** Approve signs and enqueues the command
  *before* the guarded database update and ignores its result, so two
  concurrent approvals can issue two commands. The command queue is in memory,
  so a restart loses approved-but-undelivered work (`api.rs:487`,
  `command.rs:175`). A transient DB error during approve/reject can leave a
  stale dedup key that suppresses future proposals until restart (#163).
- **Secrets readable by viewers.** `GET /api/settings` returns the Backstage,
  Confluence and Notion tokens to any viewer, and PUT stores them as plaintext
  JSON (`api.rs:743-767`, `api.rs:822`).
- **Policy is looser than documented.** The README says `guarded` templates
  always need a human, but a policy rule can auto-approve them; only
  `dangerous` is barred. The kill switch is an environment variable, so it
  takes a restart to flip (`policy.rs:72,91,165`).
- **The audit trail is not append-only.** Rejecting can overwrite an approved
  row, a repeated result replaces the earlier one, and the approver is stored as
  the role string `admin` rather than the person (`db.rs:719,746`,
  `api.rs:470`).

## Proposed outcome

- **O1.** The control plane refuses to start on a non-loopback address with no
  authentication configured, unless an explicit, loudly logged insecure
  development override is set.
- **O2.** Only the target agent can fetch its own commands and report their
  results; a viewer or another agent gets 403. Agents no longer need an admin
  credential.
- **O3.** A remediation is approved at most once and yields exactly one signed
  command; concurrent approvals of the same proposal produce one command and
  one error. An approved command that has not been delivered survives a
  control-plane restart and is delivered afterwards.
- **O4.** A transient DB error during approve or reject no longer leaves a
  stale dedup key; the next proposal for the same fault is admitted without a
  restart (#163).
- **O5.** No API response gives a viewer an integration secret; secrets read
  back redacted.
- **O6.** A `guarded` or `dangerous` template is never auto-approved, whatever
  the policy file says.
- **O7.** An admin can turn the kill switch on and off at runtime through the
  API and portal; the setting survives a restart, and each change is audited.
- **O8.** Every remediation state change is appended as its own record and
  never overwrites an earlier one, and each human decision records the
  authenticated identity (OIDC subject/email, or the static token's name).

## Affected users and systems

- `crates/ravn-server` (auth middleware, command queue, remediation store,
  policy, settings, migrations), `crates/ravn-agent` (command poll/result),
  `crates/ravn-core` if shared types change, `portal/` (kill switch, settings),
  `crates/ravn-mcp` (approve/reject client).
- Deployments: `docker-compose.yml`, `demo/` and the NixOS control-plane module
  bind `0.0.0.0` and must set auth or the override.
- Operators running without auth, and every enrolled agent (needs its own
  credential scope).

## Constraints

- Must not put the LLM in any decision or action path.
- Must not weaken signature verification on the agent or actuator.
- Postgres schema changes go through a new numbered migration; existing
  `remediation_records` history must stay readable.
- Agent ↔ server changes must keep a mixed-version fleet working during a
  rolling upgrade, or document a clear upgrade order.
- The demo and docker-compose flows must still come up with one command.
- Out of scope (later slices of #158): actuator recipient check and ledger
  (S5), key rotation at the privilege boundary (S6), enrollment identity and
  cert renewal (S7), Kubernetes executor transport (S10).

## Open questions

1. **Kill switch scope.** Should it only force manual approval (today's
   behaviour, now runtime), or should it also halt *all* dispatch, including
   human-approved commands (a fleet freeze)? Recommendation: two settings, both
   runtime: `auto_remediation` (off = manual only) and `freeze` (off = nothing
   is dispatched).
2. **Breaking change for O1.** Existing deployments with no auth will fail to
   start after upgrade until they configure auth or set the override. Is that
   acceptable for a pre-1.0 project? Recommendation: yes, with a release note.
3. **Agent credential (O2).** Use the per-agent mTLS identity from enrollment
   where it exists, and a per-agent token otherwise, or require mTLS? The
   choice belongs in the spec, but say if either is ruled out.
4. **One PR or several?** Eight outcomes in one task. Recommendation: one
   intent/spec/plan, but land as 2–3 PRs (O1+O5+O6, then O2, then
   O3+O4+O7+O8) so each can be reviewed on its own.
