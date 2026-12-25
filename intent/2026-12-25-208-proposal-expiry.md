---
status: approved
issue: 208
author: olafkfreund
---

# Intent: a pending proposal expires, and approval checks it is still current

Covers #208, from the gap research of 2026-12-25 (plan wave A).

## Problem

A remediation proposal waits for a human with no time limit, and approving it
checks only that it is still pending.

- A proposal approved hours or weeks after the fault is signed and sent as if
  the fault had just happened. Reproduced: a proposal dated 2 hours back, and
  one dated 30 days back, were both approved with `200 OK` and a signed command
  was queued for the agent. The evidence is in the spec.
- The approval builds the command from the template that is loaded now, not
  the one the proposal was made from. After a template is edited and the server
  restarted, approving an older proposal runs steps the proposal never showed.
  Reproduced: a proposal recorded with template version 0 was approved against
  the loaded version 1.
- A pending proposal holds the dedup claim for its fault (`pending_faults`)
  until someone decides. While it waits, the same fault is not proposed again
  and is not auto-remediated either. A forgotten proposal blocks its fault for
  ever.
- The only time limit today is on the signed command (`RAVN_COMMAND_TTL_SECS`,
  default 300 s), which starts at approval. The agent checks the template's
  preconditions on the host just before it runs the steps, and that check is
  the only thing that notices a host that has recovered. It says nothing about
  a proposal's age or its template, and it does not release the claim.

## Proposed outcome

- **O1.** A pending proposal older than a configurable time limit (default 1 hour) becomes `expired` without anyone acting, within about a minute: the API reports the decision `expired`, the history holds one `expired` entry by `system`, and the next occurrence of the same fault is proposed again.
- **O2.** Approving a proposal older than the limit is refused with a message that says it expired, even if the background expiry has not run yet; no command is signed into the queue, and the proposal is recorded as expired, once, however many approvals and expiry runs meet.
- **O3.** Approving a proposal whose template changed version since it was proposed is refused with a message that names both versions; no command is queued and the proposal stays pending until it is rejected or expires.
- **O4.** A command that was approved in time still does nothing on a host where the fault is gone: the agent finds the precondition false, runs no step and the record shows `precondition_failed` with the observed state. This is today's behaviour and must be kept.
- **O5.** The portal shows an expired proposal as `Expired` in the history, with when it expired, and shows the server's reason when an approval is refused; `ravn-mcp` refuses to approve an expired proposal and passes the server's reason on.
- **O6.** The upgrade notes say what the limit is and how to change it, what happens to old pending proposals on the first start, what the two refusals mean, and how to roll back.

## Affected users and systems

- Operators who approve in the portal or through `ravn-mcp`: a proposal left
  longer than the limit can no longer be approved. A fault that fires once and
  stays (a failed unit) is not proposed again until it fires again.
- `ravn-server`: the approval path, a new periodic expiry, one new environment
  variable. Every replica runs the expiry.
- The database: no schema change. Existing pending proposals older than the
  limit are expired on the first start after the upgrade.
- `ravn-core`: the `Decision` type gains a value, so the portal and `ravn-mcp`
  are upgraded with the server. A server from before this change cannot read
  an expired record.
- Agents, the actuator, the policy engine and the circuit breaker: no change.

## Constraints

- The approval path is a security boundary: the refusal must hold in the same
  transaction as the approval, on every replica, and must not depend on the
  background expiry having run.
- History stays append-only: expiry adds an entry and never edits one.
- No migration unless the schema has to change, and no edit to a migration
  that has already been applied.
- Smallest correct change: no new dependency, no new command type, no change
  to the agent or the wire format of a command.

## Open questions

None open. The owner delegated these to the manager; each is settled in the
spec with the safest small option and can be overruled there before approval:

- the default limit (1 hour) and its floor (60 seconds);
- what "the fault is still open" means for a server that cannot ask the host
  (age and template version on the server, the precondition on the agent);
- whether to bind the approval to the template version (yes);
- the HTTP status of the refusals (409, as for a decided proposal).
