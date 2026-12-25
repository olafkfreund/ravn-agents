---
status: approved
issue: 231
author: olafkfreund
---

# Intent: outbound notifications with routing rules, first slice (#231)

## Problem

A human learns of a fault, or of a remediation waiting for approval, only by
watching the portal. The control plane has no outbound notification of any
kind. Checked on `main` ae98ca2:

- `grep -rniE "ntfy|webhook|smtp|pagerduty|notif" crates/ravn-server/src | wc -l`
  prints `0`.
- The only consumers of the event stream are the portal WebSocket and tests:
  `grep -rn 'events_tx.subscribe' crates/ravn-server/src` gives
  `api.rs:250` (`/ws/events`), `api.rs:1947` and `api.rs:2679` (tests).
- A pending approval is only a database row and an `info` log line
  (`remediation.rs:712-714`); nothing leaves the server.
- The portal says so: `portal/src/pages/Settings.tsx:425` shows the badge
  "Not yet wired" on the Alert Routing card, and `docs/architecture.md:197-200`
  and `docs/roadmap.md:147-149` say the sinks are not wired.

So an approval-gated remediation waits until someone happens to open the
portal, and a critical fault at night is seen in the morning.

## Proposed outcome

- **O1.** An event that matches a route reaches a generic webhook sink as one
  JSON POST that carries the event's kind, severity, host, redacted title and
  ids, with the sink's bearer token when one is configured.
- **O2.** An event that matches a route reaches an ntfy sink as one POST to
  its topic URL, with a title and a priority that follows the severity.
- **O3.** A remediation that waits for approval, and one that policy
  auto-executed, each send one notification to the sinks their routes name.
- **O4.** Routes select by minimum severity, by kind (`event`, `proposal`,
  `auto`) and by host glob; a notification matched by no route is not sent,
  and a sink gets at most one copy of a notification.
- **O5.** No sink token or sink URL appears in any log line or error message,
  on success, on a failed delivery or on a configuration error, and every
  text sent is passed through `ravn_core::redact` first.
- **O6.** Notifications never block, slow or fail ingestion or remediation: a
  slow or unreachable sink or a full queue drops the notification and counts
  it, and each newly stored event notifies once (no repeat for a replayed
  message or a late explanation).
- **O7.** With `RAVN_NOTIFY_FILE` unset, nothing is sent and nothing else
  changes; a set but missing, unreadable or invalid file stops the server at
  start with a message that names the problem.
- **O8.** The operator docs, the example file and the portal's Alert Routing
  card describe the feature; email and Slack are tracked as follow-ups
  (#239, #240).

## Affected users and systems

- `ravn-server` (control plane): a new module, its configuration, the ingest
  path (`ingest.rs`) and the remediation Prepare path (`remediation.rs`).
- Operators who run the control plane (NixOS module, Docker, Kubernetes):
  one new optional environment variable and one new TOML file.
- The portal: text of the Settings card only. No API change.
- Outbound network: the control plane makes new HTTPS (or HTTP) requests to
  the hosts the operator configures.

## Constraints

- Keep Ravn's guarantees: the model never picks or runs an action;
  notifications only report, they never approve, reject or run anything.
  Default-deny policy, signed at-most-once commands and fail-closed behaviour
  are untouched.
- Secrets: sink tokens are never logged and never stored in the TOML file
  itself; event text is redacted with `ravn_core::redact` before it leaves.
- No new crate dependency (`reqwest`, `toml`, `serde`, `tokio` are already
  dependencies of `ravn-server`).
- Air-gapped sites: ntfy and a plain webhook must work against a LAN host.
- Email and Slack are out of scope (follow-ups #239 and #240).
- Outbound egress plus secrets makes this heavy work: intent, spec and plan.
  The owner pre-approved the Wave B artifacts on 2026-12-25 and delegated
  open decisions to the manager.

## Open questions

None. The decisions the manager settled under the owner's delegation are
in the spec (host "label" is the host glob the policy already uses; tokens
come only from files; a set but missing file fails the start).
