---
layout: page
title: Upgrading
permalink: /upgrading/
---

Changes that need action when you upgrade. Newest first.

## Reviewing promotion suggestions (#319)

Open **Remediations → Promotion suggestions** or read
`GET /api/remediations/promotion-suggestions` with a human read role.
The server counts distinct commands completed in the displayed UTC interval,
including its start and excluding its end. Set the thresholds on each replica.

| Setting | Default | Inclusive range |
| --- | --- | --- |
| `RAVN_PROMOTION_MIN_SUCCESSES` | 10 commands | 1–1000 |
| `RAVN_PROMOTION_WINDOW_DAYS` | 30 days | 1–90 |

An invalid explicit setting fails startup. A vote requires an approved proposal
under the approval policy, the same named human on the signed command, a
successful result matching the issued verify check, and a recorded fault whose
soak ended before the observation time. Follow a command ID to its proposal
and transition timeline. Each group shares a template ID and version, safe
tier, literal host and, for workload events, the triggering namespace.

Failed, frozen, precondition-failed, rejected or unverifiable completions,
direct rollback steps, and recurrence suppress advice across versions and
approvers in that scope. A recurrence recorded in the window can veto an older
completion. Ambiguous adverse history suppresses all possibly affected scopes.
Fleet freeze suppresses all suggestions. The active template must still match
the issued instructions. An earlier forbid, existing auto decision, or a
possibly matching label selector also prevents a suggestion.

A policy rule selects every parameter combination of the named template in
scope. Its selectors cannot pin the evidenced version or fault signature.
Review future template changes with that authority in mind. The global auto
switch and runtime controls still apply.

1. Refresh the evidence and review the entire versioned template, including
   checks and recovery. Compare the displayed placement against the current
   policy. Rules use first match. Insert the exact fragment in a local copy
   immediately before the indicated one-based rule, or append when indicated.
2. Inspect the full policy diff. Dry-run representative matching and neighboring
   events with `ravn-server templates test <dir> <event.json> --policy policy.toml --auto`.
   Check the intended auto decision and the neighboring decisions.
3. Have the policy owner sign the complete reviewed file offline with
   `ravn-server templates sign-policy offline.key policy.toml`. Template
   signatures use `templates sign` and a separate signing domain. Keep the
   offline private key separate from the command-signing key.
4. Recheck the signed templates and policy for the same events with
   `ravn-server templates test <dir> <event.json> --policy policy.toml --auto --keys <trusted-public-dir>`.
   Deliver the full policy and adjacent `policy.toml.sig` through the normal
   configuration workflow. Enable signature verification with
   `RAVN_TEMPLATE_KEYS_DIR` pointing at the trusted public keys, and reload
   according to the deployment. Confirm that the audited reload succeeded.

## GitHub issues for unresolved incidents (#320)

Set `RAVN_NOTIFY_FILE` and enable the commented `github_issue` sink and its
event route in `examples/notify.toml`. Supply `repo = "owner/name"`, the
portal origin in `portal_url`, and a mounted `token_file`. Grant the token
Issues write access on the selected repository only. Restart each server
replica to read a rotated file. For GitHub Enterprise Server, set `api_base`
to the HTTPS API prefix, for example `https://git.example.com/api/v3`.
The default API base is `https://api.github.com`.

The first matching GitHub event route in file order selects the destination
using incident severity and redacted host. Keep routing consistent across
replicas. An unresolved occurrence becomes due after `unresolved_after_secs`
(1–86399, default 900) from opening or reopening. A template miss or an
accepted failed or frozen remediation can make it due immediately. Each new
eligible occurrence can contribute to one follow-up comment per hour.
Changing the pinned sink, repository or base suspends writes to that mapping.

Each POST has a ten-second deadline. A connection failure before sending or
a rate-limit rejection allows up to three attempts total, with delays of at
least five and then thirty seconds. A longer Retry-After is honored within
five minutes of the first attempt. Permission errors and exhausted attempts
end that action. A lost response, malformed creation response, server error
or abandoned reservation can leave an unknown create. Check the history:

```sh
ravn-server audit export --table ticket_audit --format jsonl > ticket-audit.jsonl
ravn-server audit verify ticket-audit.jsonl
```

Connect to the application database with `psql "$DATABASE_URL"`. Find the
incident UUID, pinned destination and attempt ID, then search that repository
for the exact issue title `Ravn incident <incident UUID>`. Verify the existing
issue and its number at the pinned destination. In psql, substitute the
three observed values and require the function to return true:

```sql
SELECT incident_id, sink, api_base, repo, attempt_id FROM incident_tickets
WHERE state = 'unknown' AND issue_number IS NULL;
\prompt 'Incident UUID: ' incident
\prompt 'Unknown attempt UUID: ' attempt
\prompt 'Verified issue number: ' number
BEGIN;
SELECT ravn_attach_ticket(:'incident'::uuid, :'attempt'::uuid, :'number'::bigint);
COMMIT;
```

Attachment records the number and an audit entry atomically. A stale attempt
returns false. An unconfirmed create stays suspended, even if a title search
returns no matches. An uncertain comment consumes its hourly slot.

Before rolling back, remove the routes and sink, restart the workers and let
in-flight requests settle. Rebuild the older server with the identical
`0021_incident_tickets.sql` embedded before starting it. SQLx checks applied
migration versions at startup. Preserve the ticket tables and audit history
and revoke the token when repository access should end. Existing issues stay
in GitHub. For a restore, keep ticket routing disabled until the restored
mappings and audit history have been reconciled with writes after the backup.
Run `scripts/backup-restore-check.sh` on a Docker host to exercise a full dump,
restore, row counts, audit verification and mutation guards.

## Pinned Deployment recovery and scale bounds (#291)

Upgrade the Kubernetes executors and portal first, retaining each executor's
credential PVC. Then upgrade every control-plane replica before enabling
templates with a `previous_revision` target. Existing `none` and
`nix_generation` commands retain their signing format. Check existing scale
templates against the new per-step limit of twice the live desired count and
the absolute limit of 20. From zero, only one replica is accepted.

Before downgrading, disable affected templates and wait for signed commands
to finish or expire. Then downgrade the server, executors and preview clients.
Keep replay ledgers and audit history. A binary downgrade does not undo an
accepted Kubernetes patch. Check the UID and live template in the cluster
when a record reports `Frozen`.

## Silence and maintenance audit history (#282)

At startup, migration `0020_silence_audit_chain.sql` gives `silence_audit` its
own hash chain. Take a full backup before upgrading. The backfill preserves
the existing IDs and snapshots and chains them in ID order under an exclusive
table lock. Its duration depends on the number of audit rows. A silence or
maintenance change that hits the writer's five-second lock timeout rolls back.
Retry the change after the migration commits.

The chain records the history present at upgrade time. New IDs can have gaps.
A custom writer using a stale `REPEATABLE READ` or `SERIALIZABLE` snapshot can
conflict with a concurrent append. Retry the whole transaction with a fresh
snapshot.

With `DATABASE_URL` pointing at the upgraded database, export the history and
verify it offline. Keep the verified head off-host with the backup.

```bash
ravn-server audit export --table silence_audit --format jsonl > silence.jsonl
ravn-server audit verify silence.jsonl
```

For a restore, check the full dump with `scripts/backup-restore-check.sh FILE.dump`,
stop every replica, retain the old database and restore with
`pg_restore --exit-on-error` into a new, empty database. This preserves IDs
and hashes. A data-only load into a migrated schema fires the insert trigger
and assigns new IDs and hashes. Freeze the fleet before starting a compatible
server. If restoring a 0019 backup, let 0020 build its first silence chain.
For a chained backup, export the restored history and compare it with the
off-host head before resuming operations. The backup guide includes the
[full restore commands](operations-backup.md#restore-the-database).

## Template matchers and rule reloads ([#260](https://github.com/olafkfreund/ravn-agents/issues/260))

Upgrade every server replica before adding a `one_of` list, a `glob` pattern
or a `gte` or `lte` bound to a template. Older servers refuse these
templates. Existing plain-string conditions still match exactly.

Templates now load in file-name order. If two templates match the same fault,
the winner can change. Check representative events before upgrading with
`ravn-server templates test <dir> <event.json>`.

Give each content change a new template `version`, including when restoring
a previously removed template. The reload compares versions against the
currently loaded set. If signature checking is enabled, re-sign each changed
file. Run `systemctl reload ravn-server` or
send SIGHUP to each upgraded server. In Kubernetes, roll the pods as before.
A reload reads templates and policy together. A missing configured file, an
invalid signature or changed template content at the same version leaves the
previous set in force. Changes to the trusted keys still require a restart.

Check the server log for `templates and policy reloaded`. The counter
`ravn_rules_reloads_total` records each result as `ok` or `error`.
The server writes a `control_state_audit` row as `reload:sighup` before
activating the new rules. Failed reloads record `rules_error` when the
database is writable.

## Approve or reject from chat (#254)

Migration `0019_chat_tokens.sql` runs at server startup. Notifications keep their
existing format until the file named by `RAVN_NOTIFY_FILE` sets a top-level
`chat_callback_url` and at least one webhook or ntfy sink sets `approver`. Email delivers proposals for review in the portal. Expose
`POST /chat/callback` through your proxy only when using chat decisions. Use
HTTPS for both the sink and callback, or HTTP on loopback.

Anyone with access to a mapped sink can decide as `chat:<approver>` using a
single-use token for up to 15 minutes. Keep ntfy topics private and configure
`token_file`. A webhook receiver posts the approve or reject token in the body.
Chat cannot supply either approval required by `RAVN_SECOND_APPROVER_TIER`.
Slack proposal notifications link to the portal, where operators approve or reject them.

To disable callbacks immediately on restart, remove all `approver` entries.
You may then remove `chat_callback_url`. If you remove just one mapping while
others remain, its issued tokens can still work until they expire. For a binary
rollback, keep migration 0019 in the older build so its migrator recognises the
applied version. The older code can leave the table in place.

## Evidence on faults ([#251](https://github.com/olafkfreund/ravn-agents/issues/251))

A failed unit and a failing pod now carry `payload.evidence`: read-only
checks run when the fault fires. No migration.

- Upgrade the control plane first, then the agents and the controller, now
  and when later releases add check kinds: a server drops a whole
  `failed_unit` or `kube_workload` message whose evidence has a check kind it
  does not know. An older server keeps `evidence` as an untyped payload field.
- More host text reaches the control plane, on by default: for each failed
  unit, `systemctl show` of the unit, its last 50 journal lines and the disk
  usage of `/var`, redacted (best effort) and cut to 4 KiB per check.
  `recent_log` is now redacted too. Turn it off with `[detection.evidence]
  enable = false` (on NixOS, under `services.ravn.agent.settings.detection`).
  See [Evidence on a failed unit](./host-quickstart.md#evidence-on-a-failed-unit-251).
- Kubernetes: pod status and the owner's rollout use the existing grants. The
  previous container log needs `get` on `pods/log`, which is opt-in
  (`controller.podLogs=true`, or `k8s/rbac/controller-pod-logs-rbac.yaml`);
  it also makes the log scraper start sending log-line events.
- Knowledge base gap entries gain an "Evidence at first sight" section.
- No change to the `ravnd` unit or the NixOS module.

## Incidents: events grouped per fault ([#252](https://github.com/olafkfreund/ravn-agents/issues/252))

Action needed only if you route `event` notifications.

- `ravn-server` runs migration `0018_incidents.sql` when it starts: it adds two
  tables, `incidents` and `incident_events`. It is additive; nothing is
  backfilled, so incidents start with the first event after the upgrade.
- `event` notifications for warning-or-worse events now go out once per
  incident, when it opens or its severity rises, instead of once per event;
  the webhook body gains `incident_id`. A fault with no clear signal (failed
  units, journald, failed logins, config drift, node conditions) notifies once
  while it keeps recurring; after a day with no event its incident resolves as
  `idle` and the next occurrence notifies again. Events below warning, and an agent-back event with no open
  incident, notify as before. Routes with `kinds = ["event"]` keep matching.
- Admins acknowledge and resolve incidents on the portal's Incidents page or
  over `/api/incidents`; viewers can read them. See [Incidents](incidents.md).
- Event retention (`RAVN_EVENT_RETENTION_DAYS`) also removes resolved
  incidents and incident links older than the cutoff; an incident idle for a
  day is resolved first.

## Rollout undo, scale up, unit reload and journal vacuum ([#247](https://github.com/olafkfreund/ravn-agents/issues/247))

Five typed capabilities: `rollout_undo`, `scale_deployment` (up only, at most
20 replicas) and `deployment_state` in Kubernetes; `reload_unit` and
`vacuum_journal` (at least 256 MB kept) on hosts. Two shipped templates use
them: `k8s-deployment-rollout-undo` (guarded) and `journal-vacuum-disk-high`
(dangerous).

- **Upgrade actuators and executors before the server.** An old actuator or
  executor cannot parse the new capabilities and fails the command closed.
- **Re-apply the executor RBAC** (`kubectl apply -f k8s/rbac/executor-rbac.yaml`)
  or upgrade the Helm chart. The executor gains `get`/`list` on replicasets and
  `get`/`patch` on `deployments/scale`; nothing else.
- **Rebuild the actuator unit.** It gains
  `ReadWritePaths=-/var/log/journal -/run/log/journal` (NixOS module and
  `dist/systemd/ravn-actuator.service`).
- **Templates below a step's floor now fail to load.** `rollout_undo`,
  `scale_deployment` and `reload_unit` need `risk_tier` at least `guarded`,
  `vacuum_journal` needs `dangerous`. Out-of-bounds `replicas` or
  `max_size_mb` literals fail to load too. Existing capabilities keep a `safe`
  floor, so existing templates are unaffected.

## Change-aware triage ([#253](https://github.com/olafkfreund/ravn-agents/issues/253))

No configuration change.

- Migration `0017_recent_changes.sql` adds a nullable `events.recent_changes`
  column. It has no default, so Postgres only changes metadata.
- `StoredEvent` (`GET /api/events`, `GET /api/events/{id}`, the WebSocket and
  the MCP `get_event` tool) gains `recent_changes`: the changes seen on the
  host in the hour before a fault, or `null` when the event is not a fault or
  the lookup failed. MCP marks it untrusted.
- Agents send no new data. An upgraded agent adds its own recent drift and
  update events to its explainer prompt.
- Rollback: an older `ravn-server` ignores the column, but the migration must
  stay applied (the migrator refuses a missing migration).

## NATS cannot publish as an enrolled agent ([#246](https://github.com/olafkfreund/ravn-agents/issues/246))

- The server drops a NATS message or heartbeat whose `agent_id` belongs to an
  enrolled agent (one that holds a per-agent token). Each drop logs
  `agent <id> is enrolled: it publishes over HTTP, not NATS` and counts in
  `ravn_ingest_errors_total`. Ids that are not enrolled are stored as before;
  HTTP ingest is unchanged.
- An enrolled `ravnd` refuses to start when its server URL is `nats://` or
  `tls://`.
- Action, in this order: move every enrolled agent's server URL
  (`RAVN_SERVER_URL`, NixOS `services.ravn.agent.server.url`) to the control
  plane's `http(s)://` URL (works with the current server since #178), then
  upgrade the server, then the agents.
- A Kubernetes controller that publishes over NATS as an enrolled cluster id
  (the id an executor enrolled under) moves to `RAVN_INGEST_URL` with
  `id:<uuid>` in its `RAVN_INGEST_ALLOW` entry; a test setup may instead list
  the id in the new `RAVN_NATS_TRUSTED_IDS` (comma-separated UUIDs, empty by
  default; a bad entry stops the server). Helm and `deploy/k8s` already use
  `/ingest` and need nothing.

## Tamper-evident audit history and export ([#255](https://github.com/olafkfreund/ravn-agents/issues/255))

No action needed; read this before you upgrade a large installation.

- `ravn-server` runs migration `0016_audit_chain.sql` when it starts. It adds
  `prev_hash` and `row_hash` to `remediation_transitions` and
  `control_state_audit` and fills them for every existing row. While it runs
  it holds an exclusive lock on those two tables: other replicas' approvals and
  control changes wait for it. Nothing needs to be stopped; a long history
  makes the upgrade take longer.
- Ids in the two tables now have gaps. Nothing reads them as a count.
- A client of your own that writes to these tables in `REPEATABLE READ` or
  `SERIALIZABLE` and races another write now fails instead of writing. The
  server uses the default isolation level and is not affected.
- Restore a backup with a full `pg_restore`, as in
  [Backup and Restore](operations-backup.md). Restoring with `--data-only`
  into a database that already ran the migration renumbers and re-chains the
  history.
- New: `GET /api/audit/export` (admin only), `ravn-server audit export` and
  `ravn-server audit verify`. See
  [Export and check the audit history](operations-backup.md#export-and-check-the-audit-history).

## An operator role and a second approver ([#245](https://github.com/olafkfreund/ravn-agents/issues/245))

No action needed: with neither new variable set, roles and approval work as
before. See `SECURITY.md`.

- `RAVN_OIDC_OPERATOR_GROUP` (Helm `server.oidc.operatorGroup`): members may
  approve and reject remediations but not change settings, control or agents.
  `/api/me` can now answer `operator`.
- `RAVN_SECOND_APPROVER_TIER` (`guarded` or `dangerous`; any other value stops
  the server at start): a proposal at or above that tier needs two named OIDC
  users. The first approval answers **202** `{"approved": false,
  "awaiting_second_approver": true}` and queues nothing, so scripts that take
  any 2xx as "queued" are wrong; static tokens, `insecure` and `ravn-mcp` with
  a static token get 403 on such a proposal.
- Set the tier only once every replica runs this version: an older replica
  queues on the first approval.
- To roll back, unset both variables: the old server ignores them, so
  operators get viewer access. A `first_approval` row left in
  `remediation_transitions` is inert: the old server approves on the next click.

## Signed templates and policy ([#244](https://github.com/olafkfreund/ravn-agents/issues/244))

No action needed; signing is opt-in.

To turn it on:

```bash
# On an offline host: make the key; the public key goes to stdout.
ravn-server templates keygen offline.key > keys/offline.pub
# Sign every template, and the policy file with its own command.
ravn-server templates sign offline.key templates/*.toml
ravn-server templates sign-policy offline.key policy.toml
```

Ship each `<file>.sig` beside its file, copy the public key files into a
directory on the control plane and set `RAVN_TEMPLATE_KEYS_DIR` to it. From
then on the start fails, naming the file, when a template or the policy file
has no valid signature. The key must be a separate offline key: the start also
fails when the directory holds the command-signing key. The server's user must
not be able to write to the directory. NixOS: set
`systemd.services.ravn-server.environment.RAVN_TEMPLATE_KEYS_DIR`. Helm: not
supported yet; the chart cannot mount a keys directory. Without the variable
nothing changes, and the start logs one warning.

To rotate the key: add the new public key file to the directory, re-sign every
file with the new key, then remove the old public key file.

`RAVN_COMMAND_PREVIOUS_KEYS_DIR` now follows symlinks, as Kubernetes Secret
mounts use: a symlinked key there is now trusted, and a dangling or unreadable
entry stops the start.

## Host taps ([#249](https://github.com/olafkfreund/ravn-agents/issues/249))

Agents gain five taps and two event kinds: `host_check` (disk and inode
usage, TLS certificate expiry, clock sync, DNS/TCP probes) and `oom_kill`
(kernel OOM kills, which used to arrive as generic `journald` lines).

- Upgrade the control plane first, then the agents. An older server cannot
  decode the new kinds and drops those messages.
- New events appear on upgrade: disk, clock and OOM detection are on by
  default. A filesystem already over 90 % raises once when the agent starts.
  Certificates and probes stay idle until you list files, endpoints or
  targets.
- Turn a tap off in the agent's TOML (on NixOS, under
  `services.ravn.agent.settings.detection`): `disk.enable = false`,
  `clock.enable = false`, `oom.enable = false`; empty `certs.files`,
  `certs.endpoints` and `probes.targets` keep those idle. See
  [Host checks](./host-quickstart.md#host-checks-249) for every setting and
  the sandbox limits.
- No change to the `ravnd` unit or the NixOS module.

## Silences and maintenance windows ([#233](https://github.com/olafkfreund/ravn-agents/issues/233))

No configuration change. See [Silences and maintenance windows](silences.md).

- Migration `0015_silences.sql` adds the `silences` table, the append-only
  `silence_audit` table and a nullable `events.silenced_by` column. The column
  has no default, so Postgres only changes metadata, even on a large
  `events` table.
- New endpoints: `GET`, `POST /api/silences` and `PUT`, `DELETE
  /api/silences/{id}`. Writes need an admin.
- Ravn sends no `event`, `proposal` or `auto` notification for what a silence
  matches, and holds a matched `auto` for approval. With no silence, nothing
  changes.
- `ravn_notifications_total` has a new outcome, `silenced`.
- MCP: an eighth read-only tool, `list_silences`. Clients that pin the tool
  count must allow for it.
- Rolling upgrades: a replica still on the older server ignores silences and
  can auto-run a remediation a silence matches. Finish the upgrade before you
  rely on a silence.
- Backups: `silence_audit` is checked by `scripts/backup-restore-check.sh`
  like the other audit tables.
- Rollback: an older `ravn-server` ignores the tables and the column, but the
  migration must stay applied (the migrator refuses a missing migration).
  Silences do nothing under the older server.

## A fix counts only if the fault stays away ([#234](https://github.com/olafkfreund/ravn-agents/issues/234))

- After a remediation reports `succeeded`, the server watches
  `RAVN_REMEDIATION_SOAK_SECS` (default `900`, `60` to `86400`) for the same
  fault on the same host. If it returns inside that window, the record is
  marked `recurred`; otherwise it reads `effective` once the window passes.
  Records in `GET /api/remediations` gain an `effectiveness` field
  (`soaking`, `effective` or `recurred`), shown in the portal.
- With auto-remediation on: once `RAVN_REMEDIATION_RECUR_MAX` (default `1`, at
  least `1`) remediations of one fault on one host with one template have
  recurred since the last effective one, auto decisions for that fault wait
  for a human. The hold is announced by a `Remediation ineffective` event and
  counted in `ravn_circuit_breaker_trips_total`; a human-approved run that
  soaks clean lets auto run again. If the recurrence check itself fails, that
  event's auto decision also waits for a human and is counted in
  `ravn_circuit_breaker_overflow_total`. With auto off (the default) only the
  record and the knowledge base's recall change.
- Migration 0014 adds two nullable columns to `remediation_records` (nothing
  to backfill), but checking the new column's constraint scans the table
  under a lock that blocks reads and writes, and building its index then
  blocks writes, so upgrade in a quiet window. An older `ravn-server` refuses
  to start once 0014 is applied: to roll back, keep the migration file or
  delete its row with `DELETE FROM _sqlx_migrations WHERE version = 14;`.

## ravn-mcp over HTTP, and a system-health tool ([#257](https://github.com/olafkfreund/ravn-agents/issues/257))

No action needed; stdio stays the default and HTTP is opt-in.

- `ravn-mcp --listen ADDR --http-tokens-file PATH` serves Streamable HTTP at
  `/mcp` with per-caller bearer tokens (`read` or `mutate` scope). New env vars:
  `RAVN_MCP_LISTEN`, `RAVN_MCP_HTTP_TOKENS_FILE`, `RAVN_MCP_ALLOWED_HOSTS`,
  `RAVN_MCP_ALLOWED_ORIGINS`. See [the MCP server guide](mcp-server.md#setup-http).
- A seventh read-only tool, `get_system_health`, relays
  `/api/system/health`. Clients that pin the tool count must allow for it.

## Alerts from Alertmanager and a generic webhook ([#232](https://github.com/olafkfreund/ravn-agents/issues/232))

No action needed unless you want alerts.

- `ravn-server` runs migration `0013_open_alerts.sql` when it starts: it adds
  one table, `open_alerts`. It is additive; an older replica keeps working
  beside a newer one.
- Alert ingest is off until `RAVN_ALERT_TOKEN` or `RAVN_ALERT_TOKEN_FILE` is
  set (NixOS: `alertTokenFile`). See [Alert Ingest](alert-ingest.md).
- Send Alertmanager only to upgraded replicas: an older one has no
  `/webhooks/*` route and answers `401`.
- Events gain a source, `alert`. Nothing else changes.

## Template dry-run and step preview ([#235](https://github.com/olafkfreund/ravn-agents/issues/235))

No action needed; everything is additive.

- `ravn-server templates test <dir> <event.json> [--policy <file>] [--auto]`
  runs an event through the templates offline and prints the match, the
  parameters, the policy decision and the exact steps. It exits 1 when the
  server would make no proposal. See
  [the template library](https://github.com/olafkfreund/ravn-agents/tree/main/examples/remediation-templates#test-a-template-before-you-ship-it).
- `GET /api/remediations/{id}/preview` returns the steps approval would sign.
  Viewers may call it; it answers 409 when the template is no longer loaded
  or its version changed.
- The portal's remediation detail drawer shows those steps, and ravn-mcp has a
  read-only `preview_remediation` tool. Against an older server the portal
  shows "No step preview" and the tool returns the server's 404 error.

## Policy rules scoped by template, labels and namespace ([#230](https://github.com/olafkfreund/ravn-agents/issues/230))

- Existing policy files keep their decisions.
- A rule can now narrow its scope with three optional keys, ANDed with `host`
  and `tier` (an absent key matches anything):
  - `template`: a glob over the template id, e.g. `template = "nginx-*"`.
  - `labels`: an inline table of agent labels, e.g.
    `labels = { role = "web", env = "prod" }`. Every pair must equal the
    agent's label exactly; `{}` matches every agent.
  - `namespace`: a glob over the K8s namespace. It never matches an event
    without a namespace.
- The first matching rule still wins, so put narrower rules first.
- **A policy file with an unknown or misspelled key now stops `ravn-server`
  from starting.** Before #230 such keys were ignored, which widened the rule.
- Labels are read from the agent's labels for each decision. For K8s events
  they are the controller's labels. Admins set them
  (`PUT /api/agents/{id}/labels`), and a relabel can change what auto-runs.
- If the labels cannot be read, the event produces no proposal.
- Rollback caveat: an older `ravn-server` ignores the new keys and widens
  those rules. Before you downgrade, remove every rule that uses `template`,
  `labels` or `namespace`, or turn auto off.

## Update events on apt and dnf hosts ([#250](https://github.com/olafkfreund/ravn-agents/issues/250))

`updates.enable` (`RAVN_UPDATES`) defaults to on, so after the upgrade agents
on Debian, Ubuntu, Fedora and RHEL hosts run read-only `apt-get -s` or cached
`dnf` queries hourly. They send an update event when security updates
(Warning) or a reboot are pending, once per change and again after each agent
restart. To keep the old quiet behaviour, set
`updates.enable = false` or `RAVN_UPDATES=0`.

## Blast-radius limits, and a breaker that survives restarts ([#229](https://github.com/olafkfreund/ravn-agents/issues/229))

Applies when auto-remediation is on; with it off (the default) nothing
changes.

- Two new caps hold an `auto` decision for a human:
  - `RAVN_REMEDIATION_AUTO_MAX_HOSTS` (default `5`, at least `1`): an auto
    decision is queued only while fewer than this many other hosts have a
    command outstanding (human approvals count too).
  - `RAVN_REMEDIATION_AUTO_MAX_PERCENT` (default `25`, `1` to `100`) with
    `RAVN_REMEDIATION_AUTO_GROUP_LABEL` (an agent label key, unset by
    default): an auto decision is queued only while fewer than
    `max(1, reporting members × percent / 100)` other members of the target's
    group have a command outstanding. A group is the agents with the same
    value of that label; agents without the label form one group; with no
    label set the whole fleet is one group. Silent agents are not counted as
    members. `100` turns the group cap off.
- A human approval is never held by these limits or the breaker.
- The per-`(host, template)` breaker (`RAVN_REMEDIATION_AUTO_MAX`,
  `RAVN_REMEDIATION_AUTO_WINDOW_SECS`) now counts in Postgres, so it survives
  a restart and is shared by every replica.
- A held decision is left as a pending proposal, counted in
  `ravn_circuit_breaker_trips_total`, and announced by an event whose title
  names the reason (`Circuit breaker tripped`, `Fleet blast-radius cap
  reached` or `Group blast-radius cap reached`).
- `ravn_circuit_breaker_overflow_total` now counts auto decisions refused
  because the limits could not be read from Postgres (including a wait of
  over 5 s for another replica's lock); nothing auto-executes then. The 10,000-pair breaker table of #193 is gone.
- Migration 0011 adds an index to `remediation_records`. It blocks writes to
  that table while it builds, so upgrade in a quiet window. An older
  `ravn-server` refuses to start once 0011 is applied: to roll back, keep the
  migration file or delete its row with
  `DELETE FROM _sqlx_migrations WHERE version = 11;`.

## Outbound notifications ([#231](https://github.com/olafkfreund/ravn-agents/issues/231))

Nothing changes unless you set `RAVN_NOTIFY_FILE`. Set, it names a TOML file
of `[[sink]]` and `[[route]]` tables that routes notifications to webhook, ntfy, email
and Slack sinks. See [`examples/notify.toml`](https://github.com/olafkfreund/ravn-agents/blob/main/examples/notify.toml).

- Routes can select `event` (a new event that opens an incident or has no
  tracked incident), `proposal` (a remediation waiting for approval) and `auto` (a
  remediation that was auto-executed). A route matches by `min_severity`,
  `kinds` and a `host` glob; an absent field matches everything. Every
  matching route counts, one copy per sink.
- A webhook gets one JSON POST (`source`, `kind`, `severity`, `host`, `title`,
  `event_id`, `proposal_id`, `incident_id`, `occurred_at`). Ntfy gets `<host>: <title>` with a
  `Title` header and `Priority` 1-5 for `info`..`critical`. Host and title are
  redacted before they leave.
- Email (`kind = "email"`) sends one plain-text message with the redacted
  host and title, event ID, occurrence time, and any proposal or incident ID.
  All recipients can see the full `to` list.
- Set `smtp_host` to the bare relay host and `tls` to `starttls` (port 587)
  or `implicit` (port 465). Both verify the relay name and certificate chain
  against the server’s OS trust store. An optional `port` overrides the default.
- Set `username` and mount a UTF-8 password file. For example,
  `LoadCredential=smtp-password:/run/agenix/smtp-password` exposes
  `/run/credentials/ravn-server.service/smtp-password` to the service.
  Set `password_file` to that path or to a file mounted from a secret volume.
  One final LF or CRLF is stripped. Restart the server after rotating the file.
- Delivery is at most once. The ten-second deadline covers the whole SMTP send,
  including DNS, TLS and the relay response. In `ravn_notifications_total`,
  `sent` counts successful handoffs, `failed` counts submission errors or
  timeouts, and `dropped` counts items rejected by a full (256) or closed
  queue. SMTP failures log the sink and a fixed reason, such as
  `SMTP submission failed` or `timed out`.
- Tokens come only from `token_file`, sent as `Authorization: Bearer`. With
  systemd, `LoadCredential=notify-ops:/run/agenix/notify-ops` makes it
  `/run/credentials/ravn-server.service/notify-ops`. A token needs an `https`
  URL unless the host is `localhost` or a loopback address. URLs and tokens
  are never logged.
- A missing, unreadable or invalid routing file stops startup. Configuration
  errors identify the relevant sink, route or line.

### Slack incoming webhooks (#240)

Mount a file containing the incoming-webhook URL, for example as the systemd
credential `/run/credentials/ravn-server.service/slack-webhook`. Set `kind = "slack"`
and point `url_file` at that file. Set `portal_url` to the public portal origin,
such as `https://ravn.example.com`, and add a route naming the sink. Both URLs
require HTTPS except on loopback. The server reads the credential at startup,
so replace the mounted secret and restart the server to rotate it.

Slack receives a JSON POST with one `text` field. Its first line gives the kind,
severity, redacted host and redacted title. The next line links to `/events` or
the remediation record. Follow the proposal link to approve or reject in the
portal. Only webhook and ntfy sinks support `approver` and chat callbacks.

## Event search and paging ([#236](https://github.com/olafkfreund/ravn-agents/issues/236))

- `GET /api/events` takes optional filters: `host`, `severity` (one name or a
  comma list such as `error,critical`), `source`, `since` (inclusive) and
  `until` (exclusive) as RFC 3339 times, and `q` (case-insensitive text in the
  title or host, at most 200 characters). For older events pass `before_at`
  and `before_id`, the `occurred_at` and `id` of the last event of the
  previous page. Pages follow the agent's `occurred_at`, so an event that
  arrives late with an older time lands in a page already read; read that
  time range again to see it. The MCP tool `list_recent_events` takes the
  same arguments, and the portal Events page searches on the server and
  loads older pages.
- The response is unchanged, a JSON array of events, newest first; events with
  the same `occurred_at` are now ordered by `id`. A request with only `limit`
  works as before.
- Migration 0011 builds two indexes on every event partition at the first
  start of the new `ravn-server`. Event inserts wait while it runs (about
  1.5 s per 700,000 events, measured); agents keep events in their outbox
  meanwhile. When the table is large, upgrade at a quiet moment.

## The control plane follows IdP key rotation ([#215](https://github.com/olafkfreund/ravn-agents/issues/215))

Applies to a `ravn-server` with a JWKS source for the portal
(`RAVN_OIDC_JWKS_URL` or `_FILE`) or for `/ingest`
(`RAVN_INGEST_OIDC_JWKS_URL` or `_FILE`):

- The JWKS is now read when the server starts, every five minutes, and when a
  token names a signing key the server does not know (at most once a minute).
  Keep the JWKS URL reachable from the control plane while it runs, not only
  at the start.
- A restart after a key rotation is no longer needed, and a key the IdP has
  withdrawn stops being accepted within five minutes.
- When the JWKS cannot be read, the keys read last stay in use and the log
  shows `JWKS reload failed; keeping the last good set` every five minutes.
- A JWKS file is re-read on the same schedule.
- A JWKS request ends after five seconds, so a server that starts while the
  IdP does not answer exits with an error.

## Secrets are redacted before inference; two Settings cards removed ([#213](https://github.com/olafkfreund/ravn-agents/issues/213))

No action needed; agents and server can be upgraded in any order.

- Event text is redacted before the agent or the control plane sends it to a
  model: `[REDACTED]` replaces passwords, tokens, keys and the credentials of
  connection strings (see `SECURITY.md` for the list and its limits). An
  explanation may now mention `[REDACTED]`. There is no switch. The stored
  event and the portal still show the original text.
- A Kubernetes log line longer than 512 characters is stored with a `…` at
  its end.
- The **Inference Engine** card of the Settings page and the settings
  `inference_enabled`, `inference_endpoint` and `inference_model` are gone.
  They never had an effect: the control plane takes its endpoint from
  `RAVN_INFERENCE_*`, as before. A `settings.json` that still holds them
  loads, and loses them at the next save.
- The **Infrastructure Resource MCP Lookups** card and its list, which was
  kept in the browser only, are gone. Nothing read the list.
- The **Documentation & Wiki Sources** card is unchanged.
- Rolling back needs no step.

## Agent silence events ([#212](https://github.com/olafkfreund/ravn-agents/issues/212))

Before you upgrade the control plane, delete the agents you have
decommissioned (`DELETE /api/agents/{id}`): each agent that is already
offline raises one event, one window after the new version starts.

- The control plane stores an `agent went silent: <host>` event (source
  `ravn_internal`, severity `error`) when an agent that sends heartbeats
  reports nothing, neither a heartbeat nor an event, for
  `RAVN_AGENT_SILENT_SECS`. It stores `agent is back: <host>` (`notice`) when
  the agent reports again. Both are ordinary stored events: the portal's event
  list, the live feed and the MCP tools show them.
- `RAVN_AGENT_SILENT_SECS` is a control-plane setting. The default is `300`;
  `0` turns the events off; any other value below `60` is read as `60`. Keep
  it at least four times the largest `RAVN_HEARTBEAT_SECS` (default `15`) of
  your agents, or an agent raises both events over and over.
- Nothing is raised in the first window after the control plane starts, or
  while NATS or the database is down: a replica calls an agent silent only
  after it has been able to hear heartbeats for a whole window. A silent agent
  is then reported late, not lost.
- Publishers that never send a heartbeat (the Kubernetes controller and node
  agent, `ravn-k8s`) are not covered.
- The event never starts a remediation, and a template whose `source` is
  `ravn_internal` no longer matches any event.
- The migration adds the column `agents.silent_since`. A control plane of the
  previous version that is already running keeps working beside it, but does
  not start again on the migrated database.

## Event retention and daily partitions ([#211](https://github.com/olafkfreund/ravn-agents/issues/211))

`ravn-server` now deletes old events. Read this before you upgrade the server:

- The server removes events older than `RAVN_EVENT_RETENTION_DAYS` days; the
  default is `30`. `0` keeps events forever. A value that is not a whole
  number stops the server at startup. Set it before the upgrade, or within
  the window after it, to keep more.
- Days are whole UTC days on `occurred_at`: with
  `RAVN_EVENT_RETENTION_DAYS=N`, an event is removed between `N` and `N + 1`
  days after it occurred. The server checks at startup and every hour, by its
  own clock: a server that starts with the clock set ahead removes events
  early.
- Migration `0009_event_partitions.sql` runs at the first start. It deletes
  nothing: the events stored so far become one partition. All of it is removed
  in one step `N` days after the upgrade (with the default: 30 days after the
  upgrade, every event from before the upgrade goes at once). While the
  migration runs, `events` is locked; allow about one second per million
  events.
- From then on events are stored in one partition per day
  (`events_pYYYYMMDD`, created two days ahead) and expired days are dropped.
  Events whose date has no partition (a late delivery, a wrong clock) are
  stored in `events_default`, and removed from there when they are older than
  the window.
- With `0`, or a window of years, the daily partitions add up, and reading one
  event by id or the newest events gets slower: with 900 partitions about 0.1
  to 0.2 seconds per query, and close to a second for the first one on a
  connection.
- Remediation records, commands, transitions and the control audit are not
  touched.
- The database user must own the `events` table; it does when the server ran
  its own migrations. Detach partitions that you attached to `events` yourself
  before the upgrade: where one overlaps a new partition, the migration fails
  and the server does not start, or the hourly check fails and removes
  nothing.
- NixOS: `systemd.services.ravn-server.environment.RAVN_EVENT_RETENTION_DAYS = "90";`.
- Log lines: `event partition created`, `expired event partition dropped`,
  `event partition maintenance failed` (the server tries again an hour later).
- Rolling back: keep the migration file, as under "Rolling back" below. The
  older server stores events in the partitions that exist and in
  `events_default`, and removes nothing. Dropped events come back only from a
  database backup.
- Restoring a backup: the server removes what is older than the window again
  as soon as it starts. To keep restored events that are older, set
  `RAVN_EVENT_RETENTION_DAYS=0`, or enough days, before you start the server
  on the restored database.

## Pending proposals expire ([#208](https://github.com/olafkfreund/ravn-agents/issues/208))

- **A pending proposal expires** when it is older than
  `RAVN_PROPOSAL_TTL_SECS` (default `3600`, minimum `60`, maximum
  `315360000`, which is ten years; a smaller or larger value is replaced by
  that bound). The server marks it `expired` within a minute, adds an
  `expired` entry by `system` to its history and frees the fault, so its
  next occurrence is proposed again. Nothing is run.
- **First start after the upgrade:** every pending proposal already older
  than the limit expires. Decide them first, or start with a larger limit.
- **A fault that fires once**, such as a unit that stays failed, is not
  proposed again after its proposal expires. Restart the unit by hand, or
  let it fail again.
- **A freeze does not stop the clock.** While the fleet is frozen, approve
  answers 423 and pending proposals still expire. After a freeze longer
  than the limit there is nothing left to approve; a fault is proposed
  again when it next fires.
- **Approve answers 409** with the reason when the proposal has expired, or
  when its template's `version` changed since it was proposed (reject it
  and wait for a new proposal). Reject answers 409 for an expired proposal.
- **Upgrade every server replica, the portal and `ravn-mcp` together.**
  There is no database migration. A server from before this change cannot
  read an expired record and answers 500 on `GET /api/remediations`.
- **Rolling back:** before starting the older server, rewrite expired
  records:

  ```sql
  UPDATE remediation_records
     SET decision_state = 'rejected',
         decision_json  = jsonb_build_object('decision', 'rejected', 'by', 'system:expiry',
                                             'at', decision_json -> 'at', 'reason', 'expired')
   WHERE decision_state = 'expired';
  ```

## CORS allow-list ([#210](https://github.com/olafkfreund/ravn-agents/issues/210))

`ravn-server` no longer sends `Access-Control-Allow-Origin: *`; by default it
sends no CORS headers. The shipped portal needs none (nginx and the Vite dev
server proxy the API on the portal's origin), so most installs need no action.

A browser page on another origin that calls the API (a portal build served
elsewhere, a custom dashboard) stops working until its origin is listed:

```sh
RAVN_CORS_ORIGINS=https://portal.example.com,http://localhost:5173
```

- Write each origin exactly as the browser shows it: scheme, host and port,
  lower case, no trailing slash, no default port (`:443`, `:80`).
- A wildcard or any other value stops the server at startup with an error
  naming the entry.
- Cookies are never allowed; the bearer token is sent as before.
- On NixOS:
  `systemd.services.ravn-server.environment.RAVN_CORS_ORIGINS = "https://portal.example.com";`.
- Agents, `curl` and the MCP server are not affected.

## Agents back off on 429 and 503 ([#206](https://github.com/olafkfreund/ravn-agents/issues/206))

No action needed; agents and server can be upgraded in any order.

- `ravnd` (HTTP) and the Kubernetes agents (HTTP ingest) stop sending when the
  control plane, or a proxy in front of it, answers `429` or `503`, and wait
  1 s to 60 s before the next request. A `Retry-After` given in seconds is
  honoured up to 60 s.
- The agent log shows `control plane overloaded; backing off` with
  `retry_in_secs`.
- Events raised meanwhile queue in the outbox (`RAVN_BUFFER_MAX`) and can
  arrive up to 60 s after the control plane has recovered.
- An entry the control plane keeps answering `503` (it could not store it)
  stays queued and is tried again. On an agent that delivers nothing else in
  between, the wait for that entry grows to 30 to 60 s, and an event raised
  during the wait is sent when it ends: up to 60 s late although the control
  plane is healthy. The log line above repeats for as long as this lasts.
- An agent sees `429` when it sends faster than the server's
  `RAVN_INGEST_RATE_LIMIT_CAPACITY` (`100`) and
  `RAVN_INGEST_RATE_LIMIT_REFILL_RATE` (`10` per second) allow, typically while
  it drains a backlog after an outage.

## The control-plane unit denies `@resources` ([#207](https://github.com/olafkfreund/ravn-agents/issues/207))

Hosts that run the control plane from `dist/systemd/ravn-server.service`:
install the new unit and restart.

```bash
sudo install -m 644 ravn-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl restart ravn-server.service
```

The old unit's line `SystemCallFilter=~@privileged ~@resources` did not
deny `@resources`: systemd ignored the second token and logged
`System call ~@resources is not known, ignoring.` The new unit denies those
calls, as the NixOS module always has. `ravn-server` does not use them.
NixOS, Docker Compose and Kubernetes installs need no action.

`install` replaces the unit file: move edits made in it to a drop-in
(`systemctl edit ravn-server.service`) first. A drop-in whose `ExecStart=`
runs the server through `nice`, `taskset`, `chrt` or `ionice` now ends in
`status=31/SYS` and a restart loop; set `Nice=`, `CPUAffinity=`,
`CPUSchedulingPolicy=` or `IOSchedulingClass=` instead. To go back, install
the previous unit file, reload and restart.

## Kubernetes agents queue events ([#202](https://github.com/olafkfreund/ravn-agents/issues/202))

Upgrade the **server before the agents** (`ravn-server` marks 400/413/422
rejections on `/ingest` so publishers can drop malformed events instead of
retrying them):

- Apply the updated Helm chart or Kubernetes manifests with the new image so
  both `ravn-controller` and `ravn-node-agent` mount the `outbox` `emptyDir`
  volume (`128Mi`) at `/var/lib/ravn` and set
  `RAVN_BUFFER_PATH=/var/lib/ravn/outbox.db`. Without the volume, the agents
  fall back to an in-memory queue and log a warning.
- The queue is lost when the pod is deleted or rescheduled.
- NATS mode stays at-most-once: an entry leaves the queue once it is written
  to the NATS connection, so a NATS server that fails before reading it, or a
  failure past the NATS server, still loses the event.
- After an outage, queued events can arrive out of order; each keeps its own
  `occurred_at`.
- When the outbox exceeds `RAVN_BUFFER_MAX` (`10000`), the oldest entries are
  dropped with a warning.
- Agent logs now say `queued` instead of `published` when an event enters the
  outbox.
- Without `RAVN_CONTROLLER_ID` (`clusterAgentId`), an event queued before a
  container restart arrives under the previous container's generated id.

## Outbox-first event delivery ([#190](https://github.com/olafkfreund/ravn-agents/issues/190))

Upgrade the **server before the agents**:

- `ravnd` now writes every event to its SQLite outbox first, sends alerts before
  running local inference, and re-publishes the same message when an explanation
  is ready. An old server ignores the follow-up and repeats side effects.
- HTTP publishing is acknowledged after storage and retried; `nats://` and
  `ws://` remain at-most-once (the flush, or the socket write, is the only
  signal, and a failed insert drops the event), and `ravn-k8s` publishers do
  not retry *(changed by #202: `ravn-k8s` now queues and retries via the
  outbox)*.
- When the outbox exceeds `RAVN_BUFFER_MAX` (10000), the oldest entries are
  dropped with a warning.

## Bounded remediation list, circuit breaker, and task concurrency ([#193](https://github.com/olafkfreund/ravn-agents/issues/193))

- **`GET /api/remediations` paging:** now returns at most 100 records by default
  (clamped to `1–500` via `limit`), newest first. Pass `before=<proposal_id>`
  to page older records and `pending=true` to return only undecided proposals.
- **Upgrade the portal and `ravn-mcp` with the server:** older ones read only
  the newest 100 records, so a pending proposal behind those is missing from the
  portal's approval queue and `ravn-mcp` refuses to approve it.
- **Database migration:** `0008_remediation_list_index.sql` adds
  `rem_created_id_idx` on `(proposal_created_at DESC, proposal_id DESC)`. It
  runs automatically at server start.
- **Circuit breaker cap:** the in-memory breaker table now tracks at most
  10,000 `(host, template)` pairs (and hosts up to 253 bytes). When full or
  oversized, it fails closed to `approve` and increments
  `ravn_circuit_breaker_overflow_total`.
- **Per-event task bounds:** `prepare` is capped at 8 concurrent tasks (waiting
  for a free slot) and `explain` is capped at 4 concurrent tasks (skipping when
  saturated and incrementing `ravn_explanation_errors_total`).

## Readiness probe status and checks ([#191](https://github.com/olafkfreund/ravn-agents/issues/191))

`GET /ready` now returns HTTP `503` (previously `200` with `ready: false`)
when any check fails. The five checks reported in `checks` are:

- `database` (`SELECT 1` within 2 s)
- `nats` (connected)
- `ingest` (NATS ingest subscriber running)
- `heartbeats` (NATS heartbeat subscriber running)
- `control_refresh` (control-plane refresh loop running)

Because `nats` is required, a NATS outage makes every replica unready. Use
`/health` for liveness and restarts, and `/ready` only to route traffic.

Expect a short `503` right after start, until both NATS subscriptions are in
place. The `database` check uses the server's connection pool, so a pool with
every connection busy for more than 2 s also reports `database: false`.

## Fixed `ravnd` user and failed-unit tap retry ([#201](https://github.com/olafkfreund/ravn-agents/issues/201))

Hosts that run `ravnd` from `dist/systemd/ravnd.service` need the static
`ravnd` system user. Stop `ravnd` first so the name does not resolve to the
transient user while creating it:

```bash
sudo systemctl stop ravnd.service
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin ravnd
# Install the new unit and binary, then:
sudo systemctl daemon-reload
sudo systemctl start ravnd.service
```

systemd re-owns `/var/lib/ravn-agent` on the next start; nothing needs to be
migrated.

- The failed-unit tap now retries instead of exiting, logs
  `failed-unit tap stopped; retrying`, and raises one
  `failed-unit detection is down` event per outage.
- The systemd unit now denies `@resources` syscalls (`SystemCallFilter=~@privileged @resources`).
- On NixOS, the module creates the `ravnd` user automatically and the service's
  UID changes once on the next rebuild.

## Kubernetes executor enrollment ([#179](https://github.com/olafkfreund/ravn-agents/issues/179))

The Kubernetes executor now enrolls with the control plane and pulls commands
over HTTP instead of subscribing to NATS:

- Set `clusterAgentId` (matching `RAVN_CONTROLLER_ID`), `executor.controlPlaneUrl`
  (`RAVN_ENROLL_ENDPOINT`), and create the `ravn-executor-enroll` Secret with
  the control plane's `RAVN_ENROLL_TOKEN`.
- `RAVN_VERIFYING_KEY`, `RAVN_VERIFYING_KEY_FILE`, and `executor.signingKeyFile`
  (and the old signing-key Secret) are removed; the executor receives its
  keyring from enrollment.

## Event identity binding and authenticated publishing ([#178](https://github.com/olafkfreund/ravn-agents/issues/178))

### Upgrade order

Upgrade the **server first, then the agents**:

- Old `ravnd` binaries reject `http://` and `https://` in `server.url`.
- A server with `/ingest` auth (`RAVN_INGEST_OIDC_ISSUER` or
  `RAVN_INGEST_TOKENREVIEW_URL`) refuses to start without `RAVN_INGEST_ALLOW`.

### `RAVN_INGEST_ALLOW` for `/ingest`

Set `RAVN_INGEST_ALLOW` whenever Kubernetes ingest auth is configured:

```bash
RAVN_INGEST_ALLOW="system:serviceaccount:ravn-system:ravn-controller=prod;system:serviceaccount:ravn-system:ravn-node-agent=*"
```

Entries are separated by `;`, and each entry is split at the first `=` into a
ServiceAccount `sub` and a comma-separated list of allowed hosts (`*` allows any
host). Events for an unlisted `sub` or host, a nil `agent_id`, or an
already-enrolled `agent_id` are refused with `403`, unless that exact id is
listed for the `sub` as described below.

**With `ravn-k8s-executor` and `/ingest` auth**, the executor enrolls under the
cluster id the controller publishes with (`RAVN_CONTROLLER_ID`, Helm
`clusterAgentId`). Add `id:<cluster-uuid>` to the controller's entry, or its
events are refused with `403` once the executor has enrolled:

```bash
RAVN_INGEST_ALLOW="system:serviceaccount:ravn-system:ravn-controller=prod,id:<cluster-uuid>"
```

The entry still needs at least one host. `*` never allows an enrolled id.

### NATS password

`ravn-server` and `ravn-k8s` now read `NATS_USER` together with `NATS_PASSWORD`
or `NATS_PASSWORD_FILE` (both or neither; one without the other is a startup
error). `ravnd` has no NATS password option.

- The quickstart compose file no longer publishes ports `4222` or `18222` and
  requires `NATS_PASSWORD` in the environment.
- Host agents using the quickstart must switch `server.url` from `nats://` to
  `http://` or `https://` (the final URL, without redirects).

### One-time agent re-enrollment and hostname changes

`ravnd` now persists its enrolled UUID in `<cred_dir>/agent-id` and uses it when
`RAVN_AGENT_ID` is unset.

- **One-time re-enrollment:** agents enrolled before this release have no
  `agent-id` file, so they re-enroll once on upgrade. Keep the bootstrap token
  configured during the upgrade. An agent without `RAVN_AGENT_ID` enrolls under
  a new ID and leaves a stale entry in the agent registry; delete it
  (`DELETE /api/agents/{id}` with the admin token). If the bootstrap token was
  already removed, the agent cannot re-enroll and HTTP publishing gets `403`
  (events stay buffered).
- **Hostname change:** HTTP publishing checks that the event `host` matches
  the enrolled agent's registered host. If a host agent changes hostname, it
  receives `403` until you remove `<cred_dir>/agent-id` so it can re-enroll.

## Command trust chain ([#177](https://github.com/olafkfreund/ravn-agents/issues/177), [#180](https://github.com/olafkfreund/ravn-agents/issues/180))

### Wire compatibility

| Mix | Behaviour |
| --- | --- |
| old agent, new server | Ignores the new fields; works as before. |
| new agent, old server | Commands verify as before; a changed keyring is refused with a warning. |
| new actuator, old agent | Works, given `RAVN_AGENT_ID` and a trusted keyring source. |

### Upgrade order

1. On each host, set a stable `RAVN_AGENT_ID` (UUID) on both `ravnd` and
   `ravn-actuator`, and make sure any `RAVN_COMMAND_KEYRING` file is root-owned
   (`uid 0`, mode `0644` or `0600`).
2. Upgrade the control plane.
3. Upgrade `ravnd` and `ravn-actuator`. A hand-installed
   `ravn-actuator.service` must be updated too: it needs
   `StateDirectory=ravn-actuator` and `StateDirectoryMode=0700` for the replay
   ledger, or the actuator exits at start.
4. Only then rotate keys, using the pre-publish → cut over → retire procedure in
   [Key Rotation Runbook](./key-rotation-runbook.md).

A host that previously enrolled under a different, generated id must have
`agent-token` and `agent.crt` removed so that it enrolls again.

## MCP server modernization ([#182](https://github.com/olafkfreund/ravn-agents/issues/182))

- **Upgrade the control plane before `ravn-mcp`.** A new `ravn-mcp` talking to
  an older control plane gets `404` from `get_event`.
- **`--token` removed.** Pass `--token-file PATH` or set `RAVN_MCP_TOKEN`
  instead. Passing `--token` on the command line exposed the bearer token in
  the process list and now exits with a usage error.
- **`approve_remediation` requires `confirm`.** Callers must pass
  `confirm: {"action": "...", "host": "..."}` matching the pending proposal's
  action and host.
- **Wrapped array tool results.** `list_agents`, `list_recent_events`, and
  `list_remediation_proposals` now return JSON objects (`{"agents": [...]}`,
  `{"events": [...]}`, `{"proposals": [...]}`) instead of bare arrays.

## Trust-chain hardening ([#169](https://github.com/olafkfreund/ravn-agents/issues/169))

### Stop-the-world upgrade: durable commands and audit history

This release adds database migration 0007. Do not do a rolling upgrade: an
older replica writing to the migrated database would change records without
recording them in the history.

1. Back up the database ([Backup and Restore](./operations-backup.md)).
2. Stop approving, and wait one command TTL (`RAVN_COMMAND_TTL_SECS`, default
   300 seconds) so agents can finish. Commands issued by the old server are not
   carried over: a result reported for one after the upgrade is refused (403)
   and the proposal stays approved with no result.
3. Then stop every server replica.
4. Start the new server. It runs the migration before it serves.
5. Start the other replicas.

The migration stops with an error, and the server does not start, if
`remediation_records` holds a duplicated `proposal_id`. Resolve the duplicates,
then start again. Pending proposals are kept, and existing records get history
entries with the actor `backfill`.

What changes:

- **Approved commands are stored in Postgres** and survive a restart. An agent
  receives a command on every poll until it reports a result or the command
  expires. Set `RAVN_COMMAND_KEY`: with the default ephemeral key, outstanding
  commands are closed as `unverifiable` when the server restarts.
- **Approve and reject** answer 404 for an unknown proposal, 409 if it was
  already decided, 423 while the fleet is frozen, and 500 on a database error.
- **History is append-only.** Every state change is recorded with its actor and
  readable at `GET /api/remediations/{id}/transitions`. The database rejects
  updates, deletes and truncation of the history tables. A second result for a
  command is recorded but does not replace the first.

### `RAVN_REMEDIATION_AUTO` only sets the initial value

The auto-remediation switch is now stored in the database. On the first start of
the new server, `RAVN_REMEDIATION_AUTO` seeds it; after that the stored value
wins, and the server logs a message if the variable disagrees. Changing the
variable no longer turns auto-remediation on or off. Use the portal's Settings
page or `PUT /api/control` (admin):

```bash
curl -X PUT http://127.0.0.1:8080/api/control \
  -H "Authorization: Bearer $RAVN_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"auto_remediation": false}'
```

`{"freeze": true}` freezes the fleet: approvals answer 423, agents receive no
commands, and nothing is auto-approved, until you send `{"freeze": false}`. A
freeze does not recall a command an agent has already received. Changes are
audited with their actor. Other replicas pick up the auto switch within 5
seconds; approval, auto-approval and delivery check the freeze in the database,
and auto-approval checks the switch there too.

### The API refuses to start without authentication on a public address

`ravn-server` now exits at startup when it binds a non-loopback address
(for example `RAVN_BIND=0.0.0.0:8080`) and no authentication is configured.
Before, anyone who could reach the port could approve a remediation.

Fix it with one of:

- an admin and/or viewer token: `RAVN_ADMIN_TOKEN` / `RAVN_VIEWER_TOKEN`, or
  the file variants `RAVN_ADMIN_TOKEN_FILE` / `RAVN_VIEWER_TOKEN_FILE`
  (NixOS: `services.ravn.controlPlane.adminTokenFile` / `viewerTokenFile`,
  delivered as systemd credentials);
- portal user OIDC (`RAVN_OIDC_ISSUER` and a JWKS source);
- binding to loopback (`127.0.0.1` or `[::1]`) behind a reverse proxy;
- for a development stack only, `RAVN_INSECURE_NO_AUTH=1`
  (NixOS: `insecureNoAuth = true`). The server logs a warning at startup and
  every 10 minutes while it is set.

Clients must then send the token as `Authorization: Bearer <token>`:
`ravn-mcp` and scripts. Agents use their own token (next section). When OIDC is
off, the portal asks for the token; rebuild the portal image (`docker compose
up -d --build`) to pick up this change.

The NixOS module asserts the same rule at evaluation time. The quickstart
compose file now requires `RAVN_ADMIN_TOKEN` in the environment; the dev and
air-gapped demo compose files set `RAVN_INSECURE_NO_AUTH=1`.

### Agents use their own API token

Enrollment now also issues each agent its own API token. `ravnd` stores it as
`agent-token` (mode 0600) next to its certificate and presents it on the
command routes: `GET /agents/{id}/commands`, `POST
/agents/{id}/commands/{cmd}/result` and `GET /command-keys`. On an
authenticated server those command routes accept only the matching agent's
token. The admin and viewer tokens and portal users get 403 there.
`/command-keys` stays readable by every authenticated caller.

- **Agents must enroll to receive commands from an authenticated server.**
  Configure the server's enrollment CA and bootstrap token (`RAVN_CA_CERT`,
  `RAVN_CA_KEY`, `RAVN_ENROLL_TOKEN_FILE`) and the agent's enrollment
  endpoint and bootstrap token. A server without auth (loopback or
  `RAVN_INSECURE_NO_AUTH=1`) keeps accepting any caller.
- **Re-enrolling an agent needs its current or pending next token.** `/enroll`
  for an agent ID that already has a token also requires `X-Ravn-Agent-Token`
  or the pending `X-Ravn-Next-Agent-Token` header; `ravnd` sends them. Each
  enrollment rotates the token.
- **Lost token.** Delete the agent (`DELETE /api/agents/{id}` with the admin
  token). That clears its token; the agent then enrolls again
  with the bootstrap token.
- **Limit.** The bootstrap token alone enrolls any agent ID that has no token
  yet: a new ID, an agent known only from its events, every agent before it
  first enrolls on the new server, and an agent deleted to recover a lost
  token. Agent IDs are visible to viewers. Whoever enrolls such an ID first
  gets its commands, and the real agent is then refused (401) until an admin
  deletes the agent. Keep the bootstrap token secret, enroll the fleet
  promptly after the upgrade, and rotate the bootstrap token once it has
  enrolled.
- **Recovery from lost enrollment responses.** New agents keep
  `agent-token.next` and recover at their next start. Agents locked out before
  the upgrade, or older binaries, still need `DELETE /api/agents/{id}`.
- **Bearer auth hardening.** Invalid bearer tokens are limited per source
  address (429), denied-request warnings are rate-limited, and
  `?access_token=` is accepted only on `/ws/events`. Behind a reverse proxy,
  ingress or NAT, every client shares one limit: a single client sending a
  little over one bad token per second gets agents with valid tokens 429 too,
  until it stops.

**Upgrade order** for a fleet whose agents use `RAVN_API_TOKEN`:

1. Upgrade the server with `RAVN_LEGACY_AGENT_AUTH=1`. The admin token keeps
   working on the command routes, with a warning per agent per hour.
2. Upgrade the agents and give them enrollment config. An agent that has a
   certificate but no token enrolls once at startup to get one.
3. Remove `RAVN_LEGACY_AGENT_AUTH` once the warnings stop.

An agent whose token is refused with 401 (for example after a server
rollback) retries that call once with `RAVN_API_TOKEN` and logs a warning.

### Only `safe` templates auto-execute

A policy rule with `decision = "auto"` now takes effect only for the `safe`
tier. An `auto` rule for `guarded` or `dangerous` is downgraded to `approve`
(a human must approve) and the server logs a warning for it at policy load.
This matches the documented behaviour; a policy that relied on auto-approving
`guarded` templates will now queue them for approval.

### Integration secrets are no longer returned by the API

`GET /api/settings` returns `__redacted__` in place of stored Backstage,
Confluence and Notion tokens; sending `__redacted__` back on `PUT` keeps the
stored value. `settings.json` is rewritten atomically with mode `0600`. The
unused `auto_remediation` and `risk_tier` settings fields were removed; old
files still load. An existing `settings.json` keeps its old mode until the next save:
run `chmod 600 settings.json` (or save the settings once) after upgrading.

### Rolling back

Revert the code but **keep every migration file**, and rebuild: the server
refuses to start if a migration already applied to the database is missing from
the binary. So a release built before these migrations will not start against
the migrated database. The migrations only add, so the reverted code ignores the
new columns and tables.

- **Reverting the durable-command release:** first freeze with `PUT
  /api/control`, wait one command TTL so no command is outstanding, then stop
  every replica and start the reverted server. The reverted server ignores the
  freeze and reads `RAVN_REMEDIATION_AUTO` again, so set it as you want it.
  Proposals approved but never executed stay approved with no result; a fault
  that recurs produces a new proposal.
- **Upgrading again after that:** proposals decided by the reverted server can
  leave a claim behind that stops the same fault being proposed again. Before
  starting the new server, remove stale claims:

  ```sql
  DELETE FROM pending_faults p WHERE NOT EXISTS (
    SELECT 1 FROM remediation_records r
    WHERE r.proposal_id = p.proposal_id AND r.decision_state = 'pending');
  ```
- **Reverting agent tokens:** agents get 401 from a reverted server, retry once
  with `RAVN_API_TOKEN`, and keep working.
