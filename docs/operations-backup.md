---
layout: page
title: Backup and Restore
permalink: /operations-backup/
---

# Backup and Restore

This page lists the state Ravn keeps, says how to back up and restore the
database and the two private keys, and says what to do when a key is lost or
exposed.

In the commands, `<date>` stands for the date in a file name: replace it
before you run a command. `CONTROL_PLANE` and `RAVN_ADMIN_TOKEN` are used as in
the [Key Rotation Runbook](./key-rotation-runbook.md). No command on this page
prints a private key. The key ids and hashes that the checks print are public.

## What to back up

| State | Where | Back up? | If lost |
| --- | --- | --- | --- |
| Database `ravn`: the events, the agents and the hashes of their tokens, the remediation records, the queued signed commands, and the append-only history in `remediation_transitions`, `control_state_audit` and `silence_audit` | The compose volume `pgdata`, the local PostgreSQL of the systemd unit or the NixOS module, or the server in `DATABASE_URL` | Yes, at least daily | The history and the agent registry are gone, and every agent must enroll again |
| Command-signing key | The file named by `RAVN_COMMAND_KEY` | Yes, once and after every rotation | Every agent, actuator and Kubernetes executor must be re-pinned by hand |
| Previous public keys | The directory in `RAVN_COMMAND_PREVIOUS_KEYS_DIR` | They are public: keep them with the configuration | Read them again from `GET /command-keys` before the restart |
| Enrollment CA key and certificate | `RAVN_CA_KEY` and `RAVN_CA_CERT` (quickstart: `dist/docker-compose/secrets/ca.key` and `ca.crt`; NixOS: `enrollment.caKeyFile` and `caCertFile`) | Yes, once | The server does not start until a new CA is set |
| Bootstrap token, admin and viewer tokens, NATS password | Your secret store | There | Make new ones and reconfigure |
| Portal settings: the inference settings and the Backstage, Confluence and Notion tokens | `settings.json` in the working directory of `ravn-server` | Optional: keep the tokens in your secret store, and treat a copy of the file as a secret | The server uses the defaults: enter the settings again in the portal |
| Knowledge base: one markdown file per fault signature, off unless `RAVN_KB_DIR` is set | The directory in `RAVN_KB_DIR` | Yes, with the database, or keep the directory in git | The recorded outcomes that bias later proposals are gone; the server makes the directory again |
| NATS | - | Nothing to back up: it carries messages, and the server keeps its state in the database | - |
| Agent host: `/var/lib/ravn-agent/` (`outbox.db`; `credentials/` with `agent.key`, `agent.crt`, `ca.crt`, `agent-token`, `agent-id`, `command_keyring.json`, `command-ledger`) and `/var/lib/ravn-actuator/` (replay ledger). On Kubernetes: the executor's PVC (`ravn-executor-state` in the Helm chart, `ravn-k8s-executor-state` in the raw manifests) and the `emptyDir` outboxes of the controller and the node agent | On each host or cluster | No | Events not yet sent are gone. Delete the agent (`DELETE /api/agents/{id}`) and let the rebuilt host or executor enroll again |

## Before the first backup: keep the signing key on disk

Without `RAVN_COMMAND_KEY` the server makes a new signing key at every start
and logs `no RAVN_COMMAND_KEY set`. The quickstart compose file, the systemd
unit and the NixOS module do not set it. A key that lives in memory cannot be
backed up, so set the variable first.

systemd unit: add this line to `/etc/ravn/server.env` and restart
`ravn-server`. The server creates the file with mode 0600.

```
RAVN_COMMAND_KEY=/var/lib/ravn-server/command.key
```

NixOS:

```nix
systemd.services.ravn-server.environment.RAVN_COMMAND_KEY = "/var/lib/ravn-server/command.key";
```

Compose: create the key, then add the secret to
`docker-compose.quickstart.yml` the way `ca_key` is added.

```bash
(cd dist/docker-compose/secrets && umask 077 && head -c 32 /dev/urandom | base64 > command.key)
```

```yaml
services:
  ravn-server:
    environment:
      RAVN_COMMAND_KEY: /run/secrets/command_key
    secrets:
      - command_key
secrets:
  command_key:
    file: ./secrets/command.key
```

The first start with the variable makes a new key. Agents that enrolled before
it keep the old one and must be re-pinned once: see
[The signing key is lost](#the-signing-key-is-lost).

The server replaces a missing key file with a new key and does not warn about
it. Note the key id after every start that follows a change, with the first
command under [Back up the keys](#back-up-the-keys).

## Back up the database

The dump is taken while the server runs.

```bash
umask 077   # the dump is readable by you only
# compose
docker compose -f dist/docker-compose/docker-compose.quickstart.yml exec -T postgres \
  pg_dump -U ravn -Fc ravn > ravn-$(date +%F).dump
# local PostgreSQL (systemd unit, NixOS module)
sudo -u postgres pg_dump -Fc ravn > ravn-$(date +%F).dump

sha256sum ravn-$(date +%F).dump > ravn-$(date +%F).dump.sha256
```

The dump holds token hashes, signed commands and log lines. Keep it encrypted
and off the host, where the database role cannot change it. These commands do
not encrypt it: encrypt the copy that leaves the host, for example with
`age -r "$BACKUP_RECIPIENT"` as for the keys below, and decrypt it before a
check or a restore. The owner of the
database can switch the append-only triggers off, and this copy is then the
only independent record of the history. An export of the hash-chained history
with its head kept off the host shows such a change too: see
[Export and check the audit history](#export-and-check-the-audit-history).

An external or managed Postgres has its own backups, and they are fine. Still
take a `pg_dump` from time to time and check it as described below. WAL
archiving is the tool when losing the time since the last dump is too much; it
is not covered here.

## Export and check the audit history

Each of the three history tables has its own hash chain. `remediation_transitions`
records proposals and their transitions, `control_state_audit` records changes
to the auto-remediation and freeze controls, and `silence_audit` records creates,
edits and deletions of silences and maintenance windows. Each row stores the
preceding row's hash and its own hash over that value and its content. The
database computes both on every insert, whoever writes the row. A row that is
changed, removed, added or moved breaks the chain at that row.

An admin exports one table, or the rows of a time range, as JSON Lines or CSV.
Through the API (a viewer token gets `403`):

```bash
curl -fsS -H "Authorization: Bearer $RAVN_ADMIN_TOKEN" -o transitions.jsonl \
  "$CONTROL_PLANE/api/audit/export?table=remediation_transitions&from=2026-12-01T00:00:00Z&to=2027-01-01T00:00:00Z"
```

Or on any host that reaches the database (it needs only `DATABASE_URL`, and
it changes nothing):

```bash
ravn-server audit export --table control_state_audit --format csv > control.csv
```

`from` and `to` are RFC 3339 times; both are optional, and the range is
`from` up to but not including `to`. The export is one unbroken piece of the
chain, in order, at most 100 000 rows; a larger range is refused, so narrow
it. Each record has three fields: `prev_hash` and `hash` (64 hex characters)
and `row`, the row as the JSON text that was hashed. CSV has the header
`prev_hash,hash,row` and always quotes `row`.

Check an export anywhere, with no database and no configuration:

```bash
ravn-server audit verify transitions.jsonl
# ok: 412 rows of remediation_transitions, ids 1..530, after 0000…, head 3f9c…
```

It reads both formats. On the first problem it prints
`FAIL: line <k> (id <id>): <reason>` and exits 1.

Someone who controls the database can rewrite a row and recompute every hash
after it, and the new chain checks as well as the old one. What they cannot
recompute is a head you already hold. So keep the head of each export (the
last `hash`, printed by `audit verify`) off the host, for example with the
backup. Check the next export against it:

```bash
ravn-server audit verify transitions-next.jsonl --expect 3f9c…
```

`--expect` passes only if some row of the new export has that hash: every row
of the export up to the old head is then unchanged. Rows before the export's
first row are not checked, so export from the start of the table to check the
whole history. A range with no rows gives an empty export, and `audit verify`
fails it with `FAIL: no records`.

Before starting a live dump, verify a silence export and save its head off-host.
This ensures the saved head is in the backup even if more silence changes
arrive during the dump. Keep it with the backup, identified as the head for
`silence_audit`. After restoring, set `SILENCE_HEAD` to that value and check
a fresh export from the restored database.

```bash
ravn-server audit export --table silence_audit --format csv > silence.csv
ravn-server audit verify silence.csv --expect "$SILENCE_HEAD"
```

## Back up the keys

```bash
# The key id of the active signing key. It is public: note it with the backup.
curl -fsS -H "Authorization: Bearer $RAVN_ADMIN_TOKEN" "$CONTROL_PLANE/command-keys" | jq -r .active_kid

COMMAND_KEY=/var/lib/ravn-server/command.key   # your RAVN_COMMAND_KEY
CA_KEY=/run/secrets/ravn-ca-key                # your RAVN_CA_KEY
CA_CERT=/etc/ravn/ca.crt                       # your RAVN_CA_CERT
# BACKUP_RECIPIENT is an age public key whose private half is not on this host.
sudo age -r "$BACKUP_RECIPIENT" -o ravn-command-key-$(date +%F).age "$COMMAND_KEY"
sudo age -r "$BACKUP_RECIPIENT" -o ravn-ca-key-$(date +%F).age "$CA_KEY"
cp "$CA_CERT" ravn-ca-$(date +%F).crt          # public
```

The paths are examples for the systemd unit. For compose the three files are
`command.key`, `ca.key` and `ca.crt` in `dist/docker-compose/secrets/`.

`age` is the example. Any tool that encrypts to a key kept off the control
plane does the same job, and so does a secret manager. A copy in plain text is
an exposure.

## Check a backup

A backup that was never restored is not a backup. Do both checks after the
first backup and after every upgrade that adds a migration.

The database:

```bash
sha256sum -c ravn-<date>.dump.sha256
scripts/backup-restore-check.sh ravn-<date>.dump    # ends with: PASS: backup-restore-check
```

The script needs docker and a checkout of the repository. It restores the dump
into a throwaway Postgres 17, prints the row count of every table and removes
the container at exit. `PASS` means that the dump restored without an error and
that `control_state_audit`, `remediation_transitions` and `silence_audit`
refuse UPDATE, DELETE and TRUNCATE. It also verifies the stored hashes and
links for each chain present in the dump. A backup from migration 0019 has
the first two chains. The drill skips the silence hash check for that backup
and still tests its append-only guards.

`PASS` says nothing about the rows: a dump without data passes too. Compare
the printed row counts with the live database. A dump made by a `pg_dump`
newer than 17 may not restore into Postgres 17: set `image` in the script to
your version.

The keys, on the machine that holds the age identity, not on the control
plane:

```bash
(  # a subshell: the trap removes the decrypted keys, also after an error or Ctrl-C
  set -e; umask 077
  tmp=$(mktemp -d -p /dev/shm); trap 'rm -rf "$tmp"' EXIT
  age -d -i "$AGE_IDENTITY" -o "$tmp/signing" ravn-command-key-<date>.age
  { printf '\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20'; base64 -d "$tmp/signing"; } \
    | openssl pkey -inform DER -pubout -outform DER | tail -c 32 | base64 | cut -c1-16
  # must print the key id noted at backup time

  age -d -i "$AGE_IDENTITY" -o "$tmp/ca" ravn-ca-key-<date>.age
  openssl pkey -in "$tmp/ca" -pubout -outform DER | sha256sum
  openssl x509 -in ravn-ca-<date>.crt -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum
  # both lines must print the same hash
)
```

## Restore the database

Do not restore over an existing schema: `pg_restore` stops at the first object.
Restore into a new, empty database and keep the old one until you are
satisfied.

Check the dump first, as under [Check a backup](#check-a-backup). A dump taken
after a trigger was switched off restores without an error and without the
protection of the history, and only that check shows it.

1. Stop every server replica.
2. Rename the old database to `ravn_before_restore`.
3. Create an empty database `ravn`.
4. Restore the dump with `pg_restore --exit-on-error`.
5. Freeze the fleet in the restored database, so that nothing runs before you
   have looked. [After a restore to an older state](#after-a-restore-to-an-older-state)
   says why.
6. Start the server version that wrote the dump or a newer one, never an older
   one. Event retention (#211) drops restored events older than
   `RAVN_EVENT_RETENTION_DAYS` as soon as it starts: to keep them, set it to `0`,
   or enough days, first.
7. Check the result, then drop the renamed database.

Compose:

```bash
# compose
dc() { docker compose -f dist/docker-compose/docker-compose.quickstart.yml "$@"; }
freeze="UPDATE control_state SET \"freeze\" = true, version = version + 1, updated_at = now(), updated_by = 'restore'"
dc stop ravn-server
dc exec -T postgres psql -U ravn -d postgres -c 'ALTER DATABASE ravn RENAME TO ravn_before_restore'
dc exec -T postgres createdb -U ravn ravn
dc exec -T postgres pg_restore -U ravn -d ravn --exit-on-error < ravn-<date>.dump
dc exec -T postgres psql -U ravn -d ravn -c "$freeze"    # must print: UPDATE 1
dc start ravn-server
```

Local PostgreSQL:

```bash
# local PostgreSQL (systemd unit, NixOS module)
freeze="UPDATE control_state SET \"freeze\" = true, version = version + 1, updated_at = now(), updated_by = 'restore'"
sudo systemctl stop ravn-server
sudo -u postgres psql -c 'ALTER DATABASE ravn RENAME TO ravn_before_restore'
sudo -u postgres createdb -O ravn ravn
sudo -u postgres pg_restore -d ravn --exit-on-error < ravn-<date>.dump
sudo -u postgres psql -d ravn -c "$freeze"               # must print: UPDATE 1
sudo systemctl start ravn-server
```

Then check and clean up. For compose, run the `DROP` with
`dc exec -T postgres psql -U ravn -d postgres`.

```bash
curl -fsS "$CONTROL_PLANE/health"
# the portal shows the history up to the dump; then:
sudo -u postgres psql -c 'DROP DATABASE ravn_before_restore'
```

Then read [After a restore to an older state](#after-a-restore-to-an-older-state).

## Restore the keys

If someone else may have read the copy, do not restore it: go to
[The signing key is exposed](#the-signing-key-is-exposed) or
[The CA key is exposed](#the-ca-key-is-exposed).

The key is not written to a disk on the way, and it is not shown:

```bash
age -d -i "$AGE_IDENTITY" ravn-command-key-<date>.age \
  | sudo install -m 0600 -o ravn -g ravn /dev/stdin /var/lib/ravn-server/command.key
```

`age -d` runs on the machine that holds the age identity. When that is not the
control plane, put `ssh <control plane>` in front of `sudo install`: the key
then goes through ssh, and the identity stays where it is. If the decryption
fails, the key file is empty and the server does not start (`invalid command
signing key`): run the command again.

The CA key goes to the path that `RAVN_CA_KEY` reads in the same way (NixOS:
the file named by `enrollment.caKeyFile`). For compose the target is
`dist/docker-compose/secrets/<name>`, owned by the user who runs compose, so
leave out `sudo`, `-o` and `-g`. Then start the server and compare:

```bash
curl -fsS -H "Authorization: Bearer $RAVN_ADMIN_TOKEN" "$CONTROL_PLANE/command-keys" | jq -r .active_kid
# must print the key id noted at backup time; another id means the server made a new key
```

## After a restore to an older state

Everything recorded after the dump is gone. Agents send again only the events
that are still in their outbox.

What was removed or switched off after the dump is back:

- The kill switch and the freeze are in the database. A fleet that was frozen
  after the dump, or whose auto-remediation was switched off after it, is not
  any more.
- An agent that was deleted after the dump, for example a compromised host, is
  registered again, and its token is valid again. Delete it again with
  `DELETE /api/agents/{id}`.

That is why step 5 of the restore sets the freeze in the restored database
before the server starts. The statement does not go through the API, so
`control_state_audit` has no row for it; `GET /api/control` shows `restore` as
`updated_by`.

If the statement did not print `UPDATE 1`, the dump has no control row yet.
Freeze with this call as soon as the server answers. Until then a `safe`
template with an `auto` rule can run on an event that an agent sends again.

```bash
curl -fsS -X PUT "$CONTROL_PLANE/api/control" \
  -H "Authorization: Bearer $RAVN_ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"freeze": true}'
```

Compare the pending proposals with what already ran on the hosts before you
approve anything. Then lift the freeze with the same call and
`{"freeze": false}`.

Agents that enrolled, or enrolled again, after the dump are refused with 401.
Recover them as the upgrade notes say under "Lost token" in
[Agents use their own API token](./upgrading.md#agents-use-their-own-api-token).

## If a key is lost or exposed

### The signing key is lost

Start the server with `RAVN_COMMAND_KEY` on the path where the key belongs. It
makes a new key and closes the queued commands as `unverifiable`.

Agents keep the old key and log `refusing keyring update; keeping pinned
keyring`. Enrolling again does not change that. Every host must be re-pinned
by hand. Do one host first.

```bash
# on a trusted machine
curl -fsS -H "Authorization: Bearer $RAVN_ADMIN_TOKEN" "$CONTROL_PLANE/command-keys" > command-keyring.json
jq -r .active_kid command-keyring.json     # must be the new key id

# on each host
sudo systemctl stop ravnd
# ravnd is the static user of the unit and of the NixOS module; without it, leave out -o and -g
sudo install -m 0644 -o ravnd -g ravnd command-keyring.json /var/lib/ravn-agent/credentials/command_keyring.json
sudo systemctl start ravnd
journalctl -u ravnd --since -5min | grep -E "untrusted or retired key|refusing keyring update"   # no new line
```

`ravnd` reads the file at start only, which is why it is stopped and started.
For the actuator on the same host, follow step 4 of "suspected or confirmed
compromise" in the [Key Rotation Runbook](./key-rotation-runbook.md): replace
the `RAVN_COMMAND_KEYRING` file, set `RAVN_COMMAND_PUBKEY` and restart
`ravn-actuator`.

The Kubernetes executor pins the keyring on its volume like `ravnd`, and it
also reads the file at start only. Helm names the Deployment `ravn-executor`
in the namespace of the release. The raw manifests name it `ravn-k8s-executor`
in `ravn-system`.

```bash
kubectl -n "$NAMESPACE" exec -i deploy/ravn-executor -- sh -c \
  'cd /var/lib/ravn-executor && cat > keyring.new && mv keyring.new command_keyring.json' \
  < command-keyring.json
kubectl -n "$NAMESPACE" rollout restart deploy/ravn-executor
kubectl -n "$NAMESPACE" logs deploy/ravn-executor --since=5m \
  | grep -E "untrusted or retired key|refusing keyring update"   # no new line
```

Then back up the new key.

### The signing key is exposed

This includes a backup copy that left your control. Never restore it. Follow
"suspected or confirmed compromise" in the
[Key Rotation Runbook](./key-rotation-runbook.md): the server gets a new key,
and the exposed one is not kept as a previous key.

No agent takes the new keyring by itself, because the exposed key did not sign
it, and a restart of `ravnd` reads the old pin again. Until a host is
re-pinned, it trusts the exposed key and refuses every command of the new one.
Re-pin every agent, actuator and Kubernetes executor by hand with the commands
under [The signing key is lost](#the-signing-key-is-lost). The runbook does
not name the executor.

### The CA key is lost

The server does not start while `RAVN_CA_KEY` names a missing file. Make a new
CA with the commands of Step 1 of the
[host quickstart](./host-quickstart.md) and start the server.

Enrolled agents keep working. They authenticate with their own token, and
nothing in Ravn checks their certificate. If a proxy or a broker of yours
trusts `ca.crt`, give it the new one and let each agent enroll again. The
agent needs its bootstrap token configured for that.

```bash
sudo systemctl stop ravnd
sudo rm /var/lib/ravn-agent/credentials/agent.crt
sudo systemctl start ravnd       # logs "enrolled; stored mTLS credentials" (there is no mTLS)
```

### The CA key is exposed

Whoever holds the key can sign a certificate for any agent id. Nothing in Ravn
accepts such a certificate. A proxy or a broker that trusts `ca.crt` does.
Replace the CA as after a loss, and rotate the bootstrap token if it was stored
next to the key.

See also: [Key Rotation Runbook](./key-rotation-runbook.md), [Upgrading](./upgrading.md).
