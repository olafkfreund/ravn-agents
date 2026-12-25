---
status: approved
issue: 214
author: olafkfreund
intent: intent/2026-12-25-214-backup-restore.md
---

# Spec: a documented, tested backup and restore for the database and the keys

## Need (proven)

Every command ran on 2026-12-25 on `main` at `fbbc052`, with throwaway
containers and throwaway keys. The key ids shown are public halves.

1. **No procedure exists.**
   `grep -rnIl -E 'pg_dump|pg_restore' --exclude-dir=target --exclude-dir=.git .`
   prints nothing and exits 1. `grep -rnIi 'back up\|backup' docs/*.md
   SECURITY.md README.md runbooks/*.md` finds three lines: the gap review,
   `docs/upgrading.md:231` ("Back up the database.") and a mention in the key
   rotation runbook.
2. **The signing key is not persisted by any shipped deployment.**
   `grep -c RAVN_COMMAND_KEY dist/docker-compose/docker-compose.quickstart.yml
   docker-compose.yml nixos/modules/control-plane.nix
   dist/systemd/ravn-server.service docs/host-quickstart.md` prints `0` for
   each. Without the variable the server makes a key in memory at every start
   (`crates/ravn-server/src/command.rs:73-80`).
3. **A lost key is replaced without a warning.** `ravn-server` with
   `RAVN_COMMAND_KEY` on a new path wrote the file with mode `600` and
   `GET /command-keys` gave `active_kid=VI+8DSrmTCQUiTIJ`; a restart gave the
   same id; after `rm` of the file a restart gave `nGWARFqNpSIClSOS`, and with
   `RAVN_LOG=warn` the log holds no line about it (the message `generated new
   command signing key` is at info level).
4. **Agents refuse the new key.**
   `cargo test -p ravn-agent refresh_refuses_unsigned_and_foreign_signed_keyrings`
   passes: a keyring that no pinned key signed is refused
   (`crates/ravn-agent/src/remediation.rs:470-486`). Enrolling again does not
   re-pin either (`crates/ravn-agent/src/enrollment.rs:167-178`, #177). So
   after a loss every agent keeps the old key until its
   `command_keyring.json` is replaced by hand.
5. **The append-only history depends on the database owner.** On a database
   that a non-superuser role `app` owns and migrated,
   `UPDATE control_state_audit SET actor='x'` fails with `control_state_audit
   is append-only`, and after `ALTER TABLE control_state_audit DISABLE TRIGGER
   control_audit_no_change` by the same role the update succeeds.
6. **A dump and restore keeps the schema, the rows and the triggers, and the
   server accepts the restored database.** The live-Postgres tests
   `audit_trail_survives_restart` and
   `control_state_is_durable_audited_and_freezes` ran against a fresh Postgres
   17 (they run the server's migrations); `pg_dump -Fc` of it, restored with
   `pg_restore --exit-on-error` into a second Postgres 17, gave `pg_restore
   exit=0`, 8 rows in `_sqlx_migrations` and 4 in `remediation_transitions`,
   and both tests passed again on the restored copy.
7. **A restore can lose the triggers without an error.** A dump made with
   `pg_dump -Fc --section=pre-data --section=data` restores with exit 0, and
   the restored `control_state_audit` accepts an UPDATE. The same holds for a
   dump of a database whose trigger was disabled (item 5). The prototype of
   the check script fails on both.
8. **The enrollment CA key only signs.** No crate presents or verifies an
   agent certificate: `grep -rn -i 'Identity::from_pem\|\.identity(\|add_client_certificate\|ClientCertVerifier' --include='*.rs' crates`
   finds nothing. Agents authenticate with their own token. A missing
   `RAVN_CA_KEY` file stops the server at start
   (`crates/ravn-server/src/config.rs:543-544`).

9. **The control plane keeps two more pieces of state outside the database.**
   `PUT /api/settings` writes `settings.json` into the working directory of
   the server (`crates/ravn-server/src/api.rs:1173-1175`, a relative path),
   with mode `0600`; it holds the inference settings and the Backstage,
   Confluence and Notion tokens. A missing file means the defaults (the test
   `settings_redact_defaults_have_empty_paths_and_empty_secrets` reads a
   missing path). With `RAVN_KB_DIR`
   set, the server writes one markdown file per fault signature into that
   directory (`crates/ravn-server/src/knowledge.rs:1-27`,
   `crates/ravn-server/src/config.rs:65-68`); no shipped deployment sets it.
10. **The Kubernetes executor pins the keyring like `ravnd`.**
    `crates/ravn-k8s/src/bin/ravn-k8s-executor.rs:59-86` enrolls with
    `enrollment::ensure_enrolled`, loads `remediation::load_pinned_keyring`
    from `RAVN_CRED_DIR` (`/var/lib/ravn-executor`, a PVC) at start and runs
    the same `remediation::run` loop. The PVC is `ravn-executor-state` in the
    Helm chart (`deploy/helm/ravn/templates/executor.yaml:21`) and
    `ravn-k8s-executor-state` in the raw manifests
    (`k8s/rbac/executor-deployment.yaml:14`); the Deployments are
    `ravn-executor` and `ravn-k8s-executor`.

Found on the way, not part of this change (D7): `docs/airgapped-install.md:101-103`
generates the signing key with a flag that does not exist
(`--gen-command-key`: no match in any `.rs` or `.nix` file) and falls back to
`openssl genpkey`, whose PEM output the server refuses (`invalid command
signing key ...: key is not valid base64`, exit at start). Also read, not
run: no shipped deployment sets a working directory or a volume for
`settings.json` (item 9), so the quickstart container keeps it in its own
file system and loses it when the container is recreated.

## Design

### D1. One new page, `docs/operations-backup.md` (O1, O2, O4)

A Jekyll page like `docs/key-rotation-runbook.md` (front matter `layout: page`,
`permalink: /operations-backup/`). Sections, in this order:

1. **What to back up**: one table, a row per piece of state, with where it is,
   whether to back it up and what its loss means.
   - Database `ravn`: back up. It holds the events, the agents and the hashes
     of their tokens, remediation records, queued signed commands and the
     append-only history.
   - Command-signing key (`RAVN_COMMAND_KEY`): back up once and after every
     rotation.
   - Previous public keys (`RAVN_COMMAND_PREVIOUS_KEYS_DIR`): public; keep
     with the configuration.
   - Enrollment CA key and certificate (`RAVN_CA_KEY`, `RAVN_CA_CERT`): back
     up once.
   - Bootstrap token, admin and viewer tokens, NATS password: they live in the
     operator's secret store and can be replaced.
   - Portal settings (`settings.json` in the working directory of the
     server, item 9): optional. The tokens in it belong in the operator's
     secret store; a copy of the file is a secret. Without the file the
     server uses the defaults.
   - Knowledge base (the directory in `RAVN_KB_DIR`, only when set, item 9):
     back up with the database, or keep the directory in git. Its loss costs
     the recorded outcomes that bias later proposals, nothing else.
   - NATS: nothing to back up; it carries messages only.
   - Agent host (`/var/lib/ravn-agent/`: `outbox.db` and `credentials/`;
     `/var/lib/ravn-actuator/`; on Kubernetes the executor's PVC, named
     `ravn-executor-state` by the Helm chart and `ravn-k8s-executor-state` by
     the raw manifests, and the `emptyDir` outboxes): do not back up. A
     rebuilt host enrolls again.
2. **Before the first backup: keep the signing key on disk.** What an unset
   `RAVN_COMMAND_KEY` means (item 2) and the one setting per deployment (D7).
3. **Back up the database** and **back up the keys** (D2, D3).
4. **Check a backup** (D4).
5. **Restore the database**, **restore the keys**, and **after a restore to an
   older state** (D2, D3, D6).
6. **If a key is lost or exposed** (D6).

Two links point to it: `docs/upgrading.md:231` and the "See also" line of
`docs/key-rotation-runbook.md:233`.

### D2. The database: `pg_dump -Fc`, restored into a new empty database (O2)

- Back up with `pg_dump -Fc ravn` (through `docker compose exec -T postgres`
  for compose, `sudo -u postgres` for a local PostgreSQL), then write a
  SHA-256 checksum next to the dump. The dump is taken while the server runs.
- The page says the dump is sensitive (token hashes, signed commands, log
  lines in events) and belongs off the host, encrypted, where the database
  role cannot change it: that copy is the independent record (item 5).
- Restore: stop every server replica; rename the old database to
  `ravn_before_restore` instead of dropping it; create an empty `ravn`;
  `pg_restore --exit-on-error`; start the same server version or a newer one;
  check; drop the renamed database when satisfied. A restore over an existing
  schema fails at the first object (`function "ravn_append_only" already
  exists`), which is why the database must be empty.
- An external or managed Postgres: the provider's backups are fine; the page
  still asks for a `pg_dump` and the check of D4 from time to time.

### D3. The keys: encrypted copies, checked by public values (O2)

- Back up each private key with `age -r "$BACKUP_RECIPIENT" -o <copy>.age
  <key file>`. The recipient's private half is not on the control plane. The
  page names `age` as the example and says any tool that encrypts to an
  offline key, or a secret manager, does the same job.
- No command on the page prints a private key: no `cat`, `echo`, `head`,
  `tail` or `less` on a key file, and no decryption to the terminal.
- Check a copy by decrypting into a private directory on `/dev/shm` and
  comparing public values: the key id of the signing key (the runbook's
  `openssl` lines, cut to 16 characters) against `active_kid` of
  `GET /command-keys`; the SHA-256 of the CA key's public half against the
  one of `ca.crt`. The commands run in a subshell whose exit trap removes
  the directory, also when a command fails or the operator interrupts it.
- Restore with `age -d ... | sudo install -m 0600 -o ravn -g ravn /dev/stdin
  <key path>`, start the server and compare `active_kid` with the id noted at
  backup time.

### D4. `scripts/backup-restore-check.sh` (O3)

Bash, docker and `postgres:17-alpine` only (the image the compose files and CI
already use). It publishes no port and removes its containers at exit.

- **No argument** (CI): start a Postgres, apply
  `crates/ravn-server/migrations/*.sql` in order, insert sample rows into every
  table, `pg_dump -Fc`, restore into a second Postgres, and compare the row
  count of every table and an MD5 of the rows of the audit tables.
- **A dump file** (the operator's drill): restore it into a throwaway Postgres
  and print the row count of every table.
- Both then add one row to each audit table of the restored copy and require
  that UPDATE, DELETE and TRUNCATE each fail with `<table> is append-only` and
  leave the row count unchanged.
- Two guards keep the script in step with later migrations: it fails when the
  tables that carry a `ravn_append_only` trigger are not exactly the ones it
  checks, and when a table has no sample row.

### D5. CI runs the check (O3)

A new job `backup-restore` in `.github/workflows/ci.yml` runs the script with
no argument. It uses `actions/checkout@v4`, which every job already uses.

### D6. Loss, exposure and an older database (O4)

- **Signing key lost.** Start the server with `RAVN_COMMAND_KEY` on the path
  where the key belongs; it makes a new key. Queued commands are closed as
  `unverifiable`. Then on every host: fetch `GET /command-keys` over a trusted
  channel, stop `ravnd`, install the document as
  `<cred_dir>/command_keyring.json`, start `ravnd`; replace the actuator's
  `RAVN_COMMAND_KEYRING` file or `RAVN_COMMAND_PUBKEY` and restart it. The
  Kubernetes executor pins the keyring on its PVC in the same way (item 10):
  write the document to `/var/lib/ravn-executor/command_keyring.json` through
  `kubectl exec` and restart the Deployment. Back up the new key at once.
  Enrolling again does not help (item 4).
- **Signing key exposed**, which includes a backup copy that left the trust
  boundary: never restore it; follow the compromise section of
  `docs/key-rotation-runbook.md`, and re-pin the Kubernetes executor as after
  a loss (the runbook does not name it).
- **CA key lost.** The server does not start while `RAVN_CA_KEY` names a
  missing file. Create a new CA with the commands of the quickstart's Step 1
  and start the server. Enrolled agents keep working, because they
  authenticate with their token (item 8). If a proxy or broker outside Ravn
  trusts `ca.crt`, give it the new one and let each agent enroll again
  (remove `agent.crt` in its credential directory and restart `ravnd`).
- **CA key exposed.** Whoever holds it can sign a certificate for any agent
  id. Nothing in Ravn accepts such a certificate; a proxy that trusts `ca.crt`
  does. Replace the CA as after a loss, and rotate the bootstrap token if it
  was stored next to the key.
- **After a restore to an older state.** Everything recorded after the dump is
  gone. Freeze the fleet with `PUT /api/control` and `{"freeze": true}` before
  approving anything, and compare pending proposals with what already ran on
  the hosts. Agents that enrolled or enrolled again after the dump are
  refused (401): recover them as `docs/upgrading.md` says under "Lost token".

### D7. The shipped deployments are not changed here (O1)

The page tells the operator to set `RAVN_COMMAND_KEY` and how:

- systemd unit: `RAVN_COMMAND_KEY=/var/lib/ravn-server/command.key` in
  `/etc/ravn/server.env`;
- NixOS: `systemd.services.ravn-server.environment.RAVN_COMMAND_KEY =
  "/var/lib/ravn-server/command.key";`
- compose: a key file `secrets/command.key` made with
  `(umask 077; head -c 32 /dev/urandom | base64 > command.key)`, mounted as a
  compose secret like `ca.key`, and `RAVN_COMMAND_KEY: /run/secrets/command_key`.

It also says that the first start with the variable makes a new key, so agents
that enrolled before it must be re-pinned once.

Changing the defaults (the compose file, the unit, a module option, the
quickstart and its CI job) is a deployment change with its own tests. It goes
to a follow-up issue, together with the defect in `docs/airgapped-install.md`.

## Alternatives rejected

- **A section in `docs/key-rotation-runbook.md` or `docs/upgrading.md`.** The
  runbook is about one key; the upgrade notes are a changelog. An operator
  looks for backup under its own name.
- **A volume snapshot or a copy of `pgdata`.** Needs a stopped server or a
  consistent snapshot, is tied to one major version, and cannot be checked by
  restoring into another server as cheaply.
- **WAL archiving and point-in-time recovery.** The right tool when the loss
  of a day is too much, but it is the operator's infrastructure. The page
  names it in one sentence and does not walk through it.
- **Checking the restore in a NixOS VM test.** Needs KVM and runs outside
  `nix flake check`; two containers do the same in 15 seconds on the runner.
- **Running the real server in the check script.** Needs an image build and
  NATS. The migrations are plain SQL, and item 6 shows once that the server
  accepts a restored database.
- **A script that makes the backup.** Three lines of `pg_dump` that differ per
  deployment; a wrapper would hide them. Not asked.
- **Changing the shipped defaults for `RAVN_COMMAND_KEY` here.** See D7.
- **Storing key copies unencrypted "in a safe place".** A copy in plain text
  is an exposure waiting to happen; the runbook already treats a key in a
  backup outside the trust boundary as a compromise.
- **A version-skew policy for agents and server.** The issue mentions that it
  is missing but does not ask for it.

## Risks

- **A wrong command in a key procedure.** It could lose or expose the trust
  anchor. Every command on the page is run before the merge: the database
  ones against the quickstart's Postgres service, the key ones in the key
  drill of the plan, with throwaway keys. The drill fails if anything it
  prints contains private key material.
- **The host-side recovery after a lost signing key is not exercised on a live
  host.** It rests on item 4, on the existing compromise procedure of the
  runbook and on the code that loads `command_keyring.json` at start. The page
  says to try it on one host first. The same holds for the Kubernetes
  executor: its `kubectl` lines are not run on a cluster; the plan runs the
  same shell line in a container of the image's base, as the executor's user
  on a read-only root.
- **The compose setting for `RAVN_COMMAND_KEY` is not run in a built image.**
  The server reads the same file format in item 3; the mount follows the
  existing `ca_key` secret.
- **A false PASS of the check script.** Covered by two red runs: a dump
  without triggers and a dump with a disabled trigger must fail.
- **The script falls behind a later migration.** The two guards of D4 turn
  that into a CI failure.
- **CI time and flakiness.** One more job of about a minute that pulls one
  image the other jobs already pull.
- **The page states defaults that a follow-up will change.** The follow-up
  updates the page in the same change.

## Verification

- **O1.** The page exists with the table of D1;
  `grep -c '^| ' docs/operations-backup.md` counts its rows, and a reviewer
  compares the rows with the list in D1 and the paths in the code
  (`crates/ravn-server/src/config.rs`, `crates/ravn-server/src/api.rs:1173-1175`,
  `crates/ravn-agent/src/config.rs:328-340`,
  `crates/ravn-agent/src/enrollment.rs:28-36`,
  `crates/ravn-k8s/src/bin/ravn-k8s-executor.rs:59-60`).
- **O2.** The database commands run against the quickstart's Postgres service
  (backup, checksum, rename, create, restore, drop). The key drill in the plan
  runs the key commands with throwaway keys and prints `PASS: key drill`; it
  fails when the check of a copy leaves a decrypted key behind.
  `grep -nE '\b(cat|echo|less|head|tail)\b[^|]*(command\.key|ca\.key)' docs/operations-backup.md`
  finds nothing.
- **O3.** `./scripts/backup-restore-check.sh` prints `PASS:
  backup-restore-check`; it prints `FAIL: the restored control_state_audit
  accepted: UPDATE ...` and exits 1 for a dump made without the post-data
  section and for a dump of a database whose trigger was disabled; the CI job
  `backup-restore` is green on the pull request.
- **O4.** The page has the five cases of D6; the executor re-pin drill of the
  plan prints `PASS: executor re-pin drill`;
  `cargo test -p ravn-agent refresh_refuses_unsigned_and_foreign_signed_keyrings`
  and, with a live Postgres,
  `cargo test -p ravn-server -- --ignored unverifiable_on_key_change control_state_is_durable_audited_and_freezes`
  pass, which are the behaviours the procedures rest on; a reviewer reads the
  procedures against `docs/key-rotation-runbook.md` and `docs/upgrading.md`.
