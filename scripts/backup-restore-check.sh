#!/usr/bin/env bash
# Backup and restore check (#214); the procedure is in docs/operations-backup.md.
#
#   scripts/backup-restore-check.sh            dump a throwaway Postgres 17 that holds the
#                                              current schema and sample rows, restore the
#                                              dump into a second one and compare the two
#   scripts/backup-restore-check.sh FILE.dump  restore your own `pg_dump -Fc` backup into a
#                                              throwaway Postgres 17 and print its row counts
#
# Both then prove on the restored copy that each audit table's hash chain
# verifies and that it still refuses UPDATE, DELETE and TRUNCATE. Needs docker.
# The containers publish no port and are removed at exit; no other database is
# touched.
set -euo pipefail
dump=${1:+$(realpath -- "$1")}  # before the cd: a relative path is the caller's
cd "$(dirname "$0")/.."

image=postgres:17-alpine
# The guarded and hash-chained audit tables, in name order.
audit_tables="control_state_audit remediation_transitions silence_audit ticket_audit"
src=ravn-brc-$$-src dst=ravn-brc-$$-dst
work=$(mktemp -d)
trap 'docker rm -fv "$src" "$dst" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
command -v docker >/dev/null || fail "docker is required"

start() {  # start <container>
  docker run -d --name "$1" -e POSTGRES_USER=ravn -e POSTGRES_PASSWORD=throwaway \
    -e POSTGRES_DB=ravn "$image" >/dev/null
  # The image first runs a setup server on the socket only; TCP answers once the real one is up.
  for _ in $(seq 60); do
    docker exec "$1" pg_isready -q -h 127.0.0.1 -U ravn -d ravn && return
    sleep 1
  done
  fail "$1 did not start"
}

sql() {  # sql <container> [psql arguments]; SQL on stdin unless -c is given
  local container=$1; shift
  docker exec -i "$container" psql -X -q -At -v ON_ERROR_STOP=1 -U ravn -d ravn "$@"
}

counts() {  # counts <container>: one "table|rows" line per table
  sql "$1" <<'SQL'
SELECT format('SELECT %L, count(*) FROM %I', tablename, tablename)
  FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename \gexec
SQL
}

preserved_content() {  # digest the histories and durable ticket mappings in stable key order
  local t
  for t in $audit_tables; do
    sql "$1" -c "SELECT '$t', md5(coalesce(string_agg(t::text, ',' ORDER BY id), '')) FROM $t t"
  done
  sql "$1" -c "SELECT 'incident_tickets', md5(string_agg(t::text, ',' ORDER BY incident_id)) FROM incident_tickets t"
  sql "$1" -c "SELECT 'ticket_occurrences', md5(string_agg(t::text, ',' ORDER BY incident_id,seq)) FROM ticket_occurrences t"
}

if [ $# -eq 0 ]; then
  dump=$work/ravn.dump
  start "$src"
  cat crates/ravn-server/migrations/*.sql | sql "$src"
  sql "$src" <<'SQL'
INSERT INTO agents (agent_id, host, agent_token_hash)
SELECT gen_random_uuid(), 'host-' || n, sha256(('token-' || n)::bytea) FROM generate_series(1, 5) n;
INSERT INTO agent_labels SELECT agent_id, 'env', 'check' FROM agents;
INSERT INTO events (id, occurred_at, observed_at, agent_id, host, severity, source, title, payload)
SELECT gen_random_uuid(), now() - n * interval '1 minute', now(), a.agent_id, a.host, 'error',
       'failed_unit', 'unit failed: demo-' || n, jsonb_build_object('kind', 'failed_unit', 'n', n)
  FROM agents a, generate_series(1, 40) n;
INSERT INTO remediation_records
       (proposal_id, proposal_created_at, agent_id, host, template_id, risk_tier, event_id, proposal)
SELECT gen_random_uuid(), occurred_at, agent_id, host, 'restart-unit', 'low', id, '{}'
  FROM events LIMIT 20;
INSERT INTO chat_tokens (token_hash, proposal_id, proposal_created_at, action, approver, expires_at)
SELECT sha256(a.action::bytea), r.proposal_id, r.proposal_created_at, a.action, 'backup-restore-check',
       now() + interval '15 minutes'
  FROM (SELECT * FROM remediation_records LIMIT 1) r CROSS JOIN (VALUES ('approve'), ('reject')) a(action);
INSERT INTO remediation_commands
       (command_id, proposal_id, proposal_created_at, agent_id, envelope, expires_at)
SELECT gen_random_uuid(), proposal_id, proposal_created_at, agent_id, '{}', now() + interval '5 minutes'
  FROM remediation_records;
INSERT INTO pending_faults
SELECT 'fault-' || proposal_id, proposal_id, proposal_created_at FROM remediation_records;
INSERT INTO remediation_transitions (proposal_id, proposal_created_at, kind, actor, detail)
SELECT r.proposal_id, r.proposal_created_at, k.kind, 'backup-restore-check', '{"sample": true}'
  FROM remediation_records r, (VALUES ('proposed'), ('approved'), ('result')) AS k(kind);
INSERT INTO control_state (id, auto_remediation, "freeze", version, updated_by)
VALUES (1, false, false, 3, 'backup-restore-check');
INSERT INTO control_state_audit (actor, old, new)
SELECT 'backup-restore-check', jsonb_build_object('version', n), jsonb_build_object('version', n + 1)
  FROM generate_series(0, 2) n;
INSERT INTO silences (id, kind, matchers, starts_at, ends_at, reason, created_by)
VALUES (gen_random_uuid(), 'silence', '{"host": "host-1"}', now(), now() + interval '1 hour',
        'patching', 'backup-restore-check'),
       (gen_random_uuid(), 'maintenance', '{"labels": {"env": "check"}}', now(),
        now() + interval '1 hour', 'reboot window', 'backup-restore-check');
INSERT INTO silence_audit (actor, silence_id, old, new)
SELECT 'backup-restore-check', id, NULL, to_jsonb(s) FROM silences s;
INSERT INTO silence_audit (actor, silence_id, old, new)
SELECT 'backup-restore-check', id, to_jsonb(s), to_jsonb(s) FROM silences s LIMIT 1;
UPDATE events SET silenced_by = (SELECT id FROM silences WHERE kind = 'silence') WHERE host = 'host-1';
INSERT INTO open_alerts (fingerprint, event_id, occurred_at)
SELECT 'fp-' || id, id, occurred_at FROM events LIMIT 3;
INSERT INTO incidents (id, key, host, title, severity, status, opened_at, last_seen_at,
                       event_count, acknowledged_at, acknowledged_by, resolved_at, resolved_by)
SELECT gen_random_uuid(), 'host-1|FailedUnit:demo-' || n || ':failed', 'host-1',
       'unit failed: demo-' || n, 'error', s, now() - interval '1 hour', now(), 1,
       CASE WHEN s <> 'open' THEN now() END, CASE WHEN s <> 'open' THEN 'backup-restore-check' END,
       CASE WHEN s = 'resolved' THEN now() END, CASE WHEN s = 'resolved' THEN 'auto' END
  FROM (VALUES (1, 'open'), (2, 'acknowledged'), (3, 'resolved')) AS v(n, s);
INSERT INTO incident_events (incident_id, event_id, occurred_at)
SELECT i.id, e.id, e.occurred_at
  FROM incidents i, LATERAL (SELECT id, occurred_at FROM events ORDER BY id LIMIT 2) e;
INSERT INTO incident_tickets (incident_id,sink,api_base,repo,episode_at,due_at,issue_number,state,
                              eligible_seq,consumed_seq,claimed_seq,attempt_id,attempt_count,first_attempt_at,attempt_trigger)
SELECT id,'ops','https://repo.example','org/repo',opened_at,opened_at,
       CASE WHEN status='open' THEN 17 END, CASE WHEN status='open' THEN 'ready' ELSE 'unknown' END,
       1,1,1,gen_random_uuid(),1,opened_at,'age'
  FROM incidents WHERE status IN ('open','acknowledged');
INSERT INTO ticket_occurrences(incident_id,seq,episode,event_id,source,agent_id)
SELECT t.incident_id,1,1,e.id,e.source,e.agent_id FROM incident_tickets t
 CROSS JOIN LATERAL (
    SELECT e.* FROM events e JOIN incident_events l ON l.event_id=e.id AND l.occurred_at=e.occurred_at
     WHERE l.incident_id=t.incident_id ORDER BY CASE WHEN t.state='ready' THEN e.id END, e.id DESC LIMIT 1
 ) e;
INSERT INTO ticket_audit(incident_id,attempt_id,trigger,operation,outcome)
SELECT incident_id,attempt_id,'age','create','claimed' FROM incident_tickets;
INSERT INTO ticket_audit(incident_id,attempt_id,trigger,operation,outcome,issue_number)
SELECT incident_id,attempt_id,'age','create',CASE WHEN state='ready' THEN 'sent' ELSE 'unknown' END,issue_number
  FROM incident_tickets;
SQL
  # A later migration that adds a table or an append-only table must extend this script.
  guarded=$(sql "$src" -c "SELECT string_agg(DISTINCT c.relname, ' ' ORDER BY c.relname)
      FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_proc p ON p.oid = t.tgfoid
     WHERE p.proname = 'ravn_append_only'")
  [ "$guarded" = "$audit_tables" ] ||
    fail "append-only tables are '$guarded', this script checks '$audit_tables': update audit_tables"
  chained=$(sql "$src" -c "SELECT string_agg(DISTINCT c.relname, ' ' ORDER BY c.relname)
      FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_proc p ON p.oid = t.tgfoid
     WHERE p.proname = 'ravn_audit_chain'")
  [ "$chained" = "$audit_tables" ] ||
    fail "chained tables are '$chained', this script checks '$audit_tables': update audit_tables"
  counts "$src" > "$work/src.counts"
  if empty=$(grep '|0$' "$work/src.counts"); then
    fail "no sample rows in: $(echo "$empty" | cut -d'|' -f1 | tr '\n' ' '): add some above"
  fi
  preserved_content "$src" > "$work/src.audit"
  docker exec "$src" pg_dump -U ravn -Fc ravn > "$dump"
else
  [ -r "$dump" ] || fail "cannot read $dump"
fi

start "$dst"
docker exec -i "$dst" pg_restore -U ravn -d ravn --no-owner --no-privileges --exit-on-error < "$dump"
counts "$dst" > "$work/dst.counts"
if [ $# -eq 0 ]; then
  diff "$work/src.counts" "$work/dst.counts" || fail "row counts differ after the restore"
  preserved_content "$dst" | diff "$work/src.audit" - || fail "history or ticket mappings differ after the restore"
  echo "ok: $(wc -l < "$work/dst.counts") tables restored, row counts and audit rows match"
else
  echo "restored $dump; rows per table:"
  cat "$work/dst.counts"
fi

# A supplied backup taken before 0021 has no ticket table.
if [ -z "$(sql "$dst" -c "SELECT to_regclass('ticket_audit')")" ]; then
  audit_tables=${audit_tables% ticket_audit}
else
  sql "$dst" -c "INSERT INTO ticket_audit(incident_id,attempt_id,trigger,operation,outcome)
    VALUES(gen_random_uuid(),gen_random_uuid(),'age','create','claimed')"
fi

# Recompute every row_hash and check each link to the row before.
for t in $audit_tables; do
  if [ -z "$(sql "$dst" -c "SELECT to_regprocedure('ravn_audit_canonical($t)')")" ]; then
    echo "skip: the restored $t predates its hash-chain migration"
    continue
  fi
  n=$(sql "$dst" -c "SELECT count(*) FROM (
        SELECT prev_hash, row_hash,
               sha256(prev_hash || convert_to(ravn_audit_canonical(t), 'UTF8')) AS want,
               lag(row_hash) OVER (ORDER BY id) AS before,
               row_number() OVER (ORDER BY id) AS n
          FROM $t t) x
     WHERE row_hash IS DISTINCT FROM want
        OR (n > 1 AND prev_hash IS DISTINCT FROM before)
        OR (n = 1 AND prev_hash IS DISTINCT FROM decode(repeat('00', 32), 'hex'))")
  [ "$n" = 0 ] || fail "the restored $t chain is broken at $n rows"
  echo "ok: restored $t chain verifies"
done

# Row triggers fire only for a row that exists, so add one to each table first:
# this copy is thrown away.
sql "$dst" <<'SQL'
INSERT INTO remediation_transitions (proposal_id, proposal_created_at, kind, actor)
VALUES (gen_random_uuid(), now(), 'proposed', 'backup-restore-check');
INSERT INTO control_state_audit (actor, old, new) VALUES ('backup-restore-check', '{}', '{}');
INSERT INTO silence_audit (actor, silence_id, new) VALUES ('backup-restore-check', gen_random_uuid(), '{}');
SQL
for t in $audit_tables; do
  rows=$(sql "$dst" -c "SELECT count(*) FROM $t")
  for change in "UPDATE $t SET id = id" "DELETE FROM $t" "TRUNCATE $t"; do
    if out=$(sql "$dst" -c "$change" 2>&1); then
      fail "the restored $t accepted: $change"
    fi
    case $out in
      *"$t is append-only"*) ;;
      *) fail "the restored $t refused '$change' for another reason: $out" ;;
    esac
  done
  [ "$(sql "$dst" -c "SELECT count(*) FROM $t")" = "$rows" ] || fail "rows of $t changed"
  echo "ok: restored $t refuses UPDATE, DELETE and TRUNCATE"
done
echo "PASS: backup-restore-check"
