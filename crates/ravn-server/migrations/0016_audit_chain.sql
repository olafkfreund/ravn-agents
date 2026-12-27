-- Tamper-evident audit history: hash-chain the two append-only audit tables.
-- Issue #255
--
-- Every row of remediation_transitions and control_state_audit carries
-- prev_hash (the row_hash of the row before it, 32 zero bytes for the first)
-- and row_hash = sha256(prev_hash || ravn_audit_canonical(row)). Existing rows
-- are chained here, in id order; a BEFORE INSERT trigger chains every new row,
-- whoever writes it. `ravn-server audit verify` checks an export offline.
--
-- The ALTER TABLEs lock both tables exclusively until this migration commits:
-- writers on other replicas wait while the history is backfilled.

-- The text that is hashed and exported: a fixed key list, so a column added
-- later never changes an old row's hash. jsonb text is deterministic; the
-- timezone is fixed so timestamps render the same in every session.
CREATE FUNCTION ravn_audit_canonical(r remediation_transitions) RETURNS text
LANGUAGE sql STABLE SET timezone = 'UTC' AS $$
    SELECT jsonb_build_object(
        'table', 'remediation_transitions',
        'id', r.id,
        'proposal_id', r.proposal_id,
        'proposal_created_at', r.proposal_created_at,
        'at', r.at,
        'kind', r.kind,
        'actor', r.actor,
        'detail', r.detail)::text
$$;

CREATE FUNCTION ravn_audit_canonical(r control_state_audit) RETURNS text
LANGUAGE sql STABLE SET timezone = 'UTC' AS $$
    SELECT jsonb_build_object(
        'table', 'control_state_audit',
        'id', r.id,
        'changed_at', r.changed_at,
        'actor', r.actor,
        'old', r.old,
        'new', r.new)::text
$$;

ALTER TABLE remediation_transitions ADD COLUMN prev_hash bytea, ADD COLUMN row_hash bytea;
ALTER TABLE control_state_audit ADD COLUMN prev_hash bytea, ADD COLUMN row_hash bytea;

-- Backfill with only the row guards off; the TRUNCATE guards stay on, and a
-- failure rolls the whole migration back with the guards on.
ALTER TABLE remediation_transitions DISABLE TRIGGER rem_transitions_no_change;
ALTER TABLE control_state_audit DISABLE TRIGGER control_audit_no_change;

DO $$
DECLARE
    r    remediation_transitions;
    prev bytea := decode(repeat('00', 32), 'hex');
    h    bytea;
BEGIN
    FOR r IN SELECT * FROM remediation_transitions ORDER BY id LOOP
        h := sha256(prev || convert_to(ravn_audit_canonical(r), 'UTF8'));
        UPDATE remediation_transitions SET prev_hash = prev, row_hash = h WHERE id = r.id;
        prev := h;
    END LOOP;
END $$;

DO $$
DECLARE
    r    control_state_audit;
    prev bytea := decode(repeat('00', 32), 'hex');
    h    bytea;
BEGIN
    FOR r IN SELECT * FROM control_state_audit ORDER BY id LOOP
        h := sha256(prev || convert_to(ravn_audit_canonical(r), 'UTF8'));
        UPDATE control_state_audit SET prev_hash = prev, row_hash = h WHERE id = r.id;
        prev := h;
    END LOOP;
END $$;

ALTER TABLE remediation_transitions ENABLE TRIGGER rem_transitions_no_change;
ALTER TABLE control_state_audit ENABLE TRIGGER control_audit_no_change;

ALTER TABLE remediation_transitions
    ALTER COLUMN prev_hash SET NOT NULL, ALTER COLUMN row_hash SET NOT NULL;
ALTER TABLE control_state_audit
    ALTER COLUMN prev_hash SET NOT NULL, ALTER COLUMN row_hash SET NOT NULL;

-- Two rows can never follow the same row: a writer with a stale head fails.
CREATE UNIQUE INDEX rem_transitions_prev_hash_key ON remediation_transitions (prev_hash);
CREATE UNIQUE INDEX control_audit_prev_hash_key ON control_state_audit (prev_hash);

-- One chain writer per table at a time, across replicas, until it commits.
-- The id is taken under the lock so id order is chain order (the column
-- default still runs first and its value is discarded: ids have gaps).
-- VOLATILE (the default): the head query takes a fresh snapshot and sees the
-- previous lock holder's row.
CREATE FUNCTION ravn_audit_chain() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    head bytea;
BEGIN
    PERFORM pg_advisory_xact_lock(255, hashtext(TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME));
    NEW.id := nextval(pg_get_serial_sequence(format('%I.%I', TG_TABLE_SCHEMA, TG_TABLE_NAME), 'id'));
    EXECUTE format('SELECT row_hash FROM %I.%I ORDER BY id DESC LIMIT 1', TG_TABLE_SCHEMA, TG_TABLE_NAME)
        INTO head;
    NEW.prev_hash := coalesce(head, decode(repeat('00', 32), 'hex'));
    NEW.row_hash := sha256(NEW.prev_hash || convert_to(ravn_audit_canonical(NEW), 'UTF8'));
    RETURN NEW;
END $$;

CREATE TRIGGER rem_transitions_chain
    BEFORE INSERT ON remediation_transitions
    FOR EACH ROW EXECUTE FUNCTION ravn_audit_chain();
CREATE TRIGGER control_audit_chain
    BEFORE INSERT ON control_state_audit
    FOR EACH ROW EXECUTE FUNCTION ravn_audit_chain();
