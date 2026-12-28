-- Incident links and event partitions can expire while a ticket is pending.
ALTER TABLE incidents ADD COLUMN ticket_episode bigint NOT NULL DEFAULT 1, ADD COLUMN ticket_reopened_at timestamptz;
CREATE TABLE incident_tickets (
    incident_id uuid PRIMARY KEY REFERENCES incidents(id) ON DELETE CASCADE,
    sink text NOT NULL,
    api_base text NOT NULL,
    repo text NOT NULL,
    episode bigint NOT NULL DEFAULT 1,
    episode_at timestamptz NOT NULL,
    due_at timestamptz NOT NULL,
    trigger text NOT NULL DEFAULT 'age' CHECK (trigger IN ('age','miss','failed','frozen')),
    eligible_seq bigint NOT NULL DEFAULT 0,
    consumed_seq bigint NOT NULL DEFAULT 0 CHECK (consumed_seq <= eligible_seq),
    state text NOT NULL DEFAULT 'ready' CHECK (state IN ('ready','sending','retry','unknown')),
    issue_number bigint CHECK (issue_number > 0),
    attempt_id uuid,
    attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count BETWEEN 0 AND 3),
    first_attempt_at timestamptz,
    claimed_seq bigint,
    attempt_trigger text,
    next_attempt_at timestamptz,
    next_comment_at timestamptz,
    ready_at timestamptz GENERATED ALWAYS AS (CASE
        WHEN state IN ('sending','retry') THEN next_attempt_at
        WHEN state = 'ready' AND eligible_seq > consumed_seq THEN greatest(due_at,next_comment_at)
    END) STORED
);
CREATE INDEX incident_tickets_due_idx ON incident_tickets (ready_at) WHERE ready_at IS NOT NULL;

CREATE TABLE ticket_occurrences (
    incident_id uuid NOT NULL REFERENCES incident_tickets(incident_id) ON DELETE CASCADE,
    seq bigint NOT NULL,
    episode bigint NOT NULL,
    event_id uuid NOT NULL UNIQUE,
    source text NOT NULL,
    agent_id uuid NOT NULL,
    namespace text,
    template_id text,
    PRIMARY KEY (incident_id, seq)
);

-- No foreign keys to expiring operational rows.
CREATE TABLE ticket_audit (
    id bigserial PRIMARY KEY,
    changed_at timestamptz NOT NULL DEFAULT now(),
    incident_id uuid NOT NULL,
    attempt_id uuid NOT NULL,
    trigger text NOT NULL CHECK (trigger IN ('age','miss','failed','frozen')),
    operation text NOT NULL CHECK (operation IN ('create','comment','attach')),
    outcome text NOT NULL CHECK (outcome IN ('claimed','sent','retry','exhausted','rejected','unknown','cancelled','attached')),
    issue_number bigint CHECK (issue_number > 0),
    prev_hash bytea NOT NULL UNIQUE,
    row_hash bytea NOT NULL
);
CREATE FUNCTION ravn_audit_canonical(r ticket_audit) RETURNS text
LANGUAGE sql STABLE SET timezone = 'UTC' AS $$
    SELECT jsonb_build_object('table','ticket_audit','id',r.id,'changed_at',r.changed_at,
        'incident_id',r.incident_id,'attempt_id',r.attempt_id,'trigger',r.trigger,
        'operation',r.operation,'outcome',r.outcome,'issue_number',r.issue_number)::text
$$;
CREATE TRIGGER ticket_audit_chain BEFORE INSERT ON ticket_audit
    FOR EACH ROW EXECUTE FUNCTION ravn_audit_chain();
CREATE TRIGGER ticket_audit_no_change BEFORE UPDATE OR DELETE ON ticket_audit
    FOR EACH ROW EXECUTE FUNCTION ravn_append_only();
CREATE TRIGGER ticket_audit_no_truncate BEFORE TRUNCATE ON ticket_audit
    FOR EACH STATEMENT EXECUTE FUNCTION ravn_append_only();

-- CAS on the observed unknown attempt. Audit and attachment commit together.
CREATE FUNCTION ravn_attach_ticket(incident uuid, attempt uuid, confirmed bigint) RETURNS boolean
LANGUAGE sql AS $$
    WITH attached AS (
        UPDATE incident_tickets SET issue_number = confirmed, state = 'ready'
        WHERE incident_id = incident AND attempt_id = attempt AND state = 'unknown'
          AND issue_number IS NULL AND confirmed > 0
        RETURNING *
    ), logged AS (
        INSERT INTO ticket_audit (incident_id,attempt_id,trigger,operation,outcome,issue_number)
        SELECT incident_id,attempt_id,attempt_trigger,'attach','attached',issue_number FROM attached
        RETURNING id
    ) SELECT EXISTS (SELECT FROM logged)
$$;
