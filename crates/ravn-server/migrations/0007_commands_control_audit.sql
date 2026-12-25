-- Durable command queue, DB dedup, runtime controls and append-only history
-- (#169). Stop every server replica before this runs: a pre-0007 writer would
-- change records without appending transitions.

-- Commands and transitions refer to a proposal by proposal_id alone; refuse to
-- guess which row is meant.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM remediation_records GROUP BY proposal_id HAVING count(*) > 1) THEN
        RAISE EXCEPTION 'migration 0007: remediation_records holds duplicated proposal_id values; resolve them, then start the server again';
    END IF;
END $$;

-- No foreign keys: remediation_records is partitioned.
CREATE TABLE IF NOT EXISTS remediation_commands (
    command_id          uuid        PRIMARY KEY,
    proposal_id         uuid        NOT NULL UNIQUE,
    proposal_created_at timestamptz NOT NULL,
    agent_id            uuid        NOT NULL,
    envelope            jsonb       NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    expires_at          timestamptz NOT NULL,
    last_delivered_at   timestamptz,
    delivery_count      int         NOT NULL DEFAULT 0,
    completed_at        timestamptz,
    outcome             text
);

CREATE INDEX IF NOT EXISTS rem_commands_outstanding_idx
    ON remediation_commands (agent_id)
    WHERE completed_at IS NULL;

-- One claim per fault that is waiting for a decision.
CREATE TABLE IF NOT EXISTS pending_faults (
    dedup_key           text        PRIMARY KEY,
    proposal_id         uuid        NOT NULL,
    proposal_created_at timestamptz NOT NULL
);

CREATE TABLE IF NOT EXISTS remediation_transitions (
    id                  bigserial   PRIMARY KEY,
    proposal_id         uuid        NOT NULL,
    proposal_created_at timestamptz NOT NULL,
    at                  timestamptz NOT NULL DEFAULT now(),
    kind                text        NOT NULL,
    actor               text        NOT NULL,
    detail              jsonb
);

-- Every proposal insert checks its event was not handled by another replica.
CREATE INDEX IF NOT EXISTS rem_event_idx
    ON remediation_records (event_id, template_id);

CREATE INDEX IF NOT EXISTS rem_transitions_proposal_idx
    ON remediation_transitions (proposal_id, id);

-- One versioned row; the server seeds it from its environment on first start.
CREATE TABLE IF NOT EXISTS control_state (
    id               int         PRIMARY KEY CHECK (id = 1),
    auto_remediation boolean     NOT NULL,
    "freeze"         boolean     NOT NULL,   -- reserved word: always quote it
    version          bigint      NOT NULL,
    updated_at       timestamptz NOT NULL DEFAULT now(),
    updated_by       text        NOT NULL
);

CREATE TABLE IF NOT EXISTS control_state_audit (
    id         bigserial   PRIMARY KEY,
    changed_at timestamptz NOT NULL DEFAULT now(),
    actor      text        NOT NULL,
    old        jsonb       NOT NULL,
    new        jsonb       NOT NULL
);

CREATE OR REPLACE FUNCTION ravn_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
END $$;

CREATE OR REPLACE TRIGGER rem_transitions_no_change
    BEFORE UPDATE OR DELETE ON remediation_transitions
    FOR EACH ROW EXECUTE FUNCTION ravn_append_only();
CREATE OR REPLACE TRIGGER rem_transitions_no_truncate
    BEFORE TRUNCATE ON remediation_transitions
    FOR EACH STATEMENT EXECUTE FUNCTION ravn_append_only();
CREATE OR REPLACE TRIGGER control_audit_no_change
    BEFORE UPDATE OR DELETE ON control_state_audit
    FOR EACH ROW EXECUTE FUNCTION ravn_append_only();
CREATE OR REPLACE TRIGGER control_audit_no_truncate
    BEFORE TRUNCATE ON control_state_audit
    FOR EACH STATEMENT EXECUTE FUNCTION ravn_append_only();

-- Claim every fault that is still pending, oldest proposal first. The key is
-- `DedupKey` in remediation.rs: serde_json writes a BTreeMap compactly, in byte
-- order, with the same string escapes as to_json.
INSERT INTO pending_faults (dedup_key, proposal_id, proposal_created_at)
SELECT r.template_id || '|' || r.agent_id::text || '|{' || coalesce(
           (SELECT string_agg(to_json(p.key)::text || ':' || to_json(p.value)::text, ','
                              ORDER BY p.key COLLATE "C")
              FROM jsonb_each_text(r.proposal -> 'params') AS p),
           '') || '}',
       r.proposal_id,
       r.proposal_created_at
  FROM remediation_records r
 WHERE r.decision_state = 'pending'
 ORDER BY r.inserted_at, r.proposal_id
ON CONFLICT (dedup_key) DO NOTHING;

-- History for existing records: proposed, then the decision, then the result.
-- Decision times come from decision_json because a result overwrites updated_at.
INSERT INTO remediation_transitions
       (proposal_id, proposal_created_at, at, kind, actor, detail)
SELECT h.proposal_id, h.proposal_created_at, h.at, h.kind, 'backfill', h.detail
  FROM (
        SELECT proposal_id, proposal_created_at, inserted_at AS at,
               'proposed' AS kind, NULL::jsonb AS detail, 1 AS seq
          FROM remediation_records
        UNION ALL
        -- A policy approval records no time: the row was inserted approved.
        SELECT proposal_id, proposal_created_at,
               coalesce((decision_json -> 'by' ->> 'approved_at')::timestamptz, inserted_at),
               'approved', decision_json, 2
          FROM remediation_records
         WHERE decision_state = 'approved'
        UNION ALL
        SELECT proposal_id, proposal_created_at,
               coalesce((decision_json ->> 'at')::timestamptz, updated_at),
               'rejected', decision_json, 2
          FROM remediation_records
         WHERE decision_state = 'rejected'
        UNION ALL
        SELECT proposal_id, proposal_created_at,
               coalesce((result_json ->> 'finished_at')::timestamptz, updated_at),
               'result', result_json, 3
          FROM remediation_records
         WHERE result_json IS NOT NULL
       ) AS h
 WHERE NOT EXISTS (SELECT 1 FROM remediation_transitions)
 ORDER BY h.proposal_id, h.seq;
