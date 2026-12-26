-- Operator silences and maintenance windows (#233).
CREATE TABLE IF NOT EXISTS silences (
    id         uuid        PRIMARY KEY,
    kind       text        NOT NULL CHECK (kind IN ('silence', 'maintenance')),
    matchers   jsonb       NOT NULL,
    starts_at  timestamptz NOT NULL,
    ends_at    timestamptz NOT NULL,
    reason     text        NOT NULL,
    created_by text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (ends_at > starts_at)
);
CREATE INDEX IF NOT EXISTS silences_ends_idx ON silences (ends_at);

-- NULL old on create, NULL new on delete.
CREATE TABLE IF NOT EXISTS silence_audit (
    id         bigserial   PRIMARY KEY,
    changed_at timestamptz NOT NULL DEFAULT now(),
    actor      text        NOT NULL,
    silence_id uuid        NOT NULL,
    old        jsonb,
    new        jsonb
);
CREATE OR REPLACE TRIGGER silence_audit_no_change
    BEFORE UPDATE OR DELETE ON silence_audit
    FOR EACH ROW EXECUTE FUNCTION ravn_append_only();
CREATE OR REPLACE TRIGGER silence_audit_no_truncate
    BEFORE TRUNCATE ON silence_audit
    FOR EACH STATEMENT EXECUTE FUNCTION ravn_append_only();

-- The silence that quieted an event at ingest; NULL when none did.
ALTER TABLE events ADD COLUMN IF NOT EXISTS silenced_by uuid;
