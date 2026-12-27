-- Incidents (#252): events of one fault on one host, open until cleared or resolved.
CREATE TABLE IF NOT EXISTS incidents (
    id              uuid        PRIMARY KEY,
    key             text        NOT NULL,
    host            text        NOT NULL,
    title           text        NOT NULL,
    severity        text        NOT NULL,
    status          text        NOT NULL CHECK (status IN ('open', 'acknowledged', 'resolved')),
    opened_at       timestamptz NOT NULL,
    last_seen_at    timestamptz NOT NULL,
    event_count     bigint      NOT NULL DEFAULT 1,
    acknowledged_at timestamptz,
    acknowledged_by text,
    resolved_at     timestamptz,
    resolved_by     text
);
-- At most one active incident per fault, whatever the replicas do.
CREATE UNIQUE INDEX IF NOT EXISTS incidents_active_key ON incidents (key) WHERE status <> 'resolved';
CREATE INDEX IF NOT EXISTS incidents_key_resolved_idx ON incidents (key, resolved_at DESC);
CREATE INDEX IF NOT EXISTS incidents_last_seen_idx ON incidents (last_seen_at DESC);

-- Events of an incident. No foreign key to events: it is partitioned and retention drops partitions.
CREATE TABLE IF NOT EXISTS incident_events (
    incident_id uuid        NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    event_id    uuid        NOT NULL,
    occurred_at timestamptz NOT NULL,
    PRIMARY KEY (incident_id, event_id)
);
CREATE INDEX IF NOT EXISTS incident_events_occurred_idx ON incident_events (occurred_at);
