-- Alerts firing now (#232): one row per fingerprint, removed when it resolves.
CREATE TABLE IF NOT EXISTS open_alerts (
    fingerprint text        PRIMARY KEY,
    event_id    uuid        NOT NULL,
    occurred_at timestamptz NOT NULL,
    -- Last firing notification; the retention sweep keys on it, not on the start.
    seen_at     timestamptz NOT NULL DEFAULT now()
);
