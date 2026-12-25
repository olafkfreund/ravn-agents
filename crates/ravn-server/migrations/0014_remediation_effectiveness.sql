-- The soak window after a remediation succeeds, and whether its fault came
-- back inside it (#234). `effective` is derived at read time as `soaking`
-- past `soak_until` and never stored.
ALTER TABLE remediation_records
    ADD COLUMN IF NOT EXISTS soak_until timestamptz,
    ADD COLUMN IF NOT EXISTS effectiveness text
        CHECK (effectiveness IN ('soaking', 'recurred'));

-- Recurrence lookup: a new event of the same fault on the same host.
CREATE INDEX IF NOT EXISTS rem_soaking_idx
    ON remediation_records (host, fault_signature)
    WHERE effectiveness = 'soaking';
