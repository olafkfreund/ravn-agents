-- Serves the remediation list's order and keyset paging (#193).
CREATE INDEX IF NOT EXISTS rem_created_id_idx
    ON remediation_records (proposal_created_at DESC, proposal_id DESC);
