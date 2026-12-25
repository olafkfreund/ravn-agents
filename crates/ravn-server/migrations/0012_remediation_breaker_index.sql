-- The breaker counts recent policy approvals per (host, template) (#229).
CREATE INDEX IF NOT EXISTS rem_host_template_idx
    ON remediation_records (host, template_id, inserted_at);
