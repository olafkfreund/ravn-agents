-- Chain the silence and maintenance history recorded since 0015.
CREATE FUNCTION ravn_audit_canonical(r silence_audit) RETURNS text
LANGUAGE sql STABLE SET timezone = 'UTC' AS $$
    SELECT jsonb_build_object(
        'table', 'silence_audit',
        'id', r.id,
        'changed_at', r.changed_at,
        'actor', r.actor,
        'silence_id', r.silence_id,
        'old', r.old,
        'new', r.new)::text
$$;

ALTER TABLE silence_audit ADD COLUMN prev_hash bytea, ADD COLUMN row_hash bytea;

-- The exclusive table lock covers the backfill and guard changes until commit.
ALTER TABLE silence_audit DISABLE TRIGGER silence_audit_no_change;
DO $$
DECLARE
    r    silence_audit;
    prev bytea := decode(repeat('00', 32), 'hex');
    h    bytea;
BEGIN
    FOR r IN SELECT * FROM silence_audit ORDER BY id LOOP
        h := sha256(prev || convert_to(ravn_audit_canonical(r), 'UTF8'));
        UPDATE silence_audit SET prev_hash = prev, row_hash = h WHERE id = r.id;
        prev := h;
    END LOOP;
END $$;
ALTER TABLE silence_audit ENABLE TRIGGER silence_audit_no_change;

ALTER TABLE silence_audit
    ALTER COLUMN prev_hash SET NOT NULL, ALTER COLUMN row_hash SET NOT NULL;
CREATE UNIQUE INDEX silence_audit_prev_hash_key ON silence_audit (prev_hash);
CREATE TRIGGER silence_audit_chain
    BEFORE INSERT ON silence_audit
    FOR EACH ROW EXECUTE FUNCTION ravn_audit_chain();
