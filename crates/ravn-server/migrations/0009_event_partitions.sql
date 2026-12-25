-- Daily event partitions and retention (#211).
--
-- Until now every event sat in the catch-all, events_default. If it holds
-- rows, it becomes one range partition that ends at the next UTC midnight
-- and is named like the daily partition of today, so the retention task
-- drops all of it at once when today leaves the retention window. A new,
-- empty catch-all takes its place and keeps the events dated after today.
-- Nothing is deleted here.
DO $$
DECLARE
    legacy text := 'events_p' || to_char(now() AT TIME ZONE 'UTC', 'YYYYMMDD');
    cut timestamptz :=
        (date_trunc('day', now() AT TIME ZONE 'UTC') + interval '1 day') AT TIME ZONE 'UTC';
BEGIN
    LOCK TABLE events IN ACCESS EXCLUSIVE MODE;
    IF NOT EXISTS (SELECT 1 FROM events_default) THEN
        RETURN;
    END IF;
    ALTER TABLE events DETACH PARTITION events_default;
    EXECUTE format('ALTER TABLE events_default RENAME TO %I', legacy);
    CREATE TABLE events_default PARTITION OF events DEFAULT;
    EXECUTE format(
        'WITH moved AS (DELETE FROM %I WHERE occurred_at >= %L RETURNING *) '
        'INSERT INTO events_default SELECT * FROM moved', legacy, cut);
    EXECUTE format(
        'ALTER TABLE events ATTACH PARTITION %I FOR VALUES FROM (MINVALUE) TO (%L)',
        legacy, cut);
END $$;
