-- Event search and keyset paging (#236): newest-first pages, alone and per host.
-- Built on every partition; event inserts wait while it runs.
CREATE INDEX IF NOT EXISTS events_occurred_id_idx ON events (occurred_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS events_host_occurred_id_idx ON events (host, occurred_at DESC, id DESC);
