-- Change-aware triage (#253): the changes Ravn saw on the host in the hour
-- before a fault. NULL: not a fault or the lookup failed; []: none found.
-- Nullable, no default: Postgres changes metadata only.
ALTER TABLE events ADD COLUMN IF NOT EXISTS recent_changes jsonb;
