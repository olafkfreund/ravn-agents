-- When the control plane called the agent silent (#212); NULL while it reports.
ALTER TABLE agents ADD COLUMN IF NOT EXISTS silent_since timestamptz;
