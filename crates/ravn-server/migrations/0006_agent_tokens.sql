ALTER TABLE agents ADD COLUMN IF NOT EXISTS agent_token_hash bytea;
CREATE UNIQUE INDEX IF NOT EXISTS agents_token_hash_idx ON agents (agent_token_hash) WHERE agent_token_hash IS NOT NULL;
