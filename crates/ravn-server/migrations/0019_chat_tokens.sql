-- Single-use chat approval tokens (#254). Only the SHA-256 of a token is stored.
CREATE TABLE chat_tokens (
    token_hash          BYTEA       PRIMARY KEY,
    proposal_id         UUID        NOT NULL,
    proposal_created_at TIMESTAMPTZ NOT NULL,
    action              TEXT        NOT NULL CHECK (action IN ('approve', 'reject')),
    approver            TEXT        NOT NULL,
    expires_at          TIMESTAMPTZ NOT NULL,
    used_at             TIMESTAMPTZ
);
CREATE INDEX chat_tokens_expires_at_idx ON chat_tokens (expires_at);
