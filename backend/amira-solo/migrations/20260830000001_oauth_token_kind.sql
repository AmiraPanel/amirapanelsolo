-- Keep OAuth refresh credentials separate from normal panel sessions.
-- OAuth access JWTs are audience-bound in source; these columns ensure the
-- two refresh endpoints cannot exchange one another's tokens.
ALTER TABLE refresh_tokens
    ADD COLUMN IF NOT EXISTS token_kind TEXT NOT NULL DEFAULT 'session';

ALTER TABLE refresh_tokens
    ADD COLUMN IF NOT EXISTS oauth_client_id TEXT;

-- Existing OAuth refresh rows predate client binding and therefore cannot be
-- safely assigned to a client. Revoke them; connectors authenticate once.
DELETE FROM refresh_tokens
WHERE user_agent = 'OAuth Client';

ALTER TABLE refresh_tokens
    DROP CONSTRAINT IF EXISTS chk_refresh_tokens_token_kind;

ALTER TABLE refresh_tokens
    ADD CONSTRAINT chk_refresh_tokens_token_kind
    CHECK (token_kind IN ('session', 'oauth'));

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_kind
    ON refresh_tokens(token_kind);
