-- Access tokens issued before a password (or sign-in email) change stop
-- working. Deleting refresh tokens ended sessions only when their 15-minute
-- access token expired; the auth middleware now refuses a token whose `iat`
-- is older than this column (same rule as Amira Pro's migration 0172).
-- Additive and idempotent; NULL = never changed (no token is refused).
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS password_changed_at TIMESTAMPTZ;

COMMENT ON COLUMN accounts.password_changed_at IS
    'Last password or sign-in email change; access tokens issued before it are refused.';
