-- Passkeys (WebAuthn) for panel accounts (routes::passkeys).
-- A passkey belongs to one address of the panel (`rp_id`, its host name):
-- the browser only offers it there.
CREATE TABLE IF NOT EXISTS account_passkeys (
    id            UUID PRIMARY KEY,
    account_id    UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    credential_id BYTEA NOT NULL UNIQUE,
    rp_id         VARCHAR(255) NOT NULL,
    name          VARCHAR(100) NOT NULL,
    passkey       JSONB NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_account_passkeys_account ON account_passkeys (account_id);

-- A sign-in or registration that has been started and not yet finished.
-- Each row is used once and is short-lived.
CREATE TABLE IF NOT EXISTS passkey_challenges (
    id         UUID PRIMARY KEY,
    kind       VARCHAR(20) NOT NULL CHECK (kind IN ('register', 'login')),
    account_id UUID REFERENCES accounts(id) ON DELETE CASCADE,
    rp_id      VARCHAR(255) NOT NULL,
    state      JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_passkey_challenges_expires ON passkey_challenges (expires_at);
