-- Amira Webmail (Solo 1.11; replaces Roundcube): sessions, contacts,
-- per-mailbox settings and the panel's one-click login tokens. Same schema
-- as Amira Pro (amira-api migrations 0112 + 0113).
--
-- The mailbox key everywhere is the lowercased address. There is no foreign
-- key to email_accounts on purpose: rows are removed explicitly when a
-- mailbox or domain is deleted (services/email.rs), and the session check
-- joins email_accounts on every request, so a mailbox that is gone or
-- disabled has no usable session even before the cleanup runs.

CREATE TABLE IF NOT EXISTS webmail_sessions (
    -- SHA-256 of the random session id kept in the `amira_wm` cookie.
    id_hash         BYTEA PRIMARY KEY,
    email           TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_active_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ip              TEXT,
    user_agent      TEXT,
    -- Sessions opened from the panel: who opened them and with which panel
    -- role. NULL for password logins.
    opened_by       TEXT,
    opened_by_role  TEXT,
    CONSTRAINT webmail_sessions_id_hash_len CHECK (octet_length(id_hash) = 32),
    CONSTRAINT webmail_sessions_email_lower CHECK (email = lower(email))
);

CREATE INDEX IF NOT EXISTS idx_webmail_sessions_email ON webmail_sessions (email);
CREATE INDEX IF NOT EXISTS idx_webmail_sessions_last_active ON webmail_sessions (last_active_at);

CREATE TABLE IF NOT EXISTS webmail_contacts (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    mailbox     TEXT NOT NULL,
    name        TEXT NOT NULL DEFAULT '',
    email       TEXT NOT NULL,
    notes       TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT webmail_contacts_mailbox_lower CHECK (mailbox = lower(mailbox))
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_webmail_contacts_mailbox_email
    ON webmail_contacts (mailbox, lower(email));

CREATE TABLE IF NOT EXISTS webmail_settings (
    mailbox     TEXT PRIMARY KEY,
    settings    JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT webmail_settings_mailbox_lower CHECK (mailbox = lower(mailbox))
);

-- One-click login from the panel ("Open webmail"): single-use tokens,
-- valid 60 seconds, stored as SHA-256 only. The token travels in the URL
-- fragment (never in server logs or a Referer).
CREATE TABLE IF NOT EXISTS webmail_sso_tokens (
    -- SHA-256 of the 32-byte random token.
    id_hash          BYTEA PRIMARY KEY,
    -- Lowercased mailbox address the token opens.
    mailbox          TEXT NOT NULL,
    -- Panel account that asked for it.
    created_by       UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    -- Kept for parity with Pro (impersonation); always NULL on Solo.
    impersonated_by  UUID REFERENCES accounts(id) ON DELETE CASCADE,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at       TIMESTAMPTZ NOT NULL,
    used_at          TIMESTAMPTZ,
    CONSTRAINT webmail_sso_tokens_id_hash_len CHECK (octet_length(id_hash) = 32),
    CONSTRAINT webmail_sso_tokens_mailbox_lower CHECK (mailbox = lower(mailbox))
);

CREATE INDEX IF NOT EXISTS idx_webmail_sso_tokens_expires ON webmail_sso_tokens (expires_at);
