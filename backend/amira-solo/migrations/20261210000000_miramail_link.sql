-- MiraMail link (Solo Full, services::miramail): the tables only — the same
-- data model in both editions, so one migration history serves Community,
-- Full and a move from one to the other. Nothing here acts on its own: the
-- functions and triggers that fill these tables are Solo Full's
-- (installer/solo/lib/miramail.sql, applied by the installer and every
-- upgrade after the migrations).

-- The link: one row at most. The panel's Ed25519 key (PKCS#8, AES-GCM with
-- backups.encryption_key, like the Cloudflare token) stays when the link is
-- removed; server_id / peer_key / origin are NULL while not paired.
CREATE TABLE IF NOT EXISTS miramail_link (
    id             SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    key_encrypted  TEXT NOT NULL,
    public_key     TEXT NOT NULL,
    base_url       TEXT NOT NULL DEFAULT '',
    server_id      TEXT,
    peer_key       TEXT,
    origin         TEXT,
    link_url       TEXT,
    exchange_url   TEXT,
    domains        TEXT[] NOT NULL DEFAULT '{}',
    -- Comma-separated CIDRs the link is called from and a session/service
    -- grant is accepted from (checked by the panel's Lua passdb); only an
    -- empty value means anywhere.
    allow_nets     TEXT NOT NULL DEFAULT '',
    -- Set when mailbox events were lost (the outbox overflowed or aged out
    -- while the peer could not be reached): the peer must read the whole
    -- list again (GET /shared). Cleared at pairing and when the admin
    -- confirms the peer has read it again.
    resync_needed_at TIMESTAMPTZ,
    paired_at      TIMESTAMPTZ,
    last_ack_at    TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Grants: only the SHA-256 of the token is kept. password_fp is the SHA-256
-- of the mailbox's password hash when the grant was made: a password change
-- ends every grant of the mailbox. Every grant has an end (session 12 h,
-- service 30 days; a service grant is renewed in its last 10 days).
CREATE TABLE IF NOT EXISTS miramail_grants (
    id           TEXT PRIMARY KEY,
    address      TEXT NOT NULL,
    kind         TEXT NOT NULL CHECK (kind IN ('session', 'service')),
    grant_hash   TEXT NOT NULL UNIQUE,
    password_fp  TEXT NOT NULL,
    -- The mailbox's grant generation when the grant was made: a grant whose
    -- generation is behind the mailbox's never works (the generation goes
    -- up whenever every grant of the mailbox must end).
    generation   BIGINT NOT NULL DEFAULT 1,
    client_ip    TEXT,
    expires_at   TIMESTAMPTZ NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_miramail_grants_address ON miramail_grants (address);
-- One service grant per mailbox (a new one replaces the old).
CREATE UNIQUE INDEX IF NOT EXISTS idx_miramail_grants_one_service
    ON miramail_grants (address) WHERE kind = 'service';

-- One-time codes from POST /api/v1/mailapp/grants/exchange (60 s, single
-- use), bound to what they proved: the password (fingerprint of the stored
-- hash that was checked), the grant generation and the pairing. A redeem
-- refuses a code when any of them changed since.
CREATE TABLE IF NOT EXISTS miramail_exchange_codes (
    code_hash    TEXT PRIMARY KEY,
    address      TEXT NOT NULL,
    client_ip    TEXT,
    password_fp  TEXT NOT NULL,
    generation   BIGINT NOT NULL,
    server_id    TEXT NOT NULL,
    expires_at   TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_miramail_exchange_codes_expires ON miramail_exchange_codes (expires_at);
CREATE INDEX IF NOT EXISTS idx_miramail_exchange_codes_address ON miramail_exchange_codes (address);

-- The grant generation of an address: 1 until the first time every grant
-- of the mailbox ended, then one more each time. Kept by address, apart
-- from the mailbox row: it never goes down, also across delete and
-- re-create of the address and across its domain being unshared and shared
-- again. Never deleted.
CREATE TABLE IF NOT EXISTS miramail_generations (
    address     TEXT PRIMARY KEY,
    generation  BIGINT NOT NULL CHECK (generation >= 1),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Events waiting for the peer's acknowledgement. `event` is the object sent
-- ({"id","type","at",...}); the sender re-signs every attempt and gives up
-- after 24 h (failed_at set, shown on the admin screen).
CREATE TABLE IF NOT EXISTS miramail_outbox (
    seq              BIGSERIAL PRIMARY KEY,
    id               TEXT NOT NULL UNIQUE CHECK (length(id) <= 100),
    server_id        TEXT NOT NULL,
    type             TEXT NOT NULL,
    event            JSONB NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    attempts         INTEGER NOT NULL DEFAULT 0,
    next_attempt_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_attempt_at  TIMESTAMPTZ,
    last_error       TEXT,
    acked_at         TIMESTAMPTZ,
    failed_at        TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_miramail_outbox_pending
    ON miramail_outbox (seq) WHERE acked_at IS NULL AND failed_at IS NULL;

-- Who called the link and the exchange: never a body (no password, code or
-- grant). Capped by services::miramail (age and row count).
CREATE TABLE IF NOT EXISTS miramail_access_log (
    id         BIGSERIAL PRIMARY KEY,
    at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    method     TEXT NOT NULL,
    path       TEXT NOT NULL,
    status     SMALLINT NOT NULL,
    source     TEXT NOT NULL,
    server_id  TEXT
);
CREATE INDEX IF NOT EXISTS idx_miramail_access_log_at ON miramail_access_log (at);
