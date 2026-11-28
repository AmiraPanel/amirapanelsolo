-- Outgoing connections per hosting account (Security > Bot Protection >
-- Outgoing, services::outbound_monitor): bots running ON this server.
-- Counted by the root helper installer/outbound-monitor.sh (nftables), read
-- by tasks::bot_watch every 5 minutes. Ported from Amira Pro 0143 + 0145. Kept 14 days.

CREATE TABLE IF NOT EXISTS outbound_hourly (
    account_id      UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    stat_hour       TIMESTAMPTZ NOT NULL,
    conns           BIGINT NOT NULL DEFAULT 0,
    web             BIGINT NOT NULL DEFAULT 0,
    remote_login    BIGINT NOT NULL DEFAULT 0,
    smtp            BIGINT NOT NULL DEFAULT 0,
    mail_submit     BIGINT NOT NULL DEFAULT 0,
    mining          BIGINT NOT NULL DEFAULT 0,
    database_conns  BIGINT NOT NULL DEFAULT 0,
    dns             BIGINT NOT NULL DEFAULT 0,
    other           BIGINT NOT NULL DEFAULT 0,
    -- Attempts on the closed local port 25.
    local_smtp      BIGINT NOT NULL DEFAULT 0,
    -- Most distinct destination ports in one 5-minute cycle.
    distinct_ports  INTEGER NOT NULL DEFAULT 0,
    -- {"tcp/443": 120, ...}: the busiest destination ports (top 20).
    ports           JSONB NOT NULL DEFAULT '{}',
    PRIMARY KEY (account_id, stat_hour)
);
CREATE INDEX IF NOT EXISTS idx_outbound_hourly_hour ON outbound_hourly (stat_hour);

-- What the admin set for an account's outgoing connections:
-- throttle (60 new connections a minute) or block (none to other servers).
CREATE TABLE IF NOT EXISTS outbound_controls (
    account_id  UUID PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    mode        VARCHAR(10) NOT NULL,
    reason      TEXT,
    created_by  UUID,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_outbound_mode CHECK (mode IN ('throttle', 'block'))
);

-- Direct mail (Security → Bot Protection → Outgoing, services::outbound_monitor):
-- hosting accounts may not connect to other servers' port 25 (setting
-- `outbound_smtp_block`, on by default) — a hacked site sending spam straight
-- to other mail servers skips the panel's sending limits and gets the
-- server's address blacklisted. Sites send through the panel's mail
-- (PHP mail(), port 587). Accounts listed here are allowed anyway.
CREATE TABLE IF NOT EXISTS outbound_smtp_allow (
    account_id  UUID PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    reason      TEXT,
    created_by  UUID,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
