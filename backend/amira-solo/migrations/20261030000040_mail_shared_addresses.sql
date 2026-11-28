-- Ported from Amira Pro migration 0149 (basic protection: every Solo edition).
-- Shared addresses in mail login protection (services::mail_shared_ip).
--
-- An office, school, hotel or mobile carrier puts many people behind one
-- public address (NAT / CGNAT). One misconfigured device there used to get
-- the whole address banned from IMAP/SMTP for 24 hours by fail2ban, although
-- the same address had hundreds of successful logins. The panel now counts,
-- per source address, successful logins and failed ones (unknown username vs
-- wrong password of a real mailbox); fail2ban asks a small script whether an
-- address is a trusted shared one before it counts a failure.

-- Logins per source address, hour, username and outcome. Failures are only
-- kept for addresses that also have successful logins: the others are left
-- to fail2ban exactly as before.
CREATE TABLE IF NOT EXISTS mail_ip_logins (
    ip        TEXT        NOT NULL,
    hour      TIMESTAMPTZ NOT NULL,
    username  TEXT        NOT NULL,
    outcome   TEXT        NOT NULL CHECK (outcome IN ('ok', 'unknown_user', 'wrong_password')),
    protocol  TEXT        NOT NULL,
    count     INTEGER     NOT NULL DEFAULT 0,
    PRIMARY KEY (ip, hour, username, outcome, protocol)
);
CREATE INDEX IF NOT EXISTS mail_ip_logins_hour_idx ON mail_ip_logins (hour);

-- The last decision per address that had successful logins in the window.
CREATE TABLE IF NOT EXISTS mail_shared_addresses (
    ip                    TEXT        PRIMARY KEY,
    -- not_shared: fail2ban as before; shared: failures are not counted by
    -- fail2ban; spraying: wrong passwords for 3+ mailboxes, banned as before.
    decision              TEXT        NOT NULL CHECK (decision IN ('not_shared', 'shared', 'spraying')),
    good_logins           INTEGER     NOT NULL DEFAULT 0,
    mailboxes             INTEGER     NOT NULL DEFAULT 0,
    unknown_user_failures INTEGER     NOT NULL DEFAULT 0,
    wrong_password_failures INTEGER   NOT NULL DEFAULT 0,
    failing_mailboxes     INTEGER     NOT NULL DEFAULT 0,
    -- {"unknown": {"<username>": n}, "wrong": {"<mailbox>": n}, "protocols": [...]}
    detail                JSONB       NOT NULL DEFAULT '{}',
    decided_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- A mailbox locked for one source address only (wrong passwords from a
-- trusted shared address): Dovecot allow_nets of that mailbox excludes it.
CREATE TABLE IF NOT EXISTS mail_address_locks (
    email       TEXT        NOT NULL,
    ip          TEXT        NOT NULL,
    locked_until TIMESTAMPTZ NOT NULL,
    failures    INTEGER     NOT NULL DEFAULT 0,
    reason      TEXT        NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (email, ip)
);

-- Admin notifications of shared-address decisions, once per address,
-- subject (username / mailbox) and kind per day.
CREATE TABLE IF NOT EXISTS mail_shared_notices (
    ip          TEXT        NOT NULL,
    subject     TEXT        NOT NULL,
    kind        TEXT        NOT NULL CHECK (kind IN ('unknown_user', 'mailbox_locked', 'spraying')),
    day         DATE        NOT NULL,
    failures    INTEGER     NOT NULL DEFAULT 0,
    message     TEXT        NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (ip, subject, kind, day)
);
CREATE INDEX IF NOT EXISTS mail_shared_notices_created_idx ON mail_shared_notices (created_at);
