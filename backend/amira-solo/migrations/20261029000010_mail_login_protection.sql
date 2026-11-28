-- Mailbox login protection (services::mail_login_guard), ported from Amira
-- Pro migration 0136.
--
-- Failed IMAP/POP3/SMTP logins per mailbox and hour, read from the Dovecot
-- and Postfix logs. A password-guessing botnet uses each IP only a few
-- times, so fail2ban's per-IP bans miss it; counting per mailbox does not.
CREATE TABLE IF NOT EXISTS mail_login_failures (
    email     TEXT        NOT NULL,
    hour      TIMESTAMPTZ NOT NULL,
    failures  INTEGER     NOT NULL DEFAULT 0,
    -- Distinct source IPs this hour (capped at 500).
    ips       TEXT[]      NOT NULL DEFAULT '{}',
    PRIMARY KEY (email, hour)
);
CREATE INDEX IF NOT EXISTS mail_login_failures_hour_idx ON mail_login_failures (hour);

-- Successful logins per mailbox and source IP: "last login from", and the
-- known IPs a "known IPs only" lock keeps allowing.
CREATE TABLE IF NOT EXISTS mail_logins (
    email       TEXT        NOT NULL,
    ip          TEXT        NOT NULL,
    protocol    TEXT        NOT NULL,
    country     TEXT,
    first_seen  TIMESTAMPTZ NOT NULL,
    last_seen   TIMESTAMPTZ NOT NULL,
    logins      INTEGER     NOT NULL DEFAULT 1,
    PRIMARY KEY (email, ip)
);
CREATE INDEX IF NOT EXISTS mail_logins_last_seen_idx ON mail_logins (last_seen);

-- A lock limits where the mailbox can log in from (Dovecot allow_real_nets):
-- 'known_ips' = IPs it logged in from in the last 30 days, 'webmail_only'
-- = only the panel's webmail. NULL login_lock_until = until unlocked.
ALTER TABLE email_accounts ADD COLUMN IF NOT EXISTS login_lock TEXT
    CHECK (login_lock IN ('known_ips', 'webmail_only'));
ALTER TABLE email_accounts ADD COLUMN IF NOT EXISTS login_lock_until TIMESTAMPTZ;
ALTER TABLE email_accounts ADD COLUMN IF NOT EXISTS login_lock_reason TEXT;
-- Last time an attack on this mailbox was detected (alerted once per 12 h).
ALTER TABLE email_accounts ADD COLUMN IF NOT EXISTS attack_detected_at TIMESTAMPTZ;
-- Result of the last weak-password check: TRUE = the password is a common
-- one or built from the address; NULL = not checked since it was set.
ALTER TABLE email_accounts ADD COLUMN IF NOT EXISTS password_weak BOOLEAN;
