-- Sending limits (services::mail_limits), ported from Amira Pro migration
-- 0137. Solo has one owner, so the second tier is the whole server (every
-- mailbox and script together) instead of a hosting account: its limit is a
-- panel setting, and a row here overrides the default for one mailbox.
-- NULL = the default, -1 = unlimited; paused = everything it sends is held.
CREATE TABLE IF NOT EXISTS mail_send_limits (
    email       TEXT        PRIMARY KEY,
    per_hour    INTEGER,
    per_day     INTEGER,
    paused      BOOLEAN     NOT NULL DEFAULT FALSE,
    reason      TEXT,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- One alert per sender and kind ('held', 'bounces', 'paused') at a time.
CREATE TABLE IF NOT EXISTS mail_send_alerts (
    sender      TEXT        NOT NULL,
    kind        TEXT        NOT NULL,
    alerted_at  TIMESTAMPTZ NOT NULL,
    count       INTEGER     NOT NULL DEFAULT 0,
    PRIMARY KEY (sender, kind)
);
