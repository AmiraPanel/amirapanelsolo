-- MiraMail link (Solo Full, services::miramail): the signed calls already
-- taken, so that a call is taken once also across a restart of the panel
-- (the in-memory guard alone forgets them). The SHA-256 of the signature,
-- kept until the call could no longer pass the time check anyway. A table
-- only, as in 20261210000000_miramail_link: both editions share one
-- migration history; nothing here acts on its own.
CREATE TABLE IF NOT EXISTS miramail_link_seen (
    signature_sha256 BYTEA PRIMARY KEY CHECK (octet_length(signature_sha256) = 32),
    expires_at       TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_miramail_link_seen_expires ON miramail_link_seen (expires_at);
