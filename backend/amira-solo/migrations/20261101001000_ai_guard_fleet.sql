-- AI Security Guard fleet link on Amira Solo Full (docs/AI_SECURITY_GUARD.md
-- "Solo Full — Phase 3 as built"; the Solo equivalent of Pro 0157): the
-- owner links their own other servers (Pro or Solo) as peers. Indicators
-- only (attacker addresses, SHA-256 of quarantined files, bad user agents)
-- and a signed "alive" ping; no customer data, file contents, logs or site /
-- user names. No peer = nothing leaves the server. Additive only.

-- One row per linked server. The shared secret is encrypted with the
-- panel's key (services::crypto) and never shown again after saving.
CREATE TABLE IF NOT EXISTS guard_fleet_peers (
    id                  bigserial   PRIMARY KEY,
    name                text        NOT NULL,
    -- https://host[:port] only (amira_guard::fleet::base_url).
    base_url            text        NOT NULL,
    -- 32 hex digits, the same on both servers; identifies the link (not secret).
    link_id             text        NOT NULL UNIQUE,
    secret_encrypted    text        NOT NULL,
    trust               text        NOT NULL DEFAULT 'receive_alerts'
                          CHECK (trust IN ('send_only', 'receive_alerts', 'receive_act')),
    created_at          timestamptz NOT NULL DEFAULT NOW(),
    created_by          uuid        REFERENCES accounts(id) ON DELETE SET NULL,
    -- Sending: the last outgoing indicator sequence number the peer accepted.
    out_cursor          bigint      NOT NULL DEFAULT 0,
    last_sent_at        timestamptz,
    last_send_error     text,
    last_alive_sent_at  timestamptz,
    -- Receiving: any valid signed message / the last alive ping and the
    -- guard state it carried (on | off_by_owner | off_unexpected).
    last_seen_at        timestamptz,
    last_alive_at       timestamptz,
    peer_guard          text,
    -- Watchdog (amira_guard::fleet::Watch key) and when it last alerted.
    watchdog_state      text        NOT NULL DEFAULT 'waiting',
    watchdog_alerted_at timestamptz
);

-- Outgoing ('out', peer_id = 0) and received ('in') indicators. `seq` moves
-- forward whenever an outgoing indicator is (re)published, so each peer's
-- cursor sends it again with its new expiry.
CREATE SEQUENCE IF NOT EXISTS guard_fleet_indicator_seq;
CREATE TABLE IF NOT EXISTS guard_fleet_indicators (
    id               bigserial   PRIMARY KEY,
    seq              bigint      NOT NULL DEFAULT nextval('guard_fleet_indicator_seq'),
    direction        text        NOT NULL CHECK (direction IN ('in', 'out')),
    peer_id          bigint      NOT NULL DEFAULT 0,
    kind             text        NOT NULL CHECK (kind IN ('ip', 'file_sha256', 'user_agent')),
    value            text        NOT NULL,
    source_playbook  text        NOT NULL,
    severity         text        NOT NULL,
    created_at       timestamptz NOT NULL,
    expires_at       timestamptz NOT NULL,
    received_at      timestamptz NOT NULL DEFAULT NOW(),
    -- in: new (waiting for the daemon) | shown (alerts only) | acted (went
    --     through the gate; see incident_id) | matched (a file hash matched)
    --     | expired
    -- out: queued | expired
    status           text        NOT NULL DEFAULT 'new',
    incident_id      bigint      REFERENCES guard_incidents(id) ON DELETE SET NULL,
    note             text,
    -- out: the guard action it came from.
    origin_action_id bigint
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_guard_fleet_indicators ON guard_fleet_indicators (direction, peer_id, kind, value);
CREATE INDEX IF NOT EXISTS idx_guard_fleet_indicators_seq ON guard_fleet_indicators (direction, seq);
CREATE INDEX IF NOT EXISTS idx_guard_fleet_indicators_status ON guard_fleet_indicators (direction, status, expires_at);

-- Nonces of accepted messages (replay refusal inside the ±5 minute window).
CREATE TABLE IF NOT EXISTS guard_fleet_nonces (
    link_id  text        NOT NULL,
    nonce    text        NOT NULL,
    seen_at  timestamptz NOT NULL DEFAULT NOW(),
    PRIMARY KEY (link_id, nonce)
);

-- Address blocks a linked server's indicator led to carry actor 'fleet'.
ALTER TABLE guard_actions DROP CONSTRAINT IF EXISTS guard_actions_actor_check;
ALTER TABLE guard_actions ADD CONSTRAINT guard_actions_actor_check
    CHECK (actor IN ('playbook', 'ai', 'owner', 'fleet'));
