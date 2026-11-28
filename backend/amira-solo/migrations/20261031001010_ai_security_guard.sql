-- AI Security Guard data model (docs/AI_SECURITY_GUARD.md §10), Phase 1.
-- Pro + Solo Full only; the feature is gated in code (PanelFeature / cfg),
-- these tables are harmless when the guard is off.

-- Singleton settings row (id = 1). The API key is encrypted at rest; only the
-- guard worker reads it. Mode defaults to shadow (owner decision 2026-10-30).
CREATE TABLE IF NOT EXISTS guard_settings (
    id                  smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    enabled             boolean      NOT NULL DEFAULT FALSE,
    mode                text         NOT NULL DEFAULT 'shadow'
                          CHECK (mode IN ('shadow', 'recommend', 'act')),
    -- Playbooks that act even in shadow mode (unambiguous containment).
    -- Default: PB-1 (web shell executed) and PB-4 (miner).
    always_act          jsonb        NOT NULL DEFAULT '["PB-1","PB-4"]'::jsonb,
    -- Optional provider/model override (otherwise the panel's AI setting).
    provider            text,
    model               text,
    api_key_encrypted   text,
    -- Daily AI token budget; 0 = rules-only (no AI).
    daily_token_budget  integer      NOT NULL DEFAULT 200000,
    -- What may be sent to the provider and how it is masked.
    data_options        jsonb        NOT NULL DEFAULT '{}'::jsonb,
    updated_at          timestamptz  NOT NULL DEFAULT NOW()
);
INSERT INTO guard_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

-- One incident = one attacker/site cluster within a short window.
CREATE TABLE IF NOT EXISTS guard_incidents (
    id              bigserial PRIMARY KEY,
    kind            text        NOT NULL,
    playbook        text,                       -- PB-1 .. PB-8
    severity        text        NOT NULL DEFAULT 'info',
    account_id      uuid        REFERENCES accounts(id) ON DELETE SET NULL,
    site            text,
    state           text        NOT NULL DEFAULT 'open'
                      CHECK (state IN ('open', 'contained', 'closed')),
    summary         text        NOT NULL DEFAULT '',
    evidence        jsonb       NOT NULL DEFAULT '{}'::jsonb,
    injection_attempt boolean   NOT NULL DEFAULT FALSE,
    first_event_at  timestamptz NOT NULL DEFAULT NOW(),
    last_event_at   timestamptz NOT NULL DEFAULT NOW(),
    created_at      timestamptz NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_guard_incidents_state ON guard_incidents (state, last_event_at DESC);
CREATE INDEX IF NOT EXISTS idx_guard_incidents_account ON guard_incidents (account_id);

-- Links a guard incident to the existing security_events that fed it.
CREATE TABLE IF NOT EXISTS guard_events (
    id                 bigserial PRIMARY KEY,
    incident_id        bigint    NOT NULL REFERENCES guard_incidents(id) ON DELETE CASCADE,
    security_event_id  bigint    REFERENCES security_events(id) ON DELETE SET NULL,
    note               text      NOT NULL DEFAULT '',
    created_at         timestamptz NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_guard_events_incident ON guard_events (incident_id);

-- Each AI investigation run (read-only in Phase 1).
CREATE TABLE IF NOT EXISTS guard_runs (
    id              bigserial PRIMARY KEY,
    incident_id     bigint      NOT NULL REFERENCES guard_incidents(id) ON DELETE CASCADE,
    provider        text,
    model           text,
    tokens          integer     NOT NULL DEFAULT 0,
    cost_cents      integer     NOT NULL DEFAULT 0,
    status          text        NOT NULL DEFAULT 'pending',
    raw_output_hash text,
    report          jsonb,
    created_at      timestamptz NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_guard_runs_incident ON guard_runs (incident_id);

-- Every action the gate decided on, with its evidence, decision, expiry and
-- undo. `actor` = playbook | ai | owner.
CREATE TABLE IF NOT EXISTS guard_actions (
    id            bigserial PRIMARY KEY,
    incident_id   bigint      NOT NULL REFERENCES guard_incidents(id) ON DELETE CASCADE,
    tier          text        NOT NULL CHECK (tier IN ('A', 'B', 'X')),
    action_type   text        NOT NULL,
    target        jsonb       NOT NULL,
    reason        text        NOT NULL DEFAULT '',
    evidence      jsonb       NOT NULL DEFAULT '{}'::jsonb,
    gate_decision jsonb       NOT NULL DEFAULT '{}'::jsonb,
    actor         text        NOT NULL DEFAULT 'playbook'
                    CHECK (actor IN ('playbook', 'ai', 'owner')),
    status        text        NOT NULL DEFAULT 'would_do'
                    CHECK (status IN ('would_do', 'executed', 'pending_approval', 'undone', 'refused', 'failed')),
    executed_at   timestamptz,
    expires_at    timestamptz,
    undone_at     timestamptz,
    undo_token    text,
    created_at    timestamptz NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_guard_actions_incident ON guard_actions (incident_id, created_at);
CREATE INDEX IF NOT EXISTS idx_guard_actions_status ON guard_actions (status) WHERE status IN ('executed', 'pending_approval');

-- One-tap approvals (signed, single-use, 15-min). The token itself is never
-- stored (only its nonce), so a leaked row cannot forge a link.
CREATE TABLE IF NOT EXISTS guard_approvals (
    id          bigserial PRIMARY KEY,
    action_id   bigint      NOT NULL REFERENCES guard_actions(id) ON DELETE CASCADE,
    nonce       text        NOT NULL UNIQUE,
    intent      text        NOT NULL DEFAULT 'approve'
                  CHECK (intent IN ('approve', 'undo')),
    expires_at  timestamptz NOT NULL,
    consumed_at timestamptz,
    decided_by  text,
    created_at  timestamptz NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_guard_approvals_nonce ON guard_approvals (nonce);
