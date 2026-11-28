-- AI Security Guard Phase 1 for Amira Solo Full (docs/AI_SECURITY_GUARD.md §15,
-- the Solo equivalent of Pro 0154): what the sensors, the playbook engine,
-- executors with Undo/expiry, the approval flow and the read-only AI worker
-- need on top of 20261031001010_ai_security_guard.sql. The feature is gated in
-- code (Solo Full + licence); the tables are harmless when the guard is off.

-- ── Settings ────────────────────────────────────────────────────────────
ALTER TABLE guard_settings
    -- The AI investigator is a separate opt-in (the rules work without it).
    ADD COLUMN IF NOT EXISTS ai_enabled            boolean     NOT NULL DEFAULT FALSE,
    -- When the owner accepted what is sent to the provider (spec §2.8).
    ADD COLUMN IF NOT EXISTS ai_data_accepted_at   timestamptz,
    -- Minutes between two AI runs about the same attacker/site (cost guard).
    ADD COLUMN IF NOT EXISTS ai_cooldown_minutes   integer     NOT NULL DEFAULT 30
                               CHECK (ai_cooldown_minutes BETWEEN 1 AND 1440),
    -- PB-8 database-exfiltration sensor (MySQL performance_schema digests,
    -- PostgreSQL pg_stat_statements when loaded, grants/remote logins).
    ADD COLUMN IF NOT EXISTS db_exfil_sensor       boolean     NOT NULL DEFAULT TRUE,
    -- Canary rows are an opt-in owner action (spec §7 PB-8.5).
    ADD COLUMN IF NOT EXISTS canary_rows           boolean     NOT NULL DEFAULT FALSE,
    -- PB-9 mailbox takeover / email monitor.
    ADD COLUMN IF NOT EXISTS mail_monitor          boolean     NOT NULL DEFAULT TRUE,
    -- PB-12: optional outside watchdog the owner chose (receives only
    -- "alive"; never an AmiraTech address by default).
    ADD COLUMN IF NOT EXISTS watchdog_url          text,
    -- Last "Test this model" report.
    ADD COLUMN IF NOT EXISTS model_test            jsonb;

-- ── Incidents ───────────────────────────────────────────────────────────
ALTER TABLE guard_incidents
    -- kind|site|attacker — events with the same key within 15 minutes are
    -- one incident (spec §6.8).
    ADD COLUMN IF NOT EXISTS aggregation_key text,
    ADD COLUMN IF NOT EXISTS event_count     integer NOT NULL DEFAULT 1,
    -- The guard mode when the incident was handled (shadow/recommend/act).
    ADD COLUMN IF NOT EXISTS mode            text,
    -- AI investigation state: none | queued | running | done | skipped | failed.
    ADD COLUMN IF NOT EXISTS ai_state        text    NOT NULL DEFAULT 'none',
    ADD COLUMN IF NOT EXISTS ai_note         text,
    -- Steps only the owner can take (from the playbook), plain words.
    ADD COLUMN IF NOT EXISTS advice          jsonb   NOT NULL DEFAULT '[]'::jsonb,
    -- When the last alert about this incident went out (rate limit).
    ADD COLUMN IF NOT EXISTS alerted_at      timestamptz;
CREATE INDEX IF NOT EXISTS idx_guard_incidents_key ON guard_incidents (aggregation_key, last_event_at DESC);
CREATE INDEX IF NOT EXISTS idx_guard_incidents_ai ON guard_incidents (ai_state) WHERE ai_state = 'queued';

ALTER TABLE guard_events
    ADD COLUMN IF NOT EXISTS kind    text  NOT NULL DEFAULT 'observation',
    ADD COLUMN IF NOT EXISTS details jsonb NOT NULL DEFAULT '{}'::jsonb;

-- ── Runs ────────────────────────────────────────────────────────────────
ALTER TABLE guard_runs
    ADD COLUMN IF NOT EXISTS injection_flagged boolean NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS tool_calls        integer NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS error             text,
    ADD COLUMN IF NOT EXISTS started_at        timestamptz,
    ADD COLUMN IF NOT EXISTS finished_at       timestamptz;
CREATE INDEX IF NOT EXISTS idx_guard_runs_day ON guard_runs (created_at);

-- ── Actions ─────────────────────────────────────────────────────────────
ALTER TABLE guard_actions DROP CONSTRAINT IF EXISTS guard_actions_status_check;
ALTER TABLE guard_actions ADD CONSTRAINT guard_actions_status_check
    CHECK (status IN ('would_do', 'executed', 'pending_approval', 'approved', 'denied',
                      'undone', 'expired', 'refused', 'failed'));
ALTER TABLE guard_actions
    ADD COLUMN IF NOT EXISTS playbook    text,
    ADD COLUMN IF NOT EXISTS account_id  uuid REFERENCES accounts(id) ON DELETE SET NULL,
    -- What Undo needs (rule ids, quarantine record, previous state …).
    ADD COLUMN IF NOT EXISTS undo_data   jsonb NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS result      jsonb,
    ADD COLUMN IF NOT EXISTS error       text,
    ADD COLUMN IF NOT EXISTS undone_by   uuid,
    ADD COLUMN IF NOT EXISTS decided_by  uuid,
    ADD COLUMN IF NOT EXISTS decided_at  timestamptz;
CREATE INDEX IF NOT EXISTS idx_guard_actions_expiry ON guard_actions (expires_at) WHERE status = 'executed' AND expires_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_guard_actions_hour ON guard_actions (created_at) WHERE status = 'executed';

-- ── Sensor state ────────────────────────────────────────────────────────
-- Observations already handled (a file version, a cron line, a process
-- start), so a sensor does not open a new incident for the same thing on
-- every pass.
CREATE TABLE IF NOT EXISTS guard_seen (
    key        text PRIMARY KEY,
    first_seen timestamptz NOT NULL DEFAULT NOW(),
    last_seen  timestamptz NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_guard_seen_last ON guard_seen (last_seen);

-- Per-subject baselines of the sensors (DB statement digests, per-site
-- bytes, the DB account snapshot): one JSON value per key.
CREATE TABLE IF NOT EXISTS guard_baselines (
    key        text PRIMARY KEY,
    value      jsonb NOT NULL DEFAULT '{}'::jsonb,
    updated_at timestamptz NOT NULL DEFAULT NOW()
);

-- PB-9 / PB-10 / PB-11: where each mailbox (mail:<address>), administrator
-- (panel:<id>), API key (key:<id>) or SSH (ssh:<user>) usually signs in
-- from (country + network), so a first sign-in from elsewhere stands out.
-- Small: one row per subject, country and network.
CREATE TABLE IF NOT EXISTS guard_login_history (
    subject    text        NOT NULL,
    country    text        NOT NULL DEFAULT '',
    asn        integer     NOT NULL DEFAULT 0,
    first_seen timestamptz NOT NULL DEFAULT NOW(),
    last_seen  timestamptz NOT NULL DEFAULT NOW(),
    logins     integer     NOT NULL DEFAULT 1,
    PRIMARY KEY (subject, country, asn)
);
CREATE INDEX IF NOT EXISTS idx_guard_login_history_last ON guard_login_history (subject, last_seen DESC);

-- PB-9: forwarders the guard switched off (kept so Undo can restore them).
-- Sieve rules are switched off in place (enabled = false) and need no copy.
CREATE TABLE IF NOT EXISTS guard_disabled_forwarders (
    id                bigserial PRIMARY KEY,
    action_id         bigint REFERENCES guard_actions(id) ON DELETE SET NULL,
    forwarder         jsonb       NOT NULL,
    disabled_at       timestamptz NOT NULL DEFAULT NOW(),
    restored_at       timestamptz
);

-- Canary rows the owner planted (opt-in, spec §7 PB-8.5). Any later use of
-- the address proves a leak.
CREATE TABLE IF NOT EXISTS guard_canaries (
    id           bigserial PRIMARY KEY,
    domain_id    uuid REFERENCES domains(id) ON DELETE CASCADE,
    site         text NOT NULL,
    login        text NOT NULL,
    email        text NOT NULL UNIQUE,
    created_by   uuid,
    created_at   timestamptz NOT NULL DEFAULT NOW(),
    triggered_at timestamptz,
    trigger_note text
);

-- Guard IP blocks are bot-protection rules with their own source, so they
-- render with every other block and expire with them.
ALTER TABLE bot_protection_rules DROP CONSTRAINT IF EXISTS chk_bot_rule_source;
ALTER TABLE bot_protection_rules
    ADD CONSTRAINT chk_bot_rule_source CHECK (source IN ('manual', 'activity', 'ai_block', 'auto', 'trap', 'guard'));
