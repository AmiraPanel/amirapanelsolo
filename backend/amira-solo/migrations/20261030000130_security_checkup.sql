-- Security Checkup (services::security_checkup): a catalogue of Amira-specific
-- checks that runs every day (tasks::security_checkup_task, and on demand from the
-- Security dashboard and the MCP tools); ported from Amira Pro 0115, stores every run with one row per
-- check, and recommends — or, for safe reversible cases, applies — a fix.

-- One row per checkup run. `owner` is the process running it, so each
-- process can fail its own interrupted runs at startup (services::scan_jobs).
CREATE TABLE IF NOT EXISTS security_checkup_runs (
    id              BIGSERIAL PRIMARY KEY,
    trigger         VARCHAR(20) NOT NULL,
    owner           VARCHAR(10) NOT NULL,
    initiated_by    UUID REFERENCES accounts(id) ON DELETE SET NULL,
    status          VARCHAR(20) NOT NULL DEFAULT 'running',
    score           INTEGER,
    grade           VARCHAR(2),
    -- {"critical":n,"high":n,"medium":n,"low":n,"info":n,"passed":n,
    --  "accepted":n,"errors":n,"skipped":n,"new":n}
    counts          JSONB NOT NULL DEFAULT '{}'::jsonb,
    checks_total    INTEGER NOT NULL DEFAULT 0,
    checks_done     INTEGER NOT NULL DEFAULT 0,
    current_check   VARCHAR(200),
    error           TEXT,
    notified        BOOLEAN NOT NULL DEFAULT FALSE,
    started_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at    TIMESTAMPTZ,
    CONSTRAINT chk_checkup_trigger CHECK (trigger IN ('scheduled', 'manual', 'mcp')),
    CONSTRAINT chk_checkup_owner CHECK (owner IN ('api', 'daemon')),
    CONSTRAINT chk_checkup_status CHECK (status IN ('running', 'completed', 'failed')),
    CONSTRAINT chk_checkup_score CHECK (score IS NULL OR score BETWEEN 0 AND 100)
);

-- At most one run at a time, across the API and the daemon.
CREATE UNIQUE INDEX IF NOT EXISTS uq_security_checkup_one_running
    ON security_checkup_runs ((TRUE)) WHERE status = 'running';
CREATE INDEX IF NOT EXISTS idx_security_checkup_runs_completed
    ON security_checkup_runs (completed_at DESC) WHERE status = 'completed';

-- One row per check per run.
CREATE TABLE IF NOT EXISTS security_checkup_results (
    id              BIGSERIAL PRIMARY KEY,
    run_id          BIGINT NOT NULL REFERENCES security_checkup_runs(id) ON DELETE CASCADE,
    check_id        VARCHAR(64) NOT NULL,
    category        VARCHAR(32) NOT NULL,
    title           TEXT NOT NULL,
    severity        VARCHAR(10) NOT NULL,
    status          VARCHAR(10) NOT NULL,
    finding         TEXT NOT NULL,
    why             TEXT NOT NULL,
    recommendation  TEXT NOT NULL,
    details         JSONB NOT NULL DEFAULT '{}'::jsonb,
    -- {"id","label","description","available","blocked_reason"} or NULL.
    fix             JSONB,
    -- Identifies "the same finding" across runs (check, status, affected items).
    fingerprint     VARCHAR(64) NOT NULL,
    is_new          BOOLEAN NOT NULL DEFAULT FALSE,
    -- An active acceptance covered the finding (kept current for the latest
    -- run; history keeps what was true then).
    accepted        BOOLEAN NOT NULL DEFAULT FALSE,
    duration_ms     INTEGER NOT NULL DEFAULT 0,
    checked_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_security_checkup_result UNIQUE (run_id, check_id),
    CONSTRAINT chk_checkup_result_severity CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    CONSTRAINT chk_checkup_result_status CHECK (status IN ('pass', 'fail', 'warn', 'error', 'skipped'))
);
CREATE INDEX IF NOT EXISTS idx_security_checkup_results_check
    ON security_checkup_results (check_id, run_id DESC);

-- "Accepted risk": an admin's decision that a finding is acceptable, with a
-- required reason and an optional expiry. Accepted findings do not count
-- against the score; once expired they count again.
CREATE TABLE IF NOT EXISTS security_checkup_acceptances (
    check_id        VARCHAR(64) PRIMARY KEY,
    reason          TEXT NOT NULL,
    accepted_by     UUID REFERENCES accounts(id) ON DELETE SET NULL,
    accepted_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at      TIMESTAMPTZ,
    CONSTRAINT chk_checkup_acceptance_reason CHECK (length(btrim(reason)) > 0)
);

-- The daily run: on, at 03:30 server time (Security → Security Checkup).
INSERT INTO panel_settings (key, value, category) VALUES
    ('security_checkup_enabled', 'true', 'security'),
    ('security_checkup_time', '03:30', 'security')
ON CONFLICT (key) DO NOTHING;
