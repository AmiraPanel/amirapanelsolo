-- Automatic security updates and the maintenance window (docs/AUTO_UPDATES.md,
-- phase 1; services::os_updates). Additive only.
--
-- os_update_settings: one row per server (id = 1) — the owner's settings
-- (window start in the server's time zone + length, the class switches, the
-- reboot rule, the digest) and the scheduler's own state (last check and its
-- classified result, last automatic run, the window instance already done,
-- reboot pending, the cached kernel advisories, last digest).
--
-- os_update_runs: the history — one row per run (automatic class, window
-- class or started by an admin) with the packages, the before/after checks,
-- what got worse, the rollback and the output tail.

CREATE TABLE IF NOT EXISTS os_update_settings (
    id                  smallint    PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    window_start        text        NOT NULL DEFAULT '04:00',
    window_minutes      integer     NOT NULL DEFAULT 120 CHECK (window_minutes BETWEEN 30 AND 480),
    automatic_enabled   boolean     NOT NULL DEFAULT TRUE,
    window_enabled      boolean     NOT NULL DEFAULT TRUE,
    ask_first_notify    boolean     NOT NULL DEFAULT TRUE,
    -- 'critical_kernel': reboot in the window only for a pending kernel that
    -- fixes a known exploited / critical advisory; 'never'.
    reboot_policy       text        NOT NULL DEFAULT 'critical_kernel' CHECK (reboot_policy IN ('critical_kernel', 'never')),
    digest              text        NOT NULL DEFAULT 'daily' CHECK (digest IN ('daily', 'weekly', 'off')),
    updated_at          timestamptz NOT NULL DEFAULT NOW(),
    updated_by          uuid,
    -- Scheduler state
    last_refresh_at     timestamptz,
    last_check_at       timestamptz,
    last_check          jsonb,
    last_check_error    text,
    last_auto_run_at    timestamptz,
    last_window_id      text,
    reboot_pending      boolean     NOT NULL DEFAULT FALSE,
    reboot_reason       text,
    reboot_pending_since timestamptz,
    reboot_notified_at  timestamptz,
    feed_checked_at     timestamptz,
    feed_items          jsonb       NOT NULL DEFAULT '[]'::jsonb,
    last_digest_at      timestamptz,
    -- One-shot alerts already sent (key → time), e.g. an unfixed critical kernel.
    alerted             jsonb       NOT NULL DEFAULT '{}'::jsonb
);

INSERT INTO os_update_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS os_update_runs (
    id              bigserial   PRIMARY KEY,
    started_at      timestamptz NOT NULL DEFAULT NOW(),
    finished_at     timestamptz,
    -- 'automatic' (found and applied), 'window' (maintenance window),
    -- 'manual' (an admin: page or MCP updates_apply_now)
    trigger         text        NOT NULL CHECK (trigger IN ('automatic', 'window', 'manual')),
    update_class    text        NOT NULL CHECK (update_class IN ('automatic', 'window')),
    status          text        NOT NULL DEFAULT 'running'
        CHECK (status IN ('running', 'applied', 'failed', 'rolled_back', 'rollback_failed', 'skipped')),
    packages        jsonb       NOT NULL DEFAULT '[]'::jsonb,
    before_check    jsonb,
    after_check     jsonb,
    regressions     jsonb       NOT NULL DEFAULT '[]'::jsonb,
    rollback        text,
    error           text,
    reboot_required boolean     NOT NULL DEFAULT FALSE,
    summary         text,
    output          text,
    requested_by    uuid
);

CREATE INDEX IF NOT EXISTS os_update_runs_started ON os_update_runs (started_at DESC);
