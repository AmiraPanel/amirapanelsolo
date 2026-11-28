-- Migration: 20260301000005_security
-- Description: Security tables — virus scans, quarantine, scan schedules, security events,
--              Lynis audits, rootkit scans, WAF config/events, bot/IP protection,
--              database security scans, firewall rules/logs, RBL checks,
--              notification channels/queue, admin IP whitelist
-- Product: Amira Solo (consolidated from Pro migrations 0041-0045)
-- Note: auto_suspend_rules, suspicious_processes, account_suspensions are EXCLUDED
--       (multi-tenant abuse management — not needed for single-user Solo).
-- Created: 2026-03-01

BEGIN;

-- ============================================================
-- Virus scan history (from 0041)
-- ============================================================
CREATE TABLE IF NOT EXISTS virus_scans (
    id                BIGSERIAL    PRIMARY KEY,
    account_id        UUID         REFERENCES accounts(id) ON DELETE SET NULL,
    scan_type         VARCHAR(20)  NOT NULL DEFAULT 'manual',
    scan_path         TEXT         NOT NULL,
    status            VARCHAR(20)  NOT NULL DEFAULT 'running',
    scanned_files     INTEGER      NOT NULL DEFAULT 0,
    infected_files    INTEGER      NOT NULL DEFAULT 0,
    quarantined_files INTEGER      NOT NULL DEFAULT 0,
    output            TEXT,
    started_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    completed_at      TIMESTAMPTZ,
    duration_secs     INTEGER,

    CONSTRAINT chk_scan_type   CHECK (scan_type IN ('manual', 'scheduled', 'upload')),
    CONSTRAINT chk_scan_status CHECK (status IN ('running', 'completed', 'failed', 'cancelled'))
);

CREATE INDEX IF NOT EXISTS idx_virus_scans_account ON virus_scans(account_id);
CREATE INDEX IF NOT EXISTS idx_virus_scans_started ON virus_scans(started_at DESC);
CREATE INDEX IF NOT EXISTS idx_virus_scans_status  ON virus_scans(status);

-- ============================================================
-- Quarantined files (from 0041)
-- ============================================================
CREATE TABLE IF NOT EXISTS quarantined_files (
    id              BIGSERIAL    PRIMARY KEY,
    scan_id         BIGINT       REFERENCES virus_scans(id) ON DELETE SET NULL,
    account_id      UUID         REFERENCES accounts(id) ON DELETE SET NULL,
    original_path   TEXT         NOT NULL,
    quarantine_path TEXT         NOT NULL,
    threat_name     VARCHAR(255) NOT NULL,
    file_size       BIGINT,
    file_hash       VARCHAR(64),
    status          VARCHAR(20)  NOT NULL DEFAULT 'quarantined',
    quarantined_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    resolved_at     TIMESTAMPTZ,
    resolved_by     UUID         REFERENCES accounts(id) ON DELETE SET NULL,

    CONSTRAINT chk_quarantine_status CHECK (status IN ('quarantined', 'restored', 'deleted'))
);

CREATE INDEX IF NOT EXISTS idx_quarantined_files_scan    ON quarantined_files(scan_id);
CREATE INDEX IF NOT EXISTS idx_quarantined_files_account ON quarantined_files(account_id);
CREATE INDEX IF NOT EXISTS idx_quarantined_files_status  ON quarantined_files(status);

-- ============================================================
-- Scan schedules (from 0041)
-- ============================================================
CREATE TABLE IF NOT EXISTS scan_schedules (
    id                   BIGSERIAL   PRIMARY KEY,
    account_id           UUID        REFERENCES accounts(id) ON DELETE CASCADE,
    scan_path            TEXT        NOT NULL,
    frequency            VARCHAR(20) NOT NULL DEFAULT 'weekly',
    is_active            BOOLEAN     NOT NULL DEFAULT TRUE,
    quarantine_on_detect BOOLEAN     NOT NULL DEFAULT FALSE,
    last_run             TIMESTAMPTZ,
    next_run             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT chk_schedule_frequency CHECK (frequency IN ('daily', 'weekly', 'monthly'))
);

CREATE INDEX IF NOT EXISTS idx_scan_schedules_next
    ON scan_schedules(next_run) WHERE is_active = TRUE;

-- ============================================================
-- Security events (unified event pipeline, from 0041)
-- ============================================================
CREATE TABLE IF NOT EXISTS security_events (
    id           BIGSERIAL   PRIMARY KEY,
    event_type   VARCHAR(50) NOT NULL,
    severity     VARCHAR(20) NOT NULL DEFAULT 'info',
    source       VARCHAR(50) NOT NULL,
    account_id   UUID        REFERENCES accounts(id) ON DELETE SET NULL,
    ip_address   VARCHAR(45),
    details      JSONB,
    acknowledged BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT chk_event_severity
        CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical'))
);

CREATE INDEX IF NOT EXISTS idx_security_events_type     ON security_events(event_type);
CREATE INDEX IF NOT EXISTS idx_security_events_severity ON security_events(severity);
CREATE INDEX IF NOT EXISTS idx_security_events_created  ON security_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_unack
    ON security_events(acknowledged) WHERE acknowledged = FALSE;

-- ============================================================
-- Lynis audit results (from 0042)
-- ============================================================
CREATE TABLE IF NOT EXISTS lynis_audits (
    id                 BIGSERIAL   PRIMARY KEY,
    status             VARCHAR(20) NOT NULL DEFAULT 'running',
    hardening_index    INTEGER,
    warnings_count     INTEGER     NOT NULL DEFAULT 0,
    suggestions_count  INTEGER     NOT NULL DEFAULT 0,
    tests_performed    INTEGER     NOT NULL DEFAULT 0,
    warnings           JSONB       DEFAULT '[]'::JSONB,
    suggestions        JSONB       DEFAULT '[]'::JSONB,
    raw_log            TEXT,
    started_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at       TIMESTAMPTZ,
    duration_secs      INTEGER,
    initiated_by       UUID        REFERENCES accounts(id) ON DELETE SET NULL,

    CONSTRAINT chk_lynis_status CHECK (status IN ('running', 'completed', 'failed'))
);

CREATE INDEX IF NOT EXISTS idx_lynis_audits_started ON lynis_audits(started_at DESC);

-- ============================================================
-- Rootkit scan results (from 0042)
-- ============================================================
CREATE TABLE IF NOT EXISTS rootkit_scans (
    id              BIGSERIAL   PRIMARY KEY,
    scanner         VARCHAR(20) NOT NULL,
    status          VARCHAR(20) NOT NULL DEFAULT 'running',
    warnings_count  INTEGER     NOT NULL DEFAULT 0,
    infected_count  INTEGER     NOT NULL DEFAULT 0,
    findings        JSONB       DEFAULT '[]'::JSONB,
    raw_output      TEXT,
    started_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at    TIMESTAMPTZ,
    duration_secs   INTEGER,
    initiated_by    UUID        REFERENCES accounts(id) ON DELETE SET NULL,

    CONSTRAINT chk_rootkit_scanner CHECK (scanner IN ('rkhunter', 'chkrootkit')),
    CONSTRAINT chk_rootkit_status  CHECK (status IN ('running', 'completed', 'failed'))
);

CREATE INDEX IF NOT EXISTS idx_rootkit_scans_started ON rootkit_scans(started_at DESC);

-- ============================================================
-- WAF configuration (singleton, from 0043)
-- ============================================================
CREATE TABLE IF NOT EXISTS waf_config (
    id             INTEGER     PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    enabled        BOOLEAN     NOT NULL DEFAULT FALSE,
    ruleset        VARCHAR(50) NOT NULL DEFAULT 'owasp-crs',
    paranoia_level INTEGER     NOT NULL DEFAULT 1 CHECK (paranoia_level BETWEEN 1 AND 4),
    disabled_rules JSONB       DEFAULT '[]'::JSONB,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO waf_config (id, enabled, ruleset, paranoia_level)
VALUES (1, FALSE, 'owasp-crs', 1)
ON CONFLICT (id) DO NOTHING;

-- ============================================================
-- WAF events (from 0043)
-- ============================================================
CREATE TABLE IF NOT EXISTS waf_events (
    id           BIGSERIAL   PRIMARY KEY,
    rule_id      VARCHAR(20),
    severity     VARCHAR(20),
    client_ip    VARCHAR(45),
    request_uri  TEXT,
    matched_data TEXT,
    message      TEXT,
    domain       VARCHAR(255),
    action_taken VARCHAR(20) NOT NULL DEFAULT 'blocked',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_waf_events_created ON waf_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_waf_events_ip      ON waf_events(client_ip);
CREATE INDEX IF NOT EXISTS idx_waf_events_rule    ON waf_events(rule_id);

-- ============================================================
-- Bot protection rules (from 0043)
-- ============================================================
CREATE TABLE IF NOT EXISTS bot_protection_rules (
    id             BIGSERIAL   PRIMARY KEY,
    name           VARCHAR(100) NOT NULL,
    rule_type      VARCHAR(30)  NOT NULL,
    pattern        TEXT         NOT NULL,
    action         VARCHAR(20)  NOT NULL DEFAULT 'block',
    is_active      BOOLEAN      NOT NULL DEFAULT TRUE,
    priority       INTEGER      NOT NULL DEFAULT 100,
    rate_limit_rpm INTEGER,
    created_at     TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    CONSTRAINT chk_bot_rule_type
        CHECK (rule_type IN ('user_agent', 'ip_range', 'path', 'referer', 'rate_limit')),
    CONSTRAINT chk_bot_action
        CHECK (action IN ('block', 'allow', 'rate_limit', 'challenge'))
);

-- ============================================================
-- IP blocklists (from 0043)
-- ============================================================
CREATE TABLE IF NOT EXISTS ip_blocklists (
    id                       BIGSERIAL   PRIMARY KEY,
    name                     VARCHAR(100) NOT NULL,
    source_url               TEXT         NOT NULL,
    is_active                BOOLEAN      NOT NULL DEFAULT TRUE,
    entries_count            INTEGER      NOT NULL DEFAULT 0,
    last_updated             TIMESTAMPTZ,
    update_frequency_hours   INTEGER      NOT NULL DEFAULT 24,
    created_at               TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ip_blocklist_entries (
    id           BIGSERIAL PRIMARY KEY,
    blocklist_id BIGINT    NOT NULL REFERENCES ip_blocklists(id) ON DELETE CASCADE,
    ip_cidr      CIDR      NOT NULL,
    category     VARCHAR(50)
);

CREATE INDEX IF NOT EXISTS idx_ip_blocklist_entries_list ON ip_blocklist_entries(blocklist_id);
CREATE INDEX IF NOT EXISTS idx_ip_blocklist_entries_cidr
    ON ip_blocklist_entries USING GIST (ip_cidr inet_ops);

-- ============================================================
-- Database security scan results (from 0045)
-- ============================================================
CREATE TABLE IF NOT EXISTS db_scan_results (
    id              BIGSERIAL   PRIMARY KEY,
    db_type         VARCHAR(20) NOT NULL,
    status          VARCHAR(20) NOT NULL DEFAULT 'running',
    total_checks    INTEGER     NOT NULL DEFAULT 0,
    warnings_count  INTEGER     NOT NULL DEFAULT 0,
    critical_count  INTEGER     NOT NULL DEFAULT 0,
    findings        JSONB       DEFAULT '[]'::JSONB,
    started_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at    TIMESTAMPTZ,

    CONSTRAINT chk_dbscan_type   CHECK (db_type IN ('mysql', 'postgresql')),
    CONSTRAINT chk_dbscan_status CHECK (status IN ('running', 'completed', 'failed'))
);

CREATE INDEX IF NOT EXISTS idx_db_scan_results_started ON db_scan_results(started_at DESC);

-- ============================================================
-- RBL checks (from 0044)
-- ============================================================
CREATE TABLE IF NOT EXISTS rbl_checks (
    id           BIGSERIAL   PRIMARY KEY,
    ip_address   VARCHAR(45) NOT NULL,
    total_lists  INTEGER     NOT NULL DEFAULT 0,
    listed_count INTEGER     NOT NULL DEFAULT 0,
    listings     JSONB       DEFAULT '[]'::JSONB,
    checked_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_rbl_checks_ip      ON rbl_checks(ip_address);
CREATE INDEX IF NOT EXISTS idx_rbl_checks_checked ON rbl_checks(checked_at DESC);

-- ============================================================
-- Notification channels (from 0044)
-- ============================================================
CREATE TABLE IF NOT EXISTS notification_channels (
    id            BIGSERIAL   PRIMARY KEY,
    name          VARCHAR(100) NOT NULL,
    channel_type  VARCHAR(20)  NOT NULL,
    config        JSONB        NOT NULL DEFAULT '{}'::JSONB,
    is_active     BOOLEAN      NOT NULL DEFAULT TRUE,
    event_filters JSONB        DEFAULT '[]'::JSONB,
    min_severity  VARCHAR(20)  NOT NULL DEFAULT 'medium',
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    CONSTRAINT chk_channel_type
        CHECK (channel_type IN ('email', 'webhook', 'telegram')),
    CONSTRAINT chk_notif_severity
        CHECK (min_severity IN ('info', 'low', 'medium', 'high', 'critical'))
);

-- ============================================================
-- Notification queue (from 0044)
-- ============================================================
CREATE TABLE IF NOT EXISTS notification_queue (
    id            BIGSERIAL   PRIMARY KEY,
    channel_id    BIGINT      NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
    event_id      BIGINT      REFERENCES security_events(id) ON DELETE SET NULL,
    subject       VARCHAR(255) NOT NULL,
    body          TEXT         NOT NULL,
    status        VARCHAR(20)  NOT NULL DEFAULT 'pending',
    attempts      INTEGER      NOT NULL DEFAULT 0,
    error_message TEXT,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    sent_at       TIMESTAMPTZ,

    CONSTRAINT chk_notif_status CHECK (status IN ('pending', 'sent', 'failed'))
);

CREATE INDEX IF NOT EXISTS idx_notification_queue_pending
    ON notification_queue(status) WHERE status = 'pending';

-- ============================================================
-- Firewall logs (parsed from UFW, from 0044)
-- ============================================================
CREATE TABLE IF NOT EXISTS firewall_logs (
    id        BIGSERIAL   PRIMARY KEY,
    action    VARCHAR(10)  NOT NULL,
    direction VARCHAR(5),
    src_ip    VARCHAR(45),
    dst_ip    VARCHAR(45),
    src_port  INTEGER,
    dst_port  INTEGER,
    protocol  VARCHAR(10),
    interface VARCHAR(20),
    logged_at TIMESTAMPTZ  NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_firewall_logs_logged ON firewall_logs(logged_at DESC);
CREATE INDEX IF NOT EXISTS idx_firewall_logs_src    ON firewall_logs(src_ip);
CREATE INDEX IF NOT EXISTS idx_firewall_logs_action ON firewall_logs(action);

-- ============================================================
-- Firewall log offset tracker (singleton, from 0044)
-- ============================================================
CREATE TABLE IF NOT EXISTS firewall_log_offset (
    id          INTEGER     PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    file_path   TEXT        NOT NULL DEFAULT '/var/log/ufw.log',
    byte_offset BIGINT      NOT NULL DEFAULT 0,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO firewall_log_offset (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

COMMIT;
