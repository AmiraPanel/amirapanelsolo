-- Migration: 20260301000003_monitoring
-- Description: Monitoring tables — server metrics, alerts, audit log, domain analytics
-- Product: Amira Solo (consolidated from Pro migrations 0009-0010, 0022, 0024, 0034)
-- Created: 2026-03-01

BEGIN;

-- ============================================================
-- Server metrics (raw, high-frequency)
-- ============================================================
CREATE TABLE IF NOT EXISTS server_metrics (
    id          BIGSERIAL        PRIMARY KEY,
    metric_type VARCHAR(50)      NOT NULL,
    value       DOUBLE PRECISION NOT NULL,
    metadata    JSONB            DEFAULT '{}',
    recorded_at TIMESTAMPTZ      DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_server_metrics_type_recorded
    ON server_metrics(metric_type, recorded_at);

-- ============================================================
-- Aggregated metrics: 1-minute buckets (7-day retention)
-- ============================================================
CREATE TABLE IF NOT EXISTS server_metrics_1m (
    id           BIGSERIAL        PRIMARY KEY,
    metric_type  VARCHAR(50)      NOT NULL,
    value_avg    DOUBLE PRECISION NOT NULL,
    value_min    DOUBLE PRECISION NOT NULL,
    value_max    DOUBLE PRECISION NOT NULL,
    sample_count INTEGER          NOT NULL DEFAULT 1,
    metadata     JSONB            DEFAULT '{}',
    bucket_start TIMESTAMPTZ      NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_metrics_1m_type_bucket
    ON server_metrics_1m(metric_type, bucket_start);

-- ============================================================
-- Aggregated metrics: 5-minute buckets (30-day retention)
-- ============================================================
CREATE TABLE IF NOT EXISTS server_metrics_5m (
    id           BIGSERIAL        PRIMARY KEY,
    metric_type  VARCHAR(50)      NOT NULL,
    value_avg    DOUBLE PRECISION NOT NULL,
    value_min    DOUBLE PRECISION NOT NULL,
    value_max    DOUBLE PRECISION NOT NULL,
    sample_count INTEGER          NOT NULL DEFAULT 1,
    metadata     JSONB            DEFAULT '{}',
    bucket_start TIMESTAMPTZ      NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_metrics_5m_type_bucket
    ON server_metrics_5m(metric_type, bucket_start);

-- ============================================================
-- Alerts
-- ============================================================
CREATE TABLE IF NOT EXISTS alerts (
    id              BIGSERIAL    PRIMARY KEY,
    alert_type      VARCHAR(50)  NOT NULL,
    severity        VARCHAR(20)  NOT NULL DEFAULT 'warning',
    message         TEXT         NOT NULL,
    metadata        JSONB        DEFAULT '{}',
    acknowledged    BOOLEAN      DEFAULT FALSE,
    acknowledged_by UUID         REFERENCES accounts(id),
    acknowledged_at TIMESTAMPTZ,
    created_at      TIMESTAMPTZ  DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_alerts_type_created ON alerts(alert_type, created_at);
CREATE INDEX IF NOT EXISTS idx_alerts_unack
    ON alerts(acknowledged, created_at) WHERE acknowledged = FALSE;

-- ============================================================
-- Audit log
-- Final schema: 0010 + 0022 (additional indexes)
-- ============================================================
CREATE TABLE IF NOT EXISTS audit_log (
    id            BIGSERIAL    PRIMARY KEY,
    account_id    UUID,
    action        VARCHAR(100) NOT NULL,
    resource_type VARCHAR(50),
    resource_id   UUID,
    details       JSONB        DEFAULT '{}',
    ip_address    INET,
    user_agent    TEXT,
    created_at    TIMESTAMPTZ  DEFAULT NOW(),

    CONSTRAINT fk_audit_log_account
        FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_log_account_created
    ON audit_log(account_id, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_log_action_created
    ON audit_log(action, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_log_created_at
    ON audit_log(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_log_resource
    ON audit_log(resource_type, resource_id);

-- ============================================================
-- Domain analytics: daily aggregates (from 0034)
-- ============================================================
CREATE TABLE IF NOT EXISTS domain_analytics_daily (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    domain_id       UUID        NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    stat_date       DATE        NOT NULL,
    unique_visitors INTEGER     NOT NULL DEFAULT 0,
    total_requests  INTEGER     NOT NULL DEFAULT 0,
    total_bandwidth BIGINT      NOT NULL DEFAULT 0,
    requests_2xx    INTEGER     NOT NULL DEFAULT 0,
    requests_3xx    INTEGER     NOT NULL DEFAULT 0,
    requests_4xx    INTEGER     NOT NULL DEFAULT 0,
    requests_5xx    INTEGER     NOT NULL DEFAULT 0,
    top_urls        JSONB       NOT NULL DEFAULT '[]',
    top_referrers   JSONB       NOT NULL DEFAULT '[]',
    top_user_agents JSONB       NOT NULL DEFAULT '[]',
    top_ips         JSONB       NOT NULL DEFAULT '[]',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_domain_analytics_daily UNIQUE (domain_id, stat_date)
);

CREATE INDEX IF NOT EXISTS idx_analytics_daily_domain_date
    ON domain_analytics_daily(domain_id, stat_date DESC);

-- ============================================================
-- Domain analytics: hourly aggregates (from 0034)
-- ============================================================
CREATE TABLE IF NOT EXISTS domain_analytics_hourly (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    domain_id       UUID        NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    stat_hour       TIMESTAMPTZ NOT NULL,
    unique_visitors INTEGER     NOT NULL DEFAULT 0,
    total_requests  INTEGER     NOT NULL DEFAULT 0,
    total_bandwidth BIGINT      NOT NULL DEFAULT 0,
    requests_2xx    INTEGER     NOT NULL DEFAULT 0,
    requests_3xx    INTEGER     NOT NULL DEFAULT 0,
    requests_4xx    INTEGER     NOT NULL DEFAULT 0,
    requests_5xx    INTEGER     NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_domain_analytics_hourly UNIQUE (domain_id, stat_hour)
);

CREATE INDEX IF NOT EXISTS idx_analytics_hourly_domain_hour
    ON domain_analytics_hourly(domain_id, stat_hour DESC);

-- ============================================================
-- Domain log offsets (log parser bookmarks, from 0034)
-- ============================================================
CREATE TABLE IF NOT EXISTS domain_log_offsets (
    id             UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    domain_id      UUID        NOT NULL UNIQUE REFERENCES domains(id) ON DELETE CASCADE,
    file_path      TEXT        NOT NULL,
    byte_offset    BIGINT      NOT NULL DEFAULT 0,
    inode          BIGINT      NOT NULL DEFAULT 0,
    last_parsed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMIT;
