-- Built-in website analytics v2 (docs/ANALYTICS.md).
--
-- v1 counted unique visitors from a stored top-20 IP list (capped at ~20 a
-- day), added hourly batch counts together, counted bots and assets, and had
-- no page views or response times. v2 keeps the same daily/hourly tables and
-- adds:
--   * analytics_visitor_seen: one row per (site, hour, salted visitor hash);
--     unique visitors are counted from it exactly (kept 48 hours);
--   * page views, bot requests, response time sums and buckets;
--   * dimension maps {key: count}, merged by adding counts (top 500 kept).
-- Existing rows stay; their unique_visitors values are v1's (historical).

CREATE TABLE IF NOT EXISTS analytics_visitor_seen (
    domain_id    UUID        NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    stat_hour    TIMESTAMPTZ NOT NULL,
    visitor_hash BYTEA       NOT NULL,
    PRIMARY KEY (domain_id, stat_hour, visitor_hash)
);

CREATE INDEX IF NOT EXISTS idx_analytics_visitor_seen_hour
    ON analytics_visitor_seen (stat_hour);

ALTER TABLE domain_analytics_daily
    ADD COLUMN IF NOT EXISTS pageviews    INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS bot_requests INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS rt_sum_ms    BIGINT  NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS rt_count     INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS rt_buckets   JSONB   NOT NULL DEFAULT '[0,0,0,0,0]',
    ADD COLUMN IF NOT EXISTS pages        JSONB   NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS referrers    JSONB   NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS browsers     JSONB   NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS os           JSONB   NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS devices      JSONB   NOT NULL DEFAULT '{}';

ALTER TABLE domain_analytics_hourly
    ADD COLUMN IF NOT EXISTS pageviews    INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS bot_requests INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS rt_sum_ms    BIGINT  NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS rt_count     INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS rt_buckets   JSONB   NOT NULL DEFAULT '[0,0,0,0,0]',
    ADD COLUMN IF NOT EXISTS pages        JSONB   NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS referrers    JSONB   NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS browsers     JSONB   NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS os           JSONB   NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS devices      JSONB   NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW();
