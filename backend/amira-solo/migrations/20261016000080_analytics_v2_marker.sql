-- Website analytics: mark rows written by the v2 aggregator (docs/ANALYTICS.md).
--
-- Rows from v1 have wrong visitor counts (capped at ~20 a day, bots
-- included) and no page views, so the panel shows them as "no data" for
-- visitors and page views (their requests and bandwidth stay valid).
-- Every row the v2 aggregator inserts or updates gets v2 = true.
--
-- On a server upgrading from v1 this migration runs together with
-- 20261016000050, so no row has v2 data yet and all stay false. The UPDATE
-- only matters for a box that already ran the v2 aggregator before this
-- marker existed: a row with v2-only data (page views, bot requests,
-- response times) was written by v2.

ALTER TABLE domain_analytics_daily
    ADD COLUMN IF NOT EXISTS v2 BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE domain_analytics_hourly
    ADD COLUMN IF NOT EXISTS v2 BOOLEAN NOT NULL DEFAULT false;

UPDATE domain_analytics_daily SET v2 = true
    WHERE NOT v2 AND (pageviews > 0 OR bot_requests > 0 OR rt_count > 0);
UPDATE domain_analytics_hourly SET v2 = true
    WHERE NOT v2 AND (pageviews > 0 OR bot_requests > 0 OR rt_count > 0);
