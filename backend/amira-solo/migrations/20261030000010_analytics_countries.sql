-- Website analytics: page views by visitor country (docs/ANALYTICS.md).
--
-- The log aggregator looks each person's page view up in the local DB-IP
-- country database (services::geoip, nothing leaves the server) and adds it
-- to a {country code: page views} map, merged like the other dimension maps.
-- Only the two-letter code is kept, never the address; "(unknown)" counts
-- private, unlisted addresses and servers without the database.

ALTER TABLE domain_analytics_daily
    ADD COLUMN IF NOT EXISTS countries JSONB NOT NULL DEFAULT '{}';
ALTER TABLE domain_analytics_hourly
    ADD COLUMN IF NOT EXISTS countries JSONB NOT NULL DEFAULT '{}';
