-- AI Security Guard Phase 3 checks on Amira Solo Full (docs/AI_SECURITY_GUARD.md
-- "Solo Full — Phase 3 as built"; the Solo equivalent of Pro 0156): PB-17
-- container configuration review and PB-18 software update advisories.
-- Additive only; both keep their state in guard_baselines / guard_seen
-- (20261031002000_ai_guard_phase1.sql).

ALTER TABLE guard_settings
    -- PB-17: every 10 minutes list the running Docker containers' settings
    -- through the root helper (local, read-only). Alert only.
    ADD COLUMN IF NOT EXISTS docker_sensor  boolean NOT NULL DEFAULT TRUE,
    -- PB-18: download ONE advisory file a day from the mirror and compare
    -- it with the installed package versions (dpkg-query, local). Nothing
    -- about the server is sent, but it is a download, so it is OFF until
    -- the owner switches it on.
    ADD COLUMN IF NOT EXISTS vuln_feed      boolean NOT NULL DEFAULT FALSE,
    -- Where the advisory file comes from (NULL = the default mirror,
    -- https://amirapanel.com/downloads/vulnfeed/ubuntu-noble.json).
    ADD COLUMN IF NOT EXISTS vuln_feed_url  text;
