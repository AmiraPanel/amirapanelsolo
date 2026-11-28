-- Bot activity, scraping detection and one-click protection
-- (Security > Bot Protection; ported from Amira Pro 0142).
--
-- Unlike the website analytics (which never store an IP), these tables keep
-- client addresses: they exist to block them. They are kept 14 days
-- (tasks::bot_watch deletes older rows).

-- One row per client (address + user agent) per website per hour, written by
-- the log aggregator from the nginx access logs (services::bot_tracker). Ordinary visitors reading a
-- few pages are not stored (services::bot_classify::worth_storing).
CREATE TABLE IF NOT EXISTS bot_clients_hourly (
    domain_id       UUID NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    stat_hour       TIMESTAMPTZ NOT NULL,
    ip              VARCHAR(45) NOT NULL,
    user_agent      VARCHAR(400) NOT NULL DEFAULT '',
    -- services::bot_classify::Category::as_str
    category        VARCHAR(20) NOT NULL,
    bot_name        VARCHAR(80),
    asn             INTEGER,
    as_org          VARCHAR(200),
    country         CHAR(2),
    requests        INTEGER NOT NULL DEFAULT 0,
    pages           INTEGER NOT NULL DEFAULT 0,
    assets          INTEGER NOT NULL DEFAULT 0,
    images          INTEGER NOT NULL DEFAULT 0,
    api_calls       INTEGER NOT NULL DEFAULT 0,
    searches        INTEGER NOT NULL DEFAULT 0,
    errors_4xx      INTEGER NOT NULL DEFAULT 0,
    errors_5xx      INTEGER NOT NULL DEFAULT 0,
    blocked         INTEGER NOT NULL DEFAULT 0,
    bytes           BIGINT NOT NULL DEFAULT 0,
    rt_ms           BIGINT NOT NULL DEFAULT 0,
    wp_logins       INTEGER NOT NULL DEFAULT 0,
    xmlrpc          INTEGER NOT NULL DEFAULT 0,
    other_logins    INTEGER NOT NULL DEFAULT 0,
    config_probes   INTEGER NOT NULL DEFAULT 0,
    pma_probes      INTEGER NOT NULL DEFAULT 0,
    exploit_probes  INTEGER NOT NULL DEFAULT 0,
    -- The URL pattern with the most record numbers fetched (/listing/{n}).
    walk_pattern    VARCHAR(120),
    walk_ids        INTEGER NOT NULL DEFAULT 0,
    walk_min        BIGINT,
    walk_max        BIGINT,
    -- {"/listing/{n}": 1200, "/": 3} — the most requested path patterns.
    top_paths       JSONB NOT NULL DEFAULT '{}',
    first_seen      TIMESTAMPTZ NOT NULL,
    last_seen       TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_bot_clients_hourly
    ON bot_clients_hourly (domain_id, stat_hour, ip, md5(user_agent));
CREATE INDEX IF NOT EXISTS idx_bot_clients_hourly_hour ON bot_clients_hourly (stat_hour);
CREATE INDEX IF NOT EXISTS idx_bot_clients_hourly_ip ON bot_clients_hourly (ip, stat_hour);
CREATE INDEX IF NOT EXISTS idx_bot_clients_hourly_asn ON bot_clients_hourly (asn, stat_hour) WHERE asn IS NOT NULL;

-- Reverse + forward DNS check of addresses whose user agent claims a search
-- engine (Googlebot, Bingbot, ...). verdict: verified | impostor | unknown
-- (DNS did not answer: checked again later).
CREATE TABLE IF NOT EXISTS bot_ip_checks (
    ip          VARCHAR(45) PRIMARY KEY,
    claimed     VARCHAR(80) NOT NULL,
    verdict     VARCHAR(10) NOT NULL,
    hostname    VARCHAR(253),
    reason      VARCHAR(200),
    checked_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_bot_ip_verdict CHECK (verdict IN ('verified', 'impostor', 'unknown'))
);

-- What the bot watch found: one row per finding, updated while it goes on.
-- kind: scraping_ip | scraping_network | wp_login_campaign | impostor.
-- domain_id NULL = several websites. status: open | dismissed.
CREATE TABLE IF NOT EXISTS bot_suspicions (
    id          BIGSERIAL PRIMARY KEY,
    domain_id   UUID REFERENCES domains(id) ON DELETE CASCADE,
    kind        VARCHAR(30) NOT NULL,
    -- The address, AS123, or the bot name an impostor claims.
    subject     VARCHAR(100) NOT NULL,
    title       TEXT NOT NULL,
    score       INTEGER NOT NULL DEFAULT 0,
    evidence    JSONB NOT NULL DEFAULT '{}',
    first_seen  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    status      VARCHAR(12) NOT NULL DEFAULT 'open',
    alerted_at  TIMESTAMPTZ,
    CONSTRAINT chk_bot_suspicion_status CHECK (status IN ('open', 'dismissed'))
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_bot_suspicions
    ON bot_suspicions (domain_id, kind, subject) NULLS NOT DISTINCT;
CREATE INDEX IF NOT EXISTS idx_bot_suspicions_seen ON bot_suspicions (last_seen DESC);

-- Bot rules can apply to one website (domain_id) and record where they came
-- from: manual (the Rules tab), activity (a one-click block on the Activity
-- or Scraping tab), ai_block (the per-site "Block AI crawlers" switch).
-- rule_type 'asn' matches every address range of a network (AS123).
ALTER TABLE bot_protection_rules
    ADD COLUMN IF NOT EXISTS domain_id UUID REFERENCES domains(id) ON DELETE CASCADE,
    ADD COLUMN IF NOT EXISTS source VARCHAR(20) NOT NULL DEFAULT 'manual',
    ADD COLUMN IF NOT EXISTS note TEXT,
    ADD COLUMN IF NOT EXISTS created_by UUID;
ALTER TABLE bot_protection_rules DROP CONSTRAINT IF EXISTS chk_bot_rule_type;
ALTER TABLE bot_protection_rules
    ADD CONSTRAINT chk_bot_rule_type CHECK (rule_type IN ('user_agent', 'ip_range', 'path', 'referer', 'rate_limit', 'asn'));
ALTER TABLE bot_protection_rules DROP CONSTRAINT IF EXISTS chk_bot_rule_source;
ALTER TABLE bot_protection_rules
    ADD CONSTRAINT chk_bot_rule_source CHECK (source IN ('manual', 'activity', 'ai_block'));
CREATE INDEX IF NOT EXISTS idx_bot_rules_domain ON bot_protection_rules (domain_id) WHERE domain_id IS NOT NULL;

-- Cloudflare IP Access rules the panel created (managed challenge or block
-- for an address, network or country on one proxied site's zone).
CREATE TABLE IF NOT EXISTS bot_cf_rules (
    id          BIGSERIAL PRIMARY KEY,
    domain_id   UUID NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    zone_id     VARCHAR(64) NOT NULL,
    cf_rule_id  VARCHAR(64) NOT NULL,
    -- ip | ip_range | asn | country
    target      VARCHAR(10) NOT NULL,
    value       VARCHAR(64) NOT NULL,
    -- managed_challenge | block
    mode        VARCHAR(20) NOT NULL,
    note        TEXT,
    created_by  UUID,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_bot_cf_rules_domain ON bot_cf_rules (domain_id);

-- Per-site "Block AI crawlers" switch.
CREATE TABLE IF NOT EXISTS bot_site_settings (
    domain_id       UUID PRIMARY KEY REFERENCES domains(id) ON DELETE CASCADE,
    block_ai        BOOLEAN NOT NULL DEFAULT FALSE,
    ai_rule_id      BIGINT REFERENCES bot_protection_rules(id) ON DELETE SET NULL,
    -- written | failed: <why> | unchanged
    robots_status   TEXT,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
