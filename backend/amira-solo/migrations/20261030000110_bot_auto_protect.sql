-- Auto-protect and trap URLs (Security > Bot Protection > Auto-protect,
-- services::bot_auto_protect; ported from Amira Pro 0146).
--
-- Findings of the bot watch, repeat WAF offenders and requests for trap URLs
-- (/.env, /.git/config ... on a site that has no such file) are blocked
-- automatically for a limited time. The blocks are ordinary bot rules
-- (nginx, by the real visitor address) with source 'auto' or 'trap' and an
-- expiry; tasks::bot_watch removes them when they expire.

-- When a rule stops applying (NULL = never). Rules past it are no longer
-- rendered and the bot watch deletes them.
ALTER TABLE bot_protection_rules ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS idx_bot_rules_expires ON bot_protection_rules (expires_at) WHERE expires_at IS NOT NULL;
ALTER TABLE bot_protection_rules DROP CONSTRAINT IF EXISTS chk_bot_rule_source;
ALTER TABLE bot_protection_rules
    ADD CONSTRAINT chk_bot_rule_source CHECK (source IN ('manual', 'activity', 'ai_block', 'auto', 'trap'));

-- One row per automatic block, kept after the rule is gone: the "blocked in
-- the last 24 hours" count, the hourly cap, and "the owner removed this one,
-- do not block it again for a week".
CREATE TABLE IF NOT EXISTS bot_auto_blocks (
    id            BIGSERIAL PRIMARY KEY,
    ip            VARCHAR(45) NOT NULL,
    -- services::bot_auto_protect::Reason::as_str
    reason        VARCHAR(20) NOT NULL,
    -- Plain words: "12 WAF blocks in 10 minutes", "asked for /.env (404)".
    detail        TEXT NOT NULL DEFAULT '',
    -- The one website (scraping blocks); NULL = every website.
    domain_id     UUID REFERENCES domains(id) ON DELETE CASCADE,
    rule_id       BIGINT REFERENCES bot_protection_rules(id) ON DELETE SET NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at    TIMESTAMPTZ NOT NULL,
    -- expired | removed (the owner took it back)
    ended_at      TIMESTAMPTZ,
    ended_reason  VARCHAR(10),
    removed_by    UUID,
    CONSTRAINT chk_bot_auto_block_end CHECK (ended_reason IS NULL OR ended_reason IN ('expired', 'removed'))
);
CREATE INDEX IF NOT EXISTS idx_bot_auto_blocks_created ON bot_auto_blocks (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_bot_auto_blocks_ip ON bot_auto_blocks (ip, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_bot_auto_blocks_rule ON bot_auto_blocks (rule_id) WHERE rule_id IS NOT NULL;

-- The settings (JSON, services::bot_auto_protect::Settings). Existing servers
-- get the defaults on upgrade: on for config/secret scanners, WordPress
-- login campaigns, fake search engines, repeat WAF offenders and trap URLs;
-- scraping is notify-only until the owner turns it on.
INSERT INTO panel_settings (key, value, category, updated_at)
VALUES (
    'bot_auto_protect',
    '{"scanners":{"enabled":true,"hours":24},"wp_login_campaign":{"enabled":true,"hours":24},"impostor":{"enabled":true,"hours":24},"scraping":{"enabled":false,"hours":24,"min_score":80},"waf_repeat":{"enabled":true,"hours":24,"threshold":10,"window_minutes":10},"traps":{"enabled":true,"hours":24,"paths":[]},"allowlist":[],"max_per_hour":200}',
    'security',
    NOW()
)
ON CONFLICT (key) DO NOTHING;
