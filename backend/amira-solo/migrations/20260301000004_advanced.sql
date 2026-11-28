-- Migration: 20260301000004_advanced
-- Description: Advanced feature tables — Docker, SSL certificates, DKIM, terminal sessions,
--              phpMyAdmin SSO, PHP settings, cache settings, URL redirects, custom error pages,
--              hotlink protection, directory privacy, email marketing, email IP pool, load balancers,
--              Cloudflare DDNS, AI assistant
-- Product: Amira Solo (consolidated from Pro migrations 0007, 0015-0016, 0017, 0028-0031, 0033,
--          0036-0037, 0051, 0053, 0055-0058, 0059-0061)
-- Created: 2026-03-01

BEGIN;

-- ============================================================
-- SSL certificates (from 0015)
-- ============================================================
CREATE TABLE IF NOT EXISTS ssl_certificates (
    id                UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    domain_id         UUID        NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    issuer            VARCHAR(64)  NOT NULL,
    subject           VARCHAR(255) NOT NULL,
    subject_alt_names TEXT[],
    cert_path         TEXT         NOT NULL,
    key_path          TEXT         NOT NULL,
    valid_from        TIMESTAMPTZ,
    valid_until       TIMESTAMPTZ  NOT NULL,
    auto_renew        BOOLEAN      DEFAULT TRUE,
    created_at        TIMESTAMPTZ  DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ssl_certs_domain_id   ON ssl_certificates(domain_id);
CREATE INDEX IF NOT EXISTS idx_ssl_certs_valid_until ON ssl_certificates(valid_until);

-- ============================================================
-- DKIM keys (from 0016)
-- ============================================================
CREATE TABLE IF NOT EXISTS dkim_keys (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    domain_id   UUID        NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    selector    VARCHAR(64)  NOT NULL DEFAULT 'default',
    private_key TEXT         NOT NULL,
    public_key  TEXT         NOT NULL,
    dns_record  TEXT         NOT NULL,
    created_at  TIMESTAMPTZ  DEFAULT NOW(),
    UNIQUE(domain_id, selector)
);

CREATE INDEX IF NOT EXISTS idx_dkim_keys_domain_id ON dkim_keys(domain_id);

-- ============================================================
-- Terminal sessions (from 0007 + 0017)
-- ============================================================
CREATE TABLE IF NOT EXISTS terminal_sessions (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id      UUID        NOT NULL,
    session_token   VARCHAR(255) UNIQUE NOT NULL,
    session_type    VARCHAR(20)  NOT NULL,
    port            INTEGER      NOT NULL,
    pid             INTEGER,
    status          VARCHAR(20)  DEFAULT 'active',
    created_at      TIMESTAMPTZ  DEFAULT NOW(),
    expires_at      TIMESTAMPTZ  NOT NULL,

    CONSTRAINT fk_terminal_sessions_account
        FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE,
    CONSTRAINT chk_session_type
        CHECK (session_type IN ('terminal', 'codeserver'))
);

CREATE INDEX        IF NOT EXISTS idx_terminal_sessions_account_id  ON terminal_sessions(account_id);
CREATE INDEX        IF NOT EXISTS idx_terminal_sessions_token       ON terminal_sessions(session_token);
CREATE INDEX        IF NOT EXISTS idx_terminal_sessions_status      ON terminal_sessions(status);
CREATE INDEX        IF NOT EXISTS idx_terminal_sessions_expires_at  ON terminal_sessions(expires_at);
-- Partial unique: only one active session per port (from 0017)
CREATE UNIQUE INDEX IF NOT EXISTS idx_terminal_sessions_active_port
    ON terminal_sessions(port) WHERE status = 'active';

-- ============================================================
-- phpMyAdmin SSO tokens (from 0036)
-- ============================================================
CREATE TABLE IF NOT EXISTS pma_sso_tokens (
    token              VARCHAR(64)  PRIMARY KEY,
    db_user            VARCHAR(32)  NOT NULL,
    encrypted_password TEXT         NOT NULL,
    created_at         TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    expires_at         TIMESTAMPTZ  NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sso_tokens_expires ON pma_sso_tokens(expires_at);

-- ============================================================
-- Per-domain PHP settings (from 0037)
-- ============================================================
CREATE TABLE IF NOT EXISTS domain_php_settings (
    id                    UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    domain_id             UUID        NOT NULL UNIQUE REFERENCES domains(id) ON DELETE CASCADE,
    account_id            UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    memory_limit          VARCHAR(20)  NOT NULL DEFAULT '256M',
    max_execution_time    INTEGER      NOT NULL DEFAULT 300,
    max_input_time        INTEGER      NOT NULL DEFAULT 120,
    post_max_size         VARCHAR(20)  NOT NULL DEFAULT '64M',
    upload_max_filesize   VARCHAR(20)  NOT NULL DEFAULT '64M',
    max_file_uploads      INTEGER      NOT NULL DEFAULT 20,
    max_input_vars        INTEGER      NOT NULL DEFAULT 1000,
    display_errors        BOOLEAN      NOT NULL DEFAULT FALSE,
    error_reporting       VARCHAR(100) NOT NULL DEFAULT 'E_ALL & ~E_DEPRECATED & ~E_STRICT',
    date_timezone         VARCHAR(100) NOT NULL DEFAULT 'UTC',
    session_gc_maxlifetime INTEGER     NOT NULL DEFAULT 1440,
    custom_settings       JSONB        NOT NULL DEFAULT '{}',
    created_at            TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at            TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_php_settings_account ON domain_php_settings(account_id);

-- ============================================================
-- Per-domain cache settings (from 0033)
-- ============================================================
CREATE TABLE IF NOT EXISTS domain_cache_settings (
    id                     UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    domain_id              UUID        NOT NULL UNIQUE REFERENCES domains(id) ON DELETE CASCADE,
    account_id             UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    cache_enabled          BOOLEAN     NOT NULL DEFAULT FALSE,
    private_cache_enabled  BOOLEAN     NOT NULL DEFAULT FALSE,
    expire_in_seconds      INTEGER     NOT NULL DEFAULT 3600,
    private_expire_seconds INTEGER     NOT NULL DEFAULT 3600,
    max_cache_obj_size     INTEGER     NOT NULL DEFAULT 10000000,
    no_cache_urls          TEXT[]      NOT NULL DEFAULT '{}',
    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cache_settings_account ON domain_cache_settings(account_id);

-- ============================================================
-- URL redirects (from 0028)
-- ============================================================
CREATE TABLE IF NOT EXISTS url_redirects (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id      UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    domain_id       UUID        NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    source_path     VARCHAR(500) NOT NULL,
    destination_url TEXT         NOT NULL,
    redirect_type   INTEGER      NOT NULL DEFAULT 301 CHECK (redirect_type IN (301, 302)),
    is_regex        BOOLEAN      NOT NULL DEFAULT FALSE,
    is_active       BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_url_redirects_unique  ON url_redirects(domain_id, source_path);
CREATE INDEX        IF NOT EXISTS idx_url_redirects_account ON url_redirects(account_id);

-- ============================================================
-- Custom error pages (from 0029)
-- ============================================================
CREATE TABLE IF NOT EXISTS custom_error_pages (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id  UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    domain_id   UUID        NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    error_code  INTEGER      NOT NULL CHECK (error_code IN (400, 401, 403, 404, 500, 502, 503)),
    page_path   TEXT         NOT NULL,
    is_active   BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_error_pages_unique  ON custom_error_pages(domain_id, error_code);
CREATE INDEX        IF NOT EXISTS idx_error_pages_account ON custom_error_pages(account_id);

-- ============================================================
-- Hotlink protection (from 0030)
-- ============================================================
CREATE TABLE IF NOT EXISTS hotlink_protection (
    id                    UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id            UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    domain_id             UUID        UNIQUE NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    is_enabled            BOOLEAN     NOT NULL DEFAULT FALSE,
    allowed_domains       TEXT[]      NOT NULL DEFAULT '{}',
    protected_extensions  TEXT        NOT NULL DEFAULT 'jpg,jpeg,png,gif,webp,svg',
    redirect_url          TEXT,
    allow_empty_referrer  BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_hotlink_account ON hotlink_protection(account_id);

-- ============================================================
-- Directory privacy (from 0031)
-- ============================================================
CREATE TABLE IF NOT EXISTS directory_privacy (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id      UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    domain_id       UUID        NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    directory_path  TEXT         NOT NULL,
    realm_name      VARCHAR(255) NOT NULL DEFAULT 'Restricted Area',
    is_active       BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_dirprivacy_unique  ON directory_privacy(domain_id, directory_path);
CREATE INDEX        IF NOT EXISTS idx_dirprivacy_account ON directory_privacy(account_id);

CREATE TABLE IF NOT EXISTS directory_privacy_users (
    id                   UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    directory_privacy_id UUID        NOT NULL REFERENCES directory_privacy(id) ON DELETE CASCADE,
    username             VARCHAR(100) NOT NULL,
    created_at           TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_dpusers_unique
    ON directory_privacy_users(directory_privacy_id, username);

-- ============================================================
-- Docker containers
-- Final schema: 0051 + 0053 (git/Dockerfile source fields, status 'building'/'deploying')
-- ============================================================
CREATE TABLE IF NOT EXISTS docker_containers (
    id               UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id       UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name             VARCHAR(100) NOT NULL,
    image            VARCHAR(255) NOT NULL,
    tag              VARCHAR(100) NOT NULL DEFAULT 'latest',
    container_id     VARCHAR(64),
    status           VARCHAR(20)  DEFAULT 'created'
                     CHECK (status IN ('created', 'running', 'stopped', 'error', 'deleted',
                                       'building', 'deploying')),
    port             INTEGER,
    container_port   INTEGER      DEFAULT 80,
    memory_limit_mb  INTEGER      DEFAULT 256,
    cpu_limit_pct    INTEGER      DEFAULT 25,
    env_vars         JSONB        DEFAULT '{}',
    volumes          JSONB        DEFAULT '[]',
    network_name     VARCHAR(100),
    restart_policy   VARCHAR(20)  DEFAULT 'unless-stopped',
    -- Git/Dockerfile source (from 0053)
    source_type      VARCHAR(20)  DEFAULT 'image'
                     CHECK (source_type IN ('image', 'dockerfile')),
    credential_id    UUID,        -- FK to git_credentials (added in 0006_integrations)
    git_repo_url     VARCHAR(500),
    git_branch       VARCHAR(100) DEFAULT 'main',
    dockerfile_path  VARCHAR(500) DEFAULT 'Dockerfile',
    build_context    VARCHAR(500) DEFAULT '.',
    deploy_on_push   BOOLEAN      DEFAULT FALSE,
    webhook_secret   VARCHAR(100),
    last_build_log   TEXT,
    created_at       TIMESTAMPTZ  DEFAULT NOW(),
    updated_at       TIMESTAMPTZ  DEFAULT NOW()
);

CREATE INDEX        IF NOT EXISTS idx_docker_containers_account_id ON docker_containers(account_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_docker_containers_name
    ON docker_containers(account_id, name) WHERE status != 'deleted';
CREATE INDEX        IF NOT EXISTS idx_docker_webhook
    ON docker_containers(webhook_secret) WHERE webhook_secret IS NOT NULL;

-- ============================================================
-- Docker deploy events (from 0053)
-- ============================================================
CREATE TABLE IF NOT EXISTS docker_deploy_events (
    id             UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    container_id   UUID        NOT NULL REFERENCES docker_containers(id) ON DELETE CASCADE,
    trigger        VARCHAR(20)  NOT NULL CHECK (trigger IN ('webhook', 'manual', 'initial')),
    commit_hash    VARCHAR(40),
    commit_message VARCHAR(500),
    status         VARCHAR(20)  NOT NULL DEFAULT 'pending'
                   CHECK (status IN ('pending', 'building', 'deploying', 'success', 'failed')),
    log            TEXT,
    started_at     TIMESTAMPTZ  DEFAULT NOW(),
    completed_at   TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_docker_deploy_container ON docker_deploy_events(container_id);
CREATE INDEX IF NOT EXISTS idx_docker_deploy_completed ON docker_deploy_events(completed_at)
    WHERE completed_at IS NOT NULL;

-- ============================================================
-- Load balancers (from 0055)
-- ============================================================
CREATE TABLE IF NOT EXISTS load_balancers (
    id                   UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id           UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    domain_id            UUID        NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    name                 VARCHAR(100) NOT NULL,
    strategy             VARCHAR(20)  NOT NULL DEFAULT 'roundrobin'
                         CHECK (strategy IN ('roundrobin', 'leastconn', 'iphash')),
    context_path         VARCHAR(255) NOT NULL DEFAULT '/',
    enabled              BOOLEAN      NOT NULL DEFAULT TRUE,
    health_check_enabled BOOLEAN      NOT NULL DEFAULT FALSE,
    health_check_url     VARCHAR(255) DEFAULT '/health',
    health_check_interval INTEGER     DEFAULT 30,
    health_check_timeout  INTEGER     DEFAULT 5,
    health_check_retries  INTEGER     DEFAULT 3,
    sticky_sessions      BOOLEAN      NOT NULL DEFAULT FALSE,
    status               VARCHAR(20)  NOT NULL DEFAULT 'active'
                         CHECK (status IN ('active', 'disabled', 'error', 'deleted')),
    created_at           TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at           TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX        IF NOT EXISTS idx_load_balancers_account ON load_balancers(account_id);
CREATE INDEX        IF NOT EXISTS idx_load_balancers_domain  ON load_balancers(domain_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_load_balancers_domain_path
    ON load_balancers(domain_id, context_path) WHERE status != 'deleted';

CREATE TABLE IF NOT EXISTS lb_backends (
    id                UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    lb_id             UUID        NOT NULL REFERENCES load_balancers(id) ON DELETE CASCADE,
    address           VARCHAR(255) NOT NULL,
    weight            INTEGER      NOT NULL DEFAULT 1 CHECK (weight >= 1 AND weight <= 100),
    max_connections   INTEGER      NOT NULL DEFAULT 100,
    init_timeout      INTEGER      NOT NULL DEFAULT 60,
    retry_timeout     INTEGER      NOT NULL DEFAULT 0,
    enabled           BOOLEAN      NOT NULL DEFAULT TRUE,
    health_status     VARCHAR(20)  NOT NULL DEFAULT 'unknown'
                      CHECK (health_status IN ('healthy', 'unhealthy', 'unknown')),
    last_health_check TIMESTAMPTZ,
    last_health_error TEXT,
    label             VARCHAR(100),
    created_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_lb_backends_lb ON lb_backends(lb_id);

-- ============================================================
-- Cloudflare DNS sync + DDNS (from 0056 + 0057)
-- Note: ddns_config has no last_known_ipv6 (dropped in 0057).
-- ============================================================
CREATE TABLE IF NOT EXISTS domain_cf_configs (
    id                    UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    domain_id             UUID        NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    account_id            UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    cf_api_token_encrypted TEXT        NOT NULL,
    cf_zone_id            VARCHAR(64)  NOT NULL,
    cf_zone_name          VARCHAR(255) NOT NULL,
    enabled               BOOLEAN      NOT NULL DEFAULT TRUE,
    proxy_default         BOOLEAN      NOT NULL DEFAULT FALSE,
    last_sync_at          TIMESTAMPTZ,
    last_sync_error       TEXT,
    sync_status           VARCHAR(20)  NOT NULL DEFAULT 'idle'
                          CHECK (sync_status IN ('idle', 'syncing', 'success', 'error')),
    created_at            TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at            TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_domain_cf_configs_domain  ON domain_cf_configs(domain_id);
CREATE INDEX        IF NOT EXISTS idx_domain_cf_configs_account ON domain_cf_configs(account_id);

CREATE TABLE IF NOT EXISTS ddns_config (
    id               UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    enabled          BOOLEAN      NOT NULL DEFAULT FALSE,
    check_interval   INTEGER      NOT NULL DEFAULT 300,
    last_known_ipv4  VARCHAR(45),
    last_check_at    TIMESTAMPTZ,
    last_change_at   TIMESTAMPTZ,
    provider         VARCHAR(20)  NOT NULL DEFAULT 'ipify'
                     CHECK (provider IN ('ipify', 'ifconfig', 'icanhazip')),
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- ============================================================
-- Email IP pool (from 0058)
-- ============================================================
CREATE TABLE IF NOT EXISTS email_ip_pool (
    id                    UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    ip_address            VARCHAR(45)  NOT NULL,
    ip_version            SMALLINT     NOT NULL DEFAULT 4 CHECK (ip_version IN (4, 6)),
    ptr_hostname          VARCHAR(255),
    helo_name             VARCHAR(255),
    status                VARCHAR(20)  NOT NULL DEFAULT 'active'
                          CHECK (status IN ('active', 'warming', 'flagged', 'disabled', 'retired')),
    priority              INTEGER      NOT NULL DEFAULT 100,
    warmup_started_at     TIMESTAMPTZ,
    warmup_rate_limit     INTEGER      DEFAULT 50,
    warmup_duration_days  INTEGER      DEFAULT 30,
    last_rbl_check_at     TIMESTAMPTZ,
    rbl_listed_count      INTEGER      NOT NULL DEFAULT 0,
    rbl_total_checked     INTEGER      NOT NULL DEFAULT 0,
    ptr_verified          BOOLEAN      DEFAULT FALSE,
    ptr_verified_at       TIMESTAMPTZ,
    notes                 TEXT,
    created_at            TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at            TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_email_ip_pool_ip     ON email_ip_pool(ip_address);
CREATE INDEX        IF NOT EXISTS idx_email_ip_pool_status ON email_ip_pool(status);

CREATE TABLE IF NOT EXISTS email_ip_rbl_history (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    pool_ip_id  UUID        NOT NULL REFERENCES email_ip_pool(id) ON DELETE CASCADE,
    provider    VARCHAR(100) NOT NULL,
    listed      BOOLEAN      NOT NULL DEFAULT FALSE,
    detail      TEXT,
    checked_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_email_ip_rbl_history_ip
    ON email_ip_rbl_history(pool_ip_id);
CREATE INDEX IF NOT EXISTS idx_email_ip_rbl_history_checked
    ON email_ip_rbl_history(checked_at DESC);

CREATE TABLE IF NOT EXISTS email_ip_domain_routes (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    domain_id   UUID        NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    pool_ip_id  UUID        NOT NULL REFERENCES email_ip_pool(id) ON DELETE CASCADE,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    UNIQUE(domain_id)
);

CREATE INDEX IF NOT EXISTS idx_email_ip_domain_routes_pool ON email_ip_domain_routes(pool_ip_id);

CREATE TABLE IF NOT EXISTS email_ip_pool_events (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    pool_ip_id  UUID        REFERENCES email_ip_pool(id) ON DELETE SET NULL,
    event_type  VARCHAR(30)  NOT NULL
                CHECK (event_type IN ('blacklisted', 'delisted', 'failover',
                       'warmup_start', 'warmup_complete', 'disabled', 'enabled',
                       'ptr_mismatch', 'config_regenerated', 'spf_updated')),
    details     JSONB        DEFAULT '{}'::JSONB,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_email_ip_pool_events_ip
    ON email_ip_pool_events(pool_ip_id);
CREATE INDEX IF NOT EXISTS idx_email_ip_pool_events_created
    ON email_ip_pool_events(created_at DESC);

-- ============================================================
-- Email marketing tables (from 0059)
-- ============================================================
CREATE TABLE IF NOT EXISTS email_marketing_lists (
    id               UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id       UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name             VARCHAR(255) NOT NULL,
    from_name        VARCHAR(255) NOT NULL,
    from_email       VARCHAR(255) NOT NULL,
    reply_to         VARCHAR(255),
    description      TEXT,
    subscriber_count INTEGER      NOT NULL DEFAULT 0,
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX        IF NOT EXISTS idx_eml_lists_account      ON email_marketing_lists(account_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_eml_lists_name_account ON email_marketing_lists(account_id, name);

CREATE TABLE IF NOT EXISTS email_marketing_subscribers (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    list_id         UUID        NOT NULL REFERENCES email_marketing_lists(id) ON DELETE CASCADE,
    account_id      UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    email           VARCHAR(255) NOT NULL,
    first_name      VARCHAR(100),
    last_name       VARCHAR(100),
    status          VARCHAR(20)  NOT NULL DEFAULT 'subscribed'
                    CHECK (status IN ('subscribed', 'unsubscribed', 'bounced', 'complained')),
    custom_fields   JSONB        NOT NULL DEFAULT '{}',
    tags            TEXT[]       NOT NULL DEFAULT '{}',
    subscribed_at   TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    unsubscribed_at TIMESTAMPTZ,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX        IF NOT EXISTS idx_eml_subs_list       ON email_marketing_subscribers(list_id);
CREATE INDEX        IF NOT EXISTS idx_eml_subs_account    ON email_marketing_subscribers(account_id);
CREATE INDEX        IF NOT EXISTS idx_eml_subs_status     ON email_marketing_subscribers(list_id, status);
CREATE UNIQUE INDEX IF NOT EXISTS idx_eml_subs_email_list ON email_marketing_subscribers(list_id, email);

CREATE TABLE IF NOT EXISTS email_marketing_campaigns (
    id                 UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id         UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    list_id            UUID        NOT NULL REFERENCES email_marketing_lists(id),
    name               VARCHAR(255) NOT NULL,
    subject            VARCHAR(500) NOT NULL,
    from_name          VARCHAR(255) NOT NULL,
    from_email         VARCHAR(255) NOT NULL,
    reply_to           VARCHAR(255),
    html_body          TEXT,
    text_body          TEXT,
    status             VARCHAR(20)  NOT NULL DEFAULT 'draft'
                       CHECK (status IN ('draft', 'scheduled', 'sending', 'sent', 'paused', 'cancelled')),
    scheduled_at       TIMESTAMPTZ,
    started_at         TIMESTAMPTZ,
    finished_at        TIMESTAMPTZ,
    send_rate          INTEGER      NOT NULL DEFAULT 100,
    total_sends        INTEGER      NOT NULL DEFAULT 0,
    sent_count         INTEGER      NOT NULL DEFAULT 0,
    failed_count       INTEGER      NOT NULL DEFAULT 0,
    opened_count       INTEGER      NOT NULL DEFAULT 0,
    clicked_count      INTEGER      NOT NULL DEFAULT 0,
    bounced_count      INTEGER      NOT NULL DEFAULT 0,
    unsubscribed_count INTEGER      NOT NULL DEFAULT 0,
    complained_count   INTEGER      NOT NULL DEFAULT 0,
    created_at         TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_eml_campaigns_account ON email_marketing_campaigns(account_id);
CREATE INDEX IF NOT EXISTS idx_eml_campaigns_status  ON email_marketing_campaigns(status);
CREATE INDEX IF NOT EXISTS idx_eml_campaigns_sched
    ON email_marketing_campaigns(scheduled_at) WHERE status = 'scheduled';

CREATE TABLE IF NOT EXISTS email_marketing_sends (
    id                UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    campaign_id       UUID        NOT NULL REFERENCES email_marketing_campaigns(id) ON DELETE CASCADE,
    subscriber_id     UUID        NOT NULL REFERENCES email_marketing_subscribers(id) ON DELETE CASCADE,
    account_id        UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    status            VARCHAR(20)  NOT NULL DEFAULT 'pending'
                      CHECK (status IN ('pending', 'sent', 'failed', 'skipped')),
    message_id        VARCHAR(512),
    unsubscribe_token VARCHAR(64)  NOT NULL UNIQUE,
    error_message     TEXT,
    sent_at           TIMESTAMPTZ,
    created_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_eml_sends_campaign
    ON email_marketing_sends(campaign_id, status);
CREATE INDEX IF NOT EXISTS idx_eml_sends_subscriber
    ON email_marketing_sends(subscriber_id);
CREATE INDEX IF NOT EXISTS idx_eml_sends_pending
    ON email_marketing_sends(campaign_id, created_at) WHERE status = 'pending';

CREATE TABLE IF NOT EXISTS email_marketing_events (
    id         UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    send_id    UUID        NOT NULL REFERENCES email_marketing_sends(id) ON DELETE CASCADE,
    event_type VARCHAR(20)  NOT NULL
               CHECK (event_type IN ('opened', 'clicked', 'bounced', 'unsubscribed', 'complained')),
    url        TEXT,
    ip_address TEXT,
    user_agent TEXT,
    created_at TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_eml_events_send ON email_marketing_events(send_id);
CREATE INDEX IF NOT EXISTS idx_eml_events_type ON email_marketing_events(event_type, created_at DESC);

CREATE TABLE IF NOT EXISTS email_marketing_templates (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id  UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name        VARCHAR(255) NOT NULL,
    description TEXT,
    html_body   TEXT         NOT NULL,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX        IF NOT EXISTS idx_eml_templates_account      ON email_marketing_templates(account_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_eml_templates_name_account ON email_marketing_templates(account_id, name);

-- ============================================================
-- AI assistant settings and tables (from 0060 + 0061)
-- ============================================================
CREATE TABLE IF NOT EXISTS ai_settings (
    id                       INTEGER      PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    enabled                  BOOLEAN      NOT NULL DEFAULT FALSE,
    chat_enabled             BOOLEAN      NOT NULL DEFAULT TRUE,
    autonomous_enabled       BOOLEAN      NOT NULL DEFAULT FALSE,
    provider                 VARCHAR(50)  NOT NULL DEFAULT 'openrouter',
    api_key_encrypted        TEXT,
    custom_api_url           TEXT,        -- from 0061
    model                    VARCHAR(200) NOT NULL DEFAULT 'anthropic/claude-sonnet-4',
    temperature              REAL         NOT NULL DEFAULT 0.3
                             CHECK (temperature >= 0 AND temperature <= 2),
    max_tokens               INTEGER      NOT NULL DEFAULT 4096
                             CHECK (max_tokens > 0 AND max_tokens <= 128000),
    system_prompt            TEXT,
    autonomous_interval_secs INTEGER      NOT NULL DEFAULT 21600
                             CHECK (autonomous_interval_secs >= 3600),
    digest_hour              INTEGER      NOT NULL DEFAULT 8
                             CHECK (digest_hour >= 0 AND digest_hour <= 23),
    last_digest_sent_at      TIMESTAMPTZ,
    created_at               TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at               TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

INSERT INTO ai_settings (id) VALUES (1) ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS ai_chat_sessions (
    id            UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id    UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    title         VARCHAR(255) NOT NULL DEFAULT 'New Chat',
    is_active     BOOLEAN      NOT NULL DEFAULT TRUE,
    message_count INTEGER      NOT NULL DEFAULT 0,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ai_sessions_account
    ON ai_chat_sessions(account_id, created_at DESC);

CREATE TABLE IF NOT EXISTS ai_chat_messages (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id      UUID        NOT NULL REFERENCES ai_chat_sessions(id) ON DELETE CASCADE,
    role            VARCHAR(20)  NOT NULL
                    CHECK (role IN ('system', 'user', 'assistant', 'tool')),
    content         TEXT,
    tool_calls      JSONB,
    tool_call_id    VARCHAR(255),
    tool_name       VARCHAR(100),
    tool_result     JSONB,
    safety_level    VARCHAR(20)  DEFAULT 'read'
                    CHECK (safety_level IN ('read', 'write', 'danger')),
    approval_status VARCHAR(20)  DEFAULT 'none'
                    CHECK (approval_status IN ('none', 'pending', 'approved', 'rejected')),
    tokens_input    INTEGER,
    tokens_output   INTEGER,
    model_used      VARCHAR(200),
    duration_ms     INTEGER,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ai_messages_session
    ON ai_chat_messages(session_id, created_at ASC);

CREATE TABLE IF NOT EXISTS ai_autonomous_reports (
    id                BIGSERIAL    PRIMARY KEY,
    report_type       VARCHAR(50)  NOT NULL DEFAULT 'daily_digest'
                      CHECK (report_type IN ('daily_digest', 'critical_alert', 'weekly_summary')),
    summary           TEXT         NOT NULL,
    findings          JSONB        NOT NULL DEFAULT '[]',
    severity          VARCHAR(20)  NOT NULL DEFAULT 'info'
                      CHECK (severity IN ('info', 'warning', 'critical')),
    metrics_snapshot  JSONB,
    model_used        VARCHAR(200),
    tokens_used       INTEGER,
    duration_ms       INTEGER,
    notification_sent BOOLEAN      NOT NULL DEFAULT FALSE,
    created_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ai_reports_created
    ON ai_autonomous_reports(report_type, created_at DESC);

CREATE TABLE IF NOT EXISTS ai_autonomous_logs (
    id         BIGSERIAL    PRIMARY KEY,
    report_id  BIGINT       REFERENCES ai_autonomous_reports(id) ON DELETE CASCADE,
    check_type VARCHAR(50)  NOT NULL,
    status     VARCHAR(20)  NOT NULL DEFAULT 'ok'
               CHECK (status IN ('ok', 'warning', 'critical', 'error')),
    message    TEXT         NOT NULL,
    details    JSONB,
    created_at TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ai_logs_report ON ai_autonomous_logs(report_id);

CREATE TABLE IF NOT EXISTS ai_tool_executions (
    id               BIGSERIAL    PRIMARY KEY,
    session_id       UUID         REFERENCES ai_chat_sessions(id) ON DELETE SET NULL,
    message_id       UUID         REFERENCES ai_chat_messages(id) ON DELETE SET NULL,
    tool_name        VARCHAR(100) NOT NULL,
    tool_input       JSONB        NOT NULL,
    tool_output      JSONB,
    safety_level     VARCHAR(20)  NOT NULL,
    approved_by      UUID         REFERENCES accounts(id) ON DELETE SET NULL,
    execution_status VARCHAR(20)  NOT NULL DEFAULT 'pending'
                     CHECK (execution_status IN ('pending', 'approved', 'rejected', 'executed', 'failed')),
    error_message    TEXT,
    duration_ms      INTEGER,
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ai_tool_exec_session
    ON ai_tool_executions(session_id, created_at DESC);

COMMIT;
