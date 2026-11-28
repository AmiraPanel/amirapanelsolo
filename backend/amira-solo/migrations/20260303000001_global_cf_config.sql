-- Global Cloudflare API token configuration (single-user panel, singleton table)
CREATE TABLE IF NOT EXISTS global_cf_config (
    id                      UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    singleton               BOOLEAN      NOT NULL DEFAULT TRUE UNIQUE CHECK (singleton = TRUE),
    cf_api_token_encrypted  TEXT         NOT NULL,
    cf_account_id           VARCHAR(64),
    enabled                 BOOLEAN      NOT NULL DEFAULT TRUE,
    proxy_default           BOOLEAN      NOT NULL DEFAULT FALSE,
    auto_setup_on_create    BOOLEAN      NOT NULL DEFAULT TRUE,
    last_verified_at        TIMESTAMPTZ,
    verification_status     VARCHAR(20)  NOT NULL DEFAULT 'unverified'
                            CHECK (verification_status IN ('unverified', 'valid', 'invalid')),
    created_at              TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

ALTER TABLE domain_cf_configs
    ADD COLUMN IF NOT EXISTS token_source VARCHAR(20) NOT NULL DEFAULT 'per_domain'
    CHECK (token_source IN ('per_domain', 'global'));
