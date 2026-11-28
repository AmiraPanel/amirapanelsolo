-- Deploy history per site (Solo Full Deploy page: ZIP / folder uploads),
-- same table as Amira Pro's 0098_site_git_deploy.sql so the two panels keep
-- one shape. Additive only.

CREATE TABLE IF NOT EXISTS site_deploys (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    domain_id      UUID NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    account_id     UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    source         TEXT NOT NULL,           -- upload | git
    trigger        TEXT NOT NULL,           -- upload | push | manual
    commit_hash    TEXT,
    commit_message TEXT,
    status         TEXT NOT NULL,           -- running | success | failed
    detected       TEXT,
    notes          JSONB,
    error          TEXT,
    started_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at    TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_site_deploys_domain ON site_deploys (domain_id, started_at DESC);
