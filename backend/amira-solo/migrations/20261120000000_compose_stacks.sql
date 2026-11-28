-- Docker Compose stacks deployed through deploy_compose (MCP).
--
-- Before this table a stack left no trace in the panel: it was not listed,
-- docker_remove / delete_app answered "not found", and deleting the domain
-- left it running. One row per compose project (amira_<user>_<domain>).
CREATE TABLE IF NOT EXISTS compose_stacks (
    id           UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id   UUID         NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    domain_id    UUID         REFERENCES domains(id) ON DELETE SET NULL,
    domain       VARCHAR(255) NOT NULL,
    project_name VARCHAR(255) NOT NULL UNIQUE,
    project_dir  TEXT         NOT NULL,
    -- "system_user" is a reserved word in PostgreSQL 16.
    sys_user     VARCHAR(64)  NOT NULL,
    created_at   TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_compose_stacks_account ON compose_stacks (account_id);
CREATE INDEX IF NOT EXISTS idx_compose_stacks_domain ON compose_stacks (domain_id);
