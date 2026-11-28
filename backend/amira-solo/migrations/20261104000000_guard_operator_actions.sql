-- AI Security Guard ↔ operator coordination (docs/AI_SECURITY_GUARD.md
-- "Operator changes"): every changing MCP / AI-assistant tool call made by an
-- authenticated administrator is recorded here, server-side, just before it
-- runs. The guard consults these rows for a short window: a detection that a
-- recent administrator change on the SAME site (or, for a security setting,
-- with a matching tool) explains is recorded as an "operator change" and
-- never auto-actioned. Rows are written only by the panel after
-- authentication — nothing a visitor or a hosting account sends can create
-- one. Additive only.

CREATE TABLE IF NOT EXISTS guard_operator_actions (
    id          bigserial   PRIMARY KEY,
    account_id  uuid        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    -- 'assistant' (the panel's AI assistant) | 'mcp' (an MCP client signed
    -- in as the administrator) | 'api_key' (an administrator's API key)
    source      text        NOT NULL,
    tool        text        NOT NULL,
    -- The site the call named (`domain` argument, lower-case), if any.
    site        text,
    -- The path the call named, if any (shown with the incident).
    path        text,
    created_at  timestamptz NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS guard_operator_actions_recent ON guard_operator_actions (created_at DESC);
