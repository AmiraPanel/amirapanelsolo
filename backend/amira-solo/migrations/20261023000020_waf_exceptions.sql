-- Per-site WAF exceptions (Security > WAF > events > "Allow this"): on one
-- website (or on every site) one OWASP CRS rule skips one field (or the
-- whole request) on pages under a path. Rendered by services::modsecurity
-- into /etc/modsecurity/modsecurity.conf before the CRS setup include (rule
-- ids 1100000+); the values are validated again there (amira-waf), the
-- CHECKs below are a second line against hand edits. Same table as Amira
-- Pro (amira-api migration 0130).

CREATE TABLE IF NOT EXISTS waf_exceptions (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    -- NULL = every website on the server.
    domain_id   UUID REFERENCES domains(id) ON DELETE CASCADE,
    -- One OWASP CRS detection rule (911xxx-944xxx, 950xxx-956xxx).
    rule_id     TEXT NOT NULL CHECK (rule_id ~ '^9[1-5][0-9]{4}$'),
    -- One field (COLLECTION:name); NULL = the whole rule on those pages.
    target      TEXT CHECK (
        target IS NULL
        OR target ~ '^(ARGS|ARGS_GET|ARGS_POST|REQUEST_COOKIES|REQUEST_HEADERS):[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$'
    ),
    -- Pages whose address starts with this; NULL = every page of the site.
    path_prefix TEXT CHECK (
        path_prefix IS NULL
        OR path_prefix ~ '^/[A-Za-z0-9/_.~%+@:-]{0,199}$'
    ),
    note        TEXT NOT NULL DEFAULT '' CHECK (length(note) <= 500),
    created_by  UUID,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_waf_exceptions_domain ON waf_exceptions (domain_id);

-- The same exception twice would only add a duplicate rule.
CREATE UNIQUE INDEX IF NOT EXISTS uq_waf_exceptions_scope ON waf_exceptions (
    COALESCE(domain_id, '00000000-0000-0000-0000-000000000000'::uuid),
    rule_id,
    COALESCE(target, ''),
    COALESCE(path_prefix, '')
);
