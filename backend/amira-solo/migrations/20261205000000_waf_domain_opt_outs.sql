-- A website's WAF opt-out (MCP waf_domain_config off)
-- was stored by domain name in panel_settings and outlived the domain: a
-- new owner of the same name inherited it. It is kept by the domain's id
-- now and goes with the domain.
CREATE TABLE IF NOT EXISTS waf_domain_opt_outs (
    domain_id  UUID        PRIMARY KEY REFERENCES domains(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- A name-keyed entry goes to the domain of that name only when that domain
-- already existed when the entry was written (the same incarnation); long
-- names were keyed by their SHA-256.
INSERT INTO waf_domain_opt_outs (domain_id)
SELECT d.id
  FROM panel_settings s
  JOIN domains d
    ON s.key IN ('waf_domain_off:' || lower(d.domain),
                 'waf_domain_off:#' || encode(sha256(convert_to(lower(d.domain), 'UTF8')), 'hex'))
 WHERE s.key LIKE 'waf_domain_off:%'
   AND d.created_at <= s.updated_at
ON CONFLICT (domain_id) DO NOTHING;

DELETE FROM panel_settings WHERE key LIKE 'waf_domain_off:%';
