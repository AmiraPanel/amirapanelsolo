-- Which Cloudflare DNS records the panel manages for each domain, and how it
-- came to manage them (services::cloudflare_zones). Deleting a domain offers
-- to remove exactly these records — never anything the panel did not write
-- or adopt — and from a merged SPF record only the mechanisms it added.
-- Same table as Amira Pro (migration 0118).
--
-- origin:
--   created  the panel created the record (or replaced its content with its own)
--   adopted  the record already existed with the panel's content
--   merged   someone else's SPF record the panel added `spf_added` to
--   legacy   tracked before this ledger existed (offered for cleanup, never
--            pre-selected)

CREATE TABLE IF NOT EXISTS cf_record_ownership (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    domain_id     UUID NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    zone_id       VARCHAR(64) NOT NULL,
    cf_record_id  VARCHAR(64) NOT NULL,
    record_type   VARCHAR(16) NOT NULL,
    -- Full name, lower case, no trailing dot.
    name          VARCHAR(255) NOT NULL,
    -- Content as the panel wrote or found it.
    content       TEXT NOT NULL,
    -- web | mx | spf | dkim | dmarc | dns
    kind          VARCHAR(16) NOT NULL,
    origin        VARCHAR(16) NOT NULL
                  CHECK (origin IN ('created', 'adopted', 'merged', 'legacy')),
    spf_added     TEXT[] NOT NULL DEFAULT '{}',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (zone_id, cf_record_id)
);

CREATE INDEX IF NOT EXISTS idx_cf_record_ownership_domain ON cf_record_ownership(domain_id);

-- Records already linked through dns_records.cf_record_id. Before this
-- ledger every Solo write path (auto-setup, full sync, DNS editor) CREATED
-- the record it tracked — none adopted an existing one — so they are
-- recorded as 'created' and pre-selected for cleanup like before (Solo used
-- to delete them on every domain delete).
INSERT INTO cf_record_ownership (domain_id, zone_id, cf_record_id, record_type, name, content, kind, origin, spf_added)
SELECT r.domain_id,
       c.cf_zone_id,
       r.cf_record_id,
       upper(r.record_type),
       lower(CASE WHEN r.name IN ('@', '') THEN d.domain
                  WHEN lower(rtrim(r.name, '.')) = lower(d.domain)
                    OR lower(rtrim(r.name, '.')) LIKE '%.' || lower(d.domain) THEN rtrim(r.name, '.')
                  ELSE r.name || '.' || d.domain END),
       r.content,
       CASE
           WHEN upper(r.record_type) IN ('A', 'AAAA', 'CNAME') AND r.name IN ('@', '', 'www') THEN 'web'
           WHEN upper(r.record_type) = 'MX' THEN 'mx'
           WHEN upper(r.record_type) = 'TXT' AND lower(trim(both '"' from r.content)) LIKE 'v=spf1%' THEN 'spf'
           WHEN upper(r.record_type) = 'TXT' AND lower(trim(both '"' from r.content)) LIKE 'v=dmarc1%' THEN 'dmarc'
           WHEN upper(r.record_type) = 'TXT' AND r.name LIKE '%._domainkey%' THEN 'dkim'
           ELSE 'dns'
       END,
       'created',
       '{}'
FROM dns_records r
JOIN domain_cf_configs c ON c.domain_id = r.domain_id
JOIN domains d ON d.id = r.domain_id
WHERE r.cf_record_id IS NOT NULL AND r.cf_record_id <> ''
ON CONFLICT (zone_id, cf_record_id) DO NOTHING;
