-- Certificates the cPanel import installed (issuer 'custom') were stored with
-- auto-renew off, and the renewer only renewed Let's Encrypt certificates, so
-- they simply expired. From 1.13 the import marks them auto-renew and the
-- renewer replaces them with Let's Encrypt once the domain points here.
-- This marks the ones imported before: a domain whose current certificate is
-- still the one a completed import reported installing (no certificate was
-- uploaded or issued for it after that import finished).
UPDATE domains d
SET ssl_auto_renew = TRUE, updated_at = NOW()
WHERE d.ssl_issuer = 'custom'
  AND d.ssl_enabled = TRUE
  AND COALESCE(d.ssl_auto_renew, FALSE) = FALSE
  AND EXISTS (
      SELECT 1
      FROM cpanel_imports ci,
           jsonb_array_elements(COALESCE(ci.report -> 'imported', '[]'::jsonb)) AS line
      WHERE ci.status = 'completed'
        AND ci.account_id = d.account_id
        AND line ->> 'kind' = 'ssl'
        AND lower(line ->> 'name') = lower(d.domain)
        AND NOT EXISTS (
            SELECT 1 FROM ssl_certificates c
            WHERE c.domain_id = d.id
              AND c.created_at > COALESCE(ci.completed_at, ci.updated_at)
        )
  );

UPDATE ssl_certificates c
SET auto_renew = TRUE
FROM domains d
WHERE c.domain_id = d.id
  AND d.ssl_issuer = 'custom'
  AND d.ssl_auto_renew = TRUE
  AND c.issuer = 'custom'
  AND c.cert_path = d.ssl_cert_path
  AND COALESCE(c.auto_renew, FALSE) = FALSE;
