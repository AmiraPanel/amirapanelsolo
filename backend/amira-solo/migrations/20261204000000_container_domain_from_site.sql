-- A container published before 1.29.0 under a name
-- other than its domain has no domain_id (20261121000211 filled it only
-- where the name was the domain), so the panel did not count it as the
-- site's backend, and the start-time mend wrote its site as a files site.
-- Its domain is the one whose site proxies to its port (web_proxy_sites),
-- of the same account; only a single such match is taken.
UPDATE docker_containers c
   SET domain_id = m.domain_id, updated_at = NOW()
  FROM (SELECT c2.id, MIN(d.id::text)::uuid AS domain_id
          FROM docker_containers c2
          JOIN web_proxy_sites w ON w.port = c2.port
          JOIN domains d ON d.domain = w.domain AND d.account_id = c2.account_id
         WHERE c2.domain_id IS NULL AND c2.status IS DISTINCT FROM 'deleted' AND c2.port IS NOT NULL
         GROUP BY c2.id
        HAVING COUNT(*) = 1) m
 WHERE c.id = m.id;
