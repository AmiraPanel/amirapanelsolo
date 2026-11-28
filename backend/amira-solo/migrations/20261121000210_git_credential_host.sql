-- A saved Git credential (access token) is sent only to the one Git host it
-- belongs to (as Pro 0171). Before, a Docker Git build could point at any
-- HTTPS repository and the token went along to that host: a deploy-scoped API
-- key or an MCP token could collect it with a repository URL on its own
-- server.
--
-- host: lower-case host name (no port). NULL = not yet known: the first build
-- that uses the credential binds it to that repository's host.
ALTER TABLE git_credentials ADD COLUMN IF NOT EXISTS host TEXT;

-- Existing credentials: the host of the repositories they already serve,
-- when that is a single host; else the provider's public host.
UPDATE git_credentials c SET host = u.host
FROM (
    SELECT credential_id, min(h) AS host, count(DISTINCT h) AS hosts
    FROM (
        SELECT credential_id, lower(substring(git_repo_url FROM '^[a-zA-Z]+://(?:[^/@]*@)?([^/:@?#]+)')) AS h
          FROM docker_containers WHERE credential_id IS NOT NULL AND git_repo_url IS NOT NULL
    ) used
    WHERE h IS NOT NULL AND h <> ''
    GROUP BY credential_id
) u
WHERE c.id = u.credential_id AND u.hosts = 1 AND c.host IS NULL;

UPDATE git_credentials SET host = 'github.com' WHERE host IS NULL AND provider = 'github'
    AND NOT EXISTS (SELECT 1 FROM docker_containers d WHERE d.credential_id = git_credentials.id);
UPDATE git_credentials SET host = 'gitlab.com' WHERE host IS NULL AND provider = 'gitlab'
    AND NOT EXISTS (SELECT 1 FROM docker_containers d WHERE d.credential_id = git_credentials.id);
