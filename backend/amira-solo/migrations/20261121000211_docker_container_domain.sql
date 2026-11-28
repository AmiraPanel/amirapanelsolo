-- The website a container is published on. Deleting a domain removes its
-- single containers (deploy_docker, Git builds) like its compose stacks; the
-- Git-build publish step already wrote this column, which did not exist.
ALTER TABLE docker_containers ADD COLUMN IF NOT EXISTS domain_id UUID REFERENCES domains(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_docker_containers_domain ON docker_containers (domain_id) WHERE domain_id IS NOT NULL;

-- deploy_docker names a container after its domain unless told otherwise.
UPDATE docker_containers c SET domain_id = d.id
  FROM domains d
 WHERE c.domain_id IS NULL AND c.status IS DISTINCT FROM 'deleted'
   AND c.account_id = d.account_id AND c.name = d.domain;
