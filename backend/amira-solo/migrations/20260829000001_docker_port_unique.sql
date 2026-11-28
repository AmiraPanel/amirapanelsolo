-- Prevent concurrent container creation from assigning one host port to
-- multiple non-deleted Docker records.
CREATE UNIQUE INDEX IF NOT EXISTS idx_docker_containers_port_unique
    ON docker_containers(port)
    WHERE status != 'deleted' AND port IS NOT NULL;
