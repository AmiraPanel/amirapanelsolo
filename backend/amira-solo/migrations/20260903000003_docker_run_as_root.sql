-- Opt-in root execution for image-based Docker containers.
--
-- Panel-created image containers are normally pinned to the tenant's uid with
-- `--user`, which breaks official images (nginx, mysql, postgres, redis, ...)
-- that need root during startup. `run_as_root = TRUE` drops the uid pin and
-- grants a minimal capability set instead. It is only accepted for containers
-- with no bind mounts: without the uid pin, in-container uid 0 maps to host
-- uid 0 across a bind mount and can write root-owned files into the tenant tree.
ALTER TABLE docker_containers
    ADD COLUMN IF NOT EXISTS run_as_root BOOLEAN NOT NULL DEFAULT FALSE;
