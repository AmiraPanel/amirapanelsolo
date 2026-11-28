-- Containers and Compose stacks the panel stopped because their account was
-- suspended; unsuspend starts exactly these again (same as Amira Pro's
-- migration 0174). Additive.
ALTER TABLE docker_containers ADD COLUMN IF NOT EXISTS stopped_by_suspension BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE compose_stacks ADD COLUMN IF NOT EXISTS stopped_by_suspension BOOLEAN NOT NULL DEFAULT FALSE;
