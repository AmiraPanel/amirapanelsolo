-- Binary app deployment support: Rust, Go, C++, Zig, etc.
-- Managed via systemd, reverse-proxied through Nginx.

ALTER TABLE apps DROP CONSTRAINT IF EXISTS chk_app_type;
ALTER TABLE apps ADD CONSTRAINT chk_app_type
    CHECK (app_type IN ('nodejs', 'python', 'binary'));

ALTER TABLE apps ADD COLUMN IF NOT EXISTS args TEXT;
ALTER TABLE apps ADD COLUMN IF NOT EXISTS health_check_path VARCHAR(255);

ALTER TABLE plans ADD COLUMN IF NOT EXISTS allow_binary_apps BOOLEAN NOT NULL DEFAULT TRUE;
