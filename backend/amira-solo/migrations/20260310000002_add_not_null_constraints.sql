-- Add NOT NULL constraints to columns that have defaults but were created nullable,
-- fixing mismatches with non-Option Rust model types.

-- accounts.failed_login_attempts (DEFAULT 0)
UPDATE accounts SET failed_login_attempts = 0 WHERE failed_login_attempts IS NULL;
ALTER TABLE accounts ALTER COLUMN failed_login_attempts SET NOT NULL;

-- plans boolean flags (all have DEFAULT values)
UPDATE plans SET allow_codeserver = FALSE WHERE allow_codeserver IS NULL;
ALTER TABLE plans ALTER COLUMN allow_codeserver SET NOT NULL;

UPDATE plans SET allow_terminal = TRUE WHERE allow_terminal IS NULL;
ALTER TABLE plans ALTER COLUMN allow_terminal SET NOT NULL;

UPDATE plans SET allow_nodejs = FALSE WHERE allow_nodejs IS NULL;
ALTER TABLE plans ALTER COLUMN allow_nodejs SET NOT NULL;

UPDATE plans SET allow_python = FALSE WHERE allow_python IS NULL;
ALTER TABLE plans ALTER COLUMN allow_python SET NOT NULL;

UPDATE plans SET can_create_plans = FALSE WHERE can_create_plans IS NULL;
ALTER TABLE plans ALTER COLUMN can_create_plans SET NOT NULL;
