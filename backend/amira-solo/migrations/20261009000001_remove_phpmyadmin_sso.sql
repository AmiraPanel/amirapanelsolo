-- ============================================================
-- phpMyAdmin removed — replaced by the built-in database client
-- ============================================================
-- phpMyAdmin single sign-on kept every MySQL database password in the panel
-- database, reversibly encrypted (`encrypted_password`), so the panel could
-- hand it to phpMyAdmin. The built-in database client logs in with a
-- per-account helper login whose password is random per panel process and
-- never stored, so nothing needs a database password any more.
--
-- * Drop the one-time SSO token table (and its tokens).
-- * Forget the stored passwords. The columns stay (nullable, now always
--   NULL): dropping them would break a rollback to the previous binary, whose
--   models still read them. A later release may drop them.
--
-- Idempotent: safe to run again.

DROP TABLE IF EXISTS pma_sso_tokens;

UPDATE databases      SET encrypted_password = NULL WHERE encrypted_password IS NOT NULL;
UPDATE database_users SET encrypted_password = NULL WHERE encrypted_password IS NOT NULL;

COMMENT ON COLUMN databases.encrypted_password IS
    'Unused since phpMyAdmin was removed (always NULL); kept for rollback compatibility.';
COMMENT ON COLUMN database_users.encrypted_password IS
    'Unused since phpMyAdmin was removed (always NULL); kept for rollback compatibility.';
