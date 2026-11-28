-- Settings → Security: enforced two-factor sign-in and the idle session
-- timeout (services::session_policy). Port of Pro migration 0110.
--
-- A login now starts a session id that every rotated refresh token of that
-- login inherits and every access token carries (`sid`), so API activity can
-- be recorded on the session (last_active_at) and an idle session refused.
-- Existing rows become sessions of their own; OAuth refresh tokens get one
-- from the default and never use it.
ALTER TABLE refresh_tokens ADD COLUMN IF NOT EXISTS session_id UUID;
UPDATE refresh_tokens SET session_id = id WHERE session_id IS NULL;
ALTER TABLE refresh_tokens ALTER COLUMN session_id SET DEFAULT gen_random_uuid();
ALTER TABLE refresh_tokens ALTER COLUMN session_id SET NOT NULL;
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_session_id ON refresh_tokens(session_id);

-- Both settings were seeded by the core migration ('60', 'false') but did
-- nothing until now. Start them off so upgrading signs nobody out and sends
-- nobody to the 2FA setup page: 0 = no idle timeout, 'false' = 2FA not
-- enforced. The owner turns them on again in Settings → Security.
INSERT INTO panel_settings (key, value, category) VALUES
    ('session_timeout_minutes', '0', 'security'),
    ('enforce_2fa', 'false', 'security')
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW();
