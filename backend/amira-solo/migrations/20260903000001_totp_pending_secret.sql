-- B10: staging column for TOTP re-enrolment.
--
-- `POST /auth/totp/setup` used to overwrite `totp_secret` in place, so anyone
-- holding a stolen access token could silently replace an *active* second
-- factor (lockout / 2FA takeover). The new secret is now parked here and only
-- promoted into `totp_secret` by `POST /auth/totp/verify`, after the caller has
-- proved possession of the new authenticator.
ALTER TABLE accounts
    ADD COLUMN IF NOT EXISTS totp_pending_secret TEXT;

COMMENT ON COLUMN accounts.totp_pending_secret IS
    'TOTP secret awaiting confirmation via /auth/totp/verify; NULL once promoted or abandoned.';
