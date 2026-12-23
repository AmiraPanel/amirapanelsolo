-- AI Guard approvals confirmed with a passkey (routes::passkeys::reauth_start):
-- a started re-check is a third kind of passkey ceremony. Bound to the
-- signed-in account, used once, two minutes long.
ALTER TABLE passkey_challenges DROP CONSTRAINT IF EXISTS passkey_challenges_kind_check;
ALTER TABLE passkey_challenges
    ADD CONSTRAINT passkey_challenges_kind_check CHECK (kind IN ('register', 'login', 'reauth'));
