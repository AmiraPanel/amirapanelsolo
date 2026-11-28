-- DKIM signing keys are filesystem secrets. Keep only public material in the
-- panel database and erase all historical plaintext copies.
ALTER TABLE dkim_keys DROP COLUMN IF EXISTS private_key;
