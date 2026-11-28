-- Apps "Startup Mode" is now applied (Auto = comes back after a reboot,
-- Manual = stays stopped until started). Until now the field was ignored
-- and every app came back after a reboot, while the stored value was
-- 'manual' by default. Existing apps become 'auto' so they keep coming
-- back; new apps default to 'auto' too.
UPDATE apps SET startup_mode = 'auto' WHERE startup_mode IS NULL OR startup_mode = 'manual';
ALTER TABLE apps ALTER COLUMN startup_mode SET DEFAULT 'auto';
