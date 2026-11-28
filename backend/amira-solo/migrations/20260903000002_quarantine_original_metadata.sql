-- Record the original mode/owner of a quarantined file so a restore puts it
-- back the way it was. Previously the file kept the `chmod 000` applied at
-- quarantine time, so a restored file was unreadable even to its owner and
-- the site stayed broken after the "restore".
ALTER TABLE quarantined_files
    ADD COLUMN IF NOT EXISTS original_mode TEXT,
    ADD COLUMN IF NOT EXISTS original_uid  INTEGER,
    ADD COLUMN IF NOT EXISTS original_gid  INTEGER;
