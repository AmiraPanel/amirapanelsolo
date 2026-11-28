-- Persist FTP password hashes so /etc/proftpd/ftpd.passwd can be regenerated
-- transactionally without resetting existing virtual-user passwords.
ALTER TABLE ftp_accounts
    ADD COLUMN IF NOT EXISTS password_hash TEXT;
