-- The process monitor inserted a new row (and a security event) for every
-- running suspicious process on every scan: every 30 s from the background
-- task, and on every refresh of the Process Monitor page. From now on there
-- is one OPEN row (action_taken IS NULL) per running process, closed with
-- 'exited' when it is gone; the owner is alerted once per process.
-- Close the old open rows first: anything still running is detected again on
-- the next scan (same as Pro migration 0104).
UPDATE suspicious_processes SET action_taken = 'exited' WHERE action_taken IS NULL;

-- md5(command): command lines can exceed a btree entry's size limit.
CREATE UNIQUE INDEX IF NOT EXISTS uq_suspicious_processes_open
    ON suspicious_processes (pid, COALESCE(user_name, ''), md5(command))
    WHERE action_taken IS NULL;
