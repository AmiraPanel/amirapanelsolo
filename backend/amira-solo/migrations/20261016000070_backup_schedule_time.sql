-- Optional time of day (HH:MM, server local time) for daily/weekly/monthly
-- backup schedules. NULL keeps the old behaviour: the next run is one
-- interval after the previous one (or after creation).
ALTER TABLE backup_schedules
    ADD COLUMN IF NOT EXISTS time_of_day TEXT
    CHECK (time_of_day IS NULL OR time_of_day ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$');
