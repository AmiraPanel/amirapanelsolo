-- Server → Reboot: the scheduled reboot (services::reboot_schedule). One row.
--
-- Off by default. The panel itself starts the reboot when it is due (no
-- `shutdown -r HH:MM` any more): it checks every minute, waits while a
-- backup, restore, cPanel import or panel upgrade runs (up to 2 hours), and
-- records the slot it handled BEFORE it reboots, so a slot never fires twice.
--
-- time_of_day: HH:MM, server time. repeat: once (the next time it is that
-- time; turns itself off after it ran or was skipped) or weekly (weekday:
-- mon..sun). once_at: the moment a "once" reboot was set for. armed_at: when
-- the schedule was last switched on or changed; slots before it never fire.
-- last_slot: the slot last handled; last_result: ran | skipped | failed.
-- postponed_reason: set while a due reboot waits for running jobs.
CREATE TABLE IF NOT EXISTS server_reboot_schedule (
    id                 SMALLINT    PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    enabled            BOOLEAN     NOT NULL DEFAULT FALSE,
    time_of_day        TEXT        NOT NULL DEFAULT '03:00'
                       CHECK (time_of_day ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'),
    repeat             TEXT        NOT NULL DEFAULT 'once' CHECK (repeat IN ('once', 'weekly')),
    weekday            TEXT        CHECK (weekday IS NULL OR weekday IN ('mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun')),
    once_at            TIMESTAMPTZ,
    armed_at           TIMESTAMPTZ,
    last_slot          TIMESTAMPTZ,
    last_result        TEXT        CHECK (last_result IS NULL OR last_result IN ('ran', 'skipped', 'failed')),
    last_result_reason TEXT,
    last_result_at     TIMESTAMPTZ,
    postponed_reason   TEXT,
    updated_by         UUID,
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO server_reboot_schedule (id) VALUES (1) ON CONFLICT (id) DO NOTHING;
