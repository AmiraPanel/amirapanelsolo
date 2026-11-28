-- Every notification channel can be marked for the AI Security Guard's
-- critical alerts and one-tap approvals (spec §9). Default on. Also the home
-- for the new `discord` channel type (channel_type is text — no change).
ALTER TABLE notification_channels
    ADD COLUMN IF NOT EXISTS critical_alerts boolean NOT NULL DEFAULT TRUE;
