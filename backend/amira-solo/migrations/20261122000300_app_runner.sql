-- How an app is run, recorded once (at deploy / first start) and used by
-- start, stop, restart, suspend, unsuspend and delete: `pm2` with the PM2
-- process name, or `systemd` with the unit name. The panel and the MCP deploy
-- tools used different PM2 names (`<user>-<app>` and `<app>`), and MCP Python
-- apps run under PM2, not under the panel's systemd unit. NULL = not known
-- yet: detected on first use. Additive and idempotent.
ALTER TABLE apps ADD COLUMN IF NOT EXISTS runner TEXT;
ALTER TABLE apps ADD COLUMN IF NOT EXISTS process_name TEXT;
