---
id: backups-offsite
title: Off-site backups (Cloudflare R2, S3, Wasabi) fail or slow the server
products: [pro, solo]
symptoms: ["backup to R2 failed", "S3 connection test fails", "InvalidPart", "backup slows the website", "backups during office hours"]
tools: [manage_backup_destination, list_backup_schedules, schedule_backup, list_backups, create_backup, get_disk_usage]
since: 1.34.3
---

# Off-site backups

## Connection test or uploads fail

- Panels before **1.34.3** (Pro) / **1.18.5** (Solo) had no AWS CLI installed,
  so S3-compatible backups never worked, and the test always failed. Upgrade.
- R2 large uploads failed with `InvalidPart` because of new AWS checksum
  defaults; fixed in the same releases.
- Endpoint: for R2 use `https://<account>.r2.cloudflarestorage.com` (no bucket
  name in the endpoint), the bucket separately, region `auto`.

## Backups slow the sites during the day

Backups compress files and dump databases; on a busy server that is visible.
Move the schedules outside office hours of the customers' timezone
(`schedule_backup` / the schedule time). Spread schedules (not all accounts at
02:00).

## Disk filling with local copies

Keep fewer local copies when an off-site destination is set (local retention
2–3, off-site longer). See [disk-full.md](disk-full.md).

## Check

`list_backups` shows the new backup at the destination; restore one file from
it once — a backup nobody has restored is a hope, not a backup.
