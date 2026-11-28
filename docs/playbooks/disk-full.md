---
id: disk-full
title: The server disk is almost full
products: [pro, solo]
symptoms: ["disk full", "no space left on device", "site down", "database won't start", "backup failed: disk"]
tools: [get_disk_usage, list_backups, email_disk_usage, docker_prune, monitor_resources]
since: 1.34.4
---

# The server disk is almost full

## Find what grew (read-only first)

`get_disk_usage` per account and per folder. The usual suspects:

| Where | What | Safe action |
|---|---|---|
| Panel backups folder | local backup copies, old admin full backups | copy off-site, then keep the newest 2–3 |
| Release downloads | old panel upgrade archives | upgrades since 1.34.4 keep only the newest two |
| Site folders | `error_log` files of hundreds of MB (a PHP warning on every request), cache folders | fix the warning; truncate the log; clear cache |
| Mailboxes | Trash / Junk never emptied | per-mailbox Junk/Trash auto-empty (`email_spam_filter_set junk_days / trash_days`) |
| Docker | old images and build cache | `docker_prune` (unused images only) |
| Restore/migration leftovers | folders from a finished migration | confirm with the admin, then remove |

## Don't

- Don't delete a customer's files or mail without the admin's OK.
- Don't remove the only backup copy; copy off-site first and verify it.

## Check

`get_disk_usage` again; aim for at least 20 % free so the next backup and
updates have room.
