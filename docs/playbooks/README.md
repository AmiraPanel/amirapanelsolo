# Amira Panel playbooks

Short, tested procedures for the problems hosting customers actually open
tickets about. They are written for **the AI assistant** (the panel's built-in
assistant, or Claude / ChatGPT / Codex connected over MCP) and for the
**people** who run the panel: a hosting provider's support staff, or a site
owner on their own server.

Every playbook comes from a real case on a production Amira server. When we
fix a new problem, the playbook is added or updated in the same commit as the
fix, so the next release teaches every panel what we learned.

## The balance: protect without getting in the way

A hosting provider loses customers two ways: a hacked site, or a panel so
strict that normal work breaks ("I can't save my page", "my staff got
blocked", "my email is going to spam"). Both end in bad reviews. Every
playbook follows these rules:

1. **Find the exact cause before changing anything.** Read the event, the log
   line, the score. "Turn the firewall off" is never the answer to a 403.
2. **Make the smallest change that fixes it.** One rule, one field, one page,
   one site, one address range — not the whole server. Prefer a per-site WAF
   exception over disabling a rule; an allowlist entry over turning
   Auto-protect off; a mailbox setting over a server-wide spam score.
3. **Reversible first.** Quarantine instead of delete. Back up a database
   before editing it. Blocks expire; exceptions have notes saying why.
4. **Tell the user what you changed and why**, in plain words, and how to undo
   it.
5. **Ask before anything that affects other people**: logging users out,
   resetting passwords, restarting a service, changing a server-wide setting,
   deleting data.
6. **If it is a bug in the panel, say so.** Some problems can only be fixed by
   a panel update (for example a WAF rule that blocks every WordPress site).
   Apply the narrow workaround in the playbook, and tell the admin to upgrade
   (`panel_update` shows whether a newer release exists).

## Playbooks

| Playbook | Typical ticket |
|---|---|
| [waf-403-false-positive.md](waf-403-false-positive.md) | "403 Forbidden when I save / log in / submit a form" |
| [visitors-blocked.md](visitors-blocked.md) | "My customers / staff cannot open the site", "site works on 4G but not in the office" |
| [wordpress-editor-and-uploads.md](wordpress-editor-and-uploads.md) | "Can't upload images", "Insert into post does nothing", "Divi: Your save has failed" |
| [wordpress-file-changed.md](wordpress-file-changed.md) | "PHP files changed outside an update", a virtual patch is active, a 403 from a virtual patch |
| [wordpress-hardening.md](wordpress-hardening.md) | "Make my WordPress secure" — what to always do, what to ask first, what not to do |
| [hacked-wordpress.md](hacked-wordpress.md) | "Google shows casino spam for my site", "strange files", "site redirects" |
| [phishing-and-spam-in-inbox.md](phishing-and-spam-in-inbox.md) | "I received a fake cPanel / mailbox deactivation email", "too much spam" |
| [webmail-problems.md](webmail-problems.md) | "Draft not saved: 403", "Add at least one recipient", "can't send" |
| [mail-users-blocked.md](mail-users-blocked.md) | "Phone can't get mail", "Outlook keeps asking for the password" |
| [app-deploy-stuck.md](app-deploy-stuck.md) | "I pushed but the site still runs the old version", "build in progress" |
| [deploy-app-with-ai.md](deploy-app-with-ai.md) | "Deploy my app" — which tool, big files, builds, databases (for Codex/Claude/ChatGPT) |
| [backups-offsite.md](backups-offsite.md) | "Backups to R2 / S3 fail", "backups slow the server during the day" |
| [disk-full.md](disk-full.md) | "Disk almost full", "site down, no space left" |
| [ai-assistant-and-guard.md](ai-assistant-and-guard.md) | How the AI assistant and AI Guard should work together safely |

## Format

Each playbook starts with a front-matter block the assistant uses to pick the
right one:

```yaml
---
id: waf-403-false-positive
title: A 403 when a user saves, logs in or submits a form
products: [pro]          # pro, solo or both
symptoms: [...]          # words customers use
tools: [...]             # panel / MCP tools the procedure uses
since: 1.34.9            # panel version the procedure assumes (older: upgrade first)
---
```

Then: **Symptoms → Diagnose → Fix → Don't → Check → Known causes**. Keep it
short; link to other playbooks instead of repeating them.
