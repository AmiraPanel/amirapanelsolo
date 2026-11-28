---
id: ai-assistant-and-guard
title: How the AI assistant and AI Guard work together safely
products: [pro, solo]
symptoms: ["AI Guard blocked my change", "assistant undid a block", "too many approvals", "approve button not visible"]
tools: [guard_status, guard_incidents, guard_action_undo, guard_approve]
since: 1.34.9
---

# The AI assistant and AI Guard

Two AIs can act on the same server: the **assistant** works for the admin
(on request), **AI Guard** watches for attacks (on its own). They must not
fight each other.

## Rules for the assistant

1. **Before a security change** (deleting or quarantining files, editing
   `.htaccess`, cleaning a database, changing PHP hardening, bot protection or
   the WAF) check `guard_status` and recent `guard_incidents` for that site.
2. **Never undo a Guard action silently.** If Guard blocked an address or
   quarantined a file and the admin wants it back, say what Guard saw and use
   `guard_action_undo` with the admin's OK.
3. **Say when a change may look like an attack** to Guard (mass file
   deletions, many failed requests while testing) and do it as one planned
   batch.
4. Guard ships in **shadow mode** (it reports, it does not act) until the admin
   switches it on; don't change its mode on your own.

## Approvals

- Reading never needs approval; changes do. From 1.34.9 the panel decides from
  the actual request (e.g. a `SELECT` query or reading `.htaccess` is a read)
  and runs read-only database queries read-only.
- Dangerous actions ask for the admin's password.
- Panels before 1.34.6 had an approval box whose Approve button did nothing —
  upgrade.

## Is a Guard alert real? (triage)

Read the incident's evidence before reacting. Real cases from 2026-11-04:

| Alert | Look at | Usually |
|---|---|---|
| "A database dump appeared in the public folder" | file path and size | tiny `.sql` inside `wp-content/plugins/<plugin>/` after a plugin update = the plugin's schema file (fixed in 1.35.1); a large `.sql`/`.zip` in the web root = real, move it out and check who downloaded it |
| "One address downloaded N bytes, 20× usual" | that address's requests in the site log: status codes and paths | mostly 404/403 = a backdoor scanner that found nothing (block it); `/wp-json/wp/v2/posts` pages = a scraper copying public content; 200s on a PHP file in uploads/plugins = real exfiltration |
| "A new database user or grant appeared" | the user name | `amc_<account>` is the panel's database-manager helper (fixed in 1.35.1); anything else not created in the panel = real |

When it is not real, close the incident with a note saying why. When the same
attacker address shows up on many sites, block it on all sites (`bot_block`).
