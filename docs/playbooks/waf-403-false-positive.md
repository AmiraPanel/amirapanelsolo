---
id: waf-403-false-positive
title: A 403 when a user saves, logs in or submits a form
products: [pro]
symptoms: ["403 Forbidden", "Your save has failed", "request failed", "access denied when saving", "form will not submit", "can't log in to wp-admin"]
tools: [waf_list_events, waf_list_exceptions, waf_add_exception, waf_remove_exception, bot_auto_protect, panel_update]
since: 1.34.9
---

# A 403 when a user saves, logs in or submits a form

The web firewall (ModSecurity with the OWASP Core Rule Set) checks every
request against attack patterns. Real content sometimes looks like an attack:
page-builder layouts contain HTML and code, passwords contain symbols, Lao or
Vietnamese text contains characters some rules dislike. Then the save gets a
403 page (about 700 bytes, "403 Forbidden").

## Diagnose

1. Ask for (or find) the **site**, the **page** and the **time**.
2. `waf_list_events` with `domain=<site>`. Find the event at that time from the
   user's address. Each event shows the rules that matched, the field (e.g.
   `ARGS:html`, `ARGS:password`) and usually `suggested_exceptions`.
3. Read the matched data. Decide honestly:
   - **The user's own work** (their page content, their password, a builder
     save, an editor action, from their usual address while logged in) →
     false positive. Continue below.
   - **A real attack** (unknown address, `/wp-login.php` guessing, `../`,
     `union select` in a search box, scanner user-agent) → leave it blocked.
     Tell the user it was an attack, not them.
4. If the event list is empty but the user still gets 403, it is not the WAF:
   see [visitors-blocked.md](visitors-blocked.md) (an address block) or the
   app's own 403 (e.g. webmail: [webmail-problems.md](webmail-problems.md)).

## Fix

- `waf_add_exception` with the **rule id that matched** (six digits, e.g.
  941160 — never 949110, that is only the total score), the **domain**, the
  **target field** (`ARGS:html`, `ARGS:password`, `ARGS_POST:content`), and a
  **path_prefix** when the problem is one page or endpoint
  (`/wp-admin/admin-ajax.php`, `/wp-json/divi/v1/`). Write a note ("Divi save on
  page X, user report 2026-11-04"). Confirm with the user (the tool returns a
  preview and a confirm_token).
- Several rules on the same field → one exception per rule, same field and
  path. Do not remove the whole rule set.
- If **many sites** hit the same rule on the same WordPress / plugin action,
  it is a panel bug, not a site problem: add the per-site exception for the
  urgent site, and tell the admin to upgrade (`panel_update`) or report it.
  Recent releases ship server-wide exclusions for known WordPress actions
  (block editor, Divi 4/5 saves, Classic Editor "Insert into post", webmail).

## Don't

- Don't switch the WAF off, or set it to detection-only, to fix one site.
- Don't use `waf_disable_rule` (every site on the server) unless the rule is
  wrong for everyone and the admin agreed.
- Don't add exceptions for requests from unknown addresses that you have not
  tied to the user.

## Check

Ask the user to repeat the action. `waf_list_events` shows no new block for
that rule on that page. Tell them which exception was added and that
`waf_remove_exception` undoes it.

## Known causes (real cases)

| Symptom | Rule(s) | Fixed in panel |
|---|---|---|
| WordPress password with symbols refused at login / user create | 942100 on `ARGS:pwd`, `ARGS:pass1` | 1.23.0 (default exclusion) |
| Divi "Your Save Has Failed" (Divi 4 admin-ajax `et_fb_*`, Divi 5 `/wp-json/divi/v1/…`, Divi Flash `difl/v5`) | 932235, 932370, 933120, 941100-941180 | 1.34.5 (rules 1000202/1000203) |
| Classic Editor "Insert into post" does nothing (admin-ajax `send-attachment-to-editor`, `ARGS:html`) | 941160 | 1.34.9 (rule 1000204) |
| Webmail "Draft not saved: 403", send fails on `webmail.<customer domain>` | 932235, 932380, 933120 | 1.34.9 (rule 999090) |
| Lao text in a form or URL | 920 / 942 family on that field | per-site exception on the field |
| A law/document site whose `?doc=` parameter holds SQL-like text | 942100 on `ARGS_GET:doc` | per-site exception (path `/api/law`) |
| Hasura apps (Nuxt/Nhost): sign-in returns 500 "GraphQL Error (Code: 403)", file downloads 500, GraphQL calls 403 on `/v1/graphql` | 942290 (`$variables`), 933160 (`file(…)`), other 93x/94x | next release (rule 1000310: POST `/v1/graphql` skips 930000-944999). Before it: one exception per rule id with path `/v1/graphql`, no website (all sites) |
