---
id: webmail-problems
title: Webmail errors (draft not saved, can't send, 403)
products: [pro, solo]
symptoms: ["Draft not saved: 403", "Request failed", "Add at least one recipient", "can't send email in webmail", "webmail blank page"]
tools: [waf_list_events, waf_add_exception, email_view_logs, email_track_delivery, panel_update]
since: 1.34.9
---

# Webmail errors

## "Draft not saved: 403 Request failed" / sending fails with 403

Amira Webmail answers on `webmail.<server>` and on `webmail.<each customer
domain>`. Its API carries whole email bodies; the WAF used to read business
email text as command injection and block draft saves and sends on customer
webmail names (129 blocked saves on one server).

- Check `waf_list_events` for `/api/v1/webmail/drafts` or `/send` with rules
  932235 / 932380 / 933120.
- Fixed in panel **1.34.9** (rule 999090: the webmail API on any `webmail.*`
  name skips the WAF; it still needs a webmail login and its own security
  header). Older panel: upgrade (`panel_update`).
- Note for testing: an unauthenticated request to `/api/v1/webmail/*` gets the
  app's own 403 (`{"code":"csrf"}`), which is not the WAF. With the header
  `X-Amira-Webmail: 1` you get 401 when the WAF lets it through.

## "Add at least one recipient" although an address is typed

The address only becomes a recipient (a chip) after Enter, a comma, or leaving
the field. Up to 1.34.6, clicking Send right after typing checked before the
chip existed. Fixed in **1.34.7** (Send takes the typed address). Older panel:
press Enter after the address, or click Send twice.

## Mail sent but not received

`email_track_delivery` for the recipient: delivered / deferred / bounced and
why (recipient server's answer). Spam-folder at the recipient → check the
sending domain's SPF/DKIM/DMARC (`email_dns`).
