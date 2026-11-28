---
id: phishing-and-spam-in-inbox
title: Phishing or spam reached the Inbox
products: [pro, solo]
symptoms: ["fake cPanel email", "mailbox deactivation notice", "password expiry email", "too much spam", "spam in inbox", "is this email real"]
tools: [email_view_logs, email_track_delivery, email_spam_filter, email_spam_filter_set, email_login_security]
since: 1.34.8
---

# Phishing or spam reached the Inbox

## Is it phishing?

Fake "mailbox deactivation", "storage full", "password expires" or "cPanel"
notices are the most common. Signs: the sender's real address is an unrelated
domain (e.g. "cPanel on yourdomain.com" `<admin@some-other.org>`), buttons
like **Keep** / **Deactivate**, links to an unknown site or an IPFS address.
Your panel never sends mailbox notices like these. Tell the user: **don't
click, delete it**. If they already entered their password, change that
mailbox password now and check `email_login_security` for logins from
unknown places.

## Why it got through

`email_track_delivery` / `email_view_logs` for the message: it shows the
spam score and the checks. Mail goes to Junk at **6 points** by default (each
mailbox can set its own number). Phishing from a real, correctly configured
domain passes SPF/DMARC, which takes points off; one fake notice scored 5.7.

## Fix (smallest first)

1. **One sender**: block the sender for that mailbox or domain
   (`email_spam_filter_set block_senders=[…]`, add to the existing list), or
   for the whole server in Email Admin → Filters (domain blocklist, rejects at
   delivery).
2. **A mailbox gets too much spam**: lower that mailbox's own Junk score
   (`junk_score` 5) — not the server's.
3. **A family of phishing** (same trick, many senders): that is a filter
   improvement for the panel; report it. Since 1.34.8 mail linking to an IPFS
   gateway gets +4 (rule `AMIRA_IPFS_LINK`), so those notices reach Junk.

## Don't

- Don't lower the server-wide Junk score for everyone because of one message
  (more real mail lands in Junk → "my client's email is missing" tickets).
- Don't block whole big providers (gmail.com, outlook.com).

## Check

Send-time logs for the next copy show the new score / rejection.
