---
id: mail-users-blocked
title: A phone or Outlook can't get mail, or keeps asking for the password
products: [pro, solo]
symptoms: ["phone can't receive email", "Outlook asks for password again and again", "mail app cannot connect", "authentication failed", "whole office lost email"]
tools: [fail2ban_status, fail2ban_unban, email_login_security, email_login_lock, bot_auto_protect, email_dns]
since: 1.34.5
---

# A phone or Outlook can't get mail

## Diagnose

1. The user's public IP and mailbox.
2. `fail2ban_status`: is the address banned in the `dovecot`, `postfix-sasl`
   or `amira-webmail` jail? One old phone with a wrong saved password can get
   a whole office (one shared address) banned.
3. `email_login_security` for the mailbox: failed logins, from where, locked?
4. `bot_auto_protect`: an Auto-protect block also cuts webmail.

## Fix

- `fail2ban_unban <ip>`; unlock the mailbox if it was locked.
- Find the device with the old password (the failed-login list shows the
  address and time) and update it — otherwise it is banned again.
- Offices and mobile networks: the panel treats an address that also has
  successful logins as shared and does not ban it for one device's mistakes
  (fail2ban "trusted shared address", since 1.25).
- Phone set-up issues: the mail host to use is `mail.<domain>` (certificate
  per domain since 1.24.2); ports 993 (IMAP SSL) and 465/587 (SMTP).

## Don't

- Don't disable fail2ban for mail; don't allowlist the whole internet.

## Check

The device syncs; no new ban in the next hour.
