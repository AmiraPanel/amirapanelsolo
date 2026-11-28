---
id: visitors-blocked
title: Customers, staff or a whole office cannot open a site
products: [pro]
symptoms: ["site does not open", "403 on every page", "works on 4G not on wifi", "blocked in the office", "site down for some people", "connection timed out for one user"]
tools: [bot_auto_protect, bot_activity, bot_block, fail2ban_status, fail2ban_unban, firewall_status, waf_list_events, ip_reputation_check, cloudflare_protection_status]
since: 1.34.0
---

# Customers, staff or a whole office cannot open a site

When the site works for most people but not for one user, office or mobile
network, an **address block** is the usual cause, not the site itself.
Auto-protect blocks addresses that scan for `/.env`, guess WordPress
passwords, or trip the WAF many times — and many people can share one address
(an office NAT, a mobile carrier, a university). One infected laptop in the
office can get the whole office blocked.

## Diagnose

1. Get the user's **public IP** (they can open "what is my IP" in a browser)
   and the site.
2. `bot_auto_protect` (view): is the address (or its /24) in the newest blocks?
   Each block shows the reason (scanner, trap, waf_repeat, wp_login_campaign)
   and the expiry.
3. `fail2ban_status`: banned for failed SSH / mail / FTP logins? (Mail bans
   affect mail, not the website — see [mail-users-blocked.md](mail-users-blocked.md).)
4. `waf_list_events domain=<site>`: 403s from that address? Then it is a WAF
   rule — see [waf-403-false-positive.md](waf-403-false-positive.md).
5. `ip_reputation_check <ip>`: listed as abusive? Shared/CGNAT ranges often are.

## Fix

- **Unblock now**: `bot_block action=unblock protection_id=<rule_id>
  protection_kind=rule` (the block's rule_id from the view), or
  `fail2ban_unban`.
- **Stop it happening again for legitimate networks**: add the network's
  ranges to the Auto-protect **allowlist** (`bot_auto_protect action=set
  settings={"allowlist": [...]}` — the list replaces the old one, so read it
  first and append). Use the ISP's announced ranges (RIPEstat / bgp.he.net by
  AS number), not single addresses: mobile and office addresses change.
  Allowlisting only skips *automatic* blocks; the WAF and manual blocks still
  apply, so this is safe for big local ISPs.
- Addresses that **logged in to the panel or a mailbox in the last 7 days are
  never auto-blocked**, so staff who use webmail are usually protected already.
- If the block was right (the office really has an infected machine scanning
  sites), unblock, and tell the customer which machine/behaviour triggered it.

## Don't

- Don't turn Auto-protect off for the whole server because one office was
  blocked.
- Don't allowlist "0.0.0.0/0" or a whole country.

## Check

The user opens the site. `bot_auto_protect` shows no new block for that
address in the next hour.

## Known cases

- Lao customers on AP Network, ETL and Lao Telecom were auto-blocked (shared
  addresses, one scanner behind them). Fixed by allowlisting AS150716, AS10226
  and AS9873 ranges on the server (14 CIDRs, 2026-11-02).
- A phone mail app looking up `/autodiscover/autodiscover.xml` was counted as
  an exploit probe and got the owner's phone blocked from every site and
  webmail. Fixed in 1.34.5 (only the ProxyShell form `autodiscover.json`
  counts).
