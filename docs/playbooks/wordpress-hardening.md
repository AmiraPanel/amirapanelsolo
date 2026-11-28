---
id: wordpress-hardening
title: Harden a WordPress site without breaking it
products: [pro, solo]
symptoms: ["secure my WordPress", "harden site", "security checklist", "after cleanup", "prevent hacking"]
tools: [wp_security_scan, wp_security_fix, wp_plugin, wp_theme, wp_user, wp_config, php_hardening, waf_configure, security_checkup_run, create_backup, schedule_backup]
since: 1.34.0
---

# Harden a WordPress site without breaking it

Based on the official guide (developer.wordpress.org → Advanced
Administration → Security → Hardening) and on what breaks customer sites in
practice. Hosting customers judge us on both: a hacked site, and "the panel
broke my site". Apply the **always** list everywhere; offer the **ask first**
list; avoid the **don't** list unless the customer really wants it.

## Already done by the panel (check they are on)

| Layer | What | How to check |
|---|---|---|
| Web firewall | ModSecurity + OWASP CRS, with exclusions for normal WordPress / Divi / editor actions | `waf_configure` (on), `waf_list_events` |
| PHP | Each site runs as its own user; `open_basedir`; dangerous functions and upload-progress off (PHP2Shell / session RCE mitigations) | `php_hardening` |
| Bots | Auto-protect blocks scanners, password-guessing campaigns and trap hits for 24 h | `bot_auto_protect` |
| XML-RPC | `xmlrpc.php` denied (brute-force target) | site `.htaccess` |
| Backups | Scheduled, optional off-site (R2/S3) | `list_backup_schedules` |

## Always (safe on every site)

- **Updates**: WordPress core minor updates automatic; plugins/themes updated
  regularly. `wp_security_scan` lists outdated and known-vulnerable plugins
  (Wordfence feed).
- **Remove what is not used**: inactive plugins and themes are still
  reachable files. Especially file-manager plugins (WP File Manager, File
  Manager Advanced) and "code snippet" plugins.
- **No file editing in wp-admin**: `DISALLOW_FILE_EDIT` true (`wp_security_fix`
  applies it with the other safe defaults). Breaks nothing for normal editors.
- **No PHP execution in uploads** (`wp-content/uploads`). Breaks nothing
  except badly written plugins that run PHP from uploads (very rare).
- **Permissions**: directories 755, files 644, `wp-config.php` 640/600, all
  owned by the site's user. Never 777.
- **Strong, unique admin passwords**; no account named `admin`/`webmaster`.
- **Backups**: daily, several copies kept, one off-site.
- **HTTPS** for the whole site (force HTTPS) once the certificate works.

## Ask the customer first (useful, but can change how they work)

- **Two-factor login** for administrators (a plugin such as WP 2FA or the
  host's SSO). Great protection; staff must set it up.
- **Database user limited** to SELECT/INSERT/UPDATE/DELETE. Safer, but plugin
  installs and updates that change tables fail until privileges are restored —
  only for sites with a maintainer.
- **Password-protect `/wp-admin/`** (extra HTTP login) or restrict it to the
  office's addresses. Breaks `admin-ajax.php` for front-end features (forms,
  carts) unless that file is excluded, and breaks staff working from home.
- **Rename the table prefix** on an existing site — only during a planned
  maintenance with a backup; plugins that hard-code `wp_` can break.
- **Disable REST API user listing** — can break plugins and the block editor
  if done bluntly; prefer only hiding `/wp/v2/users` for anonymous visitors.

## Don't (causes tickets, little real gain)

- Don't block the REST API or `admin-ajax.php` entirely (block editor, Divi,
  forms, WooCommerce stop working).
- Don't make the WAF stricter (paranoia level 2+) for a whole server; raise it
  per site only for sites without page builders.
- Don't hide WordPress by moving `wp-content` or changing core paths on an
  existing site.
- Don't install several security plugins on top of the panel's WAF — they
  fight each other and slow the site; one (e.g. Wordfence) is enough if the
  customer wants a plugin.

## Planned panel improvement

The OWASP CRS project publishes an official **WordPress rule-exclusion
plugin** (CRS 4 plugin `wordpress-rule-exclusions`) that covers the
well-known false positives of WordPress core. Amira servers do not ship it
yet (only the empty plugin placeholders); adding it would prevent many of the
"403 when saving" tickets in [waf-403-false-positive.md](waf-403-false-positive.md).

## Check

`wp_security_scan` for the site shows no outdated or vulnerable plugins, file
editing off, uploads protected; `security_checkup_run` has no red items for
the site.
