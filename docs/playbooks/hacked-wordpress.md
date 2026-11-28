---
id: hacked-wordpress
title: Clean a hacked WordPress site (spam, backdoors, rogue users)
products: [pro, solo]
symptoms: ["casino spam in Google", "Japanese / pharma spam", "site redirects to another site", "strange PHP files", "unknown admin user", "hosting suspended for spam", "malware warning"]
tools: [wp_security_scan, wp_security_fix, security_scan_malware, security_quarantine_list, security_quarantine_restore, wp_user, wp_plugin, wp_theme, wp_database, db_query, find_files, read_file, delete_files, create_backup, guard_incidents, bot_outgoing_limit]
since: 1.34.0
---

# Clean a hacked WordPress site

Most hacked sites we find were infected **before** they moved to Amira
(cPanel/aaPanel era, files dated years back): migration copies the backdoors
too. A clean-up has to remove **every** way back in, or the site is re-infected
within days.

## 0. Contain (first 10 minutes)

- `create_backup` of the site (files + database) — evidence and a way back.
- If the site is attacking others or sending spam (`bot_activity
  view=outgoing`, mail queue full), limit it: `bot_outgoing_limit
  mode=throttle` for the account. Don't suspend the customer without the
  admin's OK.
- Tell the admin before you start; cleaning can log users out.

## 1. Files

1. **Core integrity**: WordPress core files must match the official
   checksums. Every file in `wp-admin/` or `wp-includes/` that WordPress says
   "should not exist" is attacker-made — WordPress never needs it. Typical
   names: `wp-confiq.php`, `woocommerce-XXXXXX.php`, `wp-ok.php`, `brand.php`,
   `click.php`, `defaults.php`, `search.php` in wp-admin, `kworkerd`,
   `zllsphp`, `rz1727…` marker files.
2. **Plugins and themes**: look for
   - fake plugins/themes that claim to be by "WordPress" (e.g. "WP Code
     Control" with a hidden `.htacces` payload, a theme called "Twenty" with
     only an index.php);
   - small identical files dropped in many folders (a 1.4 KB
     `if(isset($_REQUEST["ok"]))…` shell named `index.php`, `options.php`,
     `plugin.php` inside plugin sub-folders — real plugin `index.php` files
     only say "Silence is golden");
   - code patterns: `eval(`, `base64_decode(`, `gzinflate(`, `str_rot13`,
     `goto XXXXX;` chains, `chr(155-36-15).chr(…)`, `strrev('txt.…')` + curl,
     `move_uploaded_file($_FILES[…])`, `disbot(` (serves spam only to Google).
3. **Root of the site**: extra files next to WordPress (`index.php0`,
   `1.txt`, `db/function.php`, `wp-content/item.php`, `wp-content/network.php`).
4. **Quarantine, don't delete** (`security_quarantine_*` or move to a
   root-only folder with a list of what moved). Check the site still loads
   after each batch.
5. Re-install plugins/themes from clean sources when many of their files were
   touched (free plugins: reinstall the same version; premium: from the
   vendor). Remove inactive file-manager plugins (WP File Manager, File
   Manager Advanced) — a favourite way in.

## 2. Database

- **Hidden spam in pages**: `<div style="position: absolute; left: -9966px;">`
  blocks full of casino / betting links, invisible to visitors, visible to
  Google. Look in the home page and other pages; often thousands of spam
  revisions too (`post_type='revision'`).
- Back up the database first; remove only the injected blocks (keep the real
  page), delete spam revisions, and check `options` for injected scripts.
- Spam also hides as **plain text appended after the page's real end** (after
  the last `</section>` of a page builder): a tail with only foreign-language
  betting text and outside links, no local text. Remove the tail only when it
  has spam words, no text in the site's language and no links to the site.
- Search words: casino, kasino, 1win, aviator/aviatör, mostbet, казино,
  καζίνο; and `position: absolute; left: -9…px`. Do a dry run that reports
  bytes removed and spam words left before writing anything.
- Write with a direct database update (no new revision), then clear the page
  cache and fetch the page as a visitor **and** as Googlebot.
- **Users**: list every administrator. Remove unknown ones (for example an
  administrator nobody created, with sessions from foreign IPs). An attacker user with *no
  role* but live sessions is still a sign of compromise.

## 3. Lock the doors

- Reset passwords of all admins and change the WordPress security keys
  (salts) — this logs everyone out, so agree a time with the customer.
- Update WordPress, plugins and themes; remove what is not used.
- Keep the WAF and PHP hardening on; `wp_security_fix` applies safe defaults
  (no file editing in wp-admin, no PHP execution in uploads, XML-RPC off).

## Check

- Core checksums verify clean; a pattern search finds nothing; the home page
  source (also fetched with a Googlebot user-agent) has no spam.
- Watch `guard_incidents` and the access log for requests to the removed
  backdoor names in the next days — the attacker will try them; they should
  get 404.
- Ask the customer to request a re-crawl in Google Search Console.

## A real case

One site had 6 backdoors in wp-admin, 126 non-core files in
wp-admin/wp-includes, 20 copies of the `$_REQUEST["ok"]` shell in WPML /
Formidable / KingComposer folders, a fake plugin and theme, a Googlebot
cloaking file, a role-less attacker user, hidden casino links in both home
pages (516 blocks + an 855-byte spam tail on one page; 184 KB → 86 KB) and
~3,000 spam revisions, all several years old (from before the site moved
to this server). Finished the same day: 4 admin passwords + salts reset, file editing off, file-manager
plugins and the unused theme removed, 3 plugins updated.
