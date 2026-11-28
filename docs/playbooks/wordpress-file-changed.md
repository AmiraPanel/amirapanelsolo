---
id: wordpress-file-changed
title: A WordPress file changed outside an update, or a virtual patch is active
products: [pro, solo]
symptoms: ["PHP files changed outside an update", "file change alert", "file changes not reviewed", "virtual patch active", "blocked by a virtual patch", "403 from rule 1030000", "plugin files differ from the official release"]
tools: [wp_file_changes, wp_virtual_patches, wp_security_scan, wp_security_fix, read_file, find_files, wp_plugin, wp_theme, waf_list_events, create_backup, security_scan_malware]
since: 1.44.0
---

# A WordPress file changed outside an update, or a virtual patch is active

Two protections tell you about a site between scans:

- **File-change watch** — every five minutes the panel compares the PHP files
  of WordPress, plugins, themes, must-use plugins, drop-ins and
  `wp-config.php` with what it recorded. A file that changed or appeared
  **without** an update of its plugin, theme or WordPress is recorded and
  alerted.
- **Virtual patches** — when a site runs software with a known hole that
  AmiraTech's list covers, the firewall refuses that one attack request
  until the software is updated.

## A. "PHP files changed outside an update"

1. `wp_file_changes` with `domain`: the open changes (path, part of the
   site, changed or new, when).
2. **Ask the owner first**: did you or your developer edit these files, or
   upload something over SFTP, in the last hour? Common honest causes:
   - a theme file edited in wp-admin (Appearance → Theme file editor) or
     over SFTP;
   - a plugin installed or reinstalled by upload at the same version;
   - a cache or security plugin writing `wp-content/advanced-cache.php`,
     `object-cache.php`, `db.php`, or a line in `wp-config.php`
     (`WP_CACHE`), or `wordfence-waf.php` in the site folder;
   - a developer deploying by Git or rsync.
3. If the owner confirms: `wp_file_changes action=review` (it asks for
   confirmation and shows the files). Nothing changes on disk.
4. If nobody can explain it, **treat it as a break-in. Do not mark it
   reviewed.**
   - `read_file` each changed file. Look for `eval(`, `base64_decode(`,
     `gzinflate(`, `$_REQUEST` / `$_POST` passed to `system`, `exec`,
     `assert`, long unreadable strings, a `goto` maze.
   - A **new** file in `wp-admin/` or `wp-includes/` is attacker-made:
     WordPress never adds files there outside an update.
   - `wp_security_scan rescan=true domain=…`: look at `backdoor_files`,
     `planted_admins`, `core_checksums`, `plugin_checksums`.
   - Then follow the **hacked-wordpress** playbook from step 0 (backup
     first, then files, users, database, passwords).

Do not switch the watch off because it is noisy for one site. If a plugin
rewrites its own PHP files every day, tell the admin which plugin; that is a
finding in itself.

## B. "Plugin files differ from the official release" (warning)

The scan compares each wordpress.org plugin with the official files of its
version. A changed PHP file is injected code **or** an author who
re-released the same version.

- Read the file (`read_file`). If it looks like the plugin's own code, the
  clean answer is to reinstall the same version: `wp_plugin` install with
  the version and force. The warning goes away if the file was merely old.
- If it holds code that is not the plugin's: section A step 4.

## C. A virtual patch is active

`wp_virtual_patches` lists each protected site with the software, the
installed version and the version that fixes it.

- It is **not** a fix. Tell the owner: "Your site runs <plugin> <version>,
  which has a known hole. The firewall is blocking the attack for now.
  Update to <fixed_in>."
- Update: `wp_plugin` / `wp_theme` update (take a backup first), or
  `wp_security_fix update_plugins=true`. After the next scan
  (`wp_security_scan rescan=true`) the patch is gone.
- No fixed version: advise removing the plugin.

## D. A visitor or an integration gets 403 and the rule id is 1030000–1039999

`waf_list_events` shows `Virtual patch VP-…` in the message.

- The request went to the vulnerable part of the plugin. For the rules in
  the list this is an attack request, not normal use.
- If the owner says a real integration needs that request: update the
  plugin (the patch goes away). Do not add a WAF exception for a virtual
  patch, and do not switch virtual patching off for the whole server to
  help one site.
- If you are sure a rule blocks normal use, report the rule id (`VP-…`) to
  AmiraTech support; the list is corrected for everyone.
