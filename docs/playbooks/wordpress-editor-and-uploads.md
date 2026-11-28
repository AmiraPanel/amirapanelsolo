---
id: wordpress-editor-and-uploads
title: WordPress uploads, image insert and page-builder saves fail
products: [pro, solo]
symptoms: ["can't upload media", "HTTP error on upload", "image does not appear in the editor", "insert into post does nothing", "Your save has failed", "upload stuck", "exceeds the maximum upload size", "Unable to create directory"]
tools: [waf_list_events, waf_add_exception, get_logs, wp_info, read_file, find_files, bot_auto_protect]
since: 1.34.9
---

# WordPress uploads, image insert and page-builder saves fail

"Upload doesn't work" covers several different failures. Ask **exactly what
happens** (the message, or a screenshot) before changing anything:

| What the user sees | Likely cause | Where to look |
|---|---|---|
| Upload finishes, but **Insert into post** puts nothing in the Classic Editor | WAF blocks `admin-ajax.php` action `send-attachment-to-editor` (the image HTML looks like XSS) | `waf_list_events`: rule 941160 on `ARGS:html` |
| Divi "Your Save Has Failed" | WAF blocks the builder save | rules 932/933/941 on `/wp-json/divi/v1/` or admin-ajax `et_fb_*` |
| "HTTP error" after a long wait, big photos only | PHP time limit while WordPress makes many image sizes (Divi themes add ~10 sizes: 16 total), or memory | site error log: "Maximum execution time", "Allowed memory size" |
| "exceeds the maximum upload size for this site" | PHP `upload_max_filesize` / `post_max_size` (WordPress checks before sending) | `wp_info`, PHP settings of the site |
| "Unable to create directory wp-content/uploads/2026/11" | Folder permissions / owner after a migration | `find_files` / file manager: uploads owned by the site user, writable |
| 403 on every request from the office | Address block, not WordPress | [visitors-blocked.md](visitors-blocked.md) |

## Diagnose

1. `waf_list_events domain=<site>` for the time of the attempt. A 403 with
   rule ids → WAF false positive → [waf-403-false-positive.md](waf-403-false-positive.md).
2. No WAF event → the site's error log (`get_logs`) at that time: PHP fatal
   errors, timeouts, memory.
3. Look at the access log line for `async-upload.php` / `/wp-json/wp/v2/media`:
   status 200/201 = upload worked (the problem is after, e.g. inserting);
   500/503 after 60 s = timeout; no line at all = the request never reached the
   server (browser-side size check, Cloudflare, or address block).

## Fix

- WAF: per-site exception for the matched rule on the field and path (e.g. rule
  941160, target `ARGS:html`, path `/wp-admin/admin-ajax.php`). Panels from
  1.34.9 already exclude the Classic Editor insert and Divi saves for every
  site — if many sites have the same problem, upgrade the panel.
- Big photos timing out: ask the user to upload photos at web size (2000 px
  wide is plenty); WordPress scales anything above 2560 px anyway. If needed,
  raise the site's PHP max_execution_time / memory moderately (e.g. 120 s /
  512M), not unlimited.
- Upload size: raise `upload_max_filesize` and `post_max_size` for that site
  only.
- Permissions: make `wp-content/uploads` belong to the site's user; never 777.

## Don't

- Don't turn off the WAF or PHP hardening to make uploads work; neither blocks
  normal uploads (PHP hardening only turns off the upload progress tracker and
  dangerous functions).

## Check

The user uploads and inserts one image; the access log shows 200/201 and no
new WAF event.
