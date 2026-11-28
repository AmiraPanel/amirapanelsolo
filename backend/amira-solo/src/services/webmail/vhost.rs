//! The nginx server block of the webmail host (`webmail.<apex>`).
//!
//! Two renderers produce this exact text: [`render`] (the setup wizard, the
//! panel-certificate renewer and the boot heal call it through
//! `routes::setup::update_panel_vhost_for_hostname`) and
//! `installer/solo/lib/webmail.sh::webmail_render_vhost` (fresh install and
//! upgrade). A unit test runs the shell function and compares the two.
//!
//! The server block serves the panel's frontend build (route `/webmail`) and
//! proxies only the webmail API, branding and health to the panel binary;
//! every other `/api/` path is 404 here (the binary enforces the same split
//! by Host, `middleware::webmail_host`). Nothing on this host runs PHP:
//! Roundcube's old URLs redirect to `/webmail`.

use sha2::{Digest, Sha256};

/// Where the panel's frontend build lives (the panel server block's root).
pub const FRONTEND_DIR: &str = "/opt/amira-solo/frontend";

/// Path of the server block.
pub const VHOST_PATH: &str = "/etc/nginx/sites-available/webmail.conf";

/// Marker on the first line; the upgrade looks for it.
pub const MARKER: &str = "# Amira Webmail — managed by Amira Solo";

/// `script-src` for the frontend build: `'self'` plus the sha256 of each
/// inline `<script>` of `index.html` (SvelteKit's bootstrap; it changes with
/// every build, so the upgrade re-renders this file after installing the new
/// build). `'unsafe-inline'` only when there is no build to read.
#[must_use]
pub fn script_src(index_html: Option<&str>) -> String {
    let hashes: Vec<String> = index_html.map(inline_script_hashes).unwrap_or_default();
    if hashes.is_empty() {
        "script-src 'self' 'unsafe-inline'".to_owned()
    } else {
        format!("script-src 'self' {}", hashes.join(" "))
    }
}

/// `'sha256-…'` of every `<script>` without a `src` attribute.
fn inline_script_hashes(html: &str) -> Vec<String> {
    use base64::Engine as _;
    let mut out = Vec::new();
    let mut rest = html;
    while let Some(start) = rest.find("<script") {
        let after = &rest[start + "<script".len()..];
        let Some(tag_end) = after.find('>') else { break };
        let attrs = &after[..tag_end];
        let body_and_more = &after[tag_end + 1..];
        let Some(close) = body_and_more.find("</script>") else { break };
        let body = &body_and_more[..close];
        let has_src = attrs.match_indices("src=").any(|(i, _)| {
            i == 0 || !attrs[..i].chars().next_back().is_some_and(|c| c.is_alphanumeric() || c == '_')
        });
        if !has_src {
            let digest = Sha256::digest(body.as_bytes());
            out.push(format!("'sha256-{}'", base64::engine::general_purpose::STANDARD.encode(digest)));
        }
        rest = &body_and_more[close + "</script>".len()..];
    }
    out
}

/// [`script_src`] of the installed build.
pub async fn installed_script_src() -> String {
    let index = tokio::fs::read_to_string(format!("{FRONTEND_DIR}/index.html")).await.ok();
    script_src(index.as_deref())
}

/// The whole server block. Inputs are validated by the caller
/// (`routes::setup::validate_*`): a DNS name and plain absolute paths.
#[must_use]
pub fn render(domain: &str, cert_path: &str, key_path: &str, acme_challenge_dir: &str, script_src: &str) -> String {
    let csp = format!(
        "default-src 'self'; {script_src}; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; \
         font-src 'self' data:; connect-src 'self'; frame-src 'self' about: blob:; worker-src 'self' blob:; \
         object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    );
    // HTTP/2 only on an Nginx with the CVE-2026-123007 fixes.
    let h2 = crate::services::nginx::http2_listen_flag();
    format!(
        r#"{MARKER} (routes/setup.rs, installer/solo/lib/webmail.sh);
# edits here are overwritten.
#   /                 the panel frontend build; / redirects to /webmail
#   /api/v1/webmail/  the panel binary (also /api/v1/branding, /api/v1/health)
#   other /api/ paths 404: the panel API is not served on this host
#   /roundcube/, /index.php, *.php   Roundcube was removed: /webmail
server {{
    listen 80;
    listen [::]:80;
    server_name {domain};

    location ^~ /.well-known/acme-challenge/ {{
        alias {acme_challenge_dir}/;
    }}

    location / {{
        return 301 https://{domain}$request_uri;
    }}
}}

server {{
    listen 443 ssl{h2};
    listen [::]:443 ssl{h2};
    server_name {domain};

    ssl_certificate     {cert_path};
    ssl_certificate_key {key_path};
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_ciphers         HIGH:!aNULL:!MD5;
    ssl_prefer_server_ciphers on;

    root {FRONTEND_DIR};
    index index.html;
    # Attachments: the binary limits each upload itself (Postfix's
    # message_size_limit); this only has to let them through.
    client_max_body_size 80m;

    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "no-referrer" always;

    location ^~ /.well-known/acme-challenge/ {{
        alias {acme_challenge_dir}/;
    }}

    # The webmail API. The binary sets its own security headers (a stricter
    # CSP for attachments); the add_header here only stops the server-level
    # ones from being added twice. No buffering: /events is a stream.
    location ^~ /api/v1/webmail/ {{
        proxy_pass http://amira_solo_api;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_connect_timeout 60s;
        proxy_send_timeout 300s;
        proxy_read_timeout 300s;
        add_header Strict-Transport-Security "max-age=31536000" always;
    }}

    # Panel branding (logo, colours, /panel-urls) and the health check.
    location ^~ /api/v1/branding {{
        proxy_pass http://amira_solo_api;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Connection "";
    }}

    location = /api/v1/health {{
        proxy_pass http://amira_solo_api;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Connection "";
    }}

    location ^~ /api/ {{
        return 404;
    }}

    # Uploaded branding files (logo, favicon): images only, sandboxed.
    location ^~ /static/branding/ {{
        alias /opt/amira-solo/static/branding/;
        expires 7d;
        add_header Content-Security-Policy "default-src 'none'; style-src 'unsafe-inline'; sandbox" always;
        add_header X-Content-Type-Options "nosniff" always;
        try_files $uri =404;
    }}

    # Roundcube's old addresses (it was removed): the new webmail.
    location ^~ /roundcube {{
        return 301 /webmail;
    }}
    location ~ \.php$ {{
        return 301 /webmail;
    }}

    location = / {{
        return 302 /webmail;
    }}

    # The app page: its Content-Security-Policy (script-src = the build's
    # inline bootstrap). The message iframe is a srcdoc document under this
    # policy too, so img-src keeps https: for "allow remote images"; the
    # iframe's own meta policy narrows it while images are blocked.
    location = /index.html {{
        add_header Content-Security-Policy "{csp}" always;
        add_header Strict-Transport-Security "max-age=31536000" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header X-Frame-Options "DENY" always;
        add_header Referrer-Policy "no-referrer" always;
        add_header Cache-Control "no-cache" always;
    }}

    location ^~ /_app/immutable/ {{
        expires 30d;
        add_header Cache-Control "public, immutable" always;
        add_header Strict-Transport-Security "max-age=31536000" always;
        add_header X-Content-Type-Options "nosniff" always;
        try_files $uri =404;
    }}

    # SvelteKit fallback: every app path is index.html.
    location / {{
        try_files $uri /index.html;
    }}
}}
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const INDEX: &str = "<html><head><script src=\"/a.js\"></script></head><body><div>\n\t<script>\n\t\t{ start(); }\n\t</script></div></body></html>";

    #[test]
    fn script_src_hashes_inline_scripts_only() {
        let s = script_src(Some(INDEX));
        assert!(s.starts_with("script-src 'self' 'sha256-"), "{s}");
        assert_eq!(s.matches("'sha256-").count(), 1, "{s}");
        assert_eq!(script_src(None), "script-src 'self' 'unsafe-inline'");
        assert_eq!(script_src(Some("<p>no scripts</p>")), "script-src 'self' 'unsafe-inline'");
        // `\bsrc=` like the installer's Python: data-src counts as src
        // (SvelteKit never emits it; what matters is that both agree).
        assert_eq!(script_src(Some("<script data-src=\"x\">a</script>")).matches("'sha256-").count(), 0);
        assert_eq!(script_src(Some("<script nosrc=\"x\">a</script>")).matches("'sha256-").count(), 1);
    }

    #[test]
    fn server_block_has_no_php_and_isolates_the_api() {
        let v = render("webmail.example.com", "/etc/ssl/a.pem", "/etc/ssl/a.key", "/opt/amira-solo/acme-challenges", "script-src 'self'");
        assert!(v.starts_with(MARKER));
        assert!(!v.contains("fastcgi"));
        assert!(!v.contains("/opt/amira-solo/webmail"));
        assert!(v.contains("server_name webmail.example.com;"));
        assert!(v.contains("location ^~ /api/v1/webmail/ {"));
        assert!(v.contains("location ^~ /api/ {\n        return 404;"));
        assert!(v.contains("Content-Security-Policy \"default-src 'self'; script-src 'self'; style-src"));
    }

    /// The installer's renderer must produce the same text.
    #[test]
    fn shell_renderer_matches() {
        let lib = concat!(env!("CARGO_MANIFEST_DIR"), "/../../installer/solo/lib/webmail.sh");
        let args = ["webmail.example.com", "/etc/letsencrypt/live/x/fullchain.pem", "/etc/letsencrypt/live/x/privkey.pem", "/opt/amira-solo/acme-challenges", "script-src 'self' 'sha256-abc='"];
        let out = std::process::Command::new("bash")
            .arg("-c")
            .arg("source \"$0\" && webmail_render_vhost \"$@\"")
            .arg(lib)
            .args(args)
            .output()
            .expect("bash");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let shell = String::from_utf8(out.stdout).unwrap();
        let rust = render(args[0], args[1], args[2], args[3], args[4]);
        if shell != rust {
            for (i, (a, b)) in shell.lines().zip(rust.lines()).enumerate() {
                assert_eq!(a, b, "line {}", i + 1);
            }
            assert_eq!(shell.lines().count(), rust.lines().count());
        }
        assert_eq!(shell, rust);
    }

    /// The shell's python hashing and this module agree on a real build.
    #[test]
    fn shell_script_src_matches() {
        let lib = concat!(env!("CARGO_MANIFEST_DIR"), "/../../installer/solo/lib/webmail.sh");
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("frontend")).unwrap();
        std::fs::write(dir.path().join("frontend/index.html"), INDEX).unwrap();
        let out = std::process::Command::new("bash")
            .arg("-c")
            .arg("export AMIRA_HOME=\"$1\"; source \"$0\" && webmail_script_src")
            .arg(lib)
            .arg(dir.path())
            .output()
            .expect("bash");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(String::from_utf8(out.stdout).unwrap().trim_end(), script_src(Some(INDEX)));
    }
}
