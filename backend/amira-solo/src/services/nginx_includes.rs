//! Per-domain Nginx include snippet management.
//!
//! Replaces the `.htaccess` section-based editing from Amira Pro with
//! individual Nginx config files in `/etc/nginx/amira.d/{domain}/`.
//!
//! Each "section" (cache, redirects, error-pages, hotlink, directory-privacy,
//! bot-protection — see `web_guard`) gets its own `.conf` file that is included via:
//!     `include /etc/nginx/amira.d/{domain}/*.conf;`
//! in the domain's server block.

use crate::config::PathsConfig;
use crate::error::AppError;
use crate::services::nginx::{sudo_read_config, sudo_write_config};
use crate::services::web_rules;

/// Write (or replace) an include snippet for a domain, then `nginx -t`: when
/// the new snippet makes the configuration invalid it is rolled back (the
/// previous snippet restored, or the new file removed) and an error returned.
/// A bad snippet used to stay in place, and every later configuration change
/// on the server (web guard updates, other sites) then failed its own test.
/// When the configuration was already invalid before this write, the write
/// is kept (it is not the cause) and nothing is rolled back.
///
/// Callers that change many snippets and test once themselves (with their own
/// rollback) use [`write_include_unchecked`].
pub async fn write_include(
    paths: &PathsConfig,
    domain: &str,
    section: &str,
    content: &str,
) -> Result<(), AppError> {
    if crate::services::webserver::is_miraserve() {
        validate_section_name(section)?;
        validate_domain_safe(domain)?;
        if content.is_empty() {
            return remove_include(paths, domain, section).await;
        }
        // MiraServe has no include and no free-form directive: only the
        // sections it has a setting for are kept, the others say so.
        return match section {
            "spa" => crate::services::webserver::miraserve::set_spa(domain, true).await,
            // Hotlink protection is a rule of the site record (services::hotlink), never a snippet.
            "hotlink" => Err(AppError::Internal("hotlink protection on MiraServe is set through the site record".to_owned())),
            "cache" => Err(crate::services::webserver::unsupported("cache")),
            "htaccess" => Err(crate::services::webserver::unsupported("htaccess")),
            "modsecurity" => Err(crate::services::webserver::unsupported("waf")),
            s if s.starts_with("privacy") || s.starts_with("directory") => Err(crate::services::webserver::unsupported("directory_privacy")),
            s if s.contains("guard") || s.contains("bot") => Err(crate::services::webserver::unsupported("bot_protection")),
            s if s.contains("cloudflare") || s.contains("origin") => Err(crate::services::webserver::unsupported("cloudflare_origin_lock")),
            _ => Err(crate::services::webserver::unsupported("custom_config")),
        };
    }
    validate_section_name(section)?;
    validate_domain_safe(domain)?;
    let _txn = crate::services::nginx::CONFIG_TXN_LOCK.lock().await;
    let snippet_path = format!("{}/{domain}/{section}.conf", paths.nginx_snippets_dir);
    let previous = sudo_read_config(&snippet_path).await.ok();
    let was_valid = crate::services::nginx::test_nginx_config().await.is_ok();
    write_include_unchecked(paths, domain, section, content).await?;
    if !was_valid {
        return Ok(());
    }
    if let Err(e) = crate::services::nginx::test_nginx_config().await {
        let restored = match &previous {
            Some(old) => sudo_write_config(&snippet_path, old).await,
            None => remove_include(paths, domain, section).await,
        };
        if let Err(re) = restored {
            tracing::error!(path = %snippet_path, error = %re, "could not roll back an invalid nginx snippet");
        }
        tracing::warn!(%domain, %section, error = %e, "nginx refused a snippet; the previous one was kept");
        return Err(AppError::Validation(format!(
            "The web server did not accept the new {section} settings for {domain}; the previous settings were \
             kept. Check the values, or ask the server administrator.{NGINX_DETAIL}{e}"
        )));
    }
    Ok(())
}

/// [`write_include`] without the `nginx -t` and rollback: for callers that
/// write several snippets and test (and roll back) once themselves.
pub async fn write_include_unchecked(
    paths: &PathsConfig,
    domain: &str,
    section: &str,
    content: &str,
) -> Result<(), AppError> {
    validate_section_name(section)?;
    validate_domain_safe(domain)?;

    let snippets_dir = format!("{}/{domain}", paths.nginx_snippets_dir);
    let snippet_path = format!("{snippets_dir}/{section}.conf");

    if content.is_empty() {
        // Remove the snippet.
        return remove_include(paths, domain, section).await;
    }

    // Ensure the snippets directory exists.
    let output = crate::sudo::Sudo::new()
        .args(["mkdir", "-p", "--", &snippets_dir])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("sudo mkdir failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::Io(format!(
            "failed to create snippets dir: {stderr}"
        )));
    }

    // Write the snippet with a header comment.
    let full_content = managed_text(section, domain, content);

    sudo_write_config(&snippet_path, &full_content).await?;

    Ok(())
}

/// The whole text of a panel snippet: the two header lines, then `content`
/// (also what the switch's check renders to compare: webserver::foreign).
#[must_use]
pub fn managed_text(section: &str, domain: &str, content: &str) -> String {
    format!("# Managed by Amira Solo — {section} configuration for {domain}\n# Do not edit manually\n{content}")
}

/// Remove an include snippet for a domain.
pub async fn remove_include(
    paths: &PathsConfig,
    domain: &str,
    section: &str,
) -> Result<(), AppError> {
    if crate::services::webserver::is_miraserve() {
        validate_section_name(section)?;
        validate_domain_safe(domain)?;
        return match section {
            "spa" => crate::services::webserver::miraserve::set_spa(domain, false).await,
            "error-pages" => crate::services::webserver::miraserve::set_error_pages(domain, &[]).await,
            "redirects" => crate::services::webserver::miraserve::set_redirects(domain, &[]).await,
            "hotlink" => crate::services::webserver::miraserve::set_hotlink(domain, None).await,
            // Nothing was ever written for the other sections.
            _ => Ok(()),
        };
    }
    validate_section_name(section)?;
    validate_domain_safe(domain)?;

    let snippet_path = format!("{}/{domain}/{section}.conf", paths.nginx_snippets_dir);

    let output = crate::sudo::Sudo::new()
        .args(["rm", "-f", "--", &snippet_path])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("sudo rm failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::Io(format!("failed to remove snippet: {stderr}")));
    }

    Ok(())
}

/// Read an existing include snippet for a domain.
pub async fn read_include(
    paths: &PathsConfig,
    domain: &str,
    section: &str,
) -> Result<String, AppError> {
    if crate::services::webserver::is_miraserve() {
        return Ok(String::new());
    }
    validate_section_name(section)?;
    validate_domain_safe(domain)?;

    let snippet_path = format!("{}/{domain}/{section}.conf", paths.nginx_snippets_dir);

    match sudo_read_config(&snippet_path).await {
        Ok(content) => Ok(content),
        Err(_) => Ok(String::new()), // File doesn't exist yet
    }
}

/// List all include snippets for a domain.
pub async fn list_includes(paths: &PathsConfig, domain: &str) -> Result<Vec<String>, AppError> {
    if crate::services::webserver::is_miraserve() {
        validate_domain_safe(domain)?;
        let mut names = Vec::new();
        if crate::services::webserver::miraserve::has_spa(domain).await {
            names.push("spa".to_owned());
        }
        return Ok(names);
    }
    validate_domain_safe(domain)?;

    let snippets_dir = format!("{}/{domain}", paths.nginx_snippets_dir);

    let output = crate::sudo::Sudo::new()
        .args(["ls", "-1", "--", &snippets_dir])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("sudo ls failed: {e}")))?;

    if !output.status.success() {
        // Directory doesn't exist — no snippets.
        return Ok(Vec::new());
    }

    let names = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|l| l.ends_with(".conf"))
        .map(|l| l.strip_suffix(".conf").unwrap_or(l).to_string())
        .collect();

    Ok(names)
}

// ---------------------------------------------------------------------------
// Convenience helpers for common snippet types
// ---------------------------------------------------------------------------

/// Write redirect rules as an Nginx snippet.
///
/// Each redirect is a `(source_path, target_url, redirect_type)` tuple.
pub async fn write_redirects(
    paths: &PathsConfig,
    domain: &str,
    redirects: &[(String, String, u16, bool)], // (source, target, code, is_regex)
) -> Result<(), AppError> {
    if crate::services::webserver::is_miraserve() {
        validate_domain_safe(domain)?;
        return crate::services::webserver::miraserve::set_redirects(domain, redirects).await;
    }
    if redirects.is_empty() {
        return remove_include(paths, domain, "redirects").await;
    }

    let content = redirects_text(domain, redirects, &[])?;
    write_include(paths, domain, "redirects", &content).await
}

/// The body of `redirects.conf` for these redirects (what
/// [`write_redirects`] / [`write_redirects_scoped`] write).
pub fn redirects_text(domain: &str, redirects: &[(String, String, u16, bool)], scoped: &[ScopedRedirect]) -> Result<String, AppError> {
    if scoped.is_empty() {
        return render_redirects(redirects);
    }
    validate_domain_safe(domain)?;
    render_redirects_scoped(domain, redirects, scoped)
}

/// A redirect of a folder, of the whole site, or between www and the bare
/// domain. Such rows are made on the MiraServe variant; after a switch back
/// Nginx serves them too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopedKind {
    /// `/old/*` → `<destination>/<the rest>`; the folder itself (`/old`) → `<destination>/`.
    Folder { folder: String, destination: String },
    /// Every address → `<destination><path>`.
    Site { destination: String },
    /// `www.<domain>` → `<domain>` (`to_www: false`) or the other way round.
    Www { to_www: bool },
    /// One page (an exact path, or a regular expression when `regex`) whose
    /// row keeps the visitor's query string (made on the MiraServe variant).
    /// Written as a `return` it would lose the query string on Nginx
    /// (/about.html?x=1 must answer the same on both servers).
    Page { source: String, destination: String, regex: bool },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedRedirect {
    pub kind: ScopedKind,
    /// 301 or 302.
    pub code: u16,
    /// Keep the visitor's query string.
    pub keep_query: bool,
}

/// [`write_redirects`] plus the redirects of a folder, the site and www.
pub async fn write_redirects_scoped(paths: &PathsConfig, domain: &str, redirects: &[(String, String, u16, bool)], scoped: &[ScopedRedirect]) -> Result<(), AppError> {
    if scoped.is_empty() {
        return write_redirects(paths, domain, redirects).await;
    }
    let content = redirects_text(domain, redirects, scoped)?;
    write_include(paths, domain, "redirects", &content).await
}

const ACME_GUARD: &str = "if ($uri ~ \"^/\\.well-known/acme-challenge/\") {\n    break;\n}\n";

/// Server-level `rewrite` lines, as the regular-expression redirects are:
/// a capture is escaped by Nginx when it goes into the `Location` header.
/// `rewrite` adds the visitor's query string unless the target ends in `?`.
/// (An exact-page redirect inside a redirected folder or site: on Nginx the
/// folder or site wins, a server-level rewrite runs before any location.)
fn render_redirects_scoped(domain: &str, redirects: &[(String, String, u16, bool)], scoped: &[ScopedRedirect]) -> Result<String, AppError> {
    let domain = web_rules::normalize_hostname(domain)?;
    let mut content = if redirects.is_empty() { String::new() } else { render_redirects(redirects)? };
    if !content.contains(ACME_GUARD) {
        content.push_str(ACME_GUARD);
    }
    let literal = |dest: &str| -> Result<String, AppError> {
        let dest = web_rules::normalize_redirect_destination(dest)?;
        // In a rewrite target `$` starts a variable and `?` decides about the query string.
        if dest.contains('$') || dest.contains('?') || dest.contains(';') {
            return Err(AppError::Validation("A folder or whole-site redirect whose destination holds '$', '?' or ';' cannot be written for Nginx".to_owned()));
        }
        Ok(dest.trim_end_matches('/').to_owned())
    };
    // www first (it is another name), then folders, the whole site last.
    let mut ordered: Vec<&ScopedRedirect> = scoped.iter().collect();
    ordered.sort_by_key(|s| match s.kind {
        ScopedKind::Page { regex: false, .. } => 0,
        ScopedKind::Www { .. } => 1,
        ScopedKind::Page { regex: true, .. } | ScopedKind::Folder { .. } => 2,
        ScopedKind::Site { .. } => 3,
    });
    for s in ordered {
        let flag = match s.code {
            301 => "permanent",
            302 => "redirect",
            _ => return Err(AppError::Validation("Redirect type must be 301 or 302".to_owned())),
        };
        let q = if s.keep_query { "" } else { "?" };
        match &s.kind {
            ScopedKind::Www { to_www } => {
                let (from, to) = if *to_www { (domain.clone(), format!("www.{domain}")) } else { (format!("www.{domain}"), domain.clone()) };
                content.push_str(&format!("if ($host = \"{from}\") {{\n    rewrite ^(.*)$ \"$scheme://{to}$1{q}\" {flag};\n}}\n"));
            }
            ScopedKind::Folder { folder, destination } => {
                let folder = web_rules::normalize_redirect_source(folder, false)?;
                let folder = folder.trim_end_matches('/');
                if folder.is_empty() {
                    return Err(AppError::Validation("A folder redirect needs a folder".to_owned()));
                }
                let pattern = format!("^{}(?:/(.*))?$", amira_miraserve::render::regex_literal(folder));
                content.push_str(&format!("rewrite {} {} {flag};\n", web_rules::nginx_quote_regex(&pattern), web_rules::nginx_quote_target(&format!("{}/$1{q}", literal(destination)?))));
            }
            ScopedKind::Site { destination } => {
                content.push_str(&format!("rewrite \"^(/.*)$\" {} {flag};\n", web_rules::nginx_quote_target(&format!("{}$1{q}", literal(destination)?))));
            }
            ScopedKind::Page { source, destination, regex } => {
                // `rewrite` adds the visitor's query string to the target
                // ("?…", or "&…" when the target has a query of its own);
                // a trailing '?' would drop it.
                let source = web_rules::normalize_redirect_source(source, *regex)?;
                let mut target = web_rules::normalize_redirect_destination(destination)?;
                if !s.keep_query && !target.ends_with('?') {
                    target.push('?');
                }
                if *regex {
                    content.push_str(&format!("rewrite {} {} {flag};\n", web_rules::nginx_quote_regex(&source), web_rules::nginx_quote_target(&target)));
                } else {
                    content.push_str(&format!("location = {} {{ rewrite ^ {} {flag}; }}\n", web_rules::nginx_quote_literal(&source), web_rules::nginx_quote_target(&target)));
                }
            }
        }
    }
    Ok(content)
}

/// Nginx text for the Redirects page.
///
/// Exact paths become `location = /path { return … }`. Regex redirects
/// become server-level `rewrite … permanent|redirect`:
/// - `return` in a regex location put the captures from the decoded URI into
///   the `Location` header as they were, so `%0d%0a` in a request could add
///   headers; `rewrite` escapes captures in a redirect.
/// - The regex is quoted without escaping `$` (Nginx does not expand
///   variables in a regex, and `\$` turned an end anchor into a literal `$`).
/// - The trailing `?` keeps the old behaviour of not appending the request's
///   query string.
/// - Let's Encrypt challenges are never redirected.
fn render_redirects(redirects: &[(String, String, u16, bool)]) -> Result<String, AppError> {
    let mut exact = String::new();
    let mut rewrites = String::new();
    for (source, target, code, is_regex) in redirects {
        let source = web_rules::normalize_redirect_source(source, *is_regex)?;
        let target = web_rules::normalize_redirect_destination(target)?;
        let (code, flag) = match *code {
            301 => ("301", "permanent"),
            302 => ("302", "redirect"),
            _ => {
                return Err(AppError::Validation(
                    "Redirect type must be 301 or 302".to_owned(),
                ));
            }
        };
        if *is_regex {
            let target = if target.contains('?') { target } else { format!("{target}?") };
            rewrites.push_str(&format!(
                "rewrite {} {} {flag};\n",
                web_rules::nginx_quote_regex(&source),
                web_rules::nginx_quote_target(&target)
            ));
        } else {
            exact.push_str(&format!(
                "location = {} {{ return {code} {}; }}\n",
                web_rules::nginx_quote_literal(&source),
                web_rules::nginx_quote_target(&target)
            ));
        }
    }
    let mut content = exact;
    if !rewrites.is_empty() {
        content.push_str(ACME_GUARD);
        content.push_str(&rewrites);
    }
    Ok(content)
}

/// Write custom error pages as an Nginx snippet.
pub async fn write_error_pages(
    paths: &PathsConfig,
    domain: &str,
    error_pages: &[(u16, String)], // (status_code, page_path)
) -> Result<(), AppError> {
    if crate::services::webserver::is_miraserve() {
        validate_domain_safe(domain)?;
        let pages: Vec<(u16, String)> = error_pages.iter().map(|(code, path)| web_rules::normalize_error_page_path(path).map(|p| (*code, p))).collect::<Result<_, _>>()?;
        return crate::services::webserver::miraserve::set_error_pages(domain, &pages).await;
    }
    if error_pages.is_empty() {
        return remove_include(paths, domain, "error-pages").await;
    }

    let content = error_pages_text(error_pages)?;
    write_include(paths, domain, "error-pages", &content).await
}

/// The body of `error-pages.conf` (what [`write_error_pages`] writes).
pub fn error_pages_text(error_pages: &[(u16, String)]) -> Result<String, AppError> {
    let mut content = String::new();
    for (code, path) in error_pages {
        let path = web_rules::normalize_error_page_path(path)?;
        content.push_str(&format!(
            "error_page {code} {};\n",
            web_rules::nginx_quote_literal(&path)
        ));
    }
    Ok(content)
}

/// The names of `valid_referers`: the site's own names, then the extra
/// allowed domains.
///
/// `server_names` already is "every name of this server block" — the domain
/// and its www. Naming one of them again makes Nginx refuse its whole
/// configuration (`[emerg] conflicting parameter "example.com"`), so the
/// site's own names are never written out, also not when they come in
/// through the list of extra domains.
///
/// [`hotlink_valid_referers`] is the one in use; this name stays for a
/// test.
#[cfg(test)]
fn hotlink_referers(domain: &str, allowed_domains: &[String]) -> String {
    hotlink_valid_referers(domain, allowed_domains, false)
}

/// Write hotlink protection as an Nginx snippet.
pub async fn write_hotlink_protection(
    paths: &PathsConfig,
    domain: &str,
    allowed_domains: &[String],
    protected_extensions: &[String],
    allow_empty_referrer: bool,
    redirect_url: Option<&str>,
) -> Result<(), AppError> {
    if protected_extensions.is_empty() {
        return remove_include(paths, domain, "hotlink").await;
    }
    let content = hotlink_text(domain, allowed_domains, protected_extensions, allow_empty_referrer, redirect_url)?;
    let domain = web_rules::normalize_hostname(domain)?;
    write_include(paths, &domain, "hotlink", &content).await
}

/// The body of `hotlink.conf` (what [`write_hotlink_protection`] writes).
pub fn hotlink_text(
    domain: &str,
    allowed_domains: &[String],
    protected_extensions: &[String],
    allow_empty_referrer: bool,
    redirect_url: Option<&str>,
) -> Result<String, AppError> {
    let domain = web_rules::normalize_hostname(domain)?;
    let allowed_domains = web_rules::normalize_hotlink_domains(allowed_domains)?;
    let extensions =
        web_rules::normalize_extensions(&protected_extensions.join(","))?.replace(',', "|");
    let valid_referers = hotlink_valid_referers(&domain, &allowed_domains, allow_empty_referrer);

    let rejection = if let Some(url) = redirect_url {
        let url = web_rules::normalize_redirect_destination(url)?;
        format!("return 302 {};", web_rules::nginx_quote_target(&url))
    } else {
        "return 403;".to_owned()
    };
    let content = format!(
        r#"location ~* \.({extensions})$ {{
    valid_referers {valid_referers};
    if ($invalid_referer) {{
        {rejection}
    }}
}}
"#,
        extensions = extensions,
        valid_referers = valid_referers,
        rejection = rejection,
    );
    Ok(content)
}

/// The `valid_referers` list: `server_names` already allows every name
/// of the site's server block (the domain and www.), and nginx refuses the
/// whole snippet ("conflicting parameter") when a name is listed twice.
/// Extra domains are listed once each,
/// never the site's own names again.
fn hotlink_valid_referers(domain: &str, allowed: &[String], allow_empty: bool) -> String {
    let own = [domain.to_ascii_lowercase(), format!("www.{}", domain.to_ascii_lowercase())];
    let mut out = String::new();
    if allow_empty {
        out.push_str("none ");
    }
    out.push_str("server_names");
    let mut seen: Vec<String> = Vec::new();
    for d in allowed {
        let d = d.to_ascii_lowercase();
        if own.contains(&d) || seen.contains(&d) {
            continue;
        }
        out.push(' ');
        out.push_str(&d);
        seen.push(d);
    }
    out
}

/// Marker between the plain message of an nginx refusal and nginx's own
/// output, which only administrators see ([`for_viewer`]).
pub const NGINX_DETAIL: &str = "\n\nnginx -t: ";

/// nginx's raw `nginx -t` output (paths, other sites' names) is for
/// administrators; tenants get the plain sentence before it.
#[must_use]
pub fn for_viewer(err: AppError, is_admin: bool) -> AppError {
    if is_admin {
        return err;
    }
    match err {
        AppError::Validation(msg) => match msg.split_once(NGINX_DETAIL) {
            Some((plain, _)) => AppError::Validation(plain.to_owned()),
            None => AppError::Validation(msg),
        },
        other => other,
    }
}

/// Normalize a location path for use in an Nginx `location` directive.
///
/// 1. Rejects paths containing `..` (directory traversal).
/// 2. Collapses consecutive slashes (`//` -> `/`).
/// 3. Ensures the path starts with `/`.
/// 4. Strips trailing slash (unless the path is exactly `/`).
/// 5. Validates against Nginx config injection characters.
fn normalize_location_path(path: &str) -> Result<String, AppError> {
    // Reject any occurrence of ".." — not just "../" — to block all traversal variants.
    if path.contains("..") {
        return Err(AppError::Validation(
            "Location path must not contain '..'".to_owned(),
        ));
    }

    // Collapse consecutive slashes into single slashes.
    let collapsed: String = path.chars().fold(String::new(), |mut acc, c| {
        if c == '/' && acc.ends_with('/') {
            acc
        } else {
            acc.push(c);
            acc
        }
    });

    // Ensure path starts with '/'.
    let normalized = if collapsed.starts_with('/') {
        collapsed
    } else {
        format!("/{collapsed}")
    };

    // Strip trailing slash (unless the path is just "/").
    let normalized = if normalized.len() > 1 && normalized.ends_with('/') {
        normalized[..normalized.len() - 1].to_owned()
    } else {
        normalized
    };

    // Validate against Nginx config injection.
    validate_nginx_value("Directory privacy location path", &normalized)?;
    // Written unquoted in `location = <path> {`: no white space, `#` or `$`.
    if normalized.chars().any(|c| c.is_whitespace() || c == '#' || c == '$') {
        return Err(AppError::Validation("Location path must not contain spaces, '#' or '$'".to_owned()));
    }

    Ok(normalized)
}

/// Write directory password protection as an Nginx snippet.
pub async fn write_directory_privacy(
    paths: &PathsConfig,
    domain: &str,
    protected_path: &str,
    htpasswd_file: &str,
    realm: &str,
    section: &str,
) -> Result<(), AppError> {
    let content = directory_privacy_text(paths, domain, protected_path, htpasswd_file, realm)?;

    // The caller supplies a stable UUID-derived section name. Path-derived
    // names collide (`a/b` vs `a-b`) and the root path produced an empty name.
    write_include(paths, domain, section, &content).await
}

/// The body of a `privacy-*.conf` (what [`write_directory_privacy`] writes).
pub fn directory_privacy_text(paths: &PathsConfig, domain: &str, protected_path: &str, htpasswd_file: &str, realm: &str) -> Result<String, AppError> {
    let safe_path = normalize_location_path(protected_path)?;
    // Validate all interpolated values against Nginx config injection.
    validate_nginx_path("htpasswd file path", htpasswd_file)?;
    validate_nginx_value("Directory privacy realm", realm)?;
    Ok(render_directory_privacy(
        &safe_path,
        htpasswd_file,
        realm,
        &crate::services::nginx::php_fastcgi_include_path(paths, domain),
    ))
}

/// Nginx text for one password-protected folder (values already validated).
///
/// - Whole site (`/`): server-level auth, with the realm in a variable that
///   is `off` for Let's Encrypt challenges, so renewals keep working even on
///   server blocks generated before the challenge location had
///   `auth_basic off`.
/// - A folder: `location ^~ /dir/` (so no regex location can bypass the
///   password), which also stops the server's PHP and hidden-file locations
///   from matching inside it. It therefore nests both: PHP goes to the
///   domain's FPM pool through `php_include`, and dotfiles stay denied.
fn render_directory_privacy(path: &str, htpasswd_file: &str, realm: &str, php_include: &str) -> String {
    if path == "/" {
        return format!(
            "set $amira_privacy_realm \"{realm}\";\n\
             if ($uri ~ \"^/\\.well-known/acme-challenge/\") {{\n    set $amira_privacy_realm off;\n}}\n\
             auth_basic $amira_privacy_realm;\n\
             auth_basic_user_file {htpasswd_file};\n"
        );
    }
    let auth = format!("    auth_basic \"{realm}\";\n    auth_basic_user_file {htpasswd_file};\n");
    format!(
        "location = {path} {{\n{auth}}}\n\
         location ^~ {path}/ {{\n{auth}\
         \x20   location ~ /\\.(?!well-known) {{\n        deny all;\n    }}\n\
         \x20   location ~ \\.php$ {{\n        include {php_include};\n    }}\n\
         }}\n"
    )
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

/// Reject characters that could break out of an Nginx config value context.
///
/// This prevents config injection via redirect URLs, user-agent patterns,
/// referer domains, and other values that are interpolated into Nginx
/// configuration directives.
pub fn validate_nginx_value(field_name: &str, value: &str) -> Result<(), AppError> {
    // A backslash escapes the next character in Nginx's lexer.
    const FORBIDDEN: &[char] = &['{', '}', ';', '"', '\'', '`', '\n', '\r', '\0', '\\'];
    if value.chars().any(|c| FORBIDDEN.contains(&c)) {
        return Err(AppError::Validation(format!(
            "{field_name} contains forbidden characters"
        )));
    }
    Ok(())
}

/// Validate that an Nginx path value contains only safe characters.
///
/// Error page paths and similar filesystem references must only contain
/// alphanumeric characters, `/`, `-`, `_`, and `.`.
pub fn validate_nginx_path(field_name: &str, value: &str) -> Result<(), AppError> {
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.'))
    {
        return Err(AppError::Validation(format!(
            "{field_name} contains forbidden characters; only alphanumeric, '/', '-', '_', '.' are allowed"
        )));
    }
    Ok(())
}

fn validate_domain_safe(domain: &str) -> Result<(), AppError> {
    let re = regex_lite::Regex::new(r"^[a-zA-Z0-9._-]+$").unwrap();
    if !re.is_match(domain) {
        return Err(AppError::Validation(
            "Domain contains unsafe characters".to_string(),
        ));
    }
    Ok(())
}

fn validate_section_name(section: &str) -> Result<(), AppError> {
    // Not starting with `-` (the root helper's names start with a letter or
    // a digit).
    let re = regex_lite::Regex::new(r"^[a-zA-Z0-9_][a-zA-Z0-9_-]*$").unwrap();
    if !re.is_match(section) {
        return Err(AppError::Validation(
            "Section name contains unsafe characters".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    /// The snippets this module writes pass the root helper.
    #[test]
    fn include_snippets_pass_the_root_helper() {
        use crate::sudo::helper_accepts;
        let site = crate::services::nginx::tests_support::php_site("example.com", "usr_admin");
        helper_accepts("/etc/nginx/sites-available/example.com.conf", &site).unwrap();
        for path in ["/", "/members"] {
            let text = render_directory_privacy(path, &format!("/etc/nginx/amira-auth/{}/2c3d.htpasswd", crate::sudo::TEST_SITE_ID), "Members",
                "/etc/nginx/amira.d/example.com/php-fastcgi.inc");
            helper_accepts("/etc/nginx/amira.d/example.com/privacy-0a1b.conf", &text).unwrap();
        }
        let refs = hotlink_valid_referers("example.com", &["cdn.example.net".to_owned()], true);
        let text = format!("location ~* \\.(jpg|png)$ {{\n    valid_referers {refs};\n    if ($invalid_referer) {{\n        return 403;\n    }}\n}}\n");
        helper_accepts("/etc/nginx/amira.d/example.com/hotlink.conf", &text).unwrap();
    }

    #[test]
    fn hotlink_referers_never_repeat_the_sites_names() {
        let allowed = vec!["example.com".to_owned(), "cdn.example.net".to_owned(), "WWW.example.com".to_owned(),
                           "cdn.example.net".to_owned()];
        assert_eq!(hotlink_valid_referers("example.com", &allowed, true), "none server_names cdn.example.net");
        assert_eq!(hotlink_valid_referers("example.com", &[], false), "server_names");
    }

    #[test]
    fn nginx_detail_is_for_admins_only() {
        let e = || AppError::Validation(format!("The web server did not accept it.{NGINX_DETAIL}nginx: [emerg] x in /etc/nginx/a.conf"));
        match for_viewer(e(), false) {
            AppError::Validation(m) => assert_eq!(m, "The web server did not accept it."),
            _ => panic!(),
        }
        match for_viewer(e(), true) {
            AppError::Validation(m) => assert!(m.contains("[emerg]")),
            _ => panic!(),
        }
    }

    use super::*;

    fn r(source: &str, target: &str, code: u16, regex: bool) -> (String, String, u16, bool) {
        (source.to_owned(), target.to_owned(), code, regex)
    }

    #[test]
    fn regex_redirects_keep_end_anchors_and_use_rewrite() {
        let out = render_redirects(&[r("^/old/(.*)\\.html$", "/new/$1", 301, true)]).unwrap();
        // `$` stays an anchor (was escaped to `\$`, a literal dollar).
        assert!(out.contains(r#"rewrite "^/old/(.*)\\.html$" "/new/$1?" permanent;"#), "{out}");
        // Captures never go into `return` (CR/LF from the decoded URI).
        assert!(!out.contains("return"));
        // Let's Encrypt challenges are not redirected.
        assert!(out.find("acme-challenge").unwrap() < out.find("rewrite").unwrap());
    }

    /// `valid_referers none server_names example.com
    /// www.example.com` makes Nginx refuse its whole configuration with
    /// `[emerg] conflicting parameter "example.com"` — `server_names`
    /// already holds the names of the server block.
    #[test]
    fn hotlink_never_names_the_sites_own_names_twice() {
        assert_eq!(hotlink_referers("example.com", &[]), "server_names");
        assert_eq!(hotlink_referers("example.com", &["cdn.partner.org".to_owned(), "example.com".to_owned(), "www.example.com".to_owned(), "shop.example.com".to_owned()]), "server_names cdn.partner.org shop.example.com");
    }

    /// Redirects of a folder, the whole site and www (rows made on the
    /// MiraServe variant) are served by Nginx after a switch back.
    #[test]
    fn folder_site_and_www_redirects_for_nginx() {
        use ScopedKind::{Folder, Site, Www};
        let s = |kind, code, keep_query| ScopedRedirect { kind, code, keep_query };
        let out = render_redirects_scoped(
            "example.com",
            &[r("/old-page", "/new-page", 301, false)],
            &[
                s(Site { destination: "https://new.example.org/".into() }, 302, false),
                s(Folder { folder: "/shop.v1".into(), destination: "https://shop.example.com/x".into() }, 301, true),
                s(Www { to_www: false }, 301, true),
            ],
        )
        .unwrap();
        assert_eq!(
            out,
            concat!(
                "location = \"/old-page\" { return 301 \"/new-page\"; }\n",
                // Let's Encrypt first, then www, the folder, the whole site last.
                "if ($uri ~ \"^/\\.well-known/acme-challenge/\") {\n    break;\n}\n",
                "if ($host = \"www.example.com\") {\n    rewrite ^(.*)$ \"$scheme://example.com$1\" permanent;\n}\n",
                // /shop.v1 → …/x/ , /shop.v1/a/b → …/x/a/b ; the query string is kept (no '?' at the end).
                "rewrite \"^/shop\\\\.v1(?:/(.*))?$\" \"https://shop.example.com/x/$1\" permanent;\n",
                // keep_query off: '?' at the end drops the visitor's query string.
                "rewrite \"^(/.*)$\" \"https://new.example.org$1?\" redirect;\n",
            )
        );
        // The guard is written once, also next to a regular-expression redirect.
        let both = render_redirects_scoped("example.com", &[r("^/a/(.*)$", "/b/$1", 301, true)], &[s(Www { to_www: true }, 302, false)]).unwrap();
        assert_eq!(both.matches("acme-challenge").count(), 1, "{both}");
        assert!(both.contains("if ($host = \"example.com\") {\n    rewrite ^(.*)$ \"$scheme://www.example.com$1?\" redirect;\n}\n"), "{both}");
        // What cannot be written exactly is refused, never guessed.
        for bad in ["/new?x=1", "/new$1", "/a;b"] {
            assert!(render_redirects_scoped("example.com", &[], &[s(Folder { folder: "/old".into(), destination: bad.into() }, 301, true)]).is_err(), "{bad}");
        }
        assert!(render_redirects_scoped("example.com", &[], &[s(Folder { folder: "/".into(), destination: "/new".into() }, 301, true)]).is_err());
        assert!(render_redirects_scoped("example.com", &[], &[s(Site { destination: "/x".into() }, 307, true)]).is_err());
    }

    /// A page redirect that keeps the query string (made on
    /// the MiraServe variant) answers /about.html?x=1 on both servers.
    #[test]
    fn a_page_redirect_that_keeps_the_query_string_keeps_it_on_nginx() {
        use ScopedKind::Page;
        let page = |source: &str, destination: &str, regex| ScopedRedirect { kind: Page { source: source.into(), destination: destination.into(), regex }, code: 301, keep_query: true };
        let out = render_redirects_scoped("example.com", &[], &[page("/about", "/about.html", false), page("/q", "https://x.example/b?y=2", false), page("^/p/(\\d+)$", "/item/$1", true)]).unwrap();
        // `rewrite` without a trailing '?' adds "?x=1" (or "&x=1" after a query of its own).
        assert!(out.contains("location = \"/about\" { rewrite ^ \"/about.html\" permanent; }\n"), "{out}");
        assert!(out.contains("location = \"/q\" { rewrite ^ \"https://x.example/b?y=2\" permanent; }\n"), "{out}");
        // (The regex is quoted for Nginx: its backslash is doubled, as for every regex redirect.)
        assert!(out.contains(r#"rewrite "^/p/(\\d+)$" "/item/$1" permanent;"#), "{out}");
        assert!(!out.contains("return"), "{out}");
        assert!(out.find("acme-challenge").unwrap() < out.find("rewrite \"^/p").unwrap());
        // Not kept: '?' at the end, as for the other scopes.
        let no = ScopedRedirect { kind: Page { source: "/a".into(), destination: "/b".into(), regex: false }, code: 302, keep_query: false };
        assert!(render_redirects_scoped("example.com", &[], &[no]).unwrap().contains("location = \"/a\" { rewrite ^ \"/b?\" redirect; }"));
    }

    #[test]
    fn exact_redirects_and_codes() {
        let out = render_redirects(&[r("/a", "https://example.com/b?x=1", 302, false)]).unwrap();
        assert_eq!(out, "location = \"/a\" { return 302 \"https://example.com/b?x=1\"; }\n");
        let out = render_redirects(&[r("^/a$", "https://example.com/b?x=1", 302, true)]).unwrap();
        assert!(out.contains(r#"rewrite "^/a$" "https://example.com/b?x=1" redirect;"#), "{out}");
        assert!(render_redirects(&[r("/a", "/b", 307, false)]).is_err());
        // Injection attempts are still refused by validation.
        assert!(render_redirects(&[r("/a", "/b\"; return 200", 301, false)]).is_err());
    }

    #[test]
    fn protected_folder_still_runs_php_and_hides_dotfiles() {
        let out = render_directory_privacy("/members", "/etc/amira/auth/x.htpasswd", "Members", "/etc/nginx/amira.d/example.com/php-fastcgi.inc");
        assert!(out.contains("location ^~ /members/ {"));
        assert!(out.contains("location ~ \\.php$ {\n        include /etc/nginx/amira.d/example.com/php-fastcgi.inc;"), "{out}");
        assert!(out.contains("location ~ /\\.(?!well-known) {\n        deny all;"));
        assert_eq!(out.matches("auth_basic \"Members\";").count(), 2);
    }

    #[test]
    fn whole_site_password_spares_acme_challenges() {
        let out = render_directory_privacy("/", "/etc/amira/auth/x.htpasswd", "Private", "/unused");
        assert!(out.contains("set $amira_privacy_realm \"Private\";"));
        assert!(out.contains("acme-challenge/\") {\n    set $amira_privacy_realm off;"));
        assert!(out.contains("auth_basic $amira_privacy_realm;"));
        assert!(!out.contains("location"));
    }
}
