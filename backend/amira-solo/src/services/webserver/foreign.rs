//! Nginx files a switch to MiraServe would drop without a word.
//!
//! The switch builds MiraServe's configuration from the DATABASE
//! (`switch::convert`). A file in Nginx's folders that no panel writer
//! produces has no row anywhere: an operator's own `location` block in a
//! site's snippet folder, a whole server block for a name the panel does not
//! have, a custom snippet (the MCP tool `nginx_include`: free Nginx text).
//! On MiraServe it would simply be gone — a proxy that answers 404, a
//! `return 404` for deployment files that no longer protects them.
//!
//! [`scan`] lists those files. `amira-solo webserver foreign-files` prints
//! the list for installer/solo/switch-webserver.sh (`sw_hook_losses`: the
//! switch is refused unless `AMIRA_SWITCH_ACCEPT_LOSS=1`), and the panel's
//! switch page shows it (`webserver_switch::pre_check`).
//!
//! Only what Nginx loads is looked at (nginx.conf of installer/solo/lib/nginx.sh):
//!
//! - `conf.d/*.conf`;
//! - `sites-enabled/*` (no dot files: Nginx's glob skips them);
//! - `amira.d/<domain>/*.conf` of every domain of the panel (its server
//!   blocks include exactly that).
//!
//! Not looked at: `amira.d/terminal/` (the panel's editor and terminal
//! proxies), files directly in `amira.d/` and folders of names the panel
//! has no domain for (they load only through an `include` that names them,
//! and that include is in one of the files above), `sites-available/` (only
//! its links in `sites-enabled/` load). A name the panel writes is never
//! read. Empty and comment-only files load nothing and are not listed.
//!
//! A name the panel writes is checked against what the panel knows
//! ([`Recorded`], from the database): `conf.d` and `sites-enabled` names
//! are exact (fixed ones, and those of recorded cache zones and load
//! balancers; the temporary ACME blocks with the panel's shape); a site
//! snippet of a panel name must hold exactly the text the panel writes from
//! the site's settings now ([`expected_snippets`], [`VERIFIED_SNIPPETS`];
//! `wp-xmlrpc*` its exact text), else it is listed as "could not be
//! verified". So a panel file edited by hand is listed too, and so is one an
//! older release wrote with other text: saving the setting again on Nginx
//! rewrites it. The custom-snippet tool no longer writes panel names.
//!
//! The names the panel writes are in ONE place: [`SITE_SNIPPETS`],
//! [`SITE_SNIPPET_PREFIXES`], [`panel_site_file`], [`panel_conf_d_file`].
//! The tests below read the panel's sources and the installer and fail when
//! a writer adds a name these do not know.
//!
//! Three snippets the panel writes hold a setting the database does not
//! (fully) have; [`not_carried`] reads them:
//!
//! - `spa.conf` (deploy_upload: the single-page-app fallback): no database
//!   row. The switch carries it (`switch::carry_spa`); only a file that is
//!   not the panel's text is listed.
//! - `guard-exposed.conf` (AI Security Guard: 403 for an exposed file or
//!   folder). MiraServe answers 403 for hidden paths (`/.env`, `/.git/`)
//!   of a site served from files; any other path, or any path of a proxied
//!   site, is listed — it would be public.
//! - `htaccess.conf` ("Convert .htaccess" on Nginx): the source `.htaccess`
//!   text is not stored, so the rules cannot be made again for MiraServe.
//!   Listed: run Convert .htaccess again after the switch.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::config::PathsConfig;
use crate::error::AppError;

/// Snippets the panel writes in `amira.d/<domain>/` (file stems of
/// `<stem>.conf`). Writer by writer (the test
/// `the_table_names_every_writers_constant` checks the constants):
///
/// - `nginx_includes`: redirects, error-pages, hotlink, cache;
/// - `deploy_upload::SPA_SECTION`, `front_controller::SECTION`,
///   `htaccess::SECTION` (Solo Full), `cloudflare_protection::SNIPPET_SECTION`,
///   `web_guard::SNIPPET_SECTION` and its legacy name,
///   `guard::executors::GUARD_SNIPPET_SECTION` (Solo Full);
/// - `nginx::configure_modsecurity`: modsecurity.
///
/// (`php-fastcgi.inc` and the WAF Host guard `amira-waf-host.inc` are the
/// panel's too; they are not `*.conf` and only load by their names.)
pub const SITE_SNIPPETS: &[&str] = &[
    "redirects",
    "error-pages",
    "hotlink",
    "cache",
    "spa",
    "front-controller",
    "htaccess",
    "cf-only",
    "bot-protection",
    "bot-rules-extra",
    "guard-exposed",
    "modsecurity",
];

/// Stems the panel writes by prefix: a password-protected folder
/// (`privacy-<id>`, older `privacy-<path>`: `directory_privacy`) and the
/// WordPress xmlrpc.php switch (`wp-xmlrpc`, `wp-xmlrpc-<folder>`: `wp_toolkit`).
pub const SITE_SNIPPET_PREFIXES: &[&str] = &["privacy-", "wp-xmlrpc"];

/// The first line `nginx_includes::write_include` puts in every snippet. A
/// snippet of a name the panel does not generate that has it was written
/// through the panel: a custom snippet (MCP `nginx_include`).
const MANAGED_HEADER: &str = "# Managed by Amira Solo";

/// Whether `stem` (`<stem>.conf` in `amira.d/<domain>/`) is a snippet the
/// panel generates from its own settings.
#[must_use]
pub fn panel_site_snippet(stem: &str) -> bool {
    SITE_SNIPPETS.contains(&stem) || SITE_SNIPPET_PREFIXES.iter().any(|p| stem.starts_with(p))
}

/// Whether a file of `sites-enabled/` is the panel's or the distribution's:
/// the panel's own server blocks (`amira-solo-panel.conf`,
/// `amira-solo-panel-http.conf`, `amira-solo-default.conf`, the temporary
/// `amira-acme-*.conf` of the setup wizard and the panel certificate),
/// `webmail.conf`, one `<domain>.conf` per domain of the panel; the
/// distribution's `default` and the ModSecurity package's sample
/// `default-modsecurity.conf`.
/// Exact names only (a hand-made `amira-solo-legacy.conf` is the
/// operator's, not the panel's); the two temporary ACME blocks count only
/// with the panel's shape ([`acme_temp_site`]).
#[must_use]
pub fn panel_site_file(name: &str, domains: &HashSet<String>) -> bool {
    if PANEL_SITE_FILES.contains(&name) {
        return true;
    }
    let Some(stem) = name.strip_suffix(".conf") else { return false };
    domains.contains(&stem.to_ascii_lowercase())
}

/// The panel's own `sites-enabled/` names and the distribution's.
pub const PANEL_SITE_FILES: &[&str] = &[
    "default",
    "default-modsecurity.conf",
    "webmail.conf",
    "amira-solo-panel.conf",
    "amira-solo-panel-http.conf",
    "amira-solo-panel-443.conf",
    "amira-solo-default.conf",
];

/// The temporary port-80 blocks of the setup wizard and the panel
/// certificate (routes/setup.rs, routes/settings.rs).
pub const ACME_TEMP_FILES: &[&str] = &["amira-acme-setup.conf", "amira-acme-panel-ssl.conf"];

/// Whether `text` of an [`ACME_TEMP_FILES`] file is the panel's shape: one
/// port-80 server that answers the ACME challenge folder and 444 for the
/// rest (nothing a switch could lose: MiraServe answers ACME itself). Pure.
#[must_use]
pub fn acme_temp_site(name: &str, text: &str) -> bool {
    static SHAPE: std::sync::LazyLock<Option<regex_lite::Regex>> = std::sync::LazyLock::new(|| {
        regex_lite::Regex::new(
            r"^server\s*\{\s*listen 80;\s*listen \[::\]:80;\s*server_name [A-Za-z0-9. -]+;\s*location /\.well-known/acme-challenge/\s*\{\s*alias /[A-Za-z0-9/_.-]+/;\s*\}\s*location /\s*\{\s*return 444;\s*\}\s*\}\s*$",
        )
        .ok()
    });
    let body: String = text.lines().filter(|l| !l.trim_start().starts_with('#')).collect::<Vec<_>>().join("\n");
    ACME_TEMP_FILES.contains(&name) && SHAPE.as_ref().is_some_and(|re| re.is_match(body.trim()))
}

/// The `conf.d/` files the panel writes under a fixed name (log format,
/// forwarded proto, real IP, guard, Cloudflare origin, ModSecurity).
pub const CONF_D_FILES: &[&str] = &[
    "amira-log-format.conf",
    "amira-forwarded-proto.conf",
    "amira-real-ip.conf",
    "amira-guard.conf",
    "amira-cf-origin.conf",
    "amira-modsecurity.conf",
];

/// Whether a file of `conf.d/` is the panel's: a name of [`CONF_D_FILES`],
/// or one of a resource the panel recorded (`recorded`: a domain's cache
/// zone, a load balancer's upstream — [`conf_d_names`]). Any other
/// `amira-*` / `upstream-*` name is not the panel's (an operator's
/// `upstream-legacy.conf`, for one).
#[must_use]
pub fn panel_conf_d_file(name: &str, recorded: &HashSet<String>) -> bool {
    CONF_D_FILES.contains(&name) || recorded.contains(name)
}

/// The `conf.d/` names of what the panel recorded: each domain's cache
/// zone (`amira-cache-<zone>.conf`) and each load balancer's upstream
/// (`upstream-amira_lb_<id>.conf`, and the name releases before 1.13 used).
/// `balancers`: (id, domain, name). Pure.
#[must_use]
pub fn conf_d_names(domains: &[String], balancers: &[(uuid::Uuid, String, String)]) -> HashSet<String> {
    let mut out = HashSet::new();
    for d in domains {
        out.insert(format!("amira-cache-{}.conf", crate::services::cache::cache_zone_name(d)));
    }
    for (id, domain, name) in balancers {
        out.insert(format!("upstream-{}.conf", crate::services::load_balancer::lb_upstream_name(*id)));
        out.insert(format!("upstream-{}.conf", crate::services::load_balancer::legacy_upstream_name(domain, name)));
    }
    out
}

/// What the panel knows about the files it writes, from the database (see
/// the module comment). Empty: only fixed names count as the panel's.
#[derive(Debug, Clone, Default)]
pub struct Recorded {
    /// [`conf_d_names`].
    pub conf_d: HashSet<String>,
    /// (domain lower case, stem) → the text the panel writes for that
    /// snippet from the site's settings now ([`expected_snippets`]). A
    /// snippet of a panel name whose text is not this is listed.
    pub expected: HashMap<(String, String), String>,
}

/// The panel snippet names whose text the check renders from the settings
/// and compares ([`expected_snippets`]). The other panel names: `spa`,
/// `guard-exposed` and `htaccess` are checked by [`scan_not_carried`];
/// `wp-xmlrpc*` must be the panel's exact text ([`xmlrpc_block`]);
/// `bot-rules-extra` (a file of older releases, removed by the guard's
/// next apply) is always listed.
pub const VERIFIED_SNIPPETS: &[&str] = &["redirects", "error-pages", "hotlink", "cache", "front-controller", "cf-only", "bot-protection", "modsecurity"];

/// What the settings say about a site's panel snippets, from the database
/// (for [`expected_snippets`]).
#[derive(Debug, Clone, Default)]
pub struct SnippetSettings {
    /// (id, name) of every domain.
    pub domains: Vec<(uuid::Uuid, String)>,
    /// Active redirects, by domain id.
    pub redirects: HashMap<uuid::Uuid, Vec<crate::models::redirect::UrlRedirect>>,
    /// Active custom error pages, by domain id.
    pub error_pages: HashMap<uuid::Uuid, Vec<crate::models::error_page::CustomErrorPage>>,
    /// Enabled hotlink protection, by domain id.
    pub hotlinks: HashMap<uuid::Uuid, crate::models::hotlink::HotlinkProtection>,
    /// Cache settings rows, by domain id.
    pub cache: HashMap<uuid::Uuid, crate::models::cache::DomainCacheSettings>,
    /// Active password-protected folders: (folder id, domain id, path, realm).
    pub privacy: Vec<(uuid::Uuid, uuid::Uuid, String, String)>,
    /// The web application firewall is on.
    pub waf: bool,
    /// Domains with the Cloudflare origin lock on.
    pub cf_lock: HashSet<uuid::Uuid>,
    /// `front_controller::wanted_folders`.
    pub folders: std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    /// Domains (lower case) that have an `htaccess.conf`.
    pub htaccess_sites: HashSet<String>,
    /// WordPress installs the panel knows: (domain id, install folder).
    /// A `wp-xmlrpc*` file exists only while its block is on (WP Toolkit
    /// writes it, nothing else; no database row says so).
    pub wordpress: Vec<(uuid::Uuid, String)>,
}

/// Text compared line by line without trailing blanks. Pure.
fn normalized(text: &str) -> String {
    text.lines().map(str::trim_end).collect::<Vec<_>>().join("\n").trim_end().to_owned()
}

/// The text the panel writes for each verified snippet of each site from
/// `settings`: a panel name alone does not make a file the panel's; its
/// text must be what the settings give. The same text functions the writers
/// use. A setting
/// that cannot be rendered gives no entry (its file is then listed). Pure.
#[must_use]
pub fn expected_snippets(paths: &PathsConfig, settings: &SnippetSettings) -> HashMap<(String, String), String> {
    use crate::services::nginx_includes::managed_text;
    let mut out = HashMap::new();
    for (id, domain) in &settings.domains {
        let d = domain.to_ascii_lowercase();
        let mut put = |stem: &str, text: String| {
            out.insert((d.clone(), stem.to_owned()), text);
        };
        put(crate::services::web_guard::SNIPPET_SECTION, managed_text(crate::services::web_guard::SNIPPET_SECTION, domain, crate::services::web_guard::SNIPPET_CONTENT));
        if settings.waf {
            put("modsecurity", crate::services::modsecurity::SITE_SNIPPET.to_owned());
        }
        if settings.cf_lock.contains(id) {
            use crate::services::cloudflare_protection::{SNIPPET_CONTENT, SNIPPET_SECTION};
            put(SNIPPET_SECTION, managed_text(SNIPPET_SECTION, domain, SNIPPET_CONTENT));
        }
        if let Some(rows) = settings.redirects.get(id) {
            if let Ok(Some((exact, scoped))) = crate::services::redirects::nginx_redirects(rows.clone()) {
                if let Ok(body) = crate::services::nginx_includes::redirects_text(domain, &exact, &scoped) {
                    put("redirects", managed_text("redirects", domain, &body));
                }
            }
        }
        if let Some(pages) = settings.error_pages.get(id).filter(|p| !p.is_empty()) {
            if let Ok(body) = crate::services::error_pages::nginx_error_pages(pages).and_then(|v| crate::services::nginx_includes::error_pages_text(&v)) {
                put("error-pages", managed_text("error-pages", domain, &body));
            }
        }
        if let Some(hp) = settings.hotlinks.get(id).filter(|h| h.is_enabled) {
            let body = crate::services::hotlink::nginx_hotlink(hp).and_then(|(allowed, exts, redirect)| {
                crate::services::nginx_includes::hotlink_text(domain, &allowed, &exts, hp.allow_empty_referrer, redirect.as_deref())
            });
            if let Ok(body) = body {
                put("hotlink", managed_text("hotlink", &domain.to_ascii_lowercase(), &body));
            }
        }
        for (_, folder) in settings.wordpress.iter().filter(|w| w.0 == *id && crate::services::wp_toolkit::xmlrpc_folder_ok(&w.1)) {
            put(&crate::services::wp_toolkit::xmlrpc_stem(folder), crate::services::wp_toolkit::xmlrpc_snippet(folder));
        }
        if let Some(c) = settings.cache.get(id) {
            put("cache", managed_text("cache", domain, &crate::services::cache::nginx_cache_text(c, domain)));
        }
        if let Some(folders) = settings.folders.get(domain) {
            let want = crate::services::front_controller::snippet(folders, settings.htaccess_sites.contains(&d));
            if !want.is_empty() {
                put(crate::services::front_controller::SECTION, managed_text(crate::services::front_controller::SECTION, domain, &want));
            }
        }
        for (dir_id, domain_id, folder, realm) in settings.privacy.iter().filter(|p| p.1 == *id) {
            let file = crate::services::directory_privacy::credential_file(*domain_id, *dir_id);
            if let Ok(body) = crate::services::nginx_includes::directory_privacy_text(paths, domain, folder, &file, realm) {
                let stem = format!("privacy-{}", dir_id.simple());
                put(&stem, managed_text(&stem, domain, &body));
                let suffix = folder.replace('/', "-");
                let suffix = suffix.trim_matches('-');
                if !suffix.is_empty() {
                    let legacy = format!("privacy-{suffix}");
                    put(&legacy, managed_text(&legacy, domain, &body));
                }
            }
        }
    }
    out
}

/// The URL a `wp-xmlrpc*` snippet blocks, when its text is exactly the
/// panel's (`wp_toolkit::xmlrpc_snippet`) for the folder its file name
/// says. Pure.
#[must_use]
pub fn xmlrpc_block(stem: &str, text: &str) -> Option<String> {
    let url = text.lines().find_map(|l| l.strip_prefix("location = ")?.strip_suffix(" {"))?;
    let folder = url.strip_suffix("xmlrpc.php")?.trim_matches('/');
    let suffix = if folder.is_empty() { String::new() } else { format!("-{}", folder.replace('/', "-")) };
    (stem == format!("wp-xmlrpc{suffix}") && text == crate::services::wp_toolkit::xmlrpc_snippet(folder)).then(|| url.to_owned())
}

/// nginx.org's package ships `conf.d/default.conf`: the welcome page on
/// `localhost`. Not a rule anybody wrote.
fn stock_default_conf(name: &str, text: &str) -> bool {
    name == "default.conf"
        && text.lines().any(|l| l.split_whitespace().eq(["server_name", "localhost;"]))
        && text.lines().all(|l| !l.trim_start().starts_with("server_name") || l.split_whitespace().eq(["server_name", "localhost;"]))
}

/// A file with nothing but blank lines and comments.
fn loads_nothing(text: &str) -> bool {
    text.lines().map(str::trim).all(|l| l.is_empty() || l.starts_with('#'))
}

/// Nginx's folders, from `[paths]` of solo.toml.
#[derive(Debug, Clone)]
pub struct NginxDirs {
    pub conf_d: PathBuf,
    pub sites_enabled: PathBuf,
    pub snippets: PathBuf,
}

impl NginxDirs {
    #[must_use]
    pub fn of(paths: &PathsConfig) -> Self {
        Self {
            conf_d: Path::new(&paths.nginx_conf_dir).join("conf.d"),
            sites_enabled: PathBuf::from(&paths.nginx_sites_enabled),
            snippets: PathBuf::from(&paths.nginx_snippets_dir),
        }
    }
}

/// What a file is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// Rules no panel writer produced.
    HandMade,
    /// A whole server block in `sites-enabled/` for a name the panel has no domain for.
    HandMadeSite,
    /// A snippet written through the panel's custom-snippet tool.
    CustomSnippet,
    /// The file could not be read (the reason).
    Unreadable(String),
    /// A path the AI Security Guard blocks (guard-exposed.conf) that
    /// MiraServe does not refuse.
    GuardDeny(String),
    /// Rules "Convert .htaccess" wrote for Nginx (htaccess.conf).
    HtaccessRules,
    /// WP Toolkit's block of this xmlrpc.php (`wp-xmlrpc*.conf`) that
    /// MiraServe's `wordpress-hardened` preset does not cover.
    XmlrpcBlock(String),
    /// A snippet of a name the panel uses whose text is not what the panel
    /// writes from the site's settings now.
    Unverified,
}

/// One file a switch to MiraServe would drop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The site it belongs to, or "every site" (conf.d).
    pub site: String,
    pub path: String,
    pub kind: Kind,
}

impl Finding {
    /// The line the switch and the panel's page show.
    #[must_use]
    pub fn line(&self) -> String {
        format!("{}: {}", self.site, self.what())
    }

    /// [`Self::line`] without the site in front.
    #[must_use]
    pub fn what(&self) -> String {
        let (site, path) = (&self.site, &self.path);
        match &self.kind {
            Kind::HandMade => format!("Nginx file {path} was written by hand, not by the panel — MiraServe will not serve these rules"),
            Kind::HandMadeSite => format!("Nginx site {path} was written by hand (the panel has no domain {site}) — MiraServe will not serve this site"),
            Kind::CustomSnippet => format!("custom web server snippet {path} — MiraServe has no custom snippets: it will not serve these rules"),
            Kind::Unreadable(why) => format!("Nginx file {path} could not be read ({why}) — MiraServe will not serve its rules"),
            Kind::GuardDeny(p) => format!(
                "the AI Security Guard blocks {p} on Nginx ({path}) — MiraServe cannot block it: it would be public (delete it from the site, then undo the block)"
            ),
            Kind::HtaccessRules => format!(
                "rules converted from its .htaccess files for Nginx ({path}) are not stored for MiraServe — run Convert .htaccess again after the switch"
            ),
            Kind::Unverified => format!(
                "Nginx file {path} has a name the panel uses, but not the text the panel writes from this site's settings: it could not be verified as the panel's, so MiraServe would drop whatever it holds. To write it from the settings, see what would change first: sudo amira-solo webserver rewrite-snippets --site {site} --dry-run (then without --dry-run), or the MCP tool web_server_switch action=rewrite_snippets; or remove the file"
            ),
            Kind::XmlrpcBlock(url) => format!(
                "WordPress Security blocks {url} on Nginx ({path}) — MiraServe blocks xmlrpc.php only for a WordPress the panel knows at the site's root: {url} would answer"
            ),
        }
    }
}

/// The entries of a folder, sorted. A missing folder has none; any other
/// error is returned (the switch refuses: fail closed).
fn entries(dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    let mut out = Vec::new();
    for e in rd {
        let e = e.map_err(|e| format!("{}: {e}", dir.display()))?;
        let Some(name) = e.file_name().to_str().map(str::to_owned) else {
            // A name that is not UTF-8 is nobody's panel file.
            out.push((e.file_name().to_string_lossy().into_owned(), e.path()));
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        out.push((name, e.path()));
    }
    out.sort();
    Ok(out)
}

/// What a file Nginx loads holds: `None` when it loads nothing (empty,
/// comments only, not a regular file), `Some(Ok(text))` or the read error.
fn content(path: &Path) -> Option<Result<String, String>> {
    match std::fs::metadata(path) {
        Ok(m) if !m.is_file() => return None,
        Ok(_) => {}
        Err(e) => return Some(Err(e.to_string())),
    }
    match std::fs::read(path) {
        Ok(bytes) => {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            (!loads_nothing(&text)).then_some(Ok(text))
        }
        Err(e) => Some(Err(e.to_string())),
    }
}

/// [`content`] of a file under a panel snippet name. Releases up to 1.28.6
/// wrote them root:root 0600: one the panel's user cannot read is read
/// through the root helper's `cat` of /etc/nginx (the panel's existing
/// read of its Nginx files; no new sudo shape). Only for panel names: a
/// hand-made file is listed without being read. Outside a runtime (unit
/// tests) the error stays.
fn panel_content(path: &Path) -> Option<Result<String, String>> {
    match content(path) {
        #[cfg(test)]
        Some(Err(e)) if (e.contains("Permission denied") || e.contains("os error 13")) && TEST_ROOT_READ.with(|r| r.borrow().is_some()) => {
            let read = TEST_ROOT_READ.with(|r| *r.borrow());
            match read.map(|f| f(&path.display().to_string())) {
                Some(Ok(text)) => (!loads_nothing(&text)).then_some(Ok(text)),
                Some(Err(e2)) => Some(Err(format!("{e}; as root: {e2}"))),
                None => Some(Err(e)),
            }
        }
        Some(Err(e)) if e.contains("Permission denied") || e.contains("os error 13") => match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                let p = path.display().to_string();
                match handle.block_on(crate::services::nginx::sudo_read_nginx_tree(&p)) {
                    Ok(text) => (!loads_nothing(&text)).then_some(Ok(text)),
                    Err(e2) => Some(Err(format!("{e}; as root: {e2}"))),
                }
            }
            Err(_) => Some(Err(e)),
        },
        other => other,
    }
}

// Tests: the root helper's read of a file the test user cannot read.
#[cfg(test)]
thread_local! {
    static TEST_ROOT_READ: std::cell::RefCell<Option<fn(&str) -> Result<String, String>>> = const { std::cell::RefCell::new(None) };
}

/// Every file of `dirs` that Nginx loads and no panel writer produces.
/// `domains`: the panel's domains (table `domains`).
///
/// # Errors
/// A folder that exists but cannot be listed.
pub fn scan(dirs: &NginxDirs, domains: &[String], recorded: &Recorded) -> Result<Vec<Finding>, String> {
    let known: HashSet<String> = domains.iter().map(|d| d.to_ascii_lowercase()).collect();
    let mut out = Vec::new();
    let mut add = |site: &str, path: &Path, kind: Kind| {
        out.push(Finding { site: site.to_owned(), path: path.display().to_string(), kind });
    };

    for (name, path) in entries(&dirs.conf_d)? {
        if !name.ends_with(".conf") || panel_conf_d_file(&name, &recorded.conf_d) {
            continue;
        }
        match content(&path) {
            None => {}
            Some(Ok(text)) if stock_default_conf(&name, &text) => {}
            Some(Ok(_)) => add("every site", &path, Kind::HandMade),
            Some(Err(e)) => add("every site", &path, Kind::Unreadable(e)),
        }
    }

    for (name, path) in entries(&dirs.sites_enabled)? {
        if panel_site_file(&name, &known) {
            continue;
        }
        let site = name.strip_suffix(".conf").unwrap_or(&name);
        match content(&path) {
            None => {}
            Some(Ok(text)) if acme_temp_site(&name, &text) => {}
            Some(Ok(_)) => add(site, &path, Kind::HandMadeSite),
            Some(Err(e)) => add(site, &path, Kind::Unreadable(e)),
        }
    }

    let mut sites: Vec<&String> = domains.iter().collect();
    sites.sort();
    sites.dedup();
    for domain in sites {
        // (The panel validates its domain names; this only keeps a bad row
        // from naming another folder.)
        if domain.is_empty() || domain.starts_with('.') || domain.contains('/') {
            continue;
        }
        for (name, path) in entries(&dirs.snippets.join(domain))? {
            let Some(stem) = name.strip_suffix(".conf") else { continue };
            if panel_site_snippet(stem) {
                if let Some(kind) = reserved_finding(domain, stem, &path, recorded) {
                    add(domain, &path, kind);
                }
                continue;
            }
            match content(&path) {
                None => {}
                Some(Ok(text)) if text.starts_with(MANAGED_HEADER) => add(domain, &path, Kind::CustomSnippet),
                Some(Ok(_)) => add(domain, &path, Kind::HandMade),
                Some(Err(e)) => add(domain, &path, Kind::Unreadable(e)),
            }
        }
    }
    Ok(out)
}

/// Whether a snippet of a name the panel writes is not the panel's:
/// a `privacy-*` file of no active
/// password-protected folder, a `wp-xmlrpc*` file that is not the panel's
/// exact text, a file the custom-snippet tool wrote under a panel name
/// and that still holds that text. `None`: the panel's (or loads nothing).
fn reserved_finding(domain: &str, stem: &str, path: &Path, recorded: &Recorded) -> Option<Kind> {
    let text = match panel_content(path)? {
        Ok(text) => text,
        Err(e) => return Some(Kind::Unreadable(e)),
    };
    let key = (domain.to_ascii_lowercase(), stem.to_owned());
    if stem.starts_with("wp-xmlrpc") {
        // Other text than the panel's: for a WordPress the panel knows,
        // rewrite-snippets can put the panel's block back (Unverified).
        return xmlrpc_block(stem, &text).is_none().then(|| if recorded.expected.contains_key(&key) { Kind::Unverified } else { Kind::HandMade });
    }
    // Checked by `scan_not_carried` (carried, listed, or exact text).
    if matches!(stem, "spa" | "guard-exposed" | "htaccess") {
        return None;
    }
    match recorded.expected.get(&key) {
        Some(want) if normalized(want) == normalized(&text) => None,
        _ => Some(Kind::Unverified),
    }
}

/// The text a mode-only repair writes back to a panel snippet the check
/// accepts as the panel's (1.28.x wrote them root:root 0600): its own text when
/// that is exactly what the panel writes. `None`: not the panel's text (the
/// check lists it), or a name no setting makes now (`bot-rules-extra`).
/// Every name of [`SITE_SNIPPETS`] and [`SITE_SNIPPET_PREFIXES`] is
/// handled here (a test fails for a new one). Pure.
#[must_use]
pub fn mode_repair_text(domain: &str, stem: &str, text: &str, recorded: &Recorded) -> Option<String> {
    let own = || text.to_owned();
    if stem.starts_with("wp-xmlrpc") {
        return xmlrpc_block(stem, text).map(|_| own());
    }
    match stem {
        "spa" => spa_state(text).map(|_| own()),
        "guard-exposed" => snippet_body(text).and_then(guard_paths).map(|_| own()),
        // The converted .htaccess rules: the panel's header is the proof.
        "htaccess" => snippet_body(text).map(|_| own()),
        "bot-rules-extra" => None,
        _ => recorded.expected.get(&(domain.to_ascii_lowercase(), stem.to_owned())).filter(|w| normalized(w) == normalized(text)).cloned(),
    }
}

/// What [`scan`] needs from the database ([`Recorded`]).
///
/// # Errors
/// A query fails (the switch then refuses: fail closed).
pub async fn recorded(paths: &PathsConfig, db: &sqlx::PgPool, domains: &[String]) -> Result<Recorded, AppError> {
    let balancers: Vec<(uuid::Uuid, String, String)> =
        sqlx::query_as("SELECT lb.id, d.domain, lb.name FROM load_balancers lb JOIN domains d ON d.id = lb.domain_id WHERE lb.status IS DISTINCT FROM 'deleted'")
            .fetch_all(db)
            .await?;
    let settings = snippet_settings(paths, db).await?;
    Ok(Recorded { conf_d: conf_d_names(domains, &balancers), expected: expected_snippets(paths, &settings) })
}

/// [`SnippetSettings`] from the database (the same rows the writers read).
async fn snippet_settings(paths: &PathsConfig, db: &sqlx::PgPool) -> Result<SnippetSettings, AppError> {
    use crate::models::{cache::DomainCacheSettings, error_page::CustomErrorPage, hotlink::HotlinkProtection, redirect::UrlRedirect};
    let domains: Vec<(uuid::Uuid, String, uuid::Uuid)> = sqlx::query_as("SELECT id, domain, account_id FROM domains").fetch_all(db).await?;
    let account_of: HashMap<uuid::Uuid, uuid::Uuid> = domains.iter().map(|(id, _, a)| (*id, *a)).collect();
    let own = |domain_id: &uuid::Uuid, account_id: &uuid::Uuid| account_of.get(domain_id) == Some(account_id);
    let mut out = SnippetSettings { domains: domains.iter().map(|(id, d, _)| (*id, d.clone())).collect(), ..SnippetSettings::default() };
    for r in sqlx::query_as::<_, UrlRedirect>("SELECT * FROM url_redirects WHERE is_active = TRUE ORDER BY source_path").fetch_all(db).await? {
        if own(&r.domain_id, &r.account_id) {
            out.redirects.entry(r.domain_id).or_default().push(r);
        }
    }
    for p in sqlx::query_as::<_, CustomErrorPage>("SELECT * FROM custom_error_pages WHERE is_active = TRUE ORDER BY error_code").fetch_all(db).await? {
        if own(&p.domain_id, &p.account_id) {
            out.error_pages.entry(p.domain_id).or_default().push(p);
        }
    }
    for h in sqlx::query_as::<_, HotlinkProtection>("SELECT * FROM hotlink_protection").fetch_all(db).await? {
        if own(&h.domain_id, &h.account_id) {
            out.hotlinks.insert(h.domain_id, h);
        }
    }
    for c in sqlx::query_as::<_, DomainCacheSettings>("SELECT * FROM domain_cache_settings").fetch_all(db).await? {
        if own(&c.domain_id, &c.account_id) {
            out.cache.insert(c.domain_id, c);
        }
    }
    out.privacy = sqlx::query_as("SELECT id, domain_id, directory_path, realm_name FROM directory_privacy WHERE is_active").fetch_all(db).await?;
    out.waf = sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM waf_config WHERE enabled)").fetch_one(db).await?;
    out.cf_lock = sqlx::query_scalar::<_, uuid::Uuid>("SELECT domain_id FROM domain_cf_configs WHERE origin_lockdown").fetch_all(db).await?.into_iter().collect();
    out.folders = crate::services::front_controller::wanted_folders(db).await?;
    out.wordpress = sqlx::query_as("SELECT domain_id, COALESCE(path, '/') FROM wordpress_installs WHERE status IS DISTINCT FROM 'deleted'").fetch_all(db).await?;
    let snippets = Path::new(&paths.nginx_snippets_dir);
    out.htaccess_sites = out
        .domains
        .iter()
        .map(|(_, d)| d.to_ascii_lowercase())
        .filter(|d| snippets.join(d).join("htaccess.conf").exists())
        .collect();
    Ok(out)
}

/// [`scan`] of this server's Nginx folders for the panel's domains, as the
/// lines the switch and the page show.
///
/// # Errors
/// The domains cannot be read, or a folder cannot be listed.
pub async fn list(paths: &PathsConfig, db: &sqlx::PgPool) -> Result<Vec<String>, AppError> {
    let domains: Vec<String> = sqlx::query_scalar("SELECT domain FROM domains ORDER BY 1").fetch_all(db).await?;
    let rec = recorded(paths, db, &domains).await?;
    let dirs = NginxDirs::of(paths);
    let found = tokio::task::spawn_blocking(move || scan(&dirs, &domains, &rec))
        .await
        .map_err(|e| AppError::Internal(format!("the Nginx folders could not be checked: {e}")))?
        .map_err(|e| AppError::Io(format!("the Nginx folders could not be checked: {e}")))?;
    Ok(found.iter().map(Finding::line).collect())
}

/// What a panel snippet holds below the two header lines
/// `nginx_includes::write_include_unchecked` puts first; `None` when it does
/// not start with them.
fn snippet_body(text: &str) -> Option<&str> {
    let (first, rest) = text.split_once('\n')?;
    if !first.starts_with(MANAGED_HEADER) {
        return None;
    }
    let (second, body) = rest.split_once('\n').unwrap_or((rest, ""));
    (second == "# Do not edit manually").then_some(body)
}

/// Whether the text of a `spa.conf` turns the fallback on: `Some(false)`
/// for a file that loads nothing, `None` for one that is not exactly the
/// panel's (`deploy_upload::SPA_CONF`).
fn spa_state(text: &str) -> Option<bool> {
    if loads_nothing(text) {
        return Some(false);
    }
    (snippet_body(text) == Some(crate::services::deploy_upload::SPA_CONF)).then_some(true)
}

/// Whether Nginx serves `domain` with the single-page-app fallback
/// (`amira.d/<domain>/spa.conf`, 0644: the panel's user reads it). An error
/// when the file cannot be read or was changed by hand.
///
/// # Errors
/// See above.
/// [`nginx_spa`], reading a `spa.conf` the panel's user cannot read
/// (1.28.x wrote 0600 root) through the root helper. For async callers.
pub async fn nginx_spa_any(snippets: &Path, domain: &str) -> Result<bool, String> {
    match nginx_spa(snippets, domain) {
        Err(e) if e.contains("Permission denied") || e.contains("os error 13") => {
            let path = snippets.join(domain).join(format!("{}.conf", crate::services::deploy_upload::SPA_SECTION));
            let text = crate::services::nginx::sudo_read_nginx_tree(&path.display().to_string()).await.map_err(|e2| format!("{e}; as root: {e2}"))?;
            spa_state(&text).ok_or_else(|| format!("{} is not the panel's single-page-app fallback (changed by hand)", path.display()))
        }
        other => other,
    }
}

pub fn nginx_spa(snippets: &Path, domain: &str) -> Result<bool, String> {
    let path = snippets.join(domain).join(format!("{}.conf", crate::services::deploy_upload::SPA_SECTION));
    let text = match std::fs::read(&path) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    spa_state(&text).ok_or_else(|| format!("{} is not the panel's single-page-app fallback (changed by hand)", path.display()))
}

/// The paths a `guard-exposed.conf` body denies, when it is exactly what the
/// guard writes for them (`None`: changed by hand).
fn guard_paths(body: &str) -> Option<Vec<String>> {
    let paths: Vec<String> = body.lines().filter_map(|l| l.strip_prefix("# AI Security Guard (PB-16): ")).map(str::to_owned).collect();
    (amira_guard::exposure::nginx_guard_snippet(&paths)? == body).then_some(paths)
}

/// Whether MiraServe refuses `path` on a site served from files: its rule
/// for hidden paths (`amira_miraserve::render::hidden_path_rule`, 403).
fn miraserve_hides(path: &str) -> bool {
    static HIDDEN: std::sync::LazyLock<Option<regex_lite::Regex>> =
        std::sync::LazyLock::new(|| regex_lite::Regex::new(&amira_miraserve::render::hidden_path_pattern()).ok());
    HIDDEN.as_ref().is_some_and(|re| re.is_match(path))
}

/// The settings of `spa.conf`, `guard-exposed.conf` and `htaccess.conf`
/// (see the module comment) a switch to MiraServe would drop. `file_sites`:
/// the domains served from files (not proxied), lower case. A file that
/// cannot be read is a finding (fail closed); a missing one is none.
#[must_use]
pub fn scan_not_carried(snippets: &Path, domains: &[String], file_sites: &HashSet<String>, wordpress_root: &HashSet<String>) -> Vec<Finding> {
    let mut sites: Vec<&String> = domains.iter().collect();
    sites.sort();
    sites.dedup();
    let mut out = Vec::new();
    for domain in sites {
        if domain.is_empty() || domain.starts_with('.') || domain.contains('/') {
            continue;
        }
        for stem in [crate::services::deploy_upload::SPA_SECTION, "guard-exposed", "htaccess"] {
            let path = snippets.join(domain).join(format!("{stem}.conf"));
            if std::fs::symlink_metadata(&path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
                continue;
            }
            let mut add = |kind: Kind| out.push(Finding { site: domain.clone(), path: path.display().to_string(), kind });
            let text = match panel_content(&path) {
                None => continue,
                Some(Err(e)) => {
                    add(Kind::Unreadable(e));
                    continue;
                }
                Some(Ok(text)) => text,
            };
            match stem {
                "htaccess" => add(Kind::HtaccessRules),
                "guard-exposed" => match snippet_body(&text).and_then(guard_paths) {
                    None => add(Kind::HandMade),
                    Some(paths) => {
                        let files = file_sites.contains(&domain.to_ascii_lowercase());
                        for p in paths.into_iter().filter(|p| !(files && miraserve_hides(p))) {
                            add(Kind::GuardDeny(p));
                        }
                    }
                },
                _ => {
                    if spa_state(&text).is_none() {
                        add(Kind::HandMade);
                    }
                }
            }
        }
        // WP Toolkit's xmlrpc.php blocks:
        // MiraServe's `wordpress-hardened` preset is given to a site
        // with a WordPress the panel knows, and it is only counted on for
        // /xmlrpc.php at the root; a block of a WordPress in a folder, or on
        // a site with no known WordPress, is listed. (A file that is not the
        // panel's text is listed by `scan`.)
        let Ok(names) = entries(&snippets.join(domain)) else { continue };
        for (name, path) in names {
            let Some(stem) = name.strip_suffix(".conf").filter(|s| s.starts_with("wp-xmlrpc")) else { continue };
            // A block that cannot be read is listed, never skipped.
            let text = match panel_content(&path) {
                None => continue,
                Some(Ok(text)) => text,
                Some(Err(e)) => {
                    out.push(Finding { site: domain.clone(), path: path.display().to_string(), kind: Kind::Unreadable(e) });
                    continue;
                }
            };
            let Some(url) = xmlrpc_block(stem, &text) else { continue };
            let covered = url == "/xmlrpc.php" && wordpress_root.contains(&domain.to_ascii_lowercase()) && file_sites.contains(&domain.to_ascii_lowercase());
            if !covered {
                out.push(Finding { site: domain.clone(), path: path.display().to_string(), kind: Kind::XmlrpcBlock(url) });
            }
        }
    }
    out
}

/// [`scan_not_carried`] of this server for the panel's domains.
///
/// # Errors
/// The domains cannot be read.
pub async fn not_carried(paths: &PathsConfig, db: &sqlx::PgPool) -> Result<Vec<Finding>, AppError> {
    let domains: Vec<String> = sqlx::query_scalar("SELECT domain FROM domains ORDER BY 1").fetch_all(db).await?;
    let file_sites = super::switch::file_sites(db).await?;
    // The sites MiraServe gives the `wordpress-hardened` preset
    // (front_controller::reconcile_miraserve: a WordPress install row).
    let wordpress_root: HashSet<String> = sqlx::query_scalar::<_, String>("SELECT DISTINCT lower(d.domain) FROM wordpress_installs i JOIN domains d ON d.id = i.domain_id")
        .fetch_all(db)
        .await?
        .into_iter()
        .collect();
    let snippets = PathBuf::from(&paths.nginx_snippets_dir);
    let found = tokio::task::spawn_blocking(move || scan_not_carried(&snippets, &domains, &file_sites, &wordpress_root))
        .await
        .map_err(|e| AppError::Internal(format!("the Nginx snippets could not be checked: {e}")))?;
    // The AI Security Guard's blocks the switch carries over (from its
    // executed actions, as refusal rules): not a loss. Only a path in the
    // file that no executed action names would be dropped.
    let carried = super::switch::guard_paths(db).await?;
    Ok(found
        .into_iter()
        .filter(|f| match &f.kind {
            Kind::GuardDeny(p) => !carried.get(&f.site.to_ascii_lowercase()).is_some_and(|v| v.contains(p)),
            _ => true,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    struct World {
        _tmp: tempfile::TempDir,
        dirs: NginxDirs,
    }

    fn world() -> World {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let dirs = NginxDirs { conf_d: root.join("conf.d"), sites_enabled: root.join("sites-enabled"), snippets: root.join("amira.d") };
        for d in [&dirs.conf_d, &dirs.sites_enabled, &dirs.snippets] {
            std::fs::create_dir_all(d).unwrap();
        }
        World { _tmp: tmp, dirs }
    }

    fn put(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn domains() -> Vec<String> {
        vec!["amirapanel.com".to_owned(), "app.example-wa.com".to_owned(), "shop.test".to_owned()]
    }

    /// The id of the one load balancer of the fixtures (on shop.test, "main").
    const LB: uuid::Uuid = uuid::Uuid::from_u128(0x0a1b_2c3d_4e5f_6071_8293_a4b5_c6d7_e8f9);

    fn recorded() -> Recorded {
        Recorded { conf_d: conf_d_names(&domains(), &[(LB, "shop.test".to_owned(), "main".to_owned())]), ..Recorded::default() }
    }

    const RULE: &str = "location /downloads/ {\n    alias /srv/downloads/;\n}\n";

    #[test]
    fn a_hand_made_snippet_is_listed_with_its_site_and_file() {
        let w = world();
        let f = w.dirs.snippets.join("amirapanel.com/downloads.conf");
        put(&f, RULE);
        put(&w.dirs.snippets.join("app.example-wa.com/deployment-secrets.conf"), "location ~* \\.(env|ya?ml|sql|sh)$ { return 404; }\n");
        let found = scan(&w.dirs, &domains(), &recorded()).unwrap();
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found[0], Finding { site: "amirapanel.com".into(), path: f.display().to_string(), kind: Kind::HandMade });
        let line = found[0].line();
        assert!(line.starts_with("amirapanel.com: Nginx file ") && line.contains("downloads.conf") && line.contains("MiraServe will not serve these rules"), "{line}");
        assert_eq!(found[1].site, "app.example-wa.com");
    }

    #[test]
    fn every_name_the_panel_writes_is_not_listed() {
        let w = world();
        // Every verified panel snippet as the writers write it for typical
        // settings (panel_texts); spa, guard-exposed and htaccess are
        // scan_not_carried's; wp-xmlrpc*: the panel's exact text.
        for (stem, text) in panel_texts() {
            put(&w.dirs.snippets.join(format!("shop.test/{stem}.conf")), &text);
        }
        let managed = "# Managed by Amira Solo — x configuration for shop.test\n# Do not edit manually\nreturn 403;\n";
        for stem in ["spa", "guard-exposed", "htaccess"] {
            put(&w.dirs.snippets.join(format!("shop.test/{stem}.conf")), managed);
        }
        put(&w.dirs.snippets.join("shop.test/wp-xmlrpc.conf"), &crate::services::wp_toolkit::xmlrpc_snippet("/"));
        put(&w.dirs.snippets.join("shop.test/wp-xmlrpc-blog.conf"), &crate::services::wp_toolkit::xmlrpc_snippet("/blog"));
        put(&w.dirs.snippets.join("shop.test/php-fastcgi.inc"), "fastcgi_pass unix:/run/php/x.sock;\n");
        // Not .conf, a dot file, a sub-folder: Nginx does not load them.
        put(&w.dirs.snippets.join("shop.test/notes.txt"), RULE);
        put(&w.dirs.snippets.join("shop.test/.downloads.conf.swp"), RULE);
        put(&w.dirs.snippets.join("shop.test/old/x.conf"), RULE);
        // Files directly in amira.d, the terminal folder, a folder of no domain.
        for f in ["acme-challenge.conf", "db-client.conf", "security.conf", "php-fpm-params.conf", "phpmyadmin.conf", "terminal/cs_10042.conf", "terminal/ttyd_10043.conf", "usr_admin-amira-license/app.conf"] {
            put(&w.dirs.snippets.join(f), RULE);
        }
        for f in ["amira-solo-panel.conf", "amira-solo-panel-http.conf", "amira-solo-default.conf", "webmail.conf", "default", "default-modsecurity.conf", "shop.test.conf", "AMIRAPANEL.COM.conf"] {
            put(&w.dirs.sites_enabled.join(f), "server { listen 80; }\n");
        }
        put(&w.dirs.sites_enabled.join("amira-acme-setup.conf"), ACME_SETUP);
        put(&w.dirs.sites_enabled.join("amira-acme-panel-ssl.conf"), ACME_PANEL);
        for f in ["amira-log-format.conf", "amira-forwarded-proto.conf", "amira-real-ip.conf", "amira-guard.conf", "amira-cf-origin.conf", "amira-modsecurity.conf", "amira-cache-amira_shop_dtest.conf", "upstream-amira_lb_0a1b2c3d4e5f60718293a4b5c6d7e8f9.conf", "upstream-shop_test_main.conf"] {
            put(&w.dirs.conf_d.join(f), "map $a $b { }\n");
        }
        // conf.d files Nginx does not load (not *.conf).
        put(&w.dirs.conf_d.join("realip.conf.bak"), RULE);
        let rec = Recorded { expected: expected_snippets(&paths(), &typical()), ..recorded() };
        assert_eq!(scan(&w.dirs, &domains(), &rec).unwrap(), Vec::new());
        // Every name of SITE_SNIPPETS is verified, checked elsewhere, or the one always listed.
        for stem in SITE_SNIPPETS {
            assert!(VERIFIED_SNIPPETS.contains(stem) || ["spa", "guard-exposed", "htaccess", "bot-rules-extra"].contains(stem), "{stem}");
        }
    }

    fn paths() -> PathsConfig {
        let text = include_str!("../../../../../config/solo.toml.example").replace("[postgres_user]\n", "[postgres_user]\nadmin_password = \"x\"\n");
        toml::from_str::<crate::config::Config>(&text).expect("the example solo.toml parses").paths
    }

    const SHOP: uuid::Uuid = uuid::Uuid::from_u128(0x5);
    const FOLDER: uuid::Uuid = uuid::Uuid::from_u128(0x0a1b_2c3d);

    /// Typical settings of shop.test: two page redirects and a folder one,
    /// a 404 page, hotlink protection, the page cache, a protected folder,
    /// the WAF, the Cloudflare origin lock, WordPress at the root.
    fn typical() -> SnippetSettings {
        let now = chrono::Utc::now();
        let id = uuid::Uuid::nil();
        let r = |source: &str, dest: &str, code: i32, regex: bool, scope: &str| crate::models::redirect::UrlRedirect {
            id, account_id: id, domain_id: SHOP, source_path: source.into(), destination_url: dest.into(), redirect_type: code,
            is_regex: regex, is_active: true, scope: scope.into(), keep_query: false, created_at: now, updated_at: now,
        };
        let mut st = SnippetSettings { domains: vec![(SHOP, "shop.test".into())], waf: true, ..SnippetSettings::default() };
        st.redirects.insert(SHOP, vec![r("/old", "https://shop.test/new", 301, false, "path"), r("^/blog/(.*)$", "https://blog.shop.test/$1", 302, true, "path"), r("/docs/*", "https://docs.shop.test", 301, false, "folder")]);
        st.error_pages.insert(SHOP, vec![crate::models::error_page::CustomErrorPage { id, account_id: id, domain_id: SHOP, error_code: 404, page_path: "/errors/404.html".into(), is_active: true, created_at: now, updated_at: now }]);
        st.hotlinks.insert(SHOP, crate::models::hotlink::HotlinkProtection {
            id, account_id: id, domain_id: SHOP, is_enabled: true, allowed_domains: vec!["cdn.example.com".into()], protected_extensions: "jpg,png,gif".into(),
            redirect_url: None, allow_empty_referrer: true, created_at: now, updated_at: now,
        });
        st.cache.insert(SHOP, crate::models::cache::DomainCacheSettings {
            id, domain_id: SHOP, account_id: id, cache_enabled: true, private_cache_enabled: false, expire_in_seconds: 3600, private_expire_seconds: 600,
            max_cache_obj_size: 10_000_000, no_cache_urls: vec!["/api/".into()], created_at: now, updated_at: now,
        });
        st.privacy.push((FOLDER, SHOP, "/members".into(), "Members only".into()));
        st.cf_lock.insert(SHOP);
        st.folders.insert("shop.test".into(), ["/".to_owned()].into());
        st
    }

    /// The files the panel's writers write for [`typical`], built the way
    /// each writer builds its text (not through `expected_snippets`).
    fn panel_texts() -> Vec<(String, String)> {
        use crate::services::nginx_includes as ni;
        let m = |stem: &str, body: &str| ni::managed_text(stem, "shop.test", body);
        let st = typical();
        let (exact, scoped) = crate::services::redirects::nginx_redirects(st.redirects[&SHOP].clone()).unwrap().unwrap();
        let (allowed, exts, redirect) = crate::services::hotlink::nginx_hotlink(&st.hotlinks[&SHOP]).unwrap();
        let file = crate::services::directory_privacy::credential_file(SHOP, FOLDER);
        let privacy = ni::directory_privacy_text(&paths(), "shop.test", "/members", &file, "Members only").unwrap();
        vec![
            ("redirects".into(), m("redirects", &ni::redirects_text("shop.test", &exact, &scoped).unwrap())),
            ("error-pages".into(), m("error-pages", &ni::error_pages_text(&[(404, "/errors/404.html".into())]).unwrap())),
            ("hotlink".into(), m("hotlink", &ni::hotlink_text("shop.test", &allowed, &exts, true, redirect.as_deref()).unwrap())),
            ("cache".into(), m("cache", &crate::services::cache::nginx_cache_text(&st.cache[&SHOP], "shop.test"))),
            ("front-controller".into(), m("front-controller", "try_files $uri $uri/ /index.php$is_args$args;\n")),
            ("cf-only".into(), m("cf-only", crate::services::cloudflare_protection::SNIPPET_CONTENT)),
            ("bot-protection".into(), m("bot-protection", crate::services::web_guard::SNIPPET_CONTENT)),
            ("modsecurity".into(), crate::services::modsecurity::SITE_SNIPPET.to_owned()),
            (format!("privacy-{}", FOLDER.simple()), m(&format!("privacy-{}", FOLDER.simple()), &privacy)),
            ("privacy-members".into(), m("privacy-members", &privacy)),
        ]
    }

    /// A panel snippet 1.28.x wrote 0600 root:root is read
    /// through the root helper: with the panel's text it is not listed,
    /// with another line it is "could not be verified", never "unreadable".
    #[test]
    fn a_panel_snippet_the_panel_user_cannot_read_is_read_as_root() {
        use std::os::unix::fs::PermissionsExt;
        if std::fs::read("/proc/1/environ").is_ok() {
            return; // root reads a 0000 file: nothing to show
        }
        let texts = panel_texts();
        let (stem, text) = texts.iter().find(|(s, _)| s == "bot-protection").unwrap().clone();
        let rec = Recorded { expected: expected_snippets(&paths(), &typical()), ..recorded() };
        let w = world();
        let f = w.dirs.snippets.join(format!("shop.test/{stem}.conf"));
        put(&f, &text);
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Without a root read the file is unreadable (listed).
        assert!(matches!(scan(&w.dirs, &domains(), &rec).unwrap()[..], [Finding { kind: Kind::Unreadable(_), .. }]));
        fn as_root_right(_: &str) -> Result<String, String> {
            Ok(crate::services::nginx_includes::managed_text("bot-protection", "shop.test", crate::services::web_guard::SNIPPET_CONTENT))
        }
        fn as_root_extra(_: &str) -> Result<String, String> {
            Ok(format!("{}deny 10.0.0.1;\n", as_root_right("x").unwrap()))
        }
        TEST_ROOT_READ.with(|r| *r.borrow_mut() = Some(as_root_right));
        assert!(scan(&w.dirs, &domains(), &rec).unwrap().is_empty(), "the panel's text, mode 0600: not listed");
        TEST_ROOT_READ.with(|r| *r.borrow_mut() = Some(as_root_extra));
        let found = scan(&w.dirs, &domains(), &rec).unwrap();
        assert!(matches!(&found[..], [Finding { kind: Kind::Unverified, .. }]), "{found:?}");
        TEST_ROOT_READ.with(|r| *r.borrow_mut() = None);
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    /// A panel snippet of a name without a setting (`wp-xmlrpc.conf`) gets
    /// the mode repair too. Every snippet
    /// name the panel writes ([`SITE_SNIPPETS`], [`SITE_SNIPPET_PREFIXES`];
    /// `every_snippet_writer_is_known` keeps them complete) must say how
    /// rewrite-snippets handles it: its panel text gets the mode repair, and
    /// other text is rewritten from the settings where a setting holds it.
    #[test]
    fn every_panel_snippet_name_is_handled_by_rewrite_snippets() {
        use crate::services::{deploy_upload, nginx_includes::managed_text, wp_toolkit};
        let mut st = typical();
        st.wordpress = vec![(SHOP, "/".into()), (SHOP, "/blog".into())];
        let rec = Recorded { expected: expected_snippets(&paths(), &st), ..recorded() };
        let mut texts: Vec<(String, String)> = panel_texts();
        texts.push(("spa".into(), managed_text(deploy_upload::SPA_SECTION, "shop.test", deploy_upload::SPA_CONF)));
        let guard = amira_guard::exposure::nginx_guard_snippet(&["/.env".to_owned()]).unwrap();
        texts.push(("guard-exposed".into(), managed_text("guard-exposed", "shop.test", &guard)));
        texts.push(("htaccess".into(), managed_text("htaccess", "shop.test", "location /old/ { return 301 /new/; }\n")));
        texts.push(("wp-xmlrpc".into(), wp_toolkit::xmlrpc_snippet("/")));
        texts.push(("wp-xmlrpc-blog".into(), wp_toolkit::xmlrpc_snippet("/blog")));
        // No setting holds their text (the file is the setting): a file with
        // other text is listed by `scan_not_carried`, never rewritten.
        let file_is_the_setting = ["spa", "guard-exposed", "htaccess"];
        let mut handled = HashSet::new();
        for (stem, text) in &texts {
            assert_eq!(mode_repair_text("shop.test", stem, text, &rec).as_deref(), Some(text.as_str()), "{stem}: its panel text gets the mode repair");
            // (htaccess.conf holds the site's converted .htaccess: the
            // panel's header is the only proof there is.)
            if stem != "htaccess" {
                assert_eq!(mode_repair_text("shop.test", stem, &format!("{text}deny 10.0.0.1;\n"), &rec), None, "{stem}: other text is not the panel's");
            }
            let rewritable = rec.expected.contains_key(&("shop.test".to_owned(), stem.clone()));
            assert!(rewritable != file_is_the_setting.contains(&stem.as_str()), "{stem}: rewritable from the settings: {rewritable}");
            handled.insert(SITE_SNIPPET_PREFIXES.iter().find(|p| stem.starts_with(*p)).map_or(stem.as_str(), |p| *p).to_owned());
        }
        // bot-rules-extra: no setting makes it now (always listed, left alone).
        assert_eq!(mode_repair_text("shop.test", "bot-rules-extra", "deny all;\n", &rec), None);
        handled.insert("bot-rules-extra".to_owned());
        for name in SITE_SNIPPETS.iter().chain(SITE_SNIPPET_PREFIXES) {
            assert!(handled.contains(*name), "{name}: a snippet name the panel writes that rewrite-snippets does not handle");
        }
        // A wp-xmlrpc file with other text, of a WordPress the panel knows,
        // is "could not be verified" (rewrite-snippets puts the block back).
        let w = world();
        let f = w.dirs.snippets.join("shop.test/wp-xmlrpc.conf");
        put(&f, "location = /xmlrpc.php { allow 10.0.0.1; deny all; }\n");
        let found = scan(&w.dirs, &["shop.test".to_owned()], &rec).unwrap();
        assert!(matches!(&found[..], [Finding { kind: Kind::Unverified, .. }]), "{found:?}");
        let found = scan(&w.dirs, &["shop.test".to_owned()], &recorded()).unwrap();
        assert!(matches!(&found[..], [Finding { kind: Kind::HandMade, .. }]), "no WordPress known: written by hand: {found:?}");
    }

    /// Whatever the pre-check can read, the
    /// conversion can: both run `scan` / `scan_not_carried` /
    /// `nginx_spa_any` (and rewrite-snippets its own plan read) through ONE
    /// root read, `nginx::sudo_read_nginx_tree`, which does not look at the
    /// web server; `sudo_read_config` keeps refusing /etc/nginx on MiraServe
    /// for every other caller.
    #[tokio::test]
    async fn the_switch_check_reads_as_root_the_same_way_on_both_web_servers() {
        let code = |src: &'static str| src.split("\n#[cfg(test)]\nmod tests").next().unwrap();
        for (name, src) in [("foreign.rs", code(include_str!("foreign.rs"))), ("snippet_rewrite.rs", code(include_str!("snippet_rewrite.rs")))] {
            assert!(!src.contains("sudo_read_config("), "{name} reads through the variant-guarded read");
            assert!(src.contains("nginx::sudo_read_nginx_tree("), "{name} has no root read");
        }
        assert_eq!(code(include_str!("foreign.rs")).matches("nginx::sudo_read_nginx_tree(").count(), 2, "panel_content and nginx_spa_any");
        let nginx = include_str!("../nginx.rs");
        let body = &nginx[nginx.find("pub async fn sudo_read_nginx_tree").unwrap()..];
        let body = &body[..body.find("\n}\n").unwrap()];
        assert!(!body.contains("is_miraserve"), "the tree read does not depend on the web server");
        let guarded = &nginx[nginx.find("pub async fn sudo_read_config").unwrap()..];
        assert!(guarded[..guarded.find("\n}\n").unwrap()].contains("is_miraserve() && path.starts_with(\"/etc/nginx/\")"), "other callers stay refused on MiraServe");
        // What it runs: the root helper's existing `cat` of /etc/nginx.
        let _g = crate::sudo::RECORD_LOCK.lock().await;
        let file = "/etc/nginx/amira.d/a-wp.qa.test/wp-xmlrpc.conf";
        let (r, calls) = crate::sudo::record_sudo(crate::services::nginx::sudo_read_nginx_tree(file)).await;
        assert!(r.is_ok(), "{r:?}");
        assert!(calls.iter().any(|c| c.ends_with(&["cat".to_owned(), "--".to_owned(), file.to_owned()])), "{calls:?}");
        crate::sudo::assert_helper_accepts_all(&calls);
        for bad in ["/etc/nginx/amira.d/../../shadow", "/etc/nginx/./x", "/etc/passwd", "/etc/nginx/", "/etc/nginxx/a"] {
            let (r, calls) = crate::sudo::record_sudo(crate::services::nginx::sudo_read_nginx_tree(bad)).await;
            assert!(r.is_err() && calls.is_empty(), "{bad}: {calls:?}");
        }
    }

    /// Every file the panel writes in a site's amira.d folder —
    /// every snippet kind with its panel text, the PHP include and the WAF
    /// files — and the WAF switch's own recorded calls pass the helper's
    /// acceptance check. (MiraServe writes no files there: its sites are
    /// records of its own.)
    #[tokio::test]
    async fn every_file_the_panel_writes_for_a_site_passes_the_root_helper() {
        use crate::services::{deploy_upload, nginx_includes::managed_text, wp_toolkit};
        use crate::sudo::helper_accepts;
        let mut texts: Vec<(String, String)> = panel_texts();
        texts.push(("spa".into(), managed_text(deploy_upload::SPA_SECTION, "shop.test", deploy_upload::SPA_CONF)));
        let guard = amira_guard::exposure::nginx_guard_snippet(&["/.env".to_owned()]).unwrap();
        texts.push(("guard-exposed".into(), managed_text("guard-exposed", "shop.test", &guard)));
        texts.push(("htaccess".into(), managed_text("htaccess", "shop.test", "location /old/ { return 301 /new/; }\n")));
        texts.push(("wp-xmlrpc".into(), wp_toolkit::xmlrpc_snippet("/")));
        texts.push(("wp-xmlrpc-blog".into(), wp_toolkit::xmlrpc_snippet("/blog")));
        let mut covered = HashSet::new();
        for (stem, text) in &texts {
            // privacy-*: its password file names the site's id, which the
            // helper's test context does not have; checked with that id by
            // nginx_includes::include_snippets_pass_the_root_helper.
            if !stem.starts_with("privacy-") {
                helper_accepts(&format!("/etc/nginx/amira.d/shop.test/{stem}.conf"), text).unwrap_or_else(|e| panic!("{stem}.conf: {e}"));
            }
            covered.insert(SITE_SNIPPET_PREFIXES.iter().find(|p| stem.starts_with(*p)).map_or(stem.as_str(), |p| *p).to_owned());
        }
        for name in SITE_SNIPPETS.iter().chain(SITE_SNIPPET_PREFIXES) {
            assert!(covered.contains(*name) || *name == "bot-rules-extra", "{name}: a snippet kind with no text checked here");
        }
        let guard_file = format!("/etc/nginx/amira.d/shop.test/{}", crate::services::modsecurity::HOST_GUARD_FILE);
        helper_accepts(&guard_file, crate::services::modsecurity::HOST_GUARD_SNIPPET).unwrap();
        helper_accepts("/etc/nginx/amira.d/shop.test/php-fastcgi.inc", &crate::services::nginx::php_fastcgi_body("usr_admin", "8.3", "")).unwrap();
        // The WAF switch as it runs (on, then off), through the real writer.
        let _g = crate::sudo::RECORD_LOCK.lock().await;
        let p = crate::config::PathsConfig::default();
        for on in [true, false] {
            let (r, calls) = crate::sudo::record_sudo(crate::services::nginx::configure_modsecurity(&p, "shop.test", on)).await;
            r.unwrap();
            assert!(calls.iter().any(|c| c.iter().any(|a| a.ends_with(crate::services::modsecurity::HOST_GUARD_FILE))), "{calls:?}");
            crate::sudo::assert_helper_accepts_all(&calls);
        }
    }

    /// Each verified panel snippet with
    /// other text than the settings give is listed; so is one whose
    /// setting is off, and bot-rules-extra (no settings make it now).
    #[test]
    fn panel_snippets_must_be_what_the_settings_render() {
        let texts = panel_texts();
        assert!(texts.iter().any(|(s, t)| s == "redirects" && t.contains("location = \"/old\" { return 301 \"https://shop.test/new\"; }")), "{texts:?}");
        assert!(texts.iter().any(|(s, t)| s == "hotlink" && t.contains("valid_referers none server_names cdn.example.com;")), "{texts:?}");
        assert!(texts.iter().any(|(s, t)| s == "cache" && t.contains("fastcgi_cache amira_shop_dtest;")));
        let rec = Recorded { expected: expected_snippets(&paths(), &typical()), ..recorded() };
        for (stem, text) in &texts {
            let w = world();
            let f = w.dirs.snippets.join(format!("shop.test/{stem}.conf"));
            put(&f, &format!("{}\n\n", text.trim_end()));
            assert!(scan(&w.dirs, &domains(), &rec).unwrap().is_empty(), "{stem}: the panel's text (trailing blank lines aside)");
            put(&f, &format!("{text}location /private/ {{ deny all; }}\n"));
            let found = scan(&w.dirs, &domains(), &rec).unwrap();
            assert!(found.len() == 1 && found[0].kind == Kind::Unverified && found[0].line().contains("could not be verified"), "{stem}: {found:?}");
        }
        // A setting that is off: its file is not the panel's any more.
        let mut off = typical();
        off.waf = false;
        off.cf_lock.clear();
        off.hotlinks.clear();
        let rec = Recorded { expected: expected_snippets(&paths(), &off), ..recorded() };
        let w = world();
        for (stem, text) in &texts {
            put(&w.dirs.snippets.join(format!("shop.test/{stem}.conf")), text);
        }
        put(&w.dirs.snippets.join("shop.test/bot-rules-extra.conf"), "# Managed by Amira Solo — bot-rules-extra configuration for shop.test\n# Do not edit manually\ndeny 1.2.3.4;\n");
        let names: Vec<String> = scan(&w.dirs, &domains(), &rec).unwrap().iter().map(|f| f.path.rsplit('/').next().unwrap().to_owned()).collect();
        assert_eq!(names, ["bot-rules-extra.conf", "cf-only.conf", "hotlink.conf", "modsecurity.conf"]);
    }

    /// conf.d names are exact; an
    /// `upstream-*` or `amira-*` file of no recorded resource is listed.
    #[test]
    fn conf_d_prefixes_alone_are_not_the_panels() {
        let w = world();
        for f in ["upstream-legacy.conf", "amira-extra.conf", "amira-cache-gone_dtest.conf", "upstream-amira_lb_ffffffffffffffffffffffffffffffff.conf"] {
            put(&w.dirs.conf_d.join(f), "upstream legacy { server 10.0.0.5:8080; }\n");
        }
        put(&w.dirs.conf_d.join("upstream-amira_lb_0a1b2c3d4e5f60718293a4b5c6d7e8f9.conf"), "upstream x { server 127.0.0.1:1; }\n");
        let found = scan(&w.dirs, &domains(), &recorded()).unwrap();
        let names: Vec<&str> = found.iter().map(|f| f.path.rsplit('/').next().unwrap()).collect();
        assert_eq!(names, ["amira-cache-gone_dtest.conf", "amira-extra.conf", "upstream-amira_lb_ffffffffffffffffffffffffffffffff.conf", "upstream-legacy.conf"], "{found:?}");
        assert!(found.iter().all(|f| f.site == "every site" && f.kind == Kind::HandMade));
        let names = conf_d_names(&["a-b.test".to_owned()], &[(LB, "a-b.test".to_owned(), "web")].map(|(i, d, n)| (i, d, n.to_owned())));
        assert!(names.contains("amira-cache-amira_a_hb_dtest.conf") && names.contains("upstream-a-b_test_web.conf"), "{names:?}");
    }

    /// A panel name is not enough.
    #[test]
    fn reserved_snippet_names_must_hold_the_panels_text() {
        let w = world();
        let managed = |stem: &str, body: &str| format!("# Managed by Amira Solo — {stem} configuration for shop.test\n# Do not edit manually\n{body}");
        put(&w.dirs.snippets.join("shop.test/privacy-admin.conf"), &managed("privacy-admin", "location ^~ /admin/ { return 403; }\n"));
        put(&w.dirs.snippets.join("shop.test/wp-xmlrpc-custom.conf"), "location / { deny all; }\n");
        put(&w.dirs.snippets.join("shop.test/wp-xmlrpc-blog.conf"), &crate::services::wp_toolkit::xmlrpc_snippet("/shop"));
        put(&w.dirs.snippets.join("shop.test/redirects.conf"), &managed("redirects", "location /secret { return 403; }\n"));
        let found = scan(&w.dirs, &domains(), &recorded()).unwrap();
        let got: Vec<(&str, &Kind)> = found.iter().map(|f| (f.path.rsplit('/').next().unwrap(), &f.kind)).collect();
        assert_eq!(
            got,
            [("privacy-admin.conf", &Kind::Unverified), ("redirects.conf", &Kind::Unverified), ("wp-xmlrpc-blog.conf", &Kind::HandMade), ("wp-xmlrpc-custom.conf", &Kind::HandMade)],
            "{found:?}"
        );
    }

    #[test]
    fn xmlrpc_blocks_are_the_panels_exact_text() {
        let s = crate::services::wp_toolkit::xmlrpc_snippet;
        assert_eq!(xmlrpc_block("wp-xmlrpc", &s("/")).as_deref(), Some("/xmlrpc.php"));
        assert_eq!(xmlrpc_block("wp-xmlrpc-blog-en", &s("/blog/en")).as_deref(), Some("/blog/en/xmlrpc.php"));
        assert_eq!(xmlrpc_block("wp-xmlrpc", &s("/blog")), None, "another folder than the name says");
        assert_eq!(xmlrpc_block("wp-xmlrpc", &format!("{}return 403;\n", s("/"))), None);
    }

    /// An xmlrpc.php block is carried
    /// only where MiraServe's preset covers it (a known WordPress at the
    /// root of a site served from files); otherwise it is listed.
    #[test]
    fn xmlrpc_blocks_miraserve_does_not_cover_are_listed() {
        let w = world();
        let s = crate::services::wp_toolkit::xmlrpc_snippet;
        put(&w.dirs.snippets.join("shop.test/wp-xmlrpc.conf"), &s("/"));
        put(&w.dirs.snippets.join("shop.test/wp-xmlrpc-blog.conf"), &s("/blog"));
        put(&w.dirs.snippets.join("amirapanel.com/wp-xmlrpc.conf"), &s("/"));
        let wp: HashSet<String> = ["shop.test".to_owned()].into();
        let found = scan_not_carried(&w.dirs.snippets, &domains(), &files(&["shop.test", "amirapanel.com"]), &wp);
        let got: Vec<(&str, &str)> = found.iter().map(|f| (f.site.as_str(), f.path.rsplit('/').next().unwrap())).collect();
        assert_eq!(got, [("amirapanel.com", "wp-xmlrpc.conf"), ("shop.test", "wp-xmlrpc-blog.conf")], "{found:?}");
        assert!(found[0].line().contains("/xmlrpc.php would answer") && found[1].line().contains("/blog/xmlrpc.php"), "{}", found[1].line());
    }

    /// The two temporary ACME blocks exactly as routes/setup.rs and
    /// routes/settings.rs write them.
    const ACME_SETUP: &str = "# Temporary ACME challenge server block for setup\nserver {\n    listen 80;\n    listen [::]:80;\n    server_name panel.example.com webmail.example.com;\n\n    location /.well-known/acme-challenge/ {\n        alias /opt/amira-solo/acme-challenges/;\n    }\n\n    location / {\n        return 444;\n    }\n}\n";
    const ACME_PANEL: &str = "server {\n    listen 80;\n    listen [::]:80;\n    server_name panel.example.com webmail.example.com;\n    location /.well-known/acme-challenge/ { alias /opt/amira-solo/acme-challenges/; }\n    location / { return 444; }\n}\n";

    /// sites-enabled names are exact.
    #[test]
    fn sites_enabled_prefixes_alone_are_not_the_panels() {
        let w = world();
        put(&w.dirs.sites_enabled.join("amira-solo-legacy.conf"), "server { listen 80; server_name legacy.example; }\n");
        put(&w.dirs.sites_enabled.join("amira-acme-old.conf"), ACME_SETUP);
        put(&w.dirs.sites_enabled.join("amira-acme-setup.conf"), &ACME_SETUP.replace("return 444;", "proxy_pass http://10.0.0.5;"));
        put(&w.dirs.sites_enabled.join("amira-acme-panel-ssl.conf"), ACME_PANEL);
        let found = scan(&w.dirs, &domains(), &recorded()).unwrap();
        let names: Vec<&str> = found.iter().map(|f| f.path.rsplit('/').next().unwrap()).collect();
        assert_eq!(names, ["amira-acme-old.conf", "amira-acme-setup.conf", "amira-solo-legacy.conf"], "{found:?}");
        assert!(acme_temp_site("amira-acme-setup.conf", ACME_SETUP) && acme_temp_site("amira-acme-panel-ssl.conf", ACME_PANEL));
    }

    #[test]
    fn the_stock_default_conf_is_not_listed_but_another_server_in_it_is() {
        let w = world();
        put(&w.dirs.conf_d.join("default.conf"), "server {\n    listen       80;\n    server_name  localhost;\n    location / {\n        root   /usr/share/nginx/html;\n    }\n}\n");
        assert!(scan(&w.dirs, &domains(), &recorded()).unwrap().is_empty());
        put(&w.dirs.conf_d.join("default.conf"), "server {\n    listen 80;\n    server_name get.example;\n}\n");
        let found = scan(&w.dirs, &domains(), &recorded()).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].site.as_str(), &found[0].kind), ("every site", &Kind::HandMade));
        put(&w.dirs.conf_d.join("gzip.conf"), "gzip on;\n");
        assert_eq!(scan(&w.dirs, &domains(), &recorded()).unwrap().len(), 2);
    }

    #[test]
    fn empty_and_comment_only_files_are_not_listed() {
        let w = world();
        put(&w.dirs.snippets.join("shop.test/empty.conf"), "");
        put(&w.dirs.snippets.join("shop.test/notes.conf"), "# location /x { return 404; }\n\n   # nothing else\n");
        put(&w.dirs.sites_enabled.join("old.example.conf"), "# disabled\n");
        put(&w.dirs.conf_d.join("off.conf"), "\n");
        assert!(scan(&w.dirs, &domains(), &recorded()).unwrap().is_empty());
    }

    #[test]
    fn a_hand_made_vhost_for_a_name_the_panel_does_not_have_is_listed() {
        let w = world();
        let target = w.dirs.sites_enabled.parent().unwrap().join("sites-available/get.amirapanel.com.conf");
        put(&target, "server { server_name get.amirapanel.com; root /srv/get; }\n");
        std::os::unix::fs::symlink(&target, w.dirs.sites_enabled.join("get.amirapanel.com.conf")).unwrap();
        put(&w.dirs.sites_enabled.join("shop.test.conf.bak"), "server { server_name shop.test; }\n");
        let found = scan(&w.dirs, &domains(), &recorded()).unwrap();
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!((found[0].site.as_str(), &found[0].kind), ("get.amirapanel.com", &Kind::HandMadeSite));
        assert!(found[0].line().contains("the panel has no domain get.amirapanel.com") && found[0].line().contains("MiraServe will not serve this site"));
        assert_eq!(found[1].site, "shop.test.conf.bak");
    }

    #[test]
    fn a_custom_snippet_has_its_own_wording() {
        let w = world();
        put(&w.dirs.snippets.join("shop.test/custom.conf"), "# Managed by Amira Solo — custom configuration for shop.test\n# Do not edit manually\nclient_max_body_size 64m;\n");
        // The header only: nothing loads.
        put(&w.dirs.snippets.join("shop.test/limits.conf"), "# Managed by Amira Solo — limits configuration for shop.test\n# Do not edit manually\n");
        let found = scan(&w.dirs, &domains(), &recorded()).unwrap();
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].kind, Kind::CustomSnippet);
        assert!(found[0].line().starts_with("shop.test: custom web server snippet ") && found[0].line().contains("MiraServe has no custom snippets"));
    }

    #[test]
    fn a_dangling_link_is_listed_as_unreadable() {
        let w = world();
        std::os::unix::fs::symlink("/nonexistent/x.conf", w.dirs.sites_enabled.join("x.example.conf")).unwrap();
        let found = scan(&w.dirs, &domains(), &recorded()).unwrap();
        assert!(matches!(found[0].kind, Kind::Unreadable(_)), "{found:?}");
        assert!(found[0].line().contains("could not be read"));
    }

    #[test]
    fn a_folder_that_cannot_be_listed_is_an_error() {
        // (Root reads every folder: the check needs an ordinary user.)
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let w = world();
        put(&w.dirs.snippets.join("shop.test/downloads.conf"), RULE);
        let dir = w.dirs.snippets.join("shop.test");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        let r = scan(&w.dirs, &domains(), &recorded());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(r.as_ref().is_err_and(|e| e.contains("shop.test")), "{r:?}");
        std::fs::set_permissions(&w.dirs.sites_enabled, std::fs::Permissions::from_mode(0o000)).unwrap();
        let r = scan(&w.dirs, &domains(), &recorded());
        std::fs::set_permissions(&w.dirs.sites_enabled, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(r.is_err(), "{r:?}");
        // A folder that does not exist has no files.
        std::fs::remove_dir_all(&w.dirs.conf_d).unwrap();
        assert!(scan(&w.dirs, &domains(), &recorded()).is_ok());
    }

    fn managed(stem: &str, domain: &str, body: &str) -> String {
        format!("# Managed by Amira Solo — {stem} configuration for {domain}\n# Do not edit manually\n{body}")
    }

    fn files(sites: &[&str]) -> HashSet<String> {
        sites.iter().map(|s| (*s).to_owned()).collect()
    }

    /// The panel's spa.conf is carried (not listed); one changed by hand is.
    #[test]
    fn the_spa_fallback_is_carried_unless_it_was_changed_by_hand() {
        let w = world();
        let spa = crate::services::deploy_upload::SPA_CONF;
        put(&w.dirs.snippets.join("shop.test/spa.conf"), &managed("spa", "shop.test", spa));
        assert_eq!(nginx_spa(&w.dirs.snippets, "shop.test"), Ok(true));
        assert_eq!(nginx_spa(&w.dirs.snippets, "amirapanel.com"), Ok(false), "no file: off");
        assert!(scan_not_carried(&w.dirs.snippets, &domains(), &files(&["shop.test"]), &HashSet::new()).is_empty());
        put(&w.dirs.snippets.join("amirapanel.com/spa.conf"), &managed("spa", "amirapanel.com", &spa.replace("index.html", "app.html")));
        assert!(nginx_spa(&w.dirs.snippets, "amirapanel.com").is_err_and(|e| e.contains("changed by hand")));
        let found = scan_not_carried(&w.dirs.snippets, &domains(), &files(&["shop.test"]), &HashSet::new());
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!((found[0].site.as_str(), &found[0].kind), ("amirapanel.com", &Kind::HandMade));
        put(&w.dirs.snippets.join("amirapanel.com/spa.conf"), "# off\n");
        assert_eq!(nginx_spa(&w.dirs.snippets, "amirapanel.com"), Ok(false));
    }

    /// MiraServe refuses hidden paths of a site served from files: those
    /// guard blocks are carried; every other one is listed, and so is every
    /// block of a proxied site and a file changed by hand.
    #[test]
    fn guard_blocks_miraserve_cannot_make_are_listed() {
        let w = world();
        let paths = ["/.env".to_owned(), "/backup.sql".to_owned(), "/app/.git/".to_owned(), "/.well-known/key.pem".to_owned()];
        let body = amira_guard::exposure::nginx_guard_snippet(&paths).unwrap();
        put(&w.dirs.snippets.join("shop.test/guard-exposed.conf"), &managed("guard-exposed", "shop.test", &body));
        put(&w.dirs.snippets.join("app.example-wa.com/guard-exposed.conf"), &managed("guard-exposed", "app.example-wa.com", &body));
        let found = scan_not_carried(&w.dirs.snippets, &domains(), &files(&["shop.test"]), &HashSet::new());
        let got: Vec<(&str, &Kind)> = found.iter().map(|f| (f.site.as_str(), &f.kind)).collect();
        assert_eq!(
            got,
            [
                ("app.example-wa.com", &Kind::GuardDeny("/.env".into())),
                ("app.example-wa.com", &Kind::GuardDeny("/backup.sql".into())),
                ("app.example-wa.com", &Kind::GuardDeny("/app/.git/".into())),
                ("app.example-wa.com", &Kind::GuardDeny("/.well-known/key.pem".into())),
                ("shop.test", &Kind::GuardDeny("/backup.sql".into())),
                ("shop.test", &Kind::GuardDeny("/.well-known/key.pem".into())),
            ]
        );
        let line = found[4].line();
        assert!(line.starts_with("shop.test: the AI Security Guard blocks /backup.sql") && line.contains("it would be public"), "{line}");
        // One more rule by hand: the whole file is listed, as written by hand.
        put(&w.dirs.snippets.join("shop.test/guard-exposed.conf"), &managed("guard-exposed", "shop.test", &format!("{body}location = \"/x\" {{ return 403; }}\n")));
        let found = scan_not_carried(&w.dirs.snippets, &["shop.test".to_owned()], &files(&["shop.test"]), &HashSet::new());
        assert_eq!(found.iter().map(|f| &f.kind).collect::<Vec<_>>(), [&Kind::HandMade]);
    }

    /// htaccess.conf is always listed (its .htaccess text is not stored);
    /// header-only files and missing ones are not; an unreadable one is.
    #[test]
    fn rules_converted_from_htaccess_for_nginx_are_listed() {
        let w = world();
        put(&w.dirs.snippets.join("shop.test/htaccess.conf"), &managed("htaccess", "shop.test", "location ^~ \"/system/\" {\n    return 403;\n}\n"));
        put(&w.dirs.snippets.join("amirapanel.com/htaccess.conf"), &managed("htaccess", "amirapanel.com", ""));
        let found = scan_not_carried(&w.dirs.snippets, &domains(), &files(&["shop.test"]), &HashSet::new());
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!((found[0].site.as_str(), &found[0].kind), ("shop.test", &Kind::HtaccessRules));
        assert!(found[0].line().contains("run Convert .htaccess again after the switch"), "{}", found[0].line());
        std::fs::create_dir_all(w.dirs.snippets.join("app.example-wa.com")).unwrap();
        std::os::unix::fs::symlink("/nonexistent/x.conf", w.dirs.snippets.join("app.example-wa.com/htaccess.conf")).unwrap();
        let found = scan_not_carried(&w.dirs.snippets, &domains(), &files(&["shop.test"]), &HashSet::new());
        assert!(found.iter().any(|f| f.site == "app.example-wa.com" && matches!(f.kind, Kind::Unreadable(_))), "{found:?}");
    }

    #[test]
    fn miraserve_hides_what_its_hidden_path_rule_refuses() {
        for p in ["/.env", "/a/.env", "/.git/", "/x/.git", "/.htpasswd"] {
            assert!(miraserve_hides(p), "{p}");
        }
        for p in ["/backup.sql", "/wp-config.php.bak", "/.well-known/x", "/a.env"] {
            assert!(!miraserve_hides(p), "{p}");
        }
    }

    /// Every writer's own constant is in the table.
    #[test]
    fn the_table_names_every_writers_constant() {
        let mut consts = vec![
            crate::services::deploy_upload::SPA_SECTION,
            crate::services::front_controller::SECTION,
            crate::services::cloudflare_protection::SNIPPET_SECTION,
            crate::services::web_guard::SNIPPET_SECTION,
            crate::services::web_guard::LEGACY_SECTION,
        ];
        for c in consts {
            assert!(panel_site_snippet(c), "{c}.conf is written by the panel: add it to SITE_SNIPPETS");
        }
    }

    fn sources(dir: &Path, ext: &str, out: &mut Vec<(String, String)>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                sources(&p, ext, out);
            } else if p.extension().is_some_and(|x| x == ext) {
                out.push((p.display().to_string(), std::fs::read_to_string(&p).unwrap()));
            }
        }
    }

    /// The text of a call's arguments: from just after `(` to its `)`.
    fn call_args(s: &str) -> Vec<String> {
        let (mut depth, mut args, mut cur, mut in_str) = (0i32, Vec::new(), String::new(), false);
        let mut prev = ' ';
        for ch in s.chars() {
            if in_str {
                in_str = !(ch == '"' && prev != '\\');
                cur.push(ch);
            } else {
                match ch {
                    '"' => {
                        in_str = true;
                        cur.push(ch);
                    }
                    '(' | '[' | '{' => {
                        depth += 1;
                        cur.push(ch);
                    }
                    ')' | ']' | '}' if depth == 0 => {
                        args.push(cur.trim().to_owned());
                        return args;
                    }
                    ')' | ']' | '}' => {
                        depth -= 1;
                        cur.push(ch);
                    }
                    ',' if depth == 0 => args.push(std::mem::take(&mut cur).trim().to_owned()),
                    _ => cur.push(ch),
                }
            }
            prev = ch;
        }
        args
    }

    /// A writer of `amira.d/<domain>/` snippets that this module does not
    /// know fails here: every call of `write_include` /
    /// `write_include_unchecked` (its section argument) and every file
    /// name formatted next to `snippets_dir`. When this fails: add the new
    /// name to [`SITE_SNIPPETS`] or [`SITE_SNIPPET_PREFIXES`] (or, when its
    /// content is free Nginx text the conversion does not carry, leave it
    /// out: then it is listed), and the writer to the list below.
    #[test]
    fn every_snippet_writer_is_known() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        sources(&src, "rs", &mut files);
        let mut calls = std::collections::BTreeSet::new();
        let mut names = std::collections::BTreeSet::new();
        let file_rx = regex_lite::Regex::new(r#""\{[^}"]*\}/(?:\{[^}"]*\}/)?([^"/]+)""#).unwrap();
        for (path, text) in &files {
            if path.ends_with("webserver/foreign.rs") {
                continue;
            }
            let short = path.rsplit_once("/src/").map_or(path.as_str(), |(_, s)| s).to_owned();
            for f in ["write_include(", "write_include_unchecked("] {
                for (at, _) in text.match_indices(f) {
                    let before = &text[..at];
                    if before.ends_with("fn ") || before.ends_with('_') || before.ends_with("[`") || before.ends_with('`') {
                        continue;
                    }
                    let args = call_args(&text[at + f.len()..]);
                    if let Some(section) = args.get(2) {
                        calls.insert(format!("{short}: {section}"));
                    }
                }
            }
            for line in text.lines().filter(|l| l.contains("snippets_dir") && !l.trim_start().starts_with("//")) {
                for c in file_rx.captures_iter(line) {
                    let n = &c[1];
                    if !(n.starts_with('{') && n.ends_with('}') && !n[1..].contains('{')) {
                        names.insert(n.to_owned());
                    }
                }
            }
        }
        let want_calls: std::collections::BTreeSet<String> = [
            "mcp/tools/infra.rs: section",
            "services/cache.rs: \"cache\"",
            "services/cloudflare_protection.rs: SNIPPET_SECTION",
            "services/deploy_upload.rs: SPA_SECTION",
            "services/front_controller.rs: SECTION",
            "services/guard/executors.rs: GUARD_SNIPPET_SECTION",
            "services/htaccess.rs: SECTION",
            "services/nginx_includes.rs: \"error-pages\"",
            "services/nginx_includes.rs: \"hotlink\"",
            "services/nginx_includes.rs: \"redirects\"",
            "services/nginx_includes.rs: section",
            "services/web_guard.rs: SNIPPET_SECTION",
            // The switch to Nginx writes the guard's file from its executed
            // actions, the same text guard::executors writes.
            "services/webserver/switch.rs: GUARD_SECTION",
            "services/webserver/switch.rs: SPA_SECTION",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        // Writers in Solo Full files are expected only where those files exist (not in the Community tree).
        let want_calls: std::collections::BTreeSet<String> =
            want_calls.into_iter().filter(|c| src.join(c.split(": ").next().unwrap()).exists()).collect();
        assert_eq!(calls, want_calls, "the writers of amira.d/<domain>/ snippets changed: see this test's comment");
        let want_names: std::collections::BTreeSet<String> = [
            "modsecurity.conf",
            "php-fastcgi.inc",
            "wp-xmlrpc{suffix}.conf",
            "{GUARD_SNIPPET_SECTION}.conf",
            "{SECTION}.conf",
            "{SNIPPET_SECTION}.conf",
            "{SPA_SECTION}.conf",
            "{section}.conf",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let want_names: std::collections::BTreeSet<String> = want_names
            .into_iter()
            .filter(|n| n != "{GUARD_SNIPPET_SECTION}.conf" || src.join("services/guard").exists())
            .collect();
        assert_eq!(names, want_names, "a file name in amira.d/<domain>/ changed: see this test's comment");
        for literal in ["cache", "error-pages", "hotlink", "redirects", "modsecurity"] {
            assert!(panel_site_snippet(literal), "{literal}");
        }
    }

    /// Every file name the panel and the installer write in sites-enabled /
    /// sites-available and conf.d is one this module calls the panel's.
    #[test]
    fn every_server_block_and_conf_d_name_is_known() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut files = Vec::new();
        sources(&manifest.join("src"), "rs", &mut files);
        sources(&manifest.join("../../installer/solo"), "sh", &mut files);
        let rx = regex_lite::Regex::new(r"/etc/nginx/(sites-enabled|sites-available|conf\.d)/([A-Za-z0-9._-]+)").unwrap();
        // Names only tests use, and a domain's own file (`<domain>.conf`).
        let fixtures = ["a.conf", "x", "x.conf", "example.conf"];
        let domain_shaped = |n: &str| n.strip_suffix(".conf").and_then(|s| s.strip_suffix(".presuspend").or(Some(s))).is_some_and(|s| s.contains('.'));
        let none = HashSet::new();
        let mut seen = std::collections::BTreeSet::new();
        for (path, text) in &files {
            if path.ends_with("webserver/foreign.rs") {
                continue;
            }
            for c in rx.captures_iter(text) {
                let (dir, name) = (&c[1], c[2].to_owned());
                // A name the shell or format! completes (`${d}.conf`, `{name}`) ends at its `$` / `{`;
                // a dot file (mktemp's temporary name) never loads.
                let full_end = c.get(2).unwrap().end();
                if text[full_end..].starts_with(['$', '{', '*']) || name.starts_with('.') || name.ends_with('-') || name.ends_with('.') || fixtures.contains(&name.as_str()) {
                    continue;
                }
                let name = name.strip_suffix(".presuspend").or_else(|| name.strip_suffix(".quarantined")).unwrap_or(&name).to_owned();
                let ok = match dir {
                    // (A cache zone's and a balancer's name come from their records: conf_d_names.)
                    "conf.d" => panel_conf_d_file(&name, &none) || name.starts_with("upstream-") || name.starts_with("amira-cache-"),
                    _ => domain_shaped(&name) || panel_site_file(&name, &none) || ACME_TEMP_FILES.contains(&name.as_str()),
                };
                assert!(ok, "{path}: /etc/nginx/{dir}/{name} is written by the panel or the installer but foreign.rs would list it");
                seen.insert(format!("{dir}/{name}"));
            }
        }
        // The scan saw the panel's own files (the pattern still matches).
        for must in ["sites-available/amira-solo-panel.conf", "sites-available/webmail.conf", "conf.d/amira-log-format.conf"] {
            assert!(seen.contains(must), "{must} not found in the sources: {seen:?}");
        }
    }
}
