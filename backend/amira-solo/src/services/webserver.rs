//! The web server behind the panel: Nginx (the product) or MiraServe (the
//! STAGING variant, docs/MIRASERVE.md).
//!
//! `solo.toml` chooses: `[web] server = "nginx" | "miraserve"`; a missing
//! section is Nginx. Every place that wrote, tested or reloaded Nginx goes
//! through `services::nginx` / `services::nginx_includes`; each of those
//! functions asks [`current`] first and, on the variant, hands the call to
//! [`miraserve`] instead. With Nginx chosen none of this module runs.
//!
//! How the two differ in shape:
//!
//! | | Nginx | MiraServe |
//! |-|-|-|
//! | A site | `sites-available/<domain>.conf` + include snippets | one JSON record in `<state_dir>/sites/<domain>.json` |
//! | Enabled | symlink in `sites-enabled` | `enabled` in the record |
//! | Apply | `nginx -t`, `systemctl reload nginx` | every record → ONE KDL file (crate `amira-miraserve`): checked, written atomically, `miraserve reload` |
//! | A bad site | `nginx -t` fails, caller rolls its file back | the site is refused before its record is saved; a site that goes bad later is left out of the file and reported |
//!
//! What MiraServe cannot do answers 422 with [`unsupported`]; the list is
//! [`UNSUPPORTED`] and the frontend greys those screens.

use std::sync::OnceLock;

use crate::config::{Config, WebServerKind};
use crate::error::AppError;

pub mod access_split;
pub mod foreign;
pub mod snippet_rewrite;
pub mod miraserve;
pub mod switch;

/// The web server this panel drives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebServer {
    Nginx,
    MiraServe,
}

impl WebServer {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nginx => "nginx",
            Self::MiraServe => "miraserve",
        }
    }

    /// The systemd unit of the web server.
    #[must_use]
    pub fn unit(self) -> String {
        match self {
            Self::Nginx => "nginx".to_owned(),
            Self::MiraServe => miraserve::runtime().map_or_else(|| "miraserve".to_owned(), |r| r.cfg.unit.clone()),
        }
    }
}

static CURRENT: OnceLock<WebServer> = OnceLock::new();
/// The panel database, for the few facts the web server layer records
/// itself ([`record_site_kind`]). Unset in unit tests.
static DB: OnceLock<sqlx::PgPool> = OnceLock::new();

/// Called once at start with the panel's pool.
pub fn set_db(pool: sqlx::PgPool) {
    crate::services::maintenance::init(&pool);
    let _ = DB.set(pool);
}

/// The panel database, when the process has one (not in unit tests).
pub(crate) fn panel_db() -> Option<&'static sqlx::PgPool> {
    DB.get()
}

/// Remember whether `domain` is served by proxying to a local port
/// (`Some(port)`: an app, a container, a load balancer) or from files
/// (`None`). Table `web_proxy_sites`; called by the functions that create
/// and delete sites, on both web servers. Before this the fact lived only in
/// the web server's own files, and a switch to the other web server had to
/// guess it from them. Best effort: a failure is logged, never returned.
pub async fn record_site_kind(domain: &str, proxy_port: Option<u16>) {
    let Some(db) = DB.get() else { return };
    let domain = domain.to_ascii_lowercase();
    let result = match proxy_port {
        Some(port) => sqlx::query(
            "INSERT INTO web_proxy_sites (domain, port) VALUES ($1, $2) \
             ON CONFLICT (domain) DO UPDATE SET port = EXCLUDED.port, updated_at = NOW()",
        )
        .bind(&domain)
        .bind(i32::from(port))
        .execute(db)
        .await,
        None => sqlx::query("DELETE FROM web_proxy_sites WHERE domain = $1").bind(&domain).execute(db).await,
    };
    if let Err(e) = result {
        tracing::warn!(domain, error = %e, "could not record how the site is served (table web_proxy_sites; run the migrations)");
    }
}

/// A domain is deleted: its stored rewrite rules (table `web_rewrite_rules`,
/// MiraServe variant) go with it, so a later domain of the same name does
/// not inherit them. Best effort.
pub async fn forget_rewrites(domain: &str) {
    let Some(db) = DB.get() else { return };
    let _ = sqlx::query("DELETE FROM web_rewrite_rules WHERE domain = $1").bind(domain.to_ascii_lowercase()).execute(db).await;
}

/// The rewrite rules stored for a domain (MiraServe variant), for a switch
/// between web servers. Empty when there are none.
pub async fn stored_rewrites(db: &sqlx::PgPool, domain: &str) -> Result<Vec<amira_miraserve::RewriteRule>, AppError> {
    let row: Option<serde_json::Value> = sqlx::query_scalar("SELECT rules FROM web_rewrite_rules WHERE domain = $1").bind(domain).fetch_optional(db).await?;
    match row {
        Some(v) => serde_json::from_value(v).map_err(|e| AppError::Internal(format!("stored rewrite rules of {domain} cannot be read: {e}"))),
        None => Ok(Vec::new()),
    }
}

/// What a `.htaccess` import made besides rewrite rules, kept in
/// `web_rewrite_rules.extras` for a later switch.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ImportExtras {
    #[serde(default)]
    pub headers: Vec<amira_miraserve::HeaderChange>,
    #[serde(default)]
    pub access: std::collections::BTreeMap<String, Vec<amira_miraserve::AccessRule>>,
}

impl ImportExtras {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.headers.is_empty() && self.access.is_empty()
    }
}

/// The header changes and visitor lists stored for a domain (empty when
/// there are none, or before the migration that added them).
/// A missing row is "none"; a failed read or data that does not decode is an
/// error, never "none": a switch must not drop the headers and visitor
/// lists without a word.
pub async fn stored_extras(db: &sqlx::PgPool, domain: &str) -> Result<ImportExtras, crate::error::AppError> {
    let row: Option<serde_json::Value> = sqlx::query_scalar("SELECT extras FROM web_rewrite_rules WHERE domain = $1").bind(domain).fetch_optional(db).await?;
    match row {
        None => Ok(ImportExtras::default()),
        Some(v) => serde_json::from_value(v).map_err(|e| crate::error::AppError::Internal(format!("the stored headers / visitor lists of {domain} cannot be read: {e}"))),
    }
}

/// The per-site access log the panel reads (statistics, log viewer, bot
/// watch, the guard): Nginx writes `/var/log/nginx/<domain>.access.log`; on
/// MiraServe the panel writes it into its own folder (`[web.miraserve]
/// site_log_dir`, default /var/log/miraserve-sites) — never /var/log/nginx,
/// which stays root's: root's `nginx -t` opens files there, so nothing in
/// it may be writable by the panel user.
#[must_use]
pub fn site_access_log(domain: &str) -> String {
    format!("{}/{domain}.access.log", site_log_dir())
}

/// The folder of [`site_access_log`].
#[must_use]
pub fn site_log_dir() -> String {
    if is_miraserve() {
        if let Some(rt) = miraserve::runtime() {
            return rt.cfg.site_log_dir.trim_end_matches('/').to_owned();
        }
        return crate::config::MiraserveConfig::default().site_log_dir;
    }
    "/var/log/nginx".to_owned()
}

/// Whether the per-site logs are the panel's own files (read directly), not
/// Nginx's (read through sudo).
#[must_use]
pub fn site_logs_are_panels() -> bool {
    is_miraserve()
}

/// Whether a stored webmail host was derived by the panel (not typed by the
/// owner): `webmail.<old panel hostname>`, `webmail.<apex of it>`, or a name
/// under the installer's placeholder `example.com` (a guessed
/// `<hostname>.example.com` is not an address the owner chose).
#[must_use]
pub fn webmail_host_is_derived(webmail_host: &str, old_panel_hostname: &str) -> bool {
    let w = webmail_host.trim().to_ascii_lowercase();
    let old = old_panel_hostname.trim().to_ascii_lowercase();
    if w.is_empty() || w == "example.com" || w.ends_with(".example.com") {
        return true;
    }
    if old.is_empty() {
        return false;
    }
    let (apex, _) = crate::services::dns::extract_apex_domain(&old);
    w == format!("webmail.{old}") || (!apex.is_empty() && w == format!("webmail.{apex}"))
}

/// The panel hostname changed from `old` to `new`: a webmail address the
/// panel derived from the old name goes, so the next [`webmail_host_for`]
/// (or the Nginx wizard) derives it from the new one. One the owner set by
/// hand stays.
pub async fn forget_derived_webmail(old: &str, new: &str) {
    let Some(db) = DB.get() else { return };
    let stored: Option<String> = sqlx::query_scalar("SELECT value FROM panel_settings WHERE key = 'webmail_url'").fetch_optional(db).await.ok().flatten();
    let Some(stored) = stored else { return };
    let host = stored.trim().trim_start_matches("https://").trim_start_matches("http://").split(['/', ':']).next().unwrap_or("").to_owned();
    if webmail_host_is_derived(&host, old) && !host.eq_ignore_ascii_case(&format!("webmail.{new}")) {
        let _ = sqlx::query("DELETE FROM panel_settings WHERE key = 'webmail_url'").execute(db).await;
        tracing::info!(old = %host, panel_hostname = %new, "webmail address derived from the old panel hostname dropped");
    }
}

/// MiraServe variant: the hostname webmail answers on. The `webmail_url`
/// setting when the owner set one; else `webmail.<panel hostname>`, which is
/// also stored as `webmail_url` so the panel's links point at it.
pub async fn webmail_host_for(panel_hostname: &str) -> String {
    let fallback = format!("webmail.{panel_hostname}");
    let Some(db) = DB.get() else { return fallback };
    let stored: Option<String> = sqlx::query_scalar("SELECT value FROM panel_settings WHERE key = 'webmail_url'").fetch_optional(db).await.ok().flatten();
    let host = stored
        .as_deref()
        .map(|u| u.trim().trim_start_matches("https://").trim_start_matches("http://").split(['/', ':']).next().unwrap_or("").to_ascii_lowercase())
        .filter(|h| !h.is_empty() && h.contains('.') && h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-')))
        // The installer's placeholder never wins over a real panel name.
        .filter(|h| !(webmail_host_is_derived(h, "") && !panel_hostname.ends_with(".example.com")));
    match host {
        Some(h) => h,
        None => {
            let _ = sqlx::query(
                "INSERT INTO panel_settings (key, value) VALUES ('webmail_url', $1) \
                 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
            )
            .bind(format!("https://{fallback}"))
            .execute(db)
            .await;
            fallback
        }
    }
}

/// Panel start: sites created before the table existed. Each web server's
/// own store is read by the panel that drives it — the Nginx site files
/// through the panel's usual privileged read, MiraServe's records directly.
/// A domain that already has a row, or is a PHP site, is left alone.
pub async fn backfill_site_kinds(config: &Config) {
    let Some(db) = DB.get() else { return };
    let domains: Vec<String> = sqlx::query_scalar(
        "SELECT d.domain FROM domains d WHERE NOT EXISTS (SELECT 1 FROM web_proxy_sites w WHERE w.domain = d.domain)",
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();
    if domains.is_empty() {
        return;
    }
    let from_records = if is_miraserve() { miraserve::proxy_ports().await } else { std::collections::HashMap::new() };
    let mut found = 0;
    for domain in domains {
        let port = if is_miraserve() {
            from_records.iter().find(|(_, d)| **d == domain).map(|(port, _)| *port)
        } else {
            let file = format!("{}/{domain}.conf", config.paths.nginx_sites_available);
            // A suspended site's real configuration is in the .presuspend copy.
            let text = match crate::services::nginx::sudo_read_config(&format!("{file}.presuspend")).await {
                Ok(t) => t,
                Err(_) => crate::services::nginx::sudo_read_config(&file).await.unwrap_or_default(),
            };
            crate::services::nginx::extract_app_upstream_port(&text)
        };
        if let Some(port) = port {
            record_site_kind(&domain, Some(port)).await;
            found += 1;
        }
    }
    if found > 0 {
        tracing::info!(sites = found, "recorded which existing sites are proxies (web_proxy_sites)");
    }
}

/// Called once at start, before anything touches the web server.
pub fn init(config: &Config) {
    miraserve::init_records(config);
    let kind = match config.web.server {
        WebServerKind::Nginx => WebServer::Nginx,
        WebServerKind::Miraserve => {
            miraserve::init(config);
            WebServer::MiraServe
        }
    };
    let _ = CURRENT.set(kind);
    if kind == WebServer::MiraServe {
        tracing::info!("web server: MiraServe (the default since 1.29.0) — docs/MIRASERVE.md says what is different or missing");
    }
}

/// `amira-solo webserver convert <target>`: drive `kind` whatever `solo.toml`
/// says (the file is switched by the script around the conversion).
pub fn init_as(kind: WebServer, config: &Config) {
    miraserve::init_records(config);
    if kind == WebServer::MiraServe {
        miraserve::init(config);
    }
    let _ = CURRENT.set(kind);
}

/// The chosen web server; Nginx until [`init`] ran (unit tests).
#[must_use]
pub fn current() -> WebServer {
    CURRENT.get().copied().unwrap_or(WebServer::Nginx)
}

#[must_use]
pub fn is_miraserve() -> bool {
    current() == WebServer::MiraServe
}

/// The lock of `installer/solo/switch-webserver.sh`: while it is there the
/// script is stopping one web server and starting the other, and the panel
/// must not "repair" either of them (the monitor would start MiraServe
/// again right after the script had stopped it).
/// In a folder of root's only the panel's group may enter (root:amira 0750,
/// files 0640), so only root and the panel can open and hold the lock.
pub const SWITCH_LOCK: &str = "/run/amira-solo-locks/switch.lock";

/// Whether a switch between the web servers is running: the script HOLDS
/// the lock (flock on the file, dropped by the kernel however the script
/// ends). A lock file that nobody holds is a leftover of a killed script and
/// does not count (the monitor must not stay away after a SIGKILL).
/// If the file cannot be opened or locked for another
/// reason, a file younger than 30 minutes counts.
#[must_use]
pub fn switch_in_progress() -> bool {
    lock_is_held(std::path::Path::new(SWITCH_LOCK), std::time::Duration::from_secs(30 * 60))
}

/// The lock installer/solo/upgrade.sh holds for its whole run
/// (UPGRADE_LOCK there).
pub const UPGRADE_LOCK: &str = "/run/amira-solo-locks/upgrade.lock";

/// The flag upgrade.sh keeps from its journal to its commit point, or until
/// a roll back / recovery is complete (UPGRADE_FENCE there). Persistent
/// (/var/lib), in a folder only root writes and the panel's group reads.
pub const UPGRADE_FENCE: &str = "/var/lib/amira-solo-upgrade/uncommitted";

/// The command that recovers or completes an interrupted upgrade.
pub const UPGRADE_COMMAND: &str = "sudo amira-solo-upgrade";

/// Whether an upgrade may still roll the host's configuration back to its
/// snapshot: then the panel takes no changes (a site or app made meanwhile
/// would lose its files to a roll back).
/// The fence alone decides, held lock or not (a killed upgrader frees its
/// lock while the journal still waits for a roll back); it survives a
/// reboot and
/// goes when the next upgrade run has recovered or committed.
#[must_use]
pub fn upgrade_in_progress() -> bool {
    std::path::Path::new(UPGRADE_FENCE).exists()
}

fn lock_is_held(path: &std::path::Path, max_age: std::time::Duration) -> bool {
    let Ok(file) = std::fs::File::open(path) else {
        return path.exists() && lock_is_fresh(path, max_age);
    };
    // std's file locks are flock(2) on Linux, as flock(1) in the script.
    match std::fs::File::try_lock_shared(&file) {
        Ok(()) => {
            let _ = std::fs::File::unlock(&file);
            false
        }
        Err(std::fs::TryLockError::WouldBlock) => true,
        Err(std::fs::TryLockError::Error(_)) => lock_is_fresh(path, max_age),
    }
}

fn lock_is_fresh(path: &std::path::Path, max_age: std::time::Duration) -> bool {
    let Ok(meta) = std::fs::metadata(path) else { return false };
    match meta.modified().ok().and_then(|m| m.elapsed().ok()) {
        Some(age) => age < max_age,
        // A time in the future (clock moved): there, so it counts.
        None => true,
    }
}

/// A feature of the Nginx product that the MiraServe variant does not have:
/// `(key, name, what MiraServe would need)`. The key is what the frontend
/// greys; the table in docs/MIRASERVE.md has the same rows.
pub const UNSUPPORTED: &[(&str, &str, &str)] = &[
    ("force_https", "Turning HTTPS redirection off", "a plain-HTTP site listener; port 80 always redirects to HTTPS"),
    ("directory_privacy", "Password-protected folders", "HTTP Basic auth per route"),
    ("cache", "Page cache", "a response cache"),
    ("ip_rules", "IP block list and country rules", "address lists (`deny-list`, MiraServe 0.1.11 or later)"),
    ("bot_protection", "Bot protection rules", "address lists and labelled refusal rules (`deny-list`, MiraServe 0.1.11 or later)"),
    ("custom_config", "Custom web server snippets", "there is no include and no free-form directive"),
    ("waf", "Web application firewall (ModSecurity)", "a WAF engine or an external filter hook"),
    ("php_ini", "Per-site PHP settings from the web server", "FastCGI params per route (PHP_VALUE); pool-level settings still work"),
    ("error_logs", "Per-site web server error logs", "an error log per site"),
    ("cloudflare_origin_lock", "Cloudflare origin lock", "allow/deny by client address"),
    ("xmlrpc_toggle", "WordPress xmlrpc.php switch", "per-path deny rules (the wordpress-hardened preset always blocks it)"),
    ("lb_ip_hash", "Load balancer: IP-hash strategy", "an ip-hash `lb-policy`"),
    // On Nginx the editor has an origin of its own (its own port);
    // MiraServe would serve it on the panel's origin, which the editor
    // must not share.
    ("code_server", "Code editor (code-server)", "a listener (origin) of its own per session, or removing request headers on a route"),
];

/// 422 with the same wording everywhere, for a feature in [`UNSUPPORTED`].
#[must_use]
pub fn unsupported(key: &str) -> AppError {
    let name = UNSUPPORTED.iter().find(|(k, _, _)| *k == key).map_or(key, |(_, name, _)| name);
    AppError::Validation(format!("{name}: not available with MiraServe yet"))
}

/// `Err(unsupported(key))` on the variant, `Ok(())` on Nginx. For the first
/// line of a route or service that only Nginx can serve.
pub fn require_nginx(key: &str) -> Result<(), AppError> {
    if is_miraserve() {
        Err(unsupported(key))
    } else {
        Ok(())
    }
}

/// After a change to a site was applied: `Err` (422) when MiraServe left
/// the site out, so the API never answers 200 for a site that is not served.
/// Always `Ok` on Nginx.
pub fn ensure_site_served(domain: &str) -> Result<(), AppError> {
    if is_miraserve() {
        miraserve::ensure_served(domain)
    } else {
        Ok(())
    }
}

/// The web server's name in messages (MCP answers, notes).
#[must_use]
pub fn label_of(server: WebServer) -> &'static str {
    match server {
        WebServer::Nginx => "Nginx",
        WebServer::MiraServe => "MiraServe",
    }
}

#[must_use]
pub fn label() -> &'static str {
    label_of(current())
}

/// What to tell someone who asks for a site's web server ERROR log on a
/// server that has none per site. `None`: the file exists (Nginx).
/// (On the variant `/var/log/nginx/<site>.error.log` can still be there
/// from before a switch — old lines that must not be shown as current.)
#[must_use]
pub fn no_site_error_log(server: WebServer) -> Option<&'static str> {
    match server {
        WebServer::Nginx => None,
        WebServer::MiraServe => Some(
            "MiraServe keeps no error log per site. Every request with its status is in the site's access log (log_type 'access'); PHP errors are in the site's PHP error log; the server's own messages are in /var/log/miraserve/miraserve.log (administrator).",
        ),
    }
}

/// MiraServe serves and could not be asked what it supports (its probe
/// failed): a change that must reach the web server at once is refused
/// before anything is stored (503, try again). Nginx: never.
pub fn refuse_while_probe_failed() -> Result<(), AppError> {
    if current() == WebServer::MiraServe {
        miraserve::refuse_unknown_features()?;
    }
    Ok(())
}

/// What the frontend needs to adapt: `GET /api/v1/web-server`.
#[must_use]
pub fn describe() -> serde_json::Value {
    let server = current();
    // MiraServe 0.1.0+ (owner decision for 1.29): the whole-site password
    // and the IP block lists are served — their pages are not greyed then.
    let uses = if server == WebServer::MiraServe { miraserve::uses() } else { amira_miraserve::features::Features::default() };
    // MiraServe could not be asked what it supports (its probe failed): not
    // "not supported" — the pages stay (removals are kept and applied when
    // it answers) and say so.
    // (`uses()` above asked already: not a second probe.) Reported whatever
    // `deny_lists` says — no configuration is written while it lasts; the
    // pages of the lists stay only when lists are wanted.
    let probe_failed = server == WebServer::MiraServe && miraserve::probe_failed();
    let lists_unknown = server == WebServer::MiraServe && miraserve::lists_unknown_seen();
    let unsupported: Vec<serde_json::Value> = if server == WebServer::MiraServe {
        UNSUPPORTED
            .iter()
            .filter(|(key, _, _)| {
                !(*key == "directory_privacy" && uses.basic_auth)
                    && !(*key == "ip_rules" && (uses.deny_list || (uses.access && !miraserve::lists_switched_off())))
                    && !(*key == "bot_protection" && uses.deny_list)
                    && !(lists_unknown && matches!(*key, "ip_rules" | "bot_protection"))
                    && !(*key == "force_https" && uses.http_serve)
            })
            .map(|(key, name, needs)| serde_json::json!({ "key": key, "name": name, "needs": needs }))
            .collect()
    } else {
        Vec::new()
    };
    serde_json::json!({
        "server": server.as_str(),
        "staging": server == WebServer::MiraServe,
        "unsupported": unsupported,
        // Password protection on MiraServe is for a WHOLE site only (one
        // folder: Nginx); the page says so and offers only "/".
        "whole_site_privacy_only": server == WebServer::MiraServe,
        // MiraServe 0.1.3 (`http "serve"`): a site's HTTPS redirect can be
        // turned off — the domain page shows its switch only then.
        "plain_http": server == WebServer::MiraServe && uses.http_serve,
        // A switch between the web servers runs (every page says so; changes
        // are refused with 423 meanwhile).
        "switching": switch_in_progress(),
        // MiraServe 0.1.11+ (`deny-list`): the IP blocklists and Bot
        // Protection's rules are enforced as address lists and refusal
        // rules; "allow" rules by User-Agent / Referer / path and a
        // website's own "allow" address rule are refused there.
        "address_lists": server == WebServer::MiraServe && uses.deny_list,
        // The probe failed (see above): changes are kept and applied when
        // MiraServe answers; new rules are refused meanwhile.
        "probe_failed": probe_failed,
        // MiraServe before that, with `access`: the blocklists that are on
        // stay enforced, but they cannot be changed.
        "blocklists_read_only": server == WebServer::MiraServe && uses.access && !uses.deny_list && !miraserve::lists_switched_off(),
        "rules_not_enforced": if server == WebServer::MiraServe { crate::services::ip_filters::not_enforced() } else { Vec::new() },
        "rejected_sites": if server == WebServer::MiraServe { miraserve::last_rejected() } else { Vec::new() },
        "site_warnings": if server == WebServer::MiraServe { miraserve::last_warnings() } else { Vec::new() },
    })
}

/// The entries of `rejected_sites` / `site_warnings` (`site <domain>: ...`,
/// `site <domain> — ...`) that name one of `domains`; an entry that names
/// no site is left out. Pure.
#[must_use]
pub fn entries_of_sites(entries: &[String], domains: &[String]) -> Vec<String> {
    entries
        .iter()
        .filter(|e| {
            let Some(rest) = e.strip_prefix("site ") else { return false };
            let name = rest.split([' ', ':']).next().unwrap_or_default();
            domains.iter().any(|d| d.eq_ignore_ascii_case(name))
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tenant gets only its own sites' entries.
    #[test]
    fn a_tenant_sees_only_its_own_sites_entries() {
        let e: Vec<String> = ["site a.test: E301: key unreadable", "site b.test — MiraServe set it aside", "site a.test.evil: E1", "MiraServe was restarted"].map(String::from).to_vec();
        assert_eq!(entries_of_sites(&e, &["A.test".to_owned()]), vec!["site a.test: E301: key unreadable".to_owned()]);
        assert_eq!(entries_of_sites(&e, &["b.test".to_owned()]), vec!["site b.test — MiraServe set it aside".to_owned()]);
        assert!(entries_of_sites(&e, &[]).is_empty());
        let routes = include_str!("../routes/mod.rs");
        assert!(routes.contains(".route(\"/web-server\", get(web_server_info))"));
        let h = &routes[routes.find("async fn web_server_info").unwrap()..];
        assert!(h[..h.find("\n}\n").unwrap()].contains("if user.role != \"admin\""));
    }

    #[test]
    fn a_webmail_address_from_the_old_or_guessed_name_is_derived_one_set_by_hand_is_not() {
        // A hostname the installer guessed under example.com.
        assert!(webmail_host_is_derived("webmail.vm121.example.com", "vm121.example.com"));
        assert!(webmail_host_is_derived("webmail.vm121.example.com", ""));
        assert!(webmail_host_is_derived("webmail.panel.old.test", "panel.old.test"));
        assert!(webmail_host_is_derived("webmail.old.test", "panel.old.test"));
        assert!(!webmail_host_is_derived("mail.customer.test", "panel.old.test"));
        assert!(!webmail_host_is_derived("webmail.other.test", "panel.old.test"));
        assert!(!webmail_host_is_derived("webmail.other.test", ""));
    }

    #[test]
    fn nginx_is_the_default_and_supports_everything() {
        // No init() in unit tests: the default must be the product.
        assert_eq!(current(), WebServer::Nginx);
        assert!(require_nginx("cache").is_ok());
        let d = describe();
        assert_eq!(d["server"], "nginx");
        assert_eq!(d["staging"], false);
        assert_eq!(d["unsupported"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn a_missing_web_section_means_nginx() {
        #[derive(serde::Deserialize)]
        struct Probe {
            #[serde(default)]
            web: crate::config::WebConfig,
        }
        let none: Probe = toml::from_str("").unwrap();
        assert_eq!(none.web.server, WebServerKind::Nginx);
        let nginx: Probe = toml::from_str("[web]\nserver = \"nginx\"\n").unwrap();
        assert_eq!(nginx.web.server, WebServerKind::Nginx);
        let ms: Probe = toml::from_str("[web]\nserver = \"miraserve\"\n[web.miraserve]\npanel_port = 3080\npanel_hosts = [\"203.0.113.7\"]\n").unwrap();
        assert_eq!(ms.web.server, WebServerKind::Miraserve);
        assert_eq!(ms.web.miraserve.panel_port, Some(3080));
        assert_eq!(ms.web.miraserve.config_path, "/etc/miraserve/conf/miraserve.kdl");
        assert!(ms.web.miraserve.landlock);
        assert!(toml::from_str::<Probe>("[web]\nserver = \"apache\"\n").is_err());
        // The kill switch kept on Nginx by a switch (switch-webserver.sh
        // sw_toml_put_lists_off): Nginx, and the switch is read.
        let kept: Probe = toml::from_str("[panel]\nport = 3080\n\n[web.miraserve]\n# Address lists switched off (kept across web server switches).\ndeny_lists = false\n").unwrap();
        assert_eq!(kept.web.server, WebServerKind::Nginx);
        assert!(!kept.web.miraserve.deny_lists);
    }

    #[test]
    fn a_switch_lock_counts_only_while_it_is_fresh() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("amira-solo-switch.lock");
        assert!(!lock_is_fresh(&lock, std::time::Duration::from_secs(1800)), "no file: no switch");
        std::fs::write(&lock, "").unwrap();
        assert!(lock_is_fresh(&lock, std::time::Duration::from_secs(1800)));
        // A leftover of a killed script must not switch the monitor off for good.
        assert!(!lock_is_fresh(&lock, std::time::Duration::ZERO));
        let switch = include_str!("../../../../installer/solo/switch-webserver.sh");
        assert!(switch.contains("SW_LOCK_DIR=\"${SW_LOCK_DIR:-/run/amira-solo-locks}\"") && switch.contains("SW_LOCK=\"${SW_LOCK_DIR}/switch.lock\""), "the same path as SW_LOCK in installer/solo/switch-webserver.sh");
        assert_eq!(SWITCH_LOCK, "/run/amira-solo-locks/switch.lock");
        let upgrade = include_str!("../../../../installer/solo/upgrade.sh");
        assert!(upgrade.contains("AMIRA_LOCK_DIR=\"/run/amira-solo-locks\"") && upgrade.contains("UPGRADE_LOCK=\"${AMIRA_LOCK_DIR}/upgrade.lock\""), "the same path as UPGRADE_LOCK in upgrade.sh");
        assert_eq!(UPGRADE_LOCK, "/run/amira-solo-locks/upgrade.lock");
        assert!(upgrade.contains("UPGRADE_FENCE_DIR=\"/var/lib/amira-solo-upgrade\"") && upgrade.contains("UPGRADE_FENCE=\"${UPGRADE_FENCE_DIR}/uncommitted\""), "the same path as UPGRADE_FENCE in upgrade.sh");
        assert_eq!(UPGRADE_FENCE, "/var/lib/amira-solo-upgrade/uncommitted");
        // Neither in /run itself nor anywhere any account may write.
        for p in [SWITCH_LOCK, UPGRADE_LOCK, UPGRADE_FENCE] {
            assert_ne!(std::path::Path::new(p).parent(), Some(std::path::Path::new("/run")), "{p}");
        }
    }

    /// Only a live holder of the lock is a running switch.
    #[test]
    fn a_switch_lock_counts_only_while_somebody_holds_it() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("amira-solo-switch.lock");
        let long = std::time::Duration::from_secs(1800);
        assert!(!lock_is_held(&lock, long), "no file: no switch");
        std::fs::write(&lock, "").unwrap();
        assert!(!lock_is_held(&lock, long), "a fresh file that nobody holds (a killed script) is no switch");
        let holder = std::fs::OpenOptions::new().read(true).write(true).open(&lock).unwrap();
        std::fs::File::lock(&holder).unwrap();
        assert!(lock_is_held(&lock, long), "the script holds it: a switch runs");
        std::fs::File::unlock(&holder).unwrap();
        drop(holder);
        assert!(!lock_is_held(&lock, long), "the holder is gone");
    }

    #[test]
    fn messages_name_the_web_server_that_runs() {
        assert_eq!(label_of(WebServer::Nginx), "Nginx");
        assert_eq!(label_of(WebServer::MiraServe), "MiraServe");
        assert_eq!(no_site_error_log(WebServer::Nginx), None);
        let note = no_site_error_log(WebServer::MiraServe).unwrap();
        assert!(note.contains("no error log per site") && note.contains("access"));
    }

    #[test]
    fn unsupported_message_is_a_422_with_one_wording() {
        let err = unsupported("cache");
        assert_eq!(err.to_string(), "validation error: Page cache: not available with MiraServe yet");
        // Hotlink protection is served by MiraServe since cae664d.
        assert!(!UNSUPPORTED.iter().any(|(k, _, _)| *k == "hotlink"));
        let keys: std::collections::BTreeSet<&str> = UNSUPPORTED.iter().map(|(k, _, _)| *k).collect();
        assert_eq!(keys.len(), UNSUPPORTED.len(), "keys are unique");
    }
}
