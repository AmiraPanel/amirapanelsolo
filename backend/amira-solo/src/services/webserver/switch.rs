//! Moving every site from one web server to the other:
//! `amira-solo webserver convert nginx|miraserve`, run by
//! `installer/solo/switch-webserver.sh` (which snapshots, stops and starts
//! the servers around it, verifies every site and rolls back on failure).
//!
//! Everything is regenerated from the DATABASE, through the same functions
//! the panel uses every day; the other web server's files are never parsed:
//!
//! | Fact | Where it comes from |
//! |-|-|
//! | account user, PHP version, document root | `domains`, `accounts` |
//! | certificate | `domains.ssl_enabled`, `ssl_cert_path`, `ssl_key_path` |
//! | the site is sent to a local app (the owner's setting) | `domain_local_proxies` (first: it wins over the two below) |
//! | the site is an app / container / balancer on a port | `web_proxy_sites` (written whenever the panel creates a proxy site; filled once at panel start for older sites) and `apps.port` |
//! | load balancers with their backends and health check | `load_balancers`, `lb_backends` |
//! | redirects, error pages, hotlink | their tables |
//! | PHP settings | `domain_php_settings` |
//! | installed apps (index.php rule, WordPress preset) | the `*_installs` tables |
//! | suspended | `accounts.status` |
//! | the panel's hostname and certificate | `panel_settings.hostname`, the certificate folder of that name |
//!
//! (The Nginx site files are `root 0600` and are not a source of the proxy
//! port.) The process is initialised for the TARGET server, whatever
//! `solo.toml` says at that moment, and nothing is started or reloaded here.
//!
//! One fact has no row: the single-page-app fallback (deploy_upload). It is
//! read from the server being left — Nginx's `amira.d/<domain>/spa.conf`
//! (0644, the panel's own text), MiraServe's site record — and written for
//! the target ([`carry_spa`]).
//!
//! Not carried over, because the target has no place for it: Nginx-only
//! features when going to MiraServe (password-protected folders, hotlink,
//! cache, WAF, custom snippets) — their settings stay in the database and
//! come back with Nginx. Two panel snippets hold rules the database cannot
//! give MiraServe: the AI Security Guard's blocks of paths that are not
//! hidden (`/.x`), and "Convert .htaccess" rules made for Nginx
//! (`foreign::not_carried`); each is a loss the owner must accept.

use sqlx::PgPool;

use super::{miraserve, WebServer};
use crate::config::Config;
use crate::error::AppError;
use crate::services::{error_pages, front_controller, hotlink, load_balancer, nginx, php, redirects};

/// What a conversion did.
#[derive(Debug, Default)]
pub struct Report {
    /// `domain (kind)`.
    pub converted: Vec<String>,
    /// `(domain, reason)`: the site has no configuration on the target.
    pub failed: Vec<(String, String)>,
    /// Things that are different after the switch.
    pub notes: Vec<String>,
}

#[derive(sqlx::FromRow)]
struct Row {
    id: uuid::Uuid,
    account_id: uuid::Uuid,
    domain: String,
    document_root: Option<String>,
    php_version: Option<String>,
    ssl_enabled: Option<bool>,
    force_https: bool,
    ssl_cert_path: Option<String>,
    ssl_key_path: Option<String>,
    system_username: Option<String>,
    status: String,
    proxy_port: Option<i32>,
}

/// The columns the conversion reads that a later migration added: a
/// database that has not been migrated fails with what to do, not with
/// "column d.force_https does not exist".
const REQUIRED_COLUMNS: &[(&str, &str, &str)] = &[
    ("domains", "force_https", "20261125000000_domain_force_https"),
    ("domain_local_proxies", "port", "20261126000000_domain_local_proxy"),
    ("domain_local_proxies", "clearing", "20261128000000_local_proxy_clearing"),
    ("domain_local_proxies", "previous_port", "20261129000000_local_proxy_previous_port"),
    ("domain_local_proxies", "activating", "20261201000000_local_proxy_activating"),
];

async fn require_schema(db: &PgPool) -> Result<(), AppError> {
    let mut missing = Vec::new();
    for (table, column, migration) in REQUIRED_COLUMNS {
        let there: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2)")
            .bind(table)
            .bind(column)
            .fetch_one(db)
            .await?;
        if !there {
            missing.push(format!("{table}.{column} (migration {migration})"));
        }
    }
    schema_verdict(&missing)
}

/// Pure: the error for missing columns.
fn schema_verdict(missing: &[String]) -> Result<(), AppError> {
    if missing.is_empty() {
        return Ok(());
    }
    Err(AppError::Validation(format!(
        "the panel database is older than this build: {} missing — run the migrations first (the panel upgrade applies them), then switch again",
        missing.join(", ")
    )))
}

/// Every domain with what the database knows about how it is served (see
/// [`ROWS_SQL`]).
async fn rows(db: &PgPool) -> Result<Vec<Row>, AppError> {
    require_schema(db).await?;
    Ok(sqlx::query_as::<_, Row>(ROWS_SQL).fetch_all(db).await?)
}

/// The proxy port of a domain: the owner's local proxy
/// (`domain_local_proxies`, services::local_proxy) whenever it has a row —
/// its confirmed port, none while it clears or a first enable is pending
/// (the recorded kind may hold the pending target) —
/// else the recorded one,
/// else the port of a running app on the domain (apps deployed before the
/// record existed and not yet filled in).
pub(crate) const ROWS_SQL: &str = "SELECT d.id, d.account_id, d.domain, d.document_root, d.php_version, d.ssl_enabled, d.force_https, d.ssl_cert_path, d.ssl_key_path, \
                a.system_username, a.status, \
                CASE WHEN EXISTS (SELECT 1 FROM domain_local_proxies l WHERE l.domain_id = d.id) \
                     THEN (SELECT CASE WHEN l.clearing THEN NULL WHEN l.recovery_note IS NOT NULL THEN l.port WHEN l.previous_port IS NOT NULL THEN l.previous_port WHEN l.activating THEN NULL ELSE l.port END FROM domain_local_proxies l WHERE l.domain_id = d.id) \
                     ELSE COALESCE((SELECT w.port FROM web_proxy_sites w WHERE w.domain = d.domain), \
                         (SELECT p.port FROM apps p WHERE p.domain_id = d.id AND p.status = 'running' AND p.port IS NOT NULL ORDER BY p.updated_at DESC NULLS LAST LIMIT 1)) END AS proxy_port \
         FROM domains d JOIN accounts a ON a.id = d.account_id ORDER BY d.domain";

/// The proxy port each domain gets on the target of a switch, by name (for
/// tests: what [`convert`] writes as a proxy site).
#[cfg(test)]
pub(crate) async fn proxy_ports(db: &PgPool) -> Result<Vec<(String, Option<i32>)>, AppError> {
    Ok(rows(db).await?.into_iter().map(|r| (r.domain, r.proxy_port)).collect())
}

/// The domains served from files, not proxied (lower case), as the switch
/// writes them (`foreign::not_carried`: MiraServe's hidden-path rule is on
/// those only).
pub(crate) async fn file_sites(db: &PgPool) -> Result<std::collections::HashSet<String>, AppError> {
    Ok(rows(db).await?.into_iter().filter(|r| r.proxy_port.is_none()).map(|r| r.domain.to_ascii_lowercase()).collect())
}

/// The single-page-app fallback of a site served from files goes with it:
/// from Nginx's `spa.conf` into MiraServe's record, or from the record into
/// `spa.conf` (removed when the record has it off; a site without a record
/// keeps what Nginx has). Whether it is on.
async fn carry_spa(paths: &crate::config::PathsConfig, target: WebServer, domain: &str) -> Result<bool, String> {
    use crate::services::deploy_upload::{SPA_CONF, SPA_SECTION};
    let snippets = std::path::Path::new(&paths.nginx_snippets_dir);
    if target == WebServer::MiraServe {
        // A spa.conf that cannot be read or was changed by hand is one of
        // `foreign::not_carried`: a loss the owner must accept.
        let Ok(on) = super::foreign::nginx_spa_any(snippets, domain).await else { return Ok(false) };
        if on {
            miraserve::set_spa(domain, true).await.map_err(|e| e.to_string())?;
        }
        return Ok(on);
    }
    match miraserve::recorded_spa(domain).await.map_err(|e| e.to_string())? {
        Some(true) => {
            crate::services::nginx_includes::write_include_unchecked(paths, domain, SPA_SECTION, SPA_CONF).await.map_err(|e| e.to_string())?;
            Ok(true)
        }
        Some(false) if snippets.join(domain).join(format!("{SPA_SECTION}.conf")).exists() => {
            crate::services::nginx_includes::remove_include(paths, domain, SPA_SECTION).await.map_err(|e| e.to_string())?;
            Ok(false)
        }
        Some(false) | None => Ok(false),
    }
}

/// Write ONE site again from what the database says about it, for the web
/// server in use. For a caller that took something away from a site (a
/// load balancer) and must leave it served the normal way. The caller
/// reloads the web server.
pub async fn restore_site(paths: &crate::config::PathsConfig, db: &PgPool, domain: &str) -> Result<&'static str, AppError> {
    let row = rows(db).await?.into_iter().find(|r| r.domain.eq_ignore_ascii_case(domain)).ok_or(AppError::NotFound)?;
    let kind = write_site(paths, db, &row).await?;
    carry_suspension(paths, &row.domain, row.status == "suspended").await?;
    Ok(kind)
}

/// The site's suspension from its account, both ways: suspended
/// → the "suspended" page; active → the site itself, also when the other
/// web server left a suspension behind (Nginx's `.presuspend`, which
/// `write_site_conf` writes into while it exists; MiraServe's `suspended`
/// flag, which a new record keeps), so that suspend on Nginx, switch,
/// unsuspend, switch back ends with the site served.
async fn carry_suspension(paths: &crate::config::PathsConfig, domain: &str, suspended: bool) -> Result<(), AppError> {
    if suspended {
        nginx::suspend_server_block(paths, domain).await
    } else {
        nginx::unsuspend_server_block(paths, domain).await
    }
}

/// MiraServe: the site's redirect policy from its row (a new record says
/// "forced"). Nginx has no such setting (a site with a certificate always
/// redirects).
async fn carry_force_https(row: &Row) -> Result<(), AppError> {
    if super::current() == WebServer::MiraServe {
        miraserve::set_force_https(&row.domain, row.force_https).await?;
    }
    Ok(())
}

/// Write one site for the current (target) web server.
async fn write_site(paths: &crate::config::PathsConfig, db: &PgPool, row: &Row) -> Result<&'static str, AppError> {
    let (cert, key) = match (row.ssl_enabled, &row.ssl_cert_path, &row.ssl_key_path) {
        (Some(true), Some(c), Some(k)) => (Some(c.as_str()), Some(k.as_str())),
        _ => (None, None),
    };
    if let Some(port) = row.proxy_port.and_then(|p| u16::try_from(p).ok()) {
        nginx::create_proxy_server_block(paths, &row.domain, port, cert, key).await?;
        carry_force_https(row).await?;
        return Ok("proxy");
    }
    let user = row.system_username.as_deref().ok_or_else(|| AppError::Validation("the account has no system user".to_owned()))?;
    let php_version = row.php_version.as_deref().unwrap_or("8.3");
    // The site's PHP settings go with it to either server: Nginx carries
    // them in its site file, MiraServe in PHP-FPM's own configuration (the
    // site's `90-amira-site-<domain>.ini`).
    // A read error is a failed site, never PHP's defaults.
    let settings = php::get_php_settings(db, row.id, row.account_id).await?;
    let params = php::build_php_value_param_for(&settings, Some(user));
    nginx::create_server_block(paths, &row.domain, user, php_version, cert, key, Some(&params), row.document_root.as_deref()).await?;
    carry_force_https(row).await?;
    if super::current() == WebServer::MiraServe {
        // A site whose settings did not arrive is a failed site (the switch
        // rolls back), never "ok" with other limits.
        let docroot = row
            .document_root
            .clone()
            .unwrap_or_else(|| format!("{}/{user}/public_html/{}", paths.home_base, row.domain));
        let want = php::site_ini(&row.domain, &docroot, &params);
        let path = php::site_ini_path(php_version, &row.domain);
        if !php_settings_in_place(&path, &want).await {
            return Err(AppError::SystemCommand(format!(
                "the site's PHP settings were not written to {path} (PHP {php_version}); its limits would be PHP's defaults"
            )));
        }
    }
    Ok("php")
}

/// Whether PHP-FPM's per-site settings file holds exactly `want` (the root
/// helper writes it root:root 0644).
async fn php_settings_in_place(path: &str, want: &str) -> bool {
    tokio::fs::read_to_string(path).await.is_ok_and(|text| text == want)
}

/// Remove the target's managed artifacts of domains (and balancers) the
/// database no longer has.
async fn reconcile_target(
    paths: &crate::config::PathsConfig,
    db: &PgPool,
    target: WebServer,
    current: &std::collections::HashSet<String>,
    report: &mut Report,
) -> Result<(), AppError> {
    if target == WebServer::MiraServe {
        let live_lbs: std::collections::HashSet<uuid::Uuid> = sqlx::query_scalar("SELECT id FROM load_balancers WHERE status <> 'deleted'")
            .fetch_all(db)
            .await?
            .into_iter()
            .collect();
        let (sites, lbs) = miraserve::record_inventory().await?;
        for domain in sites {
            if !current.contains(&domain.to_ascii_lowercase()) {
                miraserve::delete_site(&domain).await?;
                report.notes.push(format!("{domain}: MiraServe's record of a domain that no longer exists was removed"));
            }
        }
        for (name, domain) in lbs {
            let id = name.strip_prefix("amira_lb_").and_then(|h| uuid::Uuid::parse_str(h).ok());
            let gone_domain = domain.as_deref().is_some_and(|d| !current.contains(&d.to_ascii_lowercase()));
            if gone_domain || id.is_none_or(|id| !live_lbs.contains(&id)) {
                miraserve::remove_lb(&name).await?;
                report.notes.push(format!("{name}: MiraServe's record of a load balancer that no longer exists was removed"));
            }
        }
    } else {
        let mut rd = tokio::fs::read_dir(&paths.nginx_sites_available)
            .await
            .map_err(|e| AppError::Io(format!("{}: {e}", paths.nginx_sites_available)))?;
        while let Some(entry) = rd.next_entry().await.map_err(|e| AppError::Io(format!("{}: {e}", paths.nginx_sites_available)))? {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(domain) = name.strip_suffix(".conf") else { continue };
            let looks_like_site = domain.contains('.') && domain.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
            if !looks_like_site || current.contains(domain) {
                continue;
            }
            // Only the panel's own site files (never the panel's vhost,
            // webmail's or one written by hand).
            let text = tokio::fs::read_to_string(entry.path()).await.unwrap_or_default();
            if !text.starts_with("# Managed by Amira Solo") {
                continue;
            }
            nginx::delete_server_block(paths, domain).await?;
            report.notes.push(format!("{domain}: the Nginx file of a domain that no longer exists was removed"));
        }
    }
    Ok(())
}

/// Write every site for `target` (the process must be initialised for it:
/// [`super::init_as`]) and test the result. Nothing is started or reloaded.
/// Website (lower case) → the paths the AI Security Guard denies there: its
/// executed `deny_web_path` actions — what either web server enforces
/// (Nginx: `guard-exposed.conf`; MiraServe: refusal rules). Only paths
/// `amira_guard::exposure::safe_url_path` takes. A database without the
/// guard's tables (Community before them) has none.
pub async fn guard_paths(db: &PgPool) -> Result<std::collections::BTreeMap<String, Vec<String>>, AppError> {
    let rows: Result<Vec<(String, String)>, sqlx::Error> = sqlx::query_as(
        "SELECT lower(target->>'site'), target->>'path' FROM guard_actions \
         WHERE action_type = 'deny_web_path' AND status = 'executed' AND target->>'site' IS NOT NULL AND target->>'path' IS NOT NULL ORDER BY 1, 2",
    )
    .fetch_all(db)
    .await;
    let rows = match rows {
        Ok(r) => r,
        Err(sqlx::Error::Database(d)) if d.code().as_deref() == Some("42P01") => Vec::new(),
        Err(e) => return Err(e.into()),
    };
    let mut out: std::collections::BTreeMap<String, Vec<String>> = std::collections::BTreeMap::new();
    for (site, path) in rows {
        if amira_guard::exposure::safe_url_path(&path) {
            let v = out.entry(site).or_default();
            if !v.contains(&path) {
                v.push(path);
            }
        }
    }
    Ok(out)
}

/// The AI Security Guard's denied paths written for the target, for every
/// site (a site without any loses an older set): MiraServe's refusal rules
/// in its record, or Nginx's `guard-exposed.conf`. Nothing is reloaded (the
/// switch starts or reloads the target). The sites that failed, and why.
async fn carry_guard_paths(paths: &crate::config::PathsConfig, db: &PgPool, target: WebServer, domains: &[String]) -> Vec<(String, String)> {
    let all = match guard_paths(db).await {
        Ok(a) => a,
        Err(e) => return vec![("(AI Security Guard)".to_owned(), format!("its blocked paths could not be read ({e})"))],
    };
    let mut failed = Vec::new();
    for domain in domains {
        let want = all.get(&domain.to_ascii_lowercase()).cloned().unwrap_or_default();
        let r = match target {
            WebServer::MiraServe => miraserve::set_guard_paths(domain, &want).await.map(|_| ()),
            WebServer::Nginx => match amira_guard::exposure::nginx_guard_snippet(&want) {
                Some(snippet) => crate::services::nginx_includes::write_include_unchecked(paths, domain, GUARD_SECTION, &snippet).await,
                None => crate::services::nginx_includes::remove_include(paths, domain, GUARD_SECTION).await,
            },
        };
        if let Err(e) = r {
            failed.push((domain.clone(), format!("the AI Security Guard's blocked paths ({}) not carried over ({e})", want.join(", "))));
        }
    }
    failed
}

/// The guard's per-site Nginx snippet (`guard::executors::GUARD_SNIPPET_SECTION`).
const GUARD_SECTION: &str = "guard-exposed";

pub async fn convert(config: &Config, db: &PgPool, target: WebServer) -> Result<Report, AppError> {
    if super::current() != target {
        return Err(AppError::Internal("the process is not initialised for the target web server".to_owned()));
    }
    let paths = &config.paths;
    let mut report = Report::default();
    // The other web server still serves: every step below only writes
    // MiraServe's file. Nothing is reloaded, started or restarted here —
    // the switch script starts MiraServe once the ports are free.
    if target == WebServer::MiraServe {
        miraserve::set_write_only(true);
    } else {
        nginx::set_write_only(true);
    }

    // A setting the target does not carry over fails the conversion
    // — unless the owner accepted the losses the switch
    // listed (AMIRA_SWITCH_ACCEPT_LOSS=1, passed on by the switch).
    let accept_loss = std::env::var("AMIRA_SWITCH_ACCEPT_LOSS").as_deref() == Ok("1");
    // What the target kept from an earlier time on it — sites and load
    // balancers deleted since — goes first (a round trip must not bring
    // back routes of deleted domains, fail on their removed certificates,
    // or let an old balancer record replace a domain's current backend).
    let all_rows = rows(db).await?;
    let current: std::collections::HashSet<String> = all_rows.iter().map(|r| r.domain.to_ascii_lowercase()).collect();
    reconcile_target(paths, db, target, &current, &mut report).await?;
    let lost = |report: &mut Report, domain: &str, what: String| {
        if accept_loss {
            report.notes.push(format!("{domain}: {what} (accepted)"));
        } else {
            report.failed.push((domain.to_owned(), what));
        }
    };
    for row in all_rows {
        match write_site(paths, db, &row).await {
            Ok(kind) => report.converted.push(format!("{} ({kind})", row.domain)),
            Err(e) => {
                report.failed.push((row.domain.clone(), e.to_string()));
                continue;
            }
        }
        if row.proxy_port.is_none() {
            match carry_spa(paths, target, &row.domain).await {
                Ok(true) => report.notes.push(format!("{}: single-page-app fallback carried over", row.domain)),
                Ok(false) => {}
                Err(e) => report.failed.push((row.domain.clone(), format!("single-page-app fallback not carried over ({e})"))),
            }
        }
        let suspended = row.status == "suspended";
        if let Err(e) = carry_suspension(paths, &row.domain, suspended).await {
            let what = if suspended { "suspended" } else { "taken out of its earlier suspension" };
            report.failed.push((row.domain.clone(), format!("could not be {what}: {e}")));
        }
        // The database-driven parts. One the target cannot take is a note
        // (MiraServe: a regular-expression redirect), not a failure.
        if let Err(e) = redirects::sync_redirects(db, row.id, row.account_id, paths, &row.domain).await {
            lost(&mut report, &row.domain, format!("redirects not applied ({e})"));
        }
        if target == WebServer::MiraServe {
            // The rules of an earlier .htaccess import on this web server.
            match super::stored_rewrites(db, &row.domain).await {
                Ok(rules) if !rules.is_empty() => {
                    let n = rules.len();
                    match super::miraserve::set_rewrites(&row.domain, rules).await {
                        Ok(()) => report.notes.push(format!("{}: {n} rewrite rule(s) from its .htaccess files applied", row.domain)),
                        Err(e) => lost(&mut report, &row.domain, format!("rewrite rules from its .htaccess files not applied ({e})")),
                    }
                }
                Ok(_) => {}
                Err(e) => report.failed.push((row.domain.clone(), format!("stored rewrite rules could not be read ({e})"))),
            }
            // Its header changes and visitor lists, when the
            // installed MiraServe (and the panel's switch) take them.
            let extras = match super::stored_extras(db, &row.domain).await {
                Ok(x) => x,
                Err(e) => {
                    report.failed.push((row.domain.clone(), e.to_string()));
                    continue;
                }
            };
            if !extras.is_empty() {
                let rules = match super::stored_rewrites(db, &row.domain).await {
                    Ok(r) => r,
                    Err(e) => {
                        report.failed.push((row.domain.clone(), format!("stored rewrite rules could not be read ({e})")));
                        continue;
                    }
                };
                match super::miraserve::set_imported(&row.domain, rules, extras.headers, extras.access).await {
                    Ok(()) => report.notes.push(format!("{}: response headers / visitor lists from its .htaccess files applied", row.domain)),
                    Err(e) => lost(&mut report, &row.domain, format!("response headers / visitor lists from its .htaccess files not applied ({e}); Convert .htaccess again")),
                }
            }
        }
        if let Err(e) = error_pages::sync_error_pages(db, row.id, row.account_id, paths, &row.domain).await {
            lost(&mut report, &row.domain, format!("custom error pages not applied ({e})"));
        }
        if let Err(e) = hotlink::sync_hotlink_rules(db, row.id, row.account_id, paths, &row.domain).await {
            lost(&mut report, &row.domain, format!("hotlink protection not applied ({e})"));
        }
    }

    // Rules of the panel's own Nginx snippets that MiraServe cannot take:
    // guard blocks of paths that are not hidden, rules converted from
    // .htaccess for Nginx (the switch's pre-check lists the same).
    if target == WebServer::MiraServe {
        match super::foreign::not_carried(paths, db).await {
            Ok(found) => {
                for f in found {
                    lost(&mut report, &f.site, f.what());
                }
            }
            Err(e) => report.failed.push(("(Nginx snippets)".to_owned(), format!("could not be checked: {e}"))),
        }
    }

    // Password protection and IP block lists:
    // carried over before the cut over — the target answers 401 / refuses
    // the listed addresses from its first request. Not carried over is a
    // failure unless that loss was accepted.
    match crate::services::directory_privacy::reapply_for_switch(db, paths).await {
        Ok(lostp) => {
            for (domain, what) in lostp {
                lost(&mut report, &domain, what);
            }
        }
        Err(e) => report.failed.push(("(password protection)".to_owned(), format!("could not be read: {e}"))),
    }
    // IP block lists and Bot Protection rules, whatever their kind: carried
    // over, or each one that is not is listed (a loss unless accepted).
    // Always reconciled, also when nothing is stored: what an earlier stay
    // on the target left (its lists, its guard files) never comes back.
    let blocklists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ip_blocklists WHERE is_active").fetch_one(db).await.unwrap_or(0);
    let rules: Vec<String> = sqlx::query_scalar("SELECT name FROM bot_protection_rules WHERE is_active AND (expires_at IS NULL OR expires_at > NOW()) ORDER BY 1").fetch_all(db).await.unwrap_or_default();
    if target == WebServer::MiraServe && !crate::services::ip_filters::lists_available() {
        // MiraServe without address lists: the block lists as `access`
        // lines (0.1.0+), no rule at all; address lists stored by an
        // earlier MiraServe period are not written by this binary: cleared.
        let access = miraserve::uses().access && !miraserve::lists_switched_off();
        if let Err(e) = miraserve::clear_guard(!access).await {
            report.failed.push(("(address lists)".to_owned(), format!("the address lists of an earlier MiraServe period could not be cleared: {e}")));
        }
        for name in &rules {
            lost(&mut report, "(every site)", format!("bot protection rule {name}: the installed MiraServe does not enforce it (it needs 0.1.11 or later)"));
        }
        if !access {
            if blocklists > 0 {
                lost(&mut report, "(every site)", "IP block lists: the installed MiraServe does not enforce them".to_owned());
            }
        } else if let Err(e) = crate::services::web_guard::apply(db, paths).await {
            if blocklists > 0 {
                lost(&mut report, "(every site)", format!("IP block lists not applied ({e})"));
            } else {
                report.failed.push(("(IP block lists)".to_owned(), format!("the empty block list could not be written ({e})")));
            }
        }
    } else {
        // Nginx leaves out rules beyond its 500 (MiraServe takes more) and
        // rules it cannot compile: each is a loss.
        if target == WebServer::Nginx {
            match crate::services::bot_protection::nginx_losses(db).await {
                Ok(l) => {
                    for line in l {
                        lost(&mut report, "(every site)", line);
                    }
                }
                Err(e) => report.failed.push(("(bot protection)".to_owned(), format!("the rules Nginx takes could not be checked: {e}"))),
            }
        }
        match crate::services::web_guard::apply(db, paths).await {
            Ok(_) => {
                if target == WebServer::MiraServe {
                    for n in crate::services::ip_filters::not_enforced().into_iter().filter(|n| !n.shadowed_by_allow) {
                        lost(&mut report, "(every site)", format!("{}: not enforced by MiraServe ({})", n.name, n.reason));
                    }
                }
            }
            Err(e) if blocklists > 0 || !rules.is_empty() => lost(&mut report, "(every site)", format!("IP block lists and bot protection rules not applied ({e})")),
            Err(e) => report.failed.push(("(IP block lists)".to_owned(), format!("the empty block lists and rules could not be written ({e})"))),
        }
    }
    // The AI Security Guard's blocked paths, both ways.
    let domains: Vec<String> = sqlx::query_scalar("SELECT domain FROM domains ORDER BY 1").fetch_all(db).await.unwrap_or_default();
    for (domain, what) in carry_guard_paths(paths, db, target, &domains).await {
        lost(&mut report, &domain, what);
    }

    // Load balancers: backends, strategy and health check from their tables.
    for (domain, why) in load_balancer::reapply_all(db, paths).await {
        report.failed.push((domain, format!("load balancer not applied: {why}")));
    }
    // index.php rule and WordPress preset of the installed apps.
    if let Err(e) = front_controller::reconcile(db, paths).await {
        lost(&mut report, "(apps)", format!("index.php rules for installed apps not applied ({e})"));
    }

    // The panel's own hostname and certificate.
    let hostname = crate::services::settings::get_panel_hostname(db).await;
    if hostname != "localhost" && !hostname.is_empty() {
        let base = config.ssl.as_ref().map_or("/opt/amira-solo/ssl/certs", |s| s.cert_base_dir.as_str());
        let (cert, key) = (format!("{base}/{hostname}/fullchain.pem"), format!("{base}/{hostname}/privkey.pem"));
        let (cert, key) = if tokio::fs::metadata(&cert).await.is_ok() && tokio::fs::metadata(&key).await.is_ok() {
            (cert, key)
        } else {
            ("/opt/amira-solo/ssl/panel.crt".to_owned(), "/opt/amira-solo/ssl/panel.key".to_owned())
        };
        let acme_dir = config.ssl.as_ref().map_or("/opt/amira-solo/acme-challenges", |s| s.acme_challenge_dir.as_str());
        if let Err(e) = crate::routes::setup::update_panel_vhost_for_hostname(&hostname, &cert, &key, acme_dir).await {
            report.notes.push(format!("panel hostname {hostname} not set ({e}); the panel answers on the server's address"));
        }
    }

    if target == WebServer::MiraServe {
        let ip = if crate::services::ip_filters::lists_available() { "" } else { ", IP rules" };
        report.notes.push(format!("Nginx-only features (password protection of a subfolder, page cache, WAF{ip}, custom snippets) are not served by MiraServe; their settings stay in the database. A whole site protected by a password is served."));
        // The file MiraServe starts with (Nginx may still hold the ports:
        // nothing is started here).
        for rejected in miraserve::write_config().await? {
            let domain = rejected.strip_prefix("site ").and_then(|r| r.split(':').next()).unwrap_or("?").to_owned();
            report.failed.push((domain, rejected));
        }
    } else {
        // Nginx's trusted proxies (Cloudflare's ranges, a tunnel's loopback),
        // as the panel has them: written while MiraServe served they may be
        // old, and Nginx would see every tunnel visitor as 127.0.0.1. Last,
        // once every other Nginx file is written (the helper tests the
        // whole configuration).
        if let Err(e) = crate::services::cloudflare_tunnel::write_real_ip_nginx(db).await {
            report.failed.push(("(trusted proxies)".to_owned(), format!("Nginx's trusted proxy list could not be written: {e}")));
        }
        // `nginx -t` on what was written.
        nginx::test_nginx_config().await?;
    }
    Ok(report)
}

#[cfg(test)]
mod schema_tests {
    use super::carry_suspension;

    /// An active account's site that the other web server left
    /// suspended (Nginx `.presuspend` still there) is put back; a suspended
    /// account's site is suspended.
    #[tokio::test]
    async fn the_suspension_follows_the_account_both_ways() {
        let _g = crate::sudo::RECORD_LOCK.lock().await;
        let paths = crate::config::PathsConfig::default();
        let site = format!("{}/back.test.conf", paths.nginx_sites_available);
        let backup = format!("{site}.presuspend");
        let (r, calls) = crate::sudo::record_sudo(carry_suspension(&paths, "back.test", false)).await;
        r.unwrap();
        let flat: Vec<String> = calls.iter().map(|c| c.join(" ")).collect();
        assert!(flat.iter().any(|c| c.contains("test -f") && c.ends_with(&backup)), "the backup is looked for: {flat:?}");
        assert!(flat.iter().any(|c| c.contains("rm") && c.contains(&backup)), "and removed once the site is back: {flat:?}");
        // (The recorded site file is empty, so the suspension itself stops
        // at "malformed"; what matters is that it is the suspension.)
        let (_, calls) = crate::sudo::record_sudo(carry_suspension(&paths, "back.test", true)).await;
        let flat: Vec<String> = calls.iter().map(|c| c.join(" ")).collect();
        assert!(!flat.iter().any(|c| c.contains("rm") && c.contains(&backup)), "suspending keeps the backup: {flat:?}");
        assert!(flat.iter().any(|c| c.contains(&site)), "the site file is suspended: {flat:?}");
    }

    #[test]
    fn an_unmigrated_database_is_named_with_what_to_do() {
        assert!(super::schema_verdict(&[]).is_ok());
        let e = super::schema_verdict(&["domains.force_https (migration 20261125000000_domain_force_https)".to_owned()]).unwrap_err().to_string();
        assert!(e.contains("domains.force_https") && e.contains("run the migrations first"), "{e}");
        assert!(super::REQUIRED_COLUMNS.iter().all(|(_, _, m)| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("migrations/{m}.sql")).exists()), "every required column names a migration that exists");
    }
}
