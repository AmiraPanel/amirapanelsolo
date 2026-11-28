//! "Everything that is not a file goes to index.php" for sites that need it.
//!
//! WordPress pretty permalinks and its REST API, Laravel routes, Drupal,
//! PrestaShop and Bagisto all answer through `index.php`. Apache and
//! OpenLiteSpeed get that from the app's `.htaccess`; Nginx needs a
//! `try_files`. The site template has none (a plain PHP site keeps real 404s
//! and its Error Pages), so a site with one of these apps installed gets the
//! include `front-controller.conf`:
//!
//! - app in the document root: `try_files` at server level. It applies to
//!   requests no `location` takes, so a `location /` from a converted
//!   `.htaccess` (htaccess.conf) still wins and nothing is declared twice;
//! - app in a sub-folder (`/blog`): a `location /blog/` with its own
//!   `try_files`, left out when the site has a converted `.htaccess` (it may
//!   already declare that location).
//!
//! [`run`] keeps the includes matching the installed apps: at panel start
//! (sites from before this existed) and within seconds of an app being
//! installed, found or removed.

use std::collections::{BTreeMap, BTreeSet};

use sqlx::PgPool;

use crate::config::PathsConfig;
use crate::error::AppError;
use crate::services::{nginx, nginx_includes};

pub(crate) const SECTION: &str = "front-controller";
const TABLES: &[&str] = &["wordpress_installs", "laravel_installs", "drupal_installs", "prestashop_installs", "bagisto_installs"];

/// A sub-folder path that is safe inside an Nginx `location`.
fn safe_subpath(p: &str) -> bool {
    !p.is_empty() && p.len() <= 200 && p.split('/').all(|c| !c.is_empty() && c != "." && c != ".." && c.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.'))
}

/// The include for a site with apps at `paths` (`/`, `/blog`). Empty when no
/// rule applies.
#[must_use]
pub fn snippet(paths: &BTreeSet<String>, has_converted_htaccess: bool) -> String {
    let mut out = String::new();
    for p in paths {
        let sub = p.trim().trim_matches('/');
        if sub.is_empty() {
            out.push_str("try_files $uri $uri/ /index.php$is_args$args;\n");
        } else if safe_subpath(sub) && !has_converted_htaccess {
            out.push_str(&format!("location /{sub}/ {{\n    try_files $uri $uri/ /{sub}/index.php$is_args$args;\n}}\n"));
        }
    }
    out
}

/// Strip the "Managed by" header `write_include` adds.
fn body(text: &str) -> String {
    text.lines().filter(|l| !l.starts_with('#')).collect::<Vec<_>>().join("\n").trim().to_owned()
}

/// The MiraServe variant: the same facts (which folders hold an app that
/// answers through index.php) go into the site records instead of an
/// include, plus "a WordPress is installed here" for MiraServe's
/// `wordpress-hardened` preset.
async fn reconcile_miraserve(db: &PgPool) -> Result<usize, AppError> {
    let mut wanted: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut wordpress: BTreeSet<String> = BTreeSet::new();
    for table in TABLES {
        let rows: Vec<(String, Option<String>)> =
            sqlx::query_as(&format!("SELECT d.domain, i.path FROM {table} i JOIN domains d ON d.id = i.domain_id"))
                .fetch_all(db)
                .await?;
        for (domain, path) in rows {
            if *table == "wordpress_installs" {
                wordpress.insert(domain.clone());
            }
            let p = path.unwrap_or_else(|| "/".to_owned());
            let sub = p.trim().trim_matches('/');
            if sub.is_empty() {
                wanted.entry(domain).or_default().insert("/".to_owned());
            } else if safe_subpath(sub) {
                wanted.entry(domain).or_default().insert(format!("/{sub}"));
            }
        }
    }
    let domains: Vec<String> = sqlx::query_scalar("SELECT domain FROM domains").fetch_all(db).await?;
    let mut changed = 0;
    for domain in domains {
        let folders: Vec<String> = wanted.get(&domain).map(|s| s.iter().cloned().collect()).unwrap_or_default();
        if crate::services::webserver::miraserve::set_apps(&domain, folders, wordpress.contains(&domain)).await? {
            changed += 1;
        }
    }
    if changed > 0 {
        nginx::reload_nginx().await?;
        tracing::info!(sites = changed, "index.php rule updated for sites with an installed app");
    }
    // (The panel's placeholder index.html stays when a site has an
    // index.php: MiraServe has a site index
    // order and the generator writes index.php first, as Nginx does.)
    Ok(changed)
}

/// MiraServe variant: apply the rule now, in the request that installed the
/// app (the background task would take up to its next round; until then
/// pretty URLs answered 404). Nothing to do on Nginx, where the task and
/// the installers' own includes cover it.
pub async fn reconcile_now(db: &PgPool) {
    if crate::services::webserver::is_miraserve() {
        if let Err(e) = reconcile_miraserve(db).await {
            tracing::warn!(error = %e, "could not apply the index.php rule right after the install");
        }
    }
}

/// The folders of every site that hold an installed app answering through
/// index.php (Nginx's `front-controller.conf` is [`snippet`] of them; also
/// the switch's check: webserver::foreign).
///
/// # Errors
/// A table cannot be read: an error is never read as "no apps" (that would
/// remove the index.php rules and MiraServe's WordPress preset of every
/// site).
pub async fn wanted_folders(db: &PgPool) -> Result<BTreeMap<String, BTreeSet<String>>, AppError> {
    let mut wanted: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for table in TABLES {
        let rows: Vec<(String, Option<String>)> =
            sqlx::query_as(&format!("SELECT d.domain, i.path FROM {table} i JOIN domains d ON d.id = i.domain_id"))
                .fetch_all(db)
                .await?;
        for (domain, path) in rows {
            wanted.entry(domain).or_default().insert(path.unwrap_or_else(|| "/".to_owned()));
        }
    }
    Ok(wanted)
}

/// Make every site's include match its installed apps. Returns how many
/// includes changed. A change that breaks `nginx -t` is taken back.
pub async fn reconcile(db: &PgPool, paths: &PathsConfig) -> Result<usize, AppError> {
    if crate::services::webserver::is_miraserve() {
        return reconcile_miraserve(db).await;
    }
    let wanted = wanted_folders(db).await?;
    let domains: Vec<String> = sqlx::query_scalar("SELECT domain FROM domains").fetch_all(db).await?;
    let mut changed: Vec<(String, String)> = Vec::new();
    for domain in domains {
        let includes = nginx_includes::list_includes(paths, &domain).await.unwrap_or_default();
        let had = includes.iter().any(|s| s == SECTION);
        let want = wanted.get(&domain).map(|p| snippet(p, includes.iter().any(|s| s == "htaccess"))).unwrap_or_default();
        if want.is_empty() && !had {
            continue;
        }
        let current = if had { nginx_includes::read_include(paths, &domain, SECTION).await.unwrap_or_default() } else { String::new() };
        // A file to keep must be the exact text (the
        // switch's check lists any other text); nothing wanted and nothing
        // switch's check lists any other text); nothing wanted and nothing
        // there is nothing to do.
        let exact = !want.is_empty()
            && current == nginx_includes::managed_text(SECTION, &domain, &want)
            && crate::services::deploy_upload::panel_mode_ok(&format!("{}/{domain}/{SECTION}.conf", paths.nginx_snippets_dir));
        if exact || (want.is_empty() && body(&current).is_empty()) {
            continue;
        }
        nginx_includes::write_include_unchecked(paths, &domain, SECTION, &want).await?;
        changed.push((domain, current));
    }
    if changed.is_empty() {
        return Ok(0);
    }
    if let Err(e) = nginx::test_nginx_config().await {
        // Put back what was there: a site must never stop Nginx reloading.
        for (domain, previous) in &changed {
            let _ = nginx_includes::write_include_unchecked(paths, domain, SECTION, &body(previous)).await;
        }
        tracing::warn!(error = %e, "the index.php rule was not applied: nginx refused the configuration");
        return Err(e);
    }
    nginx::reload_nginx().await?;
    tracing::info!(sites = changed.len(), "index.php rule updated for sites with an installed app");
    Ok(changed.len())
}

/// The installed apps as one string: when it changes, the includes are
/// brought up to date.
async fn fingerprint(db: &PgPool) -> Result<String, AppError> {
    let mut all: Vec<String> = Vec::new();
    for table in TABLES {
        let rows: Vec<(String, Option<String>)> =
            sqlx::query_as(&format!("SELECT d.domain, i.path FROM {table} i JOIN domains d ON d.id = i.domain_id"))
                .fetch_all(db)
                .await?;
        all.extend(rows.into_iter().map(|(d, p)| format!("{d}{}", p.unwrap_or_default())));
    }
    all.sort();
    Ok(all.join("|"))
}

/// Background task: apply the rule at start (sites from before it existed)
/// and again whenever an app is installed, found or removed, whichever part
/// of the panel did it.
pub async fn run(db: PgPool, paths: PathsConfig) {
    let mut last: Option<String> = None;
    loop {
        // A database error: nothing is changed this round, and the next
        // round tries again.
        let now = fingerprint(&db).await.ok().filter(|now| last.as_deref() != Some(now.as_str()));
        if let Some(now) = now {
            match reconcile(&db, &paths).await {
                Ok(_) => last = Some(now),
                Err(AppError::Database(e)) => tracing::warn!(error = %e, "could not read the installed apps; the index.php rules are kept as they are"),
                Err(e) => {
                    tracing::warn!(error = %e, "could not update the index.php rule");
                    // Do not retry every few seconds on a broken config.
                    last = Some(now);
                }
            }
        }
        // The variant has no include written by the app installers
        // themselves: look more often there.
        let pause = if crate::services::webserver::is_miraserve() { 5 } else { 20 };
        tokio::time::sleep(std::time::Duration::from_secs(pause)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn root_app_gets_a_server_level_rule() {
        assert_eq!(snippet(&set(&["/"]), false), "try_files $uri $uri/ /index.php$is_args$args;\n");
        // Coexists with a converted .htaccess: its `location /` wins.
        assert_eq!(snippet(&set(&["/"]), true), "try_files $uri $uri/ /index.php$is_args$args;\n");
        assert_eq!(snippet(&set(&[""]), false), "try_files $uri $uri/ /index.php$is_args$args;\n");
    }

    #[test]
    fn sub_folder_app_gets_its_own_location() {
        let s = snippet(&set(&["/blog"]), false);
        assert_eq!(s, "location /blog/ {\n    try_files $uri $uri/ /blog/index.php$is_args$args;\n}\n");
        assert_eq!(snippet(&set(&["/blog"]), true), "", "a converted .htaccess may declare it already");
        let both = snippet(&set(&["/", "/shop/v2"]), false);
        assert!(both.contains("try_files $uri $uri/ /index.php$is_args$args;\n"));
        assert!(both.contains("location /shop/v2/ {"));
    }

    #[test]
    fn unsafe_paths_write_nothing() {
        assert_eq!(snippet(&set(&["/a b"]), false), "");
        assert_eq!(snippet(&set(&["/../etc"]), false), "");
        assert_eq!(snippet(&set(&["/x;}"]), false), "");
        assert_eq!(snippet(&BTreeSet::new(), false), "");
    }

    /// A database error is an error, never "no apps": nothing is written
    /// (no index.php rule and no WordPress preset is removed).
    #[tokio::test]
    async fn a_database_error_changes_no_rule() {
        let db = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(300))
            .connect_lazy("postgres://nobody@%2Fnonexistent-socket-dir:1/none")
            .unwrap();
        assert!(matches!(wanted_folders(&db).await, Err(AppError::Database(_))));
        assert!(fingerprint(&db).await.is_err());
        let paths = crate::config::PathsConfig::default();
        let _g = crate::sudo::RECORD_LOCK.lock().await;
        let (r, calls) = crate::sudo::record_sudo(reconcile(&db, &paths)).await;
        assert!(matches!(r, Err(AppError::Database(_))), "{r:?}");
        assert!(calls.is_empty(), "nothing written or removed: {calls:?}");
        assert_eq!(reconcile_miraserve(&db).await.err().map(|e| matches!(e, AppError::Database(_))), Some(true));
    }

    #[test]
    fn header_is_ignored_when_comparing() {
        assert_eq!(body("# Managed by Amira Solo — x\n# Do not edit manually\ntry_files a;\n"), "try_files a;");
    }
}
