//! What a website is sent to, from the database.
//!
//! The rule: a site may proxy to `127.0.0.1:P` only while P is one of its
//! domain's own backends now — an app, a container, a Compose stack of the
//! domain, or its local-proxy setting. Removing a backend writes the site
//! back to what still serves it (an explicitly configured web backend —
//! never just any claimed port — else its files), under the domain's lock,
//! BEFORE the port is let go; a rewrite of a site whose proxy names no
//! current backend writes it as a files site.

use sqlx::PgPool;
use uuid::Uuid;

use crate::config::PathsConfig;
use crate::error::AppError;

/// The loopback ports the domain's own backends use now. A container of
/// the same account without a domain (published before 1.29.0 under its own
/// name) counts when the site's recorded kind names
/// its port.
pub async fn backend_ports(db: &PgPool, domain: &str) -> Result<Vec<u16>, sqlx::Error> {
    let mut ports: Vec<i32> = sqlx::query_scalar(
        "SELECT a.port FROM apps a JOIN domains d ON d.id = a.domain_id \
           WHERE d.domain = $1 AND a.status IS DISTINCT FROM 'deleted' AND a.port IS NOT NULL \
         UNION SELECT c.port FROM docker_containers c JOIN domains d ON d.id = c.domain_id \
           WHERE d.domain = $1 AND c.status IS DISTINCT FROM 'deleted' AND c.port IS NOT NULL \
         UNION SELECT c.port FROM docker_containers c JOIN domains d ON d.account_id = c.account_id JOIN web_proxy_sites w ON w.domain = d.domain AND w.port = c.port \
           WHERE d.domain = $1 AND c.domain_id IS NULL AND c.status IS DISTINCT FROM 'deleted' \
         UNION SELECT unnest(s.host_ports) FROM compose_stacks s JOIN domains d ON d.id = s.domain_id WHERE d.domain = $1",
    )
    .bind(domain.to_ascii_lowercase())
    .fetch_all(db)
    .await?;
    // The local proxy (a database before its migration has none).
    if let Ok(lp) = sqlx::query_scalar::<_, Option<i32>>(
        // Only the CONFIRMED port of a local proxy: a
        // pending target is not a backend until `set` / recovery activate it.
        // A rolled-back row (recovery_note): its own port.
        "SELECT CASE WHEN lp.recovery_note IS NOT NULL THEN lp.port WHEN lp.previous_port IS NOT NULL THEN lp.previous_port WHEN lp.activating THEN NULL ELSE lp.port END \
           FROM domain_local_proxies lp JOIN domains d ON d.id = lp.domain_id WHERE d.domain = $1 AND NOT lp.clearing",
    )
    .bind(domain.to_ascii_lowercase())
    .fetch_all(db)
    .await
    {
        ports.extend(lp.into_iter().flatten());
    }
    let mut out: Vec<u16> = ports.into_iter().filter_map(|p| u16::try_from(p).ok()).collect();
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// Whether a site that proxies to loopback `port` names none of its
/// domain's backends. Pure.
#[must_use]
pub fn orphaned(port: u16, backends: &[u16]) -> bool {
    !backends.contains(&port)
}

/// The loopback port the site is served from now (its Nginx file, or its
/// MiraServe record), if it proxies to one.
pub async fn served_port(paths: &PathsConfig, domain: &str) -> Option<u16> {
    #[cfg(test)]
    if let Some(p) = *SERVED_FOR_TESTS.lock().unwrap() {
        return Some(p);
    }
    if crate::services::webserver::is_miraserve() {
        return crate::services::webserver::miraserve::proxy_port_of(domain).await;
    }
    let available = format!("{}/{domain}.conf", paths.nginx_sites_available);
    // A suspended site's own file is the `.presuspend` copy (the
    // suspension page names no port).
    let text = match crate::services::nginx::sudo_read(&format!("{available}.presuspend")).await {
        Ok(t) => t,
        Err(_) => crate::services::nginx::sudo_read(&available).await.ok()?,
    };
    text.lines().find_map(|l| l.trim().strip_prefix("proxy_pass http://127.0.0.1:")?.strip_suffix(';')?.parse().ok())
}

/// The document root a files site is written with: the domain's own, else
/// the default one as [`detach`] writes it.
async fn files_root(db: &PgPool, paths: &PathsConfig, domain: &str) -> Option<String> {
    let (root, user) = sqlx::query_as::<_, (Option<String>, Option<String>)>(
        "SELECT d.document_root, a.system_username FROM domains d JOIN accounts a ON a.id = d.account_id WHERE d.domain = $1",
    )
    .bind(domain.to_ascii_lowercase())
    .fetch_optional(db)
    .await
    .ok()
    .flatten()?;
    root.or_else(|| user.map(|u| format!("{}/{u}/public_html/{}", paths.home_base, domain.to_ascii_lowercase())))
}

/// For a rewrite with no document root given: the domain's document root
/// when the site proxies to a loopback port that is none of its backends
/// (it is then written as a files site), else `None` (as before). A
/// database that cannot be asked changes nothing.
pub async fn root_for_orphaned_site(paths: &PathsConfig, domain: &str) -> Option<String> {
    let db = crate::services::webserver::panel_db()?;
    // A balancer is an explicit web backend of its domain (on MiraServe its
    // site's own record holds the first backend's port, which may be a
    // container of another domain). Its backends being down changes nothing.
    if has_live_balancer(db, domain).await != Some(false) {
        return None;
    }
    let port = served_port(paths, domain).await?;
    let backends = backend_ports(db, domain).await.ok()?;
    if !orphaned(port, &backends) {
        return None;
    }
    // A local-proxy row's ports are claims whatever its state:
    // a pending change's target, its port before, a clear's
    // port. Such a site is left as its file is (the local proxy's own
    // recovery settles it, with its checks). Unknown means leave it.
    let claimed: Result<bool, sqlx::Error> = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM domain_local_proxies lp JOIN domains d ON d.id = lp.domain_id \
           WHERE d.domain = $1 AND (lp.port = $2 OR lp.previous_port = $2))",
    )
    .bind(domain.to_ascii_lowercase())
    .bind(i32::from(port))
    .fetch_one(db)
    .await;
    match claimed {
        Ok(false) => {}
        Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("42P01") => {}
        _ => return None,
    }
    tracing::warn!(domain, port, "the site proxied to a port none of its apps or containers uses: written as a files site");
    files_root(db, paths, domain).await
}

/// The ports a website may be SENT TO when its backend goes away:
/// only the domain's explicitly configured web backends — its
/// confirmed local proxy (the administrator's setting), then a container
/// published on the domain (its web port), then an app of the domain. A
/// Compose stack's ports are claims, not web ports (a database or an admin
/// interface): never promoted. Preference order, no duplicates.
pub async fn web_backend_ports(db: &PgPool, domain_id: Uuid) -> Result<Vec<u16>, sqlx::Error> {
    let mut ports: Vec<i32> = Vec::new();
    if let Ok(lp) = sqlx::query_scalar::<_, Option<i32>>(
        "SELECT CASE WHEN recovery_note IS NOT NULL THEN port WHEN previous_port IS NOT NULL THEN previous_port WHEN activating THEN NULL ELSE port END \
           FROM domain_local_proxies WHERE domain_id = $1 AND NOT clearing",
    )
    .bind(domain_id)
    .fetch_all(db)
    .await
    {
        ports.extend(lp.into_iter().flatten());
    }
    ports.extend(
        sqlx::query_scalar::<_, i32>(
            "SELECT port FROM docker_containers WHERE domain_id = $1 AND status IS DISTINCT FROM 'deleted' AND port IS NOT NULL ORDER BY updated_at DESC NULLS LAST",
        )
        .bind(domain_id)
        .fetch_all(db)
        .await?,
    );
    ports.extend(
        sqlx::query_scalar::<_, i32>(
            "SELECT port FROM apps WHERE domain_id = $1 AND status IS DISTINCT FROM 'deleted' AND port IS NOT NULL ORDER BY updated_at DESC NULLS LAST",
        )
        .bind(domain_id)
        .fetch_all(db)
        .await?,
    );
    let mut out: Vec<u16> = Vec::new();
    for p in ports.into_iter().filter_map(|p| u16::try_from(p).ok()) {
        if !out.contains(&p) {
            out.push(p);
        }
    }
    Ok(out)
}

/// A backend of domain `domain_id` on `removed` ports is going away: under
/// the domain's lock (so two removals at once do not each take the
/// other for the survivor), the site is written to what still serves it (an
/// explicit web backend, else its files), the web server reloaded, and THEN
/// `release` lets the backend's row and ports go — all before the lock is
/// let go. When the reload fails the site file is put back and nothing is
/// released, so a retry sees the truth.
pub async fn detach_and_release<F, Fut>(db: &PgPool, paths: &PathsConfig, domain_id: Uuid, removed: &[u16], release: F) -> Result<(), AppError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<(), AppError>>,
{
    let _lock = crate::services::web_apply::domain_lock_db(domain_id).await?;
    detach_locked(db, paths, domain_id, removed).await?;
    release().await
}

async fn detach_locked(db: &PgPool, paths: &PathsConfig, domain_id: Uuid, removed: &[u16]) -> Result<(), AppError> {
    let domain = crate::services::domains::get_domain(db, domain_id).await?;
    // A balancer site is the balancer's (on
    // MiraServe its record holds the first backend's port); its own re-check
    // drops the removed backend.
    if has_live_balancer(db, &domain.domain).await != Some(false) {
        return Ok(());
    }
    let Some(port) = served_port(paths, &domain.domain).await else { return Ok(()) };
    if !removed.contains(&port) {
        return Ok(());
    }
    let others: Vec<u16> = web_backend_ports(db, domain_id).await?.into_iter().filter(|p| !removed.contains(p)).collect();
    let user: Option<String> = sqlx::query_scalar("SELECT system_username FROM accounts WHERE id = $1")
        .bind(domain.account_id)
        .fetch_optional(db)
        .await?
        .flatten();
    let user = user.ok_or_else(|| AppError::BadRequest("Account has no system user".to_owned()))?;
    let (cert, key) = match (domain.ssl_enabled, domain.ssl_cert_path.as_deref(), domain.ssl_key_path.as_deref()) {
        (Some(true), Some(c), Some(k)) => (Some(c), Some(k)),
        _ => (None, None),
    };
    let write = || async {
        match others.first() {
            Some(&other) => crate::services::nginx::create_proxy_server_block(paths, &domain.domain, other, cert, key).await,
            None => {
                let root = domain.document_root.clone().unwrap_or_else(|| format!("{}/{user}/public_html/{}", paths.home_base, domain.domain));
                let php = domain.php_version.clone().unwrap_or_else(|| "8.3".to_owned());
                crate::services::nginx::regenerate_server_block(paths, &domain.domain, &user, &php, Some(&root), cert, key, None).await
            }
        }
    };
    let now = others.first().copied();
    let applied = if crate::services::webserver::is_miraserve() {
        match write().await {
            Ok(()) => crate::services::nginx::reload_nginx().await,
            Err(e) => Err(e),
        }
    } else {
        // The site's files are put back when Nginx refuses them or does not
        // reload (the existing activated transaction): a retry then sees the
        // site still on the removed port, and nothing has been released.
        let touched = crate::services::nginx::site_txn_files(paths, &domain.domain).await;
        crate::services::nginx::config_txn_activated(&touched, write).await
    };
    if let Err(e) = applied {
        crate::services::webserver::record_site_kind(&domain.domain, Some(port)).await;
        return Err(e);
    }
    crate::services::webserver::record_site_kind(&domain.domain, now).await;
    Ok(())
}

/// Whether the domain has a load balancer that is not deleted (`None`: the
/// database could not say — then nothing is rewritten).
async fn has_live_balancer(db: &PgPool, domain: &str) -> Option<bool> {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM load_balancers l JOIN domains d ON d.id = l.domain_id WHERE d.domain = $1 AND l.status <> 'deleted')",
    )
    .bind(domain.to_ascii_lowercase())
    .fetch_one(db)
    .await
    .ok()
}

/// Whether the domain has a local-proxy row in any state (`None`: unknown).
async fn has_local_proxy_row(db: &PgPool, domain_id: Uuid) -> Option<bool> {
    match sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM domain_local_proxies WHERE domain_id = $1)").bind(domain_id).fetch_one(db).await {
        Ok(b) => Some(b),
        // A database before the local proxy's migration has none.
        Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("42P01") => Some(false),
        Err(_) => None,
    }
}

/// Migration 20261204000000's UPDATE, run again after the site-kind
/// backfill, without a balancer's domain (its site record names the first
/// backend's port).
const CONTAINER_DOMAIN_FILL: &str = "UPDATE docker_containers c
   SET domain_id = m.domain_id, updated_at = NOW()
  FROM (SELECT c2.id, MIN(d.id::text)::uuid AS domain_id
          FROM docker_containers c2
          JOIN web_proxy_sites w ON w.port = c2.port
          JOIN domains d ON d.domain = w.domain AND d.account_id = c2.account_id
         WHERE c2.domain_id IS NULL AND c2.status IS DISTINCT FROM 'deleted' AND c2.port IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM load_balancers l WHERE l.domain_id = d.id AND l.status <> 'deleted')
         GROUP BY c2.id
        HAVING COUNT(*) = 1) m
 WHERE c.id = m.id;";

/// At the panel's start (also after every upgrade): every site left
/// proxying to a port none of its backends uses is written as a files site
/// again. Best effort, one site at a time.
pub async fn mend_orphaned_sites(db: PgPool, config: crate::config::Config) {
    let paths = config.paths.clone();
    // What the mend reads first. The site-kind
    // backfill (a server upgraded from 1.28.x has no rows yet), then the
    // domain of pre-1.29 containers again (migration 20261204000000 matched
    // nothing before the backfill; a balancer's domain is never given to a
    // container), then the mend.
    crate::services::webserver::backfill_site_kinds(&config).await;
    if let Err(e) = sqlx::raw_sql(CONTAINER_DOMAIN_FILL).execute(&db).await {
        tracing::warn!(error = %e, "the domains of containers from before 1.29 could not be filled: the mend waits for the next start");
        return;
    }
    let rows: Vec<(Uuid, String)> = match sqlx::query_as("SELECT id, domain FROM domains ORDER BY domain").fetch_all(&db).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "orphaned proxy sites: the domains could not be read");
            return;
        }
    };
    let mut mended = 0;
    for (id, domain) in rows {
        // A site with a local-proxy row (a
        // pending change's port, a clear) is the local proxy's recovery's to
        // settle, never the mend's. Unknown is "leave it".
        if has_local_proxy_row(&db, id).await != Some(false) {
            continue;
        }
        if root_for_orphaned_site(&paths, &domain).await.is_none() {
            continue;
        }
        match crate::services::domains::repair_site_config(&db, &paths, id).await {
            Ok(_) => mended += 1,
            Err(e) => tracing::warn!(domain, error = %e, "a site proxying to a freed port could not be mended (repair it from its page)"),
        }
    }
    if mended > 0 {
        tracing::info!(sites = mended, "sites that proxied to a freed port are served from their files again");
    }
}

/// Tests: the port the site file names (sudo is recorded, not run).
#[cfg(test)]
pub(crate) static SERVED_FOR_TESTS: std::sync::Mutex<Option<u16>> = std::sync::Mutex::new(None);

#[cfg(test)]
mod tests {
    use super::*;

    /// A site proxying to its container's port is
    /// kept while the container is there; once it is gone the site is a
    /// files site again; removing the container writes the site back to
    /// another backend of the domain, else its files, before the row goes.
    #[tokio::test]
    #[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
    async fn db_a_removed_container_takes_its_port_out_of_the_site() {
        let url = std::env::var("LOCAL_PROXY_TEST_DATABASE_URL").expect("LOCAL_PROXY_TEST_DATABASE_URL");
        let db = PgPool::connect(&url).await.unwrap();
        crate::services::webserver::set_db(db.clone());
        let _g = crate::sudo::RECORD_LOCK.lock().await;
        let tag = Uuid::new_v4().simple().to_string();
        let user = format!("usr_sb{}", &tag[..8]);
        let account: Uuid = sqlx::query_scalar("INSERT INTO accounts (email, password_hash, username, system_username, status) VALUES ($1, 'x', $2, $2, 'active') RETURNING id")
            .bind(format!("{tag}@sb.test")).bind(&user).fetch_one(&db).await.unwrap();
        let domain = format!("{}-sb.test", &tag[..8]);
        let root = format!("/home/{user}/public_html/{domain}");
        let did: Uuid = sqlx::query_scalar("INSERT INTO domains (account_id, domain, document_root, php_version) VALUES ($1, $2, $3, '8.3') RETURNING id")
            .bind(account).bind(&domain).bind(&root).fetch_one(&db).await.unwrap();
        let port: i32 = 23000 + i32::try_from(Uuid::new_v4().as_u128() % 5000).unwrap();
        let container = |p: i32, name: String| {
            let db = db.clone();
            async move {
                sqlx::query_scalar::<_, Uuid>("INSERT INTO docker_containers (account_id, name, image, status, port, domain_id) VALUES ($1, $2, 'nginx', 'running', $3, $4) RETURNING id")
                    .bind(account).bind(name).bind(p).bind(did).fetch_one(&db).await.unwrap()
            }
        };
        let a = container(port, format!("a{}", &tag[..6])).await;
        *SERVED_FOR_TESTS.lock().unwrap() = u16::try_from(port).ok();
        let paths = PathsConfig::default();
        assert_eq!(root_for_orphaned_site(&paths, &domain).await, None, "its container is there: kept");
        // Another backend of the domain: the site goes there.
        let b = container(port + 1, format!("b{}", &tag[..6])).await;
        let (r, calls) = crate::sudo::record_sudo(detach_and_release(&db, &paths, did, &[u16::try_from(port).unwrap()], || async { Ok(()) })).await;
        r.unwrap();
        let flat: Vec<String> = calls.iter().map(|c| c.join(" ")).collect();
        assert!(flat.iter().any(|c| c.contains("config-put") && c.contains(&format!("{domain}.conf"))), "the site was written: {flat:?}");
        let kind = |db: PgPool, d: String| async move {
            sqlx::query_scalar::<_, i32>("SELECT port FROM web_proxy_sites WHERE domain = $1").bind(d).fetch_optional(&db).await.unwrap()
        };
        assert_eq!(kind(db.clone(), domain.clone()).await, Some(port + 1), "sent to the other backend");
        // A Compose stack's port (a database, say) is a
        // claim, not a web port: never the website's new backend.
        sqlx::query("INSERT INTO compose_stacks (account_id, domain_id, domain, project_name, project_dir, sys_user, host_ports) VALUES ($1, $2, $3, $4, '/x', $5, $6)")
            .bind(account).bind(did).bind(&domain).bind(format!("amira_{user}_{}", &tag[..8])).bind(&user).bind(vec![port - 100])
            .execute(&db).await.unwrap();
        *SERVED_FOR_TESTS.lock().unwrap() = u16::try_from(port + 1).ok();
        sqlx::query("UPDATE docker_containers SET status = 'deleted' WHERE id = $1").bind(a).execute(&db).await.unwrap();
        let (r, _) = crate::sudo::record_sudo(detach_and_release(&db, &paths, did, &[u16::try_from(port + 1).unwrap()], || async { Ok(()) })).await;
        r.unwrap();
        assert_eq!(kind(db.clone(), domain.clone()).await, None, "not the stack's port: the files site");
        *SERVED_FOR_TESTS.lock().unwrap() = u16::try_from(port).ok();
        sqlx::query("DELETE FROM compose_stacks WHERE domain_id = $1").bind(did).execute(&db).await.unwrap();
        // A failed reload puts the site back and releases
        // nothing (the row, and with it the port, stays for a retry).
        let released = std::sync::atomic::AtomicBool::new(false);
        let (r, _) = crate::sudo::record_sudo_failing("reload nginx", detach_and_release(&db, &paths, did, &[u16::try_from(port).unwrap()], || async {
            released.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }))
        .await;
        assert!(r.is_err() && !released.load(std::sync::atomic::Ordering::SeqCst), "a failed reload releases nothing: {r:?}");
        // No backend left: the files site, written with the domain's root.
        sqlx::query("UPDATE docker_containers SET status = 'deleted' WHERE id = ANY($1)").bind(vec![a, b]).execute(&db).await.unwrap();
        assert_eq!(root_for_orphaned_site(&paths, &domain).await.as_deref(), Some(root.as_str()), "orphaned: a files site");
        let (r, calls) = crate::sudo::record_sudo(detach_and_release(&db, &paths, did, &[u16::try_from(port).unwrap()], || async { Ok(()) })).await;
        r.unwrap();
        let flat: Vec<String> = calls.iter().map(|c| c.join(" ")).collect();
        assert!(flat.iter().any(|c| c.contains("config-put") && c.contains(&format!("{domain}.conf"))), "the site was written: {flat:?}");
        assert_eq!(kind(db.clone(), domain.clone()).await, None, "a files site: no proxy port recorded");
        *SERVED_FOR_TESTS.lock().unwrap() = None;
        sqlx::query("DELETE FROM docker_containers WHERE domain_id = $1").bind(did).execute(&db).await.unwrap();
        sqlx::query("DELETE FROM domains WHERE id = $1").bind(did).execute(&db).await.unwrap();
    }

    /// A container published before 1.29.0 under a
    /// name of its own has no domain; it is its site's backend all the same
    /// (same account, the port the site's recorded kind names), and the
    /// migration gives it its domain.
    #[tokio::test]
    #[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
    async fn db_a_legacy_container_without_a_domain_is_its_sites_backend() {
        let url = std::env::var("LOCAL_PROXY_TEST_DATABASE_URL").expect("LOCAL_PROXY_TEST_DATABASE_URL");
        let db = PgPool::connect(&url).await.unwrap();
        let tag = Uuid::new_v4().simple().to_string();
        let user = format!("usr_lg{}", &tag[..8]);
        let account: Uuid = sqlx::query_scalar("INSERT INTO accounts (email, password_hash, username, system_username, status) VALUES ($1, 'x', $2, $2, 'active') RETURNING id")
            .bind(format!("{tag}@lg.test")).bind(&user).fetch_one(&db).await.unwrap();
        let domain = format!("{}-lg.test", &tag[..8]);
        let did: Uuid = sqlx::query_scalar("INSERT INTO domains (account_id, domain, document_root, php_version) VALUES ($1, $2, '/x', '8.3') RETURNING id")
            .bind(account).bind(&domain).fetch_one(&db).await.unwrap();
        let port: i32 = 25000 + i32::try_from(Uuid::new_v4().as_u128() % 4000).unwrap();
        let cid: Uuid = sqlx::query_scalar("INSERT INTO docker_containers (account_id, name, image, status, port) VALUES ($1, $2, 'nginx', 'running', $3) RETURNING id")
            .bind(account).bind(format!("own{}", &tag[..6])).bind(port).fetch_one(&db).await.unwrap();
        sqlx::query("INSERT INTO web_proxy_sites (domain, port) VALUES ($1, $2)").bind(&domain).bind(port).execute(&db).await.unwrap();
        assert!(backend_ports(&db, &domain).await.unwrap().contains(&u16::try_from(port).unwrap()), "counted before the migration");
        sqlx::raw_sql(include_str!("../../migrations/20261204000000_container_domain_from_site.sql")).execute(&db).await.unwrap();
        let got: Option<Uuid> = sqlx::query_scalar("SELECT domain_id FROM docker_containers WHERE id = $1").bind(cid).fetch_one(&db).await.unwrap();
        assert_eq!(got, Some(did), "the migration gives it its domain");
        sqlx::query("DELETE FROM web_proxy_sites WHERE domain = $1").bind(&domain).execute(&db).await.unwrap();
        sqlx::query("DELETE FROM docker_containers WHERE id = $1").bind(cid).execute(&db).await.unwrap();
        sqlx::query("DELETE FROM domains WHERE id = $1").bind(did).execute(&db).await.unwrap();
    }

    #[test]
    fn a_port_is_orphaned_when_no_backend_uses_it() {
        assert!(super::orphaned(13000, &[]));
        assert!(super::orphaned(13000, &[13001, 3000]));
        assert!(!super::orphaned(13000, &[13000]));
    }
}
