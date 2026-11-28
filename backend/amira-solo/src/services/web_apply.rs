//! Apply a change of a site's web rules, or undo it in the database.
//!
//! A rule that is stored and then refused by the web server (a failed
//! check, a server that does not start) must not stay in the table: the
//! page would show it, and the next change of any rule would apply it. The
//! routes that store a rule and then apply it take a copy of the domain's
//! rows first; when the apply fails, the rows are put back exactly as they
//! were and the site's rules are written again from them.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock};

use sqlx::PgPool;
use tokio::sync::{Mutex, OwnedMutexGuard};
use uuid::Uuid;

use crate::error::AppError;

/// The tables a rule of the Redirects, Error pages and Hotlink pages lives
/// in; each has a `domain_id` column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleTable {
    Redirects,
    ErrorPages,
    Hotlink,
    /// The domain's PHP settings (an .htaccess import changes them).
    PhpSettings,
}

impl RuleTable {
    fn name(self) -> &'static str {
        match self {
            Self::Redirects => "url_redirects",
            Self::ErrorPages => "custom_error_pages",
            Self::Hotlink => "hotlink_protection",
            Self::PhpSettings => "domain_php_settings",
        }
    }
}

/// One change of a domain's web configuration at a time.
/// A change copies the rows, changes them, writes and
/// applies the site, and on a failure puts the copy back: with two changes
/// of one domain at once the second one's roll back would erase the first
/// one's commit. The lock is held from the copy to the end of the request
/// (the copy carries it); the .htaccess import and the domain's settings
/// take it too ([`domain_lock`]).
static DOMAIN_LOCKS: LazyLock<std::sync::Mutex<HashMap<Uuid, Arc<Mutex<()>>>>> = LazyLock::new(Default::default);

/// Wait for, and take, the domain's lock. Not re-entrant: a holder never
/// asks again (the copy holds it; the import and the settings take it
/// before anything else and never copy rows).
pub async fn domain_lock(domain_id: Uuid) -> OwnedMutexGuard<()> {
    let lock = {
        let mut map = DOMAIN_LOCKS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        // Locks nobody holds or waits for are dropped as the map grows.
        if map.len() > 1024 {
            map.retain(|_, l| Arc::strong_count(l) > 1);
        }
        Arc::clone(map.entry(domain_id).or_default())
    };
    lock.lock_owned().await
}

/// Every row of the domain in that table, exactly (all columns, also those
/// of later migrations the model does not name). It holds the domain's lock
/// until it is dropped.
#[derive(Debug, Clone)]
pub struct RowCopy {
    table: RuleTable,
    domain_id: Uuid,
    rows: serde_json::Value,
    _lock: Option<Arc<DomainGuard>>,
}

/// The domain's lock in this process AND across processes (a CLI import
/// and a panel request exclude each other), with
/// the maintenance lock shared. Held until dropped.
impl std::fmt::Debug for DomainGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DomainGuard")
    }
}

pub struct DomainGuard {
    _db: crate::services::maintenance::Held,
    _local: OwnedMutexGuard<()>,
    _maintenance: crate::services::maintenance::Held,
    #[cfg(test)]
    _counted: HeldCount,
}

pub async fn domain_lock_db(domain_id: Uuid) -> Result<DomainGuard, AppError> {
    let maintenance = crate::services::maintenance::shared().await?;
    let local = domain_lock(domain_id).await;
    let db = crate::services::maintenance::domain(domain_id).await?;
    Ok(DomainGuard { _db: db, _local: local, _maintenance: maintenance, #[cfg(test)] _counted: HeldCount::new() })
}

/// Tests: how many [`DomainGuard`]s are held now, and the most at once.
#[cfg(test)]
pub(crate) static GUARDS_HELD: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
pub(crate) static GUARDS_MAX: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
struct HeldCount;
#[cfg(test)]
impl HeldCount {
    fn new() -> Self {
        use std::sync::atomic::Ordering::SeqCst;
        let now = GUARDS_HELD.fetch_add(1, SeqCst) + 1;
        GUARDS_MAX.fetch_max(now, SeqCst);
        Self
    }
}
#[cfg(test)]
impl Drop for HeldCount {
    fn drop(&mut self) {
        GUARDS_HELD.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

pub async fn copy_rows(db: &PgPool, table: RuleTable, domain_id: Uuid) -> Result<RowCopy, AppError> {
    let lock = domain_lock_db(domain_id).await?;
    let sql = format!("SELECT COALESCE(jsonb_agg(to_jsonb(t)), '[]'::jsonb) FROM {} t WHERE domain_id = $1", table.name());
    let rows: serde_json::Value = sqlx::query_scalar(&sql).bind(domain_id).fetch_one(db).await?;
    Ok(RowCopy { table, domain_id, rows, _lock: Some(Arc::new(lock)) })
}

/// [`copy_rows`] for a caller that already holds the domain's lock
/// ([`domain_lock`] is not re-entrant).
pub async fn copy_rows_held(db: &PgPool, table: RuleTable, domain_id: Uuid) -> Result<RowCopy, AppError> {
    let sql = format!("SELECT COALESCE(jsonb_agg(to_jsonb(t)), '[]'::jsonb) FROM {} t WHERE domain_id = $1", table.name());
    let rows: serde_json::Value = sqlx::query_scalar(&sql).bind(domain_id).fetch_one(db).await?;
    Ok(RowCopy { table, domain_id, rows, _lock: None })
}

/// Put the domain's rows back as they were in the copy (one transaction).
pub async fn restore_rows(db: &PgPool, copy: &RowCopy) -> Result<(), AppError> {
    let table = copy.table.name();
    let mut tx = db.begin().await?;
    sqlx::query(&format!("DELETE FROM {table} WHERE domain_id = $1")).bind(copy.domain_id).execute(&mut *tx).await?;
    sqlx::query(&format!("INSERT INTO {table} SELECT * FROM jsonb_populate_recordset(NULL::{table}, $1)")).bind(&copy.rows).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

/// `outcome` is the result of writing the site's rules and reloading the
/// web server. On an error the rows go back to `copy`, `rewrite` writes the
/// site's rules again from them, and the restored configuration is
/// ACTIVATED and the site's presence in it checked (the records and the
/// running configuration must agree again). The original error is returned;
/// a failed restoration is logged loudly.
pub async fn undo_on_error<T, F, Fut>(db: &PgPool, copy: &RowCopy, domain: &str, outcome: Result<T, AppError>, rewrite: F) -> Result<T, AppError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<(), AppError>>,
{
    match outcome {
        Ok(v) => Ok(v),
        Err(e) => {
            if let Err(undo) = restore_rows(db, copy).await {
                tracing::error!("could not put the rows of {} back after a failed apply: {undo}", copy.table.name());
            } else if let Err(again) = rewrite().await {
                tracing::warn!("the rules of {} were put back in the database, but could not be written again: {again}", copy.table.name());
            } else if let Err(again) = reactivate(domain).await {
                tracing::error!(domain, "the restored configuration is not running: {again}");
            }
            Err(e)
        }
    }
}

/// The restored configuration into service, and the site in it.
pub async fn reactivate(domain: &str) -> Result<(), AppError> {
    crate::services::nginx::reload_nginx().await?;
    crate::services::webserver::ensure_site_served(domain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn one_change_of_a_domain_at_a_time() {
        let d = Uuid::new_v4();
        let first = domain_lock(d).await;
        // Another domain is not held up.
        let other = tokio::time::timeout(std::time::Duration::from_millis(200), domain_lock(Uuid::new_v4())).await;
        assert!(other.is_ok());
        // The same domain waits until the first change is done.
        let waiting = tokio::spawn(async move { domain_lock(d).await; });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!waiting.is_finished(), "a second change ran while the first held the domain");
        drop(first);
        tokio::time::timeout(std::time::Duration::from_secs(2), waiting).await.expect("the second change runs after the first").unwrap();
    }

    #[test]
    fn only_the_rule_tables() {
        assert_eq!(RuleTable::Redirects.name(), "url_redirects");
        assert_eq!(RuleTable::ErrorPages.name(), "custom_error_pages");
        assert_eq!(RuleTable::Hotlink.name(), "hotlink_protection");
        assert_eq!(RuleTable::PhpSettings.name(), "domain_php_settings");
    }
}
