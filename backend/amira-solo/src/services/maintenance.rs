//! Cross-process locks for changes of the web configuration. Both are
//! PostgreSQL advisory locks, so the panel,
//! its CLI (`amira-solo webserver import-htaccess`) and the switch script
//! see the same locks:
//!
//! - the MAINTENANCE lock: every writer holds it SHARED for the whole change
//!   (a changing API request, a record write, an apply); the switch between
//!   the web servers takes it EXCLUSIVE before its snapshot — it waits until
//!   the writers that hold it are done, and new ones get 423 until it ends;
//! - one lock PER DOMAIN, exclusive, around snapshot → change → apply →
//!   compensation of that domain.
//!
//! Each lock lives in a transaction of its own on a small pool of its own
//! (no request can starve the main pool); dropping the guard rolls the
//! transaction back, which releases the lock.

use std::sync::OnceLock;
use std::time::Duration;

use sqlx::postgres::{PgPool, PgPoolOptions};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::error::AppError;

/// `pg_advisory_lock(MAINTENANCE.0, MAINTENANCE.1)` — also in
/// installer/solo/switch-webserver.sh (SW_MAINT_KEY).
pub const MAINTENANCE: (i32, i32) = (0x414D_4952, 1);
/// Class of the per-domain locks; the key is `hashtext(<domain id>)`.
pub const DOMAIN_CLASS: i32 = 0x414D_4953;
/// The web server's records and configuration file: one writer at a time
/// across processes.
pub const WEB_CONFIG: (i32, i32) = (0x414D_4954, 0);

static POOL: OnceLock<PgPool> = OnceLock::new();

/// This process is the switch's own conversion (`amira-solo webserver
/// convert`, run by the switch that holds the maintenance lock
/// exclusively): it writes without the shared lock.
static SWITCH_CHILD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn set_switch_child() {
    SWITCH_CHILD.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// The lock pool, from the panel's pool (the same database). Called where
/// the panel or a CLI command makes its pool.
pub fn init(db: &PgPool) {
    let _ = POOL.get_or_init(|| PgPoolOptions::new().max_connections(16).acquire_timeout(Duration::from_secs(30)).connect_lazy_with((*db.connect_options()).clone()));
    let _ = CLAIM_POOL.get_or_init(|| {
        PgPoolOptions::new().max_connections(CLAIM_CONNECTIONS).acquire_timeout(Duration::from_secs(2)).connect_lazy_with((*db.connect_options()).clone())
    });
}

/// The pool of the website and port claims (`local_proxy::try_claim`), apart
/// from the lock pool: claims held for slow work can only fill their own
/// pool, never the connections every changing request needs; a claim that
/// finds it full is refused at once (2 s), as a busy website is.
static CLAIM_POOL: std::sync::OnceLock<PgPool> = std::sync::OnceLock::new();
/// Connections of [`CLAIM_POOL`].
pub const CLAIM_CONNECTIONS: u32 = 8;

/// See [`CLAIM_POOL`]. `None` before [`init`] (unit tests).
#[must_use]
pub fn claim_pool() -> Option<&'static PgPool> {
    CLAIM_POOL.get()
}

fn pool() -> Option<&'static PgPool> {
    POOL.get()
}

/// The pool lock holders take their connection from (this module's locks,
/// and the local proxy's claims): a holder's own queries then never wait
/// behind its lock's connection in the panel's pool. `None` before
/// [`init`] (unit tests).
#[must_use]
pub fn lock_pool() -> Option<&'static PgPool> {
    pool()
}

/// A held lock; dropping it releases the lock.
pub struct Held {
    _tx: Option<Transaction<'static, Postgres>>,
    shared: bool,
}

impl Held {
    /// Nothing held (no database: tests and the Nginx-only tools).
    #[must_use]
    pub fn none() -> Self {
        Self { _tx: None, shared: false }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if self.shared {
            release_shared();
        }
    }
}

const SWITCHING: &str = "The web server is being switched (Nginx ⇄ MiraServe). Changes are refused until it has finished — try again in a minute.";

/// The process's share of the maintenance lock: ONE transaction holds it
/// while any task of this process is inside a change (a count). A change
/// that calls another (a request that writes a record) never asks the
/// database again — which would fail once the switch is waiting — and the
/// switch gets its lock only when every change of every process is done.
static PROCESS_SHARE: std::sync::Mutex<(usize, Option<Transaction<'static, Postgres>>)> = std::sync::Mutex::new((0, None));

fn release_shared() {
    let tx = {
        let Ok(mut share) = PROCESS_SHARE.lock() else { return };
        share.0 = share.0.saturating_sub(1);
        if share.0 == 0 { share.1.take() } else { None }
    };
    drop(tx); // rolled back when its connection goes back: the lock is released
}

async fn try_share_tx(pool: &PgPool) -> Result<Option<Transaction<'static, Postgres>>, AppError> {
    let mut tx = pool.begin().await.map_err(|e| AppError::Unavailable(format!("the panel's lock could not be taken: {e}")))?;
    let ok: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock_shared($1, $2)").bind(MAINTENANCE.0).bind(MAINTENANCE.1).fetch_one(&mut *tx).await?;
    Ok(ok.then_some(tx))
}

/// The maintenance lock, shared, for a change that may run inside another
/// one of this process. Refused (423) only when this process holds no
/// share and a switch holds or waits for the lock.
pub async fn shared() -> Result<Held, AppError> {
    if SWITCH_CHILD.load(std::sync::atomic::Ordering::Relaxed) {
        return Ok(Held::none());
    }
    let Some(pool) = pool() else { return Ok(Held::none()) };
    {
        let mut share = PROCESS_SHARE.lock().map_err(|_| AppError::Internal("lock state".into()))?;
        if share.0 > 0 {
            share.0 += 1;
            return Ok(Held { _tx: None, shared: true });
        }
    }
    let tx = try_share_tx(pool).await?.ok_or_else(|| AppError::Locked(SWITCHING.to_owned()))?;
    let mut share = PROCESS_SHARE.lock().map_err(|_| AppError::Internal("lock state".into()))?;
    share.0 += 1;
    if share.1.is_none() {
        share.1 = Some(tx);
    }
    Ok(Held { _tx: None, shared: true })
}

/// The maintenance lock for a NEW change from outside (an API request): it
/// is refused while a switch holds or waits for the lock even when other
/// changes of this process are still running (they finish; no new one
/// starts — the switch drains them).
pub async fn shared_entry() -> Result<Held, AppError> {
    if SWITCH_CHILD.load(std::sync::atomic::Ordering::Relaxed) {
        return Ok(Held::none());
    }
    let Some(pool) = pool() else { return Ok(Held::none()) };
    // A fresh request: does the switch hold or wait for the lock?
    let probe = try_share_tx(pool).await?.ok_or_else(|| AppError::Locked(SWITCHING.to_owned()))?;
    let mut share = PROCESS_SHARE.lock().map_err(|_| AppError::Internal("lock state".into()))?;
    share.0 += 1;
    if share.1.is_none() {
        share.1 = Some(probe);
    }
    Ok(Held { _tx: None, shared: true })
}

/// One writer of MiraServe's records and configuration at a time, across
/// processes: load → check (one candidate file, the sudo rule names it) →
/// publish → activate → compensate. The panel and a CLI command changing
/// two different domains therefore never share a candidate or put a file
/// back over the other's change. Exclusive; waits up to 2
/// minutes. The switch's own conversion runs alone (the switch holds the
/// maintenance lock) and takes none.
pub async fn web_config() -> Result<Held, AppError> {
    if SWITCH_CHILD.load(std::sync::atomic::Ordering::Relaxed) {
        return Ok(Held::none());
    }
    let Some(pool) = pool() else { return Ok(Held::none()) };
    let mut tx = pool.begin().await.map_err(|e| AppError::Unavailable(format!("the web configuration's lock could not be taken: {e}")))?;
    sqlx::query("SET LOCAL lock_timeout = '120s'").execute(&mut *tx).await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1, $2)").bind(WEB_CONFIG.0).bind(WEB_CONFIG.1).execute(&mut *tx).await?;
    Ok(Held { _tx: Some(tx), shared: false })
}

/// One change of a domain at a time, across processes: the domain's lock,
/// exclusive (waits up to 2 minutes for another change of the same domain).
pub async fn domain(id: Uuid) -> Result<Held, AppError> {
    let Some(pool) = pool() else { return Ok(Held::none()) };
    let mut tx = pool.begin().await.map_err(|e| AppError::Unavailable(format!("the panel's lock could not be taken: {e}")))?;
    sqlx::query("SET LOCAL lock_timeout = '120s'").execute(&mut *tx).await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2))").bind(DOMAIN_CLASS).bind(id.to_string()).execute(&mut *tx).await?;
    Ok(Held { _tx: Some(tx), shared: false })
}
