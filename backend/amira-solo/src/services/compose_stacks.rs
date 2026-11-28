//! Docker Compose stacks deployed with `deploy_compose`.
//!
//! A stack is recorded when it starts, listed with the account's containers,
//! and brought down (`docker compose -p <project> down`, through the
//! root-owned docker-compose-up.sh wrapper) when it is removed, its app is
//! deleted, or its domain is deleted. Named volumes are kept.

use serde::Serialize;
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppError;

/// Root-owned compose wrapper (installer/solo/lib/sudoers.sh).
const COMPOSE_HELPER: &str = "/usr/local/lib/amira-solo/docker-compose-up.sh";

/// A recorded compose stack.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct ComposeStack {
    pub id: Uuid,
    pub account_id: Uuid,
    pub domain_id: Option<Uuid>,
    pub domain: String,
    pub project_name: String,
    pub project_dir: String,
    /// Column `sys_user`: `system_user` is a reserved word in PostgreSQL 16.
    #[sqlx(rename = "sys_user")]
    pub system_user: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Record (or refresh) a stack after a successful `up`. Its ports only grow
/// while the stack exists (`up` does not remove the containers of services
/// a redeploy left out, so their ports
/// are still in use): the stored ports are kept and the new ones added;
/// [`take_down`] frees them.
/// One operation at a time on a Compose project — deploy, redeploy,
/// removal — for the whole operation, from the claim to the end or the roll
/// back, so two deploys of one project cannot replace each other's port
/// claims. In the process (the panel is one),
/// so no database connection is held for it. Tried: a second operation is
/// refused (409), never queued.
pub fn try_lock_project(project_name: &str) -> Result<tokio::sync::OwnedMutexGuard<()>, AppError> {
    static PROJECTS: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<String, std::sync::Arc<tokio::sync::Mutex<()>>>>> =
        std::sync::LazyLock::new(Default::default);
    let lock = {
        let mut map = PROJECTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        // Forget the locks nobody holds or waits for (only this map refers to them).
        map.retain(|_, l| std::sync::Arc::strong_count(l) > 1);
        map.entry(project_name.to_owned()).or_default().clone()
    };
    lock.try_lock_owned().map_err(|_| AppError::Busy(PROJECT_BUSY))
}

/// Whether the stack's row says a deploy or removal is running
/// (`busy_since`), on the caller's connection. No process scan and no
/// expiry. The marker is cleared only by the operation's own
/// task when it ends, and at the panel's start for every stack
/// ([`clear_interrupted_markers`]).
///
/// A mark another panel process set is stale (the wall clock is not used:
/// it can be set back): each
/// mark carries the random token of the process that set it
/// (`busy_owner`); an earlier process's operations cannot still run — the
/// helpers die with its cgroup — and the token is not a tenant's to set. A
/// mark without a token (a build before the column) is stale too.
async fn marker_busy(conn: &mut sqlx::PgConnection, project_name: &str) -> Result<bool, AppError> {
    let busy: Option<bool> = sqlx::query_scalar("SELECT busy_since IS NOT NULL AND busy_owner IS NOT DISTINCT FROM $2 FROM compose_stacks WHERE project_name = $1")
        .bind(project_name)
        .bind(process_token())
        .fetch_optional(&mut *conn)
        .await?;
    Ok(busy == Some(true))
}

/// The stacks a deploy or removal of THIS process is working on (project,
/// since when): what a reboot would cut off (reboot_schedule). A mark older
/// than the helper's worst case with its default deadlines (60 min build and
/// pulls, 10 min up, the config and context steps) is not counted, so
/// updates and reboots never wait for ever; the mark itself stays for the
/// deploy's own end.
pub async fn busy_stacks(db: &PgPool) -> Result<Vec<(String, chrono::DateTime<chrono::Utc>)>, sqlx::Error> {
    match sqlx::query_as("SELECT project_name, busy_since FROM compose_stacks WHERE busy_since IS NOT NULL AND busy_owner IS NOT DISTINCT FROM $1 AND busy_since > NOW() - INTERVAL '3 hours' ORDER BY 2")
        .bind(process_token())
        .fetch_all(db)
        .await
    {
        Ok(rows) => Ok(rows),
        // A database before the busy columns: nothing can be busy.
        Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("42703") || e.code().as_deref() == Some("42P01") => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// This panel process's token ([`note_process_start`]); `None` in the CLI
/// and in unit tests that did not set one.
static PROCESS_TOKEN: std::sync::OnceLock<String> = std::sync::OnceLock::new();

fn process_token() -> Option<&'static str> {
    PROCESS_TOKEN.get().map(String::as_str)
}

/// At the panel's start, before any deploy or removal is accepted.
pub fn note_process_start() {
    let _ = PROCESS_TOKEN.set(hex::encode(rand::random::<[u8; 16]>()));
}

/// At the panel's start: no operation runs, so no stack is busy. The deploy
/// and removal helpers are the panel's own `sudo` children, in the
/// amira-solo unit's cgroup; the unit sets no KillMode (systemd's default,
/// `control-group`), so a stop, restart or crash of the panel kills every
/// one of them (SIGTERM, SIGKILL after the stop timeout) before the panel
/// starts again, and a reboot ends them too. Nothing else runs them.
pub async fn clear_interrupted_markers(db: &PgPool) {
    match sqlx::query("UPDATE compose_stacks SET busy_since = NULL WHERE busy_since IS NOT NULL").execute(db).await {
        Ok(r) if r.rows_affected() > 0 => tracing::warn!(stacks = r.rows_affected(), "Docker Compose deployments were interrupted by the panel's restart; deploy those stacks again"),
        Ok(_) => {}
        Err(e) => tracing::error!(error = %e, "the busy marks of interrupted Docker Compose deployments could not be cleared; those stacks refuse deploys until the panel starts again"),
    }
}

/// The deploy is over and the row stays.
async fn clear_marker(db: &PgPool, project_name: &str) {
    if let Err(e) = sqlx::query("UPDATE compose_stacks SET busy_since = NULL WHERE project_name = $1").bind(project_name).execute(db).await {
        tracing::warn!(project = project_name, error = %e, "the deploy marker of a stack could not be cleared (the panel's next start clears it)");
    }
}

/// A deploy's busy mark, cleared on EVERY way out of the deploy task — an
/// error, a failed `record` after a successful `up`, a panic. It owns the
/// project's lock and lets it go only after the mark is cleared, so the
/// next deploy's mark is never the one cleared.
pub struct BusyMark {
    db: PgPool,
    project: String,
    lock: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl BusyMark {
    #[must_use]
    pub fn new(db: PgPool, project: &str, lock: tokio::sync::OwnedMutexGuard<()>) -> Self {
        Self { db, project: project.to_owned(), lock: Some(lock) }
    }
}

impl Drop for BusyMark {
    fn drop(&mut self) {
        let (db, project, lock) = (self.db.clone(), std::mem::take(&mut self.project), self.lock.take());
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                // Tried until it works (PostgreSQL may be away for a
                // moment), the project's lock held
                // meanwhile: 1 s, 2 s, … up to 30 s between tries.
                let mut wait = std::time::Duration::from_secs(1);
                while !try_clear_marker(&db, &project).await {
                    tokio::time::sleep(wait).await;
                    wait = (wait * 2).min(std::time::Duration::from_secs(30));
                }
                drop(lock);
            });
        }
    }
}

/// One attempt of [`clear_marker`]; `true` when it is cleared.
async fn try_clear_marker(db: &PgPool, project_name: &str) -> bool {
    #[cfg(test)]
    if CLEAR_FAILS.load(std::sync::atomic::Ordering::SeqCst) > 0 {
        CLEAR_FAILS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        return false;
    }
    match tokio::time::timeout(
        std::time::Duration::from_secs(10),
        sqlx::query("UPDATE compose_stacks SET busy_since = NULL WHERE project_name = $1").bind(project_name).execute(db),
    )
    .await
    {
        Ok(Ok(_)) => true,
        Ok(Err(e)) => {
            tracing::warn!(project = project_name, error = %e, "the busy mark of a stack could not be cleared yet; trying again");
            false
        }
        Err(_) => false,
    }
}

// Tests: the next N clears fail (PostgreSQL away).
#[cfg(test)]
pub(crate) static CLEAR_FAILS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// What a second operation on a stack is told (409).
pub const PROJECT_BUSY: &str = "Another deployment or removal of this Docker Compose stack is running; try again when it has finished.";

/// A stack's row as it was before [`claim_ports`], for [`release_claim`].
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ClaimedBefore {
    account_id: Uuid,
    domain_id: Option<Uuid>,
    domain: String,
    project_dir: String,
    sys_user: String,
    host_ports: Vec<i32>,
}

/// Claim a Compose deploy's host ports BEFORE anything starts:
/// under the port-claims lock, only for this short
/// step, the ports are checked (`local_proxy::refuse_compose_ports`) and
/// written to the stack's row, which `local_proxy::set` checks. The build,
/// the pulls and `up` then run without any server-wide lock. Returns the
/// row as it was (a redeploy), for [`release_claim`].
#[allow(clippy::too_many_arguments)]
pub async fn claim_ports(
    db: &PgPool,
    config: &crate::config::Config,
    account_id: Uuid,
    domain_id: Option<Uuid>,
    domain: &str,
    project_name: &str,
    project_dir: &str,
    system_user: &str,
    host_ports: &[i32],
) -> Result<Option<ClaimedBefore>, AppError> {
    claim_ports_and_services(db, config, account_id, domain_id, domain, project_name, project_dir, system_user, host_ports, None).await.map(|(b, _)| b)
}

/// The service count a stack's row had before a deploy that did not run
/// (or failed): put back.
pub async fn restore_services(db: &PgPool, project_name: &str, had: i32) {
    let _ = sqlx::query("UPDATE compose_stacks SET services = $2 WHERE project_name = $1").bind(project_name).bind(had).execute(db).await;
}

/// The stack's service count after a deploy that ran.
pub async fn set_services(db: &PgPool, project_name: &str, count: i32) {
    let _ = sqlx::query("UPDATE compose_stacks SET services = $2 WHERE project_name = $1").bind(project_name).bind(count).execute(db).await;
}

/// The services a Compose deploy reserves against the plan's container
/// limit.
pub struct ServicesClaim<'a> {
    pub count: i32,
    pub max_containers: i32,
    pub plan_name: &'a str,
    /// A conversion: the stack's own services are never refused.
    pub converting: bool,
}

/// [`claim_ports`], and with `services` the stack's service count reserved
/// in its row under the containers' creation lock: the account's single
/// containers, the other stacks' services and these count against the plan.
/// Only services the stack did not have before are refused (an existing
/// stack above the limit is converted, recovered and redeployed as it is).
#[allow(clippy::too_many_arguments)]
pub async fn claim_ports_and_services(
    db: &PgPool,
    config: &crate::config::Config,
    account_id: Uuid,
    domain_id: Option<Uuid>,
    domain: &str,
    project_name: &str,
    project_dir: &str,
    system_user: &str,
    host_ports: &[i32],
    services: Option<ServicesClaim<'_>>,
) -> Result<(Option<ClaimedBefore>, i32), AppError> {
    // ONE transaction on ONE connection: the domain's app lock and the port
    // claims (tried: busy is 409), the checks and the row.
    // The caller holds the project's lock.
    let domain_id = domain_id.ok_or_else(|| AppError::Validation("a Compose stack needs its website".to_owned()))?;
    let mut tx = crate::services::local_proxy::try_claim(db, domain_id, true).await?;
    crate::services::local_proxy::refuse_set_on(&mut tx, domain_id).await?;
    crate::services::local_proxy::refuse_compose_ports(&mut tx, config, host_ports).await?;
    // A deploy of this stack still running, also one a panel before a
    // restart started (its marker): refused.
    if marker_busy(&mut tx, project_name).await? {
        return Err(AppError::Busy(PROJECT_BUSY));
    }
    let before: Option<ClaimedBefore> = sqlx::query_as(
        "SELECT account_id, domain_id, domain, project_dir, sys_user, COALESCE(host_ports, '{}') AS host_ports FROM compose_stacks WHERE project_name = $1",
    )
    .bind(project_name)
    .fetch_optional(&mut *tx)
    .await?;
    // The name is this domain's stack, or nobody's (`--remove-orphans`
    // works by project name, so a name is never shared between domains).
    if let Some(b) = &before {
        if let Some(why) = foreign_project_refusal(b, account_id, domain_id, domain) {
            return Err(AppError::Conflict(why));
        }
    }
    let mut had: i32 = 0;
    if let Some(sc) = &services {
        sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(crate::services::docker::DOCKER_CREATION_LOCK_ID).execute(&mut *tx).await?;
        // A row from before 1.30 (0: not known) keeps what it has.
        had = match &before {
            Some(_) => sqlx::query_scalar("SELECT services FROM compose_stacks WHERE project_name = $1").bind(project_name).fetch_one(&mut *tx).await?,
            None => 0,
        };
        let grows = !sc.converting && !(before.is_some() && had == 0) && sc.count > had;
        if grows && sc.max_containers > 0 {
            let others = crate::services::docker::account_container_count(&mut tx, account_id, Some(project_name)).await?;
            if others + i64::from(sc.count) > i64::from(sc.max_containers) {
                return Err(AppError::Conflict(format!(
                    "Docker container limit of the plan {} reached ({} containers): this stack's {} service(s) would make {}.",
                    sc.plan_name,
                    sc.max_containers,
                    sc.count,
                    others + i64::from(sc.count)
                )));
            }
        }
    }
    // A redeploy keeps its old ports claimed too until it has run.
    let mut ports: Vec<i32> = before.as_ref().map(|b| b.host_ports.clone()).unwrap_or_default();
    let new: Vec<i32> = host_ports.iter().copied().filter(|p| !ports.contains(p)).collect();
    crate::services::local_proxy::refuse_taken_compose_ports(&mut tx, project_name, system_user, &new).await?;
    ports.extend(new);
    let others: i64 = sqlx::query_scalar("SELECT COALESCE(SUM(cardinality(host_ports)), 0)::bigint FROM compose_stacks WHERE account_id = $1 AND project_name <> $2")
        .bind(account_id)
        .bind(project_name)
        .fetch_one(&mut *tx)
        .await?;
    if let Some(why) = port_cap_refusal(ports.len(), usize::try_from(others).unwrap_or(usize::MAX)) {
        return Err(AppError::Validation(why));
    }
    sqlx::query(
        "INSERT INTO compose_stacks (account_id, domain_id, domain, project_name, project_dir, sys_user, host_ports, busy_since, busy_owner) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, NOW(), $8) \
         ON CONFLICT (project_name) DO UPDATE SET host_ports = EXCLUDED.host_ports, busy_since = NOW(), busy_owner = EXCLUDED.busy_owner, updated_at = NOW()",
    )
    .bind(account_id)
    .bind(Some(domain_id))
    .bind(domain)
    .bind(project_name)
    .bind(project_dir)
    .bind(system_user)
    .bind(&ports)
    .bind(process_token())
    .execute(&mut *tx)
    .await?;
    if let Some(sc) = &services {
        // Reserved now; a deploy that does not run puts the row back
        // (release_claim, with the count it had).
        sqlx::query("UPDATE compose_stacks SET services = GREATEST(services, $2) WHERE project_name = $1")
            .bind(project_name)
            .bind(sc.count)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok((before, had))
}

/// The refusal when the project row `b` belongs to another account or
/// domain (a row from before domain ids: by its domain text). Pure.
fn foreign_project_refusal(b: &ClaimedBefore, account_id: Uuid, domain_id: Uuid, domain: &str) -> Option<String> {
    let same = b.account_id == account_id
        && match b.domain_id {
            Some(d) => d == domain_id,
            None => b.domain.eq_ignore_ascii_case(domain),
        };
    (!same).then(|| "This Docker Compose project name belongs to another website's stack: nothing was changed. Deploy again (a new name is chosen), or remove the other stack.".to_owned())
}

/// Host ports one stack may publish (the
/// root helper takes at most 200 ports per site file).
pub const MAX_STACK_PORTS: usize = 32;
/// Host ports all of an account's stacks may publish together.
pub const MAX_ACCOUNT_STACK_PORTS: usize = 128;

/// The refusal when a stack would hold `stack` ports (its old ones kept
/// until it has run, and the new ones) and the account's other stacks
/// `others`. A stack already over the cap is refused on redeploy, never cut.
/// Pure.
#[must_use]
pub fn port_cap_refusal(stack: usize, others: usize) -> Option<String> {
    if stack > MAX_STACK_PORTS {
        return Some(format!(
            "A Docker Compose stack may publish at most {MAX_STACK_PORTS} host ports; this one would hold {stack} (a redeploy keeps every port an earlier deploy published: they are freed only when the stack is removed). Publish fewer ports, or remove the stack (that frees all its ports) and deploy it again."
        ));
    }
    (stack + others > MAX_ACCOUNT_STACK_PORTS).then(|| {
        format!("An account's Docker Compose stacks may publish at most {MAX_ACCOUNT_STACK_PORTS} host ports together; with this one they would hold {}. Remove a stack (that frees all its ports) or publish fewer ports.", stack + others)
    })
}

/// After a failed `up` (see `deploy_compose`): a new stack (`fresh`) is
/// brought down and its claim removed; a redeploy keeps its row. Returns a
/// note for the error the caller shows.
pub async fn after_failed_up(db: &PgPool, project_name: &str, system_user: &str, fresh: bool, before: Option<ClaimedBefore>) -> String {
    if !fresh {
        // Every port it claimed stays (a surviving container may publish
        // it). Ports of an existing stack
        // only grow: they are released when the stack is removed.
        let _ = before;
        clear_marker(db, project_name).await;
        return " (the stack's earlier containers may still run: it stays listed; free its ports by removing it: MCP docker_remove with container_name set to the stack's project or domain, or the API DELETE /api/v1/docker/stacks/{id})".to_owned();
    }
    match run_down(project_name, system_user).await {
        Ok(_) => {
            release_claim(db, project_name, before).await;
            " (what had started was brought down)".to_owned()
        }
        Err(e) => {
            clear_marker(db, project_name).await;
            tracing::error!(project = project_name, error = %e, "a failed compose deploy could not be brought down; its row keeps the ports claimed");
            " (what had started could not be brought down: the stack stays listed with its ports; remove it with MCP docker_remove (container_name = the stack's project or domain) or the API DELETE /api/v1/docker/stacks/{id})".to_owned()
        }
    }
}

async fn run_down(project_name: &str, system_user: &str) -> Result<String, AppError> {
    let now = chrono::Utc::now();
    let stack = ComposeStack {
        id: Uuid::nil(),
        account_id: Uuid::nil(),
        domain_id: None,
        domain: String::new(),
        project_name: project_name.to_owned(),
        project_dir: String::new(),
        system_user: system_user.to_owned(),
        created_at: now,
        updated_at: now,
    };
    run_verb(&stack, "down").await
}

/// Undo [`claim_ports`] for a deploy that stopped before `up` ran: the row
/// as it was, or none.
pub async fn release_claim(db: &PgPool, project_name: &str, before: Option<ClaimedBefore>) {
    let r = match before {
        Some(b) => sqlx::query(
            "UPDATE compose_stacks SET account_id = $2, domain_id = $3, domain = $4, project_dir = $5, sys_user = $6, host_ports = $7, busy_since = NULL, updated_at = NOW() WHERE project_name = $1",
        )
        .bind(project_name)
        .bind(b.account_id)
        .bind(b.domain_id)
        .bind(&b.domain)
        .bind(&b.project_dir)
        .bind(&b.sys_user)
        .bind(&b.host_ports)
        .execute(db)
        .await,
        None => sqlx::query("DELETE FROM compose_stacks WHERE project_name = $1").bind(project_name).execute(db).await,
    };
    if let Err(e) = r {
        tracing::error!(project = project_name, error = %e, "the port claim of a Compose deploy that did not run could not be taken back");
    }
}

pub async fn record(
    db: &PgPool,
    account_id: Uuid,
    domain_id: Option<Uuid>,
    domain: &str,
    project_name: &str,
    project_dir: &str,
    system_user: &str,
    host_ports: &[i32],
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO compose_stacks (account_id, domain_id, domain, project_name, project_dir, sys_user, host_ports) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT (project_name) DO UPDATE SET account_id = EXCLUDED.account_id, \
           domain_id = EXCLUDED.domain_id, domain = EXCLUDED.domain, \
           project_dir = EXCLUDED.project_dir, sys_user = EXCLUDED.sys_user, \
           host_ports = ARRAY(SELECT DISTINCT p FROM unnest(COALESCE(compose_stacks.host_ports, '{}') || EXCLUDED.host_ports) AS p ORDER BY p), \
           busy_since = NULL, updated_at = NOW()",
    )
    .bind(account_id)
    .bind(domain_id)
    .bind(domain)
    .bind(project_name)
    .bind(project_dir)
    .bind(system_user)
    .bind(host_ports)
    .execute(db)
    .await?;
    // A redeploy may have dropped ports a load balancer still points at.
    crate::services::load_balancer::recheck_loopback_backends_soon(db);
    Ok(())
}

/// The account's stacks.
pub async fn list(db: &PgPool, account_id: Uuid) -> Result<Vec<ComposeStack>, AppError> {
    Ok(sqlx::query_as::<_, ComposeStack>(
        "SELECT * FROM compose_stacks WHERE account_id = $1 ORDER BY domain, project_name",
    )
    .bind(account_id)
    .fetch_all(db)
    .await?)
}

/// The account's stack named by its project name or its domain.
/// [`find`] for a caller: an admin finds any account's stack.
pub async fn find_for(db: &PgPool, user: &crate::models::AuthUser, name: &str) -> Result<Option<ComposeStack>, AppError> {
    if user.role == "admin" {
        return Ok(sqlx::query_as::<_, ComposeStack>(
            "SELECT * FROM compose_stacks WHERE project_name = $1 OR domain = $1 ORDER BY updated_at DESC LIMIT 1",
        )
        .bind(name)
        .fetch_optional(db)
        .await?);
    }
    find(db, user.id, name).await
}

/// The confirmation preview of removing a stack (MCP docker_remove /
/// delete_app named by the stack's project or domain).
pub fn removal_preview(stack: &ComposeStack, ports: &[i32]) -> serde_json::Value {
    serde_json::json!({
        "compose_project": stack.project_name,
        "domain": stack.domain,
        "host_ports": ports,
        "what_happens": "docker compose down for this stack (named volumes are kept); its host ports are free afterwards",
    })
}

/// A stack's claimed host ports.
pub async fn host_ports(db: &PgPool, stack: &ComposeStack) -> Vec<i32> {
    sqlx::query_scalar::<_, Vec<i32>>("SELECT COALESCE(host_ports, '{}') FROM compose_stacks WHERE id = $1").bind(stack.id).fetch_optional(db).await.ok().flatten().unwrap_or_default()
}

pub async fn find(db: &PgPool, account_id: Uuid, name: &str) -> Result<Option<ComposeStack>, AppError> {
    Ok(sqlx::query_as::<_, ComposeStack>(
        "SELECT * FROM compose_stacks WHERE account_id = $1 AND (project_name = $2 OR domain = $2) \
         ORDER BY updated_at DESC LIMIT 1",
    )
    .bind(account_id)
    .bind(name)
    .fetch_optional(db)
    .await?)
}

/// `docker compose -p <project> <verb>` (down / stop / start) through the
/// wrapper; returns compose's output.
async fn run_verb(stack: &ComposeStack, verb: &str) -> Result<String, AppError> {
    crate::services::system_user::validate_username(&stack.system_user)?;
    let out = crate::sudo::Sudo::new()
        .args([
            "--non-interactive",
            COMPOSE_HELPER,
            verb,
            stack.project_name.as_str(),
            stack.system_user.as_str(),
        ])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("docker compose {verb}: {e}")))?;
    let log = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
    .trim()
    .to_owned();
    if !out.status.success() {
        return Err(AppError::SystemCommand(format!(
            "docker compose {verb} failed for {}: {log}",
            stack.project_name
        )));
    }
    Ok(log)
}

/// Periodic bind-mount sweep (tasks::docker_mount_guard): every recorded
/// stack's containers are re-checked by the root helper (`check`), which
/// stops a stack whose bind source is no longer a symlink-free folder in the
/// owner's home. Returns the projects that were stopped.
pub async fn sweep_bind_mounts(db: &PgPool) -> Vec<String> {
    // Active accounts only (the check restarts exited services, which a
    // suspended account's stack must not get).
    let stacks = match sqlx::query_as::<_, ComposeStack>(
        "SELECT s.* FROM compose_stacks s JOIN accounts a ON a.id = s.account_id \
          WHERE a.status = 'active' AND NOT COALESCE(s.stopped_by_suspension, FALSE) ORDER BY s.project_name",
    )
        .fetch_all(db)
        .await
    {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "compose bind-mount sweep: cannot list stacks");
            return Vec::new();
        }
    };
    let mut stopped = Vec::new();
    for stack in stacks {
        // Never during a deploy or removal of the stack (between a new pin
        // and the recreate the check would stop a valid
        // redeploy): the deploy's own lock, and its busy mark (a deploy of
        // another panel process, or one this lock no longer covers).
        // A stack waiting for (or in) its conversion is the converter's.
        if converter_owns(stack.id) {
            continue;
        }
        let Ok(_project) = try_lock_project(&stack.project_name) else { continue };
        let busy: bool = sqlx::query_scalar("SELECT s.busy_since IS NOT NULL OR a.status <> 'active' OR COALESCE(s.stopped_by_suspension, FALSE) FROM compose_stacks s JOIN accounts a ON a.id = s.account_id WHERE s.id = $1")
            .bind(stack.id)
            .fetch_optional(db)
            .await
            .ok()
            .flatten()
            .unwrap_or(true);
        if busy {
            continue;
        }
        match run_verb(&stack, "check").await {
            Ok(log) if log.lines().any(|l| l.starts_with("STOPPED ")) => {
                // Logged once per state change, not at every sweep.
                if note_state(&stack.project_name, "stopped") {
                    tracing::warn!(project = %stack.project_name, %log, "compose stack stopped: a bind-mount source no longer validates");
                    // One alert for the owner and the administrator.
                    let _ = sqlx::query("INSERT INTO alerts (alert_type, severity, message, metadata) VALUES ('docker', 'warning', $1, $2)")
                        .bind(format!(
                            "The Docker Compose stack of {} was stopped: one of its host folders is not the folder it was deployed with (or no longer passes the checks). Put it back, or deploy the stack again.",
                            stack.domain
                        ))
                        .bind(serde_json::json!({ "project": stack.project_name, "account_id": stack.account_id }))
                        .execute(db)
                        .await;
                }
                stopped.push(stack.project_name.clone());
            }
            Ok(log) => {
                // Each container the check leaves down, with its reason, once.
                for left in log.lines().filter_map(|l| l.strip_prefix("LEFT ")) {
                    let mut it = left.splitn(3, ' ');
                    let (_, cid, why) = (it.next(), it.next().unwrap_or(""), it.next().unwrap_or(""));
                    if note_state(&format!("{} {cid}", stack.project_name), "left") {
                        tracing::info!(project = %stack.project_name, container = cid, reason = why, "a container of a stack is left stopped");
                    }
                }
                // Another account's container with this stack's labels:
                // ignored by the helper, logged once.
                for line in log.lines().filter(|l| l.starts_with("FOREIGN ")) {
                    if note_state(&format!("{} {line}", stack.project_name), "foreign") {
                        tracing::warn!(project = %stack.project_name, detail = line, "a container of another account carries this stack's labels: ignored");
                    }
                }
                let stopped_legacy = format!("REDEPLOY {} stopped ", stack.project_name);
                if log.lines().any(|l| l.starts_with(&stopped_legacy)) {
                    // Deployed before pinning and not running: the panel
                    // converts it (spawn_legacy_converter).
                    if let Ok(mut q) = LEGACY_STOPPED.lock() {
                        q.insert(stack.id);
                    }
                    note_state(&stack.project_name, "legacy");
                } else if note_state(&stack.project_name, "ok") {
                    tracing::info!(project = %stack.project_name, "compose stack bind mounts valid again");
                }
            }
            Err(e) => {
                if note_state(&stack.project_name, "check-failed") {
                    tracing::warn!(project = %stack.project_name, error = %e, "compose bind-mount check failed");
                }
            }
        }
    }
    stopped
}

/// The last state the sweep logged per stack; `true` when `state` is new
/// (the first "ok" of a stack is not news).
fn note_state(project: &str, state: &str) -> bool {
    static SEEN: std::sync::Mutex<std::collections::BTreeMap<String, String>> = std::sync::Mutex::new(std::collections::BTreeMap::new());
    let Ok(mut seen) = SEEN.lock() else { return true };
    match seen.insert(project.to_owned(), state.to_owned()) {
        Some(old) => old != state,
        None => state != "ok",
    }
}

/// Stacks deployed before pinning that the sweep found not running.
static LEGACY_STOPPED: std::sync::Mutex<std::collections::BTreeSet<Uuid>> = std::sync::Mutex::new(std::collections::BTreeSet::new());
/// Stacks whose conversion runs now or waits for its next try, with when
/// the converter first took them.
static CONVERTING: std::sync::Mutex<std::collections::BTreeMap<Uuid, std::time::Instant>> = std::sync::Mutex::new(std::collections::BTreeMap::new());

/// How long a conversion that keeps meeting a busy stack is tried again;
/// then it takes the real-failure path (an alert).
const BUSY_RETRY_CAP: std::time::Duration = std::time::Duration::from_secs(30 * 60);

/// Whether the converter has the stack (queued, or taken less than the
/// retry cap and one conversion deadline ago: never longer).
fn converter_owns(id: Uuid) -> bool {
    LEGACY_STOPPED.lock().map(|q| q.contains(&id)).unwrap_or(false)
        || CONVERTING.lock().map(|c| c.get(&id).is_some_and(|t| t.elapsed() < BUSY_RETRY_CAP + CONVERT_DEADLINE)).unwrap_or(false)
}

/// A refusal because something else holds the stack, the website or the
/// port claims for the moment: not a failed conversion. By the typed
/// variant only, never by the text of an error (a compose file's own error
/// can carry any sentence). Pure.
fn busy_refusal(e: &AppError) -> bool {
    matches!(e, AppError::Busy(_))
}

/// The wait before try `attempt` (1, 2, …) of a conversion that met a busy
/// stack: 15 s doubling, at most 5 minutes. Pure.
fn retry_delay(attempt: u32) -> std::time::Duration {
    std::time::Duration::from_secs((15u64 << attempt.saturating_sub(1).min(5)).min(300))
}

/// Every minute, each stack deployed before
/// pinning that the sweep found not running is converted by the panel — the
/// owner's own deploy again (its `docker-compose.yml` and `.env`, read as
/// the owner, sanitized and checked as every deploy), pinned, building and
/// pulling nothing. One that meets a busy stack (a sweep, a deploy, a port
/// change) is tried again with back-off until it runs. One that cannot be
/// converted (a real failure) is tried once per panel
/// start and the owner gets one alert to redeploy it.
pub fn spawn_legacy_converter(state: std::sync::Arc<crate::state::AppState>) {
    tokio::spawn(async move {
        let tried: std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<Uuid>>> = std::sync::Arc::default();
        let attempts: std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<Uuid, (u32, std::time::Instant)>>> = std::sync::Arc::default();
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            tick.tick().await;
            let ids: Vec<Uuid> = match LEGACY_STOPPED.lock() {
                Ok(mut q) => std::mem::take(&mut *q).into_iter().collect(),
                Err(_) => continue,
            };
            for id in ids {
                if !tried.lock().map(|mut t| t.insert(id)).unwrap_or(false) {
                    continue;
                }
                // Each conversion in a task of its own, with a deadline of
                // the panel's own, so one account's stack cannot hold up the
                // loop that converts every account's stacks.
                let (state, tried, attempts) = (state.clone(), tried.clone(), attempts.clone());
                if let Ok(mut c) = CONVERTING.lock() {
                    c.entry(id).or_insert_with(std::time::Instant::now);
                }
                tokio::spawn(async move {
                // Active accounts only. A stack skipped
                // here was not tried: `tried` lets it go again (it is
                // converted after an unsuspend).
                let Ok(Some(stack)) = sqlx::query_as::<_, ComposeStack>("SELECT s.* FROM compose_stacks s JOIN accounts a ON a.id = s.account_id WHERE s.id = $1 AND a.status = 'active' AND NOT COALESCE(s.stopped_by_suspension, FALSE)").bind(id).fetch_optional(&state.db).await else {
                    if let Ok(mut c) = CONVERTING.lock() {
                        c.remove(&id);
                    }
                    if let Ok(mut t) = tried.lock() {
                        t.remove(&id);
                    }
                    return;
                };
                let mut converted = match tokio::time::timeout(CONVERT_DEADLINE, convert_legacy_stack(&state, &stack)).await {
                    Ok(r) => r,
                    Err(_) => Err(AppError::SystemCommand(format!("the conversion did not finish within {} minutes", CONVERT_DEADLINE.as_secs() / 60))),
                };
                let first_busy = attempts.lock().ok().and_then(|a| a.get(&id).map(|(_, t)| *t));
                if busy_refusal(converted.as_ref().err().unwrap_or(&AppError::NotFound)) && first_busy.is_some_and(|t| t.elapsed() >= BUSY_RETRY_CAP) {
                    converted = Err(AppError::Conflict(format!("the stack stayed busy for {} minutes", BUSY_RETRY_CAP.as_secs() / 60)));
                }
                match converted {
                    // A converted stack stays in `tried`: one still queued by a
                    // sweep during its conversion is not converted again.
                    Ok(()) => tracing::info!(project = %stack.project_name, "a stack deployed before pinning was converted (redeployed pinned, same images)"),
                    // Busy (a sweep, a deploy, a port change): tried again
                    // with back-off until it runs; no alert.
                    Err(e) if busy_refusal(&e) => {
                        let n = attempts.lock().map(|mut a| {
                            let e = a.entry(id).or_insert((0u32, std::time::Instant::now()));
                            e.0 += 1;
                            e.0
                        }).unwrap_or(1);
                        let wait = retry_delay(n);
                        tracing::info!(project = %stack.project_name, attempt = n, wait_s = wait.as_secs(), "the conversion of a stack deployed before pinning met a busy stack: tried again");
                        tokio::time::sleep(wait).await;
                        if let Ok(mut t) = tried.lock() {
                            t.remove(&id);
                        }
                        if let Ok(mut q) = LEGACY_STOPPED.lock() {
                            q.insert(id);
                        }
                    }
                    // The account is not active (suspended during the
                    // conversion: the deploy refuses right before up):
                    // deferred, not a failure: no alert,
                    // and tried again once the account is active.
                    Err(_) if !account_is_active(&state.db, stack.account_id).await => {
                        tracing::info!(project = %stack.project_name, "the conversion of a stack deployed before pinning is deferred: its account is not active");
                        if let Ok(mut t) = tried.lock() {
                            t.remove(&id);
                        }
                    }
                    Err(e) => {
                        tracing::warn!(project = %stack.project_name, error = %e, "a stack deployed before pinning could not be converted: the owner is asked to redeploy it");
                        let _ = sqlx::query("INSERT INTO alerts (alert_type, severity, message, metadata) VALUES ('docker', 'warning', $1, $2)")
                            .bind(format!(
                                "The Docker Compose stack of {} was deployed before Amira Solo pinned the folders it mounts, and the panel could not convert it ({e}): deploy it again.",
                                stack.domain
                            ))
                            .bind(serde_json::json!({ "project": stack.project_name, "account_id": stack.account_id }))
                            .execute(&state.db)
                            .await;
                    }
                }
                // Done (converted or failed): the next panel start tries a
                // failed one again; a retry keeps its first time.
                let retrying = LEGACY_STOPPED.lock().map(|q| q.contains(&id)).unwrap_or(false);
                if !retrying {
                    if let Ok(mut c) = CONVERTING.lock() {
                        c.remove(&id);
                    }
                    if let Ok(mut a) = attempts.lock() {
                        a.remove(&id);
                    }
                }
                });
            }
        }
    });
}

/// Whether the account is active now (unknown: no).
async fn account_is_active(db: &PgPool, account_id: Uuid) -> bool {
    sqlx::query_scalar::<_, bool>("SELECT status = 'active' FROM accounts WHERE id = $1")
        .bind(account_id)
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

/// The panel's own deadline on one conversion: the helper's worst case
/// without builds or pulls (its `up` deadline) and the reads before it.
const CONVERT_DEADLINE: std::time::Duration = std::time::Duration::from_secs(15 * 60);

async fn convert_legacy_stack(state: &std::sync::Arc<crate::state::AppState>, stack: &ComposeStack) -> Result<(), AppError> {
    let (email, role): (String, String) = sqlx::query_as("SELECT email, role FROM accounts WHERE id = $1").bind(stack.account_id).fetch_one(&state.db).await?;
    let read = |name: &str| {
        let path = format!("{}/{name}", stack.project_dir);
        let user = stack.system_user.clone();
        async move {
            // The panel's own deadline too, independent of the helper's `timeout`.
            let out = tokio::time::timeout(
                std::time::Duration::from_secs(40),
                crate::sudo::Sudo::new()
                    .args(["--non-interactive", "-u", &user, "timeout", "-k", "5", "30", "head", "-c", "262145", "--", &path])
                    .output(),
            )
            .await
            .map_err(|_| AppError::SystemCommand(format!("reading {path} did not finish")))?
            .map_err(|e| AppError::SystemCommand(format!("read {path}: {e}")))?;
            Ok::<Option<String>, AppError>(out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned()))
        }
    };
    let yaml = read("docker-compose.yml").await?.ok_or_else(|| AppError::NotFoundMsg("its docker-compose.yml is not there any more".to_owned()))?;
    let mut args = serde_json::json!({ "domain": stack.domain, "compose_yaml": yaml });
    if let Some(env) = read(".env").await? {
        args["files"] = serde_json::json!({ ".env": env });
    }
    let user = crate::models::AuthUser { id: stack.account_id, email, role, is_api_key: false, api_key_id: None, api_permissions: None };
    crate::mcp::tools::deploy::convert_compose_stack(args, &user, state).await.map(|_| ())
}

/// Suspension: stop the account's stacks and mark them, so unsuspend starts
/// exactly those. Best effort per stack.
pub async fn stop_for_suspension(db: &PgPool, account_id: Uuid) -> Vec<String> {
    // Stop each stack, mark the
    // ones stopped. The ones that could not be stopped are returned for the
    // suspension's answer, its audit entry and an alert (no retry).
    let stacks = list(db, account_id).await.unwrap_or_default();
    let mut not_stopped = Vec::new();
    for stack in stacks {
        // A deploy of it runs (its lock or mark): it may start after this
        // stop, so it is named.
        let deploying = try_lock_project(&stack.project_name).is_err()
            || sqlx::query_scalar::<_, bool>("SELECT busy_since IS NOT NULL FROM compose_stacks WHERE id = $1").bind(stack.id).fetch_optional(db).await.ok().flatten().unwrap_or(false);
        if deploying {
            not_stopped.push(stack.project_name.clone());
        }
        match run_verb(&stack, "stop").await {
            Ok(_) => {
                let _ = sqlx::query("UPDATE compose_stacks SET stopped_by_suspension = TRUE WHERE id = $1")
                    .bind(stack.id)
                    .execute(db)
                    .await;
            }
            Err(e) => {
                tracing::warn!(error = %e, project = %stack.project_name, "could not stop a suspended account's stack");
                if !deploying {
                    not_stopped.push(stack.project_name.clone());
                }
            }
        }
    }
    not_stopped
}

/// Unsuspend: start again what [`stop_for_suspension`] stopped (as in
/// 1.29.0).
pub async fn start_after_suspension(db: &PgPool, account_id: Uuid) {
    let stacks = sqlx::query_as::<_, ComposeStack>(
        "UPDATE compose_stacks SET stopped_by_suspension = FALSE \
         WHERE account_id = $1 AND stopped_by_suspension RETURNING *",
    )
    .bind(account_id)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    for stack in stacks {
        if let Err(e) = run_verb(&stack, "start").await {
            tracing::warn!(error = %e, project = %stack.project_name, "could not start a stack after unsuspend");
        }
    }
}

/// `docker compose -p <project> down` through the wrapper, then forget it:
/// the only way a stack's ports are freed (a redeploy only adds ports, see
/// [`record`]). Refused (409) while a deploy of the stack runs.
pub async fn take_down(db: &PgPool, stack: &ComposeStack) -> Result<String, AppError> {
    // In a task of its own: a request that
    // goes away does not end the removal half way; the task ends it and lets
    // the stack's lock go itself.
    let (db, stack) = (db.clone(), stack.clone());
    tokio::spawn(async move { take_down_now(&db, &stack).await })
        .await
        .map_err(|e| AppError::Internal(format!("the stack removal task failed: {e}")))?
}

async fn take_down_now(db: &PgPool, stack: &ComposeStack) -> Result<String, AppError> {
    let _project = try_lock_project(&stack.project_name)?;
    let mut conn = db.acquire().await?;
    let busy = marker_busy(&mut conn, &stack.project_name).await?;
    drop(conn);
    if busy {
        return Err(AppError::Busy(PROJECT_BUSY));
    }
    let log = run_verb(stack, "down").await?;
    // The site is written back before the row (and with it the stack's
    // ports) goes: rewrite, activation and the row's removal (its
    // ports) under the domain's lock.
    let remove_row = || async {
        sqlx::query("DELETE FROM compose_stacks WHERE id = $1").bind(stack.id).execute(db).await?;
        Ok::<(), AppError>(())
    };
    if let Some(did) = stack.domain_id {
        let ports: Vec<i32> = sqlx::query_scalar("SELECT unnest(host_ports) FROM compose_stacks WHERE id = $1").bind(stack.id).fetch_all(db).await?;
        let ports: Vec<u16> = ports.into_iter().filter_map(|p| u16::try_from(p).ok()).collect();
        crate::services::site_backends::detach_and_release(db, &crate::services::nginx::known_paths(), did, &ports, remove_row).await.map_err(|e| {
            AppError::Conflict(format!("The stack was taken down, but its website could not be written back to its files yet ({e}); remove it again."))
        })?;
    } else {
        remove_row().await?;
    }
    // Its host ports are free now (containers down, row gone — the re-check
    // reads the row, so it must run after the DELETE): a load balancer
    // pointing at them must not reach whatever takes them next.
    crate::services::load_balancer::recheck_loopback_backends_soon(db);
    Ok(log)
}

/// Bring down every stack of a domain (domain deletion). A stack that cannot
/// be brought down — busy with a deploy, or `down` failed — stops the
/// deletion: everything stays for a retry (the stack's row is its port
/// claim, and it must not go while its containers run).
pub async fn take_down_for_domain(db: &PgPool, domain_id: Uuid) -> Result<(), AppError> {
    let stacks = match sqlx::query_as::<_, ComposeStack>(
        "SELECT * FROM compose_stacks WHERE domain_id = $1",
    )
    .bind(domain_id)
    .fetch_all(db)
    .await
    {
        Ok(s) => s,
        Err(e) => return Err(e.into()),
    };
    for stack in stacks {
        if let Err(e) = take_down(db, &stack).await {
            tracing::warn!(project = %stack.project_name, error = %e, "compose stack of a deleted domain could not be brought down");
            return Err(AppError::Conflict(format!(
                "The Docker Compose stack {} of this website could not be removed ({e}); nothing was deleted. Try again when it is not being deployed.",
                stack.project_name
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod claim_tests {
    use super::*;

    /// A project row of another domain or account is
    /// refused, the domain's own row (also one from before domain ids) not.
    #[test]
    fn busy_conversions_are_retried_with_back_off() {
        assert!(busy_refusal(&AppError::Busy(PROJECT_BUSY)));
        assert!(busy_refusal(&AppError::Busy(crate::services::local_proxy::PORTS_BUSY)));
        // The sentence inside another error is not busy.
        assert!(!busy_refusal(&AppError::Validation(format!("unknown key {PROJECT_BUSY}"))));
        assert!(!busy_refusal(&AppError::Conflict(PROJECT_BUSY.to_owned())));
        assert!(!busy_refusal(&AppError::Conflict("the image nginx is not there any more".to_owned())));
        assert_eq!(retry_delay(1).as_secs(), 15);
        assert_eq!(retry_delay(2).as_secs(), 30);
        assert_eq!(retry_delay(9).as_secs(), 300);
    }

    #[test]
    fn a_project_of_another_domain_is_refused() {
        let (acc, dom) = (Uuid::new_v4(), Uuid::new_v4());
        let row = |a: Uuid, d: Option<Uuid>, text: &str| ClaimedBefore { account_id: a, domain_id: d, domain: text.to_owned(), project_dir: String::new(), sys_user: String::new(), host_ports: Vec::new() };
        assert!(foreign_project_refusal(&row(acc, Some(dom), "a-b980.example"), acc, dom, "a-b980.example").is_none());
        assert!(foreign_project_refusal(&row(acc, None, "A-B980.example"), acc, dom, "a-b980.example").is_none());
        assert!(foreign_project_refusal(&row(acc, Some(Uuid::new_v4()), "a-b980-example.cffccadd"), acc, dom, "a-b980.example").is_some());
        assert!(foreign_project_refusal(&row(acc, None, "a-b980-example.cffccadd"), acc, dom, "a-b980.example").is_some());
        assert!(foreign_project_refusal(&row(Uuid::new_v4(), Some(dom), "a-b980.example"), acc, dom, "a-b980.example").is_some());
    }
}
