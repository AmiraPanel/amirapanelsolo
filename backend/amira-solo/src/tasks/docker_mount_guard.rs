//! Bind-mount guard for panel-managed Docker containers.
//!
//! The panel re-validates every bind-mount source immediately before each
//! `docker start`/`restart`/rebuild it performs. Docker's own `--restart`
//! policies act without the panel: after a host reboot or a `dockerd`
//! restart the daemon respawns containers on its own and the kernel re-resolves
//! every mount source at that moment, without the panel's check.
//!
//! Once at startup and then hourly, this task re-runs
//! the same validation over every stored container that has bind mounts and
//! stops any container whose mounts no longer validate.
//!
//! Best-effort by design: every failure is logged and the sweep continues.

use sqlx::PgPool;
use std::time::Duration;

use crate::models::docker::DockerContainer;
use crate::services::docker;

/// Supervision tick: containers with bind mounts have no
/// dockerd restart policy (dockerd resolves the source path again on every
/// respawn); the panel restarts them, re-validating first.
const TICK_SECS: u64 = 30;
/// The full re-check of running containers: every this many ticks (hourly).
const SWEEP_EVERY: u64 = 120;

/// Path the sudoers rules anchor `docker` to; absent on installs without Docker.
const DOCKER_BINARY: &str = "/usr/bin/docker";

/// Run the guard forever: sweep at startup and hourly; supervise restarts
/// every 30 s.
pub async fn run(db: PgPool) {
    let mut interval = tokio::time::interval(Duration::from_secs(TICK_SECS));
    // A slow pass does not make the next ones burst.
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut tick: u64 = 0;
    let mut norestart_done = false;
    loop {
        interval.tick().await;
        tick += 1;

        if !std::path::Path::new(DOCKER_BINARY).exists() {
            tracing::debug!("Docker is not installed; skipping bind-mount guard sweep");
            continue;
        }

        // Until one pass succeeded.
        if !norestart_done {
            norestart_done = legacy_norestart().await;
        }
        if (tick - 1) % 10 == 0 {
            sweep_builders().await;
        }
        supervise(&db).await;
        // Compose stacks: `check` re-validates their binds and restarts the
        // exited services whose restart wish says so.
        crate::services::compose_stacks::sweep_bind_mounts(&db).await;
        if (tick - 1) % SWEEP_EVERY != 0 {
            continue;
        }
        if let Err(e) = sweep(&db).await {
            tracing::warn!(error = %e, "Docker bind-mount guard sweep failed");
        }
    }
}

/// Throwaway builders no live helper owns: at
/// the start, then every five minutes (and at the start of every build, in
/// the helper). Under a deadline of its own.
async fn sweep_builders() {
    let out = tokio::time::timeout(Duration::from_secs(120), crate::sudo::Sudo::new().args([docker::DOCKER_GUARD, "builders-sweep"]).output()).await;
    if let Ok(Ok(out)) = out {
        let removed = String::from_utf8_lossy(&out.stdout).lines().filter(|l| l.starts_with("REMOVED ")).count();
        if removed > 0 {
            tracing::warn!(removed, "left-over build containers of hosting accounts removed");
        }
    }
}

/// Once per start (the upgrade does it too), Docker's own
/// restart policy goes from every panel container with a host folder, so
/// dockerd never starts one past the pins; the supervision below (through
/// docker-guard start) is then the only thing that does.
async fn legacy_norestart() -> bool {
    match crate::sudo::Sudo::new().args([docker::DOCKER_GUARD, "legacy-norestart"]).output().await {
        Ok(out) if out.status.success() => {
            let changed = String::from_utf8_lossy(&out.stdout).lines().filter(|l| l.starts_with("NORESTART ")).count();
            if changed > 0 {
                tracing::warn!(changed, stderr = %String::from_utf8_lossy(&out.stderr), "containers with host folders were stopped and lost Docker's own restart policy: the panel recreates them pinned now (restarted once)");
            }
            true
        }
        Ok(out) => {
            tracing::warn!(stderr = %String::from_utf8_lossy(&out.stderr), "could not clear the Docker restart policies of host-bind containers (tried again in 30 s)");
            false
        }
        Err(e) => {
            tracing::warn!(error = %e, "could not clear the Docker restart policies of host-bind containers (tried again in 30 s)");
            false
        }
    }
}

/// Whether the row is still the supervision's: its account active, the row
/// running and not stopped by a suspension. Unknown is no.
async fn still_supervised(db: &PgPool, c: &DockerContainer) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM docker_containers c JOIN accounts a ON a.id = c.account_id \
          WHERE c.id = $1 AND c.status = 'running' AND a.status = 'active' AND NOT COALESCE(c.stopped_by_suspension, FALSE))",
    )
    .bind(c.id)
    .fetch_one(db)
    .await
    .unwrap_or(false)
}

/// Restart the panel's bind-mount containers that should be running but are
/// not (their restart policy is the panel's job), after re-validating every
/// mount. A container whose mounts no longer validate stays stopped.
async fn supervise(db: &PgPool) {
    // Active accounts only (a suspended account's containers stay stopped).
    let rows = sqlx::query_as::<_, DockerContainer>(
        "SELECT c.* FROM docker_containers c JOIN accounts a ON a.id = c.account_id \
          WHERE c.status = 'running' AND c.restart_policy <> 'no' AND a.status = 'active' \
            AND NOT COALESCE(c.stopped_by_suspension, FALSE)",
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();
    for container in rows {
        if !docker::container_has_bind_mounts(&container) {
            continue;
        }
        let docker_name = docker::docker_container_name(&container.name, container.account_id);
        if is_running(&docker_name).await {
            continue;
        }
        // The account and the row again, right before anything starts.
        if !still_supervised(db, &container).await {
            continue;
        }
        if let Err(reason) = docker::revalidate_container_mounts(db, &container).await {
            tracing::warn!(container = %container.name, %reason, "not restarting: a bind mount no longer validates");
            // The record says what happened (not "running").
            let _ = sqlx::query("UPDATE docker_containers SET status = 'stopped', updated_at = NOW() WHERE id = $1")
                .bind(container.id)
                .execute(db)
                .await;
            continue;
        }
        match crate::sudo::Sudo::new()
            .args([crate::services::docker::DOCKER_GUARD, "start", &docker_name])
            .output()
            .await
        {
            Ok(out) if out.status.success() => {
                tracing::info!(container = %container.name, "restarted a stopped bind-mount container (panel restart policy)");
            }
            Ok(out) if docker::unpinned_text(&String::from_utf8_lossy(&out.stderr)).is_some() && still_supervised(db, &container).await => {
                // Created before its folders were pinned:
                // the panel converts it itself — recreated
                // pinned from its stored definition, the same image, no
                // pull. Only when that fails is it left stopped for the
                // owner to rebuild (logged once: it is not "running" then).
                if let Err(e) = docker::convert_legacy_container(db, &container).await {
                    tracing::warn!(container = %container.name, error = %e, "a container created before pinning could not be converted: left stopped (rebuild it)");
                    let _ = sqlx::query("UPDATE docker_containers SET status = 'stopped', updated_at = NOW() WHERE id = $1")
                        .bind(container.id)
                        .execute(db)
                        .await;
                }
            }
            Ok(out) => tracing::warn!(container = %container.name, stderr = %String::from_utf8_lossy(&out.stderr),
                "panel restart of a bind-mount container failed"),
            Err(e) => tracing::warn!(container = %container.name, error = %e, "panel restart could not be spawned"),
        }
    }
}

/// Re-validate the bind mounts of every live container, stopping the unsafe ones.
async fn sweep(db: &PgPool) -> Result<(), sqlx::Error> {
    let containers = sqlx::query_as::<_, DockerContainer>(
        "SELECT * FROM docker_containers WHERE status NOT IN ('deleted', 'building', 'deploying')",
    )
    .fetch_all(db)
    .await?;

    for container in containers {
        if !docker::container_has_bind_mounts(&container) {
            continue;
        }

        let reason = match docker::revalidate_container_mounts(db, &container).await {
            Err(reason) => reason,
            Ok(()) => {
                // The stored paths still validate; what the running container
                // REALLY has mounted must be its pins (a path that validates
                // now is not proof of what was mounted).
                let docker_name = docker::docker_container_name(&container.name, container.account_id);
                if is_running(&docker_name).await {
                    if let Ok(out) = crate::sudo::Sudo::new()
                        .args([crate::services::docker::DOCKER_GUARD, "check-mounts", &docker_name])
                        .output()
                        .await
                    {
                        if !out.status.success() {
                            tracing::warn!(container = %container.name, stderr = %String::from_utf8_lossy(&out.stderr),
                                "a running container's mounts are not its pinned folders: stopped");
                            let _ = sqlx::query("UPDATE docker_containers SET status = 'stopped', updated_at = NOW() WHERE id = $1")
                                .bind(container.id)
                                .execute(db)
                                .await;
                        }
                    }
                }
                continue;
            }
        };

        let docker_name = docker::docker_container_name(&container.name, container.account_id);

        if !is_running(&docker_name).await {
            tracing::warn!(
                container = %container.name,
                account_id = %container.account_id,
                reason = %reason,
                "Container bind mount no longer validates; container is not running",
            );
            continue;
        }

        tracing::warn!(
            container = %container.name,
            account_id = %container.account_id,
            reason = %reason,
            "Stopping running container: bind-mount source no longer validates",
        );

        if !stop(&docker_name).await {
            continue;
        }

        if let Err(e) = sqlx::query(
            "UPDATE docker_containers SET status = 'stopped', updated_at = NOW() WHERE id = $1",
        )
        .bind(container.id)
        .execute(db)
        .await
        {
            tracing::warn!(
                error = %e,
                container = %container.name,
                "Failed to record stopped status after bind-mount guard stop",
            );
        }
    }

    Ok(())
}

/// Whether Docker reports the container as running. Any error means "no".
async fn is_running(docker_name: &str) -> bool {
    let output = crate::sudo::Sudo::new()
        .args([crate::services::docker::DOCKER_GUARD, "inspect", "-f", "{{.State.Running}}", docker_name])
        .output()
        .await;

    match output {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).trim() == "true",
        Ok(_) => false,
        Err(e) => {
            tracing::debug!(error = %e, container = %docker_name, "docker inspect failed");
            false
        }
    }
}

/// Stop a container. Returns whether Docker reported success.
async fn stop(docker_name: &str) -> bool {
    match crate::sudo::Sudo::new()
        .args([crate::services::docker::DOCKER_GUARD, "stop", docker_name])
        .output()
        .await
    {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            tracing::warn!(
                container = %docker_name,
                stderr = %String::from_utf8_lossy(&out.stderr),
                "docker stop failed in bind-mount guard",
            );
            false
        }
        Err(e) => {
            tracing::warn!(error = %e, container = %docker_name, "docker stop could not be spawned");
            false
        }
    }
}
