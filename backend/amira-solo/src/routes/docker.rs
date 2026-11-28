//! Docker container management route handlers.

use axum::extract::{Path, Query, State};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::docker::{
    CreateDockerContainerRequest, CreateDockerfileContainerRequest, DockerContainer,
    DockerContainerStats, DockerDeployEvent, DockerVolume, DockerWebhookInfo,
    SetupDockerGitDeployRequest, UpdateDockerContainerRequest,
};
use crate::models::AuthUser;
use crate::services::{crypto, docker};
use crate::state::AppState;

#[derive(Deserialize)]
pub struct LogsQuery {
    #[serde(default = "default_lines")]
    pub lines: u32,
}

fn default_lines() -> u32 {
    100
}

/// Query flags for `DELETE /docker/{id}`.
#[derive(Deserialize)]
pub struct DeleteContainerQuery {
    /// Also remove the container's **named** volumes when no other container
    /// references them. Defaults to false: named volumes are durable storage
    /// (a database's data directory, typically), so destroying them is opt-in.
    #[serde(default)]
    pub remove_volumes: bool,
}

/// Helper to get the encryption key from config.
fn get_encryption_key(state: &AppState) -> Result<[u8; 32], AppError> {
    let backup_config = state
        .config
        .backups
        .as_ref()
        .ok_or_else(|| AppError::Internal("backups section not configured".to_owned()))?;
    let enc_key = backup_config
        .encryption_key
        .as_ref()
        .ok_or_else(|| AppError::Internal("backups.encryption_key not configured".to_owned()))?;
    crypto::parse_encryption_key(enc_key)
}

/// Build the Docker container sub-router.
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(list_containers).post(create_container))
        .route("/stacks", get(list_compose_stacks))
        .route("/stacks/{id}", delete(delete_compose_stack))
        .route("/dockerfile", post(create_dockerfile_container))
        .route("/engine", get(engine_info))
        .route("/engine/prune", post(engine_prune))
        // Static segments are matched ahead of `/{id}`, so these do not
        // shadow (or get shadowed by) the container-id routes.
        .route("/volumes", get(list_volumes))
        .route("/volumes/{name}", delete(remove_volume))
        .route(
            "/{id}",
            get(get_container)
                .put(update_container)
                .delete(delete_container),
        )
        .route("/{id}/start", post(start_container))
        .route("/{id}/stop", post(stop_container))
        .route("/{id}/restart", post(restart_container))
        .route("/{id}/rebuild", post(rebuild_container))
        .route("/{id}/logs", get(get_logs))
        .route("/{id}/stats", get(get_stats))
        .route("/{id}/deploy", post(trigger_deploy))
        .route("/{id}/deploys", get(list_deploy_events))
        .route("/{id}/deploys/{event_id}", get(get_deploy_event))
        .route(
            "/{id}/git-deploy",
            get(get_webhook_info).post(setup_git_deploy),
        )
}

/// GET /docker — list all Docker containers for the authenticated user.
async fn list_containers(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<DockerContainer>>, AppError> {
    let containers = docker::with_live_states(docker::list_containers(&state.db, user.id).await?).await;
    Ok(Json(containers))
}

/// GET /docker/stacks — the account's Docker Compose stacks (deploy_compose).
async fn list_compose_stacks(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<crate::services::compose_stacks::ComposeStack>>, AppError> {
    Ok(Json(crate::services::compose_stacks::list(&state.db, user.id).await?))
}

/// DELETE /docker/stacks/{id} — `docker compose down` (named volumes kept).
async fn delete_compose_stack(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let stack = crate::services::compose_stacks::list(&state.db, user.id)
        .await?
        .into_iter()
        .find(|s| s.id == id)
        .ok_or(AppError::NotFound)?;
    let output = crate::services::compose_stacks::take_down(&state.db, &stack).await?;
    Ok(Json(serde_json::json!({ "removed": true, "project": stack.project_name, "output": output })))
}

/// GET /docker/engine — owner: Docker version, disk usage, update status.
async fn engine_info(
    user: AuthUser,
) -> Result<Json<crate::services::docker_engine::EngineInfo>, AppError> {
    if user.role != "admin" {
        return Err(AppError::Forbidden);
    }
    Ok(Json(crate::services::docker_engine::engine_info().await?))
}

#[derive(Deserialize)]
struct EnginePruneRequest {
    kind: crate::services::docker_engine::PruneKind,
}

/// POST /docker/engine/prune — owner: remove unused images, build cache or
/// networks (never containers or volumes).
async fn engine_prune(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Json(req): Json<EnginePruneRequest>,
) -> Result<Json<crate::services::docker_engine::PruneReport>, AppError> {
    if user.role != "admin" {
        return Err(AppError::Forbidden);
    }
    let report = crate::services::docker_engine::prune(req.kind).await;
    crate::services::audit::log_action(
        &state.db,
        Some(user.id),
        "docker_engine_prune",
        Some("docker"),
        None,
        Some(serde_json::json!({ "steps": report.steps })),
        None,
        None,
    )
    .await;
    Ok(Json(report))
}

/// POST /docker — create a new Docker container (image-based).
async fn create_container(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateDockerContainerRequest>,
) -> Result<Json<DockerContainer>, AppError> {
    let container = docker::create_container(&state.db, user.id, req).await?;
    Ok(Json(container))
}

/// POST /docker/dockerfile — create a Dockerfile-based container.
async fn create_dockerfile_container(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateDockerfileContainerRequest>,
) -> Result<Json<DockerContainer>, AppError> {
    let key = get_encryption_key(&state)?;
    let container = docker::create_dockerfile_container(
        &state.db,
        user.id,
        req,
        &key,
        state.docker_build_semaphore.clone(),
    )
    .await?;
    Ok(Json(container))
}

/// GET /docker/{id} — get a single Docker container.
async fn get_container(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<DockerContainer>, AppError> {
    let container = docker::with_live_state(docker::get_container(&state.db, id, user.id).await?).await;
    Ok(Json(container))
}

/// PUT /docker/{id} — update Docker container settings.
async fn update_container(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateDockerContainerRequest>,
) -> Result<Json<DockerContainer>, AppError> {
    let container = docker::update_container(&state.db, id, user.id, req).await?;
    Ok(Json(container))
}

/// DELETE /docker/{id}[?remove_volumes=true] — delete a Docker container.
async fn delete_container(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Query(q): Query<DeleteContainerQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    docker::delete_container(&state.db, id, user.id, q.remove_volumes, Some(&state.config.paths)).await?;
    crate::services::load_balancer::spawn_recheck_loopback_backends(state.db.clone(), state.config.paths.clone());
    Ok(Json(
        serde_json::json!({ "deleted": true, "volumes_removed": q.remove_volumes }),
    ))
}

/// GET /docker/volumes — the account's named Docker volumes.
async fn list_volumes(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<DockerVolume>>, AppError> {
    let volumes = docker::list_volumes(&state.db, user.id).await?;
    Ok(Json(volumes))
}

/// DELETE /docker/volumes/{name} — remove one named volume (409 if in use).
async fn remove_volume(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    docker::remove_volume(&state.db, user.id, &name).await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

/// POST /docker/{id}/start — start a container.
async fn start_container(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<DockerContainer>, AppError> {
    let container = docker::start_container(&state.db, id, user.id).await?;
    Ok(Json(container))
}

/// POST /docker/{id}/stop — stop a container.
async fn stop_container(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<DockerContainer>, AppError> {
    let container = docker::stop_container(&state.db, id, user.id).await?;
    Ok(Json(container))
}

/// POST /docker/{id}/restart — restart a container.
async fn restart_container(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<DockerContainer>, AppError> {
    let container = docker::restart_container(&state.db, id, user.id).await?;
    crate::services::domains::repair_site_of_container(&state.db, &state.config.paths, id).await;
    Ok(Json(container))
}

/// POST /docker/{id}/rebuild — rebuild (rm + create + start) a container.
/// For Dockerfile containers, triggers a build+deploy.
async fn rebuild_container(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<DockerContainer>, AppError> {
    let key = get_encryption_key(&state).ok();
    let container = docker::rebuild_container(
        &state.db,
        id,
        user.id,
        key.as_ref(),
        Some(state.docker_build_semaphore.clone()),
    )
    .await?;
    crate::services::domains::repair_site_of_container(&state.db, &state.config.paths, id).await;
    Ok(Json(container))
}

/// GET /docker/{id}/logs — get container logs.
async fn get_logs(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Query(query): Query<LogsQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    let logs = docker::get_logs(&state.db, id, user.id, query.lines).await?;
    Ok(Json(serde_json::json!({ "logs": logs })))
}

/// GET /docker/{id}/stats — get live container stats.
async fn get_stats(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<DockerContainerStats>, AppError> {
    let stats = docker::get_stats(&state.db, id, user.id).await?;
    Ok(Json(stats))
}

/// POST /docker/{id}/deploy — trigger a manual deploy for Dockerfile containers.
async fn trigger_deploy(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<DockerDeployEvent>, AppError> {
    let key = get_encryption_key(&state)?;
    let event = docker::trigger_docker_deploy(
        &state.db,
        id,
        user.id,
        "manual",
        None,
        None,
        &key,
        state.docker_build_semaphore.clone(),
    )
    .await?;
    Ok(Json(event))
}

/// GET /docker/{id}/deploys — list deploy events for a container.
async fn list_deploy_events(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<DockerDeployEvent>>, AppError> {
    let events = docker::list_docker_deploy_events(&state.db, id, user.id).await?;
    Ok(Json(events))
}

/// GET /docker/{id}/deploys/{event_id} — get a single deploy event.
async fn get_deploy_event(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, event_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<DockerDeployEvent>, AppError> {
    // Verify container ownership.
    docker::get_container(&state.db, id, user.id).await?;
    // Scope event lookup to this container to prevent cross-container info disclosure.
    let event = docker::get_docker_deploy_event(&state.db, id, event_id).await?;
    Ok(Json(event))
}

/// GET /docker/{id}/git-deploy — get webhook info for a Dockerfile container.
async fn get_webhook_info(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let info = docker::get_docker_webhook_info(&state.db, id, user.id).await?;
    Ok(Json(serde_json::json!(info)))
}

/// POST /docker/{id}/git-deploy — toggle deploy-on-push.
async fn setup_git_deploy(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<SetupDockerGitDeployRequest>,
) -> Result<Json<DockerWebhookInfo>, AppError> {
    let info = docker::setup_docker_git_deploy(&state.db, id, user.id, req).await?;
    Ok(Json(info))
}
