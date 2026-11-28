//! Load balancer route handlers.

use axum::extract::{Path, State};
use axum::Json;
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::load_balancer::*;
use crate::models::AuthUser;
use crate::services::{domains, load_balancer};
use crate::state::AppState;

/// GET /api/v1/domains/{id}/load-balancer — list load balancers for a domain.
pub async fn list_lbs(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<LoadBalancerWithBackends>>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let lbs = load_balancer::list_load_balancers(&state.db, id, domain.account_id).await?;
    Ok(Json(lbs))
}

/// POST /api/v1/domains/{id}/load-balancer — create a new load balancer.
pub async fn create_lb(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<CreateLoadBalancerRequest>,
) -> Result<Json<LoadBalancerWithBackends>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let lb = load_balancer::create_load_balancer(
        &state.db,
        domain.account_id,
        id,
        req,
        &domain.domain,
        &state.config.paths,
        user.role == "admin",
    )
    .await?;
    Ok(Json(lb))
}

/// GET /api/v1/domains/{id}/load-balancer/{lb_id} — get a single LB with backends.
pub async fn get_lb(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, lb_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<LoadBalancerWithBackends>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let lb = load_balancer::get_load_balancer(&state.db, lb_id, domain.account_id).await?;
    Ok(Json(lb))
}

/// PUT /api/v1/domains/{id}/load-balancer/{lb_id} — update a load balancer.
pub async fn update_lb(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, lb_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpdateLoadBalancerRequest>,
) -> Result<Json<LoadBalancerWithBackends>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let lb = load_balancer::update_load_balancer(
        &state.db,
        lb_id,
        domain.account_id,
        req,
        &domain.domain,
        &state.config.paths,
    )
    .await?;
    Ok(Json(lb))
}

/// DELETE /api/v1/domains/{id}/load-balancer/{lb_id} — delete a load balancer.
pub async fn delete_lb(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, lb_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    load_balancer::delete_load_balancer(
        &state.db,
        lb_id,
        domain.account_id,
        &domain.domain,
        &state.config.paths,
    )
    .await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

/// POST /api/v1/domains/{id}/load-balancer/{lb_id}/backends — add a backend.
pub async fn add_backend(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, lb_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<CreateLbBackendRequest>,
) -> Result<Json<LbBackend>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let backend = load_balancer::add_backend(
        &state.db,
        lb_id,
        domain.account_id,
        req,
        &domain.domain,
        &state.config.paths,
        user.role == "admin",
    )
    .await?;
    Ok(Json(backend))
}

/// PUT /api/v1/domains/{id}/load-balancer/{lb_id}/backends/{bid} — update a backend.
pub async fn update_backend(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, lb_id, bid)): Path<(Uuid, Uuid, Uuid)>,
    Json(req): Json<UpdateLbBackendRequest>,
) -> Result<Json<LbBackend>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let backend = load_balancer::update_backend(
        &state.db,
        bid,
        lb_id,
        domain.account_id,
        req,
        &domain.domain,
        &state.config.paths,
        user.role == "admin",
    )
    .await?;
    Ok(Json(backend))
}

/// DELETE /api/v1/domains/{id}/load-balancer/{lb_id}/backends/{bid} — remove a backend.
pub async fn remove_backend(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, lb_id, bid)): Path<(Uuid, Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    load_balancer::remove_backend(
        &state.db,
        bid,
        lb_id,
        domain.account_id,
        &domain.domain,
        &state.config.paths,
    )
    .await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

/// GET /api/v1/domains/{id}/load-balancer/{lb_id}/health — trigger health check.
pub async fn check_health(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, lb_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<Vec<LbBackend>>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let backends = load_balancer::check_health(&state.db, lb_id, domain.account_id).await?;
    Ok(Json(backends))
}
