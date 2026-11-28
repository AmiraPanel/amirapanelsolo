use axum::extract::{Path, State};
use axum::routing::get;
use axum::{Json, Router};
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::redirect::{CreateRedirectRequest, UpdateRedirectRequest, UrlRedirect};
use crate::models::AuthUser;
use crate::services::web_apply::{self, RuleTable};
use crate::services::{domains, nginx, redirects};
use crate::state::AppState;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(list_redirects).post(create_redirect))
        .route(
            "/{redirect_id}",
            get(get_redirect)
                .put(update_redirect)
                .delete(delete_redirect),
        )
}

async fn list_redirects(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(domain_id): Path<Uuid>,
) -> Result<Json<Vec<UrlRedirect>>, AppError> {
    let domain = domains::get_domain(&state.db, domain_id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }
    let result = redirects::list_redirects(&state.db, domain_id, domain.account_id).await?;
    Ok(Json(result))
}

async fn get_redirect(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((domain_id, redirect_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<UrlRedirect>, AppError> {
    let domain = domains::get_domain(&state.db, domain_id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }
    let redirect =
        redirects::get_redirect(&state.db, redirect_id, domain_id, domain.account_id).await?;
    Ok(Json(redirect))
}

/// Write the site's redirects and reload; on an error the domain's rows go
/// back to `copy` (see `services::web_apply`).
async fn apply(state: &AppState, copy: &web_apply::RowCopy, domain_id: Uuid, account_id: Uuid, domain: &str) -> Result<(), AppError> {
    let outcome = async {
        redirects::sync_redirects(&state.db, domain_id, account_id, &state.config.paths, domain).await?;
        nginx::reload_nginx().await?;
        // The served check is part of the change:
        // a site left out of the configuration undoes it too.
        crate::services::webserver::ensure_site_served(domain)
    }
    .await;
    web_apply::undo_on_error(&state.db, copy, domain, outcome, || redirects::sync_redirects(&state.db, domain_id, account_id, &state.config.paths, domain)).await
}

async fn create_redirect(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(domain_id): Path<Uuid>,
    Json(req): Json<CreateRedirectRequest>,
) -> Result<Json<UrlRedirect>, AppError> {
    let domain = domains::get_domain(&state.db, domain_id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let copy = web_apply::copy_rows(&state.db, RuleTable::Redirects, domain_id).await?;
    let redirect =
        redirects::create_redirect(&state.db, domain.account_id, domain_id, &req).await?;
    apply(&state, &copy, domain_id, domain.account_id, &domain.domain).await?;

    Ok(Json(redirect))
}

async fn update_redirect(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((domain_id, redirect_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpdateRedirectRequest>,
) -> Result<Json<UrlRedirect>, AppError> {
    let domain = domains::get_domain(&state.db, domain_id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let copy = web_apply::copy_rows(&state.db, RuleTable::Redirects, domain_id).await?;
    let redirect =
        redirects::update_redirect(&state.db, redirect_id, domain_id, domain.account_id, &req)
            .await?;
    apply(&state, &copy, domain_id, domain.account_id, &domain.domain).await?;

    Ok(Json(redirect))
}

async fn delete_redirect(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((domain_id, redirect_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, AppError> {
    let domain = domains::get_domain(&state.db, domain_id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let copy = web_apply::copy_rows(&state.db, RuleTable::Redirects, domain_id).await?;
    redirects::delete_redirect(&state.db, redirect_id, domain_id, domain.account_id).await?;
    apply(&state, &copy, domain_id, domain.account_id, &domain.domain).await?;

    Ok(Json(serde_json::json!({ "deleted": true })))
}
