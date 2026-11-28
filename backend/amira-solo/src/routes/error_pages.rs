use axum::extract::{Path, State};
use axum::routing::get;
use axum::{Json, Router};
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::error_page::{CreateErrorPageRequest, CustomErrorPage, UpdateErrorPageRequest};
use crate::models::AuthUser;
use crate::services::web_apply::{self, RuleTable};
use crate::services::{domains, error_pages, nginx};
use crate::state::AppState;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(list_error_pages).post(create_error_page))
        .route(
            "/{page_id}",
            get(get_error_page)
                .put(update_error_page)
                .delete(delete_error_page),
        )
}

async fn list_error_pages(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(domain_id): Path<Uuid>,
) -> Result<Json<Vec<CustomErrorPage>>, AppError> {
    let domain = domains::get_domain(&state.db, domain_id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }
    let pages = error_pages::list_error_pages(&state.db, domain_id, domain.account_id).await?;
    Ok(Json(pages))
}

async fn get_error_page(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((domain_id, page_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<CustomErrorPage>, AppError> {
    let domain = domains::get_domain(&state.db, domain_id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }
    let page =
        error_pages::get_error_page(&state.db, page_id, domain_id, domain.account_id).await?;
    Ok(Json(page))
}

/// Write the site's error pages and reload; on an error the domain's rows go
/// back to `copy` (see `services::web_apply`) — also when the web server
/// refused the page (missing, a symbolic link, too big…) on MiraServe.
async fn apply(state: &AppState, copy: &web_apply::RowCopy, domain_id: Uuid, account_id: Uuid, domain: &str) -> Result<(), AppError> {
    let outcome = async {
        error_pages::sync_error_pages(&state.db, domain_id, account_id, &state.config.paths, domain).await?;
        nginx::reload_nginx().await?;
        // The served check is part of the change:
        // a site left out of the configuration undoes it too.
        crate::services::webserver::ensure_site_served(domain)
    }
    .await;
    web_apply::undo_on_error(&state.db, copy, domain, outcome, || error_pages::sync_error_pages(&state.db, domain_id, account_id, &state.config.paths, domain)).await
}

async fn create_error_page(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(domain_id): Path<Uuid>,
    Json(req): Json<CreateErrorPageRequest>,
) -> Result<Json<CustomErrorPage>, AppError> {
    let domain = domains::get_domain(&state.db, domain_id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let copy = web_apply::copy_rows(&state.db, RuleTable::ErrorPages, domain_id).await?;
    let page =
        error_pages::create_error_page(&state.db, domain.account_id, domain_id, &req).await?;
    apply(&state, &copy, domain_id, domain.account_id, &domain.domain).await?;

    Ok(Json(page))
}

async fn update_error_page(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((domain_id, page_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpdateErrorPageRequest>,
) -> Result<Json<CustomErrorPage>, AppError> {
    let domain = domains::get_domain(&state.db, domain_id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let copy = web_apply::copy_rows(&state.db, RuleTable::ErrorPages, domain_id).await?;
    let page =
        error_pages::update_error_page(&state.db, page_id, domain_id, domain.account_id, &req)
            .await?;
    apply(&state, &copy, domain_id, domain.account_id, &domain.domain).await?;

    Ok(Json(page))
}

async fn delete_error_page(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((domain_id, page_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, AppError> {
    let domain = domains::get_domain(&state.db, domain_id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let copy = web_apply::copy_rows(&state.db, RuleTable::ErrorPages, domain_id).await?;
    error_pages::delete_error_page(&state.db, page_id, domain_id, domain.account_id).await?;
    apply(&state, &copy, domain_id, domain.account_id, &domain.domain).await?;

    Ok(Json(serde_json::json!({ "deleted": true })))
}
