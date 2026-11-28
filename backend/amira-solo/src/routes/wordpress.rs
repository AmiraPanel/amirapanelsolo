//! WordPress management route handlers.

use axum::extract::{Path, State};
use axum::Json;
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::wordpress::{InstallWordPressRequest, WordPressInstall};
use crate::models::AuthUser;
use crate::services::{domains, wordpress};
use crate::state::AppState;

/// GET /api/v1/domains/{id}/wordpress — list WordPress installations for a domain.
pub async fn list_installs(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<WordPressInstall>>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let installs = wordpress::list_installs(&state.db, id, domain.account_id).await?;
    Ok(Json(installs))
}

/// POST /api/v1/domains/{id}/wordpress/install — install WordPress.
pub async fn install(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<InstallWordPressRequest>,
) -> Result<Json<WordPressInstall>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let mysql_config = state
        .config
        .mysql
        .as_ref()
        .ok_or_else(|| AppError::Internal("MySQL configuration not set".to_owned()))?;

    let install = wordpress::install_wordpress(
        &state.db,
        domain.account_id,
        id,
        req,
        mysql_config,
        &state.config.paths,
    )
    .await?;

    Ok(Json(install))
}

/// GET /api/v1/domains/{id}/wordpress/{wp_id} — get a WordPress installation.
pub async fn get_install(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, wp_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<WordPressInstall>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let install = wordpress::get_install(&state.db, wp_id, domain.account_id).await?;
    Ok(Json(install))
}

/// DELETE /api/v1/domains/{id}/wordpress/{wp_id} — delete WordPress installation.
pub async fn delete_install(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, wp_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let mysql_config = state
        .config
        .mysql
        .as_ref()
        .ok_or_else(|| AppError::Internal("MySQL configuration not set".to_owned()))?;

    // The install's xmlrpc-blocking snippet (WordPress Security) is removed
    // with it: it stayed in the domain's Nginx folder until the domain went.
    // The site's files stay on disk, as the delete dialog says.
    let snippet = match wordpress::get_install(&state.db, wp_id, domain.account_id).await {
        Ok(install) => crate::services::wp_toolkit::site_with_paths(&state.db, &state.config.paths, "", install)
            .await
            .ok()
            .map(|site| crate::services::wp_toolkit::xmlrpc_snippet_path(&site)),
        Err(_) => None,
    };
    wordpress::delete_wordpress(&state.db, wp_id, domain.account_id, mysql_config).await?;
    if let Some(path) = snippet {
        if crate::services::nginx::sudo_read_config(&path).await.is_ok() {
            match crate::services::nginx::sudo_rm(&path).await {
                Ok(()) => {
                    if let Err(e) = crate::services::nginx::reload_nginx().await {
                        tracing::warn!(error = %e, "nginx reload after removing the xmlrpc snippet failed");
                    }
                }
                Err(e) => tracing::warn!(path = %path, error = %e, "could not remove the xmlrpc snippet"),
            }
        }
    }
    Ok(Json(serde_json::json!({ "deleted": true })))
}

/// POST /api/v1/domains/{id}/wordpress/{wp_id}/update — update WordPress core.
pub async fn update_core(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, wp_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<WordPressInstall>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let install = wordpress::update_wordpress_core(&state.db, wp_id, domain.account_id).await?;
    Ok(Json(install))
}

/// GET /api/v1/domains/{id}/wordpress/{wp_id}/plugins — list plugins.
pub async fn list_plugins(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, wp_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let plugins_json = wordpress::list_plugins(&state.db, wp_id, domain.account_id).await?;

    // Parse the JSON string from WP-CLI into a serde_json::Value
    let plugins: serde_json::Value = match serde_json::from_str(&plugins_json) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "failed to parse WP-CLI plugin list JSON");
            serde_json::json!([])
        }
    };

    Ok(Json(plugins))
}
