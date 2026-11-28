use axum::extract::{Path, State};
use axum::routing::get;
use axum::{Json, Router};
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::hotlink::{HotlinkProtection, UpdateHotlinkRequest};
use crate::models::AuthUser;
use crate::services::web_apply::{self, RuleTable};
use crate::services::{domains, hotlink, nginx};
use crate::state::AppState;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/", get(get_hotlink).put(update_hotlink))
}

async fn get_hotlink(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(domain_id): Path<Uuid>,
) -> Result<Json<HotlinkProtection>, AppError> {
    let domain = domains::get_domain(&state.db, domain_id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }
    let hp = hotlink::get_hotlink(&state.db, domain_id, domain.account_id).await?;
    Ok(Json(hp))
}

async fn update_hotlink(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(domain_id): Path<Uuid>,
    Json(req): Json<UpdateHotlinkRequest>,
) -> Result<Json<HotlinkProtection>, AppError> {
    let domain = domains::get_domain(&state.db, domain_id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    // On a failed apply the row goes back as it was (services::web_apply).
    let copy = web_apply::copy_rows(&state.db, RuleTable::Hotlink, domain_id).await?;
    let hp = hotlink::update_hotlink(&state.db, domain_id, domain.account_id, &req).await?;
    let (db, paths, account_id, name) = (&state.db, &state.config.paths, domain.account_id, &domain.domain);
    let outcome = async {
        hotlink::sync_hotlink_rules(db, domain_id, account_id, paths, name).await?;
        nginx::reload_nginx().await
    }
    .await;
    // nginx's own refusal text is for administrators only.
    web_apply::undo_on_error(db, &copy, name, outcome, || hotlink::sync_hotlink_rules(db, domain_id, account_id, paths, name))
        .await
        .map_err(|e| crate::services::nginx_includes::for_viewer(e, user.role == "admin"))?;

    Ok(Json(hp))
}
