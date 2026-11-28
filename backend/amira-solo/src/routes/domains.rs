use axum::extract::{Path, State};
use axum::routing::get;
use axum::{Json, Router};
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::middleware::auth::RequireAdmin;
use crate::models::domain::{CreateDomainRequest, Domain, UpdateDomainRequest};
use crate::models::AuthUser;
use crate::services::domains;
use crate::state::AppState;

/// Admin domain routes -- see all domains.
pub fn admin_routes() -> Router<Arc<AppState>> {
    Router::new().route("/", get(list_all_domains))
}

/// User domain routes -- scoped to own account.
pub fn user_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(list_my_domains).post(create_domain))
        .route(
            "/{id}",
            get(get_domain).put(update_domain).delete(delete_domain),
        )
        .route("/{id}/repair", axum::routing::post(repair_domain))
        .route("/{id}/local-proxy", get(get_local_proxy).put(put_local_proxy).delete(delete_local_proxy))
}

/// `PUT /domains/{id}/local-proxy` body. Any other field is refused (422),
/// so a field the panel does not use (`"host"`) is never silently ignored.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalProxyRequest {
    /// The port on 127.0.0.1. A number; a value out of range is refused
    /// with the same 422 as a reserved port (no host field: always 127.0.0.1).
    port: i64,
}

/// `GET /domains/{id}/local-proxy` (admin): whether the website is sent to
/// a local app, the port, whether something listens there, and why turning
/// it on would be refused (another app of the panel serves the domain).
async fn get_local_proxy(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<crate::services::local_proxy::Status>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    Ok(Json(crate::services::local_proxy::status(&state.db, &state.config, &domain).await?))
}

/// `PUT /domains/{id}/local-proxy` (admin) `{ "port": 18877 }`: every
/// request to the website goes to http://127.0.0.1:<port>. 422 for a port
/// that is reserved or out of range, and for a domain another app of the
/// panel serves; a port nothing listens on is taken with a warning.
async fn put_local_proxy(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<LocalProxyRequest>,
) -> Result<Json<crate::services::local_proxy::Status>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    let st = crate::services::local_proxy::set(&state.db, &state.config, &domain, req.port).await?;
    crate::services::audit::log_action(
        &state.db,
        Some(admin.id),
        "domain_local_proxy_set",
        Some("domain"),
        Some(id),
        Some(serde_json::json!({ "domain": domain.domain, "port": st.port, "via": "panel" })),
        None,
        None,
    )
    .await;
    Ok(Json(st))
}

/// `DELETE /domains/{id}/local-proxy` (admin): the website serves its files
/// again (PHP version, document root, certificate, redirects as before).
async fn delete_local_proxy(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<crate::services::local_proxy::Status>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    let st = crate::services::local_proxy::clear(&state.db, &state.config, &domain).await?;
    if st.changed == Some(true) {
        crate::services::audit::log_action(
            &state.db,
            Some(admin.id),
            "domain_local_proxy_clear",
            Some("domain"),
            Some(id),
            Some(serde_json::json!({ "domain": domain.domain, "via": "panel" })),
            None,
            None,
        )
        .await;
    }
    Ok(Json(st))
}

/// POST /domains/{id}/repair — rewrite and test the site's Nginx
/// configuration and bring it back online (after the broken-site isolation
/// took it offline).
async fn repair_domain(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<Domain>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }
    Ok(Json(domains::repair_site_config(&state.db, &state.config.paths, id).await?))
}

async fn list_all_domains(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<Domain>>, AppError> {
    let domains = domains::list_all_domains(&state.db).await?;
    let plain_http = domains::plain_http_now();
    Ok(Json(domains.into_iter().map(|d| domains::with_offline_and(&state.config.paths, d, plain_http)).collect()))
}

async fn list_my_domains(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<Domain>>, AppError> {
    let domains = domains::list_account_domains(&state.db, user.id).await?;
    let plain_http = domains::plain_http_now();
    Ok(Json(domains.into_iter().map(|d| domains::with_offline_and(&state.config.paths, d, plain_http)).collect()))
}

async fn get_domain(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<Domain>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;

    // Ownership check: admin can see all, users can only see own domains.
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let mut domain = domains::with_offline(&state.config.paths, domain);
    domain.offline_reason = crate::services::nginx::site_offline_reason(&state.config.paths, &domain.domain).await;
    Ok(Json(domain))
}

/// Panel encryption key, used to decrypt the stored Cloudflare API token.
fn encryption_key(state: &AppState) -> Option<[u8; 32]> {
    state
        .config
        .backups
        .as_ref()
        .and_then(|b| b.encryption_key.as_ref())
        .and_then(|k| crate::services::crypto::parse_encryption_key(k).ok())
}

async fn create_domain(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateDomainRequest>,
) -> Result<Json<Domain>, AppError> {
    // Users create domains on their own account; an administrator may name
    // another account (`account_id`), e.g. for a subdomain of the server's
    // own zone that a hosting account cannot claim itself.
    let owner = match req.account_id {
        Some(id) if id != user.id => {
            if user.role != "admin" {
                return Err(AppError::Forbidden);
            }
            let account = crate::services::accounts::get_account(&state.db, id).await?;
            if account.status != "active" {
                return Err(AppError::Validation("That account is not active".to_owned()));
            }
            id
        }
        _ => user.id,
    };
    let enc_key = encryption_key(&state);
    let domain = domains::create_domain(
        &state.db,
        owner,
        req,
        &state.config.paths,
        state.config.dns.as_ref(),
        Some(&state.http_client),
        enc_key.as_ref(),
        user.role == "admin",
    )
    .await?;
    Ok(Json(domain))
}

async fn update_domain(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateDomainRequest>,
) -> Result<Json<Domain>, AppError> {
    let existing = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && existing.account_id != user.id {
        return Err(AppError::NotFound);
    }

    // One change of the domain at a time.
    let _domain_lock = crate::services::web_apply::domain_lock_db(id).await?;
    let domain = domains::update_domain(&state.db, id, req, &state.config.paths).await?;
    Ok(Json(domain))
}

/// `?cloudflare_cleanup=true` also removes the Cloudflare records the panel
/// manages for the domain (the pre-selected ones, or exactly the ledger rows
/// listed in `cf_records`, comma-separated ids from
/// `GET /domains/{id}/cloudflare/cleanup`). Without it nothing at Cloudflare
/// is touched.
#[derive(Debug, Default, serde::Deserialize)]
struct DeleteDomainQuery {
    #[serde(default)]
    cloudflare_cleanup: bool,
    cf_records: Option<String>,
}

async fn delete_domain(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    axum::extract::Query(q): axum::extract::Query<DeleteDomainQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    let existing = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && existing.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let enc_key = encryption_key(&state);
    if q.cloudflare_cleanup {
        let selection = match q.cf_records.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(list) => crate::services::cloudflare_zones::CleanupSelection::Ids(
                list.split(',').filter_map(|s| s.trim().parse::<Uuid>().ok()).collect(),
            ),
            None => crate::services::cloudflare_zones::CleanupSelection::Defaults,
        };
        let notes = domains::delete_domain_with_cf_cleanup(
            &state.db,
            id,
            &state.config.paths,
            state.config.ssl.as_ref(),
            state.config.dns.as_ref(),
            Some(&state.http_client),
            enc_key.as_ref(),
            &selection,
            user.role == "admin",
        )
        .await?;
        return Ok(Json(serde_json::json!({ "deleted": true, "cloudflare": notes })));
    }
    domains::delete_domain(
        &state.db,
        id,
        &state.config.paths,
        state.config.ssl.as_ref(),
        state.config.dns.as_ref(),
        Some(&state.http_client),
        enc_key.as_ref(),
        user.role == "admin",
    )
    .await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

#[cfg(test)]
mod tests {
    /// A field the panel does not use (`"host"`) is refused, not ignored.
    /// Axum answers a body serde refuses with 422.
    #[test]
    fn the_local_proxy_body_takes_only_the_port() {
        let ok: super::LocalProxyRequest = serde_json::from_str(r#"{"port":18877}"#).unwrap();
        assert_eq!(ok.port, 18877);
        let err = serde_json::from_str::<super::LocalProxyRequest>(r#"{"port":18877,"host":"10.0.0.1"}"#).unwrap_err();
        assert!(err.to_string().contains("unknown field `host`"), "{err}");
    }
}
