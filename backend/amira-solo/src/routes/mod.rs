pub mod accounts;
pub mod security_checkup;
pub mod agent_upload;
pub mod analytics;
pub mod api_keys;
pub mod apps;
pub mod auth;
pub mod auth_cookie;
pub mod backups;
pub mod bot_check;
pub mod cache;
pub mod cloudflare;
pub mod cloudflare_zero_trust;
pub mod cron;
pub mod databases;
pub mod db_client;
pub mod deploy_upload;
pub mod directory_privacy;
pub mod disk_usage;
pub mod dns;
pub mod docker;
pub mod domains;
pub mod email;
pub mod email_admin;
pub mod email_protection;
pub mod error_pages;
pub mod files;
pub mod ftp;
pub mod git_credentials;
pub mod hotlink;
pub mod laravel;
#[path = "license_community.rs"]
pub mod license;
pub mod load_balancer;
pub mod monitoring;
pub mod php;
pub mod php_tools;
pub mod redirects;
pub mod security;
pub mod security_extras;
pub mod passkeys;
pub mod sessions;
pub mod server;
pub mod settings;
pub mod setup;
pub mod ssh_keys;
pub mod ssl;
pub mod terminal;
pub mod updates;
pub mod webhooks;
pub mod webmail;
pub mod wordpress;
pub mod wp_toolkit;

use axum::middleware;
use axum::routing::{delete, get, post, put};
use axum::Router;
use std::sync::Arc;

use crate::middleware::auth::auth_middleware;
use crate::state::AppState;


/// Build the complete API router tree for Amira Solo.
///
/// Key differences from Pro:
/// - No reseller routes
/// - No admin IP whitelist middleware
/// - No WHMCS, migrations, plans, or reseller modules
/// - Solo user IS admin (single-user panel)
pub fn build_router(state: Arc<AppState>) -> Router {
    // Public auth routes with login rate limiting (5 req/min per IP).
    let auth_public = auth::login_routes()
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::middleware::rate_limit::login_rate_limit,
        ))
        .merge(auth::session_routes().layer(middleware::from_fn_with_state(
            state.clone(),
            crate::middleware::rate_limit::api_rate_limit,
        )))
        .merge(passkeys::login_routes().layer(middleware::from_fn_with_state(
            state.clone(),
            crate::middleware::rate_limit::passkey_rate_limit,
        )));

    // Auth-protected auth routes (TOTP setup/verify + /me need a logged-in user).
    let auth_protected = auth::protected_routes()
        .merge(auth::totp_routes().layer(middleware::from_fn_with_state(
            state.clone(),
            crate::middleware::rate_limit::totp_rate_limit,
        )))
        .merge(passkeys::protected_routes().layer(middleware::from_fn_with_state(
            state.clone(),
            crate::middleware::rate_limit::api_rate_limit,
        )))
        .merge(passkeys::registration_routes().layer(middleware::from_fn_with_state(
            state.clone(),
            crate::middleware::rate_limit::totp_rate_limit,
        )))
        .nest("/sessions", sessions::user_routes())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    // Admin routes -- require auth + admin role (checked by RequireAdmin extractor)
    // and, when `admin_allowed_ips` is non-empty, a permitted source IP. The
    // allowlist layer is added *after* the auth layer, so it runs first: an
    // off-list address is turned away before any credential is examined.
    // `/admin/settings` is nested here, so the settings routes are covered too.
    let admin_routes = Router::new()
        .route(
            "/ping",
            get(|| async { axum::Json(serde_json::json!({ "pong": true })) }),
        )
        .route("/health", get(admin_health_check))
        // Which web server this install runs (Nginx, or the MiraServe staging
        // variant) and what the variant cannot do — the frontend greys those.
        .route("/web-server", get(web_server_info))
        .nest("/accounts", accounts::routes())
        .nest("/domains", domains::admin_routes())
        .route("/ssl/dashboard", get(ssl::dashboard))
        .route("/terminal/cleanup", post(terminal::cleanup_expired))
        .merge(security::routes())
        .merge(security_checkup::routes())
        .merge(security_extras::routes())
        .nest("/settings", settings::routes().merge(bot_check::admin_routes()))
        .route("/settings/upload", post(settings::upload_branding_asset))
        .nest("/license", license::routes())
        .nest("/updates", updates::routes())
        .nest("/server", server::routes())
        .nest("/monitoring", monitoring::routes())
        .nest("/email", email_admin::routes().merge(email_protection::routes()))
        .nest("/analytics", analytics::admin_routes())
        .nest("/cache", cache::admin_routes())
        .route("/dns/server", get(dns::list_server_records))
        .route("/dns/server/hostname", get(dns::get_server_hostname))
        .route("/dns/server/records", post(dns::create_server_record))
        .route(
            "/dns/server/records/{record_id}",
            put(dns::update_server_record).delete(dns::delete_server_record),
        )
        .route(
            "/cloudflare",
            get(cloudflare::get_global_cf)
                .post(cloudflare::set_global_cf)
                .put(cloudflare::update_global_cf)
                .delete(cloudflare::remove_global_cf),
        )
        .route("/cloudflare/verify", post(cloudflare::verify_global_cf))
        // Cloudflare page (zones, linking, token check)
        .route("/cloudflare/zones", get(cloudflare::list_zones))
        .route("/cloudflare/zones/{zone_id}/preview", post(cloudflare::zone_preview))
        .route("/cloudflare/zones/{zone_id}/apply", post(cloudflare::zone_apply))
        .route("/cloudflare/domains/{id}/unlink", post(cloudflare::domain_unlink))
        .route("/cloudflare/token-check", post(cloudflare::token_check))
        .route("/cloudflare/zone-names", get(cloudflare::zone_names))
        .route("/cloudflare/zone-suggestion", get(cloudflare::zone_suggestion))
        .route(
            "/ddns",
            get(cloudflare::get_ddns).put(cloudflare::update_ddns),
        )
        .nest("/php", php::admin_routes())
        .nest("/disk-usage", disk_usage::admin_routes())
        .nest("/sessions", sessions::admin_routes())
        .nest("/mcp", crate::mcp::handler::admin_routes())
        // Cloudflare Zero Trust: Tunnel, Access, real visitor IPs
        .nest("/cloudflare/zt", cloudflare_zero_trust::admin_routes());
    let admin_routes = admin_routes
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::middleware::admin_ip_allowlist::admin_ip_allowlist,
        ));

    // SSL + DNS + Email routes under /domains/{id}/...
    let domain_ssl_dns_routes = Router::new()
        .route(
            "/domains/{id}/ssl",
            get(ssl::get_status).delete(ssl::remove),
        )
        .route("/domains/{id}/ssl/request", post(ssl::request))
        .route("/domains/{id}/ssl/upload", post(ssl::upload))
        .route("/domains/{id}/ssl/renew", post(ssl::renew))
        .route("/domains/{id}/dns", get(dns::list_records))
        .route("/domains/{id}/dns/records", post(dns::create_record))
        .route(
            "/domains/{id}/dns/records/{record_id}",
            put(dns::update_record).delete(dns::delete_record),
        )
        // Cloudflare DNS sync routes
        .route(
            "/domains/{id}/cloudflare",
            get(cloudflare::get_config)
                .post(cloudflare::setup)
                .put(cloudflare::update)
                .delete(cloudflare::remove),
        )
        .route("/domains/{id}/cloudflare/sync", post(cloudflare::sync))
        .route("/domains/{id}/cloudflare/cleanup", get(cloudflare::cleanup_preview))
        .route("/domains/{id}/cloudflare/protection", get(cloudflare::get_protection))
        .route("/domains/{id}/cloudflare/protection/proxy", put(cloudflare::put_proxy))
        .route("/domains/{id}/cloudflare/protection/lockdown", put(cloudflare::put_lockdown))
        // Email routes
        .route(
            "/domains/{id}/email/accounts",
            get(email::list_accounts).post(email::create_account),
        )
        .route(
            "/domains/{id}/email/accounts/{email_id}",
            get(email::get_account)
                .put(email::update_account)
                .delete(email::delete_account),
        )
        .route(
            "/domains/{id}/email/forwarders",
            get(email::list_forwarders).post(email::create_forwarder),
        )
        .route(
            "/domains/{id}/email/forwarders/{fwd_id}",
            delete(email::delete_forwarder),
        )
        .route(
            "/domains/{id}/email/dkim",
            get(email::get_dkim).post(email::generate_dkim),
        )
        // One-click "Open webmail" for a mailbox (Amira Webmail SSO).
        .route(
            "/domains/{id}/email/accounts/{email_id}/webmail-login",
            post(email::webmail_login),
        )
        // WordPress routes
        .route("/domains/{id}/wordpress", get(wordpress::list_installs))
        .route("/domains/{id}/wordpress/install", post(wordpress::install))
        .route(
            "/domains/{id}/wordpress/{wp_id}",
            get(wordpress::get_install).delete(wordpress::delete_install),
        )
        .route(
            "/domains/{id}/wordpress/{wp_id}/update",
            post(wordpress::update_core),
        )
        .route(
            "/domains/{id}/wordpress/{wp_id}/plugins",
            get(wordpress::list_plugins),
        )
        // Laravel routes
        .route("/domains/{id}/laravel", get(laravel::list_installs))
        .route("/domains/{id}/laravel/install", post(laravel::install))
        .route(
            "/domains/{id}/laravel/{lv_id}",
            get(laravel::get_install).delete(laravel::delete_install),
        )
        .route(
            "/domains/{id}/laravel/{lv_id}/artisan",
            post(laravel::run_artisan),
        )
        // App routes
        .route("/apps", get(apps::list_all_apps))
        .route(
            "/domains/{id}/apps",
            get(apps::list_apps).post(apps::create_app),
        )
        .route(
            "/domains/{id}/apps/{app_id}",
            get(apps::get_app)
                .put(apps::update_app)
                .delete(apps::delete_app),
        )
        .route("/domains/{id}/apps/{app_id}/start", post(apps::start_app))
        .route("/domains/{id}/apps/{app_id}/stop", post(apps::stop_app))
        .route(
            "/domains/{id}/apps/{app_id}/restart",
            post(apps::restart_app),
        )
        .route("/domains/{id}/apps/{app_id}/logs", get(apps::get_logs))
        // Git deploy routes
        .route(
            "/domains/{id}/apps/{app_id}/git",
            get(apps::get_git_deploy)
                .put(apps::setup_git_deploy)
                .delete(apps::remove_git_deploy),
        )
        .route(
            "/domains/{id}/apps/{app_id}/deploy",
            post(apps::manual_deploy),
        )
        .route(
            "/domains/{id}/apps/{app_id}/deploys",
            get(apps::list_deploys),
        )
        .route(
            "/domains/{id}/apps/{app_id}/deploys/{event_id}",
            get(apps::get_deploy),
        )
        // URL redirect routes
        .nest("/domains/{id}/redirects", redirects::routes())
        // Custom error page routes
        .nest("/domains/{id}/error-pages", error_pages::routes())
        // Hotlink protection routes
        .nest("/domains/{id}/hotlink", hotlink::routes())
        // Directory privacy routes
        .nest(
            "/domains/{id}/directory-privacy",
            directory_privacy::routes(),
        )
        // Cache routes
        .route(
            "/domains/{id}/cache",
            get(cache::get_domain_cache).put(cache::update_domain_cache),
        )
        .route("/domains/{id}/cache/purge", post(cache::purge_domain))
        // Analytics routes
        .route(
            "/domains/{id}/analytics",
            get(analytics::get_domain_analytics),
        )
        .route(
            "/domains/{id}/analytics/daily",
            get(analytics::get_domain_daily),
        )
        .route(
            "/domains/{id}/analytics/hourly",
            get(analytics::get_domain_hourly),
        )
        .route(
            "/domains/{id}/analytics/report",
            get(analytics::get_domain_goaccess_report),
        )
        .route(
            "/domains/{id}/analytics/export.csv",
            get(analytics::get_domain_analytics_csv),
        )
        // PHP settings routes
        .route(
            "/domains/{id}/php/settings",
            get(php::get_settings).put(php::update_settings),
        )
        .route(
            "/domains/{id}/php/settings/reset",
            post(php::reset_settings),
        )
        .route("/domains/{id}/php/extensions", get(php::list_extensions))
        // PHP tools routes
        .route("/domains/{id}/php/tools/check", get(php_tools::check))
        .route(
            "/domains/{id}/php/tools/composer",
            post(php_tools::run_composer),
        )
        .route(
            "/domains/{id}/php/tools/artisan",
            post(php_tools::run_artisan),
        )
        .route(
            "/domains/{id}/php/tools/docroot",
            put(php_tools::update_docroot),
        )
        // Load Balancer routes
        .route(
            "/domains/{id}/load-balancer",
            get(load_balancer::list_lbs).post(load_balancer::create_lb),
        )
        .route(
            "/domains/{id}/load-balancer/{lb_id}",
            get(load_balancer::get_lb)
                .put(load_balancer::update_lb)
                .delete(load_balancer::delete_lb),
        )
        .route(
            "/domains/{id}/load-balancer/{lb_id}/backends",
            post(load_balancer::add_backend),
        )
        .route(
            "/domains/{id}/load-balancer/{lb_id}/backends/{bid}",
            put(load_balancer::update_backend).delete(load_balancer::remove_backend),
        )
        .route(
            "/domains/{id}/load-balancer/{lb_id}/health",
            get(load_balancer::check_health),
        );

    // One-archive deploy upload and deploy history: the Deploy page (ZIP or
    // tar.gz, project detection; 256 MB like Pro). In every edition.
    let domain_ssl_dns_routes = domain_ssl_dns_routes.merge(deploy_upload::routes());

    // Database routes
    let database_routes = Router::new()
        .route(
            "/databases",
            get(databases::list_databases).post(databases::create_database),
        )
        .route("/databases/wizard", post(databases::wizard_create))
        .route(
            "/databases/{db_id}",
            get(databases::get_database)
                .put(databases::update_database)
                .delete(databases::delete_database),
        )
        .route(
            "/databases/{db_id}/refresh-size",
            post(databases::refresh_size),
        )
        .route("/databases/{db_id}/postgis", post(databases::set_postgis))
        .route(
            "/databases/{db_id}/users",
            get(databases::list_db_grants).post(databases::grant_user),
        )
        .route(
            "/databases/{db_id}/users/{grant_id}",
            delete(databases::revoke_user),
        )
        // Standalone database users
        .route(
            "/database-users",
            get(databases::list_db_users).post(databases::create_db_user),
        )
        .route(
            "/database-users/{user_id}",
            put(databases::update_db_user).delete(databases::delete_db_user),
        );

    // Terminal routes
    let terminal_routes = Router::new()
        .route(
            "/terminal/sessions",
            get(terminal::list_sessions).post(terminal::create_terminal),
        )
        .route(
            "/terminal/sessions/{session_id}",
            get(terminal::get_session).delete(terminal::kill_session),
        )
        .route("/terminal/codeserver", post(terminal::create_codeserver))
        .route(
            "/terminal/codeserver/ensure",
            post(terminal::ensure_codeserver),
        );

    // Authenticated user routes (non-admin).
    let user_routes = Router::new()
        .nest("/domains", domains::user_routes())
        .merge(domain_ssl_dns_routes)
        .merge(database_routes)
        .merge(db_client::routes())
        .merge(terminal_routes)
        .nest("/files", files::routes())
        .nest("/ftp", ftp::routes())
        .nest("/backups", backups::routes())
        .nest("/cron", cron::routes())
        .nest("/disk-usage", disk_usage::user_routes())
        .nest("/api-keys", api_keys::routes())
        .nest("/docker", docker::routes())
        .nest("/git-credentials", git_credentials::routes())
        .nest("/ssh-keys", ssh_keys::routes())
        // WordPress list + WP Toolkit (every edition).
        .merge(wp_toolkit::routes());
    let user_routes = user_routes
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::middleware::rate_limit::api_rate_limit,
        ));

    // Health check (no auth -- returns minimal info only).
    let health = Router::new().route("/health", get(health_check));

    // Webhook routes (no auth -- verified by secret in URL + signature).
    let webhook_routes = webhooks::routes();


    // Public branding route (no auth -- used by login page and app shell).
    let branding = settings::branding_routes().merge(bot_check::public_routes());

    // Setup wizard routes.
    let setup_public = setup::public_routes();
    let setup_protected = setup::protected_routes().layer(middleware::from_fn_with_state(
        state.clone(),
        auth_middleware,
    ));

    // MCP routes -- auth via API key or session, dedicated rate limit, small body.
    let mcp_routes = Router::new()
        .route(
            "/mcp",
            post(crate::mcp::handler::mcp_post_handler)
                .get(crate::mcp::handler::mcp_get_handler)
                .delete(crate::mcp::handler::mcp_delete_handler),
        )
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024)) // 64 KB
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::middleware::rate_limit::mcp_rate_limit,
        ))
        .layer(middleware::from_fn(
            |mut req: axum::http::Request<axum::body::Body>, next: axum::middleware::Next| async move {
                req.extensions_mut()
                    .insert(crate::middleware::auth::OAuthTokensAllowed);
                next.run(req).await
            },
        ));

    // OAuth 2.1 public routes (root level, no auth) — metadata, register, authorize, token.
    let oauth_public = crate::oauth::public_routes(state.clone());

    // OAuth 2.1 protected routes (under /api/v1/oauth, auth required) — approve.
    let oauth_protected = crate::oauth::protected_routes().layer(middleware::from_fn_with_state(
        state.clone(),
        auth_middleware,
    ));

    // Assemble under /api/v1.
    let app = Router::new()
        .merge(oauth_public)
        .nest("/api/v1/oauth", oauth_protected)
        .nest("/api/v1", health)
        .nest("/api/v1/branding", branding)
        .nest("/api/v1/setup", setup_public)
        .nest("/api/v1/setup", setup_protected)
        .nest("/api/v1/auth", auth_public)
        .nest("/api/v1/auth", auth_protected)
        .nest("/api/v1/admin", admin_routes)
        // Live monitoring WebSocket: outside the auth layer (a browser cannot
        // send an Authorization header on a WebSocket upgrade — the token is
        // the first message, checked by ws_handler) but still behind the
        // admin IP allowlist. Inside admin_routes every upgrade got a 401 and
        // the page stayed "Offline".
        .nest(
            "/api/v1/admin/monitoring",
            monitoring::ws_route().layer(middleware::from_fn_with_state(
                state.clone(),
                crate::middleware::admin_ip_allowlist::admin_ip_allowlist,
            )),
        )
        .nest("/api/v1", mcp_routes)
        .nest("/api/v1", user_routes)
        .nest("/api/v1/webhooks", webhook_routes)
        // Built-in webmail: own cookie session, outside the panel's JWT auth.
        .nest("/api/v1/webmail", webmail::routes(state.clone()))
        // AI agent uploads: authorised by the session token (no login).
        .nest("/api/v1", agent_upload::routes());
    app.layer(axum::extract::DefaultBodyLimit::max(2 * 1024 * 1024)) // 2 MB global default
        // A switch between the web servers is running: no changes (423).
        .layer(middleware::from_fn(crate::middleware::switch_quiesce::refuse_during_switch))
        // "Require Cloudflare Access for the panel" (off unless switched on).
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::middleware::access_jwt::enforce,
        ))
        // Outermost: the webmail host serves only the webmail API (and
        // branding / health); other hosts do not serve the webmail API.
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::middleware::webmail_host::isolate,
        ))
        .with_state(state)
}

/// GET /api/v1/health -- public health check.
///
/// Returns only minimal status information. Version details are available
/// via the admin-only `/api/v1/admin/health` endpoint to avoid leaking
/// fingerprinting data to unauthenticated callers.
async fn health_check() -> axum::Json<serde_json::Value> {
    axum::Json(serde_json::json!({ "status": "ok" }))
}

/// GET /api/v1/admin/web-server: which web server runs and what it cannot
/// do, for every user (the frontend greys features from it). The sites
/// MiraServe refused or warned about go to an admin in full, to anyone else
/// only for the caller's own domains.
async fn web_server_info(
    user: crate::models::AuthUser,
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
) -> Result<axum::Json<serde_json::Value>, crate::error::AppError> {
    let mut info = crate::services::webserver::describe();
    if user.role != "admin" {
        let own: Vec<String> = sqlx::query_scalar("SELECT domain FROM domains WHERE account_id = $1").bind(user.id).fetch_all(&state.db).await?;
        for key in ["rejected_sites", "site_warnings"] {
            let entries: Vec<String> = serde_json::from_value(info[key].take()).unwrap_or_default();
            info[key] = serde_json::json!(crate::services::webserver::entries_of_sites(&entries, &own));
        }
        // The administrator's rules and allowlists are not a user's business.
        info["rules_not_enforced"] = serde_json::json!([]);
    }
    Ok(axum::Json(info))
}

/// GET /api/v1/admin/health -- admin-only detailed health check.
async fn admin_health_check(
    _admin: crate::middleware::auth::RequireAdmin,
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
) -> axum::Json<serde_json::Value> {
    // DB connectivity + latency
    let db_start = std::time::Instant::now();
    let db_ok = sqlx::query("SELECT 1").execute(&state.db).await.is_ok();
    let db_latency_ms = db_start.elapsed().as_millis();

    // Service statuses
    let services = crate::services::monitoring::get_service_statuses()
        .await
        .ok();

    // System metrics (uptime, cpu, ram, disk from latest snapshot)
    let snapshot = crate::services::monitoring::get_server_snapshot(&state.db)
        .await
        .ok();

    let mut result = serde_json::json!({
        "status": if db_ok { "ok" } else { "degraded" },
        "version": env!("CARGO_PKG_VERSION"),
        "product": "amira-solo",
        "database": {
            "connected": db_ok,
            "latency_ms": db_latency_ms,
        },
    });

    if let Some(svcs) = services {
        result["services"] = serde_json::to_value(svcs).unwrap_or_default();
    }

    if let Some(snap) = snapshot {
        result["system"] = serde_json::to_value(&snap).unwrap_or_default();
    }

    axum::Json(result)
}
