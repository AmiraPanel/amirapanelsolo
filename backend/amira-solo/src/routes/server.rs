//! Server → Reboot (admin only): status, reboot now (graceful or forceful)
//! and the scheduled reboot setting. See services::server_reboot and
//! services::reboot_schedule. Server → OS Updates: automatic security
//! updates and the maintenance window (services::os_updates). Server → Web
//! Server: switch Nginx <-> MiraServe (services::webserver_switch).

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use crate::error::AppError;
use crate::middleware::auth::RequireAdmin;
use crate::services::os_updates;
use crate::services::reboot_schedule::{self, ScheduleRequest};
use crate::services::server_reboot::{self, RebootMode};
use crate::services::webserver_switch;
use crate::state::AppState;

/// Nested at `/admin/server` (admin auth + admin IP allowlist).
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/reboot", get(reboot_status).post(reboot))
        .route("/reboot/schedule", get(schedule_get).put(schedule_put))
        .route("/updates", get(updates_status))
        .route("/updates/settings", get(updates_settings_get).put(updates_settings_put))
        .route("/updates/check", axum::routing::post(updates_check))
        .route("/updates/apply", axum::routing::post(updates_apply))
        .route("/updates/runs", get(updates_runs))
        .route("/updates/runs/{id}", get(updates_run))
        .route("/web-server", get(web_server_status))
        .route("/web-server/switch", axum::routing::post(web_server_switch))
        .route("/web-server/rewrite-snippets", axum::routing::post(rewrite_snippets))
}

// ── Server → Web Server ─────────────────────────────────────────────

/// GET /admin/server/web-server -- the web server, whether a switch runs,
/// the last switch's result and log, and what the other server lacks.
/// Only reads the job's files: it answers while a switch runs and again as
/// soon as the panel is back after the switch restarted it (the page polls).
async fn web_server_status(RequireAdmin(_admin): RequireAdmin, State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(webserver_switch::status(&state).await)
}

#[derive(Debug, Deserialize)]
struct SwitchBody {
    /// nginx | miraserve
    target: String,
}

/// POST /admin/server/web-server/switch -- start a switch to `target`.
///
/// 202 and the switch runs on in its own unit (the panel restarts during
/// it). 409 while a switch or an upgrade runs or while the page's pre-check
/// blocks (the message lists the blocking items), 422 when the target already
/// serves or sudo refuses (with what to do). While a switch holds its lock
/// the switch_quiesce layer answers 423 before this runs — also a "running".
async fn web_server_switch(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<SwitchBody>,
) -> Result<Response, AppError> {
    let target = webserver_switch::parse_target(&body.target)?;
    let ip = crate::services::real_ip::client_ip_behind_proxy(&headers);
    let ua = headers.get("user-agent").and_then(|v| v.to_str().ok());
    let out = webserver_switch::start(&state, &admin, target, "panel", ip.as_deref(), ua).await?;
    Ok((StatusCode::ACCEPTED, Json(out)).into_response())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RewriteSnippetsBody {
    /// Only this website (all when not given).
    #[serde(default)]
    site: Option<String>,
    /// Only show what would change (the default): set `false` to write.
    #[serde(default = "yes")]
    dry_run: bool,
}

fn yes() -> bool {
    true
}

/// POST /admin/server/web-server/rewrite-snippets -- the panel's own Nginx
/// snippets written again from the current settings
/// (services::webserver::snippet_rewrite). With `dry_run` (the default):
/// per file the diff between the file on disk and what would be written,
/// and the files left alone with the reason. Nginx only.
async fn rewrite_snippets(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(body): Json<RewriteSnippetsBody>,
) -> Result<Response, AppError> {
    use crate::services::webserver::snippet_rewrite;
    crate::services::webserver::require_nginx("custom_config")?;
    let site = body.site.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let plans = snippet_rewrite::plan(&state.config.paths, &state.db, site).await?;
    if body.dry_run {
        return Ok(Json(serde_json::json!({ "dry_run": true, "files": plans })).into_response());
    }
    let done = snippet_rewrite::apply(&state.config.paths, &state.db, &plans).await?;
    crate::services::audit::log_action(&state.db, Some(admin.id), "web_snippets_rewrite", Some("server"), None, Some(serde_json::json!({ "site": site, "files": done.written, "via": "panel" })), None, None).await;
    Ok(Json(serde_json::json!({ "dry_run": false, "written": done.written, "changed_meanwhile": done.changed_meanwhile, "sites_done": done.sites_done, "stopped_at": done.stopped_at, "files": plans })).into_response())
}

/// GET /admin/server/reboot -- uptime, kernels, pending and next scheduled
/// reboot, running jobs.
async fn reboot_status(RequireAdmin(_admin): RequireAdmin, State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(server_reboot::status(&state.db).await)
}

#[derive(Debug, Deserialize)]
struct RebootBody {
    /// graceful | force
    mode: String,
    /// The server's hostname, typed by the admin.
    #[serde(default)]
    confirm_hostname: String,
    /// Reboot although backups/restores/transfers/upgrades are running.
    #[serde(default)]
    ignore_running: bool,
}

/// POST /admin/server/reboot -- reboot now.
///
/// 202 and the server goes down a few seconds later; the page then polls
/// /api/v1/health until it is back. 409 `jobs_running` (with
/// `running_jobs`) while jobs run, unless `ignore_running` is true.
async fn reboot(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<RebootBody>,
) -> Result<Response, AppError> {
    let mode = RebootMode::parse(&body.mode)?;
    let host = server_reboot::hostname();
    if !server_reboot::hostname_matches(&body.confirm_hostname, &host) {
        return Err(AppError::Validation(format!("Type the server's hostname ({host}) to confirm.")));
    }
    let running = reboot_schedule::running_jobs(&state.db).await;
    if !running.is_empty() && !body.ignore_running {
        return Ok((
            StatusCode::CONFLICT,
            Json(json!({
                "error": format!(
                    "Still running: {}. A reboot interrupts it. Wait for it to finish, or choose Reboot anyway.",
                    reboot_schedule::describe_jobs(&running)
                ),
                "code": "jobs_running",
                "running_jobs": running,
            })),
        )
            .into_response());
    }
    let ip = crate::services::real_ip::client_ip_behind_proxy(&headers);
    let ua = headers.get("user-agent").and_then(|v| v.to_str().ok());
    let out = server_reboot::perform(&state, &admin, mode, &running, "panel", ip.as_deref(), ua).await?;
    Ok((StatusCode::ACCEPTED, Json(out)).into_response())
}

/// GET /admin/server/reboot/schedule -- the setting, next run, last result
/// and the backup windows to keep clear of.
async fn schedule_get(
    RequireAdmin(_admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, AppError> {
    Ok(Json(reboot_schedule::view(&state.db).await?))
}

/// PUT /admin/server/reboot/schedule -- switch on/off, time, repeat.
/// 422 with a plain message when the time falls in a backup window.
async fn schedule_put(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<ScheduleRequest>,
) -> Result<impl IntoResponse, AppError> {
    let ip = crate::services::real_ip::client_ip_behind_proxy(&headers);
    let ua = headers.get("user-agent").and_then(|v| v.to_str().ok());
    Ok(Json(reboot_schedule::save(&state.db, &admin, &body, "panel", ip.as_deref(), ua).await?))
}

// ── Server → OS Updates ─────────────────────────────────────────────

/// GET /admin/server/updates -- settings, pending updates by class, window,
/// reboot pending, last run, what a window run waits for.
async fn updates_status(RequireAdmin(_admin): RequireAdmin, State(state): State<Arc<AppState>>) -> Result<impl IntoResponse, AppError> {
    Ok(Json(os_updates::status(&state).await?))
}

/// GET /admin/server/updates/settings
async fn updates_settings_get(RequireAdmin(_admin): RequireAdmin, State(state): State<Arc<AppState>>) -> Result<impl IntoResponse, AppError> {
    Ok(Json(os_updates::settings(&state.db).await?))
}

/// PUT /admin/server/updates/settings -- only the fields given change.
async fn updates_settings_put(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<amira_updates::policy::SettingsPatch>,
) -> Result<impl IntoResponse, AppError> {
    let ip = crate::services::real_ip::client_ip_behind_proxy(&headers);
    let ua = headers.get("user-agent").and_then(|v| v.to_str().ok());
    Ok(Json(os_updates::save_settings(&state.db, Some(admin.id), &body, "panel", ip.as_deref(), ua).await?))
}

/// POST /admin/server/updates/check -- refresh the package lists and
/// classify now (takes up to a few minutes).
async fn updates_check(RequireAdmin(_admin): RequireAdmin, State(state): State<Arc<AppState>>) -> Result<impl IntoResponse, AppError> {
    os_updates::check(&state.db, true).await?;
    Ok(Json(os_updates::status(&state).await?))
}

#[derive(Debug, Deserialize)]
struct ApplyBody {
    /// Also apply the maintenance-window class now (Docker, databases,
    /// kernel, non-security updates) — restarts workloads.
    #[serde(default)]
    include_window: bool,
}

/// POST /admin/server/updates/apply -- start a run now (202): the automatic
/// class, plus the window class with `include_window`. The page then polls
/// GET /admin/server/updates.
async fn updates_apply(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(body): Json<ApplyBody>,
) -> Result<Response, AppError> {
    let mut classes = vec![amira_updates::classify::Class::Automatic];
    if body.include_window {
        classes.push(amira_updates::classify::Class::Window);
    }
    os_updates::spawn_apply(state.clone(), classes, Some(admin.id))?;
    Ok((StatusCode::ACCEPTED, Json(json!({ "started": true, "include_window": body.include_window }))).into_response())
}

#[derive(Debug, Deserialize)]
struct RunsQuery {
    #[serde(default)]
    limit: Option<i64>,
}

/// GET /admin/server/updates/runs -- the history, newest first.
async fn updates_runs(
    RequireAdmin(_admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(q): Query<RunsQuery>,
) -> Result<impl IntoResponse, AppError> {
    Ok(Json(json!({ "runs": os_updates::runs(&state.db, q.limit.unwrap_or(50)).await? })))
}

/// GET /admin/server/updates/runs/{id} -- one run with its checks and output.
async fn updates_run(
    RequireAdmin(_admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<impl IntoResponse, AppError> {
    Ok(Json(os_updates::run_detail(&state.db, id).await?))
}
