use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{FromRequest, State};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use axum_extra::extract::Multipart;

use crate::error::AppError;
use crate::middleware::auth::RequireAdmin;
use crate::services::settings;
use crate::state::AppState;
use sqlx;

/// Build the settings route tree.
///
/// All routes require admin privileges (`RequireAdmin` extractor).
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(get_settings).put(update_settings))
        .route("/panel-ssl", axum::routing::post(provision_panel_ssl))
        .route("/panel-ssl/status", get(get_panel_ssl_status))
        .route("/public-ip", get(get_public_ip).put(put_public_ip))
}

/// Build the public branding route tree.
///
/// No authentication required -- used by the login page and app shell.
pub fn branding_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(get_branding))
        .route("/panel-urls", get(get_panel_urls))
}

/// GET /admin/settings -- return all panel settings grouped by category.
async fn get_settings(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<HashMap<String, HashMap<String, String>>>, AppError> {
    let mut all = settings::get_all_settings(&state.db).await?;

    // Redact smtp_pass so the frontend never sees the ciphertext.
    if let Some(email_settings) = all.get_mut("email") {
        if email_settings.contains_key("smtp_pass") {
            email_settings.insert("smtp_pass".to_owned(), "[encrypted]".to_owned());
        }
    }

    Ok(Json(all))
}

/// PUT /admin/settings -- update one or more panel settings.
///
/// Accepts a JSON body of `{ "key": "value", ... }` pairs.
///
/// The caller's IP is resolved before the body is consumed, so a save of
/// `admin_allowed_ips` can be refused when the new list would lock this admin
/// out. `extract_display_ip` is the same helper the rate limiter and the
/// allowlist middleware use, so all three agree on who the client is behind
/// nginx.
async fn update_settings(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    req: axum::extract::Request,
) -> Result<Json<serde_json::Value>, AppError> {
    use crate::services::session_policy;
    let caller_ip = crate::middleware::rate_limit::extract_display_ip(&req);

    let Json(body): Json<HashMap<String, String>> = Json::from_request(req, &*state)
        .await
        .map_err(|e| AppError::BadRequest(format!("invalid JSON body: {e}")))?;

    // Sign-in policy (enforced 2FA, idle timeout): validated values only,
    // and the owner may not enforce 2FA before setting it up on their own
    // account — they would be sent to the setup page on the spot.
    for (key, value) in &body {
        session_policy::validate_setting(key, value)?;
    }
    if let Some(value) = body.get("enforce_2fa") {
        session_policy::invalidate();
        let current = session_policy::current(&state.db).await;
        if session_policy::TwoFactorScope::parse(value) != Some(current.enforce_2fa) {
            session_policy::check_enforce_change(&state.db, admin.id, &admin.role, value).await?;
        }
    }

    let new_hostname = body.get("hostname").map(|h| h.trim().to_ascii_lowercase());
    // A hostname the web server cannot carry is refused before it is saved.
    if let Some(h) = new_hostname.as_deref().filter(|h| !h.is_empty()) {
        super::setup::validate_panel_certificate_hostname(h)?;
    }
    let old_hostname: Option<String> = if new_hostname.is_some() {
        sqlx::query_scalar("SELECT value FROM panel_settings WHERE key = 'hostname'").fetch_optional(&state.db).await?
    } else {
        None
    };
    settings::update_settings(&state.db, body, Some(&caller_ip)).await?;
    // A new panel hostname: the web server answers on it at once, and a
    // webmail address derived from the old one follows.
    if let Some(new) = new_hostname.filter(|n| Some(n) != old_hostname.as_ref() && !n.is_empty()) {
        crate::services::webserver::forget_derived_webmail(old_hostname.as_deref().unwrap_or(""), &new).await;
        super::setup::name_panel_now(&state, &new).await;
    }
    // Enforced 2FA and the idle timeout apply from the next request.
    session_policy::invalidate();
    Ok(Json(serde_json::json!({ "success": true })))
}

/// GET /api/v1/branding -- public (no auth required).
///
/// Returns branding settings for the login page and app shell.
async fn get_branding(State(state): State<Arc<AppState>>) -> Result<impl IntoResponse, AppError> {
    let branding = settings::get_settings_by_category(&state.db, "branding").await?;

    // Sanitize custom_css to prevent XSS via style-tag breakout.
    let custom_css = branding
        .get("custom_css")
        .cloned()
        .unwrap_or_default()
        .replace('<', "")
        .replace('>', "");

    Ok(Json(serde_json::json!({
        "panel_name": branding.get("panel_name").cloned().unwrap_or_default(),
        "panel_description": branding.get("panel_description").cloned().unwrap_or_default(),
        "logo_url": branding.get("logo_url").cloned().unwrap_or_default(),
        "favicon_url": branding.get("favicon_url").cloned().unwrap_or_default(),
        "primary_color": branding.get("primary_color").cloned().unwrap_or_default(),
        "footer_text": branding.get("footer_text").cloned().unwrap_or_default(),
        "custom_css": custom_css,
        "login_background_url": branding.get("login_background_url").cloned().unwrap_or_default(),
    })))
}

/// GET /api/v1/branding/panel-urls -- public (no auth required).
///
/// Returns the panel hostname, port, and derived MCP URLs so frontend pages
/// can display the correct connection instructions for any Amira Solo instance.
/// Solo uses Nginx on port 443 as primary, so `mcp_url` and `connector_url`
/// both use the clean domain (no port). `fallback_url` includes the panel port.
async fn get_panel_urls(
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let general = settings::get_settings_by_category(&state.db, "general").await?;
    let hostname = general
        .get("hostname")
        .cloned()
        .unwrap_or_else(|| "localhost".into());
    let panel_port = general
        .get("panel_port")
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(3080)
        .to_string();

    // Primary URL: port 443 (standard HTTPS, clean domain — works for all clients)
    let mcp_url = format!("https://{hostname}/api/v1/mcp");
    // Connector URL: same as primary (port 443) for Claude.ai OAuth connectors
    let connector_url = mcp_url.clone();
    // Fallback URL: includes panel port for direct access
    let fallback_url = format!("https://{hostname}:{panel_port}/api/v1/mcp");

    // Webmail URL: use the configured setting; otherwise derive it from the
    // panel hostname (panel.example.com -> webmail.example.com). Never a
    // hardcoded foreign domain — every Solo install has its own webmail host.
    let webmail_url = webmail_url_from(&general, &hostname);

    Ok(Json(serde_json::json!({
        "hostname": hostname,
        "panel_port": panel_port,
        "mcp_url": mcp_url,
        "connector_url": connector_url,
        "fallback_url": fallback_url,
        "webmail_url": webmail_url,
    })))
}

/// The webmail base URL: the `webmail_url` setting, otherwise
/// `https://webmail.<apex of the panel hostname>` — the name the webmail
/// server block and its certificate carry (`routes::setup`).
fn webmail_url_from(general: &std::collections::HashMap<String, String>, hostname: &str) -> String {
    general
        .get("webmail_url")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.trim_end_matches('/').to_owned())
        .unwrap_or_else(|| {
            let (apex, _) = crate::services::dns::extract_apex_domain(hostname);
            format!("https://webmail.{apex}")
        })
}

/// The webmail base URL (see [`webmail_url_from`]), used by the panel's
/// one-click webmail login.
pub async fn webmail_base_url(db: &sqlx::PgPool) -> Result<String, AppError> {
    let general = settings::get_settings_by_category(db, "general").await?;
    let hostname = general.get("hostname").cloned().unwrap_or_else(|| "localhost".into());
    Ok(webmail_url_from(&general, &hostname))
}

/// Maximum upload size for branding assets (2 MB).
const MAX_UPLOAD_SIZE: usize = 2 * 1024 * 1024;

/// Allowed file extensions for branding asset uploads.
const ALLOWED_EXTENSIONS: &[&str] = &["png", "jpg", "jpeg", "svg", "ico"];

/// POST /api/v1/admin/settings/upload -- admin only.
///
/// Accepts multipart form data with a single file field. Validates file type
/// (png, jpg, jpeg, svg, ico) and max size (2 MB). Stores the file in
/// `/opt/amira-solo/static/branding/` and returns the URL path.
pub async fn upload_branding_asset(
    RequireAdmin(_admin): RequireAdmin,
    State(_state): State<Arc<AppState>>,
    mut multipart: Multipart,
) -> Result<Json<serde_json::Value>, AppError> {
    let field = multipart
        .next_field()
        .await
        .map_err(|e| AppError::BadRequest(format!("failed to read multipart field: {e}")))?
        .ok_or_else(|| AppError::BadRequest("no file field provided".to_owned()))?;

    let filename = field.file_name().map(ToOwned::to_owned).unwrap_or_default();

    // Extract and validate the file extension.
    let ext = filename
        .rsplit('.')
        .next()
        .map(str::to_lowercase)
        .unwrap_or_default();

    if !ALLOWED_EXTENSIONS.contains(&ext.as_str()) {
        return Err(AppError::Validation(format!(
            "unsupported file type '.{ext}'; allowed: {}",
            ALLOWED_EXTENSIONS.join(", ")
        )));
    }

    // Read the file data and enforce size limit.
    let data = field
        .bytes()
        .await
        .map_err(|e| AppError::BadRequest(format!("failed to read file data: {e}")))?;

    if data.len() > MAX_UPLOAD_SIZE {
        return Err(AppError::Validation(format!(
            "file size ({} bytes) exceeds maximum allowed ({MAX_UPLOAD_SIZE} bytes)",
            data.len()
        )));
    }

    // Ensure the upload directory exists.
    let upload_dir = "/opt/amira-solo/static/branding";
    let mkdir_out = crate::sudo::Sudo::new()
        .args(["mkdir", "-p", "--", upload_dir])
        .output()
        .await
        .map_err(|e| AppError::Io(format!("failed to create upload directory: {e}")))?;
    if !mkdir_out.status.success() {
        return Err(AppError::Io(
            "failed to create branding upload directory".into(),
        ));
    }

    // Generate a unique filename.
    let file_id = uuid::Uuid::new_v4();
    let dest_name = format!("branding_{file_id}.{ext}");
    let dest_path = format!("{upload_dir}/{dest_name}");

    // Write via sudo tee (amira user may not own the directory).
    {
        use tokio::io::AsyncWriteExt;
        let mut child = crate::sudo::Sudo::new()
            .args(["tee", "--", &dest_path])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .map_err(|e| AppError::Io(format!("failed to write file: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(&data)
                .await
                .map_err(|e| AppError::Io(format!("failed to write file: {e}")))?;
            drop(stdin);
        }
        let status = child
            .wait()
            .await
            .map_err(|e| AppError::Io(format!("failed to write file: {e}")))?;
        if !status.success() {
            return Err(AppError::Io(format!(
                "failed to write branding file to {dest_path}"
            )));
        }
    }

    let url = format!("/static/branding/{dest_name}");

    Ok(Json(serde_json::json!({ "url": url })))
}

// ---------------------------------------------------------------------------
// Panel SSL management
// ---------------------------------------------------------------------------

/// GET /admin/settings/panel-ssl/status — return current panel SSL certificate info.
async fn get_panel_ssl_status(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let hostname: Option<(String,)> =
        sqlx::query_as("SELECT value FROM panel_settings WHERE key = 'hostname'")
            .fetch_optional(&state.db)
            .await?;

    let hostname = hostname.map(|(v,)| v).unwrap_or_default();

    if hostname.is_empty() {
        return Ok(Json(serde_json::json!({
            "has_ssl": false,
            "hostname": "",
            "message": "Hostname not configured"
        })));
    }

    // Check if LE cert exists
    let cert_path = format!("/opt/amira-solo/ssl/certs/{hostname}/fullchain.pem");
    let has_cert = tokio::fs::metadata(&cert_path).await.is_ok();

    // Try to read expiry from cert
    let expiry = if has_cert {
        let output = crate::sudo::Sudo::new()
            .args(["openssl", "x509", "-enddate", "-noout", "-in", &cert_path])
            .output()
            .await
            .ok();
        output
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| s.strip_prefix("notAfter=").map(|d| d.trim().to_string()))
    } else {
        None
    };

    Ok(Json(serde_json::json!({
        "has_ssl": has_cert,
        "hostname": hostname,
        "cert_path": if has_cert { cert_path } else { String::new() },
        "expires": expiry,
    })))
}

/// GET /admin/settings/public-ip — the address DNS records use for this
/// server, and whether it sits behind NAT.
async fn get_public_ip(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<crate::services::public_ip::Status>, AppError> {
    let dns = state
        .config
        .dns
        .as_ref()
        .ok_or_else(|| AppError::Validation("DNS is not configured on this server".to_owned()))?;
    Ok(Json(crate::services::public_ip::status(&state.db, dns).await))
}

#[derive(serde::Deserialize)]
struct PublicIpBody {
    /// A public IPv4 address, or null/empty to go back to detecting it.
    override_ipv4: Option<String>,
}

/// PUT /admin/settings/public-ip — set or clear the public address used in
/// DNS records behind NAT; records move to it straight away.
async fn put_public_ip(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(body): Json<PublicIpBody>,
) -> Result<Json<crate::services::public_ip::Status>, AppError> {
    let dns = state
        .config
        .dns
        .as_ref()
        .ok_or_else(|| AppError::Validation("DNS is not configured on this server".to_owned()))?;
    if !crate::services::public_ip::is_private_ipv4(&dns.server_ipv4) {
        return Err(AppError::Validation(format!(
            "This server's address {} is already public; DNS records use it directly",
            dns.server_ipv4
        )));
    }
    let encryption_key = state
        .config
        .backups
        .as_ref()
        .and_then(|b| b.encryption_key.as_ref())
        .and_then(|k| crate::services::crypto::parse_encryption_key(k).ok());
    crate::services::public_ip::set_override(
        &state.db,
        dns,
        &state.http_client,
        encryption_key.as_ref(),
        body.override_ipv4.as_deref(),
    )
    .await?;
    Ok(Json(crate::services::public_ip::status(&state.db, dns).await))
}

/// POST /admin/settings/panel-ssl — provision or renew the panel SSL certificate.
async fn provision_panel_ssl(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, AppError> {
    // Read hostname
    let hostname: Option<(String,)> =
        sqlx::query_as("SELECT value FROM panel_settings WHERE key = 'hostname'")
            .fetch_optional(&state.db)
            .await?;

    let hostname = hostname
        .map(|(v,)| v.trim().to_ascii_lowercase())
        .ok_or_else(|| AppError::Validation("hostname not configured yet".to_owned()))?;
    super::setup::validate_panel_certificate_hostname(&hostname)?;

    // Get ACME email
    let acme_email: Option<(String,)> =
        sqlx::query_as("SELECT value FROM panel_settings WHERE key = 'acme_email'")
            .fetch_optional(&state.db)
            .await?;

    let email = match acme_email.map(|(v,)| v).filter(|v| !v.is_empty()) {
        Some(e) => e,
        None => {
            let admin_email: Option<(String,)> = sqlx::query_as(
                "SELECT email FROM accounts WHERE role = 'admin' ORDER BY id LIMIT 1",
            )
            .fetch_optional(&state.db)
            .await?;
            admin_email.map(|(v,)| v).ok_or_else(|| {
                AppError::Validation(
                    "No ACME email configured. Set acme_email in settings first.".to_owned(),
                )
            })?
        }
    };

    if !email.contains('@') || !email.contains('.') {
        return Err(AppError::Validation(
            "ACME contact email must be a valid email address".to_owned(),
        ));
    }

    let ssl_config = state
        .config
        .ssl
        .as_ref()
        .ok_or_else(|| AppError::Internal("SSL configuration not found".to_owned()))?;
    super::setup::validate_nginx_path(&ssl_config.acme_challenge_dir, "ACME challenge directory")?;

    let ssl_config_with_email = crate::config::SslConfig {
        acme_contact_email: Some(email.clone()),
        ..ssl_config.clone()
    };

    let webmail_domain = super::setup::webmail_domain_for(&hostname).await;

    // An order for a name that does not point here only burns Let's
    // Encrypt's failed-validation allowance.
    let addrs =
        crate::services::acme_dns_check::ServerAddrs::discover(state.config.dns.as_ref()).await;
    let host_check = crate::services::acme_dns_check::check(&hostname, &addrs).await;
    if !host_check.can_validate() {
        return Err(AppError::Validation(crate::services::acme_dns_check::explain(
            &hostname,
            &host_check,
            &addrs,
        )));
    }
    let webmail_ready = crate::services::acme_dns_check::check(&webmail_domain, &addrs)
        .await
        .can_validate();

    // Create temporary ACME vhost
    let acme_vhost_path = "/etc/nginx/sites-available/amira-acme-panel-ssl.conf";
    let acme_link_path = "/etc/nginx/sites-enabled/amira-acme-panel-ssl.conf";
    let acme_challenge_dir = &ssl_config.acme_challenge_dir;

    let acme_vhost = format!(
        r#"server {{
    listen 80;
    listen [::]:80;
    server_name {hostname} {webmail_domain};
    location /.well-known/acme-challenge/ {{ alias {acme_challenge_dir}/; }}
    location / {{ return 444; }}
}}
"#
    );

    super::setup::install_temporary_acme_vhost(acme_vhost_path, acme_link_path, &acme_vhost)
        .await?;

    // Issue certificate (webmail as a SAN once its record is ready)
    let mut cert_domains = if webmail_ready {
        format!("{hostname},{webmail_domain}")
    } else {
        hostname.clone()
    };
    // MiraServe serves webmail on mail.<panel hostname> too: that name
    // joins the certificate once it points here.
    let mail_name = format!("mail.{hostname}");
    if crate::services::webserver::is_miraserve()
        && mail_name != webmail_domain
        && crate::services::acme_dns_check::check(&mail_name, &addrs).await.can_validate()
    {
        cert_domains.push(',');
        cert_domains.push_str(&mail_name);
    }
    let cert_result =
        crate::services::letsencrypt::request_certificate(&cert_domains, &ssl_config_with_email)
            .await;

    // Clean up temporary ACME vhost regardless of ACME outcome.
    super::setup::remove_temporary_acme_vhost(acme_vhost_path, acme_link_path).await?;

    match cert_result {
        Ok(result) => {
            tracing::info!(
                hostname = %hostname,
                cert_path = %result.cert_path,
                "Panel SSL certificate issued"
            );

            // Update panel vhost with the new cert
            super::setup::update_panel_vhost_for_hostname(
                &hostname,
                &result.cert_path,
                &result.key_path,
                &ssl_config.acme_challenge_dir,
            )
            .await?;

            crate::services::nginx::reload_nginx().await?;

            Ok(Json(serde_json::json!({
                "success": true,
                "message": format!(
                    "SSL certificate issued for {hostname}, valid until {}",
                    result.valid_until.format("%Y-%m-%d")
                )
            })))
        }
        Err(e) => {
            crate::services::nginx::reload_nginx().await?;
            Err(AppError::Internal(format!("SSL provisioning failed: {e}")))
        }
    }
}
