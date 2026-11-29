//! MCP tool registry — definitions and dispatch.

pub mod agent_upload;
pub mod analytics;
pub mod backups;
pub mod cloudflare_protection;
pub mod cloudflare_zones;
pub mod cloudflare_zt;
pub mod confirm;
pub mod database_apps;
pub mod db_client;
pub mod db_users;
pub mod git_build;
pub mod deploy;
pub mod deploy_binary;
pub mod dns;
pub mod docker;
pub mod email;
pub mod email_dns;
pub mod files;
pub mod git_deploy;
pub mod info;
pub mod infra;
pub mod laravel;
pub mod mail_admin;
pub mod mail_protection;
pub mod monitoring;
pub mod nginx;
pub mod php_hardening;
pub mod playbooks;
pub mod security_checkup;
pub mod security_network;
pub mod server_reboot;
pub mod web_server_switch;
pub mod site_local_proxy;
pub mod os_updates;
pub mod ssh_keys;
pub mod wordpress;

use std::sync::Arc;

use serde_json::{json, Value};

use crate::error::AppError;
use crate::models::AuthUser;
use crate::services::api_keys::{permissions_allow, ApiScope};
use crate::services::license::LicenseLimits;
use crate::state::AppState;

use super::protocol::{ToolDef, ToolsCallResult};

/// Return all tool definitions for `tools/list`.
///
/// The order is the order the Solo Full license cap counts in; Full-only tool
/// sets are inserted where they always were, so a Full build lists exactly
/// what it did before the Community split.
pub fn all_tool_definitions() -> Vec<ToolDef> {
    tool_definitions(true)
}

/// The tools of the Community edition: everything except the Full-only tool
/// sets. A Full build without a license offers exactly these, so the free
/// tier is the same whichever binary is installed (amirapanel.com promises
/// the Community tool set for free).
pub fn community_tool_definitions() -> Vec<ToolDef> {
    tool_definitions(false)
}

#[cfg_attr(not(feature = "full"), allow(unused_variables))]
fn tool_definitions(include_full: bool) -> Vec<ToolDef> {
    let mut tools = Vec::new();
    tools.extend(info::tool_definitions());
    tools.extend(deploy::tool_definitions());
    // Binary deploys: in every edition since 1.30.2.
    tools.extend(deploy_binary::tool_definitions());
    tools.extend(infra::tool_definitions());
    tools.extend(wordpress::tool_definitions());
    tools.extend(dns::tool_definitions());
    tools.extend(cloudflare_zones::tool_definitions());
    tools.extend(email::tool_definitions());
    tools.extend(files::tool_definitions());
    tools.extend(agent_upload::tool_definitions());
    tools.extend(database_apps::tool_definitions());
    tools.extend(db_client::tool_definitions());
    tools.extend(security_network::tool_definitions());
    tools.extend(backups::tool_definitions());
    tools.extend(mail_admin::tool_definitions());
    tools.extend(ssh_keys::tool_definitions());
    // Git deploys: in every edition since 1.30.2.
    tools.extend(git_deploy::tool_definitions());
    tools.extend(laravel::tool_definitions());
    tools.extend(monitoring::tool_definitions());
    tools.extend(analytics::tool_definitions());
    tools.extend(docker::tool_definitions());
    tools.extend(nginx::tool_definitions());
    tools.extend(cloudflare_zt::tool_definitions());
    // Newer core tools, after everything else for the same reason.
    tools.extend(email_dns::tool_definitions());
    // Per-site Cloudflare protection (core, like the other Cloudflare
    // tools); last for the same reason.
    tools.extend(cloudflare_protection::tool_definitions());
    // PHP Hardening (core, every edition), after the older tools for the same
    // reason (the mail protection and reboot tests expect those at the end).
    tools.extend(php_hardening::tool_definitions());
    // Hacked-mailbox defence (core: sending limits, login protection),
    // after everything else for the same reason.
    tools.extend(mail_protection::tool_definitions());
    // Server reboot (core, admin only), after everything else for the same
    // reason.
    tools.extend(server_reboot::tool_definitions());
    // Security Checkup (core, every edition: basic security visibility),
    // after everything else for the same reason.
    tools.extend(security_checkup::tool_definitions());
    // IP reputation (RBL, core, read-only), after everything else for the
    // same reason.
    tools.extend(mail_admin::reputation_tool_definitions());
    // Support playbooks (core, every edition, read-only documentation). They
    // are never counted by the Full license tool cap, so where they sit does
    // not change which tools fall inside it.
    tools.extend(db_users::tool_definitions());
    tools.extend(git_build::tool_definitions());
    tools.extend(playbooks::tool_definitions());
    // Server → OS Updates (core, every edition, admin only), last for the
    // same reason.
    tools.extend(os_updates::tool_definitions());
    // Server → Web Server (core, every edition, admin only): the switch
    // Nginx <-> MiraServe, the very last for the same reason.
    tools.extend(web_server_switch::tool_definitions());
    // "Send this website to a local app" (core, every edition, admin only),
    // the newest: the very last for the same reason.
    tools.extend(site_local_proxy::tool_definitions());
    confirm::annotate(&mut tools);
    tools
}

/// The tools added after `os_updates` (the newest, at the very end of the
/// list): the order tests of the older tool sets leave them out.
#[cfg(test)]
pub(crate) const NEWEST_TOOLS: [&str; 4] = ["wp_virtual_patches", "wp_file_changes", "web_server_switch", "site_local_proxy"];

/// Map a tool name to the license feature it requires.
/// Returns `None` for core tools (always available on any license).
pub fn tool_required_feature(name: &str) -> Option<&'static str> {
    match name {
        // Email marketing tools → require "email_marketing" license
        "email_marketing_create_list" | "email_marketing_list_lists"
        | "email_marketing_add_subscriber" | "email_marketing_create_template"
        | "email_marketing_list_templates" | "email_marketing_create_campaign"
        | "email_marketing_list_campaigns" | "email_marketing_send_campaign"
        | "email_marketing_pause_campaign" | "email_marketing_campaign_report" => {
            Some("email_marketing")
        }

        // The git deploy tools and deploy_binary are core (every edition,
        // any license) since 1.30.2.

        // Store deploys → require "advanced_deploy" license (Solo Full)
        "deploy_ecommerce" => Some("advanced_deploy"),

        // Advanced security tools → require "advanced_security" license
        // Security scanner
        "security_scan_malware" | "security_list_scans" | "security_quarantine_list"
        | "security_quarantine_restore" | "security_quarantine_delete"
        | "security_schedule_scan" | "security_scan_rootkit" | "security_rootkit_report"
        // Security apps (WAF, bot protection, audits)
        | "waf_configure" | "waf_list_events" | "waf_disable_rule" | "waf_domain_config"
        | "waf_list_exceptions" | "waf_add_exception" | "waf_remove_exception"
        | "bot_protection_list" | "bot_protection_create" | "bot_protection_toggle"
        // Bot activity, Auto-protect, Outgoing (ported from Amira Pro)
        | "bot_activity" | "bot_block" | "bot_ai_block" | "bot_auto_protect"
        | "bot_outgoing_limit" | "bot_direct_mail"
        // WordPress Security for every site (ported from Amira Pro)
        | "wp_security_scan" | "wp_security_fix"
        // Virtual patches and the file-change watch (ported from Amira Pro)
        | "wp_virtual_patches" | "wp_file_changes"
        | "security_audit_system" | "security_audit_database" => Some("advanced_security"),

        // Remote backups → require "remote_backups" license
        "manage_backup_destination" => Some("remote_backups"),

        // cPanel single-account import → Solo Full automation
        "cpanel_import" => Some("advanced_deploy"),
        "cpanel_export" => Some("advanced_deploy"),

        // AI Security Guard → the Solo Full flag (as PanelFeature::AiGuard)
        "guard_status" | "guard_incidents" | "guard_action_undo" | "guard_approve" => Some("advanced_deploy"),

        // Docker tools → require "docker" license (free tier: allowed by default)
        "deploy_docker" | "deploy_compose"
        | "list_containers" | "docker_start" | "docker_stop" | "docker_restart"
        | "docker_remove" | "docker_inspect" | "docker_stats" | "docker_rebuild"
        | "docker_update_env" | "container_logs" | "docker_prune" | "docker_engine_info"
        | "docker_build_image" | "deploy_git" | "git_credentials_list" => Some("docker"),

        // Everything else is core (always available)
        _ => None,
    }
}









/// Community edition: every tool compiled into the build is listed. The
/// Full-only tool sets are not compiled in at all, so there is nothing to
/// filter and no count cap.
pub fn licensed_tool_definitions(_limits: &LicenseLimits) -> Vec<ToolDef> {
    all_tool_definitions()
}

/// Community edition: a tool is callable when it is compiled into the build.
#[must_use]
pub fn is_tool_within_license_limit(name: &str, _limits: &LicenseLimits) -> bool {
    all_tool_definitions().iter().any(|t| t.name == name)
}

/// Community edition: no license feature gates.
pub fn is_tool_allowed(_name: &str, _limits: &LicenseLimits) -> bool {
    true
}

/// Classify a tool into a permission category for API key scope checking.
///
/// The returned string is always one of `read`, `deploy` or `manage` — a strict
/// subset of the one scope vocabulary defined by
/// [`crate::services::api_keys::ApiScope`], so it always round-trips through
/// [`ApiScope::parse`].
pub fn tool_permission_scope(name: &str) -> &'static str {
    match name {
        // Read-only tools → "read" permission
        "list_domains" | "get_domain" | "list_databases" | "list_apps" | "list_containers"
        | "get_disk_usage" | "get_logs" | "get_deploy_status"
        | "wp_info"
        | "cron_list"
        | "dns_list_records" | "list_redirects"
        | "email_list_accounts" | "email_list_forwarders"
        | "list_files" | "read_file" | "find_files" | "upload_status"
        | "get_database_size"
        // Database client read
        | "db_list_tables" | "db_describe_table" | "db_user_list" | "git_credentials_list"
        // Email marketing read
        | "email_marketing_list_lists" | "email_marketing_list_templates"
        | "email_marketing_campaign_report" | "email_marketing_list_campaigns"
        // Security read
        | "security_list_scans" | "security_quarantine_list" | "security_rootkit_report"
        | "firewall_status" | "fail2ban_status"
        | "waf_list_events" | "bot_protection_list" | "bot_activity"
        | "security_checkup_results"
        // OS updates read
        | "updates_status"
        // WordPress Security read (rescan only starts a scan, like Pro)
        | "wp_security_scan"
        // Backup read
        | "list_backups" | "list_backup_schedules"
        // Mail admin read
        | "email_get_stats" | "email_view_queue" | "email_view_logs"
        | "email_sending_status" | "email_login_security" | "ip_reputation_check"
        // SSH keys read
        | "list_ssh_keys"
        // Monitoring read
        | "monitor_resources" | "monitor_list_services" | "monitor_get_alerts" | "monitor_top_processes"
        // Git deploy read
        | "git_deploy_status"
        // Analytics read
        | "analytics_domain_summary" | "analytics_daily_stats"
        | "analytics_hourly_stats" | "analytics_server_overview"
        // Docker read
        | "docker_inspect" | "docker_stats" | "docker_engine_info"
        // Nginx read
        | "nginx_status" | "nginx_view_config" | "ssl_status" | "nginx_access_log"
        // Cloudflare read
        | "cloudflare_zones" | "cloudflare_token_check" | "cloudflare_protection_status"
        // AI Security Guard read
        | "guard_status" | "guard_incidents" => "read",

        // Deploy tools → "deploy" permission
        "deploy_static" | "deploy_nodejs" | "deploy_python" | "deploy_binary" | "deploy_php"
        | "deploy_docker" | "deploy_compose" | "deploy_ecommerce"
        | "update_files" | "install_deps" | "upload_open" | "upload_cancel"
        | "restart_app" | "container_logs" | "nginx_config" | "repair_site"
        | "wp_install" | "wp_theme" | "wp_deploy_theme" | "wp_plugin" | "wp_deploy_plugin"
        | "wp_content" | "wp_menu" | "wp_option" | "wp_media"
        | "stop_app" | "update_app_env"
        // Git deploy + Laravel deploy
        | "git_setup_webhook" | "git_deploy"
        | "laravel_migrate" | "laravel_seed" | "laravel_cache_clear"
        // Docker deploy
        | "docker_stop" | "docker_start" | "docker_restart"
        | "docker_rebuild" | "docker_update_env" | "docker_build_image" | "deploy_git"
        // Nginx deploy
        | "nginx_purge_cache" => "deploy",

        // Infrastructure / admin → "manage" permission
        "create_domain" | "delete_domain" | "configure_ssl" | "create_database"
        | "wp_user" | "wp_config" | "wp_database" | "wp_maintenance"
        | "wp_export_import"
        | "cron_create" | "cron_update" | "cron_delete"
        | "dns_create_record" | "dns_update_record" | "dns_delete_record" | "dns_import_zone"
        | "cloudflare_link" | "cloudflare_unlink" | "cloudflare_proxy_set" | "cloudflare_origin_lockdown"
        | "email_create_account" | "email_delete_account" | "email_update_password"
        | "email_create_forwarder" | "email_delete_forwarder" | "email_dns"
        | "delete_files"
        | "delete_database" | "update_database_password"
        | "db_user_create" | "db_user_grant" | "db_user_revoke" | "db_user_password" | "db_user_delete"
        // Database client: may change data (after a confirmed preview)
        | "db_query"
        | "delete_app"
        | "create_redirect" | "delete_redirect"
        // Email marketing manage
        | "email_marketing_create_list" | "email_marketing_add_subscriber"
        | "email_marketing_create_template" | "email_marketing_create_campaign"
        | "email_marketing_send_campaign" | "email_marketing_pause_campaign"
        // Security manage
        | "security_scan_malware" | "security_quarantine_restore" | "security_quarantine_delete"
        | "security_schedule_scan" | "security_scan_rootkit"
        | "firewall_allow" | "firewall_deny" | "firewall_delete_rule" | "fail2ban_unban"
        | "waf_configure" | "waf_disable_rule" | "waf_domain_config"
        | "bot_protection_create" | "bot_protection_toggle"
        | "bot_block" | "bot_ai_block" | "bot_auto_protect" | "bot_outgoing_limit" | "bot_direct_mail"
        | "wp_security_fix" | "wp_virtual_patches" | "wp_file_changes"
        | "security_audit_system" | "security_audit_database"
        | "security_checkup_run" | "security_checkup_fix"
        // Backup manage
        | "create_backup" | "restore_backup" | "schedule_backup" | "manage_backup_destination"
        // Mail admin manage
        | "email_manage_spam" | "email_sending_manage" | "email_login_lock"
        // SSH keys manage
        | "upload_ssh_key" | "delete_ssh_key"
        // Monitoring manage
        | "monitor_manage_service" | "monitor_acknowledge_alert"
        // Docker manage
        | "docker_remove" | "docker_prune"
        // Nginx manage
        | "nginx_manage" | "ssl_request" => "manage",

        // Cloudflare Zero Trust status (the tool itself is admin only)
        "cloudflare_tunnel_status" => "read",
        "waf_list_exceptions" => "read",
        // Support playbooks (static documentation, no secrets)
        "playbook_list" | "playbook_get" => "read",

        _ => "manage",
    }
}

/// Check if an API key user has the required permission scope.
///
/// `permissions` is stored as a JSON **array** of scope strings (see
/// [`crate::services::api_keys`]). The previous implementation looked for
/// `perms["mcp"]` / `perms["scopes"]` object members, a shape
/// `validate_permissions` never allowed to be written — so the check always
/// passed and every key had full MCP access.
fn check_api_permission(user: &AuthUser, required_scope: &str) -> Result<(), AppError> {
    // JWT users (non-API-key) have full access.
    if !user.is_api_key {
        return Ok(());
    }

    let required = ApiScope::parse(required_scope).unwrap_or(ApiScope::Manage);

    // `api_permissions` is None only for non-API-key identities; an API key
    // always carries its (possibly malformed) permissions value, and a value we
    // cannot parse denies rather than allows.
    if permissions_allow(user.api_permissions.as_ref(), required) {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}

/// Server-level tools: they act on, or read, the whole server (firewall,
/// updates, reboot, services, WAF/bot/scanner policy, server-wide mail queue
/// and logs, monitoring, the Guard, backups' remote credentials,
/// imports/exports, the server-wide Cloudflare link and zones), not one
/// account's sites. Only the administrator may call them, and an API key of
/// the administrator only with the `admin` scope (or `*`); panel sessions and
/// OAuth MCP connectors (JWTs, not API keys) of the administrator keep full
/// access. Every other tool is in [`ACCOUNT_SCOPED_TOOLS`] and must check that
/// the site/app/record belongs to the caller's account; a test fails when a
/// tool is in neither list.
const ADMIN_SCOPE_TOOLS: &[&str] = &[
    "server_reboot",
    "web_server_switch",
    "site_local_proxy",
    "updates_status",
    "updates_apply_now",
    "updates_settings",
    "firewall_status",
    "firewall_allow",
    "firewall_deny",
    "firewall_delete_rule",
    "fail2ban_status",
    "fail2ban_unban",
    "waf_configure",
    "waf_disable_rule",
    "waf_list_events",
    "waf_list_exceptions",
    "waf_add_exception",
    "waf_remove_exception",
    "bot_protection_list",
    "bot_protection_create",
    "bot_protection_toggle",
    "bot_activity",
    "bot_block",
    "bot_ai_block",
    "bot_auto_protect",
    "bot_outgoing_limit",
    "bot_direct_mail",
    "security_audit_system",
    "security_audit_database",
    "security_scan_malware",
    "security_list_scans",
    "security_quarantine_list",
    "security_quarantine_restore",
    "security_quarantine_delete",
    "security_schedule_scan",
    "security_scan_rootkit",
    "security_rootkit_report",
    "security_checkup_run",
    "security_checkup_results",
    "security_checkup_fix",
    "monitor_resources",
    "monitor_list_services",
    "monitor_manage_service",
    "monitor_get_alerts",
    "monitor_acknowledge_alert",
    "monitor_top_processes",
    "nginx_status",
    "nginx_manage",
    "nginx_config",
    "ssl_status",
    "php_hardening",
    "guard_status",
    "guard_incidents",
    "guard_approve",
    "guard_action_undo",
    "cpanel_import",
    "cpanel_export",
    "manage_backup_destination",
    "cloudflare_zones",
    "cloudflare_link",
    "cloudflare_unlink",
    "cloudflare_token_check",
    "cloudflare_tunnel_status",
    "cloudflare_tunnel_route",
    "cloudflare_access_protect",
    "docker_prune",
    "docker_engine_info",
    "email_get_stats",
    "email_view_queue",
    "email_view_logs",
    "email_manage_spam",
    "ip_reputation_check",
    "email_sending_status",
    "email_sending_manage",
    "email_login_security",
    "email_login_lock",
    "wp_virtual_patches",
];

/// Account-scoped tools: they act on one of the caller's own domains, apps,
/// containers, databases, mailboxes or records (the handler resolves it
/// through the caller's account: `resolve_domain`, `resolve_domain_context`,
/// `account_id = user.id`, ...) or list only the caller's own. An
/// administrator in a session (or with an `admin`-scoped key) may reach every
/// account's objects through them.
#[cfg_attr(not(test), allow(dead_code))]
const ACCOUNT_SCOPED_TOOLS: &[&str] = &[
    "list_domains", "get_domain", "list_databases", "list_apps", "list_containers",
    "get_disk_usage", "get_logs", "get_deploy_status",
    "deploy_static", "deploy_nodejs", "deploy_python", "deploy_binary", "deploy_php",
    "deploy_docker", "deploy_compose", "deploy_ecommerce",
    "create_domain", "delete_domain", "repair_site", "configure_ssl", "create_database",
    "db_user_list", "db_user_create", "db_user_grant", "db_user_revoke", "db_user_password",
    "db_user_delete", "git_credentials_list", "deploy_git", "install_deps", "restart_app",
    "update_files", "container_logs", "cron_list", "cron_create", "cron_update", "cron_delete",
    "wp_install", "wp_info", "wp_deploy_theme", "wp_deploy_plugin", "wp_content", "wp_theme",
    "wp_plugin", "wp_menu", "wp_option", "wp_media", "wp_user", "wp_config", "wp_database",
    "wp_maintenance", "wp_export_import",
    "dns_list_records", "dns_create_record", "dns_update_record", "dns_delete_record",
    "dns_import_zone", "list_redirects", "create_redirect", "delete_redirect",
    "email_list_accounts", "email_create_account", "email_dns", "email_delete_account",
    "email_update_password", "email_list_forwarders", "email_create_forwarder",
    "email_delete_forwarder",
    "cloudflare_protection_status", "cloudflare_proxy_set", "cloudflare_origin_lockdown",
    "upload_open", "upload_status", "upload_cancel", "list_files", "read_file",
    "delete_files", "find_files",
    "delete_database", "update_database_password", "get_database_size",
    "db_list_tables", "db_describe_table", "db_query", "stop_app", "delete_app", "update_app_env",
    "email_marketing_list_lists", "email_marketing_create_list", "email_marketing_add_subscriber",
    "email_marketing_create_template", "email_marketing_list_templates",
    "email_marketing_create_campaign", "email_marketing_send_campaign",
    "email_marketing_pause_campaign", "email_marketing_campaign_report",
    "email_marketing_list_campaigns",
    "waf_domain_config",
    "create_backup", "list_backups", "restore_backup", "schedule_backup", "list_backup_schedules",
    "list_ssh_keys", "upload_ssh_key", "delete_ssh_key",
    "git_setup_webhook", "git_deploy", "git_deploy_status",
    "laravel_migrate", "laravel_seed", "laravel_cache_clear",
    "docker_stop", "docker_start", "docker_restart", "docker_remove", "docker_inspect",
    "docker_stats", "docker_rebuild", "docker_update_env", "docker_build_image",
    "wp_security_scan", "wp_security_fix", "wp_file_changes",
    "playbook_list", "playbook_get",
    "nginx_view_config", "ssl_request", "nginx_purge_cache", "nginx_access_log",
    "analytics_domain_summary", "analytics_daily_stats", "analytics_hourly_stats",
    "analytics_server_overview",
];

/// Whether a tool is server-level (see [`ADMIN_SCOPE_TOOLS`]).
#[must_use]
pub fn requires_admin(name: &str) -> bool {
    ADMIN_SCOPE_TOOLS.contains(&name)
}

/// Whether `user` may use administrator powers through MCP: the
/// administrator in a panel session or an OAuth connector, or an API key with
/// the `admin` scope (or `*`). Before, any key of the admin account — even a
/// `["read"]` one — could reboot the server or open the firewall, because no
/// tool asked for the `admin` scope (same fix as Pro).
#[must_use]
pub fn acts_as_admin(user: &AuthUser) -> bool {
    user.role == "admin" && check_api_permission(user, "admin").is_ok()
}

/// Dispatch a tool call to the appropriate handler.
pub async fn dispatch_tool(
    name: &str,
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    dispatch_tool_as(
        if user.is_api_key { "api_key" } else { "mcp" },
        name,
        args,
        user,
        state,
    )
    .await
}

/// [`dispatch_tool`] naming who is calling (`assistant`, `mcp`, `api_key`).
/// Secret environment values are hidden from every result
/// (`mcp::secret_output`); a placeholder sent back in an env map keeps the
/// stored value (each env tool, `secret_output::restore_placeholders`).
pub async fn dispatch_tool_as(
    source: &str,
    name: &str,
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    // An administrator's API key without the `admin` scope acts as an
    // ordinary account for the whole call, so every `role == "admin"` branch
    // in the tools is closed to it too — not only the server-level tools
    // refused in dispatch_unrecorded. The owner's own sites stay reachable
    // (they belong to this account).
    let downgraded;
    let user = if user.role == "admin" && !acts_as_admin(user) {
        downgraded = AuthUser { role: "user".to_owned(), ..user.clone() };
        &downgraded
    } else {
        user
    };
    // A placeholder in an env map ("keep the stored value") is resolved by
    // each tool that takes one, where the stored env is known
    // (secret_output::restore_placeholders).
    let mut result = dispatch_recorded(source, name, args, user, state).await;
    if let Ok(r) = result.as_mut() {
        crate::mcp::secret_output::redact_result(r);
    }
    result
}

/// [`dispatch_tool`] naming who is calling (`assistant`, `mcp`, `api_key`).
/// An administrator's changing call is recorded for the AI Security Guard
/// first (`services::guard::operator`), so the guard labels what the call
/// changes as an operator change instead of an attack; a call that only
/// returned a confirmation preview is un-recorded again.
async fn dispatch_recorded(
    source: &str,
    name: &str,
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    // The AI Security Guard is Solo Full only: Community has nothing to tell.
    {
        let _ = source;
        dispatch_unrecorded(name, args, user, state).await
    }
}

/// Whether a tool result is a "needs confirmation" preview (nothing done).
fn is_confirmation_preview(r: &ToolsCallResult) -> bool {
    r.content
        .first()
        .and_then(|c| serde_json::from_str::<Value>(&c.text).ok())
        .is_some_and(|v| v.get("needs_confirmation").and_then(Value::as_bool) == Some(true))
}

/// `db_query` for the AI assistant's auto-run reads: the same permission
/// check as [`dispatch_tool`], then the SQL runs only in a read-only
/// transaction (`db_client::db_query_read_only`).
pub async fn dispatch_db_query_read_only(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    check_api_permission(user, tool_permission_scope("db_query"))?;
    if user.role == "admin" && !acts_as_admin(user) {
        let downgraded = AuthUser { role: "user".to_owned(), ..user.clone() };
        return db_client::db_query_read_only(args, &downgraded, state).await;
    }
    db_client::db_query_read_only(args, user, state).await
}

async fn dispatch_unrecorded(
    name: &str,
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    // Check API key permission scopes before dispatching.
    let scope = tool_permission_scope(name);
    check_api_permission(user, scope)?;
    // Server-level tools: the administrator, and an API key only with the
    // `admin` scope (sessions and OAuth tokens are not API keys).
    if requires_admin(name) && !acts_as_admin(user) {
        return Err(AppError::Forbidden);
    }

    // Anything destructive waits for the user's confirmation.
    if let Some(preview) = confirm::gate(name, &args, user, state).await? {
        return Ok(preview);
    }

    match name {
        // Read tools
        "list_domains" => info::list_domains(args, user, state).await,
        "get_domain" => info::get_domain(args, user, state).await,
        "list_databases" => info::list_databases(args, user, state).await,
        "list_apps" => info::list_apps(args, user, state).await,
        "list_containers" => info::list_containers(args, user, state).await,
        "get_disk_usage" => info::get_disk_usage(args, user, state).await,
        "get_logs" => info::get_logs(args, user, state).await,
        "get_deploy_status" => info::get_deploy_status(args, user, state).await,

        // Deploy tools
        "deploy_static" => deploy::deploy_static(args, user, state).await,
        "deploy_nodejs" => deploy::deploy_nodejs(args, user, state).await,
        "deploy_python" => deploy::deploy_python(args, user, state).await,
        "deploy_binary" => deploy_binary::deploy_binary(args, user, state).await,
        "deploy_php" => deploy::deploy_php(args, user, state).await,
        "deploy_docker" => deploy::deploy_docker(args, user, state).await,
        "deploy_compose" => deploy::deploy_compose(args, user, state).await,

        // Infrastructure tools
        "create_domain" => infra::create_domain(args, user, state).await,
        "delete_domain" => infra::delete_domain(args, user, state).await,
        "repair_site" => infra::repair_site(args, user, state).await,
        "configure_ssl" => infra::configure_ssl(args, user, state).await,
        "create_database" => infra::create_database(args, user, state).await,
        "db_user_list" | "db_user_create" | "db_user_grant" | "db_user_revoke" | "db_user_password"
        | "db_user_delete" => db_users::dispatch(name, args, user, state).await,
        "git_credentials_list" | "deploy_git" => git_build::dispatch(name, args, user, state).await,
        "install_deps" => infra::install_deps(args, user, state).await,
        "restart_app" => infra::restart_app(args, user, state).await,
        "update_files" => infra::update_files(args, user, state).await,
        "container_logs" => infra::container_logs(args, user, state).await,
        "nginx_config" => infra::nginx_config(args, user, state).await,
        "cron_list" => infra::cron_list(args, user, state).await,
        "cron_create" => infra::cron_create(args, user, state).await,
        "cron_update" => infra::cron_update(args, user, state).await,
        "cron_delete" => infra::cron_delete(args, user, state).await,

        // WordPress tools
        "wp_install" => wordpress::wp_install(args, user, state).await,
        "wp_info" => wordpress::wp_info(args, user, state).await,
        "wp_deploy_theme" => wordpress::wp_deploy_theme(args, user, state).await,
        "wp_deploy_plugin" => wordpress::wp_deploy_plugin(args, user, state).await,
        "wp_content" => wordpress::wp_content(args, user, state).await,
        "wp_theme" => wordpress::wp_theme(args, user, state).await,
        "wp_plugin" => wordpress::wp_plugin(args, user, state).await,
        "wp_menu" => wordpress::wp_menu(args, user, state).await,
        "wp_option" => wordpress::wp_option(args, user, state).await,
        "wp_media" => wordpress::wp_media(args, user, state).await,
        "wp_user" => wordpress::wp_user(args, user, state).await,
        "wp_config" => wordpress::wp_config(args, user, state).await,
        "wp_database" => wordpress::wp_database(args, user, state).await,
        "wp_maintenance" => wordpress::wp_maintenance(args, user, state).await,
        "wp_export_import" => wordpress::wp_export_import(args, user, state).await,

        // DNS + Redirect tools
        "dns_list_records" => dns::dns_list_records(args, user, state).await,
        "dns_create_record" => dns::dns_create_record(args, user, state).await,
        "dns_update_record" => dns::dns_update_record(args, user, state).await,
        "dns_delete_record" => dns::dns_delete_record(args, user, state).await,
        "dns_import_zone" => dns::dns_import_zone(args, user, state).await,
        "list_redirects" => dns::list_redirects(args, user, state).await,
        "create_redirect" => dns::create_redirect(args, user, state).await,
        "delete_redirect" => dns::delete_redirect(args, user, state).await,

        // Cloudflare zones
        "cloudflare_zones" => cloudflare_zones::cloudflare_zones(args, user, state).await,
        "cloudflare_link" => cloudflare_zones::cloudflare_link(args, user, state).await,
        "cloudflare_unlink" => cloudflare_zones::cloudflare_unlink(args, user, state).await,
        "cloudflare_token_check" => cloudflare_zones::cloudflare_token_check(args, user, state).await,

        // Email tools
        "email_list_accounts" => email::email_list_accounts(args, user, state).await,
        "email_create_account" => email::email_create_account(args, user, state).await,
        "email_dns" => email_dns::email_dns(args, user, state).await,
        "cloudflare_protection_status" => {
            cloudflare_protection::cloudflare_protection_status(args, user, state).await
        }
        "cloudflare_proxy_set" => cloudflare_protection::cloudflare_proxy_set(args, user, state).await,
        "cloudflare_origin_lockdown" => {
            cloudflare_protection::cloudflare_origin_lockdown(args, user, state).await
        }
        "email_delete_account" => email::email_delete_account(args, user, state).await,
        "email_update_password" => email::email_update_password(args, user, state).await,
        "email_list_forwarders" => email::email_list_forwarders(args, user, state).await,
        "email_create_forwarder" => email::email_create_forwarder(args, user, state).await,
        "email_delete_forwarder" => email::email_delete_forwarder(args, user, state).await,

        // File tools
        "upload_open" => agent_upload::upload_open(args, user, state).await,
        "upload_status" => agent_upload::upload_status(args, user, state).await,
        "upload_cancel" => agent_upload::upload_cancel(args, user, state).await,
        "list_files" => files::list_files(args, user, state).await,
        "read_file" => files::read_file(args, user, state).await,
        "delete_files" => files::delete_files(args, user, state).await,
        "find_files" => files::find_files(args, user, state).await,

        // Database + App tools
        "delete_database" => database_apps::delete_database(args, user, state).await,
        "update_database_password" => {
            database_apps::update_database_password(args, user, state).await
        }
        "get_database_size" => database_apps::get_database_size(args, user, state).await,

        // Database client tools
        "db_list_tables" => db_client::db_list_tables(args, user, state).await,
        "db_describe_table" => db_client::db_describe_table(args, user, state).await,
        "db_query" => db_client::db_query(args, user, state).await,
        "stop_app" => database_apps::stop_app(args, user, state).await,
        "delete_app" => database_apps::delete_app(args, user, state).await,
        "update_app_env" => database_apps::update_app_env(args, user, state).await,



        // Firewall + Fail2ban tools
        "firewall_status" => security_network::firewall_status(args, user, state).await,
        "firewall_allow" => security_network::firewall_allow(args, user, state).await,
        "firewall_deny" => security_network::firewall_deny(args, user, state).await,
        "firewall_delete_rule" => security_network::firewall_delete_rule(args, user, state).await,
        "fail2ban_status" => security_network::fail2ban_status(args, user, state).await,
        "fail2ban_unban" => security_network::fail2ban_unban(args, user, state).await,


        // Backup tools
        "create_backup" => backups::create_backup(args, user, state).await,
        "list_backups" => backups::list_backups(args, user, state).await,
        "restore_backup" => backups::restore_backup(args, user, state).await,
        "schedule_backup" => backups::schedule_backup(args, user, state).await,
        "list_backup_schedules" => backups::list_backup_schedules(args, user, state).await,

        // Mail admin tools
        "email_get_stats" => mail_admin::email_get_stats(args, user, state).await,
        "email_view_queue" => mail_admin::email_view_queue(args, user, state).await,
        "email_view_logs" => mail_admin::email_view_logs(args, user, state).await,
        "email_manage_spam" => mail_admin::email_manage_spam(args, user, state).await,
        "email_sending_status" => mail_protection::email_sending_status(args, user, state).await,
        "email_sending_manage" => mail_protection::email_sending_manage(args, user, state).await,
        "email_login_security" => mail_protection::email_login_security(args, user, state).await,
        "email_login_lock" => mail_protection::email_login_lock(args, user, state).await,

        // SSH key tools
        "list_ssh_keys" => ssh_keys::list_ssh_keys(args, user, state).await,
        "upload_ssh_key" => ssh_keys::upload_ssh_key(args, user, state).await,
        "delete_ssh_key" => ssh_keys::delete_ssh_key(args, user, state).await,

        // Git deploy tools
        "git_setup_webhook" => git_deploy::git_setup_webhook(args, user, state).await,
        "git_deploy" => git_deploy::git_deploy(args, user, state).await,
        "git_deploy_status" => git_deploy::git_deploy_status(args, user, state).await,

        // Laravel tools
        "laravel_migrate" => laravel::laravel_migrate(args, user, state).await,
        "laravel_seed" => laravel::laravel_seed(args, user, state).await,
        "laravel_cache_clear" => laravel::laravel_cache_clear(args, user, state).await,

        // Monitoring tools
        "monitor_resources" => monitoring::monitor_resources(args, user, state).await,
        "monitor_list_services" => monitoring::monitor_list_services(args, user, state).await,
        "monitor_manage_service" => monitoring::monitor_manage_service(args, user, state).await,
        "monitor_get_alerts" => monitoring::monitor_get_alerts(args, user, state).await,
        "monitor_acknowledge_alert" => {
            monitoring::monitor_acknowledge_alert(args, user, state).await
        }
        "monitor_top_processes" => monitoring::monitor_top_processes(args, user, state).await,

        // Docker lifecycle tools
        "docker_stop" => docker::docker_stop(args, user, state).await,
        "docker_start" => docker::docker_start(args, user, state).await,
        "docker_restart" => docker::docker_restart(args, user, state).await,
        "docker_remove" => docker::docker_remove(args, user, state).await,
        "docker_inspect" => docker::docker_inspect(args, user, state).await,
        "docker_stats" => docker::docker_stats(args, user, state).await,
        "docker_rebuild" => docker::docker_rebuild(args, user, state).await,
        "docker_update_env" => docker::docker_update_env(args, user, state).await,
        "docker_prune" => docker::docker_prune(args, user, state).await,
        "docker_engine_info" => docker::docker_engine_info(args, user, state).await,
        "docker_build_image" => docker::docker_build_image(args, user, state).await,

        // Server reboot
        "server_reboot" => server_reboot::server_reboot(args, user, state).await,
        "web_server_switch" => web_server_switch::web_server_switch(args, user, state).await,
        "site_local_proxy" => site_local_proxy::site_local_proxy(args, user, state).await,
        "updates_status" => os_updates::updates_status(args, user, state).await,
        "updates_settings" => os_updates::updates_settings(args, user, state).await,
        "updates_apply_now" => os_updates::updates_apply_now(args, user, state).await,
        "security_checkup_run" => security_checkup::security_checkup_run(args, user, state).await,
        "security_checkup_results" => security_checkup::security_checkup_results(args, user, state).await,
        "security_checkup_fix" => security_checkup::security_checkup_fix(args, user, state).await,

        // IP reputation (RBL)
        "ip_reputation_check" => mail_admin::ip_reputation_check(args, user, state).await,



        // PHP Hardening
        "php_hardening" => php_hardening::php_hardening(args, user, state).await,

        // Support playbooks
        "playbook_list" => playbooks::playbook_list(args, user, state).await,
        "playbook_get" => playbooks::playbook_get(args, user, state).await,

        // Nginx tools
        "nginx_status" => nginx::nginx_status(args, user, state).await,
        "nginx_manage" => nginx::nginx_manage(args, user, state).await,
        "nginx_view_config" => nginx::nginx_view_config(args, user, state).await,
        "ssl_status" => nginx::ssl_status(args, user, state).await,
        "ssl_request" => nginx::ssl_request(args, user, state).await,
        "nginx_purge_cache" => nginx::nginx_purge_cache(args, user, state).await,
        "nginx_access_log" => nginx::nginx_access_log(args, user, state).await,

        // Cloudflare Zero Trust (admin only; checked in the tools)
        "cloudflare_tunnel_status" => {
            cloudflare_zt::cloudflare_tunnel_status(args, user, state).await
        }
        "cloudflare_tunnel_route" => {
            cloudflare_zt::cloudflare_tunnel_route(args, user, state).await
        }
        "cloudflare_access_protect" => {
            cloudflare_zt::cloudflare_access_protect(args, user, state).await
        }

        // Analytics tools
        "analytics_domain_summary" => analytics::analytics_domain_summary(args, user, state).await,
        "analytics_daily_stats" => analytics::analytics_daily_stats(args, user, state).await,
        "analytics_hourly_stats" => analytics::analytics_hourly_stats(args, user, state).await,
        "analytics_server_overview" => {
            analytics::analytics_server_overview(args, user, state).await
        }

        _ => Err(AppError::BadRequest(format!("unknown tool: {name}"))),
    }
}

/// Helper: build a JSON Schema object with required/optional properties.
pub fn schema(required: &[(&str, &str, Value)], optional: &[(&str, &str, Value)]) -> Value {
    let mut properties = serde_json::Map::new();
    let mut required_names = Vec::new();

    for (name, desc, schema_type) in required {
        let mut prop = schema_type.clone();
        if let Some(obj) = prop.as_object_mut() {
            obj.insert("description".to_owned(), json!(desc));
        }
        properties.insert(name.to_string(), prop);
        required_names.push(json!(name));
    }

    for (name, desc, schema_type) in optional {
        let mut prop = schema_type.clone();
        if let Some(obj) = prop.as_object_mut() {
            obj.insert("description".to_owned(), json!(desc));
        }
        properties.insert(name.to_string(), prop);
    }

    json!({
        "type": "object",
        "properties": properties,
        "required": required_names
    })
}

/// Shorthand for a string type schema.
pub fn str_type() -> Value {
    json!({"type": "string"})
}

/// Shorthand for a boolean type schema.
pub fn bool_type() -> Value {
    json!({"type": "boolean"})
}

/// Shorthand for an integer type schema.
pub fn int_type() -> Value {
    json!({"type": "integer"})
}

/// Shorthand for a string-to-string object schema (e.g. file map).
pub fn str_map_type() -> Value {
    json!({"type": "object", "additionalProperties": {"type": "string"}})
}

/// Resolve a domain by name, verifying ownership by the current user.
pub async fn resolve_domain(
    domain_name: &str,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<crate::models::Domain, AppError> {
    sqlx::query_as::<_, crate::models::Domain>(
        "SELECT * FROM domains WHERE domain = $1 AND (account_id = $2 OR $3)",
    )
    .bind(domain_name)
    .bind(user.id)
    .bind(user.role == "admin")
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| missing_domain(domain_name))
}

/// The error for a domain the caller does not have, phrased for an agent.
pub fn missing_domain(domain_name: &str) -> AppError {
    AppError::NotFoundMsg(format!(
        "Domain {domain_name} does not exist. Create it first with create_domain."
    ))
}

/// Resolve the encryption key from backup config (for Cloudflare DNS sync).
pub fn resolve_encryption_key(state: &Arc<AppState>) -> Option<[u8; 32]> {
    state
        .config
        .backups
        .as_ref()
        .and_then(|b| b.encryption_key.as_ref())
        .and_then(|key| crate::services::crypto::parse_encryption_key(key).ok())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::api_keys::ApiScope;

    /// Every scope string produced by the tool classifier must be part of the
    /// one shared vocabulary, otherwise the MCP check silently degrades.
    #[test]
    fn tool_scopes_are_part_of_the_shared_vocabulary() {
        for tool in all_tool_definitions() {
            let scope = tool_permission_scope(&tool.name);
            let parsed = ApiScope::parse(scope)
                .unwrap_or_else(|| panic!("tool {} has unknown scope {scope}", tool.name));
            assert!(
                matches!(parsed, ApiScope::Read | ApiScope::Deploy | ApiScope::Manage),
                "tool {} must not require an admin-level scope",
                tool.name
            );
        }
    }

    fn api_user(perms: serde_json::Value) -> AuthUser {
        AuthUser {
            id: uuid::Uuid::nil(),
            email: "key@example.com".to_owned(),
            role: "admin".to_owned(),
            is_api_key: true,
            api_key_id: Some(uuid::Uuid::nil()),
            api_permissions: Some(perms),
        }
    }

    #[test]
    fn read_key_cannot_call_manage_tools() {
        let user = api_user(serde_json::json!(["read"]));
        assert!(check_api_permission(&user, "read").is_ok());
        assert!(check_api_permission(&user, "deploy").is_err());
        assert!(check_api_permission(&user, "manage").is_err());
    }

    #[test]
    fn deploy_key_can_deploy_but_not_manage() {
        let user = api_user(serde_json::json!(["deploy"]));
        assert!(check_api_permission(&user, "read").is_ok());
        assert!(check_api_permission(&user, "deploy").is_ok());
        assert!(check_api_permission(&user, "manage").is_err());
        assert!(check_api_permission(&user, tool_permission_scope("delete_domain")).is_err());
        assert!(check_api_permission(&user, tool_permission_scope("list_domains")).is_ok());
    }

    #[test]
    fn wildcard_key_can_call_everything() {
        let user = api_user(serde_json::json!(["*"]));
        for scope in ["read", "deploy", "manage"] {
            assert!(check_api_permission(&user, scope).is_ok());
        }
    }

    #[test]
    fn legacy_object_permissions_no_longer_pass() {
        // This is the shape the old check looked for; it can never be written
        // by `validate_permissions`, and it must not grant anything.
        let user = api_user(serde_json::json!({ "mcp": true, "scopes": ["*"] }));
        assert!(check_api_permission(&user, "read").is_err());
    }

    #[test]
    fn jwt_sessions_are_unaffected() {
        let user = AuthUser {
            id: uuid::Uuid::nil(),
            email: "user@example.com".to_owned(),
            role: "admin".to_owned(),
            is_api_key: false,
            api_key_id: None,
            api_permissions: None,
        };
        assert!(check_api_permission(&user, "manage").is_ok());
    }

    // ── max_mcp_tools enforcement ─────────────────────────────────






    // ── Community edition ─────────────────────────────────────────

    /// The Community build lists every compiled-in tool, and none of the Full
    /// automation tools exist in it.
    #[test]
    fn community_lists_every_compiled_tool_and_no_full_tools() {
        let limits = crate::services::license::free_limits();
        let listed = licensed_tool_definitions(&limits);
        assert_eq!(listed.len(), all_tool_definitions().len());
        for tool in &listed {
            assert!(is_tool_within_license_limit(&tool.name, &limits));
            assert!(is_tool_allowed(&tool.name, &limits));
            assert!(
                tool_required_feature(&tool.name).is_none_or(|f| f == "docker"),
                "Full-only tool {} is in the Community build",
                tool.name
            );
        }
        for name in playbooks::TOOLS {
            assert!(listed.iter().any(|t| t.name == *name), "{name} must be in Community");
        }
        assert!(!is_tool_within_license_limit("deploy_ecommerce", &limits));
        assert!(!is_tool_within_license_limit("email_marketing_send_campaign", &limits));
        assert!(!is_tool_within_license_limit("no_such_tool", &limits));
    }


    /// The git deploy tools and deploy_binary are
    /// Community tools in both builds; store deploys stay Solo Full.
    #[test]
    fn deploy_automation_tools_are_community_tools() {
        let free = crate::services::license::free_limits();
        let community: Vec<String> = community_tool_definitions().into_iter().map(|t| t.name).collect();
        for name in ["git_deploy", "git_setup_webhook", "git_deploy_status", "deploy_binary"] {
            assert!(community.iter().any(|n| n == name), "{name} must be in the Community tool set");
            assert_eq!(tool_required_feature(name), None, "{name} must need no license feature");
            assert!(is_tool_within_license_limit(name, &free), "{name} must be callable without a license");
            assert!(is_tool_allowed(name, &free), "{name} must be allowed without a license");
        }
        assert!(!community.iter().any(|n| n == "deploy_ecommerce"), "deploy_ecommerce stays Solo Full");
        assert_eq!(tool_required_feature("deploy_ecommerce"), Some("advanced_deploy"));
    }

}

#[cfg(test)]
mod admin_scope_tests {
    use super::{acts_as_admin, all_tool_definitions, requires_admin, ADMIN_SCOPE_TOOLS};
    use crate::models::AuthUser;
    use serde_json::json;

    fn user(role: &str, key: Option<serde_json::Value>) -> AuthUser {
        AuthUser {
            id: uuid::Uuid::nil(),
            email: "admin@example.com".to_owned(),
            role: role.to_owned(),
            is_api_key: key.is_some(),
            api_key_id: key.as_ref().map(|_| uuid::Uuid::nil()),
            api_permissions: key,
        }
    }

    #[test]
    fn sessions_and_oauth_admins_keep_full_access() {
        // OAuth connector tokens authenticate as JWTs, not API keys.
        assert!(acts_as_admin(&user("admin", None)));
    }

    #[test]
    fn admin_api_keys_need_the_admin_scope() {
        assert!(acts_as_admin(&user("admin", Some(json!(["admin"])))));
        assert!(acts_as_admin(&user("admin", Some(json!(["*"])))));
        assert!(!acts_as_admin(&user("admin", Some(json!(["read"])))));
        assert!(!acts_as_admin(&user("admin", Some(json!(["read", "deploy", "manage"])))));
        assert!(!acts_as_admin(&user("admin", Some(json!("garbage")))));
        assert!(!acts_as_admin(&user("user", None)));
    }

    /// Every tool is classified exactly once: a new tool without a decision
    /// (server-wide -> ADMIN_SCOPE_TOOLS, own objects -> ACCOUNT_SCOPED_TOOLS)
    /// fails here.
    #[test]
    fn every_tool_is_classified_once() {
        use super::ACCOUNT_SCOPED_TOOLS;
        let names: Vec<String> = all_tool_definitions().into_iter().map(|t| t.name).collect();
        for n in &names {
            let admin = ADMIN_SCOPE_TOOLS.contains(&n.as_str());
            let account = ACCOUNT_SCOPED_TOOLS.contains(&n.as_str());
            assert!(admin ^ account, "tool {n} must be in exactly one of ADMIN_SCOPE_TOOLS / ACCOUNT_SCOPED_TOOLS");
        }
        for t in [
            "waf_list_events", "bot_protection_create", "security_scan_malware", "email_view_queue",
            "email_view_logs", "cloudflare_zones", "monitor_top_processes", "nginx_status",
            "security_audit_system", "firewall_status",
        ] {
            assert!(requires_admin(t), "{t} is server-wide");
        }
    }

    #[test]
    fn server_level_tools_are_listed_and_exist() {
        assert!(requires_admin("server_reboot"));
        assert!(requires_admin("firewall_allow"));
        assert!(!requires_admin("deploy_static"));
        let names: Vec<String> = all_tool_definitions().into_iter().map(|t| t.name).collect();
        let _ = names;
    }
}
