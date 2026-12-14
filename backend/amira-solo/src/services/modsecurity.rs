//! ModSecurity WAF management service for Nginx.
//!
//! Provides CRUD operations for the WAF configuration (singleton row),
//! WAF event querying, rule enable/disable, and config file generation.
//! Uses the Nginx ModSecurity 3.0 dynamic module. The rules
//! (`/etc/modsecurity/modsecurity.conf`) are loaded once, at http level
//! ([`HTTP_RULES_CONF`]); a website's include snippet only says
//! `modsecurity on;`. Up to 1.24 every snippet loaded the rules itself: a
//! full copy of the OWASP CRS (about 40 MB) per server block, 500 MB on a
//! server with eight websites, and every nginx reload multiplied that until
//! the kernel killed nginx and MySQL. [`heal_config`] converts such servers.

use amira_waf::exceptions::{site_hosts, Exception, ExceptionScope};
use sqlx::PgPool;
use uuid::Uuid;

use crate::config::PathsConfig;
use crate::error::AppError;
use crate::models::security::{
    WafConfig, WafConfigUpdate, WafEvent, WafEventQuery, WafEventResponse, WafException,
    WafExceptionRequest,
};
use crate::services::nginx;

/// Path to the global ModSecurity configuration file.
const MODSEC_CONF_PATH: &str = "/etc/modsecurity/modsecurity.conf";

/// Path to the OWASP CRS setup file.
const CRS_SETUP_PATH: &str = "/etc/modsecurity/owasp-crs/crs-setup.conf";

/// Glob path for OWASP CRS rules.
const CRS_RULES_GLOB: &str = "/etc/modsecurity/owasp-crs/rules/*.conf";

/// ModSecurity audit log path (read by `waf_audit_log` into `waf_events`).
pub const AUDIT_LOG_PATH: &str = "/var/log/modsec_audit.log";

/// Audit log sections: A (time, client), B (request line and headers),
/// F (response headers), H (rule messages), Z (end). Request and response
/// bodies (C, I, J, E) are left out: they can hold passwords and personal
/// data, and the WAF Events page does not need them.
const AUDIT_LOG_PARTS: &str = "ABFHZ";

/// Maximum allowed items per page.
const MAX_PER_PAGE: i64 = 200;

/// Loads the rules once for every website (nginx `http` level). Present
/// only while the WAF switch is on and the module is installed.
pub const HTTP_RULES_CONF: &str = "/etc/nginx/conf.d/amira-modsecurity.conf";

/// A website's `modsecurity.conf` include snippet: the rules come from
/// [`HTTP_RULES_CONF`].
pub const SITE_SNIPPET: &str = "# Managed by Amira Solo — ModSecurity\nmodsecurity on;\n";

/// The rules scope a site by the Host header;
/// Nginx picks the site by `$host`, which an absolute-form request line
/// (`GET http://site/…`) sets whatever the header says. A request whose Host
/// header is not the site's own name (with an optional trailing dot and
/// port, as [`amira_waf::exceptions::host_regex`] accepts), or that has
/// none, is refused with 400. In a file of its own, `amira-waf-host.inc`,
/// which every site file includes by name right after its `server_name`
/// (before any snippet, so no `rewrite … last` / `break`
/// of a snippet ends the rewrite phase before it). Not `*.conf`, so the
/// site's wildcard include does not load it a second time; a managed name
/// of the root helper.
pub const HOST_GUARD_FILE: &str = "amira-waf-host.inc";
pub const HOST_GUARD_SNIPPET: &str = "# Managed by Amira Solo — WAF Host guard: the Host header must name this site.\n\
     set $amira_waf_host \"$host|$http_host\";\n\
     if ($amira_waf_host !~* \"^([^|]*)\\|\\1\\.?(?::.*)?$\") { return 400; }\n";

/// The site snippet of 1.30 test builds, with the guard inside (it ran
/// after earlier-sorting snippets): rewritten at start.
const SITE_SNIPPET_WITH_GUARD_INSIDE: &str = "# Managed by Amira Solo — ModSecurity\n\
     modsecurity on;\n\
     # The virtual patches match the Host header: it must name this site.\n\
     set $amira_waf_host \"$host|$http_host\";\n\
     if ($amira_waf_host !~* \"^([^|]*)\\|\\1\\.?(?::.*)?$\") { return 400; }\n";

/// The content of [`HTTP_RULES_CONF`].
#[must_use]
pub fn http_rules_conf() -> String {
    format!(
        "# Managed by Amira Solo — do not edit.\n\
         # The WAF rules, loaded once for every website. A website switches the\n\
         # WAF on with `modsecurity on;` in its own snippet.\n\
         modsecurity_rules_file {MODSEC_CONF_PATH};\n"
    )
}

/// Whether a website snippet still loads its own copy of the rules.
fn loads_own_rules(snippet: &str) -> bool {
    snippet.lines().any(|l| l.trim_start().starts_with("modsecurity_rules_file"))
}

/// The nginx ModSecurity connector (`libnginx-mod-http-modsecurity`).
const MODULE_PATH: &str = "/usr/lib/nginx/modules/ngx_http_modsecurity_module.so";

/// Where the packaged module's `load_module` line lives.
const MODULES_ENABLED_DIR: &str = "/etc/nginx/modules-enabled";

/// Main nginx config (a hand install may load the module there).
const NGINX_CONF_PATH: &str = "/etc/nginx/nginx.conf";

/// Why the WAF cannot be turned on without the module.
pub const MODULE_MISSING: &str = "The WAF needs Ubuntu 24.04 or newer: the nginx ModSecurity module \
     (libnginx-mod-http-modsecurity) isn't installed on this server, and nginx would refuse \
     a website with the WAF turned on.";

// ---------------------------------------------------------------------------
// Module detection
// ---------------------------------------------------------------------------

/// Whether an nginx config text loads the ModSecurity module.
fn loads_module(conf: &str) -> bool {
    conf.lines().any(|line| {
        let line = line.split('#').next().unwrap_or("").trim();
        line.starts_with("load_module") && line.contains("ngx_http_modsecurity_module")
    })
}

/// Whether nginx can use ModSecurity here: the module file exists and a
/// `load_module` line for it is enabled. Both are world-readable, so no sudo.
pub async fn module_available() -> bool {
    if tokio::fs::metadata(MODULE_PATH).await.is_err() {
        return false;
    }
    if let Ok(mut dir) = tokio::fs::read_dir(MODULES_ENABLED_DIR).await {
        while let Ok(Some(entry)) = dir.next_entry().await {
            if let Ok(conf) = tokio::fs::read_to_string(entry.path()).await {
                if loads_module(&conf) {
                    return true;
                }
            }
        }
    }
    tokio::fs::read_to_string(NGINX_CONF_PATH)
        .await
        .is_ok_and(|conf| loads_module(&conf))
}

/// Refuse to turn the WAF on where nginx cannot load ModSecurity.
pub async fn require_module() -> Result<(), AppError> {
    crate::services::webserver::require_nginx("waf")?;
    if module_available().await {
        Ok(())
    } else {
        Err(AppError::BadRequest(MODULE_MISSING.to_owned()))
    }
}

// ---------------------------------------------------------------------------
// Config CRUD
// ---------------------------------------------------------------------------

/// Get the singleton WAF configuration row.
///
/// If no row exists yet, returns a `NotFound` error. The migration should
/// seed a default row.
pub async fn get_config(db: &PgPool) -> Result<WafConfig, AppError> {
    let mut config = sqlx::query_as::<_, WafConfig>(
        r#"
        SELECT id, enabled, ruleset, paranoia_level,
               disabled_rules, updated_at
        FROM waf_config
        ORDER BY id
        LIMIT 1
        "#,
    )
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;
    config.module_available = module_available().await;

    Ok(config)
}

/// Update the WAF configuration.
///
/// Only non-`None` fields in the request are applied. Returns the updated
/// configuration row. Turning the WAF on is refused when nginx has no
/// ModSecurity module ([`MODULE_MISSING`]); turning it off always works.
pub async fn update_config(db: &PgPool, req: WafConfigUpdate) -> Result<WafConfig, AppError> {
    crate::services::webserver::require_nginx("waf")?;
    if req.enabled == Some(true) {
        require_module().await?;
    }

    // Validate paranoia level if provided.
    if let Some(level) = req.paranoia_level {
        if !(1..=4).contains(&level) {
            return Err(AppError::Validation(
                "paranoia_level must be between 1 and 4".to_owned(),
            ));
        }
    }

    let disabled_rules_json = match req.disabled_rules.as_ref() {
        Some(rules) => {
            let mut clean: Vec<String> = Vec::with_capacity(rules.len());
            for rule in rules {
                let rule = rule.trim();
                validate_rule_id(rule)?;
                if !clean.iter().any(|r| r == rule) {
                    clean.push(rule.to_owned());
                }
            }
            Some(serde_json::Value::from(clean))
        }
        None => None,
    };

    let mut config = sqlx::query_as::<_, WafConfig>(
        r#"
        UPDATE waf_config
        SET enabled = COALESCE($1, enabled),
            paranoia_level = COALESCE($2, paranoia_level),
            disabled_rules = COALESCE($3, disabled_rules),
            updated_at = NOW()
        WHERE id = (SELECT id FROM waf_config ORDER BY id LIMIT 1)
        RETURNING id, enabled, ruleset, paranoia_level,
                  disabled_rules, updated_at
        "#,
    )
    .bind(req.enabled)
    .bind(req.paranoia_level)
    .bind(disabled_rules_json)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;
    config.module_available = module_available().await;

    Ok(config)
}

/// Toggle the WAF on or off and regenerate the configuration file.
pub async fn set_enabled(db: &PgPool, enabled: bool) -> Result<(), AppError> {
    crate::services::webserver::require_nginx("waf")?;
    if enabled {
        require_module().await?;
    }
    sqlx::query(
        r#"
        UPDATE waf_config
        SET enabled = $1, updated_at = NOW()
        WHERE id = (SELECT id FROM waf_config ORDER BY id LIMIT 1)
        "#,
    )
    .bind(enabled)
    .execute(db)
    .await?;

    generate_config(db).await?;

    tracing::info!(enabled, "WAF enabled state changed, config regenerated");

    Ok(())
}

// ---------------------------------------------------------------------------
// WAF events
// ---------------------------------------------------------------------------

/// List WAF events with pagination.
pub async fn list_events(db: &PgPool, query: WafEventQuery) -> Result<WafEventResponse, AppError> {
    let page = query.page.max(1);
    let per_page = query.per_page.clamp(1, MAX_PER_PAGE);
    let offset = (page - 1) * per_page;

    let domain = query
        .domain
        .as_deref()
        .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
        .map(|d| d.strip_prefix("www.").map(str::to_owned).unwrap_or(d))
        .filter(|d| !d.is_empty());

    let total: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM waf_events WHERE $1::text IS NULL OR domain = $1")
            .bind(&domain)
            .fetch_one(db)
            .await?;

    let mut events = sqlx::query_as::<_, WafEvent>(
        r#"
        SELECT id, rule_id, severity, client_ip, request_uri,
               matched_data, message, domain, action_taken, created_at,
               http_method, rules
        FROM waf_events
        WHERE $3::text IS NULL OR domain = $3
        ORDER BY created_at DESC
        LIMIT $1 OFFSET $2
        "#,
    )
    .bind(per_page)
    .bind(offset)
    .bind(&domain)
    .fetch_all(db)
    .await?;

    for ev in &mut events {
        let mut hits: Vec<amira_waf::RuleHit> =
            serde_json::from_value(ev.rules.clone()).unwrap_or_default();
        if !hits.iter().any(|h| h.variable.is_some()) {
            // Recorded before rule hits kept their variable: the primary
            // rule's data still names it.
            if let (Some(id), Some(data)) = (ev.rule_id.as_deref(), ev.matched_data.as_deref()) {
                let msg = format!("[id \"{id}\"] [data \"{data}\"]");
                if let Some(h) = amira_waf::events::rule_hit_from_message(&msg) {
                    hits.retain(|x| x.id != h.id);
                    hits.insert(0, h);
                }
            }
        }
        ev.insight = amira_waf::explain(
            ev.http_method.as_deref(),
            ev.request_uri.as_deref(),
            ev.domain.as_deref(),
            &hits,
        );
    }

    Ok(WafEventResponse {
        events,
        total: total.0,
        page,
        per_page,
    })
}

// ---------------------------------------------------------------------------
// Rule enable/disable
// ---------------------------------------------------------------------------

/// Add a ModSecurity rule ID to the disabled list.
///
/// Appends the rule ID to the `disabled_rules` JSON array if not already
/// present.
pub async fn disable_rule(db: &PgPool, rule_id: &str) -> Result<(), AppError> {
    // Refused before anything is saved where no WAF runs (MiraServe).
    crate::services::webserver::require_nginx("waf")?;
    let rule_id = rule_id.trim();
    validate_rule_id(rule_id)?;

    // Use a JSON array append, avoiding duplicates.
    sqlx::query(
        r#"
        UPDATE waf_config
        SET disabled_rules = (
            SELECT jsonb_agg(DISTINCT val)
            FROM (
                SELECT jsonb_array_elements_text(disabled_rules) AS val
                UNION
                SELECT $1
            ) sub
        ),
        updated_at = NOW()
        WHERE id = (SELECT id FROM waf_config ORDER BY id LIMIT 1)
        "#,
    )
    .bind(rule_id)
    .execute(db)
    .await?;

    Ok(())
}

/// Remove a ModSecurity rule ID from the disabled list (re-enable it).
pub async fn enable_rule(db: &PgPool, rule_id: &str) -> Result<(), AppError> {
    crate::services::webserver::require_nginx("waf")?;
    if rule_id.trim().is_empty() {
        return Err(AppError::Validation("rule_id cannot be empty".to_owned()));
    }

    sqlx::query(
        r#"
        UPDATE waf_config
        SET disabled_rules = (
            SELECT COALESCE(jsonb_agg(val), '[]'::jsonb)
            FROM jsonb_array_elements_text(disabled_rules) AS val
            WHERE val <> $1
        ),
        updated_at = NOW()
        WHERE id = (SELECT id FROM waf_config ORDER BY id LIMIT 1)
        "#,
    )
    .bind(rule_id)
    .execute(db)
    .await?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Config file generation
// ---------------------------------------------------------------------------

/// Present in every `modsecurity.conf` rendered with the panel defaults
/// ([`heal_config`] re-renders older files once).
#[cfg(test)]
const DEFAULTS_MARKER: &str = "id:1000401,";

/// A CRS rule id (`942100`) or id range (`942100-942199`) as
/// `SecRuleRemoveById` takes it. Anything else would be written verbatim
/// into modsecurity.conf, so it is refused.
fn is_valid_rule_id(rule_id: &str) -> bool {
    let num = |s: &str| !s.is_empty() && s.len() <= 9 && s.bytes().all(|b| b.is_ascii_digit());
    match rule_id.split_once('-') {
        Some((a, b)) => num(a) && num(b),
        None => num(rule_id),
    }
}

fn validate_rule_id(rule_id: &str) -> Result<(), AppError> {
    if is_valid_rule_id(rule_id) {
        Ok(())
    } else {
        Err(AppError::Validation(format!(
            "'{}' is not a rule id (expected digits, e.g. 942100, or a range such as 942100-942199)",
            rule_id.chars().filter(|c| !c.is_control()).take(40).collect::<String>()
        )))
    }
}

/// Render `/etc/modsecurity/modsecurity.conf`: engine and audit-log
/// settings, the panel defaults and per-site exceptions (amira-waf), the
/// OWASP CRS, then the rules disabled server-wide. Exclusions must come
/// before the CRS setup (REQUEST-901 keeps `tx.allowed_methods` already
/// set), `SecRuleRemoveById` after the include that defines the rules.
/// `virtual_patches` is the rule text of `wp_vpatch::render` (Solo Full;
/// empty when there are none): it follows the exceptions, so every website
/// with the WAF on loads it.
#[must_use]
pub fn render_modsec_conf(enabled: bool, disabled_rules: &[String], exceptions: &[Exception], virtual_patches: &str) -> String {
    let engine_state = if enabled { "On" } else { "Off" };
    let mut content = format!(
        "# ModSecurity configuration -- auto-generated by Amira Solo.\n\
         # Do not edit manually; changes will be overwritten.\n\n\
         SecRuleEngine {engine_state}\n\
         SecRequestBodyAccess On\n\
         SecResponseBodyAccess Off\n\n\
         SecRequestBodyLimit 13107200\n\
         SecRequestBodyNoFilesLimit 1048576\n\n\
         SecAuditEngine RelevantOnly\n\
         SecAuditLogRelevantStatus \"^(?:5|4(?!04))\"\n\
         SecAuditLogParts {AUDIT_LOG_PARTS}\n\
         SecAuditLogType Serial\n\
         SecAuditLog {AUDIT_LOG_PATH}\n\n\
         SecTmpDir /var/cache/modsecurity/tmp\n\
         SecDataDir /var/cache/modsecurity/data\n"
    );
    content.push_str(&amira_waf::render_default_exclusions());
    content.push_str(&amira_waf::render_exceptions(exceptions));
    content.push_str(virtual_patches);
    content.push_str(&format!("\nInclude {CRS_SETUP_PATH}\nInclude {CRS_RULES_GLOB}\n"));

    let removed: Vec<&str> = disabled_rules
        .iter()
        .map(|r| r.trim())
        .filter(|r| is_valid_rule_id(r))
        .collect();
    if !removed.is_empty() {
        content.push('\n');
        for rule_id in removed {
            content.push_str(&format!("SecRuleRemoveById {rule_id}\n"));
        }
    }
    content
}

/// Generate the ModSecurity configuration file and the http-level file
/// that loads it ([`HTTP_RULES_CONF`]), then reload Nginx (`nginx -t` first).
///
/// If nginx refuses the new files, the previous ones are put back and an
/// error returned. A failure that the previous files have too (another
/// broken site config) is not theirs: it is logged and the new files kept,
/// as before.
pub async fn generate_config(db: &PgPool) -> Result<(), AppError> {
    crate::services::webserver::require_nginx("waf")?;
    generate(db, false).await
}

async fn write_http_rules(content: Option<&str>) -> Result<(), AppError> {
    match content {
        Some(c) => nginx::sudo_write_config(HTTP_RULES_CONF, c).await,
        None => nginx::sudo_rm(HTTP_RULES_CONF).await,
    }
}

/// [`generate_config`]; `force_reload` reloads nginx even when both files
/// were already current (website snippets changed).
async fn generate(db: &PgPool, force_reload: bool) -> Result<(), AppError> {
    let config = get_config(db).await?;

    // Collect disabled rule IDs from the JSON array.
    let disabled_rules: Vec<String> = config
        .disabled_rules
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let exceptions = exceptions_for_render(db).await?;
    let virtual_patches = String::new();
    let content = render_modsec_conf(config.enabled, &disabled_rules, &exceptions, &virtual_patches);

    // The rules are loaded (once, for every website) only while the switch
    // is on: with it off nginx holds no rules at all. Without the module
    // the directive would make nginx refuse its whole configuration.
    let http_want = (config.enabled && module_available().await).then(http_rules_conf);
    // Read as root: the panel's own user cannot read what it wrote there
    // (mode 0600), and an unreadable file would look like a missing one.
    let http_prev = nginx::sudo_read_config(HTTP_RULES_CONF).await.ok();
    let http_changed = http_prev != http_want;

    let previous = nginx::sudo_read_config(MODSEC_CONF_PATH).await.ok();
    let rules_changed = previous.as_deref() != Some(content.as_str());
    if !rules_changed && !http_changed && !force_reload {
        return Ok(());
    }
    // Write via sudo (config directories owned by root).
    if rules_changed {
        nginx::sudo_write_config(MODSEC_CONF_PATH, &content).await?;
    }
    if http_changed {
        write_http_rules(http_want.as_deref()).await?;
    }

    // nginx re-reads modsecurity_rules_file on reload.
    if let Err(e) = nginx::reload_nginx().await {
        if let Some(prev) = previous.as_deref() {
            nginx::sudo_write_config(MODSEC_CONF_PATH, prev).await?;
            write_http_rules(http_prev.as_deref()).await?;
            if nginx::test_nginx_config().await.is_ok() {
                let _ = nginx::reload_nginx().await;
                tracing::error!(error = %e, "nginx refused the new ModSecurity configuration; previous one restored");
                return Err(AppError::Validation(format!(
                    "nginx refused the new WAF configuration, so the previous one was put back: {e}"
                )));
            }
            nginx::sudo_write_config(MODSEC_CONF_PATH, &content).await?;
            write_http_rules(http_want.as_deref()).await?;
        }
        tracing::error!(error = %e, "Nginx reload failed after applying ModSecurity config");
    }

    tracing::info!(
        enabled = config.enabled,
        rules_loaded = http_want.is_some(),
        disabled_count = disabled_rules.len(),
        waf_exceptions = exceptions.len(),
        "generated ModSecurity configuration and reloaded Nginx"
    );

    Ok(())
}

// ---------------------------------------------------------------------------
// Per-site WAF exceptions (waf_exceptions, rendered by amira-waf)
// ---------------------------------------------------------------------------

/// Every exception with the names its site answers to, in creation order
/// (the order gives the rule ids 1100000+). A site that no longer exists
/// is skipped, never widened to every site.
async fn exceptions_for_render(db: &PgPool) -> Result<Vec<Exception>, AppError> {
    type Row = (Uuid, Option<Uuid>, Option<String>, Vec<String>, String, Option<String>, Option<String>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT e.id, e.domain_id, d.domain::text, \
                ARRAY(SELECT a.domain::text FROM domains a \
                      WHERE a.parent_domain_id = e.domain_id AND a.domain_type = 'alias' ORDER BY a.domain), \
                e.rule_id, e.target, e.path_prefix \
         FROM waf_exceptions e LEFT JOIN domains d ON d.id = e.domain_id \
         ORDER BY e.created_at, e.id",
    )
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(id, domain_id, domain, aliases, rule_id, target, path_prefix)| {
            let scope = match (domain_id, domain) {
                (None, _) => ExceptionScope::AllSites,
                (Some(_), Some(d)) => ExceptionScope::Hosts(site_hosts(&d, &aliases)),
                (Some(_), None) => return None,
            };
            Some(Exception { label: id.to_string(), scope, rule_id, target, path_prefix })
        })
        .collect())
}

/// All exceptions, newest first.
pub async fn list_exceptions(db: &PgPool) -> Result<Vec<WafException>, AppError> {
    Ok(sqlx::query_as::<_, WafException>(
        "SELECT e.id, e.domain_id, d.domain::text AS domain, e.rule_id, e.target, e.path_prefix, \
                e.note, e.created_by, e.created_at \
         FROM waf_exceptions e LEFT JOIN domains d ON d.id = e.domain_id \
         ORDER BY e.created_at DESC, e.id",
    )
    .fetch_all(db)
    .await?)
}

/// A validated exception, ready to store, with the exact rule text it will
/// become in modsecurity.conf (shown before it is created).
#[derive(Debug, Clone, serde::Serialize)]
pub struct PreparedException {
    pub domain_id: Option<Uuid>,
    /// The website, `None` for every site.
    pub domain: Option<String>,
    /// The names the rule matches (site, www., aliases).
    pub hosts: Vec<String>,
    pub rule_id: String,
    pub target: Option<String>,
    pub path_prefix: Option<String>,
    pub note: String,
    /// The ModSecurity rule that will be written (its id is assigned when
    /// the file is rendered).
    pub rule_text: String,
    /// One sentence: what the exception does.
    pub summary: String,
}

/// Check a request and resolve its website. Every value is validated
/// (amira-waf) before it can reach the ModSecurity configuration.
pub async fn prepare_exception(db: &PgPool, req: &WafExceptionRequest) -> Result<PreparedException, AppError> {
    crate::services::webserver::require_nginx("waf")?;
    let rule_id = amira_waf::validate_rule_id(&req.rule_id).map_err(AppError::Validation)?;
    let target = match req.target.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
        Some(t) => Some(amira_waf::validate_target(t).map_err(AppError::Validation)?),
        None => None,
    };
    let path_prefix = match req.path_prefix.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
        Some(p) => Some(amira_waf::validate_path_prefix(p).map_err(AppError::Validation)?),
        None => None,
    };
    let note: String = req
        .note
        .as_deref()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(500)
        .collect();

    let wanted = req
        .domain
        .as_deref()
        .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|d| !d.is_empty());
    let (domain_id, domain, hosts, scope) = match wanted {
        None => (None, None, Vec::new(), ExceptionScope::AllSites),
        Some(name) => {
            let bare = name.strip_prefix("www.").unwrap_or(&name).to_owned();
            let row: Option<(Uuid, String)> = sqlx::query_as(
                "SELECT COALESCE(p.id, d.id), COALESCE(p.domain, d.domain)::text \
                 FROM domains d \
                 LEFT JOIN domains p ON d.domain_type = 'alias' AND p.id = d.parent_domain_id \
                 WHERE lower(d.domain) IN ($1, $2) \
                 ORDER BY (lower(d.domain) = $1) DESC LIMIT 1",
            )
            .bind(&name)
            .bind(&bare)
            .fetch_optional(db)
            .await?;
            let (id, site) = row.ok_or_else(|| {
                AppError::Validation(format!("The website '{name}' is not on this server."))
            })?;
            let site = site.to_ascii_lowercase();
            let aliases: Vec<String> = sqlx::query_scalar(
                "SELECT domain::text FROM domains WHERE parent_domain_id = $1 AND domain_type = 'alias' ORDER BY domain",
            )
            .bind(id)
            .fetch_all(db)
            .await?;
            let hosts = site_hosts(&site, &aliases);
            if hosts.is_empty() {
                return Err(AppError::Validation(format!("'{site}' is not a name the firewall can match.")));
            }
            (Some(id), Some(site), hosts.clone(), ExceptionScope::Hosts(hosts))
        }
    };

    let rule_text = amira_waf::exceptions::render_exception(
        amira_waf::exceptions::EXCEPTION_RULE_ID_BASE,
        &Exception {
            label: String::new(),
            scope,
            rule_id: rule_id.clone(),
            target: target.clone(),
            path_prefix: path_prefix.clone(),
        },
    )
    .map(|t| t.lines().filter(|l| !l.starts_with('#')).collect::<Vec<_>>().join("\n"))
    .ok_or_else(|| AppError::Validation("The exception could not be turned into a firewall rule.".into()))?;

    let summary = format!(
        "On {}, rule {rule_id} will {} on {}.",
        domain.as_deref().map_or_else(|| "every website".to_owned(), |d| format!("{d} (and www.{d})")),
        target.as_deref().map_or_else(|| "be switched off".to_owned(), |t| format!("ignore {t}")),
        path_prefix.as_deref().map_or_else(|| "every page".to_owned(), |p| format!("pages starting with {p}")),
    );

    Ok(PreparedException { domain_id, domain, hosts, rule_id, target, path_prefix, note, rule_text, summary })
}

/// Store a prepared exception and load it (`nginx -t` + reload). If nginx
/// refuses the new configuration the exception is removed again.
pub async fn create_exception(
    db: &PgPool,
    prepared: &PreparedException,
    created_by: Uuid,
) -> Result<WafException, AppError> {
    crate::services::webserver::require_nginx("waf")?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO waf_exceptions (domain_id, rule_id, target, path_prefix, note, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(prepared.domain_id)
    .bind(&prepared.rule_id)
    .bind(&prepared.target)
    .bind(&prepared.path_prefix)
    .bind(&prepared.note)
    .bind(created_by)
    .fetch_one(db)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(d) if d.is_unique_violation() => {
            AppError::Conflict("That exception already exists.".into())
        }
        other => other.into(),
    })?;
    if let Err(e) = generate_config(db).await {
        let _ = sqlx::query("DELETE FROM waf_exceptions WHERE id = $1").bind(id).execute(db).await;
        return Err(e);
    }
    get_exception(db, id).await
}

/// One exception.
pub async fn get_exception(db: &PgPool, id: Uuid) -> Result<WafException, AppError> {
    sqlx::query_as::<_, WafException>(
        "SELECT e.id, e.domain_id, d.domain::text AS domain, e.rule_id, e.target, e.path_prefix, \
                e.note, e.created_by, e.created_at \
         FROM waf_exceptions e LEFT JOIN domains d ON d.id = e.domain_id WHERE e.id = $1",
    )
    .bind(id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)
}

/// Delete an exception and reload ModSecurity without it.
pub async fn delete_exception(db: &PgPool, id: Uuid) -> Result<(), AppError> {
    // Refused before anything is changed where no WAF runs (MiraServe).
    crate::services::webserver::require_nginx("waf")?;
    let done = sqlx::query("DELETE FROM waf_exceptions WHERE id = $1").bind(id).execute(db).await?;
    if done.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    generate_config(db).await
}

/// Once at start: bring a panel-written WAF configuration up to date.
///
/// - Website snippets that load their own copy of the rules (up to 1.24),
///   and those of 1.30 test builds with the Host guard inside, are rewritten
///   to [`SITE_SNIPPET`] (the rules loaded once at http level); every WAF
///   site gets the Host guard file ([`HOST_GUARD_FILE`]). If nginx refuses
///   the result the snippets are put back.
/// - A `modsecurity.conf` that predates an explicit `SecAuditLogParts` or
///   the panel defaults is re-rendered.
///
/// Does nothing where the WAF was never installed.
pub async fn heal_config(db: PgPool, paths: PathsConfig) {
    if crate::services::webserver::is_miraserve() {
        return;
    }
    let Ok(current) = tokio::fs::read_to_string(MODSEC_CONF_PATH).await else {
        return;
    };
    if !current.contains("auto-generated by Amira Solo") {
        return;
    }
    let domains: Vec<String> = sqlx::query_scalar("SELECT domain FROM domains ORDER BY domain")
        .fetch_all(&db)
        .await
        .unwrap_or_default();
    let mut converted: Vec<(String, String)> = Vec::new();
    // One summary line, not one per website.
    let mut not_written: Vec<(String, String)> = Vec::new();
    // The WAF is on: a website without its snippet gets it (and its guard)
    // now, so "enabled" is true of every website after an upgrade too.
    let waf_on = engine_on().await && module_available().await;
    let mut added = 0usize;
    for domain in &domains {
        let path = format!("{}/{domain}/modsecurity.conf", paths.nginx_snippets_dir);
        let snippet = match tokio::fs::read_to_string(&path).await {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if waf_on && !domain_opted_out(domain).await && nginx::sudo_read_config(&path).await.is_err() {
                    let guard = format!("{}/{domain}/{HOST_GUARD_FILE}", paths.nginx_snippets_dir);
                    match nginx::configure_modsecurity(&paths, domain, true).await {
                        Ok(()) => {
                            converted.push((path, String::new()));
                            converted.push((guard, String::new()));
                            added += 1;
                        }
                        Err(e) => not_written.push((domain.clone(), e.to_string())),
                    }
                }
                continue;
            }
            Err(_) => match nginx::sudo_read_config(&path).await {
                Ok(s) => s,
                Err(_) => continue,
            },
        };
        // The Host guard, first of the site's snippets.
        let guard = format!("{}/{domain}/{HOST_GUARD_FILE}", paths.nginx_snippets_dir);
        let guard_now = nginx::sudo_read_config(&guard).await.ok();
        if guard_now.as_deref() != Some(HOST_GUARD_SNIPPET) {
            match nginx::sudo_write_config(&guard, HOST_GUARD_SNIPPET).await {
                Ok(()) => converted.push((guard, guard_now.unwrap_or_default())),
                Err(e) => not_written.push((domain.clone(), e.to_string())),
            }
        }
        if !loads_own_rules(&snippet) && snippet != SITE_SNIPPET_WITH_GUARD_INSIDE {
            continue;
        }
        match nginx::sudo_write_config(&path, SITE_SNIPPET).await {
            Ok(()) => converted.push((path, snippet)),
            Err(e) => not_written.push((domain.clone(), e.to_string())),
        }
    }
    if added > 0 {
        tracing::warn!(websites = added, "the WAF is on, but these websites had no WAF snippet: written now");
    }
    if let Some((first, error)) = not_written.first() {
        tracing::warn!(websites = not_written.len(), first = %first, %error, "WAF files of some websites could not be brought up to date (tried again at the next start)");
    }
    match generate(&db, !converted.is_empty()).await {
        Ok(()) if !converted.is_empty() => {
            tracing::info!(websites = converted.len(), "WAF website snippets brought up to date (rules loaded once; Host guard)");
        }
        Ok(()) => {}
        Err(e) => {
            // The rules files are back as they were; so must the snippets be
            // (a guard file that was not there goes again).
            for (path, snippet) in &converted {
                let _ = if snippet.is_empty() { nginx::sudo_rm(path).await } else { nginx::sudo_write_config(path, snippet).await };
            }
            tracing::warn!(error = %e, "ModSecurity configuration could not be brought up to date");
        }
    }
}

/// Whether the rendered `modsecurity.conf` has the rule engine on, i.e. the
/// WAF switch is on.
async fn engine_on() -> bool {
    tokio::fs::read_to_string(MODSEC_CONF_PATH)
        .await
        .is_ok_and(|c| c.lines().any(|l| l.trim() == "SecRuleEngine On"))
}

/// Put the WAF on a new website while the WAF switch is on (called when its
/// server block is written). nginx is reloaded by the caller.
pub async fn ensure_domain(paths: &PathsConfig, domain: &str) -> Result<(), AppError> {
    if crate::services::webserver::is_miraserve() {
        return Ok(());
    }
    if !engine_on().await || !module_available().await {
        return Ok(());
    }
    if domain_opted_out(domain).await {
        return Ok(());
    }
    nginx::configure_modsecurity(paths, domain, true).await
}

/// Whether the administrator switched the WAF off for this website. A
/// record of its own (a missing snippet alone would be healed at start, at
/// every rewrite of the site and at every global save), kept by the
/// domain's id and deleted with the domain, so it never passes to the next
/// owner of the name. Unknown is "not opted out".
pub async fn domain_opted_out(domain: &str) -> bool {
    let Some(db) = crate::services::webserver::panel_db() else { return false };
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM waf_domain_opt_outs o JOIN domains d ON d.id = o.domain_id WHERE lower(d.domain) = lower($1))",
    )
    .bind(domain)
    .fetch_one(db)
    .await
    .unwrap_or(false)
}

/// Record (or clear) a website's WAF opt-out by the domain's id, inside
/// the caller's transaction (the id, not the name: a name can be another
/// account's domain created meanwhile).
async fn set_domain_opt_out(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, domain_id: uuid::Uuid, off: bool) -> Result<(), AppError> {
    if off {
        sqlx::query("INSERT INTO waf_domain_opt_outs (domain_id) VALUES ($1) ON CONFLICT (domain_id) DO NOTHING")
            .bind(domain_id)
            .execute(&mut **tx)
            .await?;
    } else {
        sqlx::query("DELETE FROM waf_domain_opt_outs WHERE domain_id = $1").bind(domain_id).execute(&mut **tx).await?;
    }
    Ok(())
}

/// The WAF switch covers every website: write (or remove) each site's
/// `modsecurity.conf` snippet, then test and reload nginx once. Before this,
/// the switch only set `SecRuleEngine` and no website loaded the rules.
/// Returns the number of websites changed.
pub async fn apply_to_sites(
    db: &PgPool,
    paths: &PathsConfig,
    enabled: bool,
) -> Result<usize, AppError> {
    if enabled {
        require_module().await?;
    }
    let domains: Vec<String> = sqlx::query_scalar("SELECT domain FROM domains ORDER BY domain")
        .fetch_all(db)
        .await?;
    let mut changed = 0usize;
    let mut failed: Vec<(String, String)> = Vec::new();
    for domain in &domains {
        if enabled && domain_opted_out(domain).await {
            continue;
        }
        match nginx::configure_modsecurity(paths, domain, enabled).await {
            Ok(()) => changed += 1,
            Err(e) => failed.push((domain.clone(), e.to_string())),
        }
    }
    // One summary, not a line per website, and
    // a switch-on that did not reach every website is no switch-on: it is
    // switched off again (setting, rules file, every site) and reported.
    if enabled && !failed.is_empty() {
        tracing::error!(websites = failed.len(), first = %failed[0].0, error = %failed[0].1, "the WAF could not be switched on for every website: switched off again");
        let _ = update_config(db, WafConfigUpdate { enabled: Some(false), paranoia_level: None, disabled_rules: None }).await;
        let _ = generate_config(db).await;
        for domain in &domains {
            let _ = nginx::configure_modsecurity(paths, domain, false).await;
        }
        let _ = nginx::reload_nginx().await;
        return Err(AppError::Internal(format!(
            "The WAF could not be switched on for {} of {} website(s) (first: {}: {}); it is switched off again.",
            failed.len(),
            domains.len(),
            failed[0].0,
            failed[0].1
        )));
    }
    if !failed.is_empty() {
        tracing::warn!(websites = failed.len(), first = %failed[0].0, error = %failed[0].1, "WAF switch-off: some website snippets were not removed");
    }
    nginx::reload_nginx().await?;
    tracing::info!(enabled, websites = changed, "WAF switch applied to websites");
    Ok(changed)
}

// Used by Solo Full only (MCP security tools / IP pool / AI assistant).
#[cfg_attr(not(feature = "full"), allow(dead_code))]
/// Enable or disable ModSecurity for a specific domain.
///
/// Writes (or removes) the `modsecurity on;` include snippet of the
/// website; the rules themselves are loaded once ([`HTTP_RULES_CONF`]).
/// `domain_id` and `account_id` are those the caller was authorized for:
/// under the domain's lock (the one its deletion takes) the domain must still
/// be that one, else nothing is touched.
pub async fn configure_domain_modsecurity(db: &sqlx::PgPool, paths: &PathsConfig, domain_id: uuid::Uuid, account_id: uuid::Uuid, domain: &str, enabled: bool) -> Result<(), AppError> {
    crate::services::webserver::require_nginx("waf")?;
    // `modsecurity on;` without the module makes nginx reject its whole
    // configuration: every website would go down at the next reload.
    if enabled {
        require_module().await?;
    }
    let mut tx = crate::services::apps::hold_domain_apps(db, domain_id).await?;
    let same: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM domains WHERE id = $1 AND account_id = $2 AND domain = $3)")
        .bind(domain_id)
        .bind(account_id)
        .bind(domain)
        .fetch_one(&mut *tx)
        .await?;
    if !same {
        return Err(AppError::NotFound);
    }
    nginx::configure_modsecurity(paths, domain, enabled).await?;
    // Kept across restarts, site rewrites and global saves.
    set_domain_opt_out(&mut tx, domain_id, !enabled).await?;
    tx.commit().await?;

    // Reload Nginx to pick up the change.
    if let Err(e) = nginx::reload_nginx().await {
        tracing::error!(error = %e, domain, "Nginx reload failed after configuring ModSecurity for domain");
    }

    tracing::info!(
        domain,
        enabled,
        "ModSecurity configuration updated for domain"
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;


    #[test]
    fn installer_baseline_matches_the_generated_parts() {
        // installer/solo/lib/security_tools.sh writes the same file.
        let installer = include_str!("../../../../installer/solo/lib/security_tools.sh");
        assert!(installer.contains(&format!("SecAuditLogParts {AUDIT_LOG_PARTS}\n")));
        assert!(installer.contains(&format!("AMIRA_MODSEC_AUDIT_LOG=\"{AUDIT_LOG_PATH}\"")));
    }

    /// The installer's baseline is exactly the fresh-server rendering (WAF
    /// off, no disabled rules, no exceptions).
    #[test]
    fn installer_writes_the_rendered_baseline() {
        let script = include_str!("../../../../installer/solo/lib/security_tools.sh");
        let mut at = script.find("write_modsecurity_baseline() {").expect("baseline function");
        let mut heredoc = |open: &str, tag: &str| -> String {
            let start = script[at..].find(open).map(|i| at + i + open.len()).expect(open);
            let end = script[start..].find(&format!("\n{tag}\n")).map(|i| start + i + 1).expect(tag);
            at = end + tag.len();
            script[start..end].to_owned()
        };
        let head = heredoc("cat <<EOF\n", "EOF");
        let defaults = heredoc("cat <<'AMIRADEFAULTS'\n", "AMIRADEFAULTS");
        let tail = heredoc("cat <<EOF\n", "EOF");
        let text = format!("{head}{defaults}{tail}")
        .replace("${AMIRA_MODSEC_AUDIT_LOG}", AUDIT_LOG_PATH)
        .replace("${AMIRA_CRS_DIR}", "/etc/modsecurity/owasp-crs");
        assert_eq!(text, render_modsec_conf(false, &[], &[], ""));
    }

    #[test]
    fn rendered_config_orders_defaults_exceptions_crs_and_removals() {
        let ex = [Exception {
            label: "0b7c1a52-0000-4000-8000-000000000001".to_owned(),
            scope: ExceptionScope::Hosts(site_hosts("law.example.la", &[])),
            rule_id: "942100".to_owned(),
            target: Some("ARGS:doc".to_owned()),
            path_prefix: Some("/api/law".to_owned()),
        }];
        let conf = render_modsec_conf(
            true,
            &["920350".to_owned(), "942100\nSecRuleEngine Off".to_owned(), "abc".to_owned()],
            &ex,
            "\n# virtual patches\nSecRule REQUEST_HEADERS:Host \"@rx ^(?:law\\.example\\.la)(?::[0-9]+)?$\" \"id:1030000,phase:2,deny,chain\"\n",
        );
        let pos = |s: &str| conf.find(s).unwrap_or_else(|| panic!("missing {s:?}\n{conf}"));
        let engine = pos("SecRuleEngine On\n");
        let json = pos("ctl:requestBodyProcessor=JSON");
        let methods = pos("tx.allowed_methods=GET HEAD POST OPTIONS PUT PATCH DELETE");
        let passwords = pos(DEFAULTS_MARKER);
        let exception = pos("\"id:1100000,phase:1,pass,nolog,t:none,t:lowercase,chain\"\n    SecRule REQUEST_URI \"@beginsWith /api/law\" \"t:none,ctl:ruleRemoveTargetById=942100;ARGS:doc\"");
        let setup = pos("Include /etc/modsecurity/owasp-crs/crs-setup.conf\n");
        let rules = pos("Include /etc/modsecurity/owasp-crs/rules/*.conf\n");
        let removed = pos("SecRuleRemoveById 920350\n");
        assert!(engine < json && json < methods && methods < passwords && passwords < exception);
        let vpatch = pos("\"id:1030000,phase:2,deny,chain\"");
        assert!(exception < vpatch && vpatch < setup && setup < rules && rules < removed);
        // Disabled rules that are not rule ids are never written.
        assert!(!conf.contains("SecRuleEngine Off"));
        assert!(!conf.contains("SecRuleRemoveById abc"));
        assert!(is_valid_rule_id("942100-942199") && !is_valid_rule_id("942100 942101"));
    }

    #[test]
    fn the_rules_are_loaded_once_and_a_website_only_switches_them_on() {
        assert!(!loads_own_rules(SITE_SNIPPET));
        assert!(SITE_SNIPPET.lines().any(|l| l.trim() == "modsecurity on;"));
        // What 1.24 and older wrote for every website.
        assert!(loads_own_rules(
            "# Managed by Amira Solo — ModSecurity\nmodsecurity on;\nmodsecurity_rules_file /etc/modsecurity/modsecurity.conf;\n"
        ));
        let http = http_rules_conf();
        assert_eq!(http.lines().filter(|l| l.starts_with("modsecurity_rules_file ")).count(), 1);
        assert!(http.contains("modsecurity_rules_file /etc/modsecurity/modsecurity.conf;\n"));
        // `modsecurity on;` at http level would filter the panel and webmail too.
        assert!(!http.lines().any(|l| l.trim() == "modsecurity on;"));
    }

    #[test]
    fn detects_the_packaged_load_line() {
        assert!(loads_module(
            "load_module modules/ngx_http_modsecurity_module.so;\n"
        ));
        assert!(loads_module(
            "  load_module /usr/lib/nginx/modules/ngx_http_modsecurity_module.so; # waf\n"
        ));
        assert!(!loads_module("# load_module modules/ngx_http_modsecurity_module.so;\n"));
        assert!(!loads_module("load_module modules/ngx_http_geoip2_module.so;\n"));
    }

    /// The upgrade writes the panel's own guard text.
    #[test]
    fn the_upgrade_writes_the_panels_host_guard() {
        let up = include_str!("../../../../installer/solo/upgrade.sh");
        for line in HOST_GUARD_SNIPPET.lines() {
            assert!(up.contains(&format!("'{line}'")), "{line}");
        }
        assert!(up.contains(&format!("/{HOST_GUARD_FILE}\"")));
    }
}