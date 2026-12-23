//! Domain orchestration — create/delete domains with Nginx server block management.

use std::path::{Component, Path, PathBuf};
use std::process::Stdio;

use sqlx::PgPool;
use uuid::Uuid;

use crate::config::{DnsConfig, PathsConfig, SslConfig};
use crate::error::AppError;
use crate::models::domain::{CreateDomainRequest, Domain, UpdateDomainRequest};
use crate::services::{cloudflare_setup, dns, load_balancer, nginx, ssl};

/// Reject unsafe document roots before any privileged filesystem operation.
/// Canonical checks in `prepare_document_root` also catch symlink escapes.
fn validate_document_root_lexically(
    document_root: &Path,
    public_html: &Path,
) -> Result<(), AppError> {
    let raw = document_root
        .to_str()
        .ok_or_else(|| AppError::Validation("Document root must be valid UTF-8".to_owned()))?;

    if raw.chars().any(char::is_control) {
        return Err(AppError::Validation(
            "Document root cannot contain control characters".to_owned(),
        ));
    }
    // The root is written into the Nginx server block: the same character
    // rule as the config generator, checked before anything is stored.
    nginx::validate_docroot_safe(raw)?;
    if !document_root.is_absolute()
        || document_root
            .components()
            .any(|component| component == Component::ParentDir)
        || !document_root.starts_with(public_html)
    {
        return Err(AppError::Validation(format!(
            "Document root must be within {}",
            public_html.display()
        )));
    }

    Ok(())
}

pub(crate) async fn sudo_realpath(path: &Path, allow_missing: bool) -> Result<PathBuf, AppError> {
    let mut command = crate::sudo::Sudo::new();
    command.arg("realpath");
    command.arg(if allow_missing { "-m" } else { "-e" });
    command.arg("--").arg(path);

    let output = command
        .output()
        .await
        .map_err(|e| AppError::Io(format!("failed to resolve document-root path: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(AppError::Io(format!(
            "failed to resolve document-root path: {stderr}"
        )));
    }

    let resolved = String::from_utf8(output.stdout)
        .map_err(|_| AppError::Io("realpath returned a non-UTF-8 path".to_owned()))?;
    let resolved = resolved.trim_end_matches(['\r', '\n']);
    if resolved.is_empty() {
        return Err(AppError::Io(
            "realpath returned an empty document-root path".to_owned(),
        ));
    }
    Ok(PathBuf::from(resolved))
}

/// Create a document root as the hosting user and verify both before and after
/// creation that it resolves below that account's real `public_html` path.
pub(crate) async fn prepare_document_root(
    home_base: &str,
    sys_username: &str,
    requested: &str,
) -> Result<String, AppError> {
    crate::services::system_user::validate_username(sys_username)?;

    let configured_home = Path::new(home_base).join(sys_username);
    let configured_public_html = configured_home.join("public_html");
    let requested = Path::new(requested);
    validate_document_root_lexically(requested, &configured_public_html)?;

    let canonical_home = sudo_realpath(&configured_home, false).await?;
    let canonical_public_html = sudo_realpath(&configured_public_html, false).await?;
    if !canonical_public_html.starts_with(&canonical_home) {
        return Err(AppError::Validation(
            "The account public_html directory resolves outside its home directory".to_owned(),
        ));
    }

    let resolved_before_create = sudo_realpath(requested, true).await?;
    if !resolved_before_create.starts_with(&canonical_public_html) {
        return Err(AppError::Validation(format!(
            "Document root must resolve within {}",
            configured_public_html.display()
        )));
    }

    let output = crate::sudo::Sudo::new()
        .arg("-u")
        .arg(sys_username)
        .arg("--")
        .arg("mkdir")
        .args(["-p", "--"])
        .arg(&resolved_before_create)
        .output()
        .await
        .map_err(|e| AppError::Io(format!("failed to create document root: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(AppError::Io(format!(
            "failed to create document root: {stderr}"
        )));
    }

    let resolved_after_create = sudo_realpath(&resolved_before_create, false).await?;
    if !resolved_after_create.starts_with(&canonical_public_html) {
        return Err(AppError::Validation(
            "Document root changed during creation and was rejected".to_owned(),
        ));
    }

    resolved_after_create
        .into_os_string()
        .into_string()
        .map_err(|_| AppError::Io("Document root is not valid UTF-8".to_owned()))
}

/// Whether PowerDNS is the authoritative DNS for this install.
///
/// The setup wizard stores `dns_provider` in `panel_settings` as either
/// `self_managed` (the bundled PowerDNS) or `cloudflare`. On a Cloudflare
/// install PowerDNS is not installed at all, so talking to
/// `powerdns_api_url` just yields "connection refused" — which must not
/// stop `delete_domain`.
///
/// Unknown or missing values keep the historical behaviour (PowerDNS), because
/// installs that predate the wizard have no row at all.
#[must_use]
pub(crate) fn powerdns_is_authoritative(dns_provider_setting: Option<&str>) -> bool {
    match dns_provider_setting {
        Some(value) => !matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "cloudflare" | "external" | "none"
        ),
        None => true,
    }
}

/// Whether a hosting account may create `domain_name`, given what PowerDNS
/// said about a zone of exactly that name.
fn apex_zone_verdict(
    domain_name: &str,
    exists: Result<bool, AppError>,
    powerdns_authoritative: bool,
) -> Result<(), AppError> {
    match exists {
        Ok(true) => Err(AppError::Conflict(format!(
            "A DNS zone for {domain_name} already exists on this server and is not yours"
        ))),
        Ok(false) => Ok(()),
        Err(e) if powerdns_authoritative => Err(e),
        Err(e) => {
            tracing::debug!(error = %e, "PowerDNS not reachable and not the DNS provider: no local zone");
            Ok(())
        }
    }
}

/// Read the panel-wide `dns_provider` setting. A missing row or a read error
/// falls back to `None`, i.e. the PowerDNS default.
pub(crate) async fn dns_provider_setting(db: &PgPool) -> Option<String> {
    sqlx::query_scalar::<_, String>("SELECT value FROM panel_settings WHERE key = 'dns_provider'")
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
}

/// Validate a domain name (RFC 1035 format).
fn validate_domain_name(name: &str) -> Result<(), AppError> {
    if name.is_empty() || name.len() > 253 {
        return Err(AppError::Validation(
            "Domain name must be 1-253 characters".to_owned(),
        ));
    }

    let re =
        regex_lite::Regex::new(r"^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")
            .unwrap();

    if !re.is_match(name) {
        return Err(AppError::Validation(format!(
            "'{name}' is not a valid domain name"
        )));
    }

    Ok(())
}

/// List all domains (admin view).
pub async fn list_all_domains(db: &PgPool) -> Result<Vec<Domain>, AppError> {
    let domains = sqlx::query_as::<_, Domain>("SELECT * FROM domains ORDER BY domain_type, domain")
        .fetch_all(db)
        .await?;
    Ok(domains)
}

/// List domains for a specific account.
pub async fn list_account_domains(db: &PgPool, account_id: Uuid) -> Result<Vec<Domain>, AppError> {
    let domains = sqlx::query_as::<_, Domain>(
        "SELECT * FROM domains WHERE account_id = $1 ORDER BY domain_type, domain",
    )
    .bind(account_id)
    .fetch_all(db)
    .await?;
    Ok(domains)
}

/// Get a single domain by ID.
pub async fn get_domain(db: &PgPool, id: Uuid) -> Result<Domain, AppError> {
    sqlx::query_as::<_, Domain>("SELECT * FROM domains WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or(AppError::NotFound)
}

/// Create a domain for an account.
/// Refuse a new domain for `account_id` (a hosting account) that is inside
/// another account's domain (the CLOSEST existing parent decides: whoever
/// owns shop.example.com may add blog.shop.example.com), contains another
/// account's domain, or is in the server's own zone (its hostname's domain)
/// without being under a domain of this account. As Pro
/// `ensure_domain_not_foreign`: qauser3 could add sub.qa2.test of another
/// account and so publish and certify names of it.
pub async fn ensure_domain_not_foreign(db: &PgPool, account_id: Uuid, domain: &str) -> Result<(), AppError> {
    ensure_domain_not_foreign_for(db, account_id, domain, false).await
}

/// [`ensure_domain_not_foreign`]; `server_zones_allowed`: an administrator
/// gives a hosting account a name in the server's own zone (the checks
/// against other accounts' domains still apply).
pub async fn ensure_domain_not_foreign_for(db: &PgPool, account_id: Uuid, domain: &str, server_zones_allowed: bool) -> Result<(), AppError> {
    let domain = domain.trim().trim_end_matches('.').to_lowercase();
    let parent: Option<(String, Uuid)> = sqlx::query_as(
        "SELECT domain, account_id FROM domains \
         WHERE right($1, length(domain) + 1) = '.' || domain \
         ORDER BY length(domain) DESC LIMIT 1",
    )
    .bind(&domain)
    .fetch_optional(db)
    .await?;
    if let Some((parent, owner)) = &parent {
        if *owner != account_id {
            return Err(AppError::Validation(format!(
                "{domain} is part of {parent}, which belongs to another account. If it should be yours, ask the server administrator to add it for you."
            )));
        }
    }
    // Checked even under an own parent: owning example.com must not let an
    // account take dept.example.com above another account's
    // sub.dept.example.com.
    let child: Option<(String,)> = sqlx::query_as(
        "SELECT domain FROM domains WHERE account_id <> $1 AND right(domain, length($2) + 1) = '.' || $2 LIMIT 1",
    )
    .bind(account_id)
    .bind(&domain)
    .fetch_optional(db)
    .await?;
    if let Some((child,)) = child {
        return Err(AppError::Validation(format!(
            "{domain} contains {child}, which belongs to another account. If it should be yours, ask the server administrator to add it for you."
        )));
    }
    if parent.is_some() || server_zones_allowed {
        return Ok(());
    }
    // The server's own zones: the hostname's and the nameservers' domains
    // (panel, mail, nameservers), which may differ.
    let hosts: Vec<String> = sqlx::query_scalar(
        "SELECT value FROM panel_settings WHERE key IN ('hostname','nameserver_1','nameserver_2') AND value <> ''",
    )
    .fetch_all(db)
    .await?;
    let zones: Vec<String> = sqlx::query_scalar("SELECT DISTINCT lower(server_zone) FROM dns_records WHERE domain_id IS NULL AND server_zone IS NOT NULL")
        .fetch_all(db)
        .await?;
    let mut zones = zones;
    for h in hosts {
        let h = h.trim().trim_end_matches('.').to_lowercase();
        let (apex, _) = crate::services::dns::extract_apex_domain(&h);
        zones.push(apex.to_lowercase());
    }
    for zone in zones.iter().filter(|z| !z.is_empty()) {
        if domain == *zone || domain.ends_with(&format!(".{zone}")) {
            return Err(AppError::Validation(format!(
                "{domain} is under {zone}, the server's own domain. Ask the server administrator to add it for you."
            )));
        }
    }
    Ok(())
}

/// Create a domain for `account_id`.
///
/// `caller_is_admin` is the EFFECTIVE privilege of the caller (`AuthUser.role
/// == "admin"`, i.e. after an API key without the `admin` scope was
/// downgraded): an admin account acting through such a key gets the same
/// foreign-name checks as any hosting account.
#[allow(clippy::too_many_arguments)]
pub async fn create_domain(
    db: &PgPool,
    account_id: Uuid,
    req: CreateDomainRequest,
    paths: &PathsConfig,
    dns_config: Option<&DnsConfig>,
    http_client: Option<&reqwest::Client>,
    encryption_key: Option<&[u8; 32]>,
    caller_is_admin: bool,
) -> Result<Domain, AppError> {
    let domain_name = req.domain.trim().to_lowercase();
    validate_domain_name(&domain_name)?;

    let domain_type = req.domain_type.as_deref().unwrap_or("addon");

    // Validate domain type.
    if !["main", "addon", "subdomain", "alias"].contains(&domain_type) {
        return Err(AppError::Validation(
            "domain_type must be one of: main, addon, subdomain, alias".to_owned(),
        ));
    }

    // Enforce one main domain per account.
    if domain_type == "main" {
        let existing: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM domains WHERE account_id = $1 AND domain_type = 'main'",
        )
        .bind(account_id)
        .fetch_one(db)
        .await?;

        if existing.0 > 0 {
            return Err(AppError::Conflict(
                "Account already has a main domain".to_owned(),
            ));
        }
    }

    // Check plan domain limits.
    let account = crate::services::accounts::get_account(db, account_id).await?;
    // Never for an account suspended, being set up or being deleted (a
    // deletion would find the domain after it had listed the others).
    if account.status != "active" {
        return Err(AppError::Conflict(format!("The account is {}: no domain can be added now.", account.status)));
    }
    if let Some(plan_id) = account.plan_id {
        let plan = crate::services::plans::get_plan(db, plan_id).await?;
        let domain_count: (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM domains WHERE account_id = $1")
                .bind(account_id)
                .fetch_one(db)
                .await?;

        if plan.max_domains > 0 && domain_count.0 >= plan.max_domains as i64 {
            return Err(AppError::Conflict(format!(
                "Domain limit reached ({} of {})",
                domain_count.0, plan.max_domains
            )));
        }
    }

    // Derive document root.
    let sys_username = account
        .system_username
        .as_deref()
        .ok_or_else(|| AppError::Internal("Account has no system username".to_owned()))?;

    let requested_document_root = req.document_root.clone().unwrap_or_else(|| {
        format!(
            "{}/{sys_username}/public_html/{domain_name}",
            paths.home_base
        )
    });
    // Everything that can refuse the request comes before the folder is
    // made: a refused create used to leave an empty public_html/<domain>.
    let php_version = req.php_version.as_deref().unwrap_or("8.3");

    // Reject an uninstalled PHP version up front rather than creating a domain
    // that serves a permanent 502 (no pool → dead fastcgi socket).
    if !nginx::is_php_version_installed(php_version) {
        return Err(AppError::Validation(format!(
            "PHP {php_version} is not installed on this server"
        )));
    }
    let taken: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM domains WHERE domain = $1")
        .bind(&domain_name)
        .fetch_optional(db)
        .await?;
    if taken.is_some() {
        return Err(AppError::Conflict(format!("Domain '{domain_name}' already exists")));
    }
    // Every path that makes a domain lands here (REST, MCP create_domain,
    // deploy tools, cPanel import): a hosting account cannot take a name
    // inside another account's domain, a parent of one, or the server's own.
    let admin_owned = account.role == "admin";
    // The admin's privileges (server zones, the global Cloudflare token, the
    // Tunnel) need the admin account AND an admin caller: an admin account's
    // API key without the admin scope acts as an ordinary account.
    let effective_admin = admin_owned && caller_is_admin;
    if !effective_admin {
        // An administrator making the domain for a hosting account may give
        // it a name in the server's own zone.
        ensure_domain_not_foreign_for(db, account_id, &domain_name, caller_is_admin).await?;
        // The exact apex of a PowerDNS zone the panel has no domain for (the
        // server's own zone, a zone made outside the panel) is not anybody's
        // to claim: creating the domain would adopt it, and deleting the
        // domain later would delete the whole zone. Asked before anything is
        // created, whatever the dns_provider setting says (servers with
        // dns_provider=cloudflare may still run PowerDNS with local zones). When
        // PowerDNS is the provider an unreachable PowerDNS refuses rather than
        // guesses; otherwise no answer means no local zone.
        if let (Some(dns_cfg), Some(client)) = (dns_config, http_client) {
            let authoritative = powerdns_is_authoritative(dns_provider_setting(db).await.as_deref());
            let exists = crate::services::powerdns::zone_exists(client, dns_cfg, &domain_name).await;
            apex_zone_verdict(&domain_name, exists, authoritative)?;
        }
    }

    let document_root =
        prepare_document_root(&paths.home_base, sys_username, &requested_document_root).await?;

    // The vhost below points at `php{ver}-fpm-{user}.sock`; guarantee the pool
    // that creates that socket exists BEFORE the vhost is written. Accounts
    // that predate per-user pools (installer-seeded admin) otherwise 502.
    nginx::ensure_php_fpm_pool(db, sys_username, php_version).await?;

    // DB insert.
    let domain = sqlx::query_as::<_, Domain>(
        r#"
        INSERT INTO domains (account_id, domain, domain_type, parent_domain_id,
                             document_root, php_version, status)
        VALUES ($1, $2, $3, $4, $5, $6, 'active')
        RETURNING *
        "#,
    )
    .bind(account_id)
    .bind(&domain_name)
    .bind(domain_type)
    .bind(req.parent_domain_id)
    .bind(&document_root)
    .bind(php_version)
    .fetch_one(db)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref dbe) if dbe.constraint() == Some("domains_domain_key") => {
            AppError::Conflict(format!("Domain '{domain_name}' already exists"))
        }
        _ => AppError::Database(e),
    })?;

    // Write a default placeholder page so the domain doesn't show 403.
    write_default_index(&document_root, &domain_name, sys_username).await;

    // Create Nginx server block with the correct PHP version. Seed it with the
    // default PHP settings so a fresh domain gets sane upload/post limits (not
    // stock php.ini's 2M) and those limits are changeable from the panel.
    let default_php_params = crate::services::php::build_php_value_param(
        &crate::services::php::default_settings(domain.id, account_id),
    );
    let mut web_server_problem: Option<String> = None;
    if let Err(e) = nginx::create_server_block(
        paths,
        &domain_name,
        sys_username,
        php_version,
        None,
        None,
        Some(&default_php_params),
        Some(&document_root),
    )
    .await
    {
        tracing::error!(error = %e, "failed to create Nginx server block");
        web_server_problem = Some(e.to_string());
    }

    // Reload Nginx. When it fails (often for another site's reason) the
    // answer says so instead of a plain success.
    if let Err(e) = nginx::reload_nginx().await {
        tracing::warn!(error = %e, domain = %domain_name, "nginx did not take the new site");
        web_server_problem.get_or_insert(e.to_string());
    }
    let web_server_notice = web_server_problem.map(|detail| web_server_notice_text(&detail, effective_admin));

    // Create the DNS zone only when PowerDNS is the authoritative provider —
    // a `[dns]` block can be present in the config on a Cloudflare install
    // where pdns is not even running.
    if let (Some(dns_cfg), Some(client)) = (dns_config, http_client) {
        if powerdns_is_authoritative(dns_provider_setting(db).await.as_deref()) {
            if let Err(e) =
                dns::create_zone_for_domain(db, domain.id, &domain_name, dns_cfg, client, effective_admin).await
            {
                tracing::error!(error = %e, "Failed to create DNS zone for domain");
            }
        } else {
            tracing::debug!(
                domain = %domain_name,
                "dns_provider is not PowerDNS — skipping zone creation"
            );
        }
    }

    // Auto-setup Cloudflare if global token is configured. The global token
    // and the Tunnel are the server owner's: they are used automatically only
    // for the admin's own domains. A hosting account's domain gets them only
    // when the admin links it to a zone (Cloudflare -> Zones), or with the
    // account's own per-domain token.
    if let (Some(enc_key), Some(client), true) = (encryption_key, http_client, effective_admin) {
        let server_ip = dns_config.map(crate::services::public_ip::record_ipv4).unwrap_or_default();
        let server_ipv6 = dns_config.and_then(|c| c.server_ipv6.as_deref());
        if let Err(e) = cloudflare_setup::auto_setup_cf_for_new_domain(
            db,
            domain.id,
            account_id,
            &domain_name,
            client,
            enc_key,
            &server_ip,
            server_ipv6,
        )
        .await
        {
            tracing::warn!(error = %e, "CF auto-setup failed (non-fatal)");
        }
        // Home servers: a new site goes through the tunnel like the panel.
        let ips = crate::services::cloudflare_tunnel::server_ips_from(dns_config, &[]);
        crate::services::cloudflare_tunnel::route_new_site_like_panel(
            db,
            client,
            &ips,
            enc_key,
            &domain_name,
        )
        .await;
    }

    // A certificate as soon as DNS points here (no "Request SSL" needed).
    crate::services::auto_ssl::domain_created(domain.id);
    // An alias carries its parent's per-site Bot Protection rules.
    crate::services::web_guard::sites_changed(db, paths).await;

    let mut domain = domain;
    domain.web_server_notice = web_server_notice;
    Ok(domain)
}

/// What a domain-create answer says when the web server did not take the new
/// site. nginx's own output (other sites' names and paths) is for the
/// administrator only.
fn web_server_notice_text(detail: &str, admin: bool) -> String {
    let plain = "The domain was saved, but the web server did not load the new configuration, so the site is \
                 not live yet. It goes live at the next successful reload; the server administrator can see why \
                 in the panel log.";
    if admin {
        format!("{plain} nginx: {detail}")
    } else {
        plain.to_owned()
    }
}

/// The scheme visitors use for the domain: `https` when it has a
/// certificate here, or when Cloudflare serves it over HTTPS in front of
/// this server (routed through the Tunnel, or proxied DNS). App installers
/// use it for the site URL; with plain `http` a WordPress behind the Tunnel
/// built `http://` links that browsers block on the HTTPS page.
pub async fn public_scheme(db: &PgPool, domain: &Domain) -> &'static str {
    if domain.ssl_enabled.unwrap_or(false) {
        return "https";
    }
    let via_cloudflare: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM cf_tunnel_routes WHERE lower(hostname) = lower($1)) \
             OR EXISTS(SELECT 1 FROM domain_cf_configs WHERE domain_id = $2 AND enabled AND proxy_default)",
    )
    .bind(&domain.domain)
    .bind(domain.id)
    .fetch_one(db)
    .await
    .unwrap_or(false);
    if via_cloudflare { "https" } else { "http" }
}

/// Update a domain. When PHP version changes, regenerate the server block config.
pub async fn update_domain(
    db: &PgPool,
    id: Uuid,
    req: UpdateDomainRequest,
    paths: &PathsConfig,
) -> Result<Domain, AppError> {
    let existing = get_domain(db, id).await?;
    let account = crate::services::accounts::get_account(db, existing.account_id).await?;
    let sys_username = account
        .system_username
        .as_deref()
        .ok_or_else(|| AppError::Internal("Account has no system username".to_owned()))?;

    let php_version = req
        .php_version
        .as_deref()
        .unwrap_or(existing.php_version.as_deref().unwrap_or("8.3"));

    // Block switching a domain to an uninstalled PHP version — it would point
    // nginx at a nonexistent php-fpm socket and 502 with no way back from the UI.
    if !nginx::is_php_version_installed(php_version) {
        return Err(AppError::Validation(format!(
            "PHP {php_version} is not installed on this server"
        )));
    }
    // A version switch references a new socket: make sure its pool exists
    // before the vhost is regenerated (idempotent when nothing changed).
    nginx::ensure_php_fpm_pool(db, sys_username, php_version).await?;
    let requested_document_root = req
        .document_root
        .as_deref()
        .unwrap_or(existing.document_root.as_deref().unwrap_or(""));
    let document_root =
        prepare_document_root(&paths.home_base, sys_username, requested_document_root).await?;
    let ssl_enabled = req
        .ssl_enabled
        .unwrap_or(existing.ssl_enabled.unwrap_or(false));
    // MiraServe variant: there is no site without HTTPS. Answering 200 to
    // "ssl_enabled: false" changed nothing.
    if req.ssl_enabled == Some(false) && existing.ssl_enabled == Some(true) {
        crate::services::webserver::require_nginx("force_https")?;
    }
    // The redirect policy is its own column (`ssl_enabled` is what the
    // renewer selects, and stays).
    let miraserve = crate::services::webserver::is_miraserve();
    check_force_https(req.force_https, miraserve, miraserve && crate::services::webserver::miraserve::plain_http())?;
    let previous_force: bool = sqlx::query_scalar("SELECT force_https FROM domains WHERE id = $1").bind(id).fetch_one(db).await?;
    let force_https = req.force_https.unwrap_or(previous_force);

    let domain = sqlx::query_as::<_, Domain>(
        r#"
        UPDATE domains SET
            php_version = $2,
            document_root = $3,
            ssl_enabled = $4,
            force_https = $5,
            updated_at = NOW()
        WHERE id = $1
        RETURNING *
        "#,
    )
    .bind(id)
    .bind(php_version)
    .bind(&document_root)
    .bind(ssl_enabled)
    .bind(force_https)
    .fetch_one(db)
    .await?;

    // Every save rewrites the server block, tests it and brings a site the
    // broken-site isolation took offline back (it used to rewrite only when
    // the PHP version or the document root changed, so a save left the site
    // offline).
    let old_docroot = existing.document_root.as_deref().unwrap_or("");
    let docroot_override = (document_root != old_docroot).then_some(document_root.as_str());
    // repair_site: on Nginx one tested transaction; on MiraServe the site is
    // checked and served (merge 1.29).
    // MiraServe: the site's PHP settings follow a new PHP version or
    // document root (they live in PHP-FPM's configuration there), inside
    // the same undo as the site itself.
    let moved = docroot_override.is_some() || existing.php_version.as_deref() != Some(php_version);
    // MiraServe's record follows the row (written first, above): set, not
    // compared, so a record that drifted is put right by any save.
    // Inside the same undo as the site.
    let applied = match if miraserve { crate::services::webserver::miraserve::set_force_https(&domain.domain, force_https).await } else { Ok(()) } {
        Err(e) => Err(e),
        Ok(()) => match nginx::repair_site(paths, &domain.domain, sys_username, php_version, docroot_override).await {
            Ok(()) if moved && miraserve => crate::services::php::refresh_site_ini(db, id).await,
            other => other,
        },
    };
    if let Err(e) = applied {
        tracing::error!(error = %e, domain = %domain.domain, "server block not rewritten on domain update");
        // The row goes back as it was, on Nginx too (the row never keeps a
        // document root or PHP version the web server writer refused).
        // On Nginx the transaction already
        // kept the previous files; on MiraServe the site is written again
        // from the restored row.
        {
            let old_version = existing.php_version.as_deref().unwrap_or("8.3");
            let undo = sqlx::query("UPDATE domains SET php_version = $2, document_root = $3, ssl_enabled = $4, force_https = $5, updated_at = NOW() WHERE id = $1")
                .bind(id)
                .bind(&existing.php_version)
                .bind(&existing.document_root)
                .bind(existing.ssl_enabled)
                .bind(previous_force)
                .execute(db)
                .await;
            match undo {
                Ok(_) if !crate::services::webserver::is_miraserve() => {}
                Ok(_) => {
                    if let Err(again) = crate::services::webserver::miraserve::set_force_https(&domain.domain, previous_force).await {
                        tracing::error!(error = %again, "the domain's HTTPS redirect setting could not be put back in the web server's record");
                    }
                    let back = (document_root != old_docroot).then_some(old_docroot);
                    if let Err(again) = nginx::regenerate_server_block(paths, &domain.domain, sys_username, old_version, back, None, None, None).await {
                        tracing::warn!(error = %again, "the domain's settings were put back, but its site could not be written again");
                    } else if let Err(again) = crate::services::web_apply::reactivate(&domain.domain).await {
                        tracing::error!(error = %again, "the domain's settings were put back, but the restored configuration is not running");
                    }
                    if moved {
                        if let Err(again) = crate::services::php::refresh_site_ini(db, id).await {
                            tracing::error!(error = %again, "the domain's settings were put back, but its PHP settings file could not be written again");
                        }
                    }
                }
                Err(undo) => tracing::error!(error = %undo, "the domain's settings could not be put back after a failed apply"),
            }
        }
        return Err(e);
    }

    Ok(with_offline(paths, domain))
}

/// Whether a domain update may set `force_https` to `want`:
/// turning the redirect off needs a web server that serves a
/// site with a certificate over plain HTTP — MiraServe 0.1.3 (`http
/// "serve"`); Nginx always redirects such a site. Turning it on is always
/// allowed. Pure.
pub fn check_force_https(want: Option<bool>, miraserve: bool, plain_http: bool) -> Result<(), AppError> {
    match want {
        Some(false) if !miraserve => Err(AppError::Validation("Turning HTTPS redirection off: not available with Nginx (a site with a certificate always redirects plain HTTP)".to_owned())),
        Some(false) if !plain_http => Err(crate::services::webserver::unsupported("force_https")),
        _ => Ok(()),
    }
}

/// Mark a domain row with the broken-site isolation state.
#[must_use]
pub fn with_offline(paths: &PathsConfig, d: Domain) -> Domain {
    with_offline_and(paths, d, plain_http_now())
}

/// [`plain_http_supported`] for this server, asked ONCE per answer: a list
/// passes it to every row (a failed probe is not cached,
/// so asking per row would run one probe per domain).
#[must_use]
pub fn plain_http_now() -> bool {
    plain_http_supported(crate::services::webserver::is_miraserve(), || crate::services::webserver::miraserve::plain_http())
}

/// [`with_offline`] with the capability already asked ([`plain_http_now`]).
/// The domain page learns here whether the HTTPS
/// redirect can be turned off (the web-server route is admin-only and
/// behind the admin IP allowlist; a tenant may still change it).
pub fn with_offline_and(paths: &PathsConfig, mut d: Domain, plain_http: bool) -> Domain {
    d.site_offline = nginx::site_offline(paths, &d.domain);
    d.plain_http_supported = plain_http;
    d
}

/// Whether `force_https=false` is accepted ([`check_force_https`]): the
/// same rule, for the answer. The probe is asked only on MiraServe. Pure.
pub fn plain_http_supported(miraserve: bool, probe: impl FnOnce() -> bool) -> bool {
    miraserve && probe() && check_force_https(Some(false), true, true).is_ok()
}

/// Rewrite and test a site's configuration and bring it back online
/// (POST /domains/{id}/repair, MCP repair_site, and after a container
/// restart or rebuild of the site).
pub async fn repair_site_config(db: &PgPool, paths: &PathsConfig, id: Uuid) -> Result<Domain, AppError> {
    // One change of the site at a time (a local-proxy `set` holds this
    // lock for its change, from its apply to its activation).
    let _lock = crate::services::web_apply::domain_lock_db(id).await?;
    let domain = get_domain(db, id).await?;
    let sys_username: Option<String> = sqlx::query_scalar("SELECT system_username FROM accounts WHERE id = $1")
        .bind(domain.account_id)
        .fetch_optional(db)
        .await?
        .flatten();
    let sys_username = sys_username.ok_or_else(|| AppError::BadRequest("Account has no system user".to_owned()))?;
    let php = domain.php_version.clone().unwrap_or_else(|| "8.3".to_owned());
    nginx::repair_site(paths, &domain.domain, &sys_username, &php, None).await?;
    let mut d = with_offline(paths, domain);
    d.offline_reason = nginx::site_offline_reason(paths, &d.domain).await;
    Ok(d)
}

/// After a container of a site was restarted or rebuilt: bring the site
/// back when the broken-site isolation had taken it offline.
pub async fn repair_site_of_container(db: &PgPool, paths: &PathsConfig, container_id: Uuid) {
    let did: Option<Option<Uuid>> = sqlx::query_scalar("SELECT domain_id FROM docker_containers WHERE id = $1")
        .bind(container_id)
        .fetch_optional(db)
        .await
        .ok()
        .flatten();
    if let Some(Some(did)) = did {
        repair_if_offline(db, paths, did).await;
    }
}

/// [`repair_site_config`] only when the site is offline (best effort).
pub async fn repair_if_offline(db: &PgPool, paths: &PathsConfig, id: Uuid) {
    let Ok(domain) = get_domain(db, id).await else { return };
    if nginx::site_offline(paths, &domain.domain) {
        if let Err(e) = repair_site_config(db, paths, id).await {
            tracing::warn!(error = %e, domain = %domain.domain, "offline site could not be brought back");
        }
    }
}

/// Delete a domain and its Nginx server block.
///
/// External DNS cleanup (the PowerDNS zone; Cloudflare records only through
/// [`delete_domain_with_cf_cleanup`]) is **best-effort**: it runs before the
/// local teardown but can never block it.
/// A domain must stay deletable when the DNS side is unreachable — PowerDNS is
/// not even installed on a `dns_provider = cloudflare` box, and its refused
/// connection must not abort the delete before any nginx/docroot/DB cleanup.
pub async fn delete_domain(
    db: &PgPool,
    id: Uuid,
    paths: &PathsConfig,
    ssl_config: Option<&SslConfig>,
    dns_config: Option<&DnsConfig>,
    http_client: Option<&reqwest::Client>,
    encryption_key: Option<&[u8; 32]>,
    caller_is_admin: bool,
) -> Result<(), AppError> {
    delete_domain_inner(db, id, paths, ssl_config, dns_config, http_client, encryption_key, None, caller_is_admin)
        .await
        .map(|_| ())
}

/// [`delete_domain`] that first removes the Cloudflare records the panel
/// manages for the domain (`selection`, see
/// `cloudflare_zones::cleanup_domain_records`). Returns what was done there;
/// Cloudflare problems never stop the deletion.
#[allow(clippy::too_many_arguments)]
pub async fn delete_domain_with_cf_cleanup(
    db: &PgPool,
    id: Uuid,
    paths: &PathsConfig,
    ssl_config: Option<&SslConfig>,
    dns_config: Option<&DnsConfig>,
    http_client: Option<&reqwest::Client>,
    encryption_key: Option<&[u8; 32]>,
    selection: &crate::services::cloudflare_zones::CleanupSelection,
    caller_is_admin: bool,
) -> Result<Vec<String>, AppError> {
    delete_domain_inner(db, id, paths, ssl_config, dns_config, http_client, encryption_key, Some(selection), caller_is_admin)
        .await
}

/// Stop the domain's apps not in `done` (checked: an app that may still run
/// keeps the domain), each marked stopped as soon as it is.
async fn stop_domain_apps(db: &PgPool, domain: &Domain, done: &mut Vec<Uuid>) -> Result<(), AppError> {
    let apps: Vec<crate::models::app::App> = sqlx::query_as("SELECT * FROM apps WHERE domain_id = $1 AND status <> 'deleted'")
        .bind(domain.id)
        .fetch_all(db)
        .await?;
    let apps: Vec<_> = apps.into_iter().filter(|a| !done.contains(&a.id)).collect();
    if apps.is_empty() {
        return Ok(());
    }
    let sys_user: Option<String> = sqlx::query_scalar("SELECT system_username FROM accounts WHERE id = $1")
        .bind(domain.account_id)
        .fetch_optional(db)
        .await?
        .flatten();
    let Some(u) = sys_user else {
        return Err(AppError::Conflict("The domain has apps, but its account has no system user: they cannot be stopped, the domain is kept".to_owned()));
    };
    for app in &apps {
        crate::services::apps::stop_app_processes_checked(db, app, &u)
            .await
            .map_err(|e| AppError::Conflict(format!("{e}; the domain is kept, delete it again")))?;
        sqlx::query("UPDATE apps SET status = 'stopped', updated_at = NOW() WHERE id = $1")
            .bind(app.id)
            .execute(db)
            .await?;
        done.push(app.id);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn delete_domain_inner(
    db: &PgPool,
    id: Uuid,
    paths: &PathsConfig,
    ssl_config: Option<&SslConfig>,
    dns_config: Option<&DnsConfig>,
    http_client: Option<&reqwest::Client>,
    encryption_key: Option<&[u8; 32]>,
    cf_cleanup: Option<&crate::services::cloudflare_zones::CleanupSelection>,
    // The EFFECTIVE privilege of the caller (`AuthUser.role == "admin"`
    // after an admin account's key without the admin scope was downgraded).
    caller_is_admin: bool,
) -> Result<Vec<String>, AppError> {
    let domain = get_domain(db, id).await?;

    // The domain's apps first, before anything of the site is taken down
    // (a failed stop must not leave a half-removed site), under
    // the domain's app lock — a Start or Restart of one of them waits until
    // the delete is over and then finds no app. Each app stopped is
    // marked stopped at once, so a delete that fails later leaves the truth.
    let mut tx = db.begin().await?;
    crate::services::apps::lock_domain_apps(&mut tx, id).await?;
    // Compose stacks deployed for this domain keep running otherwise (their
    // containers are not tied to the site's files or vhost). First: a stack
    // that cannot be removed (a deploy runs) stops the deletion before
    // anything else of the site was touched.
    crate::services::compose_stacks::take_down_for_domain(db, id).await?;
    let mut stopped_ids = Vec::new();
    stop_domain_apps(db, &domain, &mut stopped_ids).await?;
    // Single containers deployed on the domain (deploy_docker, the Docker
    // page) were left running with their proxy gone.
    let containers: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT id, account_id FROM docker_containers WHERE domain_id = $1 AND status IS DISTINCT FROM 'deleted'",
    )
    .bind(id)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    for (container_id, owner) in containers {
        if let Err(e) = crate::services::docker::delete_container(db, container_id, owner, false, None).await {
            tracing::warn!(%container_id, error = %e, "container of a deleted domain could not be removed");
        }
        crate::services::load_balancer::spawn_recheck_loopback_backends(db.clone(), paths.clone());
    }

    // Cloudflare: only when asked, remove the records the panel manages for
    // the domain (the ownership ledger, cascade-deleted with the domain, so
    // this has to happen first). Records the panel did not write or adopt are
    // never touched; failures never block the delete.
    let mut notes = Vec::new();
    if let (Some(selection), Some(client), Some(key)) = (cf_cleanup, http_client, encryption_key) {
        notes = crate::services::cloudflare_zones::cleanup_domain_records(db, client, key, &domain, selection, caller_is_admin).await;
    }
    if let Err(e) = cloudflare_setup::remove_cloudflare_for_domain(db, id).await {
        tracing::warn!(error = %e, domain = %domain.domain, "Cloudflare config cleanup failed (non-fatal)");
    }

    // Delete the PowerDNS zone only when PowerDNS is the authoritative
    // provider, and never let it fail the delete.
    if let (Some(dns_cfg), Some(client)) = (dns_config, http_client) {
        if powerdns_is_authoritative(dns_provider_setting(db).await.as_deref()) {
            if let Err(e) = dns::delete_zone_for_domain(db, &domain.domain, dns_cfg, client, caller_is_admin).await {
                tracing::warn!(
                    error = %e,
                    domain = %domain.domain,
                    "PowerDNS zone cleanup failed (non-fatal)"
                );
            }
        } else {
            tracing::debug!(
                domain = %domain.domain,
                "dns_provider is not PowerDNS — skipping zone deletion"
            );
        }
    }

    // Remove the Nginx server block, then the balancers' upstream files it
    // referenced (the other order left a site pointing at a missing upstream).
    nginx::delete_server_block(paths, &domain.domain).await?;
    // Its page-cache zone (conf.d) goes with it, and its
    // password-protected folders' credential files and its cache folder.
    let _ = nginx::sudo_rm(&crate::services::cache::cache_zone_conf_path(&domain.domain)).await;
    let _ = nginx::sudo_rmdir(&format!("/etc/nginx/amira-auth/{}", domain.id.simple())).await;
    let _ = nginx::sudo_rmdir(&nginx::cache_zone_path(&domain.domain)).await;
    load_balancer::remove_all_for_domain(db, id, &domain.domain, paths).await?;
    // ...and its access/error logs (rotated copies too): they outlived the
    // domain and would be read by a later site of the same name.
    remove_domain_logs(&domain.domain).await;

    if let Some(config) = ssl_config {
        // The mail server stops presenting this certificate before its files go.
        if let Err(e) = crate::services::mail_sni::sync_except(db, Some(&domain.domain)).await {
            tracing::warn!(error = %e, domain = %domain.domain, "mail SNI sync before certificate removal failed");
        }
        ssl::delete_certificate_directory(&config.cert_base_dir, &domain.domain).await?;
    } else if domain.ssl_cert_path.is_some() || domain.ssl_key_path.is_some() {
        return Err(AppError::Conflict(
            "cannot remove domain certificate files because SSL is not configured".to_owned(),
        ));
    }

    // Ensure Nginx has dropped the server block while the database row still
    // exists as a retry marker if the reload fails.
    nginx::reload_nginx().await?;

    // The document root is deliberately left on disk: it is the account's
    // data, and removing a domain must not silently delete a website.
    // `delete_account` drops the whole home with the system user. The
    // panel's own default folder holding nothing but the placeholder page
    // the panel wrote goes with the domain (an administrator's account is
    // never deleted, so those folders piled up); otherwise the answer says
    // where the files were kept.
    if let Some(docroot) = domain.document_root.as_deref() {
        if let Some(note) = remove_placeholder_root(db, &domain, docroot, paths).await {
            notes.push(note);
        }
    }

    // Delete from DB.
    // Apps deployed to the site (Deploy page, MCP deploy_nodejs/python) run
    // under PM2 from its folder with no Apps entry: stop them with the site.
    if let Some(docroot) = domain.document_root.as_deref() {
        let sys_user: Option<String> = sqlx::query_scalar("SELECT system_username FROM accounts WHERE id = $1")
            .bind(domain.account_id)
            .fetch_optional(db)
            .await
            .ok()
            .flatten()
            .flatten();
        if let Some(u) = sys_user {
            let stopped = crate::services::pm2::delete_site_processes(&u, docroot, &domain.domain).await;
            if !stopped.is_empty() {
                notes.push(format!("Stopped the site's apps: {}", stopped.join(", ")));
            }
        }
    }

    // The rows go with the domain (ON DELETE CASCADE): under the
    // app-creation lock too, an app that appeared meanwhile (an MCP deploy
    // starts its process without Start) is stopped before its port goes back
    // to the pool.
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(crate::services::apps::APP_CREATION_LOCK_ID)
        .execute(&mut *tx)
        .await?;
    // EVERY app of the domain again, the ones stopped above too (an MCP
    // redeploy, which does not take the domain lock, may have started one
    // of them again in between). Stopping is idempotent; a deploy that writes its row
    // skipped it). Stopping is idempotent; a deploy that writes its row
    // after this fails on the deleted domain and stops what it started.
    let mut final_pass = Vec::new();
    stop_domain_apps(db, &domain, &mut final_pass).await?;
    for id in final_pass {
        if !stopped_ids.contains(&id) {
            stopped_ids.push(id);
        }
    }
    if !stopped_ids.is_empty() {
        notes.push(format!("Stopped and removed the domain's apps ({})", stopped_ids.len()));
    }
    sqlx::query("DELETE FROM domains WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    if let Err(e) = tx.commit().await {
        // Committed or not, unknown: MiraMail grants of its mailboxes follow.
        crate::services::dovecot::mailbox_grants_follow(db);
        return Err(e.into());
    }
    // The DELETE cascaded to the domain's apps (and their ports): re-check
    // loopback balancer backends now that those rows are gone (the earlier
    // re-checks still saw them).
    crate::services::load_balancer::spawn_recheck_loopback_backends(db.clone(), paths.clone());
    crate::services::email::cleanup_deleted_domain(db, &domain.domain).await;

    // Its tunnel route lost the domain (ON DELETE SET NULL): remove the rule
    // and the CNAME now rather than at the hourly sweep, so the name does
    // not point at the tunnel (and the default site) for up to an hour.
    if let (Some(client), Some(key)) = (http_client, encryption_key) {
        match crate::services::cloudflare_tunnel::cleanup_orphans(db, client, key).await {
            Ok(n) if n > 0 => notes.push(format!("Cloudflare Tunnel: removed the route of {}", domain.domain)),
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, domain = %domain.domain, "Tunnel route cleanup failed (the hourly sweep retries)"),
        }
    }

    // The site's per-site rules are gone; a surviving alias loses what it carried from it.
    crate::services::web_guard::sites_changed(db, paths).await;
    Ok(notes)
}

/// Remove a deleted domain's folder when it is the panel's default
/// (`<home>/<user>/public_html/<domain>`) and holds only the placeholder
/// page, working as the hosting user; otherwise a note where the files are.
async fn remove_placeholder_root(db: &PgPool, domain: &Domain, docroot: &str, paths: &PathsConfig) -> Option<String> {
    let user: String = sqlx::query_scalar("SELECT system_username FROM accounts WHERE id = $1")
        .bind(domain.account_id)
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
        .flatten()?;
    let default_root = format!("{}/{user}/public_html/{}", paths.home_base, domain.domain);
    if docroot.trim_end_matches('/') != default_root {
        return Some(format!("The site's files were kept in {docroot}."));
    }
    // Another domain (an alias, a parked name) still serving this folder keeps it.
    let shared: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM domains WHERE document_root = $1 AND id <> $2)")
        .bind(docroot)
        .bind(domain.id)
        .fetch_one(db)
        .await
        .unwrap_or(true);
    if shared {
        return None;
    }
    let listing = crate::sudo::Sudo::new()
        .args(["-n", "-u", &user, "--", "find", &default_root, "-mindepth", "1", "-maxdepth", "1", "-printf", "%f\\n"])
        .output()
        .await
        .ok()?;
    if !listing.status.success() {
        return None;
    }
    let entries: Vec<String> = String::from_utf8_lossy(&listing.stdout).lines().map(str::to_owned).collect();
    let only_placeholder = match entries.as_slice() {
        [] => true,
        [one] if one == "index.html" => {
            let index = format!("{default_root}/index.html");
            let content = crate::sudo::Sudo::new()
                .args(["-n", "-u", &user, "--", "timeout", "10", "head", "-c", "1048576", "--", &index])
                .output()
                .await
                .ok()?;
            content.status.success() && content.stdout == default_index_html(&domain.domain).as_bytes()
        }
        _ => false,
    };
    if !only_placeholder {
        return Some(format!("The site's files were kept in {docroot}."));
    }
    match crate::services::system_user::run_as_user(&user, &["rm", "-rf", "--", &default_root]).await {
        Ok(()) => None,
        Err(e) => {
            tracing::warn!(error = %e, folder = %default_root, "could not remove the deleted site's empty folder");
            Some(format!("The site's folder {docroot} could not be removed."))
        }
    }
}

/// The placeholder page [`write_default_index`] puts in a new domain's root.
fn default_index_html(domain: &str) -> String {
    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{domain}</title>
<style>
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    background: #0f172a;
    color: #e2e8f0;
  }}
  .card {{
    text-align: center;
    max-width: 480px;
    padding: 3rem 2rem;
  }}
  .icon {{
    width: 80px;
    height: 80px;
    margin: 0 auto 1.5rem;
    background: linear-gradient(135deg, #6366f1, #8b5cf6);
    border-radius: 1rem;
    display: flex;
    align-items: center;
    justify-content: center;
  }}
  .icon svg {{ width: 40px; height: 40px; color: white; }}
  h1 {{
    font-size: 1.5rem;
    font-weight: 700;
    margin-bottom: 0.75rem;
    color: #f8fafc;
  }}
  p {{
    color: #94a3b8;
    line-height: 1.6;
    margin-bottom: 0.5rem;
  }}
  .domain {{
    display: inline-block;
    margin-top: 1.5rem;
    padding: 0.5rem 1.25rem;
    background: rgba(99, 102, 241, 0.15);
    border: 1px solid rgba(99, 102, 241, 0.3);
    border-radius: 2rem;
    font-size: 0.875rem;
    color: #a5b4fc;
    font-family: monospace;
  }}
</style>
</head>
<body>
<div class="card">
  <div class="icon">
    <svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
      <path stroke-linecap="round" stroke-linejoin="round" d="M5 13l4 4L19 7"/>
    </svg>
  </div>
  <h1>You're all set!</h1>
  <p>Your domain is configured and ready. Upload your website files to start building something great.</p>
  <span class="domain">{domain}</span>
</div>
</body>
</html>"##
    )
}

/// Make a document root ready for an installer that needs an empty folder
/// (`composer create-project` for Laravel and Drupal). Every new domain gets
/// the placeholder `index.html`, so those one-click installs failed on any
/// freshly created domain ("Project directory … is not empty", shown as
/// "system command failed"). The panel's own untouched placeholder is
/// removed; any other file makes this a clear error naming the files.
pub async fn clear_placeholder_for_install(
    sys_username: &str,
    document_root: &str,
    domain: &str,
    app: &str,
) -> Result<(), AppError> {
    let run = |args: Vec<String>| {
        let user = sys_username.to_owned();
        async move {
            crate::sudo::Sudo::new()
                .args(["--non-interactive", "-u", &user, "--"])
                .args(&args)
                .output()
                .await
        }
    };
    let listing = match run(vec!["ls".into(), "-A".into(), "--".into(), document_root.into()]).await {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
        // Not there yet: the installer creates it.
        _ => return Ok(()),
    };
    let entries: Vec<&str> = listing.lines().filter(|l| !l.is_empty()).collect();
    if entries.is_empty() {
        return Ok(());
    }
    let index_path = format!("{document_root}/index.html");
    if entries == ["index.html"] {
        let current = run(vec!["timeout".into(), "10".into(), "head".into(), "-c".into(), "1048576".into(), "--".into(), index_path.clone()])
            .await
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
        if current.as_deref() == Some(default_index_html(domain).as_str()) {
            crate::services::system_user::run_as_user(sys_username, &["rm", "-f", "--", &index_path]).await?;
            tracing::info!(domain, app, "removed the placeholder index.html before installing");
            return Ok(());
        }
    }
    let mut shown: Vec<&str> = entries.iter().take(8).copied().collect();
    if entries.len() > shown.len() {
        shown.push("…");
    }
    Err(AppError::Validation(format!(
        "{app} is installed into an empty folder, but {document_root} contains: {}. \
         Move or delete these files first (File Manager), then install again.",
        shown.join(", ")
    )))
}

/// Remove the Nginx logs of a deleted domain through the root account helper
/// (`account-user.sh domain-logs`, exact file shapes only). Best effort.
async fn remove_domain_logs(domain: &str) {
    if validate_domain_name(domain).is_err() {
        return;
    }
    let out = crate::sudo::Sudo::new()
        .args(["-n", "/usr/local/lib/amira-solo/account-user.sh", "domain-logs", domain])
        .output()
        .await;
    match out {
        Ok(o) if o.status.success() => {}
        Ok(o) => tracing::warn!(domain, stderr = %String::from_utf8_lossy(&o.stderr).trim(), "Nginx logs of a deleted domain not removed"),
        Err(e) => tracing::warn!(domain, error = %e, "Nginx logs of a deleted domain not removed"),
    }
}

/// Write a default placeholder `index.html` into the document root so newly
/// created domains show a friendly page instead of Nginx 403.
async fn write_default_index(document_root: &str, domain: &str, sys_username: &str) {
    let index_path = format!("{document_root}/index.html");

    // Don't overwrite if a file already exists. Probed AS the hosting user:
    // `amira` cannot traverse a 0750 tenant home, so an in-process
    // `tokio::fs::metadata` here answered EACCES ("does not exist") and the
    // `tee` below would then truncate a real index.html.
    if crate::services::system_user::run_as_user(sys_username, &["test", "-e", &index_path])
        .await
        .is_ok()
    {
        return;
    }

    let html = default_index_html(domain);

    // Write as the hosting user: the kernel applies the tenant's own
    // permissions to every component of the path.
    let mut child = match crate::sudo::Sudo::new()
        .arg("-u")
        .arg(sys_username)
        .arg("--")
        .arg("tee")
        .arg("--")
        .arg(&index_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, domain, "failed to write default index.html");
            return;
        }
    };

    if let Some(mut stdin) = child.stdin.take() {
        use tokio::io::AsyncWriteExt;
        let _ = stdin.write_all(html.as_bytes()).await;
        drop(stdin);
    }
    match child.wait().await {
        Ok(status) if status.success() => {}
        Ok(status) => {
            tracing::warn!(%status, domain, "failed to write default index.html");
        }
        Err(e) => {
            tracing::warn!(error = %e, domain, "failed to write default index.html");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The redirect policy is its
    /// own column, written before MiraServe's record and put back with it;
    /// `ssl_enabled` (what the renewer selects) is never touched by it.
    #[test]
    fn force_https_is_its_own_setting_and_off_only_where_plain_http_exists() {
        assert!(check_force_https(None, false, false).is_ok());
        assert!(check_force_https(Some(true), false, false).is_ok(), "on: always");
        assert!(check_force_https(Some(false), false, false).is_err(), "Nginx always redirects a site with a certificate");
        assert!(check_force_https(Some(false), true, false).is_err(), "MiraServe before 0.1.3");
        assert!(check_force_https(Some(false), true, true).is_ok(), "MiraServe 0.1.3");
        // The answer's flag follows the same rule; Nginx never asks the probe.
        assert!(!plain_http_supported(false, || panic!("no probe on Nginx")));
        assert!(!plain_http_supported(true, || false));
        assert!(plain_http_supported(true, || true));
        // A list asks once, never per row.
        for src in [include_str!("../routes/domains.rs"), include_str!("../mcp/tools/info.rs")] {
            assert!(!src.contains(".map(|d| domains::with_offline(") && !src.contains("for d in domains {\n        let mut d = crate::services::domains::with_offline(paths"), "a list must use with_offline_and");
        }
        let src = include_str!("domains.rs");
        let body = &src[src.find("pub async fn update_domain").unwrap()..];
        let body = &body[..body.find("\n}\n").unwrap()];
        // The row first (one UPDATE with force_https), then the record.
        let update = body.find("force_https = $5").unwrap();
        let record = body.find("set_force_https(&domain.domain, force_https)").unwrap();
        assert!(update < record, "the database row is written before MiraServe's record");
        // A failed apply puts both back, from the value read before.
        assert!(body.contains("force_https = $5, updated_at = NOW() WHERE id = $1") && body.contains(".bind(previous_force)"));
        assert!(body.contains("set_force_https(&domain.domain, previous_force)"));
        // On Nginx too — the undo of the row is not only MiraServe's.
        let undo = body.find("let undo = sqlx::query(\"UPDATE domains SET php_version = $2, document_root = $3").unwrap();
        let before_undo = &body[body.find("if let Err(e) = applied {").unwrap()..undo];
        assert!(!before_undo.contains("if crate::services::webserver::is_miraserve() {"), "the row goes back on both web servers");
        // ssl_enabled still means "has a certificate": no path from
        // force_https to ssl_enabled.
        assert!(!body.contains("set_force_https(&existing.domain, ssl_enabled)"));
        let migration = include_str!("../../migrations/20261125000000_domain_force_https.sql");
        assert!(migration.contains("ADD COLUMN IF NOT EXISTS force_https BOOLEAN NOT NULL DEFAULT true"));
    }

    #[test]
    fn document_root_uses_component_aware_public_html_boundary() {
        let allowed = Path::new("/home/usr_test/public_html");

        assert!(validate_document_root_lexically(allowed, allowed).is_ok());
        assert!(validate_document_root_lexically(
            Path::new("/home/usr_test/public_html/example.com"),
            allowed
        )
        .is_ok());
        assert!(validate_document_root_lexically(
            Path::new("/home/usr_test/public_html2/example.com"),
            allowed
        )
        .is_err());
        assert!(validate_document_root_lexically(
            Path::new("/home/usr_test/public_html/../.ssh"),
            allowed
        )
        .is_err());
        assert!(validate_document_root_lexically(Path::new("relative/site"), allowed).is_err());
        assert!(validate_document_root_lexically(
            Path::new("/home/usr_test/public_html/site\nname"),
            allowed
        )
        .is_err());
    }

    #[test]
    fn document_root_cannot_inject_nginx_directives() {
        let allowed = Path::new("/home/usr_test/public_html");
        for bad in [
            "/home/usr_test/public_html/x; location / { alias /; }",
            "/home/usr_test/public_html/x;",
            "/home/usr_test/public_html/x{",
            "/home/usr_test/public_html/x}",
            "/home/usr_test/public_html/x#c",
            "/home/usr_test/public_html/x\"",
            "/home/usr_test/public_html/x'",
            "/home/usr_test/public_html/$x",
            "/home/usr_test/public_html/x\\y",
            "/home/usr_test/public_html/x`id`",
            "/home/usr_test/public_html/a b",
            "/home/usr_test/public_html/a\tb",
        ] {
            assert!(
                validate_document_root_lexically(Path::new(bad), allowed).is_err(),
                "{bad:?} must be refused"
            );
        }
        assert!(validate_document_root_lexically(
            Path::new("/home/usr_test/public_html/my-site.example_2/public"),
            allowed
        )
        .is_ok());
    }

    // ── PowerDNS cleanup must be gated on the panel's DNS provider ──

    #[test]
    fn powerdns_is_skipped_for_cloudflare_installs() {
        assert!(!web_server_notice_text("[emerg] in /etc/nginx/x", false).contains("emerg"));
        assert!(web_server_notice_text("[emerg] in /etc/nginx/x", true).contains("emerg"));
        assert!(apex_zone_verdict("a.la", Ok(true), false).is_err(), "a local zone counts with any provider");
        assert!(apex_zone_verdict("a.la", Ok(true), true).is_err());
        assert!(apex_zone_verdict("a.la", Ok(false), false).is_ok());
        assert!(apex_zone_verdict("a.la", Err(AppError::Internal("down".into())), true).is_err());
        assert!(apex_zone_verdict("a.la", Err(AppError::Internal("down".into())), false).is_ok());
        assert!(!powerdns_is_authoritative(Some("cloudflare")));
        assert!(!powerdns_is_authoritative(Some("Cloudflare")));
        assert!(!powerdns_is_authoritative(Some("  CLOUDFLARE  ")));
        assert!(!powerdns_is_authoritative(Some("external")));
        assert!(!powerdns_is_authoritative(Some("none")));
    }

    #[test]
    fn powerdns_runs_for_self_managed_and_unknown_installs() {
        assert!(powerdns_is_authoritative(Some("self_managed")));
        assert!(powerdns_is_authoritative(Some("powerdns")));
        // An install that predates the setup wizard has no row at all; keep
        // the historical behaviour rather than silently skipping DNS.
        assert!(powerdns_is_authoritative(None));
        assert!(powerdns_is_authoritative(Some("")));
        assert!(powerdns_is_authoritative(Some("something-new")));
    }
}
