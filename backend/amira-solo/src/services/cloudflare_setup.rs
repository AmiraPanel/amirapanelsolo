//! Cloudflare setup, configuration, and sync orchestration.

use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::cloudflare::{
    CfCreateRecord, DdnsConfig, DomainCfConfig, DomainCfConfigResponse, GlobalCfConfig,
    GlobalCfConfigResponse, ResolvedCfCredentials, SetGlobalCfTokenRequest, SetupCloudflareRequest,
    UpdateCloudflareRequest, UpdateDdnsRequest, UpdateGlobalCfRequest,
};
use crate::services::{cloudflare, cloudflare_zones, crypto};

/// Get the Cloudflare config for a domain (if any).
pub async fn get_cloudflare_config(
    db: &PgPool,
    domain_id: Uuid,
    account_id: Uuid,
) -> Result<Option<DomainCfConfigResponse>, AppError> {
    let config = sqlx::query_as::<_, DomainCfConfig>(
        "SELECT * FROM domain_cf_configs WHERE domain_id = $1 AND account_id = $2",
    )
    .bind(domain_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?;

    Ok(config.map(DomainCfConfigResponse::from))
}

/// Get CF config if enabled (internal helper for sync hooks).
pub async fn get_cf_config_if_enabled(db: &PgPool, domain_id: Uuid) -> Option<DomainCfConfig> {
    sqlx::query_as::<_, DomainCfConfig>(
        "SELECT * FROM domain_cf_configs WHERE domain_id = $1 AND enabled = true",
    )
    .bind(domain_id)
    .fetch_optional(db)
    .await
    .ok()
    .flatten()
}

/// Set up Cloudflare for a domain.
pub async fn setup_cloudflare(
    db: &PgPool,
    domain_id: Uuid,
    account_id: Uuid,
    req: SetupCloudflareRequest,
    http_client: &reqwest::Client,
    encryption_key: &[u8; 32],
    caller_is_admin: bool,
) -> Result<DomainCfConfigResponse, AppError> {
    let token = req.cf_api_token.trim();
    if token.is_empty() {
        return Err(AppError::Validation(
            "Cloudflare API token is required".to_owned(),
        ));
    }

    // Check if already configured — allow overwriting global-source entries.
    let existing =
        sqlx::query_as::<_, DomainCfConfig>("SELECT * FROM domain_cf_configs WHERE domain_id = $1")
            .bind(domain_id)
            .fetch_optional(db)
            .await?;

    if let Some(ref ex) = existing {
        if ex.token_source == "per_domain" {
            return Err(AppError::Conflict(
                "Cloudflare is already configured for this domain with a per-domain token"
                    .to_owned(),
            ));
        }
        // Global-source entry will be overwritten below.
    }

    // Verify token.
    let valid = cloudflare::verify_token(http_client, token).await?;
    if !valid {
        return Err(AppError::Validation(
            "Cloudflare API token is invalid or inactive".to_owned(),
        ));
    }

    // Get domain name.
    let domain = crate::services::domains::get_domain(db, domain_id).await?;

    // Find matching zone.
    let zones = cloudflare::list_zones(http_client, token, &domain.domain).await?;
    let zone = zones.into_iter().next().ok_or_else(|| {
        AppError::Validation(format!(
            "No active Cloudflare zone found for '{}'. Make sure the domain is added to your Cloudflare account.",
            domain.domain
        ))
    })?;

    // Encrypt token.
    let encrypted_token = crypto::encrypt_password(token, encryption_key)?;

    // Upsert config (overwrite global-source entry if present).
    let config = if existing.is_some() {
        sqlx::query_as::<_, DomainCfConfig>(
            r#"
            UPDATE domain_cf_configs SET
                cf_api_token_encrypted = $2,
                cf_zone_id = $3,
                cf_zone_name = $4,
                token_source = 'per_domain',
                enabled = TRUE,
                updated_at = NOW()
            WHERE domain_id = $1
            RETURNING *
            "#,
        )
        .bind(domain_id)
        .bind(&encrypted_token)
        .bind(&zone.id)
        .bind(&zone.name)
        .fetch_one(db)
        .await?
    } else {
        sqlx::query_as::<_, DomainCfConfig>(
            r#"
            INSERT INTO domain_cf_configs
                (domain_id, account_id, cf_api_token_encrypted, cf_zone_id, cf_zone_name, token_source)
            VALUES ($1, $2, $3, $4, $5, 'per_domain')
            RETURNING *
            "#,
        )
        .bind(domain_id)
        .bind(account_id)
        .bind(&encrypted_token)
        .bind(&zone.id)
        .bind(&zone.name)
        .fetch_one(db)
        .await?
    };

    // Trigger initial sync (best-effort).
    if let Err(e) = sync_all_to_cloudflare(db, domain_id, http_client, encryption_key, caller_is_admin).await {
        tracing::error!(error = %e, domain_id = %domain_id, "Initial CF sync failed");
    }

    // Re-fetch config to include updated sync status.
    let fresh_config =
        sqlx::query_as::<_, DomainCfConfig>("SELECT * FROM domain_cf_configs WHERE id = $1")
            .bind(config.id)
            .fetch_one(db)
            .await?;

    Ok(DomainCfConfigResponse::from(fresh_config))
}

/// Update Cloudflare settings (enable/disable, proxy default).
pub async fn update_cloudflare(
    db: &PgPool,
    domain_id: Uuid,
    account_id: Uuid,
    req: UpdateCloudflareRequest,
) -> Result<DomainCfConfigResponse, AppError> {
    let existing = sqlx::query_as::<_, DomainCfConfig>(
        "SELECT * FROM domain_cf_configs WHERE domain_id = $1 AND account_id = $2",
    )
    .bind(domain_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    let enabled = req.enabled.unwrap_or(existing.enabled);
    let proxy_default = req.proxy_default.unwrap_or(existing.proxy_default);

    let config = sqlx::query_as::<_, DomainCfConfig>(
        r#"
        UPDATE domain_cf_configs SET
            enabled = $2,
            proxy_default = $3,
            updated_at = NOW()
        WHERE id = $1
        RETURNING *
        "#,
    )
    .bind(existing.id)
    .bind(enabled)
    .bind(proxy_default)
    .fetch_one(db)
    .await?;

    Ok(DomainCfConfigResponse::from(config))
}

/// Remove Cloudflare integration for a domain.
pub async fn remove_cloudflare(
    db: &PgPool,
    domain_id: Uuid,
    account_id: Uuid,
) -> Result<(), AppError> {
    // Delete the config.
    sqlx::query("DELETE FROM domain_cf_configs WHERE domain_id = $1 AND account_id = $2")
        .bind(domain_id)
        .bind(account_id)
        .execute(db)
        .await?;

    // Clear cf_record_id on all DNS records for this domain.
    sqlx::query(
        "UPDATE dns_records SET cf_record_id = NULL, cf_proxied = FALSE WHERE domain_id = $1",
    )
    .bind(domain_id)
    .execute(db)
    .await?;

    // The records stay at Cloudflare; they are no longer the panel's to
    // clean up when the domain is deleted.
    crate::services::cloudflare_zones::forget_domain(db, domain_id).await?;

    Ok(())
}

/// Remove Cloudflare config by domain ID only (for domain deletion).
pub async fn remove_cloudflare_for_domain(db: &PgPool, domain_id: Uuid) -> Result<(), AppError> {
    sqlx::query("DELETE FROM domain_cf_configs WHERE domain_id = $1")
        .bind(domain_id)
        .execute(db)
        .await?;

    Ok(())
}

/// Trigger a full sync of all DNS records to Cloudflare.
pub async fn trigger_sync(
    db: &PgPool,
    domain_id: Uuid,
    account_id: Uuid,
    http_client: &reqwest::Client,
    encryption_key: &[u8; 32],
    caller_is_admin: bool,
) -> Result<DomainCfConfigResponse, AppError> {
    // Verify ownership.
    let existing = sqlx::query_as::<_, DomainCfConfig>(
        "SELECT * FROM domain_cf_configs WHERE domain_id = $1 AND account_id = $2 AND enabled = true",
    )
    .bind(domain_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    // Mark as syncing.
    sqlx::query(
        "UPDATE domain_cf_configs SET sync_status = 'syncing', updated_at = NOW() WHERE id = $1",
    )
    .bind(existing.id)
    .execute(db)
    .await?;

    sync_all_to_cloudflare(db, domain_id, http_client, encryption_key, caller_is_admin).await?;

    // Fetch updated config.
    let config =
        sqlx::query_as::<_, DomainCfConfig>("SELECT * FROM domain_cf_configs WHERE domain_id = $1")
            .bind(domain_id)
            .fetch_one(db)
            .await?;

    Ok(DomainCfConfigResponse::from(config))
}

/// Full push sync of the domain's panel records to its Cloudflare zone,
/// with the same rules as the zones page (`cloudflare_zones::plan_sync`):
/// identical records are adopted, records the panel manages are updated,
/// names that hold something else at Cloudflare are left unchanged and
/// reported, apex NS/SOA are never pushed.
pub async fn sync_all_to_cloudflare(
    db: &PgPool,
    domain_id: Uuid,
    http_client: &reqwest::Client,
    encryption_key: &[u8; 32],
    caller_is_admin: bool,
) -> Result<(), AppError> {
    let cf_config = sqlx::query_as::<_, DomainCfConfig>(
        "SELECT * FROM domain_cf_configs WHERE domain_id = $1 AND enabled = true",
    )
    .bind(domain_id)
    .fetch_optional(db)
    .await?
    .ok_or_else(|| AppError::NotFound)?;

    let Some(creds) = resolve_cf_credentials_as(db, domain_id, encryption_key, caller_is_admin).await else {
        let msg = "The Cloudflare token this domain is linked with is not available";
        sqlx::query(
            "UPDATE domain_cf_configs SET last_sync_at = NOW(), sync_status = 'error', last_sync_error = $2, updated_at = NOW() WHERE id = $1",
        )
        .bind(cf_config.id)
        .bind(msg)
        .execute(db)
        .await?;
        return Err(AppError::Validation(msg.to_owned()));
    };
    let domain = crate::services::domains::get_domain(db, domain_id).await?;
    let outcome = crate::services::cloudflare_zones::sync_domain(
        db,
        http_client,
        &creds.token,
        &creds.zone_id,
        &creds.zone_name,
        &domain,
        &[],
        caller_is_admin,
    )
    .await?;
    if outcome.failed.is_empty() && outcome.conflicts.is_empty() {
        tracing::info!(domain = %domain.domain, notes = ?outcome.notes(), "CF sync completed successfully");
    } else {
        tracing::warn!(domain = %domain.domain, notes = ?outcome.notes(), "CF sync completed with records not synced");
    }
    Ok(())
}

// ── Global Cloudflare token management ────────────────────────────────────

/// Get the global Cloudflare configuration (if any).
pub async fn get_global_cf_config(db: &PgPool) -> Result<Option<GlobalCfConfigResponse>, AppError> {
    let config = sqlx::query_as::<_, GlobalCfConfig>("SELECT * FROM global_cf_config LIMIT 1")
        .fetch_optional(db)
        .await?;

    Ok(config.map(GlobalCfConfigResponse::from))
}

/// Set (or replace) the global Cloudflare API token.
pub async fn set_global_cf_token(
    db: &PgPool,
    req: SetGlobalCfTokenRequest,
    http_client: &reqwest::Client,
    encryption_key: &[u8; 32],
) -> Result<GlobalCfConfigResponse, AppError> {
    let token = req.cf_api_token.trim();
    if token.is_empty() {
        return Err(AppError::Validation(
            "Cloudflare API token is required".to_owned(),
        ));
    }

    // Verify token.
    let valid = cloudflare::verify_token(http_client, token).await?;
    if !valid {
        return Err(AppError::Validation(
            "Cloudflare API token is invalid or inactive".to_owned(),
        ));
    }

    // Fetch CF account ID.
    let cf_account_id = cloudflare::get_account_id(http_client, token).await?;

    // Encrypt token.
    let encrypted_token = crypto::encrypt_password(token, encryption_key)?;

    // New setups proxy website records by default (Cloudflare's firewall
    // only protects proxied traffic); the owner can switch it off.
    let proxy_default = req.proxy_default.unwrap_or(true);
    let auto_setup = req.auto_setup_on_create.unwrap_or(true);

    // Upsert: delete any existing global config, then insert new — in a transaction.
    let mut tx = db.begin().await?;

    sqlx::query("DELETE FROM global_cf_config")
        .execute(&mut *tx)
        .await?;

    let config = sqlx::query_as::<_, GlobalCfConfig>(
        r#"
        INSERT INTO global_cf_config
            (cf_api_token_encrypted, cf_account_id, enabled, proxy_default,
             auto_setup_on_create, last_verified_at, verification_status)
        VALUES ($1, $2, TRUE, $3, $4, NOW(), 'valid')
        RETURNING *
        "#,
    )
    .bind(&encrypted_token)
    .bind(&cf_account_id)
    .bind(proxy_default)
    .bind(auto_setup)
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(GlobalCfConfigResponse::from(config))
}

/// Update global Cloudflare settings (no token change).
pub async fn update_global_cf_config(
    db: &PgPool,
    req: UpdateGlobalCfRequest,
) -> Result<GlobalCfConfigResponse, AppError> {
    let existing = sqlx::query_as::<_, GlobalCfConfig>("SELECT * FROM global_cf_config LIMIT 1")
        .fetch_optional(db)
        .await?
        .ok_or(AppError::NotFound)?;

    let enabled = req.enabled.unwrap_or(existing.enabled);
    let proxy_default = req.proxy_default.unwrap_or(existing.proxy_default);
    let auto_setup = req
        .auto_setup_on_create
        .unwrap_or(existing.auto_setup_on_create);

    let config = sqlx::query_as::<_, GlobalCfConfig>(
        r#"
        UPDATE global_cf_config SET
            enabled = $2,
            proxy_default = $3,
            auto_setup_on_create = $4,
            updated_at = NOW()
        WHERE id = $1
        RETURNING *
        "#,
    )
    .bind(existing.id)
    .bind(enabled)
    .bind(proxy_default)
    .bind(auto_setup)
    .fetch_one(db)
    .await?;

    Ok(GlobalCfConfigResponse::from(config))
}

/// Remove the global Cloudflare token. Disables all domain configs using it.
pub async fn remove_global_cf_token(db: &PgPool) -> Result<(), AppError> {
    let mut tx = db.begin().await?;

    // Disable all domain configs that were using the global token.
    sqlx::query(
        "UPDATE domain_cf_configs SET enabled = FALSE, updated_at = NOW() WHERE token_source = 'global'",
    )
    .execute(&mut *tx)
    .await?;

    sqlx::query("DELETE FROM global_cf_config")
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;

    Ok(())
}

/// Re-verify the global Cloudflare token.
pub async fn verify_global_cf_token(
    db: &PgPool,
    http_client: &reqwest::Client,
    encryption_key: &[u8; 32],
) -> Result<GlobalCfConfigResponse, AppError> {
    let existing = sqlx::query_as::<_, GlobalCfConfig>("SELECT * FROM global_cf_config LIMIT 1")
        .fetch_optional(db)
        .await?
        .ok_or(AppError::NotFound)?;

    let token = crypto::decrypt_password(&existing.cf_api_token_encrypted, encryption_key)?;
    let valid = cloudflare::verify_token(http_client, &token).await?;

    let status = if valid { "valid" } else { "invalid" };

    let config = sqlx::query_as::<_, GlobalCfConfig>(
        r#"
        UPDATE global_cf_config SET
            verification_status = $2,
            last_verified_at = NOW(),
            updated_at = NOW()
        WHERE id = $1
        RETURNING *
        "#,
    )
    .bind(existing.id)
    .bind(status)
    .fetch_one(db)
    .await?;

    Ok(GlobalCfConfigResponse::from(config))
}

// ── Zone resolution ──────────────────────────────────────────────────────

/// Walk up domain labels to find a matching Cloudflare zone.
/// e.g. "blog.example.com" tries "blog.example.com", then "example.com".
pub async fn find_cf_zone_for_domain(
    http_client: &reqwest::Client,
    token: &str,
    domain_name: &str,
) -> Result<Option<(String, String)>, AppError> {
    let labels: Vec<&str> = domain_name.split('.').collect();

    // Walk up from full domain to the registrable domain (minimum 2 labels).
    for start in 0..labels.len().saturating_sub(1) {
        let candidate: String = labels[start..].join(".");
        if candidate.contains('.') {
            let zones = cloudflare::list_zones(http_client, token, &candidate).await?;
            if let Some(zone) = zones.into_iter().next() {
                return Ok(Some((zone.id, zone.name)));
            }
        }
    }

    Ok(None)
}

// ── Token resolution (priority chain) ────────────────────────────────────

/// Resolve Cloudflare credentials for a domain using the priority chain:
/// per-domain token > global token > none. For the panel's own work
/// (background syncs, the tunnel, scheduled jobs); a request made on
/// someone's behalf uses [`resolve_cf_credentials_as`].
pub async fn resolve_cf_credentials(
    db: &PgPool,
    domain_id: Uuid,
    encryption_key: &[u8; 32],
) -> Option<ResolvedCfCredentials> {
    resolve_cf_credentials_as(db, domain_id, encryption_key, true).await
}

/// [`resolve_cf_credentials`] for a caller: `caller_is_admin` is the
/// caller's effective privilege, so an administrator's API key without the
/// `admin` scope acts as an ordinary account and never gets the server's
/// token for the administrator's own domains.
pub async fn resolve_cf_credentials_as(
    db: &PgPool,
    domain_id: Uuid,
    encryption_key: &[u8; 32],
    caller_is_admin: bool,
) -> Option<ResolvedCfCredentials> {
    let cf_config = sqlx::query_as::<_, DomainCfConfig>(
        "SELECT * FROM domain_cf_configs WHERE domain_id = $1 AND enabled = true",
    )
    .bind(domain_id)
    .fetch_optional(db)
    .await
    .ok()
    .flatten()?;

    let token = if cf_config.token_source == "per_domain" {
        crypto::decrypt_password(&cf_config.cf_api_token_encrypted, encryption_key).ok()?
    } else {
        // The server's token works for the admin's own domains and for a
        // hosting account's domain the admin linked to a zone; never for a
        // link made automatically for a hosting account.
        if !global_token_allowed(db, domain_id, caller_is_admin).await {
            tracing::warn!(%domain_id, "Cloudflare: the server token is not granted to this domain's account");
            return None;
        }
        // Look up global token.
        let global = sqlx::query_as::<_, GlobalCfConfig>(
            "SELECT * FROM global_cf_config WHERE enabled = true LIMIT 1",
        )
        .fetch_optional(db)
        .await
        .ok()
        .flatten()?;
        crypto::decrypt_password(&global.cf_api_token_encrypted, encryption_key).ok()?
    };

    Some(ResolvedCfCredentials {
        token,
        zone_id: cf_config.cf_zone_id,
        zone_name: cf_config.cf_zone_name,
        proxy_default: cf_config.proxy_default,
    })
}

/// Whether the server's (global) Cloudflare token may be used for this
/// domain by this caller: the admin's own domain for a caller acting as
/// admin, or a hosting account's domain the admin linked to a zone.
pub(crate) async fn global_token_allowed(db: &PgPool, domain_id: Uuid, caller_is_admin: bool) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT (a.role = 'admin' AND $2) OR (a.role <> 'admin' AND c.granted_by_admin) \
         FROM domain_cf_configs c JOIN domains d ON d.id = c.domain_id \
         JOIN accounts a ON a.id = d.account_id WHERE c.domain_id = $1",
    )
    .bind(domain_id)
    .bind(caller_is_admin)
    .fetch_optional(db)
    .await
    .ok()
    .flatten()
    .unwrap_or(false)
}

// ── Auto-setup on domain creation ────────────────────────────────────────

/// Mirror a Cloudflare-created host record into `dns_records`.
///
/// The panel's DNS page renders `dns_records`, not the zone, and later syncs
/// follow `cf_record_id` (domain-delete cleanup follows the ownership ledger,
/// `cloudflare_zones`).
///
/// An untracked apex row of the same type may already be there — a zone seeded
/// by [`crate::services::dns::create_zone_for_domain`] on a box that also runs
/// PowerDNS — so adopt that row rather than inserting a duplicate.
async fn persist_cf_host_record(
    db: &PgPool,
    domain_id: Uuid,
    record_type: &str,
    content: &str,
    ttl: i32,
    cf_record_id: &str,
    proxied: bool,
) -> Result<(), sqlx::Error> {
    let adopted: Option<Uuid> = sqlx::query_scalar(
        r#"
        UPDATE dns_records SET
            content = $1, ttl = $2, cf_record_id = $3, cf_proxied = $4, updated_at = NOW()
        WHERE id = (
            SELECT id FROM dns_records
            WHERE domain_id = $5 AND record_type = $6 AND name = '@' AND cf_record_id IS NULL
            ORDER BY created_at
            LIMIT 1
        )
        RETURNING id
        "#,
    )
    .bind(content)
    .bind(ttl)
    .bind(cf_record_id)
    .bind(proxied)
    .bind(domain_id)
    .bind(record_type)
    .fetch_optional(db)
    .await?;

    if adopted.is_some() {
        return Ok(());
    }

    sqlx::query(
        r#"
        INSERT INTO dns_records
            (domain_id, name, record_type, content, ttl, cf_record_id, cf_proxied)
        VALUES ($1, '@', $2, $3, $4, $5, $6)
        "#,
    )
    .bind(domain_id)
    .bind(record_type)
    .bind(content)
    .bind(ttl)
    .bind(cf_record_id)
    .bind(proxied)
    .execute(db)
    .await?;

    Ok(())
}

/// Automatically set up Cloudflare for a newly created domain using the global token.
pub async fn auto_setup_cf_for_new_domain(
    db: &PgPool,
    domain_id: Uuid,
    account_id: Uuid,
    domain_name: &str,
    http_client: &reqwest::Client,
    encryption_key: &[u8; 32],
    server_ip: &str,
    server_ipv6: Option<&str>,
) -> Result<(), AppError> {
    // Check global CF config exists, is enabled, and auto_setup_on_create = true.
    let global = match sqlx::query_as::<_, GlobalCfConfig>(
        "SELECT * FROM global_cf_config WHERE enabled = true AND auto_setup_on_create = true LIMIT 1",
    )
    .fetch_optional(db)
    .await?
    {
        Some(g) => g,
        None => return Ok(()), // No global config or auto-setup disabled.
    };

    // Check domain doesn't already have CF config.
    let existing = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM domain_cf_configs WHERE domain_id = $1)",
    )
    .bind(domain_id)
    .fetch_one(db)
    .await?;

    if existing {
        return Ok(());
    }

    let token = crypto::decrypt_password(&global.cf_api_token_encrypted, encryption_key)?;

    // Find or create zone.
    let (zone_id, zone_name) = match find_cf_zone_for_domain(http_client, &token, domain_name)
        .await?
    {
        Some(z) => z,
        None => {
            // No zone of the admin's Cloudflare account holds the domain. A
            // zone is never created automatically: a typo in a new domain
            // created a real zone whenever the token could create zones.
            // The admin adds the zone in Cloudflare and links the domain
            // under Cloudflare -> Zones.
            tracing::info!(
                domain = %domain_name,
                "Cloudflare: no zone holds the domain; not linked (add the zone in Cloudflare, then link it under Cloudflare -> Zones)"
            );
            return Ok(());
        }
    };

    // Insert domain_cf_configs row with token_source = 'global'.
    sqlx::query(
        r#"
        INSERT INTO domain_cf_configs
            (domain_id, account_id, cf_api_token_encrypted, cf_zone_id, cf_zone_name,
             token_source, proxy_default)
        VALUES ($1, $2, '', $3, $4, 'global', $5)
        "#,
    )
    .bind(domain_id)
    .bind(account_id)
    .bind(&zone_id)
    .bind(&zone_name)
    .bind(global.proxy_default)
    .execute(db)
    .await?;

    // Write the host records at Cloudflare without ever changing what is
    // there (same rules as the zones page): an identical record is adopted, a
    // name that already holds another A/AAAA or a CNAME is left unchanged,
    // otherwise the record is created. Each one is mirrored into
    // `dns_records` (the DNS page renders that) and noted in the ownership
    // ledger, which is what domain deletion may clean up later.
    let existing = match cloudflare::list_dns_records_by_name(http_client, &token, &zone_id, domain_name).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, domain = %domain_name, "CF auto-setup: cannot list existing records; nothing written");
            return Ok(());
        }
    };
    let host_records = [("A", Some(server_ip)), ("AAAA", server_ipv6)];
    let mut left_unchanged: Vec<String> = Vec::new();
    for (record_type, content) in host_records {
        let Some(content) = content.map(str::trim).filter(|c| !c.is_empty()) else {
            continue;
        };

        let twin = existing.iter().find(|r| {
            r.record_type == record_type
                && crate::services::cloudflare_zones::norm_content(record_type, &r.content)
                    == crate::services::cloudflare_zones::norm_content(record_type, content)
        });
        if let Some(twin) = twin {
            if let Err(e) = persist_cf_host_record(
                db,
                domain_id,
                record_type,
                content,
                i32::try_from(twin.ttl).unwrap_or(3600),
                &twin.id,
                twin.proxied,
            )
            .await
            {
                tracing::error!(error = %e, domain = %domain_name, record_type, "failed to mirror adopted CF record into dns_records");
            }
            crate::services::cloudflare_zones::record_written(
                db,
                domain_id,
                domain_name,
                &zone_id,
                twin,
                crate::services::cloudflare_zones::Origin::Adopted,
            )
            .await;
            tracing::info!(domain = %domain_name, record_type, "CF auto-setup: record already there, adopted");
            continue;
        }
        // An AAAA next to someone else's A splits the name (IPv6 visitors
        // here, IPv4 still at the old host): treat a foreign A as a clash
        // for the AAAA too.
        if let Some(clash) = existing.iter().find(|r| {
            r.record_type == record_type
                || r.record_type == "CNAME"
                || (record_type == "AAAA"
                    && r.record_type == "A"
                    && crate::services::cloudflare_zones::norm_content("A", &r.content)
                        != crate::services::cloudflare_zones::norm_content("A", server_ip))
        }) {
            tracing::warn!(
                domain = %domain_name,
                record_type,
                existing = %format!("{} {}", clash.record_type, clash.content),
                "CF auto-setup: the name already points elsewhere; left unchanged"
            );
            // Keep the panel's record (without a Cloudflare id), so the link
            // preview / cloudflare_link shows the conflict and can replace it
            // once the user agrees (e.g. a registrar's parking page).
            let _ = sqlx::query(
                "INSERT INTO dns_records (domain_id, name, record_type, content, ttl, cf_proxied) \
                 SELECT $1, '@', $2, $3, 3600, $4 WHERE NOT EXISTS \
                 (SELECT 1 FROM dns_records WHERE domain_id = $1 AND name = '@' AND record_type = $2)",
            )
            .bind(domain_id)
            .bind(record_type)
            .bind(content)
            .bind(global.proxy_default)
            .execute(db)
            .await;
            left_unchanged.push(format!(
                "{domain_name} {record_type} {content} (Cloudflare has {} {}{})",
                clash.record_type,
                clash.content,
                crate::services::cloudflare_zones::parking_hint(clash).map(|h| format!(", {h}")).unwrap_or_default()
            ));
            continue;
        }

        let cf_record = CfCreateRecord {
            record_type: record_type.to_owned(),
            name: domain_name.to_owned(),
            content: content.to_owned(),
            ttl: 1, // Auto TTL
            proxied: global.proxy_default,
            priority: None,
        };

        match cloudflare::create_or_adopt_dns_record(http_client, &token, &zone_id, &cf_record).await {
            Ok((cf_rec, adopted)) => {
                crate::services::cloudflare_zones::record_written(
                    db,
                    domain_id,
                    domain_name,
                    &zone_id,
                    &cf_rec,
                    if adopted {
                        crate::services::cloudflare_zones::Origin::Adopted
                    } else {
                        crate::services::cloudflare_zones::Origin::Created
                    },
                )
                .await;
                if let Err(e) = persist_cf_host_record(
                    db,
                    domain_id,
                    record_type,
                    content,
                    i32::try_from(cf_rec.ttl).unwrap_or(3600),
                    &cf_rec.id,
                    // What Cloudflare has (an adopted twin keeps its own).
                    cf_rec.proxied,
                )
                .await
                {
                    // Non-fatal: the ownership ledger still knows the record.
                    tracing::error!(
                        error = %e,
                        domain = %domain_name,
                        record_type,
                        cf_record_id = %cf_rec.id,
                        "failed to mirror CF auto-setup record into dns_records"
                    );
                } else {
                    tracing::info!(
                        domain = %domain_name,
                        record_type,
                        content,
                        cf_record_id = %cf_rec.id,
                        "created and tracked CF auto-setup record"
                    );
                }
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    domain = %domain_name,
                    record_type,
                    "Failed to create CF record (non-fatal)"
                );
            }
        }
    }

    if !left_unchanged.is_empty() {
        let _ = sqlx::query(
            "UPDATE domain_cf_configs SET last_sync_at = NOW(), sync_status = 'error', last_sync_error = $2, updated_at = NOW() \
             WHERE domain_id = $1",
        )
        .bind(domain_id)
        .bind(left_unchanged.iter().map(|c| format!("left unchanged: {c}")).collect::<Vec<_>>().join("; "))
        .execute(db)
        .await;
    }
    tracing::info!(domain = %domain_name, zone_id = %zone_id, "CF auto-setup completed");
    Ok(())
}

// ── DDNS config ──────────────────────────────────────────────────────────

/// Get DDNS configuration (creates default if none exists).
pub async fn get_ddns_config(db: &PgPool) -> Result<DdnsConfig, AppError> {
    let config = sqlx::query_as::<_, DdnsConfig>("SELECT * FROM ddns_config LIMIT 1")
        .fetch_optional(db)
        .await?;

    match config {
        Some(c) => Ok(c),
        None => {
            // Create default config.
            let c = sqlx::query_as::<_, DdnsConfig>(
                "INSERT INTO ddns_config DEFAULT VALUES RETURNING *",
            )
            .fetch_one(db)
            .await?;
            Ok(c)
        }
    }
}

/// Update DDNS configuration.
pub async fn update_ddns_config(
    db: &PgPool,
    req: UpdateDdnsRequest,
) -> Result<DdnsConfig, AppError> {
    // Ensure row exists.
    let existing = get_ddns_config(db).await?;

    let enabled = req.enabled.unwrap_or(existing.enabled);
    let check_interval = req
        .check_interval
        .unwrap_or(existing.check_interval)
        .clamp(60, 3600);

    let provider = req.provider.as_deref().unwrap_or(&existing.provider);
    if !["ipify", "ifconfig", "icanhazip"].contains(&provider) {
        return Err(AppError::Validation(format!(
            "Invalid DDNS provider '{provider}'. Allowed: ipify, ifconfig, icanhazip"
        )));
    }

    let config = sqlx::query_as::<_, DdnsConfig>(
        r#"
        UPDATE ddns_config SET
            enabled = $2,
            check_interval = $3,
            provider = $4,
            updated_at = NOW()
        WHERE id = $1
        RETURNING *
        "#,
    )
    .bind(existing.id)
    .bind(enabled)
    .bind(check_interval)
    .bind(provider)
    .fetch_one(db)
    .await?;

    Ok(config)
}

// ── Infrastructure DNS sync ───────────────────────────────────────────────

/// What syncing the server's own records to Cloudflare did.
#[derive(Debug, Default, serde::Serialize)]
pub struct InfraSyncOutcome {
    /// Records created, adopted, updated or already in sync.
    pub synced: u32,
    /// Records that failed, or were left unchanged because the name holds
    /// something else at Cloudflare.
    pub errors: Vec<String>,
    /// Records deliberately not written (names that belong to whatever else
    /// uses the zone), with what the admin may add by hand.
    pub notes: Vec<String>,
}

/// Where an infrastructure record's name sits relative to the panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InfraName {
    /// The hostname itself or a name below it: the panel's own.
    Panel,
    /// The zone apex while the panel is only a subdomain of the zone.
    Apex,
    /// Another name directly in the zone (`mail.`, `webmail.`, `_dmarc.`…).
    Sibling,
}

fn infra_name(name: &str, hostname: &str, zone: &str) -> InfraName {
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    let h = hostname.trim_end_matches('.').to_ascii_lowercase();
    let z = zone.trim_end_matches('.').to_ascii_lowercase();
    if h == z || n == h || n.ends_with(&format!(".{h}")) {
        InfraName::Panel
    } else if n == z {
        InfraName::Apex
    } else {
        InfraName::Sibling
    }
}

/// Decide what syncing the infrastructure records does. Pure.
///
/// Same rules as the zones page (`cloudflare_zones::plan_sync`): identical
/// records are adopted, only records the panel already manages (by
/// Cloudflare id) are rewritten, and a name that holds another A/AAAA, a
/// CNAME, any MX or another SPF/DMARC policy is left unchanged and reported.
///
/// On top of that, when the panel's hostname is a subdomain of the zone
/// (`solo.example.com` in `example.com`), the rest of the zone belongs to
/// whatever else uses it. Live 2026-10-11 the old sync wrote apex A/AAAA, a
/// second MX and a second SPF record into a shared zone and broke its mail.
/// Now:
/// - the apex (A/AAAA/MX/SPF/DMARC/DKIM…) is never written;
/// - other names directly in the zone are only created for A/AAAA when the
///   name does not exist at all, and never for MX/TXT;
/// - glue for ns1/ns2 is never written (Cloudflare serves the zone).
fn plan_infra_sync(
    hostname: &str,
    zone: &str,
    desired: &[cloudflare_zones::DesiredRecord],
    existing: &[crate::models::cloudflare::CfDnsRecord],
    ipv6_web: bool,
) -> Vec<cloudflare_zones::PlanItem> {
    use cloudflare_zones::PlanAction;
    let ctx = cloudflare_zones::PlanContext { domain: zone, zone, ipv6_web };
    let mut items = cloudflare_zones::plan_sync(&ctx, desired, existing);
    let z = zone.trim_end_matches('.').to_ascii_lowercase();
    for item in &mut items {
        let name = item.record.name.trim_end_matches('.').to_ascii_lowercase();
        if name.starts_with("ns1.") || name.starts_with("ns2.") {
            item.action = PlanAction::Skip { reason: "nameserver glue is not needed: Cloudflare serves this zone".to_owned() };
            continue;
        }
        // Records the panel already manages by id stay managed.
        if matches!(item.action, PlanAction::InSync { .. } | PlanAction::Update { .. } | PlanAction::Skip { .. }) {
            continue;
        }
        let name_taken = existing.iter().any(|r| r.name.trim_end_matches('.').eq_ignore_ascii_case(&name));
        match infra_name(&name, hostname, &z) {
            InfraName::Panel => {}
            InfraName::Apex => {
                item.action = PlanAction::Skip {
                    reason: format!(
                        "{z} is the zone apex and belongs to whatever else uses this zone; the panel is {hostname}. Add it by hand if this server should also serve {z}"
                    ),
                };
            }
            InfraName::Sibling => {
                let web = matches!(item.record.record_type.as_str(), "A" | "AAAA");
                if !web {
                    item.action = PlanAction::Skip {
                        reason: format!("{name} is part of {z}'s own setup, not the panel's; add it by hand if this server handles {z}'s mail"),
                    };
                } else if name_taken {
                    item.action = PlanAction::Skip {
                        reason: format!("{name} already exists in the zone and is not the panel's; left unchanged"),
                    };
                }
            }
        }
    }
    items
}

/// Push the server's own records (hostname, mail, webmail…) to the
/// Cloudflare zone that holds the hostname, under the rules of
/// [`plan_infra_sync`]. Records Solo writes carry the comment
/// [`cloudflare::OWNER_COMMENT`].
pub async fn sync_infrastructure_to_cloudflare(
    db: &PgPool,
    hostname: &str,
    http_client: &reqwest::Client,
    encryption_key: &[u8; 32],
) -> Result<InfraSyncOutcome, AppError> {
    // Infrastructure records are stored under the apex domain, not the hostname.
    // e.g. hostname="panel.example.com" → apex="example.com"
    let (apex, _) = crate::services::dns::extract_apex_domain(hostname);

    let global = sqlx::query_as::<_, GlobalCfConfig>(
        "SELECT * FROM global_cf_config WHERE enabled = true LIMIT 1",
    )
    .fetch_optional(db)
    .await?
    .ok_or_else(|| AppError::Validation("No global Cloudflare configuration found".to_owned()))?;
    let token = crypto::decrypt_password(&global.cf_api_token_encrypted, encryption_key)?;

    // The zone that holds the hostname (it may be the apex's zone or a
    // delegated sub-zone).
    let (zone_id, zone_name) = match find_cf_zone_for_domain(http_client, &token, hostname).await? {
        Some(z) => z,
        None => find_cf_zone_for_domain(http_client, &token, apex).await?.ok_or_else(|| {
            AppError::Validation(format!(
                "No active Cloudflare zone found for '{hostname}'. Ensure the domain is added to your Cloudflare account."
            ))
        })?,
    };
    tracing::info!(hostname, apex, zone_id = %zone_id, zone_name = %zone_name, "Found CF zone for infrastructure sync");

    let infra_records = sqlx::query_as::<_, crate::models::dns::DnsRecord>(
        "SELECT * FROM dns_records WHERE domain_id IS NULL AND server_zone = $1",
    )
    .bind(apex)
    .fetch_all(db)
    .await?;
    if infra_records.is_empty() {
        tracing::warn!(hostname, apex, "No infrastructure DNS records found to sync");
        return Ok(InfraSyncOutcome::default());
    }

    let mut desired: Vec<cloudflare_zones::DesiredRecord> = infra_records
        .iter()
        .map(|r| {
            let mut d = cloudflare_zones::DesiredRecord::from_panel(r, apex);
            // Infrastructure records are never proxied.
            d.proxied = false;
            d
        })
        .collect();
    // The hostname's own A record must be there even for older installs
    // whose infrastructure rows only have `@` and service labels.
    let host = hostname.to_ascii_lowercase();
    if !desired.iter().any(|d| d.record_type == "A" && d.name == host) {
        if let Some(ip) = desired.iter().find(|d| d.record_type == "A").map(|d| d.content.clone()) {
            desired.push(cloudflare_zones::DesiredRecord {
                panel_id: None,
                record_type: "A".to_owned(),
                name: host.clone(),
                content: ip,
                ttl: 3600,
                proxied: false,
                priority: None,
                cf_record_id: None,
            });
        }
    }

    let existing = cloudflare::list_all_dns_records(http_client, &token, &zone_id).await?;
    let ipv6_web = cloudflare_zones::web_server_listens_ipv6().await;
    let items = plan_infra_sync(&host, &zone_name, &desired, &existing, ipv6_web);
    let applied =
        cloudflare_zones::execute_plan(db, http_client, &token, &zone_id, None, &zone_name, &items, &existing).await;

    let outcome = InfraSyncOutcome {
        synced: u32::try_from(applied.created.len() + applied.adopted.len() + applied.updated.len() + applied.in_sync)
            .unwrap_or(u32::MAX),
        errors: applied
            .failed
            .iter()
            .map(|f| format!("failed: {f}"))
            .chain(applied.conflicts.iter().map(|c| format!("left unchanged: {c}")))
            .collect(),
        notes: applied.skipped.clone(),
    };
    if outcome.errors.is_empty() {
        tracing::info!(hostname, synced = outcome.synced, skipped = outcome.notes.len(), "Infrastructure CF sync completed");
    } else {
        tracing::warn!(hostname, synced = outcome.synced, errors = ?outcome.errors, "Infrastructure CF sync completed with problems");
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::cloudflare::CfDnsRecord;
    use cloudflare_zones::{DesiredRecord, PlanAction};

    fn want(t: &str, name: &str, content: &str, prio: Option<u16>) -> DesiredRecord {
        DesiredRecord {
            panel_id: None,
            record_type: t.into(),
            name: name.into(),
            content: content.into(),
            ttl: 3600,
            proxied: false,
            priority: prio,
            cf_record_id: None,
        }
    }

    fn cf(id: &str, t: &str, name: &str, content: &str, prio: Option<u16>) -> CfDnsRecord {
        CfDnsRecord {
            id: id.into(),
            record_type: t.into(),
            name: name.into(),
            content: content.into(),
            ttl: 300,
            proxied: false,
            priority: prio,
        }
    }

    fn action_for<'a>(items: &'a [cloudflare_zones::PlanItem], t: &str, name: &str) -> &'a PlanAction {
        &items.iter().find(|i| i.record.record_type == t && i.record.name == name).unwrap().action
    }

    /// What the Solo infrastructure zone holds for solo.example.net.
    fn infra() -> Vec<DesiredRecord> {
        vec![
            want("A", "example.net", "198.51.100.25", None),
            want("AAAA", "example.net", "2001:db8:2:eb3f::1", None),
            want("A", "solo.example.net", "198.51.100.25", None),
            want("AAAA", "solo.example.net", "2001:db8:2:eb3f::1", None),
            want("A", "mail.example.net", "198.51.100.25", None),
            want("A", "webmail.example.net", "198.51.100.25", None),
            want("A", "code.example.net", "198.51.100.25", None),
            want("A", "ns1.example.net", "198.51.100.25", None),
            want("MX", "example.net", "mail.example.net", Some(10)),
            want("TXT", "example.net", "v=spf1 a mx ip4:198.51.100.25 -all", None),
            want("TXT", "_dmarc.example.net", "v=DMARC1; p=quarantine", None),
        ]
    }

    /// The live 2026-10-11 case: the zone is shared with an existing mail
    /// setup and the user had already created the hostname's A record.
    #[test]
    fn shared_zone_keeps_its_apex_mail_and_names() {
        let existing = vec![
            cf("1", "A", "solo.example.net", "198.51.100.25", None),
            cf("2", "A", "mail.example.net", "198.51.100.66", None),
            cf("3", "MX", "example.net", "mail3.example.net", Some(10)),
            cf("4", "TXT", "example.net", "v=spf1 ip4:198.51.100.209 -all", None),
        ];
        let items = plan_infra_sync("solo.example.net", "example.net", &infra(), &existing, true);
        // The hostname: the pre-created record is adopted, the AAAA created.
        assert_eq!(action_for(&items, "A", "solo.example.net"), &PlanAction::Adopt { cf_record_id: "1".into() });
        assert_eq!(action_for(&items, "AAAA", "solo.example.net"), &PlanAction::Create);
        // Never at the apex: no A/AAAA, no second MX, no second SPF, no DMARC.
        for (t, n) in [("A", "example.net"), ("AAAA", "example.net"), ("MX", "example.net"), ("TXT", "example.net"), ("TXT", "_dmarc.example.net")] {
            assert!(matches!(action_for(&items, t, n), PlanAction::Skip { .. }), "{t} {n}: {:?}", action_for(&items, t, n));
        }
        // mail.example.net already holds someone else's A: left alone.
        assert!(matches!(action_for(&items, "A", "mail.example.net"), PlanAction::Skip { .. }));
        // Free sibling names may be created for the panel's web services.
        assert_eq!(action_for(&items, "A", "webmail.example.net"), &PlanAction::Create);
        // Glue is never written.
        assert!(matches!(action_for(&items, "A", "ns1.example.net"), PlanAction::Skip { .. }));
        assert!(!items.iter().any(|i| matches!(i.action, PlanAction::Update { .. })));
    }

    /// The panel owns the whole zone (hostname = zone): the zones-page rules
    /// still never add a second SPF or MX next to someone else's.
    #[test]
    fn own_zone_still_never_duplicates_mx_or_spf() {
        let existing = vec![
            cf("3", "MX", "example.net", "mail3.example.net", Some(10)),
            cf("4", "TXT", "example.net", "v=spf1 ip4:198.51.100.209 -all", None),
            cf("5", "A", "mail.example.net", "198.51.100.66", None),
        ];
        let items = plan_infra_sync("example.net", "example.net", &infra(), &existing, true);
        assert!(matches!(action_for(&items, "MX", "example.net"), PlanAction::Conflict { .. }));
        assert!(matches!(action_for(&items, "TXT", "example.net"), PlanAction::Conflict { .. }));
        assert!(matches!(action_for(&items, "A", "mail.example.net"), PlanAction::Conflict { .. }));
        assert_eq!(action_for(&items, "A", "example.net"), &PlanAction::Create);
        assert_eq!(action_for(&items, "TXT", "_dmarc.example.net"), &PlanAction::Create);
    }

    #[test]
    fn records_the_panel_manages_stay_managed() {
        let mut desired = infra();
        for d in &mut desired {
            if d.record_type == "A" && d.name == "solo.example.net" {
                d.cf_record_id = Some("9".into());
            }
        }
        let existing = vec![cf("9", "A", "solo.example.net", "192.0.2.1", None)];
        let items = plan_infra_sync("solo.example.net", "example.net", &desired, &existing, true);
        assert!(matches!(action_for(&items, "A", "solo.example.net"), PlanAction::Update { .. }));
    }

    #[test]
    fn names_relative_to_the_panel() {
        assert_eq!(infra_name("solo.example.net", "solo.example.net", "example.net"), InfraName::Panel);
        assert_eq!(infra_name("webmail.solo.example.net", "solo.example.net", "example.net"), InfraName::Panel);
        assert_eq!(infra_name("example.net", "solo.example.net", "example.net"), InfraName::Apex);
        assert_eq!(infra_name("mail.example.net", "solo.example.net", "example.net"), InfraName::Sibling);
        assert_eq!(infra_name("mail.example.net", "example.net", "example.net"), InfraName::Panel);
    }
}
