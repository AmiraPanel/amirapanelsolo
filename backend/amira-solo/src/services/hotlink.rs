//! Hotlink protection management service.

use sqlx::PgPool;
use uuid::Uuid;

use crate::config::PathsConfig;
use crate::error::AppError;
use crate::models::hotlink::{HotlinkProtection, UpdateHotlinkRequest};
use crate::services::{nginx_includes, web_rules};

/// Get hotlink protection settings for a domain. Creates a default row if none exists.
pub async fn get_hotlink(
    db: &PgPool,
    domain_id: Uuid,
    account_id: Uuid,
) -> Result<HotlinkProtection, AppError> {
    let existing = sqlx::query_as::<_, HotlinkProtection>(
        "SELECT * FROM hotlink_protection WHERE domain_id = $1 AND account_id = $2",
    )
    .bind(domain_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?;

    if let Some(hp) = existing {
        return Ok(hp);
    }

    // Create default (disabled) row
    sqlx::query(
        r#"INSERT INTO hotlink_protection (account_id, domain_id)
           SELECT $1, $2 FROM domains WHERE id = $2 AND account_id = $1
           ON CONFLICT (domain_id) DO NOTHING"#,
    )
    .bind(account_id)
    .bind(domain_id)
    .execute(db)
    .await?;
    sqlx::query_as::<_, HotlinkProtection>(
        "SELECT * FROM hotlink_protection WHERE domain_id = $1 AND account_id = $2",
    )
    .bind(domain_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)
}

/// Update hotlink protection settings.
pub async fn update_hotlink(
    db: &PgPool,
    domain_id: Uuid,
    account_id: Uuid,
    req: &UpdateHotlinkRequest,
) -> Result<HotlinkProtection, AppError> {
    let existing = get_hotlink(db, domain_id, account_id).await?;

    let is_enabled = req.is_enabled.unwrap_or(existing.is_enabled);
    let allowed_domains = web_rules::normalize_hotlink_domains(
        &req.allowed_domains
            .clone()
            .unwrap_or(existing.allowed_domains),
    )?;
    let protected_extensions = web_rules::normalize_extensions(
        req.protected_extensions
            .as_deref()
            .unwrap_or(&existing.protected_extensions),
    )?;
    let redirect_url = match &req.redirect_url {
        None => existing.redirect_url,
        Some(None) => None,
        Some(Some(url)) => Some(web_rules::normalize_redirect_destination(url)?),
    };
    let allow_empty_referrer = req
        .allow_empty_referrer
        .unwrap_or(existing.allow_empty_referrer);
    if is_enabled && crate::services::webserver::is_miraserve() {
        // MiraServe has limits Nginx does not (a list of names must fit in
        // 15 conditions of 512 bytes, a redirect address may hold `$` only
        // as a capture): say so before anything is stored.
        let name: Option<String> = sqlx::query_scalar("SELECT domain FROM domains WHERE id = $1 AND account_id = $2").bind(domain_id).bind(account_id).fetch_optional(db).await?;
        let name = name.ok_or(AppError::NotFound)?;
        let stored = miraserve_setting(&allowed_domains, &protected_extensions, allow_empty_referrer, redirect_url.as_deref());
        let rule = crate::services::webserver::miraserve::hotlink_rule(&[name.clone(), format!("www.{name}")], &stored)?;
        let mut probe = amira_miraserve::SiteModel::new(&name, vec![name.clone()], amira_miraserve::SiteKind::ReverseProxy { proxy: amira_miraserve::ProxySpec::local_app(1) });
        probe.rewrites = vec![rule];
        amira_miraserve::render::render_site(&probe, &amira_miraserve::PanelPaths { suspended_root: None, acme_webroot: None }).map_err(|e| AppError::Validation(format!("Hotlink protection: {e}")))?;
    }

    let hp = sqlx::query_as::<_, HotlinkProtection>(
        r#"UPDATE hotlink_protection
           SET is_enabled = $1, allowed_domains = $2, protected_extensions = $3,
               redirect_url = $4, allow_empty_referrer = $5, updated_at = NOW()
           WHERE domain_id = $6 AND account_id = $7
           RETURNING *"#,
    )
    .bind(is_enabled)
    .bind(&allowed_domains)
    .bind(protected_extensions)
    .bind(&redirect_url)
    .bind(allow_empty_referrer)
    .bind(domain_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    Ok(hp)
}

/// The page's settings in the form the MiraServe site record keeps.
fn miraserve_setting(allowed_domains: &[String], extensions: &str, allow_empty_referrer: bool, redirect_url: Option<&str>) -> crate::services::webserver::miraserve::StoredHotlink {
    crate::services::webserver::miraserve::StoredHotlink {
        allowed_domains: allowed_domains.to_vec(),
        extensions: extensions.split(',').map(str::trim).filter(|e| !e.is_empty()).map(str::to_owned).collect(),
        allow_empty_referrer,
        redirect_url: redirect_url.map(str::to_owned),
    }
}

/// The (allowed domains, extensions, redirect) `hotlink.conf` is made
/// from (also the switch's check: webserver::foreign).
pub fn nginx_hotlink(hp: &HotlinkProtection) -> Result<(Vec<String>, Vec<String>, Option<String>), AppError> {
    let protected_extensions: Vec<String> =
        web_rules::normalize_extensions(&hp.protected_extensions)?
            .split(',')
            .map(str::to_owned)
            .collect();
    let allowed_domains = web_rules::normalize_hotlink_domains(&hp.allowed_domains)?;
    let redirect_url = hp
        .redirect_url
        .as_deref()
        .map(web_rules::normalize_redirect_destination)
        .transpose()?;
    Ok((allowed_domains, protected_extensions, redirect_url))
}

/// Sync hotlink protection rules to the web server (an Nginx include
/// snippet; on the MiraServe variant one rewrite rule of the site).
pub async fn sync_hotlink_rules(
    db: &PgPool,
    domain_id: Uuid,
    account_id: Uuid,
    paths: &PathsConfig,
    domain_name: &str,
) -> Result<(), AppError> {
    let hp = sqlx::query_as::<_, HotlinkProtection>(
        "SELECT * FROM hotlink_protection WHERE domain_id = $1 AND account_id = $2",
    )
    .bind(domain_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?;

    let hp = match hp {
        Some(hp) if hp.is_enabled => hp,
        _ => {
            nginx_includes::remove_include(paths, domain_name, "hotlink").await?;
            return Ok(());
        }
    };

    let (allowed_domains, protected_extensions, redirect_url) = nginx_hotlink(&hp)?;
    if crate::services::webserver::is_miraserve() {
        let stored = miraserve_setting(&allowed_domains, &protected_extensions.join(","), hp.allow_empty_referrer, redirect_url.as_deref());
        return crate::services::webserver::miraserve::set_hotlink(domain_name, Some(stored)).await;
    }
    // The domain itself is always allowed (nginx_includes handles domain + www.domain).
    // Add any extra allowed domains from the DB.
    // Note: nginx_includes::write_hotlink_protection already includes the domain itself.
    // We only pass the *extra* allowed domains here.

    nginx_includes::write_hotlink_protection(
        paths,
        domain_name,
        &allowed_domains,
        &protected_extensions,
        hp.allow_empty_referrer,
        redirect_url.as_deref(),
    )
    .await?;
    Ok(())
}
