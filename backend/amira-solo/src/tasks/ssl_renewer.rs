//! SSL certificate auto-renewal task.

use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::PgPool;

use crate::config::{DnsConfig, PathsConfig, SslConfig};
use crate::services::acme_dns_check;

/// Row returned by the expiring-certs query.
#[derive(Debug, sqlx::FromRow)]
struct ExpiringDomain {
    id: uuid::Uuid,
    domain: String,
    #[allow(dead_code)]
    account_id: uuid::Uuid,
    #[allow(dead_code)]
    ssl_cert_path: Option<String>,
    #[allow(dead_code)]
    ssl_key_path: Option<String>,
    ssl_issuer: Option<String>,
}

/// A certificate the cPanel import brought along (issuer `custom` with
/// auto-renew on), which Let's Encrypt replaces rather than renews.
fn replaces_imported_cert(issuer: Option<&str>) -> bool {
    issuer == Some("custom")
}

/// Main renewal loop -- runs forever, checking periodically.
pub async fn run(db: PgPool, ssl_config: SslConfig, paths: PathsConfig, dns: Option<DnsConfig>) {
    let interval = Duration::from_secs(ssl_config.renewal_check_interval_hours * 3600);

    tracing::info!(
        interval_hours = ssl_config.renewal_check_interval_hours,
        days_before = ssl_config.renewal_days_before_expiry,
        "SSL renewal task started"
    );

    loop {
        if let Err(e) = check_and_renew(&db, &ssl_config, &paths, dns.as_ref()).await {
            tracing::error!(error = %e, "SSL renewal check failed");
        }
        tokio::time::sleep(interval).await;
    }
}

async fn check_and_renew(
    db: &PgPool,
    ssl_config: &SslConfig,
    _paths: &PathsConfig,
    dns: Option<&DnsConfig>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let days = ssl_config.renewal_days_before_expiry as i32;

    let expiring: Vec<ExpiringDomain> = sqlx::query_as(
        r#"
        SELECT id, domain, account_id, ssl_cert_path, ssl_key_path, ssl_issuer
        FROM domains
        WHERE ssl_enabled = true
          AND ssl_auto_renew = true
          -- custom + auto-renew: a certificate the cPanel import brought
          -- along (an uploaded one has auto-renew off). Nobody renews it on
          -- the old server any more, so Let's Encrypt replaces it.
          AND ssl_issuer IN ('letsencrypt', 'custom')
          AND ssl_expiry <= NOW() + make_interval(days => $1::integer)
        "#,
    )
    .bind(days)
    .fetch_all(db)
    .await?;

    if expiring.is_empty() {
        tracing::debug!("No certificates need renewal");
    } else {
        tracing::info!(count = expiring.len(), "Found certificates needing renewal");
    }

    let addrs = acme_dns_check::ServerAddrs::discover(dns).await;
    let mut renewed_count = 0;

    for domain_row in &expiring {
        if replaces_imported_cert(domain_row.ssl_issuer.as_deref()) {
            // Only once the domain points here: an order that cannot validate
            // counts against Let's Encrypt's failed-validation limit, and the
            // imported certificate keeps serving until it expires.
            let check = acme_dns_check::check(&domain_row.domain, &addrs).await;
            if !check.can_validate() {
                tracing::info!(
                    domain = %domain_row.domain,
                    reason = %acme_dns_check::explain(&domain_row.domain, &check, &addrs),
                    "Imported certificate expires soon; not replaced by Let's Encrypt yet"
                );
                continue;
            }
            tracing::info!(domain = %domain_row.domain, "Replacing the imported certificate with Let's Encrypt");
        } else {
            tracing::info!(domain = %domain_row.domain, "Renewing certificate");
        }

        // Same names as a first issue: the domain, plus www when it points here.
        let names = crate::services::ssl::certificate_names(&domain_row.domain, dns).await;
        match crate::services::letsencrypt::request_certificate(&names.join(","), ssl_config)
            .await
        {
            Ok(result) => {
                // Update domain + insert cert record in a transaction
                let mut tx = db.begin().await?;

                if let Err(e) = sqlx::query(
                    r#"
                    UPDATE domains SET
                        ssl_cert_path = $2,
                        ssl_key_path = $3,
                        ssl_expiry = $4,
                        ssl_issuer = 'letsencrypt',
                        updated_at = NOW()
                    WHERE id = $1
                    "#,
                )
                .bind(domain_row.id)
                .bind(&result.cert_path)
                .bind(&result.key_path)
                .bind(result.valid_until)
                .execute(&mut *tx)
                .await
                {
                    tracing::error!(domain = %domain_row.domain, error = %e, "Failed to update domain after renewal");
                    let _ = tx.rollback().await;
                    continue;
                }

                if let Err(e) = sqlx::query(
                    r#"
                    INSERT INTO ssl_certificates
                        (domain_id, issuer, subject, subject_alt_names, cert_path, key_path, valid_from, valid_until, auto_renew)
                    VALUES ($1, 'letsencrypt', $2, $3, $4, $5, $6, $7, true)
                    "#,
                )
                .bind(domain_row.id)
                .bind(&domain_row.domain)
                .bind(&names)
                .bind(&result.cert_path)
                .bind(&result.key_path)
                .bind(result.valid_from)
                .bind(result.valid_until)
                .execute(&mut *tx)
                .await
                {
                    tracing::error!(domain = %domain_row.domain, error = %e, "Failed to insert certificate record");
                    let _ = tx.rollback().await;
                    continue;
                }

                tx.commit().await?;

                tracing::info!(
                    domain = %domain_row.domain,
                    valid_until = %result.valid_until,
                    "Certificate renewed successfully"
                );
                renewed_count += 1;
            }
            Err(e) => {
                tracing::error!(
                    domain = %domain_row.domain,
                    error = %e,
                    "Failed to renew certificate"
                );
            }
        }
    }

    // Reload Nginx if any ordinary domain certificates were renewed.
    if renewed_count > 0 {
        tracing::info!(
            count = renewed_count,
            "Reloading Nginx after certificate renewals"
        );
        crate::services::nginx::reload_nginx().await?;
        // The mail server embeds the certificates (SNI); give it the new ones.
        if let Err(e) = crate::services::mail_sni::sync(db).await {
            tracing::warn!(error = %e, "mail SNI sync after renewals failed");
        }
    }

    // The panel hostname certificate is provisioned by the setup wizard and
    // is not associated with a row in `domains`. Its helper performs and
    // verifies its own Nginx reconciliation/reload before recording success.
    let panel_renewed = match renew_panel_certificate_if_needed(db, ssl_config, &addrs).await {
        Ok(renewed) => renewed,
        Err(e) => {
            tracing::error!(error = %e, "Failed to renew panel hostname certificate");
            false
        }
    };

    let mail_renewed = match renew_mail_certificate_if_needed(db, ssl_config, &addrs).await {
        Ok(renewed) => renewed,
        Err(e) => {
            tracing::error!(error = %e, "Failed to renew mail certificate");
            false
        }
    };

    // Point Dovecot/Postfix at the best trusted certificate (mail.<apex>, else
    // the panel host name) and reload them after a renewal. The first cycle
    // runs at panel start, so this also heals older installs.
    if let Some(hostname) = panel_hostname(db).await {
        if let Err(e) = crate::services::mail_tls::ensure_mail_tls(
            &ssl_config.cert_base_dir,
            &hostname,
            panel_renewed || mail_renewed,
        )
        .await
        {
            tracing::error!(error = %e, "Failed to deploy the mail TLS certificate");
        }
    }

    Ok(())
}

async fn panel_hostname(db: &PgPool) -> Option<String> {
    sqlx::query_scalar::<_, String>("SELECT value FROM panel_settings WHERE key = 'hostname'")
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty())
}

/// Renew the `mail.<apex>` certificate used by Dovecot/Postfix and redeploy it.
///
/// Mirrors the panel-certificate policy: a certificate that was never
/// provisioned (mail DNS absent at setup time) is retried here once per cycle,
/// but failures are logged and never break the renewal loop.
async fn renew_mail_certificate_if_needed(
    db: &PgPool,
    ssl_config: &SslConfig,
    addrs: &acme_dns_check::ServerAddrs,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    let Some(hostname) =
        sqlx::query_scalar::<_, String>("SELECT value FROM panel_settings WHERE key = 'hostname'")
            .fetch_optional(db)
            .await?
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| !value.is_empty())
    else {
        return Ok(false);
    };
    let (apex, _) = crate::services::dns::extract_apex_domain(&hostname);
    let mail_domain = format!("mail.{apex}");

    let cert_path = format!(
        "{}/{mail_domain}/fullchain.pem",
        ssl_config.cert_base_dir.trim_end_matches('/')
    );
    let needs_issue = match tokio::fs::read_to_string(&cert_path).await {
        Ok(cert_pem) => {
            let (_, valid_until) = crate::services::letsencrypt::parse_cert_dates(&cert_pem)
                .map_err(|e| format!("failed to parse mail certificate {cert_path}: {e}"))?;
            certificate_needs_renewal(
                valid_until,
                ssl_config.renewal_days_before_expiry,
                Utc::now(),
            )
        }
        // Never provisioned (e.g. mail DNS wasn't ready at setup) — try now.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => return Err(format!("failed to read mail certificate {cert_path}: {e}").into()),
    };
    if !needs_issue {
        return Ok(false);
    }
    let mail_check = acme_dns_check::check(&mail_domain, addrs).await;
    if !mail_check.can_validate() {
        tracing::debug!(%mail_domain, ?mail_check, "Mail hostname does not point here yet; not ordering a certificate");
        return Ok(false);
    }

    tracing::info!(%mail_domain, "Issuing/renewing mail certificate");
    let result = crate::services::letsencrypt::request_certificate(&mail_domain, ssl_config)
        .await
        .map_err(|e| format!("mail ACME issuance failed: {e}"))?;
    tracing::info!(cert_path = %result.cert_path, "Mail certificate issued");
    // Deployed (and the daemons reloaded) by mail_tls::ensure_mail_tls.
    Ok(true)
}

/// True when the certificate in `cert_pem` does not name `webmail_domain`
/// (or cannot be read as a certificate).
fn webmail_missing_from(cert_pem: &str, webmail_domain: &str) -> bool {
    match crate::services::letsencrypt::parse_cert_info(cert_pem) {
        Ok((_, _, names, _, _)) => !names.iter().any(|n| n.eq_ignore_ascii_case(webmail_domain)),
        Err(_) => false,
    }
}

/// Renew the setup-wizard certificate used by the panel and webmail vhosts.
///
/// Returns `true` only when a new certificate was issued. A missing
/// certificate is left to the explicit setup/settings provisioning flow so a
/// server whose DNS is not ready does not create an ACME order every cycle.
async fn renew_panel_certificate_if_needed(
    db: &PgPool,
    ssl_config: &SslConfig,
    addrs: &acme_dns_check::ServerAddrs,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    let Some(hostname) =
        sqlx::query_scalar::<_, String>("SELECT value FROM panel_settings WHERE key = 'hostname'")
            .fetch_optional(db)
            .await?
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| !value.is_empty())
    else {
        tracing::debug!("Panel hostname is not configured; skipping panel SSL renewal");
        return Ok(false);
    };

    crate::routes::setup::validate_panel_certificate_hostname(&hostname)
        .map_err(|error| format!("invalid panel hostname in settings: {error}"))?;

    let cert_path = format!(
        "{}/{hostname}/fullchain.pem",
        ssl_config.cert_base_dir.trim_end_matches('/')
    );
    let cert_pem = match tokio::fs::read_to_string(&cert_path).await {
        Ok(contents) => contents,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            tracing::debug!(%hostname, %cert_path, "Panel certificate has not been provisioned; skipping automatic renewal");
            return Ok(false);
        }
        Err(e) => return Err(format!("failed to read panel certificate {cert_path}: {e}").into()),
    };

    let (_, existing_valid_until) = crate::services::letsencrypt::parse_cert_dates(&cert_pem)
        .map_err(|e| format!("failed to parse panel certificate {cert_path}: {e}"))?;
    let existing_key_path = format!(
        "{}/{hostname}/privkey.pem",
        ssl_config.cert_base_dir.trim_end_matches('/')
    );
    let existing_marker = sqlx::query_scalar::<_, String>(
        "SELECT value FROM panel_settings WHERE key = 'panel_ssl_applied_certificate'",
    )
    .fetch_optional(db)
    .await?;
    let existing_fingerprint = format!("{hostname}|{}", existing_valid_until.to_rfc3339());

    let webmail_domain = crate::routes::setup::webmail_domain_for(&hostname).await;
    // MiraServe variant: webmail has its own name and answers with the
    // panel's certificate. When that name got its DNS record only after the
    // certificate was issued, order again now — not at the next renewal,
    // weeks away. (One DNS lookup per round while the name is missing; an
    // order only when the record really points here.)
    let webmail_missing = crate::services::webserver::is_miraserve()
        && webmail_missing_from(&cert_pem, &webmail_domain)
        && acme_dns_check::check(&webmail_domain, addrs).await.can_validate();
    if webmail_missing {
        tracing::info!(%hostname, %webmail_domain, "The panel certificate does not name webmail yet and its record now points here: ordering again");
    }

    let needs_renewal = webmail_missing
        || certificate_needs_renewal(
            existing_valid_until,
            ssl_config.renewal_days_before_expiry,
            Utc::now(),
        );
    if !needs_renewal && existing_marker.as_deref() == Some(existing_fingerprint.as_str()) {
        tracing::debug!(%hostname, valid_until = %existing_valid_until, "Panel certificate does not need renewal");
        return Ok(false);
    }

    let (result_cert_path, result_key_path, result_valid_until, issued) = if needs_renewal {
        let host_check = acme_dns_check::check(&hostname, addrs).await;
        if !host_check.can_validate() {
            return Err(acme_dns_check::explain(&hostname, &host_check, addrs).into());
        }
        let cert_domains = if acme_dns_check::check(&webmail_domain, addrs).await.can_validate() {
            format!("{hostname},{webmail_domain}")
        } else {
            hostname.clone()
        };
        tracing::info!(%hostname, valid_until = %existing_valid_until, "Renewing panel hostname certificate");
        let result = crate::services::letsencrypt::request_certificate(&cert_domains, ssl_config)
            .await
            .map_err(|e| format!("panel ACME renewal failed: {e}"))?;
        (result.cert_path, result.key_path, result.valid_until, true)
    } else {
        (cert_path, existing_key_path, existing_valid_until, false)
    };

    crate::routes::setup::update_panel_vhost_for_hostname(
        &hostname,
        &result_cert_path,
        &result_key_path,
        &ssl_config.acme_challenge_dir,
    )
    .await
    .map_err(|error| format!("failed to reconcile panel Nginx TLS config: {error}"))?;
    crate::services::nginx::reload_nginx()
        .await
        .map_err(|error| format!("failed to reload Nginx for panel TLS: {error}"))?;

    let fingerprint = format!("{hostname}|{}", result_valid_until.to_rfc3339());
    sqlx::query(
        "INSERT INTO panel_settings (key, value, category, updated_at) \
         VALUES ('panel_ssl_applied_certificate', $1, 'ssl', NOW()) \
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, category = 'ssl', updated_at = NOW()",
    )
    .bind(&fingerprint)
    .execute(db)
    .await?;

    if issued {
        tracing::info!(%hostname, valid_until = %result_valid_until, "Panel hostname certificate renewed and loaded successfully");
    } else {
        tracing::info!(%hostname, valid_until = %result_valid_until, "Panel hostname TLS configuration reconciled successfully");
    }
    Ok(issued)
}

fn certificate_needs_renewal(
    valid_until: DateTime<Utc>,
    renewal_days: u64,
    now: DateTime<Utc>,
) -> bool {
    let renewal_seconds = renewal_days.saturating_mul(24 * 60 * 60);
    let renewal_window =
        chrono::Duration::seconds(i64::try_from(renewal_seconds).unwrap_or(i64::MAX));
    let renewal_threshold = now
        .checked_add_signed(renewal_window)
        .unwrap_or(DateTime::<Utc>::MAX_UTC);
    valid_until <= renewal_threshold
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imported_certificates_are_replaced_not_renewed() {
        assert!(replaces_imported_cert(Some("custom")));
        assert!(!replaces_imported_cert(Some("letsencrypt")));
        assert!(!replaces_imported_cert(None));
    }

    #[test]
    fn validates_certificate_hostnames() {
        assert!(
            crate::routes::setup::validate_panel_certificate_hostname("panel.example.com").is_ok()
        );
        assert!(
            crate::routes::setup::validate_panel_certificate_hostname("xn--bcher-kva.example")
                .is_ok()
        );
        assert!(crate::routes::setup::validate_panel_certificate_hostname("localhost").is_err());
        assert!(crate::routes::setup::validate_panel_certificate_hostname(
            "panel.example.com/../../root"
        )
        .is_err());
        assert!(
            crate::routes::setup::validate_panel_certificate_hostname("-panel.example.com")
                .is_err()
        );
        assert!(
            crate::routes::setup::validate_panel_certificate_hostname("panel..example.com")
                .is_err()
        );
    }

    #[test]
    fn renewal_window_includes_expired_and_near_expiry_certificates() {
        let now = Utc::now();
        assert!(certificate_needs_renewal(
            now - chrono::Duration::days(1),
            30,
            now
        ));
        assert!(certificate_needs_renewal(
            now + chrono::Duration::days(29),
            30,
            now
        ));
        assert!(!certificate_needs_renewal(
            now + chrono::Duration::days(31),
            30,
            now
        ));
    }
}
