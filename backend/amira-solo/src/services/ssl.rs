//! SSL certificate orchestration — high-level operations for requesting,
//! uploading, and managing SSL certificates.

use std::path::{Component, Path, PathBuf};

use chrono::Utc;
use sqlx::PgPool;
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::config::{DnsConfig, PathsConfig, SslConfig};
use crate::error::AppError;
use crate::models::ssl::{SslDashboardEntry, SslStatus, UploadCertRequest};
use crate::services::{acme_dns_check, letsencrypt, nginx};

fn certificate_directory_path(cert_base_dir: &str, domain: &str) -> Result<PathBuf, AppError> {
    let domain_re =
        regex_lite::Regex::new(r"^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")
            .expect("valid domain regex");
    if !domain_re.is_match(domain) {
        return Err(AppError::Validation(
            "invalid domain for certificate cleanup".to_owned(),
        ));
    }
    let base = Path::new(cert_base_dir);
    if !base.is_absolute()
        || base
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
        || cert_base_dir.chars().any(char::is_control)
    {
        return Err(AppError::Validation(
            "certificate base directory must be a safe absolute path".to_owned(),
        ));
    }
    Ok(base.join(domain))
}

/// Remove the root-owned certificate directory for one validated domain.
/// Canonical parent equality prevents a symlinked domain directory from
/// redirecting recursive deletion outside the configured certificate root.
pub async fn delete_certificate_directory(
    cert_base_dir: &str,
    domain: &str,
) -> Result<(), AppError> {
    let directory = certificate_directory_path(cert_base_dir, domain)?;
    let metadata = match tokio::fs::symlink_metadata(&directory).await {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(AppError::Io(format!(
                "failed to inspect certificate directory: {error}"
            )))
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(AppError::Conflict(format!(
            "certificate path for {domain} is not a regular directory"
        )));
    }

    let canonical_base = tokio::fs::canonicalize(cert_base_dir)
        .await
        .map_err(|error| AppError::Io(format!("failed to resolve certificate root: {error}")))?;
    let canonical_directory = tokio::fs::canonicalize(&directory).await.map_err(|error| {
        AppError::Io(format!("failed to resolve certificate directory: {error}"))
    })?;
    if canonical_directory.parent() != Some(canonical_base.as_path()) {
        return Err(AppError::Conflict(format!(
            "certificate directory for {domain} escapes the configured root"
        )));
    }
    let path = canonical_directory
        .to_str()
        .ok_or_else(|| AppError::Io("certificate path is not valid UTF-8".to_owned()))?;
    let output = crate::sudo::Sudo::new()
        .args(["rm", "-rf", "--", path])
        .output()
        .await
        .map_err(|error| {
            AppError::SystemCommand(format!("remove certificate directory: {error}"))
        })?;
    if !output.status.success() {
        return Err(AppError::SystemCommand(format!(
            "remove certificate directory failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

/// Write file contents using `sudo tee` (panel runs as non-root `amira` user).
async fn sudo_write_file(path: &str, content: &[u8]) -> Result<(), String> {
    let mut child = crate::sudo::Sudo::new()
        .args(["tee", "--", path])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("Failed to spawn sudo tee: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(content)
            .await
            .map_err(|e| format!("Failed to write to sudo tee stdin: {e}"))?;
        drop(stdin);
    }
    let status = child
        .wait()
        .await
        .map_err(|e| format!("Failed to wait for sudo tee: {e}"))?;
    if !status.success() {
        return Err(format!("sudo tee {path} exited with non-zero status"));
    }
    Ok(())
}

/// Request a Let's Encrypt certificate for a domain.
/// The names a domain's Let's Encrypt certificate covers: the domain, plus
/// `www.<domain>` when that name points at this server.
///
/// Every server block answers on `<domain>` and `www.<domain>`, but until
/// 1.6.1 the certificate only named `<domain>`, so `https://www.…` failed
/// with a name mismatch (seen live on www.amirapanel.com). `www` is only
/// added when it resolves here: one name that can't validate fails the whole
/// order, and the domain itself must never lose its certificate over `www`.
///
/// `mail.<domain>` likewise, when it points here: mail clients (Outlook,
/// phones) are set up with it, and the mail server presents this certificate
/// for it (`mail_sni`). Every port-80 server block answers the HTTP-01
/// challenge from the same directory, so an unmatched `mail.<domain>` lands
/// on one that serves it.
pub async fn certificate_names(domain: &str, dns: Option<&DnsConfig>) -> Vec<String> {
    let domain = domain.trim().to_ascii_lowercase();
    if domain.starts_with("www.") || domain.starts_with("mail.") {
        return vec![domain];
    }
    let addrs = acme_dns_check::ServerAddrs::discover(dns).await;
    let mut names = vec![domain.clone()];
    for prefix in ["www", "mail"] {
        let alias = format!("{prefix}.{domain}");
        if acme_dns_check::check(&alias, &addrs).await == acme_dns_check::NameCheck::Here {
            names.push(alias);
        }
    }
    names
}

pub async fn request_ssl(
    db: &PgPool,
    domain_id: Uuid,
    ssl_config: &SslConfig,
    paths: &PathsConfig,
    dns: Option<&DnsConfig>,
    auto_renew: bool,
) -> Result<SslStatus, AppError> {
    // MiraServe could not be asked what it supports: nothing is stored that
    // the web server could not load now (refused, try again).
    crate::services::webserver::refuse_while_probe_failed()?;
    // Get domain from DB
    let domain = crate::services::domains::get_domain(db, domain_id).await?;
    let account = crate::services::accounts::get_account(db, domain.account_id).await?;
    let username = account.system_username.as_deref().unwrap_or("amira");

    // Ensure Nginx is up-to-date before ACME challenge — if the server block was
    // just created, Nginx may not be serving it yet.
    if let Err(e) = nginx::reload_nginx().await {
        tracing::warn!(error = %e, "web server reload before the certificate request failed");
    }

    // Issue certificate via ACME
    let names = certificate_names(&domain.domain, dns).await;
    let result = letsencrypt::request_certificate(&names.join(","), ssl_config).await?;

    // Update domain + insert certificate record in a transaction
    let mut tx = db.begin().await?;

    let updated = sqlx::query(
        r#"
        UPDATE domains SET
            ssl_enabled = true,
            ssl_cert_path = $2,
            ssl_key_path = $3,
            ssl_expiry = $4,
            ssl_issuer = 'letsencrypt',
            ssl_auto_renew = $5,
            updated_at = NOW()
        WHERE id = $1
        "#,
    )
    .bind(domain_id)
    .bind(&result.cert_path)
    .bind(&result.key_path)
    .bind(result.valid_until)
    .bind(auto_renew)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() == 0 {
        // The domain was deleted while its certificate was being issued:
        // its files (the private key) must not stay behind.
        drop(tx);
        if let Err(e) = delete_certificate_directory(&ssl_config.cert_base_dir, &domain.domain).await {
            tracing::warn!(error = %e, domain = %domain.domain, "could not remove a deleted domain's new certificate");
        }
        return Err(AppError::NotFoundMsg(format!("{} was deleted while its certificate was issued", domain.domain)));
    }

    sqlx::query(
        r#"
        INSERT INTO ssl_certificates
            (domain_id, issuer, subject, subject_alt_names, cert_path, key_path,
             valid_from, valid_until, auto_renew)
        VALUES ($1, 'letsencrypt', $2, $3, $4, $5, $6, $7, $8)
        "#,
    )
    .bind(domain_id)
    .bind(&domain.domain)
    .bind(&names)
    .bind(&result.cert_path)
    .bind(&result.key_path)
    .bind(result.valid_from)
    .bind(result.valid_until)
    .bind(auto_renew)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    crate::services::mail_sni::sync_soon(db);

    // Regenerate Nginx server block with new cert paths + existing PHP settings
    let php_version = domain.php_version.as_deref().unwrap_or("8.3");
    if let Err(e) = nginx::regenerate_server_block(
        paths,
        &domain.domain,
        username,
        php_version,
        None,
        Some(&result.cert_path),
        Some(&result.key_path),
        None,
    )
    .await
    {
        tracing::error!(error = %e, "Failed to update Nginx server block for SSL");
        return Err(AppError::SystemCommand(format!("The certificate was issued but the web server could not load it: {e}")));
    }

    // Reload Nginx
    if let Err(e) = nginx::reload_nginx().await {
        tracing::error!(error = %e, "the certificate was issued: the web server did not reload");
        // MiraServe: said, not hidden (an apply a failed probe stopped is
        // owed and made again every minute). Nginx: as before.
        if crate::services::webserver::is_miraserve() {
            return Err(AppError::SystemCommand(format!("The certificate was issued, but the web server has not loaded the change yet: {e}")));
        }
    }
    crate::services::webserver::ensure_site_served(&domain.domain)?;

    let days = (result.valid_until - Utc::now()).num_days();

    Ok(SslStatus {
        ssl_enabled: true,
        issuer: Some("letsencrypt".to_owned()),
        subject: Some(domain.domain),
        valid_from: Some(result.valid_from),
        valid_until: Some(result.valid_until),
        auto_renew,
        days_until_expiry: Some(days),
    })
}

/// `Err` (422) unless `key_pem` is the private key of the first certificate
/// in `cert_pem`. Both go to `openssl` on standard input; nothing is written.
async fn ensure_key_matches(cert_pem: &str, key_pem: &str) -> Result<(), AppError> {
    async fn public_key(args: &[&str], pem: &str) -> Option<Vec<u8>> {
        use tokio::io::AsyncWriteExt;
        let mut child = tokio::process::Command::new("openssl")
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .ok()?;
        let mut stdin = child.stdin.take()?;
        stdin.write_all(pem.as_bytes()).await.ok()?;
        drop(stdin);
        let out = child.wait_with_output().await.ok()?;
        (out.status.success() && !out.stdout.is_empty()).then_some(out.stdout)
    }
    let cert = public_key(&["x509", "-noout", "-pubkey"], cert_pem)
        .await
        .ok_or_else(|| AppError::Validation("The certificate cannot be read (it must be PEM-encoded, the site's certificate first)".to_owned()))?;
    let key = public_key(&["pkey", "-pubout"], key_pem)
        .await
        .ok_or_else(|| AppError::Validation("The private key cannot be read (it must be PEM-encoded and not protected by a password)".to_owned()))?;
    if cert != key {
        return Err(AppError::Validation("The private key does not belong to this certificate".to_owned()));
    }
    Ok(())
}

/// Upload a custom SSL certificate for a domain.
///
/// `auto_renew`: false for a certificate the owner uploads (it is theirs to
/// renew). The cPanel import passes true: the certificate came from the old
/// server, nobody renews it there any more, and the renewer replaces it with
/// a Let's Encrypt one before it expires once the domain points here
/// (`tasks::ssl_renewer`).
pub async fn upload_ssl(
    db: &PgPool,
    domain_id: Uuid,
    req: UploadCertRequest,
    paths: &PathsConfig,
    cert_base_dir: &str,
    auto_renew: bool,
) -> Result<SslStatus, AppError> {
    // MiraServe could not be asked what it supports: nothing is stored that
    // the web server could not load now (refused, try again).
    crate::services::webserver::refuse_while_probe_failed()?;
    let domain = crate::services::domains::get_domain(db, domain_id).await?;
    let account = crate::services::accounts::get_account(db, domain.account_id).await?;
    let username = account.system_username.as_deref().unwrap_or("amira");

    // Validate the private key is valid PEM
    if !req.private_key.contains("-----BEGIN") || !req.private_key.contains("PRIVATE KEY") {
        return Err(AppError::Validation(
            "Invalid private key: must be PEM-encoded".to_owned(),
        ));
    }

    // Parse certificate to extract info
    let (subject, _issuer_dn, sans, valid_from, valid_until) =
        letsencrypt::parse_cert_info(&req.certificate)?;

    // The key must belong to the certificate — checked here, in memory,
    // before a single byte is written: a pair that does not match used to
    // overwrite the working one and take the site down at the next reload.
    ensure_key_matches(&req.certificate, &req.private_key).await?;

    // Build fullchain PEM (cert + ca_bundle)
    let fullchain = if let Some(ref ca) = req.ca_bundle {
        format!("{}\n{}", req.certificate.trim(), ca.trim())
    } else {
        req.certificate.clone()
    };

    // Write cert and key to disk (using sudo — panel runs as non-root `amira` user)
    let cert_dir = format!("{}/{}", cert_base_dir, domain.domain);

    let mkdir_status = crate::sudo::Sudo::new()
        .args(["mkdir", "-p", "--", &cert_dir])
        .status()
        .await
        .map_err(|e| AppError::Io(format!("Failed to create cert directory: {e}")))?;
    if !mkdir_status.success() {
        return Err(AppError::Io(
            "Failed to create cert directory via sudo".to_owned(),
        ));
    }

    let cert_path = format!("{cert_dir}/fullchain.pem");
    let key_path = format!("{cert_dir}/privkey.pem");

    // Exclusive with the SSL renewer installing an issued pair here (it
    // re-reads the row under this lock, after the commit below).
    let folder_lock = letsencrypt::lock_cert_folder(&cert_path).await;

    sudo_write_file(&cert_path, fullchain.as_bytes())
        .await
        .map_err(|e| AppError::Io(format!("Failed to write certificate: {e}")))?;
    // The private key goes into a NEW file, created 0600 from its first byte,
    // and is renamed over privkey.pem. Writing into the existing file (even
    // after a chmod) reused its inode: anyone who had it open while it was
    // 0644 (an older upload, `tee`'s default mode) read the new key through
    // that descriptor.
    letsencrypt::sudo_install_private_file(&key_path, req.private_key.as_bytes())
        .await
        .map_err(|e| AppError::Io(format!("Failed to write private key {key_path}: {e}")))?;
    // Whatever issuance of ours was pending here is replaced: its markers
    // must not make the renewer take this certificate for its own.
    letsencrypt::clear_markers(&cert_path).await;

    // Update domain + insert certificate record in a transaction
    let mut tx = db.begin().await?;

    sqlx::query(
        r#"
        UPDATE domains SET
            ssl_enabled = true,
            ssl_cert_path = $2,
            ssl_key_path = $3,
            ssl_expiry = $4,
            ssl_issuer = 'custom',
            ssl_auto_renew = $5,
            updated_at = NOW()
        WHERE id = $1
        "#,
    )
    .bind(domain_id)
    .bind(&cert_path)
    .bind(&key_path)
    .bind(valid_until)
    .bind(auto_renew)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        r#"
        INSERT INTO ssl_certificates
            (domain_id, issuer, subject, subject_alt_names, cert_path, key_path,
             valid_from, valid_until, auto_renew)
        VALUES ($1, 'custom', $2, $3, $4, $5, $6, $7, $8)
        "#,
    )
    .bind(domain_id)
    .bind(&subject)
    .bind(&sans)
    .bind(&cert_path)
    .bind(&key_path)
    .bind(valid_from)
    .bind(valid_until)
    .bind(auto_renew)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    drop(folder_lock);
    crate::services::mail_sni::sync_soon(db);

    // Regenerate Nginx server block with custom cert + existing PHP settings
    let php_ver = domain.php_version.as_deref().unwrap_or("8.3");
    if let Err(e) = nginx::regenerate_server_block(
        paths,
        &domain.domain,
        username,
        php_ver,
        None,
        Some(&cert_path),
        Some(&key_path),
        None,
    )
    .await
    {
        tracing::error!(error = %e, "Failed to update Nginx server block for custom SSL");
        return Err(AppError::SystemCommand(format!("The certificate was saved but the web server could not load it: {e}")));
    }

    if let Err(e) = nginx::reload_nginx().await {
        tracing::error!(error = %e, "the certificate was saved: the web server did not reload");
        // MiraServe: said, not hidden (an apply a failed probe stopped is
        // owed and made again every minute). Nginx: as before.
        if crate::services::webserver::is_miraserve() {
            return Err(AppError::SystemCommand(format!("The certificate was saved, but the web server has not loaded the change yet: {e}")));
        }
    }
    crate::services::webserver::ensure_site_served(&domain.domain)?;

    let days = (valid_until - Utc::now()).num_days();

    Ok(SslStatus {
        ssl_enabled: true,
        issuer: Some("custom".to_owned()),
        subject: Some(subject),
        valid_from: Some(valid_from),
        valid_until: Some(valid_until),
        auto_renew,
        days_until_expiry: Some(days),
    })
}

/// Get the current SSL status for a domain.
pub async fn get_ssl_status(db: &PgPool, domain_id: Uuid) -> Result<SslStatus, AppError> {
    let domain = crate::services::domains::get_domain(db, domain_id).await?;

    let ssl_enabled = domain.ssl_enabled.unwrap_or(false);
    let days_until_expiry = domain.ssl_expiry.map(|exp| (exp - Utc::now()).num_days());

    Ok(SslStatus {
        ssl_enabled,
        issuer: domain.ssl_issuer,
        subject: if ssl_enabled {
            Some(domain.domain)
        } else {
            None
        },
        valid_from: None, // Not stored on domain table
        valid_until: domain.ssl_expiry,
        auto_renew: domain.ssl_auto_renew.unwrap_or(true),
        days_until_expiry,
    })
}

/// List all SSL-enabled domains for the admin dashboard.
pub async fn list_all_certificates(db: &PgPool) -> Result<Vec<SslDashboardEntry>, AppError> {
    let entries = sqlx::query_as::<_, SslDashboardEntry>(
        r#"
        SELECT
            d.id AS domain_id,
            d.domain,
            d.ssl_issuer AS issuer,
            d.ssl_expiry AS valid_until,
            d.ssl_auto_renew AS auto_renew,
            (EXTRACT(EPOCH FROM (d.ssl_expiry - NOW())) / 86400)::INT AS days_until_expiry
        FROM domains d
        WHERE d.ssl_enabled = true
        ORDER BY d.ssl_expiry ASC NULLS LAST
        "#,
    )
    .fetch_all(db)
    .await?;

    Ok(entries)
}

/// Remove SSL from a domain (revert to panel defaults).
pub async fn remove_ssl(db: &PgPool, domain_id: Uuid, paths: &PathsConfig) -> Result<(), AppError> {
    // MiraServe could not be asked what it supports: nothing is stored that
    // the web server could not load now (refused, try again).
    crate::services::webserver::refuse_while_probe_failed()?;
    let domain = crate::services::domains::get_domain(db, domain_id).await?;
    let account = crate::services::accounts::get_account(db, domain.account_id).await?;
    let username = account.system_username.as_deref().unwrap_or("amira");

    // Exclusive with the SSL renewer installing an issued pair in the
    // certificate's folder (it re-reads the row under this lock).
    let folder_lock = match domain.ssl_cert_path.as_deref() {
        Some(cert_path) => Some(letsencrypt::lock_cert_folder(cert_path).await),
        None => None,
    };

    // Update domain — clear SSL fields
    sqlx::query(
        r#"
        UPDATE domains SET
            ssl_enabled = false,
            ssl_cert_path = NULL,
            ssl_key_path = NULL,
            ssl_expiry = NULL,
            ssl_issuer = NULL,
            ssl_auto_renew = true,
            updated_at = NOW()
        WHERE id = $1
        "#,
    )
    .bind(domain_id)
    .execute(db)
    .await?;
    // No issuance of ours stays pending for a removed certificate.
    if let Some(cert_path) = domain.ssl_cert_path.as_deref() {
        letsencrypt::clear_markers(cert_path).await;
    }
    drop(folder_lock);

    // MiraServe variant: "what is not given is kept" would keep the
    // certificate; take it out of the record (the site then answers with
    // the placeholder certificate — there is no HTTP-only site).
    if crate::services::webserver::is_miraserve() {
        crate::services::webserver::miraserve::clear_certificate(&domain.domain).await?;
    }
    // Regenerate Nginx server block without SSL certs (HTTP-only)
    let php_v = domain.php_version.as_deref().unwrap_or("8.3");
    if let Err(e) = nginx::regenerate_server_block(
        paths,
        &domain.domain,
        username,
        php_v,
        None,
        None,
        None,
        None,
    )
    .await
    {
        tracing::error!(error = %e, "Failed to revert Nginx server block SSL");
        return Err(AppError::SystemCommand(format!("The web server configuration could not be updated: {e}")));
    }

    // The mail server's certificates follow before the reload, as after a
    // request or an upload.
    crate::services::mail_sni::sync_soon(db);
    if let Err(e) = nginx::reload_nginx().await {
        tracing::error!(error = %e, "the certificate was removed: the web server did not reload");
        // MiraServe: said, not hidden (an apply a failed probe stopped is
        // owed and made again every minute). Nginx: as before.
        if crate::services::webserver::is_miraserve() {
            return Err(AppError::SystemCommand(format!("The certificate was removed, but the web server has not applied the change yet: {e}")));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_cleanup_path_is_strictly_scoped() {
        assert_eq!(
            certificate_directory_path("/opt/amira-solo/ssl/certs", "example.com").unwrap(),
            PathBuf::from("/opt/amira-solo/ssl/certs/example.com")
        );
        assert!(certificate_directory_path("/opt/amira-solo/ssl/certs", "../etc").is_err());
        assert!(certificate_directory_path("relative/certs", "example.com").is_err());
        assert!(certificate_directory_path("/opt/amira-solo/../etc", "example.com").is_err());
    }
}

#[cfg(test)]
mod key_match_tests {
    /// A self-signed pair made with the openssl command (skipped without it).
    fn pair(dir: &std::path::Path, name: &str) -> Option<(String, String)> {
        let (cert, key) = (dir.join(format!("{name}.crt")), dir.join(format!("{name}.key")));
        let ok = std::process::Command::new("openssl")
            .args(["req", "-x509", "-nodes", "-days", "2", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-subj", "/CN=test", "-keyout"])
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .stderr(std::process::Stdio::null())
            .status()
            .ok()?
            .success();
        ok.then(|| (std::fs::read_to_string(cert).unwrap(), std::fs::read_to_string(key).unwrap()))
    }

    #[tokio::test]
    async fn an_uploaded_key_must_belong_to_the_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let (Some((cert_a, key_a)), Some((_, key_b))) = (pair(dir.path(), "a"), pair(dir.path(), "b")) else {
            eprintln!("SKIPPED: no openssl command");
            return;
        };
        assert!(super::ensure_key_matches(&cert_a, &key_a).await.is_ok());
        let wrong = super::ensure_key_matches(&cert_a, &key_b).await.unwrap_err();
        assert!(wrong.to_string().contains("does not belong"), "{wrong}");
        assert!(super::ensure_key_matches("not a certificate", &key_a).await.unwrap_err().to_string().contains("certificate cannot be read"));
        assert!(super::ensure_key_matches(&cert_a, "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n").await.unwrap_err().to_string().contains("private key cannot be read"));
    }
}
