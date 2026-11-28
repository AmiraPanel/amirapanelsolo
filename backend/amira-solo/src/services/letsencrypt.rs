//! ACME v2 (Let's Encrypt) certificate issuance via `instant-acme` + `rcgen`.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use chrono::{DateTime, Utc};
use instant_acme::{Account, ChallengeType, Identifier, NewOrder, OrderStatus, RetryPolicy};
use rcgen::{CertificateParams, DistinguishedName, KeyPair};
use tokio::io::AsyncWriteExt;

use crate::config::SslConfig;
use crate::error::AppError;

/// Write file contents using `sudo tee` (panel runs as non-root `amira` user).
/// Put an HTTP-01 answer where the web server reads it. On MiraServe the
/// token goes through the root helper (`rootfs acme-token put <token>`, key
/// authorisation on stdin) into /opt/amira-solo/acme-webroot, root:root
/// 0644: MiraServe serves a token only from a folder and file that
/// are root's (or its own) and not group/other-writable. Nginx: the file in
/// `acme_challenge_dir`, as before.
async fn write_challenge(acme_challenge_dir: &str, token: &str, key_auth: &str) -> Result<(), String> {
    if crate::services::webserver::is_miraserve() {
        return acme_token("put", token, Some(key_auth.as_bytes())).await;
    }
    sudo_write_file(&format!("{acme_challenge_dir}/{token}"), key_auth.as_bytes()).await
}

/// Remove an HTTP-01 answer written by [`write_challenge`].
async fn remove_challenge(acme_challenge_dir: &str, token: &str) -> Result<(), String> {
    if crate::services::webserver::is_miraserve() {
        return acme_token("remove", token, None).await;
    }
    remove_file(&format!("{acme_challenge_dir}/{token}")).await
}

async fn acme_token(verb: &str, token: &str, content: Option<&[u8]>) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;
    let mut child = crate::sudo::Sudo::new()
        .args(["-n", "acme-token", verb, token])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("acme-token {verb}: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        if let Some(data) = content {
            stdin.write_all(data).await.map_err(|e| format!("acme-token {verb}: {e}"))?;
        }
    }
    let out = child.wait_with_output().await.map_err(|e| format!("acme-token {verb}: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("acme-token {verb} failed: {}", String::from_utf8_lossy(&out.stderr).trim()))
    }
}

async fn sudo_write_file(path: &str, content: &[u8]) -> Result<(), String> {
    if tokio::fs::write(path, content).await.is_ok() {
        return Ok(());
    }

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

/// Install secret contents with restrictive permissions from the first byte
/// written. The Solo sudo policy intentionally does not grant `install`, so
/// write a random mode-0600 staging file and use the already-allowed root
/// `mv` operation to replace the destination.
async fn open_private_staging_file(path: &Path) -> std::io::Result<tokio::fs::File> {
    tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .await
}

pub(crate) async fn sudo_install_private_file(path: &str, content: &[u8]) -> Result<(), String> {
    let temp_name = format!(".amira-acme-private-{}.tmp", uuid::Uuid::new_v4());
    let preferred_temp_path = Path::new(path)
        .parent()
        .map(|parent| parent.join(&temp_name));
    let fallback_temp_path = std::env::temp_dir().join(&temp_name);

    let (mut temp_file, temp_path) = if let Some(preferred) = preferred_temp_path {
        match open_private_staging_file(&preferred).await {
            Ok(file) => (file, preferred),
            Err(_) => {
                let file = open_private_staging_file(&fallback_temp_path)
                    .await
                    .map_err(|e| format!("Failed to create private staging file: {e}"))?;
                (file, fallback_temp_path)
            }
        }
    } else {
        let file = open_private_staging_file(&fallback_temp_path)
            .await
            .map_err(|e| format!("Failed to create private staging file: {e}"))?;
        (file, fallback_temp_path)
    };

    if let Err(e) = temp_file.write_all(content).await {
        drop(temp_file);
        let _ = tokio::fs::remove_file(&temp_path).await;
        return Err(format!("Failed to write private staging file: {e}"));
    }
    if let Err(e) = temp_file.flush().await {
        drop(temp_file);
        let _ = tokio::fs::remove_file(&temp_path).await;
        return Err(format!("Failed to flush private staging file: {e}"));
    }
    drop(temp_file);

    if tokio::fs::rename(&temp_path, path).await.is_ok() {
        return Ok(());
    }

    let temp_path_string = temp_path.to_string_lossy().into_owned();
    let output = crate::sudo::Sudo::new()
        .args(["mv", "--", &temp_path_string, path])
        .output()
        .await
        .map_err(|e| format!("Failed to move private file into place: {e}"))?;
    if !output.status.success() {
        let _ = tokio::fs::remove_file(&temp_path).await;
        return Err(format!(
            "sudo mv to {path} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    sudo_restrict_private_file(path).await
}

async fn sudo_restrict_private_file(path: &str) -> Result<(), String> {
    if tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .await
        .is_ok()
    {
        return Ok(());
    }

    let output = crate::sudo::Sudo::new()
        .args(["chmod", "600", "--", path])
        .output()
        .await
        .map_err(|e| format!("Failed to run sudo chmod for {path}: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "sudo chmod {path} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

/// Read file contents using `sudo cat` (panel runs as non-root `amira` user).
async fn sudo_read_file(path: &str) -> Result<String, String> {
    if let Ok(contents) = tokio::fs::read_to_string(path).await {
        return Ok(contents);
    }

    let output = crate::sudo::Sudo::new()
        .args(["cat", "--", path])
        .output()
        .await
        .map_err(|e| format!("Failed to spawn sudo cat: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "sudo cat {path} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    String::from_utf8(output.stdout).map_err(|e| format!("sudo cat output is not valid UTF-8: {e}"))
}

async fn create_dir_all(path: &Path) -> Result<(), AppError> {
    if tokio::fs::create_dir_all(path).await.is_ok() {
        return Ok(());
    }

    let path_string = path.to_string_lossy().into_owned();
    let output = crate::sudo::Sudo::new()
        .args(["mkdir", "-p", "--", &path_string])
        .output()
        .await
        .map_err(|e| AppError::Io(format!("Failed to create directory {path_string}: {e}")))?;
    if !output.status.success() {
        return Err(AppError::Io(format!(
            "Failed to create directory {path_string}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

async fn remove_file(path: &str) -> Result<(), String> {
    match tokio::fs::remove_file(path).await {
        Ok(()) => return Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => {}
    }

    let output = crate::sudo::Sudo::new()
        .args(["rm", "-f", "--", path])
        .output()
        .await
        .map_err(|e| format!("Failed to remove {path}: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "Failed to remove {path}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

/// Result of a successful certificate issuance.
pub struct CertificateResult {
    pub cert_path: String,
    pub key_path: String,
    pub valid_from: DateTime<Utc>,
    pub valid_until: DateTime<Utc>,
    #[cfg_attr(not(feature = "full"), allow(dead_code))]
    pub issuer: String,
}

/// Whether Let's Encrypt would accept this contact address: its domain must
/// be a real DNS name, not an IP address or a reserved name.
pub(crate) fn acme_contact_usable(email: &str) -> bool {
    let Some((local, domain)) = email.rsplit_once('@') else {
        return false;
    };
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    let reserved = domain == "example.com"
        || domain.ends_with(".example.com")
        || domain.ends_with(".local")
        || domain.ends_with(".localdomain");
    !local.is_empty()
        && domain.contains('.')
        && domain.trim_matches(|c| c == '[' || c == ']').parse::<std::net::IpAddr>().is_err()
        && !reserved
}

/// Load an existing ACME account or create a new one.
async fn get_or_create_account(ssl_config: &SslConfig) -> Result<Account, AppError> {
    let account_path = format!(
        "{}/accounts/production.json",
        ssl_config.cert_base_dir.trim_end_matches("/certs")
    );

    // Try to load existing account (use sudo cat — panel runs as non-root)
    if Path::new(&account_path).exists() {
        sudo_restrict_private_file(&account_path)
            .await
            .map_err(|e| AppError::Io(format!("Failed to secure ACME account: {e}")))?;
        let data = sudo_read_file(&account_path)
            .await
            .map_err(|e| AppError::Internal(format!("Failed to read ACME account: {e}")))?;
        let credentials: instant_acme::AccountCredentials =
            serde_json::from_str(&data).map_err(|e| {
                AppError::Internal(format!("Failed to parse ACME account credentials: {e}"))
            })?;
        let account = Account::builder()
            .map_err(|e| AppError::Internal(format!("Failed to create account builder: {e}")))?
            .from_credentials(credentials)
            .await
            .map_err(|e| AppError::Internal(format!("Failed to restore ACME account: {e}")))?;
        return Ok(account);
    }

    // Create new account
    // Let's Encrypt refuses the whole account when the contact's domain is an
    // IP address or a reserved name (older installs wrote admin@<server IP>);
    // register without a contact instead.
    let contact = ssl_config
        .acme_contact_email
        .as_deref()
        .filter(|email| acme_contact_usable(email))
        .map(|email| format!("mailto:{email}"));
    let contact_refs: Vec<&str> = contact.iter().map(|s| s.as_str()).collect();

    let new_account = instant_acme::NewAccount {
        contact: &contact_refs,
        terms_of_service_agreed: true,
        only_return_existing: false,
    };

    let (account, credentials) = Account::builder()
        .map_err(|e| AppError::Internal(format!("Failed to create account builder: {e}")))?
        .create(&new_account, ssl_config.acme_directory_url.clone(), None)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to create ACME account: {e}")))?;

    // Save credentials for reuse.
    let parent = Path::new(&account_path).parent().unwrap();
    create_dir_all(parent).await?;

    let creds_json = serde_json::to_string_pretty(&credentials)
        .map_err(|e| AppError::Internal(format!("Failed to serialize ACME credentials: {e}")))?;
    sudo_install_private_file(&account_path, creds_json.as_bytes())
        .await
        .map_err(|e| AppError::Io(format!("Failed to write ACME account: {e}")))?;

    Ok(account)
}

/// Request a certificate for a domain via ACME HTTP-01 challenge.
pub async fn request_certificate(
    domain: &str,
    ssl_config: &SslConfig,
) -> Result<CertificateResult, AppError> {
    // MiraServe variant: a name MiraServe does not serve gets 421 on the
    // challenge. Nginx answers the challenge for any name (its default
    // server); here every name of the order that has no site block —
    // `mail.<domain>`, a name being set up — gets a challenge-only block for
    // the time of the order.
    if !crate::services::webserver::is_miraserve() {
        return request_certificate_inner(domain, ssl_config).await;
    }
    let names: Vec<String> = domain.split(',').map(|d| d.trim().to_ascii_lowercase()).filter(|d| !d.is_empty()).collect();
    // Checked BEFORE they go into MiraServe's configuration.
    if let Some(bad) = names.iter().find(|n| !is_valid_acme_dns_name(n)) {
        return Err(AppError::Validation(format!("'{bad}' is not a name a certificate can be requested for")));
    }
    if crate::services::webserver::miraserve::add_acme_hosts(&names).await? {
        crate::services::nginx::reload_nginx().await?;
    }
    let result = request_certificate_inner(domain, ssl_config).await;
    let _ = crate::services::webserver::miraserve::remove_acme_hosts(&names).await;
    result
}

async fn request_certificate_inner(
    domain: &str,
    ssl_config: &SslConfig,
) -> Result<CertificateResult, AppError> {
    tracing::info!(domain, "Starting ACME certificate request");

    // Support comma-separated domain list for multi-SAN certs.
    // e.g. "panel.example.com,webmail.example.com"
    let mut domains = Vec::new();
    for candidate in domain.split(',') {
        let candidate = candidate.trim().to_ascii_lowercase();
        if candidate.is_empty() {
            continue;
        }
        if !is_valid_acme_dns_name(&candidate) {
            return Err(AppError::Validation(format!(
                "Invalid domain in certificate request: {candidate}"
            )));
        }
        if !domains.contains(&candidate) {
            domains.push(candidate);
        }
    }
    if domains.is_empty() || domains.len() > 20 {
        return Err(AppError::Validation(
            "Certificate request must contain 1-20 unique DNS names".to_owned(),
        ));
    }
    let primary_domain = domains
        .first()
        .cloned()
        .unwrap_or_else(|| domain.to_owned());

    let account = get_or_create_account(ssl_config).await?;

    // Create order
    let identifiers: Vec<Identifier> = domains.iter().map(|d| Identifier::Dns(d.clone())).collect();
    let mut order = account
        .new_order(&NewOrder::new(&identifiers))
        .await
        .map_err(|e| AppError::Internal(format!("Failed to create ACME order: {e}")))?;

    {
        let state = order.state();
        if let OrderStatus::Invalid = state.status {
            return Err(AppError::Internal("ACME order is invalid".to_owned()));
        }
    }

    // Track challenge tokens for cleanup
    let mut challenge_tokens: Vec<String> = Vec::new();

    // Process authorizations using the stream-like API
    {
        let mut authz_iter = order.authorizations();
        while let Some(authz_result) = authz_iter.next().await {
            let mut authz = authz_result
                .map_err(|e| AppError::Internal(format!("Failed to get authorization: {e}")))?;

            // Skip already-valid authorizations
            if authz.status == instant_acme::AuthorizationStatus::Valid {
                continue;
            }
            let authorization_domain = authz.identifier().to_string();

            // Find HTTP-01 challenge
            let mut challenge = authz
                .challenge(ChallengeType::Http01)
                .ok_or_else(|| AppError::Internal("No HTTP-01 challenge available".to_owned()))?;

            // Get key authorization and token
            let key_auth = challenge.key_authorization();
            let token = challenge.token.clone();

            // Sanitize token to prevent path traversal
            if token.contains('/') || token.contains('\\') || token.contains("..") {
                return Err(AppError::Internal(
                    "ACME token contains unsafe characters".to_owned(),
                ));
            }

            // Write challenge token file (using sudo — panel runs as non-root)
            write_challenge(&ssl_config.acme_challenge_dir, &token, key_auth.as_str())
                .await
                .map_err(|e| AppError::Io(format!("Failed to write ACME challenge token: {e}")))?;

            challenge_tokens.push(token.clone());
            tracing::info!(%token, domain = %primary_domain, "ACME challenge token written");

            // Self-check: verify the challenge file is reachable via HTTP before
            // telling Let's Encrypt it's ready. This prevents failures when Nginx
            // hasn't finished its graceful restart after a new vhost was created.
            let check_url = format!("http://127.0.0.1/.well-known/acme-challenge/{token}");
            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(5))
                .build()
                .unwrap_or_default();
            // MiraServe variant: port 80 redirects to HTTPS, where the site
            // answers with the placeholder certificate until this request
            // succeeds. Let's Encrypt accepts that; so must this self-check,
            // which asks this machine (127.0.0.1:443) under the site's name.
            let (check_url, client) = if crate::services::webserver::is_miraserve() {
                (
                    format!("https://{authorization_domain}/.well-known/acme-challenge/{token}"),
                    reqwest::Client::builder()
                        .timeout(std::time::Duration::from_secs(5))
                        .danger_accept_invalid_certs(true)
                        .resolve(&authorization_domain, std::net::SocketAddr::from(([127, 0, 0, 1], 443)))
                        .build()
                        .unwrap_or_default(),
                )
            } else {
                (check_url, client)
            };

            let mut reachable = false;
            for attempt in 1..=15 {
                match client
                    .get(&check_url)
                    .header("Host", &authorization_domain)
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        tracing::info!(attempt, domain = %authorization_domain, "ACME challenge self-check passed");
                        reachable = true;
                        break;
                    }
                    Ok(resp) => {
                        tracing::warn!(attempt, status = %resp.status(), domain = %authorization_domain, "ACME challenge self-check failed, retrying");
                    }
                    Err(e) => {
                        tracing::warn!(attempt, error = %e, domain = %authorization_domain, "ACME challenge self-check error, retrying");
                    }
                }
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }

            if !reachable {
                // Clean up challenge tokens before failing (using sudo)
                for t in &challenge_tokens {
                    let _ = remove_challenge(&ssl_config.acme_challenge_dir, t).await;
                }
                return Err(AppError::Internal(format!(
                    "ACME challenge file not reachable at http://{authorization_domain}/.well-known/acme-challenge/{token} — \
                     web server may not be serving the domain yet. Try again in a few seconds."
                )));
            }

            // Tell ACME server the challenge is ready
            challenge
                .set_ready()
                .await
                .map_err(|e| AppError::Internal(format!("Failed to set challenge ready: {e}")))?;
        }
    }

    // Poll for order readiness using RetryPolicy
    let retry = RetryPolicy::default();
    order
        .poll_ready(&retry)
        .await
        .map_err(|e| AppError::Internal(format!("ACME order validation failed: {e}")))?;

    // Generate private key + CSR
    let key_pair = KeyPair::generate()
        .map_err(|e| AppError::Internal(format!("Failed to generate key pair: {e}")))?;

    let mut params = CertificateParams::new(domains.clone())
        .map_err(|e| AppError::Internal(format!("Failed to create cert params: {e}")))?;
    params.distinguished_name = DistinguishedName::new();

    let csr = params
        .serialize_request(&key_pair)
        .map_err(|e| AppError::Internal(format!("Failed to generate CSR: {e}")))?;

    // Finalize order with CSR
    order
        .finalize_csr(csr.der())
        .await
        .map_err(|e| AppError::Internal(format!("Failed to finalize ACME order: {e}")))?;

    // Poll until certificate is available
    let cert_chain_pem = order
        .poll_certificate(&retry)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to get certificate: {e}")))?;

    // Write certificate and key files.
    let cert_dir = format!("{}/{primary_domain}", ssl_config.cert_base_dir);
    create_dir_all(Path::new(&cert_dir)).await?;

    let cert_path = format!("{cert_dir}/fullchain.pem");
    let key_path = format!("{cert_dir}/privkey.pem");

    sudo_write_file(&cert_path, cert_chain_pem.as_bytes())
        .await
        .map_err(|e| AppError::Io(format!("Failed to write certificate: {e}")))?;

    sudo_install_private_file(&key_path, key_pair.serialize_pem().as_bytes())
        .await
        .map_err(|e| AppError::Io(format!("Failed to write private key: {e}")))?;

    // Clean up challenge files.
    for token in &challenge_tokens {
        let challenge_path = format!("{}/{token}", ssl_config.acme_challenge_dir);
        if let Err(error) = remove_challenge(&ssl_config.acme_challenge_dir, token).await {
            tracing::warn!(
                %challenge_path,
                %error,
                "Failed to run ACME challenge cleanup"
            );
        }
    }

    // Parse certificate to get validity dates
    let (valid_from, valid_until) = parse_cert_dates(&cert_chain_pem)?;

    tracing::info!(domain, %cert_path, "ACME certificate issued successfully");

    Ok(CertificateResult {
        cert_path,
        key_path,
        valid_from,
        valid_until,
        issuer: "letsencrypt".to_owned(),
    })
}

fn is_valid_acme_dns_name(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && !name.starts_with('.')
        && !name.ends_with('.')
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// Parse PEM certificate to extract validity dates.
pub fn parse_cert_dates(pem_data: &str) -> Result<(DateTime<Utc>, DateTime<Utc>), AppError> {
    let pem_parsed = pem::parse(pem_data.as_bytes())
        .map_err(|e| AppError::Internal(format!("Failed to parse PEM: {e}")))?;

    let (_, cert) = x509_parser::parse_x509_certificate(pem_parsed.contents())
        .map_err(|e| AppError::Internal(format!("Failed to parse X.509 certificate: {e}")))?;

    let valid_from = cert.validity().not_before.to_datetime();
    let valid_until = cert.validity().not_after.to_datetime();

    Ok((
        DateTime::from_timestamp(valid_from.unix_timestamp(), 0).unwrap_or_else(Utc::now),
        DateTime::from_timestamp(valid_until.unix_timestamp(), 0).unwrap_or_else(Utc::now),
    ))
}

/// Parse PEM certificate to extract subject, issuer, SANs, and validity.
pub fn parse_cert_info(
    pem_data: &str,
) -> Result<(String, String, Vec<String>, DateTime<Utc>, DateTime<Utc>), AppError> {
    let pem_parsed = pem::parse(pem_data.as_bytes())
        .map_err(|e| AppError::Internal(format!("Failed to parse PEM: {e}")))?;

    let (_, cert) = x509_parser::parse_x509_certificate(pem_parsed.contents())
        .map_err(|e| AppError::Internal(format!("Failed to parse X.509 certificate: {e}")))?;

    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();

    // Extract SANs
    let sans = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|ext| {
            ext.value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    x509_parser::extensions::GeneralName::DNSName(dns) => Some(dns.to_string()),
                    _ => None,
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let valid_from = cert.validity().not_before.to_datetime();
    let valid_until = cert.validity().not_after.to_datetime();

    Ok((
        subject,
        issuer,
        sans,
        DateTime::from_timestamp(valid_from.unix_timestamp(), 0).unwrap_or_else(Utc::now),
        DateTime::from_timestamp(valid_until.unix_timestamp(), 0).unwrap_or_else(Utc::now),
    ))
}

#[cfg(test)]
mod tests {
    /// A private key replaces the old file with a NEW inode that
    /// is 0600 from the start; a descriptor opened on the old (0644) file
    /// never sees the new key.
    #[tokio::test]
    async fn private_files_are_new_0600_inodes() {
        use std::io::Read;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("privkey.pem");
        std::fs::write(&path, b"OLD KEY").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let old_inode = std::fs::metadata(&path).unwrap().ino();
        let mut held = std::fs::File::open(&path).unwrap();

        super::sudo_install_private_file(path.to_str().unwrap(), b"NEW KEY").await.unwrap();

        let meta = std::fs::metadata(&path).unwrap();
        assert_ne!(meta.ino(), old_inode);
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read(&path).unwrap(), b"NEW KEY");
        let mut seen = String::new();
        held.read_to_string(&mut seen).unwrap();
        assert_eq!(seen, "OLD KEY");
        // No staging file left behind.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn acme_contact_rejects_ip_and_reserved_domains() {
        use super::acme_contact_usable;
        assert!(acme_contact_usable("ops@example.net"));
        assert!(!acme_contact_usable("admin@192.168.1.55"));
        assert!(!acme_contact_usable("admin@[2001:db8::1]"));
        assert!(!acme_contact_usable("admin@host.example.com"));
        assert!(!acme_contact_usable("admin@localhost"));
        assert!(!acme_contact_usable("nodomain"));
    }

    use super::*;

    #[test]
    fn acme_dns_names_are_strict() {
        assert!(is_valid_acme_dns_name("panel.example.com"));
        assert!(is_valid_acme_dns_name("xn--bcher-kva.example"));
        assert!(!is_valid_acme_dns_name("localhost"));
        assert!(!is_valid_acme_dns_name("panel.example.com/../../etc"));
        assert!(!is_valid_acme_dns_name("panel.example.com\nreturn"));
        assert!(!is_valid_acme_dns_name("panel..example.com"));
    }
}

#[cfg(test)]
mod acme_token_tests {
    /// MiraServe answers an HTTP-01 token file only when it holds
    /// exactly `<token>.<43-character base64url thumbprint>`: the root
    /// helper's `acme-token put` accepts that (with or without one line end)
    /// and nothing else.
    fn put(token: &str, content: &[u8]) -> bool {
        use std::io::Write;
        let (script, prefix) = crate::sudo::helper_paths();
        let mut child = std::process::Command::new("python3")
            .arg("-I")
            .arg(script)
            .args(["acme-token", "put", token])
            .env("AMIRA_ROOTFS_DRYRUN", "1")
            .env("AMIRA_ROOTFS_PREFIX", prefix)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(content).unwrap();
        child.wait().unwrap().success()
    }

    #[test]
    fn a_token_file_is_exactly_the_key_authorisation() {
        let token = "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0";
        let thumb = "9jg46WB3rR_AHD-EBXdN7cBkH1WOu0tA3M9fm21mqTI";
        assert_eq!(thumb.len(), 43);
        let good = format!("{token}.{thumb}");
        assert!(put(token, good.as_bytes()));
        assert!(put(token, format!("{good}\n").as_bytes()));
        for bad in [
            format!("{token}.{}", &thumb[..42]),
            format!("{token}.{thumb}x"),
            format!("other.{thumb}"),
            format!("{{\"token\":\"{token}\",\"thumbprint\":\"{thumb}\"}}"),
            format!("{token}.{thumb} extra"),
            format!("{token}.{}", thumb.replace('_', "/")),
        ] {
            assert!(!put(token, bad.as_bytes()), "{bad}");
        }
        assert!(!put("../x", good.as_bytes()));
    }
}
