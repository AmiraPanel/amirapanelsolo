//! ACME v2 (Let's Encrypt) certificate issuance via `instant-acme` + `rcgen`.

use std::borrow::Cow;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use base64::Engine as _;
use chrono::{DateTime, Utc};
use instant_acme::{
    Account, CertificateIdentifier, ChallengeType, Identifier, NewOrder, OrderStatus, RetryPolicy,
};
use rcgen::{CertificateParams, DistinguishedName, KeyPair};
use sha2::Digest as _;
use tokio::io::AsyncWriteExt;

use crate::config::{LeafKeyType, SslConfig};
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
    sudo_install_file(path, content, 0o600).await
}

/// Replace `path` with `content` as a whole: a staging file (the panel's
/// own, 0600 while written, synced) renamed over it, so a write cut short
/// (the process killed, the disk full) never leaves a truncated file where
/// a whole one was. `mode` is the final mode (0644 for a certificate
/// chain, 0600 for a secret).
pub(crate) async fn sudo_install_file(path: &str, content: &[u8], mode: u32) -> Result<(), String> {
    let temp_name = format!(".amira-acme-private-{}.tmp", uuid::Uuid::new_v4());
    let preferred_temp_path = Path::new(path)
        .parent()
        .map(|parent| parent.join(&temp_name));
    let fallback_temp_path = std::env::temp_dir().join(&temp_name);

    let (mut temp_file, temp_path) = if let Some(preferred) = preferred_temp_path {
        match open_private_staging_file(&preferred).await {
            Ok(file) => (file, preferred),
            // Only a folder the panel may not write (root's) sends the
            // staging file to the temporary folder; a full disk is an error.
            Err(e) if e.kind() != std::io::ErrorKind::PermissionDenied => {
                return Err(format!("Failed to create private staging file: {e}"));
            }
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
    if let Err(e) = temp_file.sync_all().await {
        drop(temp_file);
        let _ = tokio::fs::remove_file(&temp_path).await;
        return Err(format!("Failed to sync private staging file: {e}"));
    }
    drop(temp_file);
    if mode != 0o600 {
        if let Err(e) = tokio::fs::set_permissions(&temp_path, std::fs::Permissions::from_mode(mode)).await {
            let _ = tokio::fs::remove_file(&temp_path).await;
            return Err(format!("Failed to set the mode of the staging file: {e}"));
        }
    }

    if tokio::fs::rename(&temp_path, path).await.is_ok() {
        return Ok(());
    }

    let temp_path_string = temp_path.to_string_lossy().into_owned();
    let output = match crate::sudo::Sudo::new()
        .args(["mv", "--", &temp_path_string, path])
        .output()
        .await
    {
        Ok(output) => output,
        Err(e) => {
            let _ = tokio::fs::remove_file(&temp_path).await;
            return Err(format!("Failed to move private file into place: {e}"));
        }
    };
    if !output.status.success() {
        let _ = tokio::fs::remove_file(&temp_path).await;
        return Err(format!(
            "sudo mv to {path} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    sudo_set_mode(path, mode).await
}

async fn sudo_restrict_private_file(path: &str) -> Result<(), String> {
    sudo_set_mode(path, 0o600).await
}

async fn sudo_set_mode(path: &str, mode: u32) -> Result<(), String> {
    if tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .await
        .is_ok()
    {
        return Ok(());
    }

    let mode_arg = format!("{mode:o}");
    let output = crate::sudo::Sudo::new()
        .args(["chmod", mode_arg.as_str(), "--", path])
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
pub(crate) async fn sudo_read_file(path: &str) -> Result<String, String> {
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

// ---------------------------------------------------------------------------
// Certificate folder state
// ---------------------------------------------------------------------------
//
// Two marker files next to `fullchain.pem` / `privkey.pem`, written and
// removed through the same privileged helpers as the pair:
//
// - `.renewal-in-progress`: written before the key, removed once the
//   certificate is written. Found later, the pair may be half written.
// - `.deploy-pending`: written once the pair is complete (before the first
//   marker is removed), removed by the renewer only after every consumer
//   loaded the pair (web server reload; for a site, the database record
//   committed; for the mail and panel pairs, Dovecot/Postfix). It also
//   says "this pair is ours": an imported row may be taken over with it.

/// See the section comment: pair being written.
pub const RENEWAL_MARKER: &str = ".renewal-in-progress";
/// See the section comment: pair complete, not yet live/recorded.
pub const DEPLOY_MARKER: &str = ".deploy-pending";

/// `marker` in the folder of the certificate at `cert_path`.
#[must_use]
pub fn marker_path(cert_path: &str, marker: &str) -> String {
    Path::new(cert_path).with_file_name(marker).to_string_lossy().into_owned()
}

/// The private key next to the certificate at `cert_path`.
#[must_use]
pub fn key_path_for(cert_path: &str) -> String {
    Path::new(cert_path).with_file_name("privkey.pem").to_string_lossy().into_owned()
}

/// Whether `marker` exists next to `cert_path`. A folder the panel cannot
/// search is checked through the privileged read helper (`rootfs` has no
/// `test -e` shape for it; `cat` of the marker works).
pub async fn marker_present(cert_path: &str, marker: &str) -> bool {
    let path = marker_path(cert_path, marker);
    match tokio::fs::try_exists(&path).await {
        Ok(found) => found,
        Err(_) => sudo_read_file(&path).await.is_ok(),
    }
}

/// Write `marker` next to `cert_path`.
pub async fn set_marker(cert_path: &str, marker: &str) -> Result<(), String> {
    sudo_write_file(&marker_path(cert_path, marker), b"amira-solo certificate state\n").await
}

/// Remove `marker` next to `cert_path` (absent is fine).
pub async fn clear_marker(cert_path: &str, marker: &str) -> Result<(), String> {
    remove_file(&marker_path(cert_path, marker)).await
}

/// Whether a key and certificate form a usable pair: the certificate parses
/// and has not expired, the key parses and its public key is the
/// certificate's.
pub fn pair_matches(cert_pem: &str, key_pem: &str, now: DateTime<Utc>) -> Result<(), String> {
    validate_chain(cert_pem)?;
    let pem_parsed = pem::parse(cert_pem.as_bytes()).map_err(|e| format!("certificate: {e}"))?;
    let (_, cert) = x509_parser::parse_x509_certificate(pem_parsed.contents())
        .map_err(|e| format!("certificate: {e}"))?;
    if cert.validity().not_after.timestamp() <= now.timestamp() {
        return Err("certificate has expired".to_owned());
    }
    let key = KeyPair::from_pem(key_pem).map_err(|e| format!("private key: {e}"))?;
    if key.public_key_raw() != cert.public_key().subject_public_key.data.as_ref() {
        return Err("private key does not belong to the certificate".to_owned());
    }
    Ok(())
}

/// A whole `fullchain.pem`: one or more complete certificate blocks, each
/// parsing as a certificate. Explanatory text before a block (RFC 7468
/// §5.2, as some CAs write) is fine; a block cut off by a failed write, a
/// block of another type, stray `-----` lines or anything but whitespace
/// after the last block makes the chain invalid. Returns the number of
/// certificates.
pub fn validate_chain(text: &str) -> Result<usize, String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut rest = text;
    let mut count = 0usize;
    loop {
        let Some(start) = rest.find("-----BEGIN") else {
            if !rest.trim().is_empty() {
                return Err(format!("unexpected content after certificate {count} of the chain"));
            }
            break;
        };
        if rest[..start].contains("-----") {
            return Err(format!("unexpected content after certificate {count} of the chain"));
        }
        let block_start = &rest[start..];
        let Some(body) = block_start.strip_prefix(BEGIN) else {
            return Err(format!("block {} of the chain is not a certificate", count + 1));
        };
        let Some(end) = body.find(END) else {
            return Err(format!("certificate {} of the chain is cut off", count + 1));
        };
        if body[..end].contains("-----") {
            return Err(format!("certificate {} of the chain is cut off", count + 1));
        }
        let block_len = BEGIN.len() + end + END.len();
        let block = &block_start[..block_len];
        let parsed = pem::parse(block.as_bytes())
            .map_err(|e| format!("certificate {} of the chain: {e}", count + 1))?;
        match x509_parser::parse_x509_certificate(parsed.contents()) {
            Ok((remainder, _)) if remainder.is_empty() => {}
            Ok(_) => return Err(format!("certificate {} of the chain has trailing bytes", count + 1)),
            Err(e) => return Err(format!("certificate {} of the chain: {e}", count + 1)),
        }
        count += 1;
        rest = &block_start[block_len..];
    }
    if count == 0 {
        return Err("no certificate in the chain".to_owned());
    }
    Ok(count)
}

/// Per certificate folder lock (one process): the renewer's install of an
/// issued pair, an upload and a removal never interleave in one folder.
static FOLDER_LOCKS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<String, std::sync::Arc<tokio::sync::Mutex<()>>>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

/// Lock the folder of the certificate at `cert_path` (held until the
/// guard is dropped).
pub async fn lock_cert_folder(cert_path: &str) -> tokio::sync::OwnedMutexGuard<()> {
    let folder = Path::new(cert_path)
        .parent()
        .map_or_else(|| cert_path.to_owned(), |p| crate::sudo::normalize_path(&p.to_string_lossy()));
    let lock = {
        let mut locks = FOLDER_LOCKS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        locks.entry(folder).or_default().clone()
    };
    lock.lock_owned().await
}

/// Remove both state markers from the folder of `cert_path` (an upload or
/// removal replaces whatever issuance of ours was there). Failures are
/// logged.
pub async fn clear_markers(cert_path: &str) {
    for marker in [RENEWAL_MARKER, DEPLOY_MARKER] {
        if let Err(error) = clear_marker(cert_path, marker).await {
            tracing::error!(%cert_path, marker, %error, "Cannot remove a certificate state marker");
        }
    }
}

/// What a site's renewal was selected with; the issued pair is installed
/// only if the domain row still says so (an upload or removal while the
/// order ran wins, and the issued certificate is discarded).
pub struct InstallGuard<'a> {
    pub db: &'a sqlx::PgPool,
    pub domain_id: uuid::Uuid,
    pub issuer: Option<&'a str>,
    pub expiry: Option<DateTime<Utc>>,
}

/// The domain row as read before installing: (ssl_enabled, ssl_auto_renew,
/// ssl_issuer, ssl_expiry).
type GuardRow = (Option<bool>, Option<bool>, Option<String>, Option<DateTime<Utc>>);

/// Whether the row still matches what the renewal was selected with.
fn install_still_wanted(row: Option<&GuardRow>, issuer: Option<&str>, expiry: Option<DateTime<Utc>>) -> bool {
    row.is_some_and(|(enabled, auto_renew, row_issuer, row_expiry)| {
        *enabled == Some(true) && *auto_renew == Some(true) && row_issuer.as_deref() == issuer && *row_expiry == expiry
    })
}

/// [`pair_matches`] for the pair on disk at `cert_path` (+ `privkey.pem`).
pub async fn verify_pair_on_disk(cert_path: &str, now: DateTime<Utc>) -> Result<(), String> {
    let cert_pem = sudo_read_file(cert_path).await?;
    let key_pem = sudo_read_file(&key_path_for(cert_path)).await?;
    pair_matches(&cert_pem, &key_pem, now)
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

fn account_path(ssl_config: &SslConfig) -> String {
    format!(
        "{}/accounts/production.json",
        ssl_config.cert_base_dir.trim_end_matches("/certs")
    )
}

/// Restore the saved ACME account (use sudo cat — panel runs as non-root).
async fn load_account(account_path: &str) -> Result<Account, AppError> {
    sudo_restrict_private_file(account_path)
        .await
        .map_err(|e| AppError::Io(format!("Failed to secure ACME account: {e}")))?;
    let data = sudo_read_file(account_path)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to read ACME account: {e}")))?;
    let credentials: instant_acme::AccountCredentials =
        serde_json::from_str(&data).map_err(|e| {
            AppError::Internal(format!("Failed to parse ACME account credentials: {e}"))
        })?;
    Account::builder()
        .map_err(|e| AppError::Internal(format!("Failed to create account builder: {e}")))?
        .from_credentials(credentials)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to restore ACME account: {e}")))
}

/// The saved ACME account, or `None` when there is none yet. Never creates
/// one: the renewal-information lookups use it and must not register an
/// account on a server that has never ordered a certificate.
pub(crate) async fn load_existing_account(ssl_config: &SslConfig) -> Result<Option<Account>, AppError> {
    let account_path = account_path(ssl_config);
    if !Path::new(&account_path).exists() {
        return Ok(None);
    }
    load_account(&account_path).await.map(Some)
}

/// Load an existing ACME account or create a new one.
async fn get_or_create_account(ssl_config: &SslConfig) -> Result<Account, AppError> {
    let account_path = account_path(ssl_config);

    if Path::new(&account_path).exists() {
        return load_account(&account_path).await;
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
    request_certificate_replacing(domain, ssl_config, None, None).await
}

/// [`request_certificate`] for a renewal: `replaces` is the ARI certificate
/// id (RFC 9773 §4.1, see [`certificate_id`]) of the certificate being
/// replaced, sent as the order's `replaces` field. When the order is refused
/// with it (no ARI support, `alreadyReplaced`, an id the server does not
/// know), it is created once more without it.
///
/// With `guard`, the pair is installed only if the domain row still matches
/// it (re-read under the folder lock); otherwise the issued certificate is
/// discarded and `AppError::Conflict` returned.
pub async fn request_certificate_replacing(
    domain: &str,
    ssl_config: &SslConfig,
    replaces: Option<&str>,
    guard: Option<&InstallGuard<'_>>,
) -> Result<CertificateResult, AppError> {
    // MiraServe variant: a name MiraServe does not serve gets 421 on the
    // challenge. Nginx answers the challenge for any name (its default
    // server); here every name of the order that has no site block —
    // `mail.<domain>`, a name being set up — gets a challenge-only block for
    // the time of the order.
    if !crate::services::webserver::is_miraserve() {
        return request_certificate_inner(domain, ssl_config, replaces, guard).await;
    }
    let names: Vec<String> = domain.split(',').map(|d| d.trim().to_ascii_lowercase()).filter(|d| !d.is_empty()).collect();
    // Checked BEFORE they go into MiraServe's configuration.
    if let Some(bad) = names.iter().find(|n| !is_valid_acme_dns_name(n)) {
        return Err(AppError::Validation(format!("'{bad}' is not a name a certificate can be requested for")));
    }
    hosts_for_order(&LiveHosts, &names).await?;
    let result = request_certificate_inner(domain, ssl_config, replaces, guard).await;
    LiveHosts.remove(&names).await;
    result
}

/// The steps that put an order's names into MiraServe's host list
/// ([`hosts_for_order`]); the live ones and a test's own.
trait OrderHosts {
    /// MiraServe could not be asked what it supports: refused.
    fn hold(&self) -> Result<(), AppError>;
    /// Added (`true`: the list changed).
    async fn add(&self, names: &[String]) -> Result<bool, AppError>;
    async fn reload(&self) -> Result<(), AppError>;
    async fn remove(&self, names: &[String]);
}

struct LiveHosts;

impl OrderHosts for LiveHosts {
    fn hold(&self) -> Result<(), AppError> {
        crate::services::webserver::refuse_while_probe_failed()
    }
    async fn add(&self, names: &[String]) -> Result<bool, AppError> {
        crate::services::webserver::miraserve::add_acme_hosts(names).await
    }
    async fn reload(&self) -> Result<(), AppError> {
        crate::services::nginx::reload_nginx().await
    }
    async fn remove(&self, names: &[String]) {
        let _ = crate::services::webserver::miraserve::remove_acme_hosts(names).await;
    }
}

/// The order's names into MiraServe's host list, served before the order.
/// While MiraServe could not be asked what it supports, refused before the
/// list is touched (nothing would be written; the caller tries again). A
/// reload that fails takes the names out again: none stays behind to skip
/// the next attempt's reload.
async fn hosts_for_order(steps: &impl OrderHosts, names: &[String]) -> Result<(), AppError> {
    steps.hold()?;
    if steps.add(names).await? {
        if let Err(e) = steps.reload().await {
            steps.remove(names).await;
            return Err(e);
        }
    }
    Ok(())
}

async fn request_certificate_inner(
    domain: &str,
    ssl_config: &SslConfig,
    replaces: Option<&str>,
    guard: Option<&InstallGuard<'_>>,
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
    let order = match replaces.and_then(parse_certificate_id) {
        Some(replaced) => match account
            .new_order(&NewOrder::new(&identifiers).replaces(replaced))
            .await
        {
            Ok(order) => Ok(order),
            Err(e) if retry_without_replaces(&e) => {
                if matches!(e, instant_acme::Error::Unsupported(_)) {
                    tracing::debug!(domain = %primary_domain, "ACME directory has no renewal information; ordering without the replaced certificate");
                } else {
                    tracing::warn!(domain = %primary_domain, error = %e, "ACME order naming the replaced certificate was refused; ordering without it");
                }
                account.new_order(&NewOrder::new(&identifiers)).await
            }
            Err(e) => Err(e),
        },
        None => account.new_order(&NewOrder::new(&identifiers)).await,
    };
    let mut order =
        order.map_err(|e| AppError::Internal(format!("Failed to create ACME order: {e}")))?;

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
                let mut req = client.get(&check_url).header("Host", &authorization_domain);
            // (The probe address as the visitor only where the one gate
            // says so: services::ip_filters::loopback_probe_header.)
            if let Some((k, v)) = crate::services::ip_filters::loopback_probe_header() {
                req = req.header(k, v);
            }
            match req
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
    let key_pair = generate_leaf_key(ssl_config.leaf_key_type)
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

    // Installing is exclusive with an upload or removal in the folder; a
    // site's settings changed while the order ran win.
    let _folder = lock_cert_folder(&cert_path).await;
    if let Some(guard) = guard {
        let row: Option<GuardRow> = sqlx::query_as(
            "SELECT ssl_enabled, ssl_auto_renew, ssl_issuer, ssl_expiry FROM domains WHERE id = $1",
        )
        .bind(guard.domain_id)
        .fetch_optional(guard.db)
        .await?;
        if !install_still_wanted(row.as_ref(), guard.issuer, guard.expiry) {
            cleanup_challenges(ssl_config, &challenge_tokens).await;
            tracing::info!(domain = %primary_domain, "The domain's SSL settings changed while the certificate was ordered; the new certificate is discarded");
            return Err(AppError::Conflict(format!(
                "the SSL settings of {primary_domain} changed while the certificate was ordered; it was not installed"
            )));
        }
    }

    // Folder state (see DEPLOY_MARKER): in progress while the pair is
    // being written, then pending deployment until the renewer has every
    // consumer load it.
    set_marker(&cert_path, RENEWAL_MARKER)
        .await
        .map_err(|e| AppError::Io(format!("Failed to write {}: {e}", marker_path(&cert_path, RENEWAL_MARKER))))?;

    sudo_install_private_file(&key_path, key_pair.serialize_pem().as_bytes())
        .await
        .map_err(|e| AppError::Io(format!("Failed to write private key: {e}")))?;

    // Replaced as a whole (staging file + rename), never truncated in place.
    sudo_install_file(&cert_path, cert_chain_pem.as_bytes(), 0o644)
        .await
        .map_err(|e| AppError::Io(format!("Failed to write certificate: {e}")))?;

    match set_marker(&cert_path, DEPLOY_MARKER).await {
        Ok(()) => {
            if let Err(error) = clear_marker(&cert_path, RENEWAL_MARKER).await {
                // The renewer verifies the pair and retries the cleanup; no
                // new order because of it.
                tracing::error!(%cert_path, %error, "Certificate written but its in-progress marker could not be removed");
            }
        }
        Err(error) => {
            // The in-progress marker stays: the renewer verifies the pair
            // and marks it pending deployment itself.
            tracing::error!(%cert_path, %error, "Certificate written but its pending-deployment marker could not be written");
        }
    }

    cleanup_challenges(ssl_config, &challenge_tokens).await;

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

/// A new private key for an ordered certificate (`[ssl] leaf_key_type`).
fn generate_leaf_key(kind: LeafKeyType) -> Result<KeyPair, rcgen::Error> {
    let algorithm = match kind {
        LeafKeyType::P384 => &rcgen::PKCS_ECDSA_P384_SHA384,
        LeafKeyType::P256 => &rcgen::PKCS_ECDSA_P256_SHA256,
    };
    KeyPair::generate_for(algorithm)
}

/// Remove the HTTP-01 answers of an order.
async fn cleanup_challenges(ssl_config: &SslConfig, challenge_tokens: &[String]) {
    for token in challenge_tokens {
        let challenge_path = format!("{}/{token}", ssl_config.acme_challenge_dir);
        if let Err(error) = remove_challenge(&ssl_config.acme_challenge_dir, token).await {
            tracing::warn!(
                %challenge_path,
                %error,
                "Failed to run ACME challenge cleanup"
            );
        }
    }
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

// ---------------------------------------------------------------------------
// ACME Renewal Information (ARI, RFC 9773)
// ---------------------------------------------------------------------------

/// The ARI certificate id (RFC 9773 §4.1) of the first certificate in
/// `pem_data`: base64url (no padding) of the Authority Key Identifier's
/// `keyIdentifier` bytes, ".", base64url of the serial number's DER content
/// bytes exactly as encoded in the certificate (a leading 0x00 included).
pub fn certificate_id(pem_data: &str) -> Result<String, String> {
    let pem_parsed = pem::parse(pem_data.as_bytes()).map_err(|e| format!("Failed to parse PEM: {e}"))?;
    let (_, cert) = x509_parser::parse_x509_certificate(pem_parsed.contents())
        .map_err(|e| format!("Failed to parse X.509 certificate: {e}"))?;
    let key_identifier = cert
        .iter_extensions()
        .find_map(|ext| match ext.parsed_extension() {
            x509_parser::extensions::ParsedExtension::AuthorityKeyIdentifier(aki) => {
                aki.key_identifier.as_ref().map(|ki| ki.0)
            }
            _ => None,
        })
        .ok_or_else(|| "certificate has no Authority Key Identifier".to_owned())?;
    Ok(encode_certificate_id(key_identifier, cert.tbs_certificate.raw_serial()))
}

fn encode_certificate_id(key_identifier: &[u8], raw_serial: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    format!("{}.{}", b64.encode(key_identifier), b64.encode(raw_serial))
}

/// A certificate id from [`certificate_id`] as instant-acme's type.
fn parse_certificate_id(id: &str) -> Option<CertificateIdentifier<'_>> {
    let (key_identifier, serial) = id.split_once('.')?;
    if key_identifier.is_empty() || serial.is_empty() || serial.contains('.') {
        return None;
    }
    Some(CertificateIdentifier {
        authority_key_identifier: Cow::Borrowed(key_identifier),
        serial: Cow::Borrowed(serial),
    })
}

/// Whether an order refused while naming the replaced certificate is worth
/// one more try without it: the server lacks ARI, refused the `replaces`
/// value itself (a 4xx problem other than a rate limit, e.g.
/// `alreadyReplaced` or an unknown id; without a status, the types
/// alreadyReplaced, malformed and unauthorized), or did not echo it back. Rate
/// limits, 5xx and transport errors are not retried: a second order would
/// only add load.
fn retry_without_replaces(error: &instant_acme::Error) -> bool {
    match error {
        instant_acme::Error::Unsupported(_) => true,
        instant_acme::Error::Api(problem) => {
            let kind = problem.r#type.as_deref().unwrap_or("");
            if kind.ends_with(":rateLimited") {
                return false;
            }
            match problem.status {
                Some(status) => (400..500).contains(&status) && status != 429,
                // instant-acme 0.8.5 does not fill `status` from the HTTP
                // response: decide on the problem types that refuse
                // `replaces` itself.
                None => [":alreadyReplaced", ":malformed", ":unauthorized"]
                    .iter()
                    .any(|suffix| kind.ends_with(suffix)),
            }
        }
        instant_acme::Error::Other(inner) => inner.to_string().starts_with("replaces field mismatch"),
        _ => false,
    }
}

/// The renewal window the CA suggests for one certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenewalWindow {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
}

/// Why a renewal-information lookup gave nothing.
#[derive(Debug)]
pub enum AriError {
    /// The ACME directory has no `renewalInfo` resource.
    Unsupported,
    /// Network, HTTP status, missing Retry-After, unparsable answer.
    Failed(String),
}

impl std::fmt::Display for AriError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported => f.write_str("the ACME directory does not offer renewal information"),
            Self::Failed(e) => f.write_str(e),
        }
    }
}

/// Ask the CA for the renewal window of the certificate `cert_id`
/// ([`certificate_id`]). Returns the window and the server's Retry-After.
/// An unauthenticated GET; nothing is ordered.
pub async fn fetch_renewal_window(
    account: &Account,
    cert_id: &str,
) -> Result<(RenewalWindow, std::time::Duration), AriError> {
    let id = parse_certificate_id(cert_id)
        .ok_or_else(|| AriError::Failed(format!("malformed certificate id {cert_id}")))?;
    let (info, retry_after) = account.renewal_info(&id).await.map_err(|e| match e {
        instant_acme::Error::Unsupported(_) => AriError::Unsupported,
        other => AriError::Failed(other.to_string()),
    })?;
    let convert = |t: i64| {
        DateTime::from_timestamp(t, 0)
            .ok_or_else(|| AriError::Failed(format!("renewal window time {t} out of range")))
    };
    let window = RenewalWindow {
        start: convert(info.suggested_window.start.unix_timestamp())?,
        end: convert(info.suggested_window.end.unix_timestamp())?,
    };
    Ok((window, retry_after))
}

/// When to renew inside a CA-suggested window: a point fixed by the
/// certificate id, `start + hash(id) mod (end - start)` (the start for an
/// empty window). Certificates sharing a window spread over it, and a
/// restart does not move the point. The renewer treats it as due once it is
/// no later than its next check (RFC 9773 §4.2), which also covers a window
/// already in the past.
pub fn ari_renewal_point(window: RenewalWindow, cert_id: &str) -> DateTime<Utc> {
    let span = (window.end - window.start).num_seconds();
    if span <= 0 {
        return window.start;
    }
    let digest = sha2::Sha256::digest(cert_id.as_bytes());
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest[..8]);
    // span > 0, so the remainder fits an i64.
    let offset = i64::try_from(u64::from_be_bytes(first) % span.unsigned_abs()).unwrap_or(0);
    window.start + chrono::Duration::seconds(offset)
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

    /// A certificate chain replaces the old file as a whole (a new inode,
    /// 0644 for the web server and the mail stack); a reader of the old file
    /// never sees a half-written chain.
    #[tokio::test]
    async fn chains_are_installed_whole_with_their_mode() {
        use std::io::Read;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fullchain.pem");
        std::fs::write(&path, b"OLD CHAIN").unwrap();
        let old_inode = std::fs::metadata(&path).unwrap().ino();
        let mut held = std::fs::File::open(&path).unwrap();

        super::sudo_install_file(path.to_str().unwrap(), b"NEW CHAIN", 0o644).await.unwrap();

        let meta = std::fs::metadata(&path).unwrap();
        assert_ne!(meta.ino(), old_inode);
        assert_eq!(meta.permissions().mode() & 0o777, 0o644);
        assert_eq!(std::fs::read(&path).unwrap(), b"NEW CHAIN");
        let mut seen = String::new();
        held.read_to_string(&mut seen).unwrap();
        assert_eq!(seen, "OLD CHAIN");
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

    #[test]
    fn leaf_keys_follow_the_configured_type() {
        let p384 = generate_leaf_key(LeafKeyType::P384).unwrap();
        assert_eq!(p384.algorithm(), &rcgen::PKCS_ECDSA_P384_SHA384);
        let p256 = generate_leaf_key(LeafKeyType::P256).unwrap();
        assert_eq!(p256.algorithm(), &rcgen::PKCS_ECDSA_P256_SHA256);
        // The CSR sent to the CA carries a P-384 key (OID 1.3.132.0.34).
        let mut params = CertificateParams::new(vec!["example.org".to_owned()]).unwrap();
        params.distinguished_name = DistinguishedName::new();
        let csr = params.serialize_request(&p384).unwrap();
        let secp384r1 = [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
        assert!(csr.der().windows(secp384r1.len()).any(|w| w == secp384r1));
        // What is written to privkey.pem is a PKCS#8 key.
        assert!(p384.serialize_pem().starts_with("-----BEGIN PRIVATE KEY-----"));
    }

    /// RFC 9773 §4.1: keyIdentifier 69:88:5B:6B:87:46:40:41:E1:B3:7B:84:7B:A0:AE:2C:DE:01:C8:D4
    /// and serial 00:87:65:43:21 give "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE".
    #[test]
    fn certificate_id_encoding_matches_rfc_9773() {
        let key_identifier = [
            0x69, 0x88, 0x5B, 0x6B, 0x87, 0x46, 0x40, 0x41, 0xE1, 0xB3, 0x7B, 0x84, 0x7B, 0xA0,
            0xAE, 0x2C, 0xDE, 0x01, 0xC8, 0xD4,
        ];
        let serial = [0x00, 0x87, 0x65, 0x43, 0x21];
        assert_eq!(
            encode_certificate_id(&key_identifier, &serial),
            "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"
        );
        let parsed = parse_certificate_id("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE").unwrap();
        assert_eq!(parsed.to_string(), "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE");
        assert!(parse_certificate_id("noseparator").is_none());
        assert!(parse_certificate_id("a.b.c").is_none());
        assert!(parse_certificate_id(".b").is_none());
    }

    /// A certificate issued by a CA with a fixed key id and a fixed serial:
    /// the id is read from the real certificate (AKI + DER serial, with
    /// the 0x00 the encoder adds before a high first byte).
    #[test]
    fn certificate_id_is_read_from_the_certificate() {
        use rcgen::{BasicConstraints, IsCa, KeyIdMethod, SerialNumber};
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_identifier_method = KeyIdMethod::PreSpecified(vec![0xC0, 0xFF, 0xEE]);
        let ca = ca_params.self_signed(&ca_key).unwrap();

        let leaf_key = generate_leaf_key(LeafKeyType::P384).unwrap();
        let mut leaf_params = CertificateParams::new(vec!["example.org".to_owned()]).unwrap();
        leaf_params.distinguished_name = DistinguishedName::new();
        leaf_params.serial_number = Some(SerialNumber::from_slice(&[0xCA, 0xFE]));
        leaf_params.use_authority_key_identifier_extension = true;
        let leaf = leaf_params.signed_by(&leaf_key, &ca, &ca_key).unwrap();
        // A full chain: the leaf comes first.
        let chain = format!("{}{}", leaf.pem(), ca.pem());
        assert_eq!(certificate_id(&chain).unwrap(), "wP_u.AMr-");

        let mut low_params = CertificateParams::new(vec!["example.org".to_owned()]).unwrap();
        low_params.serial_number = Some(SerialNumber::from_slice(&[0x01, 0x02, 0x03]));
        low_params.use_authority_key_identifier_extension = true;
        let low = low_params.signed_by(&leaf_key, &ca, &ca_key).unwrap();
        assert_eq!(certificate_id(&low.pem()).unwrap(), "wP_u.AQID");

        // Self-signed without an AKI: no id, no ARI.
        assert!(certificate_id(&ca.pem()).is_err());
        assert!(certificate_id("not a certificate").is_err());
    }

    #[test]
    fn ari_point_is_inside_the_window_and_stable() {
        let start = DateTime::parse_from_rfc3339("2027-03-11T00:00:00Z").unwrap().with_timezone(&Utc);
        let window = RenewalWindow { start, end: start + chrono::Duration::days(2) };
        let point = ari_renewal_point(window, "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE");
        assert!(point >= window.start && point < window.end, "{point}");
        // Deterministic: the same id gives the same point.
        assert_eq!(point, ari_renewal_point(window, "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"));
        // Certificates sharing a window spread over it, not all at its start.
        let points: std::collections::HashSet<_> = (0..20)
            .map(|i| ari_renewal_point(window, &format!("aki.serial{i}")))
            .collect();
        assert!(points.len() > 15);
        assert!(points.iter().all(|p| *p >= window.start && *p < window.end));
        // A degenerate window: its start.
        let empty = RenewalWindow { start, end: start };
        assert_eq!(ari_renewal_point(empty, "wP_u.AMr-"), start);
        let reversed = RenewalWindow { start, end: start - chrono::Duration::hours(1) };
        assert_eq!(ari_renewal_point(reversed, "wP_u.AMr-"), start);
    }

    #[tokio::test]
    async fn folder_markers_are_found_set_and_cleared() {
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("fullchain.pem");
        let cert_path = cert_path.to_str().unwrap();
        for marker in [RENEWAL_MARKER, DEPLOY_MARKER] {
            assert!(!marker_present(cert_path, marker).await);
            set_marker(cert_path, marker).await.unwrap();
            assert!(marker_present(cert_path, marker).await);
            clear_marker(cert_path, marker).await.unwrap();
            assert!(!marker_present(cert_path, marker).await);
            // Clearing an absent marker is fine.
            clear_marker(cert_path, marker).await.unwrap();
        }
        assert_eq!(marker_path("/c/example.org/fullchain.pem", DEPLOY_MARKER), "/c/example.org/.deploy-pending");
        assert_eq!(key_path_for("/c/example.org/fullchain.pem"), "/c/example.org/privkey.pem");
    }

    /// The root helper accepts writing and removing both markers in the
    /// production certificate store (the fallbacks when the panel cannot
    /// write the folder itself), and reading them.
    #[test]
    fn root_helper_accepts_the_marker_operations() {
        let base = "/opt/amira-solo/ssl/certs/example.org/fullchain.pem";
        for marker in [RENEWAL_MARKER, DEPLOY_MARKER] {
            let path = marker_path(base, marker);
            for argv in [
                vec!["tee", "--", path.as_str()],
                vec!["rm", "-f", "--", path.as_str()],
                vec!["cat", "--", path.as_str()],
            ] {
                let call: Vec<String> = std::iter::once(crate::sudo::ROOTFS)
                    .chain(argv)
                    .map(str::to_owned)
                    .collect();
                crate::sudo::helper_accepts_argv(&call).unwrap();
            }
        }
        // The chain's staged replacement and its mode (sudo_install_file).
        let staging = "/opt/amira-solo/ssl/certs/example.org/.amira-acme-private-0.tmp";
        for argv in [vec!["mv", "--", staging, base], vec!["chmod", "644", "--", base], vec!["chmod", "600", "--", base]] {
            let call: Vec<String> = std::iter::once(crate::sudo::ROOTFS).chain(argv).map(str::to_owned).collect();
            crate::sudo::helper_accepts_argv(&call).unwrap();
        }
    }

    #[test]
    fn a_chain_is_valid_only_when_whole() {
        let make = || {
            let key = generate_leaf_key(LeafKeyType::P256).unwrap();
            CertificateParams::new(vec!["example.org".to_owned()]).unwrap().self_signed(&key).unwrap().pem()
        };
        let (leaf, intermediate) = (make(), make());
        let chain = format!("{leaf}{intermediate}");
        assert_eq!(validate_chain(&leaf), Ok(1));
        assert_eq!(validate_chain(&chain), Ok(2));
        assert_eq!(validate_chain(&format!("\n{leaf}\n\n{intermediate}\n  \n")), Ok(2));
        // Only a line end missing at the very end: still whole.
        assert_eq!(validate_chain(chain.trim_end()), Ok(2));
        // The intermediate cut off anywhere: invalid.
        for cut in [chain.trim_end().len() - 1, chain.len() - 30, leaf.len() + 10, leaf.len() + 40] {
            assert!(validate_chain(&chain[..cut]).is_err(), "cut at {cut}");
        }
        // A BEGIN without its END, followed by a full block.
        let half = &intermediate[..intermediate.len() / 2];
        assert!(validate_chain(&format!("{leaf}{half}{intermediate}")).is_err());
        // Text after the last block, a block of another type, nothing.
        assert!(validate_chain(&format!("{chain}garbage")).is_err());
        assert!(validate_chain(&format!("{leaf}-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")).is_err());
        assert!(validate_chain("").is_err());
        assert!(validate_chain("   \n").is_err());
        // Explanatory text before blocks (RFC 7468): fine.
        let commented = format!("Subject: CN=example.org\nIssuer: R11\n{leaf}\nIntermediate (R11)\n{intermediate}\n");
        assert_eq!(validate_chain(&commented), Ok(2));
        // ... but not after the last block, and not on its own.
        assert!(validate_chain(&format!("{commented}trailing note\n")).is_err());
        assert!(validate_chain("just text\n").is_err());
        // A stray END line between blocks.
        assert!(validate_chain(&format!("{leaf}-----END CERTIFICATE-----\n{intermediate}")).is_err());
        // A comment before a cut-off block.
        assert!(validate_chain(&format!("{leaf}note\n{}", &intermediate[..intermediate.len() - 30])).is_err());
        // A block whose base64 is not a certificate.
        assert!(validate_chain("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n").is_err());
    }

    #[test]
    fn an_issued_pair_is_installed_only_if_the_row_is_unchanged() {
        let expiry = Some(Utc::now());
        let row = |enabled, auto, issuer: Option<&str>, exp| (Some(enabled), Some(auto), issuer.map(str::to_owned), exp);
        let le = Some("letsencrypt");
        assert!(install_still_wanted(Some(&row(true, true, le, expiry)), le, expiry));
        // Uploaded meanwhile (custom, auto-renew off), SSL removed, other
        // expiry, row deleted: discarded.
        assert!(!install_still_wanted(Some(&row(true, false, Some("custom"), expiry)), le, expiry));
        assert!(!install_still_wanted(Some(&row(false, true, None, None)), le, expiry));
        assert!(!install_still_wanted(Some(&row(true, true, le, Some(Utc::now() + chrono::Duration::days(1)))), le, expiry));
        assert!(!install_still_wanted(None, le, expiry));
        assert!(!install_still_wanted(Some(&(None, Some(true), le.map(str::to_owned), expiry)), le, expiry));
    }

    #[tokio::test]
    async fn folder_lock_serialises_one_folder_only() {
        let a = lock_cert_folder("/opt/amira-solo/ssl/certs/a.example/fullchain.pem").await;
        // Another folder: free.
        let _b = lock_cert_folder("/opt/amira-solo/ssl/certs/b.example/fullchain.pem").await;
        // The same folder (other spelling): waits until `a` is dropped.
        let same = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            lock_cert_folder("/opt/amira-solo/ssl/certs//a.example/privkey.pem"),
        )
        .await;
        assert!(same.is_err());
        drop(a);
        let _again = lock_cert_folder("/opt/amira-solo/ssl/certs/a.example/fullchain.pem").await;
    }

    #[test]
    fn a_pair_matches_only_its_own_unexpired_key() {
        let now = Utc::now();
        let make = |not_after| {
            let key = generate_leaf_key(LeafKeyType::P384).unwrap();
            let mut params = CertificateParams::new(vec!["example.org".to_owned()]).unwrap();
            params.not_before = rcgen::date_time_ymd(2020, 1, 1);
            params.not_after = not_after;
            let cert = params.self_signed(&key).unwrap();
            (cert.pem(), key.serialize_pem())
        };
        let (cert, key) = make(rcgen::date_time_ymd(2099, 1, 1));
        let (_, other_key) = make(rcgen::date_time_ymd(2099, 1, 1));
        assert!(pair_matches(&cert, &key, now).is_ok());
        // A full chain: the leaf comes first.
        let (ca, _) = make(rcgen::date_time_ymd(2099, 1, 1));
        assert!(pair_matches(&format!("{cert}{ca}"), &key, now).is_ok());
        assert!(pair_matches(&cert, &other_key, now).is_err());
        let (expired, expired_key) = make(rcgen::date_time_ymd(2021, 1, 1));
        assert!(pair_matches(&expired, &expired_key, now).is_err());
        // Empty or truncated files; a chain whose intermediate is cut off.
        assert!(pair_matches(&format!("{cert}{}", &ca[..ca.len() - 20]), &key, now).is_err());
        assert!(pair_matches("", &key, now).is_err());
        assert!(pair_matches(&cert[..cert.len() / 2], &key, now).is_err());
        assert!(pair_matches(&cert, "", now).is_err());
    }

    #[test]
    fn replaces_is_dropped_only_when_the_server_refused_it() {
        use instant_acme::{Error, Problem};
        let problem = |status: Option<u16>, kind: &str| {
            Error::Api(serde_json::from_value::<Problem>(serde_json::json!({
                "type": kind, "status": status, "detail": "x"
            })).unwrap())
        };
        assert!(retry_without_replaces(&Error::Unsupported("ACME renewal information (ARI)")));
        assert!(retry_without_replaces(&problem(Some(409), "urn:ietf:params:acme:error:alreadyReplaced")));
        assert!(retry_without_replaces(&problem(Some(400), "urn:ietf:params:acme:error:malformed")));
        assert!(retry_without_replaces(&problem(Some(404), "about:blank")));
        assert!(retry_without_replaces(&Error::Other("replaces field mismatch: expected Some(..), found None".into())));
        // Rate limits, server errors, transport errors: no second order.
        assert!(!retry_without_replaces(&problem(Some(429), "urn:ietf:params:acme:error:rateLimited")));
        assert!(!retry_without_replaces(&problem(Some(400), "urn:ietf:params:acme:error:rateLimited")));
        assert!(!retry_without_replaces(&problem(Some(429), "about:blank")));
        assert!(!retry_without_replaces(&problem(Some(500), "urn:ietf:params:acme:error:serverInternal")));
        assert!(!retry_without_replaces(&problem(Some(503), "about:blank")));
        // No status in the problem document (instant-acme 0.8.5): by type.
        assert!(retry_without_replaces(&problem(None, "urn:ietf:params:acme:error:alreadyReplaced")));
        assert!(retry_without_replaces(&problem(None, "urn:ietf:params:acme:error:malformed")));
        assert!(retry_without_replaces(&problem(None, "urn:ietf:params:acme:error:unauthorized")));
        assert!(!retry_without_replaces(&problem(None, "urn:ietf:params:acme:error:rateLimited")));
        assert!(!retry_without_replaces(&problem(None, "urn:ietf:params:acme:error:serverInternal")));
        assert!(!retry_without_replaces(&problem(None, "about:blank")));
        assert!(!retry_without_replaces(&Error::Str("missing Retry-After header")));
        assert!(!retry_without_replaces(&Error::Other("connection reset".into())));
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

#[cfg(test)]
mod order_host_tests {
    use super::{hosts_for_order, OrderHosts};
    use crate::error::AppError;
    use std::sync::Mutex;

    /// Records the steps; `held`: the probe failed; `reload_fails`.
    struct Fake {
        held: bool,
        reload_fails: bool,
        steps: Mutex<Vec<&'static str>>,
        listed: Mutex<bool>,
    }

    impl Fake {
        fn new(held: bool, reload_fails: bool) -> Self {
            Self { held, reload_fails, steps: Mutex::new(Vec::new()), listed: Mutex::new(false) }
        }
        fn steps(&self) -> Vec<&'static str> {
            self.steps.lock().unwrap().clone()
        }
    }

    impl OrderHosts for Fake {
        fn hold(&self) -> Result<(), AppError> {
            self.steps.lock().unwrap().push("hold");
            if self.held { Err(AppError::Unavailable("probe".into())) } else { Ok(()) }
        }
        async fn add(&self, _names: &[String]) -> Result<bool, AppError> {
            self.steps.lock().unwrap().push("add");
            *self.listed.lock().unwrap() = true;
            Ok(true)
        }
        async fn reload(&self) -> Result<(), AppError> {
            self.steps.lock().unwrap().push("reload");
            if self.reload_fails { Err(AppError::SystemCommand("reload".into())) } else { Ok(()) }
        }
        async fn remove(&self, _names: &[String]) {
            self.steps.lock().unwrap().push("remove");
            *self.listed.lock().unwrap() = false;
        }
    }

    #[tokio::test]
    async fn a_failed_probe_refuses_before_the_list_is_touched() {
        let f = Fake::new(true, false);
        assert!(hosts_for_order(&f, &["mail.example.com".into()]).await.is_err());
        assert_eq!(f.steps(), vec!["hold"], "no name added, no reload, no order");
        assert!(!*f.listed.lock().unwrap());
    }

    #[tokio::test]
    async fn a_failed_reload_takes_the_names_out_again() {
        let f = Fake::new(false, true);
        assert!(hosts_for_order(&f, &["mail.example.com".into()]).await.is_err());
        assert_eq!(f.steps(), vec!["hold", "add", "reload", "remove"]);
        assert!(!*f.listed.lock().unwrap(), "no name stays behind");
    }

    #[tokio::test]
    async fn a_working_reload_keeps_the_names_for_the_order() {
        let f = Fake::new(false, false);
        assert!(hosts_for_order(&f, &["mail.example.com".into()]).await.is_ok());
        assert_eq!(f.steps(), vec!["hold", "add", "reload"]);
    }
}
