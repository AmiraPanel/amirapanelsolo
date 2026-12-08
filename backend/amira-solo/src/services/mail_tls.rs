//! Deploy TLS certificates to the mail stack (Dovecot + Postfix).
//!
//! The installer ships Dovecot/Postfix pointing at the self-signed panel
//! certificate, which makes every mail client (Apple Mail, Outlook, ...) warn
//! about an untrusted server. Once ACME issues a real certificate for
//! `mail.<apex>`, this module points both daemons at the issued files in the
//! Solo certificate store and reloads them. Configuration is written through
//! already-whitelisted sudo commands only (`tee`, `postconf`, `systemctl`).

use crate::error::AppError;
use tokio::io::AsyncWriteExt;

const DOVECOT_TLS_DROPIN: &str = "/etc/dovecot/amira-tls.conf";
const DOVECOT_MAIN_CONF: &str = "/etc/dovecot/dovecot.conf";
const POSTFIX_MAIN_CF: &str = "/etc/postfix/main.cf";

/// Whether a mail daemon is installed (its main configuration exists). An
/// unreadable answer counts as installed.
async fn installed(main_conf: &str) -> bool {
    tokio::fs::try_exists(main_conf).await.unwrap_or(true)
}

/// Whether a unit is running (`systemctl is-active` needs no privileges).
async fn active(unit: &str) -> bool {
    tokio::process::Command::new("systemctl")
        .args(["is-active", "--quiet", unit])
        .status()
        .await
        .is_ok_and(|status| status.success())
}

/// What one daemon needs from a deploy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DaemonStep {
    /// Not installed: nothing to configure.
    Skip,
    /// Installed but stopped: configure; it reads the files when it starts.
    Configure,
    /// Running: configure and reload (a failed reload is an error).
    ConfigureAndReload,
}

fn daemon_step(installed: bool, active: bool) -> DaemonStep {
    match (installed, active) {
        (false, _) => DaemonStep::Skip,
        (true, false) => DaemonStep::Configure,
        (true, true) => DaemonStep::ConfigureAndReload,
    }
}

/// Write `content` to a root-owned path via `sudo tee` (whitelisted).
async fn sudo_tee(dest: &str, content: &str, append: bool) -> Result<(), AppError> {
    let mut cmd = crate::sudo::Sudo::new();
    cmd.arg("tee");
    if append {
        cmd.arg("-a");
    }
    cmd.arg("--")
        .arg(dest)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| AppError::SystemCommand(format!("spawn sudo tee {dest}: {e}")))?;
    child
        .stdin
        .take()
        .ok_or_else(|| AppError::SystemCommand("sudo tee stdin unavailable".to_owned()))?
        .write_all(content.as_bytes())
        .await
        .map_err(|e| AppError::SystemCommand(format!("write to sudo tee {dest}: {e}")))?;
    let out = child
        .wait_with_output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("sudo tee {dest}: {e}")))?;
    if !out.status.success() {
        return Err(AppError::SystemCommand(format!(
            "sudo tee {dest} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(())
}

async fn run_sudo(args: &[&str]) -> Result<(), AppError> {
    let out = crate::sudo::Sudo::new()
        .args(args)
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("sudo {}: {e}", args.join(" "))))?;
    if !out.status.success() {
        return Err(AppError::SystemCommand(format!(
            "sudo {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(())
}

/// Point Dovecot and Postfix at the issued certificate/key and reload both.
///
/// `cert_path`/`key_path` are files in the Solo certificate store; both
/// daemons read TLS material as root at (re)load time, so the amira-owned
/// 0600 private key stays private.
pub async fn deploy_mail_tls(cert_path: &str, key_path: &str) -> Result<(), AppError> {
    let dovecot = daemon_step(installed(DOVECOT_MAIN_CONF).await, active("dovecot").await);
    let postfix = daemon_step(installed(POSTFIX_MAIN_CF).await, active("postfix").await);

    if dovecot != DaemonStep::Skip {
        // Dovecot: drop-in that overrides the installer's self-signed defaults.
        let dropin = format!(
            "# Managed by Amira Solo — real mail TLS certificate (do not edit).\n\
             ssl_cert = <{cert_path}\n\
             ssl_key = <{key_path}\n"
        );
        sudo_tee(DOVECOT_TLS_DROPIN, &dropin, false).await?;

        // Ensure the main config includes the drop-in. New installs ship the
        // include; older installs get it appended once (later settings win in
        // Dovecot, so appending at the end is the correct override position).
        let main_conf = tokio::fs::read_to_string(DOVECOT_MAIN_CONF)
            .await
            .unwrap_or_default();
        if !main_conf.contains("amira-tls.conf") {
            sudo_tee(
                DOVECOT_MAIN_CONF,
                "\n# Real mail TLS certificate override (managed by Amira Solo)\n!include_try /etc/dovecot/amira-tls.conf\n",
                true,
            )
            .await?;
        }
    }

    if postfix != DaemonStep::Skip {
        // Postfix: postconf is whitelisted and idempotent.
        run_sudo(&[
            "postconf",
            "-e",
            &format!("smtpd_tls_cert_file = {cert_path}"),
            &format!("smtpd_tls_key_file = {key_path}"),
        ])
        .await?;
    }

    // A stopped daemon reads the files when it starts.
    if dovecot == DaemonStep::ConfigureAndReload {
        run_sudo(&["/usr/bin/systemctl", "reload", "dovecot"]).await?;
    }
    if postfix == DaemonStep::ConfigureAndReload {
        run_sudo(&["/usr/bin/systemctl", "reload", "postfix"]).await?;
    }
    tracing::info!(%cert_path, ?dovecot, ?postfix, "mail TLS certificate deployed to Dovecot + Postfix");
    Ok(())
}

/// The self-signed certificate the installer ships (fallback only).
const SELF_SIGNED_CERT: &str = "/opt/amira-solo/ssl/panel.crt";

/// A certificate the mail stack can use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailCert {
    /// Host name mail clients should use (the certificate's name).
    pub hostname: String,
    pub cert_path: String,
    pub key_path: String,
}

/// Candidate host names in order of preference: `mail.<apex>` (what Postfix
/// announces), then the panel host name — its Let's Encrypt certificate is
/// always there after the setup wizard, so mail clients that use it get a
/// trusted certificate even when `mail.<apex>` points elsewhere.
pub fn candidate_hostnames(panel_hostname: &str) -> Vec<String> {
    let host = panel_hostname.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return Vec::new();
    }
    let (apex, _) = crate::services::dns::extract_apex_domain(&host);
    let mut names = vec![format!("mail.{apex}")];
    if !names.contains(&host) {
        names.push(host);
    }
    names
}

/// First candidate whose certificate + key exist in the store and whose
/// certificate is still valid. `None` = keep the self-signed fallback.
pub async fn select_mail_certificate(cert_base_dir: &str, panel_hostname: &str) -> Option<MailCert> {
    let base = cert_base_dir.trim_end_matches('/');
    for name in candidate_hostnames(panel_hostname) {
        let cert_path = format!("{base}/{name}/fullchain.pem");
        let key_path = format!("{base}/{name}/privkey.pem");
        let Ok(pem) = tokio::fs::read_to_string(&cert_path).await else {
            continue;
        };
        if tokio::fs::metadata(&key_path).await.is_err() {
            continue;
        }
        match crate::services::letsencrypt::parse_cert_dates(&pem) {
            Ok((_, valid_until)) if valid_until > chrono::Utc::now() => {
                return Some(MailCert { hostname: name, cert_path, key_path });
            }
            _ => continue,
        }
    }
    None
}

/// The certificate Dovecot is configured with right now (from the drop-in;
/// the installer default otherwise).
async fn current_dovecot_cert() -> String {
    let dropin = tokio::fs::read_to_string(DOVECOT_TLS_DROPIN).await.unwrap_or_default();
    dropin_cert_path(&dropin).unwrap_or_else(|| SELF_SIGNED_CERT.to_owned())
}

fn dropin_cert_path(dropin: &str) -> Option<String> {
    dropin.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("ssl_cert")?.trim_start();
        let rest = rest.strip_prefix('=')?.trim_start();
        Some(rest.strip_prefix('<').unwrap_or(rest).trim().to_owned())
    })
}

/// The certificate Postfix's smtpd uses (`postconf -h` needs no privileges).
async fn current_postfix_cert() -> Option<String> {
    let out = tokio::process::Command::new("/usr/sbin/postconf")
        .args(["-h", "smtpd_tls_cert_file"])
        .output()
        .await
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// Make Dovecot (IMAP/POP3) and Postfix (25/465/587) serve the best trusted
/// certificate there is. Runs at panel start (via the first SSL-renewer
/// cycle — this heals installs whose wizard predates mail TLS, or whose
/// `mail.<apex>` never pointed here) and after every renewal. Deploys when
/// the configured file differs from the chosen one, or when `renewed` (same
/// path, new contents — the daemons only read certificates at (re)load).
pub async fn ensure_mail_tls(
    cert_base_dir: &str,
    panel_hostname: &str,
    renewed: bool,
) -> Result<Option<MailCert>, AppError> {
    let Some(chosen) = select_mail_certificate(cert_base_dir, panel_hostname).await else {
        return Ok(None);
    };
    let dovecot = current_dovecot_cert().await;
    let postfix = current_postfix_cert().await;
    // A daemon that is not installed has nothing to be out of date with.
    let up_to_date = (dovecot == chosen.cert_path || !installed(DOVECOT_MAIN_CONF).await)
        && (postfix.as_deref() == Some(chosen.cert_path.as_str()) || !installed(POSTFIX_MAIN_CF).await);
    if !up_to_date || renewed {
        tracing::info!(hostname = %chosen.hostname, %dovecot, ?postfix, renewed, "Deploying mail TLS certificate");
        deploy_mail_tls(&chosen.cert_path, &chosen.key_path).await?;
    }
    Ok(Some(chosen))
}

/// Host name mail clients should use for IMAP/SMTP: the name on the
/// certificate the mail stack serves, or `mail.<apex>` when it has none yet.
pub async fn mail_client_hostname(cert_base_dir: &str, panel_hostname: &str) -> Option<String> {
    if let Some(cert) = select_mail_certificate(cert_base_dir, panel_hostname).await {
        return Some(cert.hostname);
    }
    candidate_hostnames(panel_hostname).into_iter().next()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_daemon_is_configured_if_installed_and_reloaded_if_running() {
        assert_eq!(daemon_step(false, false), DaemonStep::Skip);
        assert_eq!(daemon_step(false, true), DaemonStep::Skip);
        assert_eq!(daemon_step(true, false), DaemonStep::Configure);
        assert_eq!(daemon_step(true, true), DaemonStep::ConfigureAndReload);
    }

    #[test]
    fn mail_hostname_first_then_panel_hostname() {
        assert_eq!(
            candidate_hostnames("solo.example.net"),
            vec!["mail.example.net".to_owned(), "solo.example.net".to_owned()]
        );
        assert_eq!(candidate_hostnames("mail.example.com"), vec!["mail.example.com".to_owned()]);
        assert!(candidate_hostnames(" ").is_empty());
    }

    #[test]
    fn reads_cert_path_from_dropin() {
        let dropin = "# Managed\nssl_cert = </opt/amira-solo/ssl/certs/a/fullchain.pem\nssl_key = </x\n";
        assert_eq!(
            dropin_cert_path(dropin).as_deref(),
            Some("/opt/amira-solo/ssl/certs/a/fullchain.pem")
        );
        assert_eq!(dropin_cert_path(""), None);
    }
}
