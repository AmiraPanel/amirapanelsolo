//! Fixes the Security Checkup can apply — only on an admin's explicit
//! request (UI confirmation dialog, or the MCP tool's confirm step), never
//! from the daily schedule.
//!
//! Each fix is safe and reversible, and its offer (see [`super::checks`])
//! spells out exactly what changes and how to undo it. Before applying, the
//! check is evaluated again: the fix runs only if the check still offers it
//! and its preconditions (for SSH: root still has a working key login) still
//! hold. The caller audit-logs the fix and re-runs the check.

use uuid::Uuid;

use super::checks::{self, Probes};
use super::CheckupContext;
use crate::error::AppError;

/// Every fix id a check may offer.
#[cfg_attr(not(test), allow(dead_code))]
pub const FIX_IDS: &[&str] = &[
    "unattended_upgrades",
    "ssh_root_login",
    "ssh_password_auth",
    "ssh_hardening",
    "ufw_enable",
    "fail2ban_restart",
    "waf_enable",
    "clamav_update",
    "php_harden",
];

/// Who applies a fix.
#[derive(Debug, Clone)]
pub struct Actor {
    pub id: Uuid,
    #[allow(dead_code)]
    pub role: String,
}

/// What a fix did.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Applied {
    pub fix_id: String,
    pub message: String,
}

/// The fix `check_id` offers right now (evaluated fresh), or why there is
/// none. Used for the preview and before applying.
pub async fn current_offer(
    ctx: &CheckupContext,
    check_id: &str,
) -> Result<super::FixOffer, AppError> {
    let def = checks::find(check_id).ok_or(AppError::NotFound)?;
    let probes = Probes::default();
    let outcome = checks::evaluate(def, ctx, &probes).await;
    match outcome.fix {
        Some(fix) if outcome.status.is_finding() => Ok(fix),
        _ if outcome.status == super::Status::Pass => Err(AppError::Validation(format!(
            "Nothing to fix: \"{}\" passes now ({}).",
            def.title, outcome.finding
        ))),
        _ => Err(AppError::Validation(format!(
            "\"{}\" has no automatic fix — follow the recommendation instead.",
            def.title
        ))),
    }
}

/// [`current_offer`] for a particular admin (Solo has no fix whose
/// precondition depends on who applies it; kept for Pro's call shape).
pub async fn offer_for(
    ctx: &CheckupContext,
    check_id: &str,
    _actor: &Actor,
) -> Result<super::FixOffer, AppError> {
    current_offer(ctx, check_id).await
}

/// Apply the fix that `check_id` offers. Fails (without changing anything)
/// when the check no longer offers it or its preconditions do not hold.
pub async fn apply(
    ctx: &CheckupContext,
    check_id: &str,
    actor: &Actor,
) -> Result<Applied, AppError> {
    let offer = offer_for(ctx, check_id, actor).await?;
    if !offer.available {
        return Err(AppError::Validation(offer.blocked_reason.unwrap_or_else(
            || "This fix cannot be applied on this server right now.".to_owned(),
        )));
    }
    let message = match offer.id.as_str() {
        "unattended_upgrades" => helper_fix("unattended-upgrades", 330).await?,
        "ssh_root_login" => helper_fix("ssh-root-login", 60).await?,
        "ssh_password_auth" => helper_fix("ssh-password-auth", 60).await?,
        "ssh_hardening" => helper_fix("ssh-hardening", 60).await?,
        "ufw_enable" => ufw_enable().await?,
        "fail2ban_restart" => fail2ban_restart().await?,
        "waf_enable" => waf_enable(ctx).await?,
        "clamav_update" => clamav_update().await?,
        "php_harden" => php_harden(ctx, actor).await?,
        other => return Err(AppError::Internal(format!("unknown fix {other}"))),
    };
    Ok(Applied {
        fix_id: offer.id,
        message,
    })
}

async fn helper_fix(name: &str, secs: u64) -> Result<String, AppError> {
    let out = checks::helper(&["fix", name], secs)
        .await
        .map_err(AppError::SystemCommand)?;
    if !out.ok() {
        let msg = out
            .stderr
            .lines()
            .rev()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .map_or_else(
                || out.first_error_line(),
                |l| l.trim_start_matches("error: ").to_owned(),
            );
        return Err(AppError::SystemCommand(format!(
            "The fix was not applied: {msg}"
        )));
    }
    Ok(out
        .stdout
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("done")
        .trim_start_matches("ok: ")
        .to_owned())
}

async fn ufw_enable() -> Result<String, AppError> {
    use crate::services::firewall;
    // The panel's rule set first, so turning the firewall on cuts nothing off.
    for (port, name) in checks::PANEL_TCP_PORTS {
        firewall::allow_port(&format!("{port}/tcp"), Some(name)).await?;
    }
    firewall::allow_port("53/udp", Some("DNS UDP")).await?;
    let (from, to) = checks::CODE_EDITOR_PORTS;
    firewall::allow_port(&format!("{from}:{to}/tcp"), Some("Code-Server Sessions")).await?;
    let out = checks::sudo(&["/usr/sbin/ufw", "default", "deny", "incoming"], 30)
        .await
        .map_err(AppError::SystemCommand)?;
    if !out.ok() {
        return Err(AppError::SystemCommand(format!(
            "ufw default deny incoming failed: {}",
            out.first_error_line()
        )));
    }
    // Allows SSH on sshd's real port(s) and turns ufw on.
    firewall::enable().await?;
    Ok("The firewall is on: the panel's ports are allowed, everything else is denied.".to_owned())
}

async fn waf_enable(ctx: &CheckupContext) -> Result<String, AppError> {
    use crate::models::security::WafConfigUpdate;
    use crate::services::modsecurity;
    modsecurity::update_config(
        &ctx.db,
        WafConfigUpdate {
            enabled: Some(true),
            paranoia_level: None,
            disabled_rules: None,
        },
    )
    .await?;
    modsecurity::require_module().await?;
    modsecurity::generate_config(&ctx.db).await?;
    modsecurity::apply_to_sites(&ctx.db, &ctx.paths, true).await?;
    Ok("The web application firewall is on for every site.".to_owned())
}

async fn clamav_update() -> Result<String, AppError> {
    for args in [
        ["/usr/bin/systemctl", "enable", "--now", "clamav-freshclam"].as_slice(),
        ["/usr/bin/systemctl", "restart", "clamav-freshclam"].as_slice(),
    ] {
        let out = checks::sudo(args, 60)
            .await
            .map_err(AppError::SystemCommand)?;
        if !out.ok() {
            return Err(AppError::SystemCommand(format!(
                "{} failed: {}",
                args[1..].join(" "),
                out.first_error_line()
            )));
        }
    }
    Ok("The virus definitions updater (clamav-freshclam) restarted; new definitions arrive within a few minutes.".to_owned())
}

/// Validate fail2ban's configuration, then enable and restart it (Solo:
/// existing `fail2ban-client *` and `systemctl` sudo rules, no helper).
async fn fail2ban_restart() -> Result<String, AppError> {
    let test = checks::sudo(&["/usr/bin/fail2ban-client", "-t"], 60)
        .await
        .map_err(AppError::SystemCommand)?;
    if !test.ok() {
        return Err(AppError::SystemCommand(format!(
            "fail2ban rejects its configuration, nothing was restarted: {}",
            test.first_error_line()
        )));
    }
    for args in [
        ["/usr/bin/systemctl", "enable", "fail2ban"].as_slice(),
        ["/usr/bin/systemctl", "restart", "fail2ban"].as_slice(),
    ] {
        let out = checks::sudo(args, 60).await.map_err(AppError::SystemCommand)?;
        if !out.ok() {
            return Err(AppError::SystemCommand(format!(
                "{} failed: {}",
                args[1..].join(" "),
                out.first_error_line()
            )));
        }
    }
    for _ in 0..20 {
        if checks::sudo(&["/usr/bin/fail2ban-client", "ping"], 10).await.is_ok_and(|o| o.ok()) {
            return Ok("fail2ban restarted.".to_owned());
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    Err(AppError::SystemCommand("fail2ban did not come back after the restart (journalctl -u fail2ban)".to_owned()))
}

/// Turn PHP Hardening back on for every account that opted out.
async fn php_harden(ctx: &CheckupContext, actor: &Actor) -> Result<String, AppError> {
    let o = crate::services::php_hardening::overview(&ctx.db).await?;
    let mut done = Vec::new();
    for a in o.accounts.iter().filter(|a| !a.php_hardened) {
        crate::services::php_hardening::set(&ctx.db, a.account_id, true, Some(actor.id)).await?;
        done.push(a.username.clone());
    }
    Ok(if done.is_empty() {
        "PHP Hardening was already on everywhere.".to_owned()
    } else {
        format!("PHP Hardening is on again for {} (PHP-FPM reloaded).", done.join(", "))
    })
}
