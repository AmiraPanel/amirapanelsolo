//! SSL certificate auto-renewal task.
//!
//! A certificate is due a third of its lifetime before it expires, at most
//! `[ssl] renewal_days_before_expiry` days before ([`renewal_due`]). For
//! certificates of the panel's ACME client the CA's renewal window (ARI,
//! RFC 9773) can bring that forward, never push it back; ARI is best effort
//! and never blocks a renewal.
//!
//! Each certificate folder carries its issuance state on disk
//! (letsencrypt::RENEWAL_MARKER / DEPLOY_MARKER, see [`PairState`]): a pair
//! issued but not yet loaded by its consumers (web server, database record,
//! Dovecot/Postfix) is deployed again every cycle until they all took it,
//! without a new order.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use sqlx::PgPool;

use crate::config::{DnsConfig, PathsConfig, SslConfig};
use crate::services::acme_dns_check;
use crate::services::letsencrypt::{self, AriError, RenewalWindow, DEPLOY_MARKER, RENEWAL_MARKER};

/// Row returned by the renewal-candidates query.
#[derive(Debug, sqlx::FromRow)]
struct ExpiringDomain {
    id: uuid::Uuid,
    domain: String,
    #[allow(dead_code)]
    account_id: uuid::Uuid,
    ssl_cert_path: Option<String>,
    #[allow(dead_code)]
    ssl_key_path: Option<String>,
    ssl_issuer: Option<String>,
    ssl_expiry: Option<DateTime<Utc>>,
    /// `valid_from` of the `ssl_certificates` record matching `ssl_expiry`
    /// (fallback when the certificate file cannot be read).
    ssl_valid_from: Option<DateTime<Utc>>,
}

/// Outcome of [`site_certificate_due`].
struct SiteCheck {
    due: bool,
    /// ARI id of the certificate in the file, for the renewal order.
    cert_id: Option<String>,
    /// The certificate in the file, when it could be read and parsed.
    file: Option<FileCert>,
}

/// What the certificate file holds.
#[derive(Debug, Clone)]
struct FileCert {
    cert_path: String,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    names: Vec<String>,
}

/// What the marker files of a certificate folder say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PairState {
    /// No issuance of ours waiting: decide renewal from the certificate.
    Settled,
    /// A complete pair we issued that its consumers have not all loaded
    /// (or recorded) yet: deploy it, no new order.
    DeployPending,
    /// An issuance stopped with the pair missing, half written, mismatched
    /// or expired: issue again, without `replaces`.
    Incomplete,
}

/// The state from the markers and, when `.renewal-in-progress` is there,
/// whether the pair on disk verified ([`letsencrypt::pair_matches`]).
fn pair_state(in_progress: bool, pair_valid: bool, deploy_pending: bool) -> PairState {
    match (in_progress, pair_valid, deploy_pending) {
        (true, true, _) => PairState::DeployPending,
        (true, false, _) => PairState::Incomplete,
        (false, _, true) => PairState::DeployPending,
        (false, _, false) => PairState::Settled,
    }
}

/// Read the state of the certificate folder at `cert_path`. A verified pair
/// still marked in progress (the cleanup after writing it failed) is
/// promoted: marked pending deployment, then the in-progress marker
/// removed. Marker failures are logged and never lead to an order.
async fn resolve_pair_state(cert_path: &str, now: DateTime<Utc>) -> PairState {
    let in_progress = letsencrypt::marker_present(cert_path, RENEWAL_MARKER).await;
    let pair_valid = in_progress
        && match letsencrypt::verify_pair_on_disk(cert_path, now).await {
            Ok(()) => true,
            Err(error) => {
                tracing::warn!(%cert_path, %error, "An issuance stopped before its certificate and key were complete; issuing again");
                false
            }
        };
    let deploy_pending = !in_progress && letsencrypt::marker_present(cert_path, DEPLOY_MARKER).await;
    if in_progress && pair_valid {
        tracing::info!(%cert_path, "An issuance left a complete certificate and key behind; deploying them");
        match letsencrypt::set_marker(cert_path, DEPLOY_MARKER).await {
            Ok(()) => {
                if let Err(error) = letsencrypt::clear_marker(cert_path, RENEWAL_MARKER).await {
                    tracing::error!(%cert_path, %error, "Cannot remove the in-progress marker of a complete certificate");
                }
            }
            Err(error) => {
                tracing::error!(%cert_path, %error, "Cannot mark a complete certificate as pending deployment");
            }
        }
    }
    pair_state(in_progress, pair_valid, deploy_pending)
}

/// The certificate in the file at `cert_path` (privileged read fallback).
async fn read_file_cert(cert_path: &str) -> Result<FileCert, String> {
    let pem = letsencrypt::sudo_read_file(cert_path).await?;
    let (_, _, names, not_before, not_after) =
        letsencrypt::parse_cert_info(&pem).map_err(|e| e.to_string())?;
    Ok(FileCert { cert_path: cert_path.to_owned(), not_before, not_after, names })
}

/// A pair on disk to be loaded by the web server and then recorded.
struct Deploy<'a> {
    row: &'a ExpiringDomain,
    file: FileCert,
    key_path: String,
    /// Clear the folder's `.deploy-pending` once recorded.
    marker: bool,
}

/// Which pending-deployment markers the mail step may clear, as (mail
/// pair, panel pair). A pair's mail obligation exists only when the mail
/// stack selected it (`selects_*`), and is met when the deploy succeeded.
/// The panel pair also needs the panel vhost to have loaded it. When both
/// are one folder (`same_folder`: host name = `mail.<apex>`), its single
/// marker needs both.
fn mail_markers_to_clear(
    same_folder: bool,
    selects_mail: bool,
    selects_panel: bool,
    mail_deployed: bool,
    panel_loaded: bool,
) -> (bool, bool) {
    let mail_ok = !selects_mail || mail_deployed;
    let panel_ok = (!selects_panel || mail_deployed) && panel_loaded;
    if same_folder {
        let both = mail_ok && panel_ok;
        return (both, both);
    }
    (mail_ok, panel_ok)
}

/// Longest `renewal_days_before_expiry` used (100 years).
const MAX_RENEWAL_DAYS: u64 = 36_500;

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

    // Renewal-information state lives as long as the process.
    let mut ari = AriState::default();
    loop {
        ari.begin_cycle();
        let completed = match check_and_renew(&db, &ssl_config, &paths, dns.as_ref(), &mut ari).await {
            Ok(()) => true,
            Err(e) => {
                tracing::error!(error = %e, "SSL renewal check failed");
                false
            }
        };
        // An interrupted cycle did not look at every certificate: keep the
        // cached windows of the ones it skipped.
        ari.end_cycle(completed);
        tokio::time::sleep(interval).await;
    }
}

async fn check_and_renew(
    db: &PgPool,
    ssl_config: &SslConfig,
    _paths: &PathsConfig,
    dns: Option<&DnsConfig>,
    ari: &mut AriState,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let days = i32::try_from(ssl_config.renewal_days_before_expiry.min(MAX_RENEWAL_DAYS))
        .unwrap_or(i32::MAX);

    // Candidates only; the decision is made from each certificate file. No
    // certificate falls due more than `days` before it expires, so imported
    // ones are filtered on the stored expiry. Let's Encrypt ones are all
    // looked at: the CA's renewal window can bring them forward.
    let candidates: Vec<ExpiringDomain> = sqlx::query_as(
        r#"
        SELECT d.id, d.domain, d.account_id, d.ssl_cert_path, d.ssl_key_path,
               d.ssl_issuer, d.ssl_expiry, c.valid_from AS ssl_valid_from
        FROM domains d
        LEFT JOIN LATERAL (
            SELECT valid_from FROM ssl_certificates
            WHERE domain_id = d.id AND valid_until = d.ssl_expiry AND valid_from IS NOT NULL
            ORDER BY created_at DESC NULLS LAST
            LIMIT 1
        ) c ON true
        WHERE d.ssl_enabled = true
          AND d.ssl_auto_renew = true
          -- custom + auto-renew: a certificate the cPanel import brought
          -- along (an uploaded one has auto-renew off). Nobody renews it on
          -- the old server any more, so Let's Encrypt replaces it.
          AND (d.ssl_issuer = 'letsencrypt'
               OR (d.ssl_issuer = 'custom'
                   AND d.ssl_expiry <= NOW() + make_interval(days => $1::integer)))
        "#,
    )
    .bind(days)
    .fetch_all(db)
    .await?;

    let renewal_days = ssl_config.renewal_days_before_expiry;
    let mut db_errors = 0u32;
    // Pairs on disk the web server must load, recorded after it did.
    let mut deploys: Vec<Deploy> = Vec::new();
    let mut expiring: Vec<(&ExpiringDomain, Option<String>)> = Vec::new();
    for domain_row in &candidates {
        let now = Utc::now();
        if let Some(cert_path) = domain_row.ssl_cert_path.as_deref() {
            match resolve_pair_state(cert_path, now).await {
                PairState::Incomplete => {
                    expiring.push((domain_row, None));
                    continue;
                }
                PairState::DeployPending => match read_file_cert(cert_path).await {
                    // Ours and fresh: load and record it, no order. (A
                    // pair that is due anyway is renewed below.)
                    Ok(file) if !lifetime_due(file.not_before, file.not_after, renewal_days, now) => {
                        tracing::info!(domain = %domain_row.domain, valid_until = %file.not_after, "Certificate issued earlier is not deployed yet; reloading and recording it");
                        deploys.push(Deploy {
                            row: domain_row,
                            file,
                            key_path: letsencrypt::key_path_for(cert_path),
                            marker: true,
                        });
                        continue;
                    }
                    Ok(_) => {}
                    Err(error) => {
                        tracing::warn!(domain = %domain_row.domain, %cert_path, %error, "Certificate pending deployment cannot be read; issuing again");
                        expiring.push((domain_row, None));
                        continue;
                    }
                },
                PairState::Settled => {}
            }
        }
        let check = site_certificate_due(domain_row, ssl_config, ari, now).await;
        if check.due {
            expiring.push((domain_row, check.cert_id));
            continue;
        }
        // A Let's Encrypt row whose file differs from the record (written by
        // an older release, or recorded elsewhere wrongly): reload, then
        // record. Imported rows are taken over only with the marker above.
        if let Some(file) = check.file.filter(|file| reconcile_wanted(domain_row, file)) {
            tracing::info!(
                domain = %domain_row.domain,
                stored = ?domain_row.ssl_expiry,
                valid_until = %file.not_after,
                "Certificate file differs from the stored record; reloading the web server and recording it"
            );
            let key_path = domain_row
                .ssl_key_path
                .clone()
                .unwrap_or_else(|| letsencrypt::key_path_for(&file.cert_path));
            deploys.push(Deploy { row: domain_row, file, key_path, marker: false });
        }
    }

    if expiring.is_empty() {
        tracing::debug!("No certificates need renewal");
    } else {
        tracing::info!(count = expiring.len(), "Found certificates needing renewal");
    }

    let addrs = acme_dns_check::ServerAddrs::discover(dns).await;

    // MiraServe could not be asked what it supports: no configuration is
    // written meanwhile, so a new certificate could not be loaded — no new
    // order (pending deployments below are still tried).
    let hold_orders = crate::services::webserver::refuse_while_probe_failed().is_err();
    // The certificates that wait for MiraServe's answer (an alert names them).
    let mut held: Vec<String> = Vec::new();
    if hold_orders && !expiring.is_empty() {
        tracing::warn!(count = expiring.len(), "MiraServe could not be asked what it supports: certificate renewals wait until it answers");
        held.extend(expiring.iter().map(|(d, _)| d.domain.clone()));
    }

    for (domain_row, cert_id) in &expiring {
        if hold_orders {
            break;
        }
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
        // Name the certificate this one replaces (ARI); only ours, never an
        // imported certificate from another CA.
        let replaces = cert_id
            .as_deref()
            .filter(|_| !replaces_imported_cert(domain_row.ssl_issuer.as_deref()))
            .filter(|_| ari.supported(Utc::now()));
        // Installed only if the row still says what it was selected with
        // (an upload or removal meanwhile wins).
        let guard = letsencrypt::InstallGuard {
            db,
            domain_id: domain_row.id,
            issuer: domain_row.ssl_issuer.as_deref(),
            expiry: domain_row.ssl_expiry,
        };
        match letsencrypt::request_certificate_replacing(&names.join(","), ssl_config, replaces, Some(&guard))
            .await
        {
            Ok(result) => {
                // On disk and marked pending deployment: recorded after the
                // reload; a failure on the way is retried from the marker.
                tracing::info!(domain = %domain_row.domain, valid_until = %result.valid_until, "Certificate renewed");
                deploys.push(Deploy {
                    row: domain_row,
                    file: FileCert {
                        cert_path: result.cert_path,
                        not_before: result.valid_from,
                        not_after: result.valid_until,
                        names,
                    },
                    key_path: result.key_path,
                    marker: true,
                });
            }
            Err(crate::error::AppError::Conflict(reason)) => {
                tracing::info!(domain = %domain_row.domain, %reason, "Renewal not installed");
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

    // Reload the web server for every pair written or found pending; record
    // them only after it took them.
    let mut reload_error = None;
    let mut not_loaded: Vec<String> = Vec::new();
    if !deploys.is_empty() {
        tracing::info!(count = deploys.len(), "Reloading Nginx after certificate renewals");
        match crate::services::nginx::reload_nginx_with_outcome().await {
            Ok(outcome) => {
                for deploy in &deploys {
                    // Proof from THIS reload: it activated a configuration
                    // and (MiraServe) gave every consumer a copy of the pair.
                    // Otherwise the old one may still be live: kept pending.
                    if !outcome.loaded(&deploy.file.cert_path) {
                        tracing::error!(domain = %deploy.row.domain, activated = outcome.activated, "The web server did not load the renewed certificate yet; it is deployed again next cycle");
                        not_loaded.push(deploy.row.domain.clone());
                        continue;
                    }
                    match record_certificate(db, deploy).await {
                        Ok(()) => {
                            if deploy.marker {
                                if let Err(error) = letsencrypt::clear_marker(&deploy.file.cert_path, DEPLOY_MARKER).await {
                                    tracing::error!(domain = %deploy.row.domain, %error, "Cannot remove the pending-deployment marker; the certificate is deployed again next cycle");
                                }
                            }
                        }
                        Err(e) => {
                            // The marker stays: reloaded and recorded again
                            // next cycle.
                            db_errors += 1;
                            tracing::error!(domain = %deploy.row.domain, error = %e, "Failed to record the renewed certificate");
                        }
                    }
                }
                // The mail server embeds the certificates (SNI); give it the new ones.
                if let Err(e) = crate::services::mail_sni::sync(db).await {
                    tracing::warn!(error = %e, "mail SNI sync after renewals failed");
                }
            }
            Err(e) => {
                // Nothing is recorded and every marker stays: the next cycle
                // reloads again.
                tracing::error!(error = %e, "Reloading the web server after certificate renewals failed");
                not_loaded.extend(deploys.iter().map(|d| d.row.domain.clone()));
                reload_error = Some(e);
            }
        }
    }

    if db_errors > 0 {
        tracing::warn!(db_errors, "Some certificate records could not be written this cycle");
    }

    // The panel hostname certificate is provisioned by the setup wizard and
    // is not associated with a row in `domains`. Its helper performs and
    // verifies its own Nginx reconciliation/reload before recording success.
    let (panel_renewed, panel_loaded) = match renew_panel_certificate_if_needed(db, ssl_config, &addrs, ari, hold_orders).await {
        Ok(renewed) => (renewed, true),
        Err(e) => {
            tracing::error!(error = %e, "Failed to renew panel hostname certificate");
            let text = e.to_string();
            if let Some(name) = held_name(&text) {
                held.push(name.to_owned());
            } else if text.contains("did not load the panel certificate") || text.contains("failed to reload Nginx for panel TLS") {
                not_loaded.push("the panel's own certificate".to_owned());
            }
            (false, false)
        }
    };
    let mail_renewed = match renew_mail_certificate_if_needed(db, ssl_config, &addrs, ari, hold_orders).await {
        Ok(renewed) => renewed,
        Err(e) => {
            tracing::error!(error = %e, "Failed to renew mail certificate");
            if let Some(name) = held_name(&e.to_string()) {
                held.push(name.to_owned());
            }
            false
        }
    };
    // Waiting while MiraServe could not be asked what it supports, or
    // renewed and not in use yet: said once a day each, so no certificate
    // expires unnoticed.
    if !held.is_empty() {
        held_alert(db, &held).await;
    }
    if !not_loaded.is_empty() {
        deploy_alert(db, &not_loaded).await;
    }

    // Point Dovecot/Postfix at the best trusted certificate (mail.<apex>, else
    // the panel host name) and reload them after a renewal. The first cycle
    // runs at panel start, so this also heals older installs.
    // A pending-deployment marker on the mail or panel pair (both mail
    // candidates) redeploys until Dovecot/Postfix took it.
    if let Some(hostname) = panel_hostname(db).await {
        let base = ssl_config.cert_base_dir.trim_end_matches('/');
        let (apex, _) = crate::services::dns::extract_apex_domain(&hostname);
        let mail_cert = format!("{base}/mail.{apex}/fullchain.pem");
        let panel_cert = format!("{base}/{hostname}/fullchain.pem");
        let same_folder = mail_cert == panel_cert;
        let mail_pending = letsencrypt::marker_present(&mail_cert, DEPLOY_MARKER).await;
        let panel_pending = letsencrypt::marker_present(&panel_cert, DEPLOY_MARKER).await;
        // Only the pair the mail stack actually uses obliges it.
        let selected = crate::services::mail_tls::select_mail_certificate(&ssl_config.cert_base_dir, &hostname)
            .await
            .map(|chosen| chosen.cert_path);
        let selects_mail = selected.as_deref() == Some(mail_cert.as_str());
        let selects_panel = selected.as_deref() == Some(panel_cert.as_str());
        let force = (selects_mail && (mail_pending || mail_renewed)) || (selects_panel && (panel_pending || panel_renewed));
        let deployed = match crate::services::mail_tls::ensure_mail_tls(&ssl_config.cert_base_dir, &hostname, force).await {
            Ok(_) => true,
            Err(e) => {
                tracing::error!(error = %e, "Failed to deploy the mail TLS certificate");
                false
            }
        };
        let (clear_mail, clear_panel) =
            mail_markers_to_clear(same_folder, selects_mail, selects_panel, deployed, panel_loaded);
        let mut markers = vec![(mail_pending, clear_mail, &mail_cert)];
        if !same_folder {
            markers.push((panel_pending, clear_panel, &panel_cert));
        }
        for (pending, clear, cert_path) in markers {
            if pending && clear {
                if let Err(error) = letsencrypt::clear_marker(cert_path, DEPLOY_MARKER).await {
                    tracing::error!(%cert_path, %error, "Cannot remove the pending-deployment marker; the certificate is deployed again next cycle");
                }
            }
        }
    }

    // A failed reload makes the cycle incomplete (the ARI cache is not
    // pruned), after the panel and mail certificates had their turn.
    match reload_error {
        Some(e) => Err(e.into()),
        None => Ok(()),
    }
}

/// Record a pair the web server loaded: the domain row, only if it still
/// holds what the candidate query read (a concurrent SSL removal, upload
/// or auto-renew switch-off wins), and, when missing, its
/// `ssl_certificates` record, in one transaction.
async fn record_certificate(db: &PgPool, deploy: &Deploy<'_>) -> Result<(), sqlx::Error> {
    let row = deploy.row;
    let file = &deploy.file;
    let mut tx = db.begin().await?;
    let updated = sqlx::query(
        r#"
        UPDATE domains SET
            ssl_cert_path = $2,
            ssl_key_path = $3,
            ssl_expiry = $4,
            ssl_issuer = 'letsencrypt',
            updated_at = NOW()
        WHERE id = $1
          AND ssl_enabled = true
          AND ssl_auto_renew = true
          AND ssl_issuer IS NOT DISTINCT FROM $5
          AND ssl_expiry IS NOT DISTINCT FROM $6
        "#,
    )
    .bind(row.id)
    .bind(&file.cert_path)
    .bind(&deploy.key_path)
    .bind(file.not_after)
    .bind(row.ssl_issuer.as_deref())
    .bind(row.ssl_expiry)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if updated == 0 {
        tx.rollback().await?;
        tracing::info!(domain = %row.domain, "Domain SSL settings changed meanwhile; certificate on disk not recorded");
        return Ok(());
    }
    sqlx::query(
        r#"
        INSERT INTO ssl_certificates
            (domain_id, issuer, subject, subject_alt_names, cert_path, key_path, valid_from, valid_until, auto_renew)
        SELECT $1, 'letsencrypt', $2, $3, $4, $5, $6, $7, true
        WHERE NOT EXISTS (
            SELECT 1 FROM ssl_certificates WHERE domain_id = $1 AND valid_until = $7
        )
        "#,
    )
    .bind(row.id)
    .bind(&row.domain)
    .bind(&file.names)
    .bind(&file.cert_path)
    .bind(&deploy.key_path)
    .bind(file.not_before)
    .bind(file.not_after)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    tracing::info!(domain = %row.domain, valid_until = %file.not_after, "Certificate recorded");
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

/// The name a held renewal's error stands for in the daily alert
/// ([`held_alert`]), `None` for any other error. Pure.
fn held_name(error: &str) -> Option<&'static str> {
    if error.starts_with(PANEL_HELD) {
        Some("the panel's own certificate")
    } else if error.starts_with(MAIL_HELD) {
        Some("the mail certificate")
    } else {
        None
    }
}

/// What a due mail certificate gets ([`mail_step`]).
#[derive(Debug, PartialEq, Eq)]
enum MailStep {
    /// Nothing ordered and nothing reported.
    Skip,
    /// Held for MiraServe's answer: named in the daily alert.
    Held,
    Order,
}

/// A due mail certificate: `issued` (one exists), `hold` (MiraServe could not
/// be asked what it supports), `dns_ok` (`mail.<apex>` points here; `None`
/// when it was not checked). One that was never issued is ordered only once
/// its name points here, so it is held — and named — only then; an existing
/// one is always held while MiraServe gives no answer.
fn mail_step(issued: bool, hold: bool, dns_ok: Option<bool>) -> MailStep {
    if !issued && dns_ok != Some(true) {
        return MailStep::Skip;
    }
    if hold {
        return MailStep::Held;
    }
    if dns_ok == Some(true) { MailStep::Order } else { MailStep::Skip }
}

/// What a mail certificate renewal held for MiraServe's answer says (the
/// start of its error).
const MAIL_HELD: &str = "the mail certificate is due but waits";

/// Renew the `mail.<apex>` certificate used by Dovecot/Postfix and redeploy it.
///
/// Mirrors the panel-certificate policy: a certificate that was never
/// provisioned (mail DNS absent at setup time) is retried here once per cycle,
/// but failures are logged and never break the renewal loop. While MiraServe
/// could not be asked what it supports, no order is placed (`hold_orders`).
async fn renew_mail_certificate_if_needed(
    db: &PgPool,
    ssl_config: &SslConfig,
    addrs: &acme_dns_check::ServerAddrs,
    ari: &mut AriState,
    hold_orders: bool,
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
    // The folder state first: a half-written pair is issued again whatever
    // the file holds (it may be empty or missing).
    let now = Utc::now();
    let state = resolve_pair_state(&cert_path, now).await;
    let read = if state == PairState::Incomplete {
        Err(std::io::Error::new(std::io::ErrorKind::NotFound, "issuance incomplete"))
    } else {
        tokio::fs::read_to_string(&cert_path).await
    };
    let (needs_issue, cert_id, issued) = match read {
        Ok(cert_pem) => {
            let (valid_from, valid_until) = letsencrypt::parse_cert_dates(&cert_pem)
                .map_err(|e| format!("failed to parse mail certificate {cert_path}: {e}"))?;
            let cert_id = letsencrypt::certificate_id(&cert_pem).ok();
            let already_due =
                lifetime_due(valid_from, valid_until, ssl_config.renewal_days_before_expiry, now);
            let ari_point = match cert_id.as_deref() {
                Some(id) if !already_due => ari.renewal_point(ssl_config, id, now).await,
                _ => None,
            };
            let due = already_due || renewal_due(
                valid_from,
                valid_until,
                ssl_config.renewal_days_before_expiry,
                ari_point,
                check_interval(ssl_config),
                now,
            );
            (due, cert_id, true)
        }
        // Never provisioned (e.g. mail DNS wasn't ready at setup), or the
        // last issuance did not finish — try now.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (true, None, false),
        Err(e) => return Err(format!("failed to read mail certificate {cert_path}: {e}").into()),
    };
    if !needs_issue {
        return Ok(false);
    }
    // The DNS check is skipped only for a certificate that is held anyway.
    let dns_ok = if issued && hold_orders {
        None
    } else {
        let mail_check = acme_dns_check::check(&mail_domain, addrs).await;
        if !mail_check.can_validate() {
            tracing::debug!(%mail_domain, ?mail_check, "Mail hostname does not point here yet; not ordering a certificate");
        }
        Some(mail_check.can_validate())
    };
    match mail_step(issued, hold_orders, dns_ok) {
        MailStep::Skip => return Ok(false),
        // MiraServe could not be asked what it supports: no order (it could
        // not be loaded), named in the daily alert.
        MailStep::Held => {
            return Err(format!("{MAIL_HELD}: MiraServe could not be asked what it supports").into());
        }
        MailStep::Order => {}
    }

    tracing::info!(%mail_domain, "Issuing/renewing mail certificate");
    let replaces = cert_id.as_deref().filter(|_| ari.supported(Utc::now()));
    let result = letsencrypt::request_certificate_replacing(&mail_domain, ssl_config, replaces, None)
        .await
        .map_err(|e| format!("mail ACME issuance failed: {e}"))?;
    tracing::info!(cert_path = %result.cert_path, "Mail certificate issued");
    // Deployed (and the daemons reloaded) by mail_tls::ensure_mail_tls,
    // again each cycle until that worked (its pending-deployment marker).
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

/// What a panel certificate renewal held for MiraServe's answer says (the
/// start of its error).
const PANEL_HELD: &str = "the panel certificate is due but waits";

/// Renew the setup-wizard certificate used by the panel and webmail vhosts.
///
/// Returns `true` only when a new certificate was issued. A missing
/// certificate is left to the explicit setup/settings provisioning flow so a
/// server whose DNS is not ready does not create an ACME order every cycle.
async fn renew_panel_certificate_if_needed(
    db: &PgPool,
    ssl_config: &SslConfig,
    addrs: &acme_dns_check::ServerAddrs,
    ari: &mut AriState,
    hold_orders: bool,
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
    // The folder state first: a half-written pair (the certificate may be
    // empty or missing) is issued again, without `replaces`.
    let now = Utc::now();
    let state = resolve_pair_state(&cert_path, now).await;
    let incomplete = state == PairState::Incomplete;
    let cert_pem = match tokio::fs::read_to_string(&cert_path).await {
        Ok(contents) => Some(contents),
        Err(e) if incomplete => {
            tracing::warn!(%hostname, %cert_path, error = %e, "Panel certificate issuance did not finish; issuing again");
            None
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            tracing::debug!(%hostname, %cert_path, "Panel certificate has not been provisioned; skipping automatic renewal");
            return Ok(false);
        }
        Err(e) => return Err(format!("failed to read panel certificate {cert_path}: {e}").into()),
    };
    let dates = match cert_pem.as_deref().map(letsencrypt::parse_cert_dates) {
        Some(Ok(dates)) => Some(dates),
        Some(Err(e)) if !incomplete => {
            return Err(format!("failed to parse panel certificate {cert_path}: {e}").into());
        }
        _ => None,
    };

    let existing_key_path = format!(
        "{}/{hostname}/privkey.pem",
        ssl_config.cert_base_dir.trim_end_matches('/')
    );
    let existing_marker = sqlx::query_scalar::<_, String>(
        "SELECT value FROM panel_settings WHERE key = 'panel_ssl_applied_certificate'",
    )
    .fetch_optional(db)
    .await?;
    let existing_fingerprint = dates.map(|(_, until)| format!("{hostname}|{}", until.to_rfc3339()));

    let webmail_domain = crate::routes::setup::webmail_domain_for(&hostname).await;
    // MiraServe variant: webmail has its own name and answers with the
    // panel's certificate. When that name got its DNS record only after the
    // certificate was issued, order again now — not at the next renewal,
    // weeks away. (One DNS lookup per round while the name is missing; an
    // order only when the record really points here.)
    let webmail_missing = crate::services::webserver::is_miraserve()
        && cert_pem.as_deref().is_some_and(|pem| webmail_missing_from(pem, &webmail_domain))
        && acme_dns_check::check(&webmail_domain, addrs).await.can_validate();
    if webmail_missing {
        tracing::info!(%hostname, %webmail_domain, "The panel certificate does not name webmail yet and its record now points here: ordering again");
    }

    let cert_id = if incomplete {
        None
    } else {
        cert_pem.as_deref().and_then(|pem| letsencrypt::certificate_id(pem).ok())
    };
    let renewal_days = ssl_config.renewal_days_before_expiry;
    let already_due = webmail_missing
        || incomplete
        || dates.is_none_or(|(from, until)| lifetime_due(from, until, renewal_days, now));
    let ari_point = match cert_id.as_deref() {
        Some(id) if !already_due => ari.renewal_point(ssl_config, id, now).await,
        _ => None,
    };
    let needs_renewal = already_due
        || dates.is_some_and(|(from, until)| {
            renewal_due(from, until, renewal_days, ari_point, check_interval(ssl_config), now)
        });
    // `panel_ssl_applied_certificate` is written only after the vhost was
    // reloaded with this certificate: it alone says whether a pending pair
    // still needs loading (the mail side of the marker is the mail step's).
    if !needs_renewal
        && existing_marker.is_some()
        && existing_marker == existing_fingerprint
    {
        tracing::debug!(%hostname, valid_until = ?dates.map(|(_, until)| until), "Panel certificate does not need renewal");
        return Ok(false);
    }

    // MiraServe could not be asked what it supports: no configuration is
    // written meanwhile, so a new certificate could not be loaded — no order.
    // (Renewed already and only waiting to be loaded: no order, the reload
    // below is tried and a failure is "not in use yet", not "waiting".)
    if hold_orders && needs_renewal {
        return Err(format!("{PANEL_HELD}: MiraServe could not be asked what it supports").into());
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
        tracing::info!(%hostname, valid_until = ?dates.map(|(_, until)| until), "Renewing panel hostname certificate");
        let replaces = cert_id.as_deref().filter(|_| ari.supported(Utc::now()));
        let result = letsencrypt::request_certificate_replacing(&cert_domains, ssl_config, replaces, None)
            .await
            .map_err(|e| format!("panel ACME renewal failed: {e}"))?;
        (result.cert_path, result.key_path, result.valid_until, true)
    } else {
        // Not due, so the certificate parsed.
        let Some((_, existing_valid_until)) = dates else {
            return Err(format!("panel certificate {cert_path} cannot be read").into());
        };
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
    let outcome = crate::services::nginx::reload_nginx_with_outcome()
        .await
        .map_err(|error| format!("failed to reload Nginx for panel TLS: {error}"))?;
    // Proof from this reload that the panel pair is live (activated, every
    // MiraServe copy made); else retried next cycle.
    if !outcome.loaded(&result_cert_path) {
        return Err(format!("the web server did not load the panel certificate {result_cert_path} yet (activated: {})", outcome.activated).into());
    }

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

/// Whether a site certificate is due, decided from its file: its real
/// lifetime and, for a Let's Encrypt certificate, the CA's renewal window.
/// The file is read directly, else through the privileged read helper.
/// When it still cannot be read or parsed, the stored validity dates are
/// used ([`fallback_due`]).
async fn site_certificate_due(
    row: &ExpiringDomain,
    ssl_config: &SslConfig,
    ari: &mut AriState,
    now: DateTime<Utc>,
) -> SiteCheck {
    let renewal_days = ssl_config.renewal_days_before_expiry;
    let fallback = |reason: &str, error: &str| {
        let lifetime_known = row.ssl_valid_from.is_some() && row.ssl_expiry.is_some();
        if lifetime_known {
            tracing::warn!(domain = %row.domain, error, "{reason}; deciding renewal from the stored validity dates");
        } else {
            tracing::warn!(domain = %row.domain, error, "{reason}; deciding renewal from the stored expiry date");
        }
        SiteCheck {
            due: fallback_due(row.ssl_valid_from, row.ssl_expiry, renewal_days, now),
            cert_id: None,
            file: None,
        }
    };
    let Some(cert_path) = row.ssl_cert_path.as_deref() else {
        return fallback("No certificate path recorded", "");
    };
    let cert_pem = match letsencrypt::sudo_read_file(cert_path).await {
        Ok(pem) => pem,
        Err(e) => return fallback(&format!("Cannot read the certificate file {cert_path}"), &e),
    };
    let (_, _, names, valid_from, valid_until) = match letsencrypt::parse_cert_info(&cert_pem) {
        Ok(info) => info,
        Err(e) => {
            return fallback(&format!("Cannot parse the certificate file {cert_path}"), &e.to_string());
        }
    };
    // Only Let's Encrypt certificates are looked up (an imported one is
    // another CA's).
    let cert_id = if row.ssl_issuer.as_deref() == Some("letsencrypt") {
        letsencrypt::certificate_id(&cert_pem).ok()
    } else {
        None
    };
    // ARI only when it could change the decision.
    let already_due = lifetime_due(valid_from, valid_until, renewal_days, now);
    let ari_point = match cert_id.as_deref() {
        Some(id) if !already_due => ari.renewal_point(ssl_config, id, now).await,
        _ => None,
    };
    SiteCheck {
        due: already_due
            || renewal_due(valid_from, valid_until, renewal_days, ari_point, check_interval(ssl_config), now),
        cert_id,
        file: Some(FileCert {
            cert_path: cert_path.to_owned(),
            not_before: valid_from,
            not_after: valid_until,
            names,
        }),
    }
}

/// Renewal decision from the database alone: the lifetime rule over the
/// stored validity dates when the start is known, else the fixed
/// `renewal_days` before the stored expiry; no expiry, not due.
fn fallback_due(
    valid_from: Option<DateTime<Utc>>,
    expiry: Option<DateTime<Utc>>,
    renewal_days: u64,
    now: DateTime<Utc>,
) -> bool {
    match (valid_from, expiry) {
        (Some(from), Some(until)) => renewal_due(from, until, renewal_days, None, TimeDelta::zero(), now),
        (None, Some(until)) => certificate_needs_renewal(until, renewal_days, now),
        (_, None) => false,
    }
}

/// Whether a row that is not due should be updated from its certificate
/// file without a pending-deployment marker: only a Let's Encrypt row whose
/// stored expiry differs from the file (to the second). An imported
/// (`custom`) row is taken over only through the marker of our own
/// issuance ([`PairState::DeployPending`]); without it, it is left alone.
fn reconcile_wanted(row: &ExpiringDomain, file: &FileCert) -> bool {
    reconcile_wanted_for(row.ssl_issuer.as_deref(), row.ssl_expiry, file.not_after)
}

fn reconcile_wanted_for(
    issuer: Option<&str>,
    stored_expiry: Option<DateTime<Utc>>,
    file_not_after: DateTime<Utc>,
) -> bool {
    issuer == Some("letsencrypt")
        && stored_expiry.map(|e| e.timestamp()) != Some(file_not_after.timestamp())
}

/// Due by the lifetime rule alone (ARI cannot change that answer).
fn lifetime_due(
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    renewal_days: u64,
    now: DateTime<Utc>,
) -> bool {
    now >= lifetime_renewal_point(not_before, not_after, renewal_days)
}

/// The renewer's sleep between cycles.
fn check_interval(ssl_config: &SslConfig) -> TimeDelta {
    i64::try_from(ssl_config.renewal_check_interval_hours.saturating_mul(3600))
        .ok()
        .and_then(TimeDelta::try_seconds)
        .unwrap_or(TimeDelta::MAX)
}

/// When a certificate falls due by its lifetime: `lead = min(renewal_days,
/// lifetime / 3)` before `not_after` (90-day certificate: 30 days with the
/// default 30; 64: ~21; 45: 15; 6: 2).
fn lifetime_renewal_point(
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    renewal_days: u64,
) -> DateTime<Utc> {
    let lifetime = (not_after - not_before).max(TimeDelta::zero());
    let cap = i64::try_from(renewal_days.saturating_mul(24 * 60 * 60))
        .ok()
        .and_then(TimeDelta::try_seconds)
        .unwrap_or(TimeDelta::MAX);
    let lead = cap.min(lifetime / 3);
    not_after
        .checked_sub_signed(lead)
        .unwrap_or(DateTime::<Utc>::MIN_UTC)
}

/// The renewal rule: due when `now` reaches the lifetime point, or when the
/// CA's renewal point comes before the next check (`point <= now +
/// check_interval`: never sleep past it, RFC 9773 §4.2). ARI may only bring
/// a renewal forward, never delay it past the lifetime point. An expired
/// certificate is always due.
fn renewal_due(
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    renewal_days: u64,
    ari_point: Option<DateTime<Utc>>,
    check_interval: TimeDelta,
    now: DateTime<Utc>,
) -> bool {
    let lifetime_point = lifetime_renewal_point(not_before, not_after, renewal_days);
    let ari_due = ari_point.is_some_and(|point| {
        point <= now.checked_add_signed(check_interval).unwrap_or(DateTime::<Utc>::MAX_UTC)
    });
    ari_due || now >= lifetime_point
}

/// The previous rule, kept as the fallback when a certificate file cannot be
/// read: due `renewal_days` before the stored expiry.
fn certificate_needs_renewal(
    valid_until: DateTime<Utc>,
    renewal_days: u64,
    now: DateTime<Utc>,
) -> bool {
    let renewal_window = i64::try_from(renewal_days.saturating_mul(24 * 60 * 60))
        .ok()
        .and_then(TimeDelta::try_seconds)
        .unwrap_or(TimeDelta::MAX);
    let renewal_threshold = now
        .checked_add_signed(renewal_window)
        .unwrap_or(DateTime::<Utc>::MAX_UTC);
    valid_until <= renewal_threshold
}

/// Bounds on how often one certificate's renewal window is fetched; the
/// server's Retry-After is clamped into them.
const ARI_MIN_POLL: TimeDelta = TimeDelta::hours(1);
const ARI_MAX_POLL: TimeDelta = TimeDelta::hours(24);
/// After the directory says it has no renewal information.
const ARI_UNSUPPORTED_RETRY: TimeDelta = TimeDelta::hours(24);
/// Deadline of one account restore or renewal-information request
/// (instant-acme's client has none).
const ARI_CALL_TIMEOUT: Duration = Duration::from_secs(20);
/// Failed or timed-out ARI calls after which a cycle makes no more.
const ARI_CYCLE_FAILURE_LIMIT: u32 = 3;

/// One certificate's last known renewal window.
#[derive(Debug, Clone)]
struct AriEntry {
    window: Option<RenewalWindow>,
    next_poll: DateTime<Utc>,
    /// Consecutive failed lookups (back-off), reset on success.
    failures: u32,
}

/// Wait after the `failures`-th consecutive failed lookup (counting from
/// 0): 1 h, 2 h, 4 h ... at most 24 h.
fn ari_backoff(failures: u32) -> TimeDelta {
    (ARI_MIN_POLL * (1_i32 << failures.min(5))).min(ARI_MAX_POLL)
}

/// Renewal-information state of this process: certificate id → last window
/// and the time of the next lookup. Lookups are best effort: any failure
/// leaves the lifetime rule alone.
#[derive(Default)]
struct AriState {
    entries: HashMap<String, AriEntry>,
    /// Ids looked at this cycle; the others (replaced or deleted
    /// certificates) are dropped at its end.
    seen: HashSet<String>,
    /// No lookups before this: the directory has no `renewalInfo`.
    unsupported_until: Option<DateTime<Utc>>,
    /// This cycle's ACME account: `None` = not loaded yet, `Some(None)` =
    /// none saved or it could not be loaded.
    account: Option<Option<instant_acme::Account>>,
    failures: u32,
    first_failure: Option<String>,
}

/// When to fetch a window again: Retry-After clamped to [1 h, 24 h].
fn ari_next_poll(now: DateTime<Utc>, retry_after: Duration) -> DateTime<Utc> {
    let delay = i64::try_from(retry_after.as_secs())
        .ok()
        .and_then(TimeDelta::try_seconds)
        .unwrap_or(ARI_MAX_POLL)
        .clamp(ARI_MIN_POLL, ARI_MAX_POLL);
    now + delay
}

impl AriState {
    fn begin_cycle(&mut self) {
        self.seen.clear();
        self.account = None;
        self.failures = 0;
        self.first_failure = None;
    }

    /// After a completed cycle, drop entries of certificates no longer in
    /// use; always log this cycle's lookup failures once.
    fn end_cycle(&mut self, completed: bool) {
        if completed {
            let seen = &self.seen;
            self.entries.retain(|id, _| seen.contains(id));
        }
        self.account = None;
        if let Some(first) = self.first_failure.take() {
            tracing::warn!(
                failures = self.failures,
                first_error = %first,
                "ACME renewal information lookups failed; renewing by certificate lifetime"
            );
        }
    }

    /// Whether the directory may support ARI (not known to lack it).
    fn supported(&self, now: DateTime<Utc>) -> bool {
        self.unsupported_until.is_none_or(|until| now >= until)
    }

    /// The per-cycle breaker: no more calls after too many failures.
    fn calls_allowed(&self) -> bool {
        self.failures < ARI_CYCLE_FAILURE_LIMIT
    }

    fn note_failure(&mut self, error: String) {
        self.failures += 1;
        if self.first_failure.is_none() {
            self.first_failure = Some(error);
        }
    }

    /// The CA's renewal point for `cert_id`, fetching its window when the
    /// last one is older than its poll time. `None` = no window known.
    async fn renewal_point(
        &mut self,
        ssl_config: &SslConfig,
        cert_id: &str,
        now: DateTime<Utc>,
    ) -> Option<DateTime<Utc>> {
        self.seen.insert(cert_id.to_owned());
        let poll_due = self
            .entries
            .get(cert_id)
            .is_none_or(|entry| now >= entry.next_poll);
        if poll_due && self.supported(now) && self.calls_allowed() {
            self.poll(ssl_config, cert_id, now).await;
        }
        let window = self.entries.get(cert_id)?.window?;
        Some(letsencrypt::ari_renewal_point(window, cert_id))
    }

    /// A failed lookup: keep the last window, back off exponentially.
    fn entry_failed(&mut self, cert_id: &str, now: DateTime<Utc>) {
        let entry = self.entries.entry(cert_id.to_owned()).or_insert(AriEntry {
            window: None,
            next_poll: now,
            failures: 0,
        });
        entry.next_poll = now + ari_backoff(entry.failures);
        entry.failures = entry.failures.saturating_add(1);
    }

    async fn poll(&mut self, ssl_config: &SslConfig, cert_id: &str, now: DateTime<Utc>) {
        if self.account.is_none() {
            let loaded = tokio::time::timeout(ARI_CALL_TIMEOUT, letsencrypt::load_existing_account(ssl_config)).await;
            let account = match loaded {
                Ok(Ok(account)) => account,
                Ok(Err(e)) => {
                    self.note_failure(format!("loading the ACME account: {e}"));
                    self.entry_failed(cert_id, now);
                    None
                }
                Err(_) => {
                    self.note_failure(format!("loading the ACME account: no answer within {}s", ARI_CALL_TIMEOUT.as_secs()));
                    self.entry_failed(cert_id, now);
                    None
                }
            };
            self.account = Some(account);
        }
        let Some(Some(account)) = self.account.as_ref() else {
            return;
        };
        let result = tokio::time::timeout(ARI_CALL_TIMEOUT, letsencrypt::fetch_renewal_window(account, cert_id))
            .await
            .unwrap_or_else(|_| {
                Err(AriError::Failed(format!("no answer within {}s", ARI_CALL_TIMEOUT.as_secs())))
            });
        match result {
            Ok((window, retry_after)) => {
                tracing::debug!(%cert_id, start = %window.start, end = %window.end, "ACME renewal window");
                self.entries.insert(
                    cert_id.to_owned(),
                    AriEntry {
                        window: Some(window),
                        next_poll: ari_next_poll(now, retry_after),
                        failures: 0,
                    },
                );
            }
            Err(AriError::Unsupported) => {
                tracing::debug!("ACME directory has no renewal information; renewing by certificate lifetime");
                self.unsupported_until = Some(now + ARI_UNSUPPORTED_RETRY);
            }
            Err(AriError::Failed(e)) => {
                self.note_failure(format!("{cert_id}: {e}"));
                self.entry_failed(cert_id, now);
            }
        }
    }
}

/// One alert a day while renewals wait because MiraServe could not be asked
/// what it supports (no order is placed meanwhile).
async fn held_alert(db: &PgPool, names: &[String]) {
    let recent: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM alerts WHERE alert_type = 'ssl_held' AND created_at > NOW() - INTERVAL '1 day')")
        .fetch_one(db)
        .await
        .unwrap_or(false);
    if recent {
        return;
    }
    let msg = format!(
        "Certificate renewals are waiting: MiraServe could not be asked what it supports, so no new certificate is ordered until it answers ({}). See Server → Web Server; renewals start again by themselves.",
        names.join(", ")
    );
    let _ = sqlx::query("INSERT INTO alerts (alert_type, severity, message, metadata) VALUES ('ssl_held', 'warning', $1, $2)")
        .bind(&msg)
        .bind(serde_json::json!({ "names": names }))
        .execute(db)
        .await;
}

/// One alert a day while renewed certificates wait for the web server to
/// load them (they are deployed again every cycle).
async fn deploy_alert(db: &PgPool, domains: &[String]) {
    let recent: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM alerts WHERE alert_type = 'ssl_deploy' AND created_at > NOW() - INTERVAL '1 day')")
        .fetch_one(db)
        .await
        .unwrap_or(false);
    if recent {
        return;
    }
    let msg = format!(
        "Renewed certificates are not in use yet: the web server has not loaded them ({}). They are deployed again every cycle; check the web server (Server → Web Server) before the old certificates expire.",
        domains.join(", ")
    );
    let _ = sqlx::query("INSERT INTO alerts (alert_type, severity, message, metadata) VALUES ('ssl_deploy', 'warning', $1, $2)")
        .bind(&msg)
        .bind(serde_json::json!({ "domains": domains }))
        .execute(db)
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A held mail (or panel) renewal is named in the daily alert; any other
    /// error is not "waiting".
    #[test]
    fn a_mail_certificate_never_issued_is_held_only_once_its_name_points_here() {
        // Never issued, no `mail.<apex>` record: nothing, held or not.
        assert_eq!(mail_step(false, true, Some(false)), MailStep::Skip);
        assert_eq!(mail_step(false, false, Some(false)), MailStep::Skip);
        // Never issued, the name points here: held while MiraServe gives no answer.
        assert_eq!(mail_step(false, true, Some(true)), MailStep::Held);
        assert_eq!(mail_step(false, false, Some(true)), MailStep::Order);
        // An existing certificate is held whatever DNS says (not even asked).
        assert_eq!(mail_step(true, true, None), MailStep::Held);
        assert_eq!(mail_step(true, true, Some(false)), MailStep::Held);
        assert_eq!(mail_step(true, false, Some(true)), MailStep::Order);
        assert_eq!(mail_step(true, false, Some(false)), MailStep::Skip);
    }

    #[test]
    fn held_renewals_are_named_in_the_alert() {
        assert_eq!(super::held_name(&format!("{}: MiraServe could not be asked what it supports", super::MAIL_HELD)), Some("the mail certificate"));
        assert_eq!(super::held_name(&format!("{}: MiraServe could not be asked what it supports", super::PANEL_HELD)), Some("the panel's own certificate"));
        assert_eq!(super::held_name("mail ACME issuance failed: timed out"), None);
    }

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

    fn at(rfc3339: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(rfc3339).unwrap().with_timezone(&Utc)
    }

    #[test]
    fn lifetime_rule_scales_the_lead_with_the_lifetime() {
        let issued = at("2027-01-01T00:00:00Z");
        let lead = |days: i64, cap: u64| {
            let not_after = issued + TimeDelta::days(days);
            not_after - lifetime_renewal_point(issued, not_after, cap)
        };
        // 90 days: 30 days, as before.
        assert_eq!(lead(90, 30), TimeDelta::days(30));
        // 64 days: a third, ~21.3 days.
        assert_eq!(lead(64, 30), TimeDelta::days(64) / 3);
        assert_eq!(lead(64, 30).num_days(), 21);
        // 45 days: 15; 6 days: 2.
        assert_eq!(lead(45, 30), TimeDelta::days(15));
        assert_eq!(lead(6, 30), TimeDelta::days(2));
        // renewal_days_before_expiry is an upper bound.
        assert_eq!(lead(90, 10), TimeDelta::days(10));
        assert_eq!(lead(365, 30), TimeDelta::days(30));
        assert_eq!(lead(90, 0), TimeDelta::zero());
        // Huge settings do not overflow.
        assert_eq!(lead(90, u64::MAX), TimeDelta::days(30));
        // A broken certificate (not_after before not_before): due at not_after.
        assert_eq!(lifetime_renewal_point(issued, issued - TimeDelta::days(1), 30), issued - TimeDelta::days(1));
    }

    #[test]
    fn renewal_due_by_lifetime() {
        let issued = at("2027-01-01T00:00:00Z");
        let not_after = issued + TimeDelta::days(45);
        let point = not_after - TimeDelta::days(15);
        assert!(!renewal_due(issued, not_after, 30, None, TimeDelta::zero(), point - TimeDelta::seconds(1)));
        assert!(renewal_due(issued, not_after, 30, None, TimeDelta::zero(), point));
        // Expired: due.
        assert!(renewal_due(issued, not_after, 30, None, TimeDelta::zero(), not_after + TimeDelta::days(3)));
        // Six-day certificate: two days before expiry.
        let short = issued + TimeDelta::days(6);
        assert!(!renewal_due(issued, short, 30, None, TimeDelta::zero(), issued + TimeDelta::days(3)));
        assert!(renewal_due(issued, short, 30, None, TimeDelta::zero(), issued + TimeDelta::days(4)));
    }

    #[test]
    fn ari_brings_renewal_forward_but_never_delays_it() {
        let issued = at("2027-01-01T00:00:00Z");
        let not_after = issued + TimeDelta::days(90);
        let lifetime_point = not_after - TimeDelta::days(30);
        let six_hours = TimeDelta::hours(6);
        // ARI earlier than the lifetime rule (e.g. a revocation incident):
        // due from one check interval before its point, so the renewer does
        // not sleep past it.
        let early = issued + TimeDelta::days(10);
        assert!(renewal_due(issued, not_after, 30, Some(early), six_hours, early - six_hours));
        assert!(!renewal_due(issued, not_after, 30, Some(early), six_hours, early - six_hours - TimeDelta::seconds(1)));
        assert!(renewal_due(issued, not_after, 30, Some(early), TimeDelta::zero(), early));
        // A window wholly in the past: due.
        assert!(renewal_due(issued, not_after, 30, Some(issued + TimeDelta::days(1)), six_hours, issued + TimeDelta::days(20)));
        // ARI later than the lifetime rule: the lifetime rule wins.
        let late = not_after - TimeDelta::days(1);
        assert!(renewal_due(issued, not_after, 30, Some(late), six_hours, lifetime_point));
        assert!(!renewal_due(issued, not_after, 30, Some(late), six_hours, lifetime_point - TimeDelta::days(1)));
        // An expired certificate is due whatever ARI says.
        assert!(renewal_due(issued, not_after, 30, Some(not_after + TimeDelta::days(9)), six_hours, not_after + TimeDelta::seconds(1)));
        // A huge interval does not overflow.
        assert!(renewal_due(issued, not_after, 30, Some(late), TimeDelta::MAX, issued));
    }

    #[test]
    fn huge_renewal_days_do_not_panic() {
        let now = at("2027-01-01T00:00:00Z");
        assert!(certificate_needs_renewal(now + TimeDelta::days(400), u64::MAX, now));
        assert!(certificate_needs_renewal(now + TimeDelta::days(400), 1 << 50, now));
        assert!(!fallback_due(None, None, u64::MAX, now));
    }

    #[test]
    fn fallback_uses_the_stored_lifetime_when_known() {
        let issued = at("2027-01-01T00:00:00Z");
        let six_days = issued + TimeDelta::days(6);
        // Stored start: a 6-day certificate is due 2 days before expiry,
        // not every cycle as the fixed 30 days would say.
        assert!(!fallback_due(Some(issued), Some(six_days), 30, issued + TimeDelta::days(3)));
        assert!(fallback_due(Some(issued), Some(six_days), 30, issued + TimeDelta::days(4)));
        // No start: the fixed rule.
        assert!(fallback_due(None, Some(six_days), 30, issued + TimeDelta::days(1)));
        assert!(!fallback_due(None, Some(issued + TimeDelta::days(90)), 30, issued + TimeDelta::days(59)));
        // Nothing stored: not due.
        assert!(!fallback_due(Some(issued), None, 30, issued + TimeDelta::days(400)));
    }

    #[test]
    fn stored_records_are_reconciled_only_for_lets_encrypt_rows() {
        let file = at("2027-05-30T12:00:00Z");
        // Let's Encrypt row: any difference from the file.
        assert!(reconcile_wanted_for(Some("letsencrypt"), Some(file - TimeDelta::days(45)), file));
        assert!(reconcile_wanted_for(Some("letsencrypt"), None, file));
        // Same second (sub-second differences ignored): nothing to do.
        assert!(!reconcile_wanted_for(Some("letsencrypt"), Some(file + TimeDelta::milliseconds(300)), file));
        // Imported rows only through our own pending-deployment marker.
        assert!(!reconcile_wanted_for(Some("custom"), Some(file - TimeDelta::days(80)), file));
        assert!(!reconcile_wanted_for(None, None, file));
    }

    #[test]
    fn folder_state_decisions() {
        // Nothing marked: decide from the certificate.
        assert_eq!(pair_state(false, false, false), PairState::Settled);
        // Pending deployment: deploy, no order.
        assert_eq!(pair_state(false, false, true), PairState::DeployPending);
        // In progress with a pair that verifies: complete, deploy it (the
        // marker could not be removed, or the process stopped after the
        // certificate was written) - never a new order.
        assert_eq!(pair_state(true, true, false), PairState::DeployPending);
        assert_eq!(pair_state(true, true, true), PairState::DeployPending);
        // In progress with a missing, half-written, mismatched or expired
        // pair: issue again.
        assert_eq!(pair_state(true, false, false), PairState::Incomplete);
        assert_eq!(pair_state(true, false, true), PairState::Incomplete);
    }

    #[test]
    fn mail_markers_clear_only_after_every_consumer_loaded_the_pair() {
        // Arguments: same_folder, selects_mail, selects_panel, mail_deployed,
        // panel_loaded -> (clear mail pair, clear panel pair).
        // Mail uses mail.<apex>: the panel pair needs only the panel vhost.
        assert_eq!(mail_markers_to_clear(false, true, false, true, true), (true, true));
        assert_eq!(mail_markers_to_clear(false, true, false, false, true), (false, true));
        assert_eq!(mail_markers_to_clear(false, true, false, true, false), (true, false));
        // Mail uses the panel pair: the panel pair needs both; the unused
        // mail pair has no consumer.
        assert_eq!(mail_markers_to_clear(false, false, true, true, true), (true, true));
        assert_eq!(mail_markers_to_clear(false, false, true, false, true), (true, false));
        assert_eq!(mail_markers_to_clear(false, false, true, true, false), (true, false));
        // No mail certificate selected (none valid): only the panel vhost.
        assert_eq!(mail_markers_to_clear(false, false, false, false, true), (true, true));
        assert_eq!(mail_markers_to_clear(false, false, false, false, false), (true, false));
        // Host name = mail.<apex>: one folder, one marker, needs both.
        assert_eq!(mail_markers_to_clear(true, true, true, true, true), (true, true));
        assert_eq!(mail_markers_to_clear(true, true, true, true, false), (false, false));
        assert_eq!(mail_markers_to_clear(true, true, true, false, true), (false, false));
        assert_eq!(mail_markers_to_clear(true, false, false, false, true), (true, true));
    }

    fn write_pair(dir: &std::path::Path, not_after: (i32, u8, u8), matching_key: bool) -> String {
        let cert_path = dir.join("fullchain.pem");
        let mut params = rcgen::CertificateParams::new(vec!["example.org".to_owned()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(not_after.0, not_after.1, not_after.2);
        let key = rcgen::KeyPair::generate().unwrap();
        std::fs::write(&cert_path, params.self_signed(&key).unwrap().pem()).unwrap();
        let key_pem = if matching_key { key.serialize_pem() } else { rcgen::KeyPair::generate().unwrap().serialize_pem() };
        std::fs::write(dir.join("privkey.pem"), key_pem).unwrap();
        cert_path.to_str().unwrap().to_owned()
    }

    /// The folder state on disk: a verified pair left "in progress" is
    /// promoted to pending deployment (markers rewritten), a broken one is
    /// incomplete, and the in-progress marker of a broken pair stays.
    #[tokio::test]
    async fn folder_state_is_resolved_from_the_markers_and_the_pair() {
        let now = Utc::now();
        let present = |dir: &std::path::Path, m: &str| dir.join(m).exists();

        let good = tempfile::tempdir().unwrap();
        let cert = write_pair(good.path(), (2099, 1, 1), true);
        assert_eq!(resolve_pair_state(&cert, now).await, PairState::Settled);
        std::fs::write(good.path().join(DEPLOY_MARKER), b"x").unwrap();
        assert_eq!(resolve_pair_state(&cert, now).await, PairState::DeployPending);
        std::fs::remove_file(good.path().join(DEPLOY_MARKER)).unwrap();
        std::fs::write(good.path().join(RENEWAL_MARKER), b"x").unwrap();
        assert_eq!(resolve_pair_state(&cert, now).await, PairState::DeployPending);
        assert!(present(good.path(), DEPLOY_MARKER) && !present(good.path(), RENEWAL_MARKER));
        // Next cycle: still pending, no order.
        assert_eq!(resolve_pair_state(&cert, now).await, PairState::DeployPending);

        for (not_after, matching, truncate) in [((2099, 1, 1), false, false), ((2021, 1, 1), true, false), ((2099, 1, 1), true, true)] {
            let dir = tempfile::tempdir().unwrap();
            let cert = write_pair(dir.path(), not_after, matching);
            if truncate {
                std::fs::write(&cert, b"").unwrap();
            }
            std::fs::write(dir.path().join(RENEWAL_MARKER), b"x").unwrap();
            assert_eq!(resolve_pair_state(&cert, now).await, PairState::Incomplete);
            assert!(present(dir.path(), RENEWAL_MARKER) && !present(dir.path(), DEPLOY_MARKER));
        }
        // Missing certificate, marker present.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(RENEWAL_MARKER), b"x").unwrap();
        let missing = dir.path().join("fullchain.pem");
        assert_eq!(resolve_pair_state(missing.to_str().unwrap(), now).await, PairState::Incomplete);
    }

    /// A fresh certificate in a settled folder is not due.
    #[tokio::test]
    async fn a_fresh_certificate_is_not_due() {
        let dir = tempfile::tempdir().unwrap();
        let cert_path = write_pair(dir.path(), (2099, 1, 1), true);
        let now = Utc::now();
        let row = ExpiringDomain {
            id: uuid::Uuid::nil(),
            domain: "example.org".to_owned(),
            account_id: uuid::Uuid::nil(),
            ssl_cert_path: Some(cert_path),
            ssl_key_path: None,
            ssl_issuer: Some("letsencrypt".to_owned()),
            ssl_expiry: None,
            ssl_valid_from: None,
        };
        let ssl_config: SslConfig = toml::from_str("cert_base_dir = \"/nonexistent/amira-test/certs\"").unwrap();
        let mut ari = AriState::default();
        ari.begin_cycle();
        let check = site_certificate_due(&row, &ssl_config, &mut ari, now).await;
        assert!(!check.due);
        let file = check.file.unwrap();
        assert_eq!(file.names, vec!["example.org".to_owned()]);
        assert!(file.not_before < now && file.not_after > now);
        // Its stored expiry is missing: a Let's Encrypt row is reconciled.
        assert!(reconcile_wanted(&row, &file));
    }

    #[test]
    fn lifetime_due_matches_the_rule() {
        let issued = at("2027-01-01T00:00:00Z");
        let not_after = issued + TimeDelta::days(45);
        assert!(!lifetime_due(issued, not_after, 30, not_after - TimeDelta::days(16)));
        assert!(lifetime_due(issued, not_after, 30, not_after - TimeDelta::days(15)));
    }

    #[test]
    fn ari_backoff_doubles_up_to_a_day() {
        let hours: Vec<i64> = (0..8).map(|n| ari_backoff(n).num_hours()).collect();
        assert_eq!(hours, vec![1, 2, 4, 8, 16, 24, 24, 24]);
        assert_eq!(ari_backoff(u32::MAX), TimeDelta::hours(24));
    }

    #[test]
    fn ari_poll_interval_is_clamped() {
        let now = at("2027-01-01T00:00:00Z");
        assert_eq!(ari_next_poll(now, Duration::from_secs(0)), now + TimeDelta::hours(1));
        assert_eq!(ari_next_poll(now, Duration::from_secs(6 * 3600)), now + TimeDelta::hours(6));
        assert_eq!(ari_next_poll(now, Duration::from_secs(7 * 86400)), now + TimeDelta::hours(24));
        assert_eq!(ari_next_poll(now, Duration::MAX), now + TimeDelta::hours(24));
    }

    /// Cached windows are used until their poll time without a lookup (no
    /// account, no network here); certificates not seen in a completed
    /// cycle are dropped at its end, but kept after an interrupted one.
    #[tokio::test]
    async fn ari_state_uses_cached_windows_and_forgets_unseen_certificates() {
        let now = at("2027-01-01T00:00:00Z");
        let ssl_config: SslConfig = toml::from_str("cert_base_dir = \"/nonexistent/amira-test/certs\"").unwrap();
        let window = RenewalWindow { start: now - TimeDelta::hours(2), end: now + TimeDelta::days(1) };
        let point = letsencrypt::ari_renewal_point(window, "kept.AQ");
        let mut ari = AriState::default();
        ari.begin_cycle();
        for id in ["kept.AQ", "gone.Ag"] {
            ari.entries.insert(id.to_owned(), AriEntry { window: Some(window), next_poll: now + TimeDelta::hours(3), failures: 0 });
        }
        assert_eq!(ari.renewal_point(&ssl_config, "kept.AQ", now).await, Some(point));
        assert!(ari.account.is_none(), "no lookup while the cached window is fresh");
        // Interrupted cycle: nothing dropped.
        ari.end_cycle(false);
        assert!(ari.entries.contains_key("gone.Ag"));
        ari.begin_cycle();
        assert_eq!(ari.renewal_point(&ssl_config, "kept.AQ", now).await, Some(point));
        ari.end_cycle(true);
        assert!(ari.entries.contains_key("kept.AQ"));
        assert!(!ari.entries.contains_key("gone.Ag"));

        // Poll time passed, no saved ACME account: no lookup, no window for
        // an unknown certificate, the cached window stays usable.
        ari.begin_cycle();
        let later = now + TimeDelta::hours(4);
        assert_eq!(ari.renewal_point(&ssl_config, "new.Aw", later).await, None);
        assert!(matches!(ari.account, Some(None)));
        assert_eq!(ari.renewal_point(&ssl_config, "kept.AQ", later).await, Some(point));
        assert_eq!(ari.failures, 0);
        ari.end_cycle(true);

        // A directory without renewal information: no lookups for a day.
        ari.unsupported_until = Some(later + ARI_UNSUPPORTED_RETRY);
        assert!(!ari.supported(later));
        assert!(ari.supported(later + ARI_UNSUPPORTED_RETRY));
    }

    /// Failures back off per certificate and trip the per-cycle breaker;
    /// a new cycle resets the breaker, not the back-off.
    #[test]
    fn ari_failures_back_off_and_trip_the_breaker() {
        let now = at("2027-01-01T00:00:00Z");
        let mut ari = AriState::default();
        ari.begin_cycle();
        for n in 0..3 {
            assert!(ari.calls_allowed());
            ari.note_failure(format!("timeout {n}"));
            ari.entry_failed("slow.AQ", now);
        }
        assert!(!ari.calls_allowed());
        let entry = &ari.entries["slow.AQ"];
        assert_eq!(entry.failures, 3);
        assert_eq!(entry.next_poll, now + TimeDelta::hours(4));
        assert_eq!(ari.first_failure.as_deref(), Some("timeout 0"));
        // (renewal_point marks it seen in real cycles.)
        ari.seen.insert("slow.AQ".to_owned());
        ari.end_cycle(true);
        ari.begin_cycle();
        assert!(ari.calls_allowed());
        assert_eq!(ari.entries["slow.AQ"].failures, 3);
    }
}
