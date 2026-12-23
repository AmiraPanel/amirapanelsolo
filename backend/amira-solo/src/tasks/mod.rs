//! Background tasks -- merged from amira-daemon into the single Solo binary.
//!
//! All tasks run as `tokio::spawn`ed infinite loops with configurable intervals.
//! The `spawn_all()` function is called from `main.rs` after the database pool
//! and configuration are ready.

mod account_usage;
mod alert_checker;
mod backup_scheduler;
mod cloudflare_task;
pub(crate) mod ddns_checker;
mod docker_mount_guard;
mod firewall_log_parser;
mod geoip_task;
mod health_checker;
mod ipdb_updater;
mod log_aggregator;
mod lynis_scheduler;
mod metrics_aggregator;
mod metrics_collector;
mod notification_dispatcher;
mod panel_backup;
mod php_fpm_pool_guard;
mod process_monitor_task;
mod rbl_checker;
mod rootkit_checker;
mod security_checkup_task;
mod security_scanner_task;
mod ssl_renewer;
mod terminal_cleanup;
mod update_checker;
mod workload_collector;

use sqlx::PgPool;

use crate::config::Config;

/// Spawn all background tasks.  Called once from `main()` after the DB pool
/// and configuration are established.
pub async fn spawn_all(
    db: PgPool,
    config: Config,
    cached_license_limits: Option<
        std::sync::Arc<tokio::sync::RwLock<crate::services::license::LicenseLimits>>,
    >,
) {
    // Scans left `running` by the previous process can never finish.
    crate::services::scan_jobs::fail_interrupted_jobs(&db).await;

    // ── Core metrics & monitoring ───────────────────────────────────────

    // Metrics collector: every 5 seconds
    tokio::spawn(metrics_collector::run(db.clone(), 5));

    // Metrics aggregator: every 5 minutes (300s)
    tokio::spawn(metrics_aggregator::run(db.clone(), 300));

    // Alert checker: every 60 seconds
    tokio::spawn(alert_checker::run(db.clone()));

    // Per-workload usage (containers, the owner's PHP/Node/Python/apps,
    // services) for Monitoring → Apps & services: every 60 seconds.
    tokio::spawn(workload_collector::run(db.clone(), workload_collector::INTERVAL_SECS));

    // ── Backups ─────────────────────────────────────────────────────────

    let encryption_key = config
        .backups
        .as_ref()
        .and_then(|b| b.encryption_key.as_ref())
        .and_then(|k| crate::services::crypto::parse_encryption_key(k).ok());

    // Backup scheduler: every 60 seconds
    tokio::spawn(backup_scheduler::run(
        db.clone(),
        encryption_key,
        config.mysql.clone(),
        config.postgres_user.clone(),
    ));

    // Panel self-backup: daily at 3:00 AM
    tokio::spawn(panel_backup::run(db.clone(), config.database.url.clone(), encryption_key));

    // Account disk + bandwidth usage (dashboard meters; the backup disk
    // guard sizes backups from it): every hour.
    tokio::spawn(account_usage::run(
        db.clone(),
        config.email.as_ref().map(|e| e.mail_base_dir.clone()).unwrap_or_else(|| "/var/mail/vhosts".to_owned()),
        3600,
    ));

    // ── Log aggregation & session cleanup ────────────────────────────────

    // Log aggregator: every 15 minutes (900s)
    tokio::spawn(log_aggregator::run(db.clone(), 900));
    // MiraServe variant: MiraServe writes one log for the whole server; this
    // task splits it into the per-site files the aggregator (and every other
    // reader) expects. Bandwidth stays zero: the size is not in its log.
    if let Some(rt) = crate::services::webserver::miraserve::runtime() {
        if crate::services::webserver::is_miraserve() {
            tokio::spawn(crate::services::webserver::access_split::run(rt));
        }
    }

    // GeoIP country database for the analytics: checked daily
    tokio::spawn(geoip_task::run());

    // Terminal session cleanup: every 60 seconds
    tokio::spawn(terminal_cleanup::run(db.clone(), 60));

    // OAuth cleanup: every 5 minutes -- expired auth codes + refresh tokens
    tokio::spawn(cleanup_oauth_tokens(db.clone()));

    // Audit log cleanup: every 1 hour
    tokio::spawn(cleanup_audit_log(db.clone()));

    // ── SSL renewal ─────────────────────────────────────────────────────

    if let Some(ssl_config) = config.ssl.clone() {
        tokio::spawn(ssl_renewer::run(
            db.clone(),
            ssl_config,
            config.paths.clone(),
            config.dns.clone(),
        ));
    } else {
        tracing::warn!("No [ssl] configuration found, SSL renewal disabled");
    }

    // ── Security tasks ──────────────────────────────────────────────────

    let security_config = config.security.clone();

    // Scheduled ClamAV scans: every 60 seconds
    tokio::spawn(security_scanner_task::run(
        db.clone(),
        60,
        security_config.clamscan_path.clone(),
        security_config.quarantine_dir.clone(),
    ));

    // Firewall log parser: every 60 seconds
    tokio::spawn(firewall_log_parser::run(db.clone(), 60));

    // Lynis audit scheduler: check daily (86400s), run weekly
    tokio::spawn(lynis_scheduler::run(
        db.clone(),
        86400,
        security_config.lynis_path.clone(),
        security_config.lynis_timeout_secs,
    ));

    // Rootkit checker: check daily (86400s), run weekly
    tokio::spawn(rootkit_checker::run(
        db.clone(),
        86400,
        security_config.rkhunter_path.clone(),
        security_config.chkrootkit_path.clone(),
        security_config.rootkit_timeout_secs,
    ));

    // IP blocklist updater: every 1 hour (3600s)
    // Also applies the bot protection / blocklist guard to nginx at start.
    tokio::spawn(ipdb_updater::run(db.clone(), 3600, config.paths.clone()));

    // WAF events: read the ModSecurity audit log into waf_events every 30 s
    // (nothing to do where the WAF is not installed).
    tokio::spawn(crate::services::waf_audit_log::run(db.clone()));
    // Bring a panel-written WAF configuration up to date: the rules loaded
    // once instead of once per website, current panel defaults.
    tokio::spawn(crate::services::modsecurity::heal_config(db.clone(), config.paths.clone()));
    {
        // The WAF Host guard include in every existing site file.
        let (db, paths) = (db.clone(), config.paths.clone());
        tokio::spawn(async move { crate::services::nginx::add_host_guard_includes(&db, &paths).await });
    }

    // RBL checker: every 6 hours (21600s)
    tokio::spawn(rbl_checker::run(
        db.clone(),
        21600,
        security_config.server_ips.clone(),
        config.dns.clone(),
    ));

    // Process monitor: every N seconds (only if enabled)
    if security_config.process_monitor_enabled {
        tokio::spawn(process_monitor_task::run(
            db.clone(),
            security_config.process_monitor_interval_secs,
        ));
    }

    // ── Notifications ───────────────────────────────────────────────────

    // Notification dispatcher: every 15 seconds
    tokio::spawn(notification_dispatcher::run(db.clone(), 15, encryption_key));

    // LB health checker: every 30 seconds
    tokio::spawn(health_checker::run(db.clone(), 30));
    // Hosting accounts' load balancer backends: re-checked every 10 minutes
    // (a loopback port changes owner when an app or container is deleted).
    tokio::spawn(crate::services::load_balancer::run_backend_sweep(db.clone(), config.paths.clone()));

    // ── Docker bind-mount guard ─────────────────────────────────────────

    // Docker's own `--restart` policies respawn containers after a host or
    // daemon restart without going through the panel, so their bind mounts are
    // never re-validated. Sweep at startup and then hourly.
    tokio::spawn(docker_mount_guard::run(db.clone()));

    // ── PHP-FPM pool self-heal (once at boot) ───────────────────────────

    // Accounts that never went through `create_account` (installer-seeded
    // admin, pre-pool imports) have vhosts pointing at sockets no pool
    // creates → 502. Create every missing pool once so existing installs
    // repair themselves without operator action.
    tokio::spawn(php_fpm_pool_guard::run(db.clone()));

    // nginx maps the site templates rely on ($amira_https/$amira_scheme):
    // written at every start so a source install or a hand edit heals.
    // Then the analytics access log format (`amira`):
    // conf.d file written when missing, existing site blocks switched from
    // `combined`, one nginx -t + reload, nothing done when already current.
    let nginx_paths = config.paths.clone();
    let front_db = db.clone();
    let kinds_config = config.clone();
    tokio::spawn(async move {
        // Which existing sites are proxies (apps, containers): recorded once
        // for sites older than the table.
        crate::services::webserver::backfill_site_kinds(&kinds_config).await;
        // MiraServe variant: write the one configuration file from the
        // panel's records at every start (first start after the install,
        // a file edited by hand, a record changed while the panel was down).
        if crate::services::webserver::is_miraserve() {
            if let Err(e) = crate::services::nginx::reload_nginx().await {
                tracing::error!(error = %e, "MiraServe configuration could not be applied at start");
            }
        }
        match crate::services::nginx::ensure_forwarded_proto_conf().await {
            Ok(true) => {
                if let Err(e) = crate::services::nginx::reload_nginx().await {
                    tracing::warn!(error = %e, "nginx reload after writing the forwarded-proto maps failed");
                }
            }
            Ok(false) => {}
            Err(e) => tracing::warn!(error = %e, "nginx forwarded-proto maps could not be written"),
        }
        if let Err(e) = crate::services::nginx::heal_access_log_format(&nginx_paths).await {
            tracing::warn!(error = %e, "nginx analytics log format could not be applied");
        }
        // WordPress/Laravel/… sites need "not a file → index.php" (pretty
        // URLs); kept in step with the installed apps from here on.
        crate::services::front_controller::run(front_db, nginx_paths).await;
    });

    // Webmail server block named after the panel host (setups behind NAT
    // before 1.7.2 kept the installer's name → webmail showed the panel).
    if let Some(ssl) = config.ssl.as_ref() {
        tokio::spawn(crate::routes::setup::heal_webmail_vhost_name(
            db.clone(),
            ssl.acme_challenge_dir.clone(),
        ));
    }

    // AI agent upload sessions: close idle/expired ones, delete partial data.
    tokio::spawn(crate::services::agent_upload::expire_task(db.clone()));

    // Hosting homes the web server cannot enter (installs before 1.6.1
    // created the admin's home 0750 → every site 403): fix once at boot.
    tokio::spawn(crate::services::system_user::heal_web_access(
        db.clone(),
        config.paths.home_base.clone(),
    ));

    // DDNS checker: default every 300 seconds (configurable via DB)
    tokio::spawn(ddns_checker::run(db.clone(), 300, encryption_key));

    // Behind NAT: keep DNS records on the public address (every 5 minutes)
    if let Some(dns) = config.dns.clone() {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        tokio::spawn(crate::services::public_ip::run(db.clone(), dns, client, encryption_key));
    }

    // PostGIS: repair of hosting databases an older release set up,
    // at start once the hosting cluster answers, then hourly.
    if let Some(pg) = config.postgres_user.clone() {
        tokio::spawn(crate::services::pg_repair::run(db.clone(), pg));
    }

    // Cloudflare: visitor-IP trust state, IP ranges (daily), nginx trusted
    // proxies (applied shortly after start), tunnel route upkeep
    tokio::spawn(cloudflare_task::run(db.clone(), encryption_key, config.paths.clone()));
    if let Some(key) = encryption_key {
        tokio::spawn(cloudflare_task::sync_origins(
            db.clone(),
            key,
            crate::services::cloudflare_tunnel::server_ips(&config),
        ));
    }

    // Mail server: per-domain certificates (SNI), hourly
    tokio::spawn(crate::services::mail_sni::run(db.clone()));

    // Hacked-mailbox defence: sending limits (held mail, auto-pause, bounce
    // alerts) and login protection (password guessing per mailbox, locks)
    tokio::spawn(crate::services::mail_limits::run(db.clone()));
    tokio::spawn(crate::services::mail_login_guard::run(db.clone(), config.email.clone()));

    // MiraServe: owed and expiring address-list applies (every minute).
    if crate::services::webserver::is_miraserve() {
        tokio::spawn(crate::services::web_guard::run_miraserve_upkeep(db.clone(), config.paths.clone()));
    }





    // Security Checkup: daily at the configured time; weekly/daily summary
    tokio::spawn(security_checkup_task::run(
        crate::services::security_checkup::CheckupContext::from_config(
            db.clone(),
            &config,
            crate::services::security_checkup::Owner::Api,
        ),
    ));
    tokio::spawn(crate::services::security_digest::run(db.clone(), encryption_key));

    // AutoSSL: certificates for new domains once DNS points here, hourly sweep
    crate::services::auto_ssl::spawn(db.clone(), config.clone());

    // ── Solo Full: email IP pool, email marketing ───────────────────────


    // ── Update checker ──────────────────────────────────────────────────

    let update_http_client = reqwest::Client::builder()
        .pool_max_idle_per_host(2)
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    tokio::spawn(update_checker::run(db.clone(), update_http_client));

    // ── Solo Full: license re-validation, telemetry heartbeat ───────────

    // The Community edition has no license to re-validate.
    let _ = cached_license_limits;

    tracing::info!("All background tasks spawned");
}

/// Periodically delete old audit log entries based on the configured retention period.
async fn cleanup_audit_log(db: sqlx::PgPool) {
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(3600));
    loop {
        interval.tick().await;

        // Read retention days from panel_settings (default 90).
        let days: i64 = sqlx::query_scalar::<_, Option<String>>(
            "SELECT value FROM panel_settings WHERE key = 'audit_log_retention_days'",
        )
        .fetch_optional(&db)
        .await
        .ok()
        .flatten()
        .flatten()
        .and_then(|v| v.parse().ok())
        .unwrap_or(90);

        if days <= 0 {
            continue;
        }

        match sqlx::query(
            "DELETE FROM audit_log WHERE created_at < NOW() - make_interval(days => $1::integer)",
        )
        .bind(days)
        .execute(&db)
        .await
        {
            Ok(result) => {
                let count = result.rows_affected();
                if count > 0 {
                    tracing::info!(count, days, "Purged old audit log entries");
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "Failed to purge old audit log entries");
            }
        }
    }
}

/// Periodically delete expired OAuth authorization codes and refresh tokens.
async fn cleanup_oauth_tokens(db: sqlx::PgPool) {
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(300));
    loop {
        interval.tick().await;

        // Clean expired authorization codes.
        match sqlx::query("DELETE FROM oauth_authorization_codes WHERE expires_at < NOW()")
            .execute(&db)
            .await
        {
            Ok(result) => {
                let count = result.rows_affected();
                if count > 0 {
                    tracing::debug!(count, "Cleaned up expired OAuth authorization codes");
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "Failed to clean up expired OAuth authorization codes");
            }
        }

        // Clean expired refresh tokens.
        match sqlx::query("DELETE FROM refresh_tokens WHERE expires_at < NOW()")
            .execute(&db)
            .await
        {
            Ok(result) => {
                let count = result.rows_affected();
                if count > 0 {
                    tracing::debug!(count, "Cleaned up expired OAuth refresh tokens");
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "Failed to clean up expired OAuth refresh tokens");
            }
        }
    }
}
