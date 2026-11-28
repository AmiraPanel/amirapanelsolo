//! Daily Security Checkup (`services::security_checkup`), ported from
//! amira-daemon.
//!
//! Every minute: is today's run due (`security_checkup_enabled` and
//! `security_checkup_time` in `panel_settings`, server-local time, once per
//! day — a server that was off at that time runs it when it is back)? If so,
//! run every check, then record a `security_checkup` security event when the
//! run found NEW critical/high findings or the score dropped since the
//! previous scheduled run; the notification dispatcher sends it to the
//! admins' channels. The schedule never applies fixes.

use std::time::Duration;

use crate::services::security_checkup::{
    self as checkup, CheckupContext, Owner, Start, Trigger,
};

/// Main loop.
pub async fn run(ctx: CheckupContext) {
    // A run this process left behind when it stopped (Solo is one process).
    checkup::fail_interrupted(&ctx.db, Owner::Api).await;
    // Give the services a moment after a (re)start or an upgrade.
    tokio::time::sleep(Duration::from_secs(120)).await;
    tracing::info!("Security checkup scheduler started (daily, time from Settings)");
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        match checkup::scheduled_run_due(&ctx.db).await {
            Ok(true) => run_once(&ctx).await,
            Ok(false) => {}
            Err(e) => tracing::warn!(error = %e, "could not read the security checkup schedule"),
        }
    }
}

async fn run_once(ctx: &CheckupContext) {
    let run = match checkup::start_run(&ctx.db, Trigger::Scheduled, Owner::Api, None).await {
        Ok(Start::Started(run)) => run,
        Ok(Start::AlreadyRunning(r)) => {
            // A manual run is in progress; the scheduled one starts after it.
            tracing::debug!(
                run_id = r.id,
                "security checkup already running; scheduled run waits"
            );
            return;
        }
        Err(e) => {
            tracing::error!(error = %e, "could not start the scheduled security checkup");
            return;
        }
    };
    tracing::info!(run_id = run.id, "Scheduled security checkup started");
    match checkup::execute_run(ctx, run.id).await {
        Ok(done) => match checkup::notify_after_scheduled(&ctx.db, done.id).await {
            Ok(true) => {
                tracing::info!(run_id = done.id, score = ?done.score, "security checkup: admins notified")
            }
            Ok(false) => {
                tracing::info!(run_id = done.id, score = ?done.score, "security checkup: nothing new to report")
            }
            Err(e) => {
                tracing::error!(run_id = done.id, error = %e, "security checkup notification failed")
            }
        },
        Err(e) => tracing::error!(run_id = run.id, error = %e, "scheduled security checkup failed"),
    }
}
