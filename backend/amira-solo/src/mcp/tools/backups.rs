//! MCP tools for backup creation, restoration, and scheduling.

use std::sync::Arc;

use serde_json::Value;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::backup::{CreateBackupRequest, CreateScheduleRequest};
use crate::models::AuthUser;
use crate::services::backups;
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{bool_type, int_type, resolve_encryption_key, schema, str_type};

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "create_backup".into(),
            description: "Create a backup (full, files, database, or email).".into(),
            input_schema: schema(
                &[(
                    "backup_type",
                    "Backup type: 'full', 'files', 'database', 'email'",
                    str_type(),
                )],
                &[
                    (
                        "destination_id",
                        "UUID of remote backup destination",
                        str_type(),
                    ),
                    (
                        "backup_mode",
                        "Backup mode: 'full' (default) or 'incremental'",
                        str_type(),
                    ),
                ],
            ),
        },
        ToolDef {
            name: "list_backups".into(),
            description: "List all backups for the current account.".into(),
            input_schema: schema(&[], &[]),
        },
        ToolDef {
            name: "restore_backup".into(),
            description: "Restore a backup by its ID.".into(),
            input_schema: schema(
                &[("backup_id", "UUID of the backup to restore", str_type())],
                &[],
            ),
        },
        ToolDef {
            name: "schedule_backup".into(),
            description: "Create a recurring backup schedule. Daily, weekly and monthly schedules can run at a fixed time of day (time_of_day, HH:MM 24-hour, in the server's local time zone — see the timezone field of the result); without it the first run is one interval from now. Weekly runs repeat every 7 days at that time, starting with the first slot at least 6 days away.".into(),
            input_schema: schema(
                &[
                    (
                        "backup_type",
                        "Backup type: 'full', 'files', 'database', 'email'",
                        str_type(),
                    ),
                    (
                        "schedule",
                        "Frequency: 'hourly', 'daily', 'weekly', 'monthly'",
                        str_type(),
                    ),
                ],
                &[
                    ("retention_count", "Number of backups to retain", int_type()),
                    (
                        "destination_id",
                        "UUID of remote backup destination",
                        str_type(),
                    ),
                    (
                        "incremental_enabled",
                        "Enable incremental backups",
                        bool_type(),
                    ),
                    (
                        "full_frequency",
                        "Full backup frequency: 'daily', 'weekly', 'biweekly', 'monthly'",
                        str_type(),
                    ),
                    (
                        "time_of_day",
                        "Time of day to run, HH:MM 24-hour in the server's local time zone (e.g. '02:30'). Daily/weekly/monthly only.",
                        str_type(),
                    ),
                ],
            ),
        },
        ToolDef {
            name: "list_backup_schedules".into(),
            description: "List all backup schedules for the current account.".into(),
            input_schema: schema(&[], &[]),
        },
    ]
}

// ── Handlers ──────────────────────────────────────────────────────────────

pub async fn create_backup(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let backup_type = args
        .get("backup_type")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("backup_type is required".into()))?;
    let destination_id = match args.get("destination_id").and_then(|v| v.as_str()) {
        Some(s) => Some(
            s.parse::<Uuid>()
                .map_err(|_| AppError::BadRequest("destination_id must be a valid UUID".into()))?,
        ),
        None => None,
    };

    let req = CreateBackupRequest {
        backup_type: backup_type.to_owned(),
        destination_id,
        backup_mode: args
            .get("backup_mode")
            .and_then(|v| v.as_str())
            .map(String::from),
    };
    let enc_key = resolve_encryption_key(state);
    let backup = backups::create_backup(
        &state.db,
        user.id,
        req,
        enc_key,
        state.config.mysql.clone(),
        state.config.postgres_user.clone(),
    )
    .await?;
    Ok(ToolsCallResult::json(&backup))
}

pub async fn list_backups(
    _args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let list = backups::list_backups(&state.db, user.id).await?;
    Ok(ToolsCallResult::json(&list))
}

pub async fn restore_backup(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let id: Uuid = args
        .get("backup_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("backup_id is required".into()))?
        .parse()
        .map_err(|_| AppError::BadRequest("backup_id must be a valid UUID".into()))?;
    let warnings = backups::restore_backup(
        &state.db,
        id,
        user.id,
        state.config.mysql.as_ref(),
        state.config.postgres_user.as_ref(),
    )
    .await?;
    Ok(ToolsCallResult::json(
        &serde_json::json!({"restored": true, "backup_id": id.to_string(), "warnings": warnings}),
    ))
}

pub async fn schedule_backup(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let backup_type = args
        .get("backup_type")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("backup_type is required".into()))?;
    let schedule = args
        .get("schedule")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("schedule is required".into()))?;
    let destination_id = match args.get("destination_id").and_then(|v| v.as_str()) {
        Some(s) => Some(
            s.parse::<Uuid>()
                .map_err(|_| AppError::BadRequest("destination_id must be a valid UUID".into()))?,
        ),
        None => None,
    };

    let req = CreateScheduleRequest {
        backup_type: backup_type.to_owned(),
        schedule: schedule.to_owned(),
        retention_count: args
            .get("retention_count")
            .and_then(|v| v.as_i64())
            .map(|v| v as i32),
        destination_id,
        incremental_enabled: args.get("incremental_enabled").and_then(|v| v.as_bool()),
        full_frequency: args
            .get("full_frequency")
            .and_then(|v| v.as_str())
            .map(String::from),
        time_of_day: args
            .get("time_of_day")
            .and_then(|v| v.as_str())
            .map(String::from),
    };
    let sched = backups::create_schedule(&state.db, user.id, req).await?;
    let mut out = serde_json::to_value(&sched)
        .map_err(|e| AppError::Internal(format!("serialize schedule: {e}")))?;
    if let Some(obj) = out.as_object_mut() {
        obj.insert("timezone".into(), Value::String(server_timezone()));
    }
    Ok(ToolsCallResult::json(&out))
}

/// The server's time zone name (from /etc/timezone or the /etc/localtime
/// link), falling back to the current UTC offset.
fn server_timezone() -> String {
    if let Ok(tz) = std::fs::read_to_string("/etc/timezone") {
        let tz = tz.trim();
        if !tz.is_empty() {
            return tz.to_owned();
        }
    }
    if let Ok(link) = std::fs::read_link("/etc/localtime") {
        let link = link.to_string_lossy().into_owned();
        if let Some(idx) = link.find("zoneinfo/") {
            return link[idx + "zoneinfo/".len()..].to_owned();
        }
    }
    chrono::Local::now().format("UTC%:z").to_string()
}

pub async fn list_backup_schedules(
    _args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let schedules = backups::list_schedules(&state.db, user.id).await?;
    Ok(ToolsCallResult::json(&schedules))
}
