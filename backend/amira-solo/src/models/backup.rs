use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Backup record from the `backups` table.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct Backup {
    pub id: Uuid,
    pub account_id: Uuid,
    pub backup_type: String,
    pub file_path: Option<String>,
    pub size_bytes: Option<i64>,
    pub status: Option<String>,
    pub remote_destination: Option<String>,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub error_message: Option<String>,
    pub schedule_id: Option<Uuid>,
    /// Remote backup destination (Phase 3).
    pub destination_id: Option<Uuid>,
    pub remote_status: Option<String>,
    pub remote_path: Option<String>,
    pub remote_error: Option<String>,
    /// Backup mode: 'full' or 'incremental'.
    pub backup_mode: String,
    /// Parent backup ID for incremental backups (the previous full or incremental).
    pub parent_backup_id: Option<Uuid>,
    /// Path to the tar --listed-incremental snapshot file.
    pub snapshot_path: Option<String>,
}

/// Backup schedule record from the `backup_schedules` table.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct BackupSchedule {
    pub id: Uuid,
    pub account_id: Uuid,
    pub backup_type: String,
    pub schedule: String,
    pub retention_count: i32,
    pub is_active: Option<bool>,
    pub last_run: Option<DateTime<Utc>>,
    pub next_run: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// Remote backup destination for scheduled backups (Phase 3).
    pub destination_id: Option<Uuid>,
    /// Whether incremental backups are enabled for this schedule.
    pub incremental_enabled: bool,
    /// How often to force a full backup when incremental is enabled.
    pub full_frequency: String,
    /// When the last full backup was created by this schedule.
    pub last_full_at: Option<DateTime<Utc>>,
    /// Optional time of day (`HH:MM`, server local time) for daily, weekly
    /// and monthly schedules. `None` = one interval after the previous run.
    #[sqlx(default)]
    pub time_of_day: Option<String>,
}

/// Request to create a backup.
#[derive(Debug, Deserialize)]
pub struct CreateBackupRequest {
    pub backup_type: String,
    /// Optional remote destination to upload the backup to after completion.
    pub destination_id: Option<Uuid>,
    /// Backup mode: 'full' (default) or 'incremental'.
    pub backup_mode: Option<String>,
}

/// Request to create a backup schedule.
#[derive(Debug, Deserialize)]
pub struct CreateScheduleRequest {
    pub backup_type: String,
    /// One of: hourly, daily, weekly, monthly
    pub schedule: String,
    pub retention_count: Option<i32>,
    /// Optional remote destination for scheduled backups.
    pub destination_id: Option<Uuid>,
    /// Enable incremental backups for this schedule.
    pub incremental_enabled: Option<bool>,
    /// How often to force a full backup (daily, weekly, biweekly, monthly).
    pub full_frequency: Option<String>,
    /// Optional `HH:MM` (server local time) for daily/weekly/monthly schedules.
    #[serde(default)]
    pub time_of_day: Option<String>,
}

/// Request to update a backup schedule.
#[derive(Debug, Deserialize)]
pub struct UpdateScheduleRequest {
    pub schedule: Option<String>,
    pub retention_count: Option<i32>,
    pub is_active: Option<bool>,
    /// Enable incremental backups for this schedule.
    pub incremental_enabled: Option<bool>,
    /// How often to force a full backup (daily, weekly, biweekly, monthly).
    pub full_frequency: Option<String>,
    /// Outer `None` means omitted; `Some(None)` explicitly clears it.
    #[serde(default, deserialize_with = "deserialize_optional_destination")]
    pub destination_id: Option<Option<Uuid>>,
    /// Outer `None` means omitted; `Some(None)` (JSON null or "") clears it.
    #[serde(default, deserialize_with = "deserialize_optional_time")]
    pub time_of_day: Option<Option<String>>,
}

fn deserialize_optional_time<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer)
        .map(|v| Some(v.filter(|s| !s.trim().is_empty())))
}

fn deserialize_optional_destination<'de, D>(
    deserializer: D,
) -> Result<Option<Option<Uuid>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<Uuid>::deserialize(deserializer).map(Some)
}

/// Request to restore a backup.
#[derive(Debug, Deserialize)]
pub struct RestoreRequest {
    /// Optional: only restore a specific part of a full backup (files, database, email).
    pub restore_type: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_schedule_distinguishes_omitted_null_and_destination() {
        let omitted: UpdateScheduleRequest = serde_json::from_str("{}").unwrap();
        assert!(omitted.destination_id.is_none());

        let cleared: UpdateScheduleRequest =
            serde_json::from_str(r#"{"destination_id":null}"#).unwrap();
        assert!(matches!(cleared.destination_id, Some(None)));

        let id = Uuid::new_v4();
        let value: UpdateScheduleRequest =
            serde_json::from_str(&format!(r#"{{"destination_id":"{id}"}}"#)).unwrap();
        assert_eq!(value.destination_id, Some(Some(id)));
    }
}
