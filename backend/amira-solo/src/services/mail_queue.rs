//! Postfix mail queue management — list, flush, delete, and purge queue entries.

use crate::error::AppError;
use serde::Serialize;

/// A single entry from the Postfix mail queue.
#[derive(Debug, Serialize)]
pub struct QueueEntry {
    pub queue_id: String,
    pub sender: String,
    pub recipients: Vec<String>,
    pub size: u64,
    pub arrival_time: String,
    pub status: String,
    pub reason: Option<String>,
}

/// List mail queue entries by running `postqueue -j`.
///
/// Postfix outputs one JSON object per line (NDJSON format).
/// Returns an empty vec when the queue is empty.
pub async fn list_queue() -> Result<Vec<QueueEntry>, AppError> {
    // postqueue is setgid postdrop and usable by any local user by default;
    // the old `sudo postqueue` was not whitelisted, so the refusal produced
    // empty stdout and the UI reported an empty queue regardless of reality.
    let output = tokio::process::Command::new("postqueue")
        .args(["-j"])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("Failed to run postqueue: {e}")))?;
    if !output.status.success() {
        return Err(AppError::SystemCommand(format!(
            "postqueue -j failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }

    if output.stdout.is_empty() {
        return Ok(vec![]);
    }

    // postqueue -j outputs one JSON object per line (NDJSON)
    let mut entries = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(line) {
            entries.push(QueueEntry {
                queue_id: val["queue_id"].as_str().unwrap_or("").to_string(),
                sender: val["sender"].as_str().unwrap_or("").to_string(),
                recipients: val["recipients"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|r| r["address"].as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default(),
                size: val["message_size"].as_u64().unwrap_or(0),
                arrival_time: val["arrival_time_iso"]
                    .as_str()
                    .or_else(|| val["arrival_time"].as_str())
                    .unwrap_or("")
                    .to_string(),
                status: val["queue_name"].as_str().unwrap_or("unknown").to_string(),
                reason: val["recipients"]
                    .as_array()
                    .and_then(|arr| arr.first())
                    .and_then(|r| r["delay_reason"].as_str().map(String::from)),
            });
        }
    }
    Ok(entries)
}

/// Flush the entire Postfix queue, requesting immediate delivery attempts.
pub async fn flush_queue() -> Result<(), AppError> {
    let output = tokio::process::Command::new("postqueue")
        .args(["-f"])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("Failed to flush queue: {e}")))?;
    if !output.status.success() {
        return Err(AppError::SystemCommand(
            String::from_utf8_lossy(&output.stderr).to_string(),
        ));
    }
    Ok(())
}

/// Delete a specific queue entry by its queue ID.
///
/// The queue ID is one postqueue printed: letters and digits (a trailing
/// `*` active or `!` held marker is dropped). The root helper accepts
/// `postsuper -d <id>` only, never `-d ALL`.
pub async fn delete_entry(queue_id: &str) -> Result<(), AppError> {
    let id = clean_queue_id(queue_id)?;
    postsuper_many("-d", &[id]).await
}

/// A queue ID as postsuper takes it, or a validation error.
fn clean_queue_id(queue_id: &str) -> Result<String, AppError> {
    let id = queue_id.trim().trim_end_matches(['*', '!']);
    if id.len() < 6 || id.len() > 20 || !id.chars().all(|c| c.is_ascii_alphanumeric()) || id == "ALL" {
        return Err(AppError::Validation("Invalid queue ID".to_string()));
    }
    Ok(id.to_owned())
}

/// `postsuper <flag> ID` for many queue IDs (`-H` release from hold, `-d`
/// delete), 50 per call, all with the same flag (rootfs: `postsuper` in
/// `-d ID`/`-H ID` pairs only).
pub async fn postsuper_many(flag: &str, ids: &[String]) -> Result<(), AppError> {
    if !["-H", "-d"].contains(&flag) {
        return Err(AppError::Validation("unsupported postsuper action".to_owned()));
    }
    if ids.iter().any(|id| id.len() < 6 || id.len() > 20 || !id.chars().all(|c| c.is_ascii_alphanumeric())) {
        return Err(AppError::Validation("Invalid queue ID".to_owned()));
    }
    for chunk in ids.chunks(50) {
        let mut cmd = crate::sudo::Sudo::new();
        cmd.arg("postsuper");
        for id in chunk {
            cmd.args([flag, id.as_str()]);
        }
        let output = cmd
            .output()
            .await
            .map_err(|e| AppError::SystemCommand(format!("Failed to run postsuper: {e}")))?;
        if !output.status.success() {
            return Err(AppError::SystemCommand(String::from_utf8_lossy(&output.stderr).to_string()));
        }
    }
    Ok(())
}

/// Purge all entries from the mail queue: every queued message by its ID
/// (the helper has no `postsuper -d ALL`; mail that arrives meanwhile stays).
pub async fn purge_queue() -> Result<(), AppError> {
    let ids = list_queue()
        .await?
        .iter()
        .filter_map(|e| clean_queue_id(&e.queue_id).ok())
        .collect::<Vec<_>>();
    if ids.is_empty() {
        return Ok(());
    }
    postsuper_many("-d", &ids).await
}

#[cfg(test)]
mod queue_id_tests {
    use super::clean_queue_id;

    #[test]
    fn queue_ids_are_plain_ids() {
        assert_eq!(clean_queue_id("4F2A1B3C9D*").unwrap(), "4F2A1B3C9D");
        assert_eq!(clean_queue_id("4F2A1B3C9D!").unwrap(), "4F2A1B3C9D");
        assert!(clean_queue_id("ALL").is_err());
        assert!(clean_queue_id("-d").is_err());
        assert!(clean_queue_id("4F2A 1B3C").is_err());
        assert!(clean_queue_id("abc").is_err());
    }
}
