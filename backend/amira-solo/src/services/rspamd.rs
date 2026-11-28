//! Rspamd controller API proxy — fetch spam statistics and greylisting status.

use crate::error::AppError;
use serde::Serialize;

/// Aggregated statistics from the Rspamd controller.
#[derive(Debug, Serialize)]
pub struct RspamdStats {
    pub scanned: u64,
    pub spam_count: u64,
    pub ham_count: u64,
    pub actions: serde_json::Value,
}

/// Fetch overall scanning statistics from the Rspamd controller API.
pub async fn get_stats(client: &reqwest::Client) -> Result<RspamdStats, AppError> {
    let resp = client
        .get("http://127.0.0.1:11334/stat")
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Rspamd unreachable: {e}")))?;

    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| AppError::Internal(format!("Invalid Rspamd response: {e}")))?;

    Ok(RspamdStats {
        scanned: body["scanned"].as_u64().unwrap_or(0),
        spam_count: body["spam_count"].as_u64().unwrap_or(0),
        ham_count: body["ham_count"].as_u64().unwrap_or(0),
        actions: body["actions"].clone(),
    })
}

/// Fetch greylisting plugin statistics from Rspamd.
///
/// Returns a JSON value with greylisting status. If Rspamd is unreachable,
/// returns a fallback object with `enabled: false` rather than failing.
pub async fn get_greylisting(client: &reqwest::Client) -> Result<serde_json::Value, AppError> {
    let resp = client
        .get("http://127.0.0.1:11334/plugins/greylist/stats")
        .send()
        .await;

    match resp {
        Ok(r) => {
            let body: serde_json::Value = r
                .json()
                .await
                .unwrap_or(serde_json::json!({"enabled": false}));
            Ok(body)
        }
        Err(_) => Ok(serde_json::json!({"enabled": false, "error": "Rspamd unreachable"})),
    }
}
