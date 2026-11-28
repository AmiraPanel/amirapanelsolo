use serde::Serialize;

/// Admin: server-wide disk overview.
#[derive(Debug, Serialize)]
pub struct DiskOverview {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub usage_pct: f64,
    pub categories: Vec<DiskCategory>,
}

/// A disk-usage category (shared between admin overview and user breakdown).
#[derive(Debug, Serialize)]
pub struct DiskCategory {
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
    pub cleanable: bool,
    /// False for the computed "Other" row (no single folder to open).
    pub browsable: bool,
}

/// A single entry when browsing a directory.
#[derive(Debug, Serialize)]
pub struct DirectoryEntry {
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
    pub is_dir: bool,
}

/// Result of a cleanup action.
#[derive(Debug, Serialize)]
pub struct CleanupResult {
    pub category: String,
    pub freed_bytes: u64,
}

/// User: account-level disk usage against plan quota.
#[derive(Debug, Serialize)]
pub struct AccountDiskUsage {
    pub quota_bytes: u64,
    pub used_bytes: u64,
    pub usage_pct: f64,
    pub breakdown: Vec<DiskCategory>,
}

/// Cleanup request body.
#[derive(Debug, serde::Deserialize)]
pub struct CleanupRequest {
    pub category: String,
}
