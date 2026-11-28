//! PHP settings and extension model types.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Per-domain PHP settings stored in the database.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct DomainPhpSettings {
    pub id: Uuid,
    pub domain_id: Uuid,
    pub account_id: Uuid,
    pub memory_limit: String,
    pub max_execution_time: i32,
    pub max_input_time: i32,
    pub post_max_size: String,
    pub upload_max_filesize: String,
    pub max_file_uploads: i32,
    pub max_input_vars: i32,
    pub display_errors: bool,
    pub error_reporting: String,
    pub date_timezone: String,
    pub session_gc_maxlifetime: i32,
    pub custom_settings: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Request body for updating domain PHP settings.
#[derive(Debug, Deserialize)]
pub struct UpdatePhpSettingsRequest {
    pub memory_limit: Option<String>,
    pub max_execution_time: Option<i32>,
    pub max_input_time: Option<i32>,
    pub post_max_size: Option<String>,
    pub upload_max_filesize: Option<String>,
    pub max_file_uploads: Option<i32>,
    pub max_input_vars: Option<i32>,
    pub display_errors: Option<bool>,
    pub error_reporting: Option<String>,
    pub date_timezone: Option<String>,
    pub session_gc_maxlifetime: Option<i32>,
    pub custom_settings: Option<serde_json::Value>,
}

/// A loaded PHP extension.
#[derive(Debug, Serialize)]
pub struct PhpExtension {
    pub name: String,
}

/// Response for listing PHP extensions.
#[derive(Debug, Serialize)]
pub struct PhpExtensionsResponse {
    pub php_version: String,
    pub extensions: Vec<PhpExtension>,
}

// ── PHP Tools types ─────────────────────────────────────────────────

/// Request body for running a Composer command.
#[derive(Debug, Deserialize)]
pub struct ComposerCommandRequest {
    pub command: String,
}

/// Request body for running an Artisan command.
#[derive(Debug, Deserialize)]
pub struct PhpToolArtisanRequest {
    pub command: String,
}

/// Generic command response for Composer and Artisan commands.
#[derive(Debug, Serialize)]
pub struct PhpToolCommandResponse {
    pub output: String,
}

/// Response from the tools check endpoint — tells frontend what tools are available.
#[derive(Debug, Serialize)]
pub struct PhpToolsCheckResponse {
    pub has_composer_json: bool,
    pub has_composer_lock: bool,
    pub has_artisan: bool,
    pub has_vendor: bool,
    pub document_root: Option<String>,
    pub suggested_docroots: Vec<String>,
}

/// Request body for updating the document root subdirectory.
#[derive(Debug, Deserialize)]
pub struct UpdateDocRootRequest {
    pub document_root: String,
}

// ── PHP Version Management types ────────────────────────────────────

/// A PHP version with its install/active status.
#[derive(Debug, Serialize)]
pub struct PhpVersionInfo {
    /// Major.minor version string, e.g. "8.3".
    pub version: String,
    /// Whether this PHP version is installed on the system.
    pub installed: bool,
    /// Whether the php-fpm service for this version is running.
    pub active: bool,
    /// Whether this is the default CLI version (via `update-alternatives`).
    pub is_default: bool,
}

/// Response for listing PHP versions.
#[derive(Debug, Serialize)]
pub struct PhpVersionsResponse {
    /// All known PHP versions with status info.
    pub versions: Vec<PhpVersionInfo>,
    /// The current default CLI version.
    pub default_version: String,
}

/// Request body for install/uninstall/set-default PHP version operations.
#[derive(Debug, Deserialize)]
pub struct PhpVersionRequest {
    /// Major.minor version string, e.g. "8.3".
    pub version: String,
}
