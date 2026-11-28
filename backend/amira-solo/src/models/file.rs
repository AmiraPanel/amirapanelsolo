use serde::{Deserialize, Serialize};

/// A file or directory entry in the file manager.
#[derive(Debug, Clone, Serialize)]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub permissions: String,
    pub modified: Option<String>,
}

/// Request body for creating a file or directory.
#[derive(Debug, Deserialize)]
pub struct CreateFileRequest {
    pub path: String,
    pub is_dir: bool,
    #[serde(default)]
    pub content: Option<String>,
}

/// Request body for renaming / moving a file.
#[derive(Debug, Deserialize)]
pub struct RenameRequest {
    pub old_path: String,
    pub new_path: String,
}

/// Request body for deleting files.
#[derive(Debug, Deserialize)]
pub struct DeleteRequest {
    pub paths: Vec<String>,
}

/// Request body for changing permissions.
#[derive(Debug, Deserialize)]
pub struct ChmodRequest {
    pub path: String,
    pub mode: String,
}

/// Request body for creating an archive.
#[derive(Debug, Deserialize)]
pub struct ArchiveRequest {
    pub paths: Vec<String>,
    pub destination: String,
    /// "zip" or "tar.gz"
    #[serde(default = "default_archive_format")]
    pub format: String,
}

/// Request body for extracting an archive.
#[derive(Debug, Deserialize)]
pub struct ExtractRequest {
    pub path: String,
    pub destination: String,
}

/// Request body for reading/writing file content.
#[derive(Debug, Deserialize)]
pub struct FileContentRequest {
    pub path: String,
    pub content: String,
}

fn default_archive_format() -> String {
    "zip".to_owned()
}
