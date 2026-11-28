use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A hosting plan template with resource limits.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct Plan {
    pub id: Uuid,
    pub name: String,
    pub disk_mb: i32,
    pub bandwidth_mb: i32,
    pub max_domains: i32,
    pub max_email_accounts: i32,
    pub max_databases: i32,
    pub max_mysql_connections: i32,
    pub cpu_limit_pct: i32,
    pub memory_limit_mb: i32,
    pub max_ftp_accounts: i32,
    pub allow_codeserver: bool,
    pub allow_terminal: bool,
    pub allow_nodejs: bool,
    pub allow_python: bool,
    pub is_active: bool,
    pub plan_type: String,
    pub max_accounts: Option<i32>,
    pub max_total_disk_mb: Option<i32>,
    pub max_total_bandwidth_mb: Option<i32>,
    pub can_create_plans: bool,
    pub max_custom_plans: Option<i32>,
    pub owner_id: Option<Uuid>,
    pub allow_docker: bool,
    pub max_docker_containers: i32,
    pub docker_memory_limit_mb: i32,
    pub docker_cpu_limit_pct: i32,
    pub allow_email_marketing: bool,
    pub max_marketing_lists: i32,
    pub max_marketing_subscribers: i32,
    pub max_campaigns_per_month: i32,
    pub allow_binary_apps: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Request body for creating a plan.
#[derive(Debug, Deserialize)]
pub struct CreatePlanRequest {
    pub name: String,
    #[serde(default = "default_disk")]
    pub disk_mb: i32,
    #[serde(default = "default_bandwidth")]
    pub bandwidth_mb: i32,
    #[serde(default = "default_one")]
    pub max_domains: i32,
    #[serde(default = "default_five")]
    pub max_email_accounts: i32,
    #[serde(default = "default_two")]
    pub max_databases: i32,
    #[serde(default = "default_mysql_conn")]
    pub max_mysql_connections: i32,
    #[serde(default = "default_cpu")]
    pub cpu_limit_pct: i32,
    #[serde(default = "default_memory")]
    pub memory_limit_mb: i32,
    #[serde(default = "default_two")]
    pub max_ftp_accounts: i32,
    #[serde(default)]
    pub allow_codeserver: bool,
    #[serde(default = "default_true")]
    pub allow_terminal: bool,
    #[serde(default)]
    pub allow_nodejs: bool,
    #[serde(default)]
    pub allow_python: bool,
    #[serde(default = "default_true")]
    pub is_active: bool,
    #[serde(default = "default_hosting")]
    pub plan_type: String,
    pub max_accounts: Option<i32>,
    pub max_total_disk_mb: Option<i32>,
    pub max_total_bandwidth_mb: Option<i32>,
    #[serde(default)]
    pub can_create_plans: bool,
    pub max_custom_plans: Option<i32>,
    pub owner_id: Option<Uuid>,
    #[serde(default)]
    pub allow_docker: bool,
    #[serde(default)]
    pub max_docker_containers: i32,
    #[serde(default = "default_docker_mem")]
    pub docker_memory_limit_mb: i32,
    #[serde(default = "default_docker_cpu")]
    pub docker_cpu_limit_pct: i32,
    #[serde(default)]
    pub allow_email_marketing: bool,
    #[serde(default = "default_marketing_lists")]
    pub max_marketing_lists: i32,
    #[serde(default = "default_marketing_subscribers")]
    pub max_marketing_subscribers: i32,
    #[serde(default = "default_campaigns_per_month")]
    pub max_campaigns_per_month: i32,
    #[serde(default = "default_true")]
    pub allow_binary_apps: bool,
}

fn default_marketing_lists() -> i32 {
    3
}
fn default_marketing_subscribers() -> i32 {
    1000
}
fn default_campaigns_per_month() -> i32 {
    10
}

fn default_docker_mem() -> i32 {
    512
}
fn default_docker_cpu() -> i32 {
    50
}

fn default_hosting() -> String {
    "hosting".to_owned()
}

/// Request body for updating a plan.
#[derive(Debug, Deserialize)]
pub struct UpdatePlanRequest {
    pub name: Option<String>,
    pub disk_mb: Option<i32>,
    pub bandwidth_mb: Option<i32>,
    pub max_domains: Option<i32>,
    pub max_email_accounts: Option<i32>,
    pub max_databases: Option<i32>,
    pub max_mysql_connections: Option<i32>,
    pub cpu_limit_pct: Option<i32>,
    pub memory_limit_mb: Option<i32>,
    pub max_ftp_accounts: Option<i32>,
    pub allow_codeserver: Option<bool>,
    pub allow_terminal: Option<bool>,
    pub allow_nodejs: Option<bool>,
    pub allow_python: Option<bool>,
    pub is_active: Option<bool>,
    pub plan_type: Option<String>,
    pub max_accounts: Option<i32>,
    pub max_total_disk_mb: Option<i32>,
    pub max_total_bandwidth_mb: Option<i32>,
    pub can_create_plans: Option<bool>,
    pub max_custom_plans: Option<i32>,
    pub owner_id: Option<Uuid>,
    pub allow_docker: Option<bool>,
    pub max_docker_containers: Option<i32>,
    pub docker_memory_limit_mb: Option<i32>,
    pub docker_cpu_limit_pct: Option<i32>,
    pub allow_email_marketing: Option<bool>,
    pub max_marketing_lists: Option<i32>,
    pub max_marketing_subscribers: Option<i32>,
    pub max_campaigns_per_month: Option<i32>,
    pub allow_binary_apps: Option<bool>,
}

fn default_disk() -> i32 {
    1024
}
fn default_bandwidth() -> i32 {
    10240
}
fn default_one() -> i32 {
    1
}
fn default_two() -> i32 {
    2
}
fn default_five() -> i32 {
    5
}
fn default_mysql_conn() -> i32 {
    15
}
fn default_cpu() -> i32 {
    25
}
fn default_memory() -> i32 {
    512
}
fn default_true() -> bool {
    true
}
