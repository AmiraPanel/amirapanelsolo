//! Load balancer and backend server models.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A load balancer configuration for a domain.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct LoadBalancer {
    pub id: Uuid,
    pub account_id: Uuid,
    pub domain_id: Uuid,
    pub name: String,
    pub strategy: String,
    pub context_path: String,
    pub enabled: bool,
    pub health_check_enabled: bool,
    pub health_check_url: Option<String>,
    pub health_check_interval: Option<i32>,
    pub health_check_timeout: Option<i32>,
    pub health_check_retries: Option<i32>,
    pub sticky_sessions: bool,
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// A backend server within a load balancer.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct LbBackend {
    pub id: Uuid,
    pub lb_id: Uuid,
    pub address: String,
    pub weight: i32,
    pub max_connections: i32,
    pub init_timeout: i32,
    pub retry_timeout: i32,
    pub enabled: bool,
    pub health_status: String,
    pub last_health_check: Option<DateTime<Utc>>,
    pub last_health_error: Option<String>,
    pub label: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// A load balancer with its backend servers.
#[derive(Debug, Clone, Serialize)]
pub struct LoadBalancerWithBackends {
    #[serde(flatten)]
    pub lb: LoadBalancer,
    pub backends: Vec<LbBackend>,
}

/// Request body for creating a new load balancer.
#[derive(Debug, Deserialize)]
pub struct CreateLoadBalancerRequest {
    pub name: String,
    #[serde(default = "default_strategy")]
    pub strategy: String,
    #[serde(default = "default_context_path")]
    pub context_path: String,
    #[serde(default)]
    pub health_check_enabled: Option<bool>,
    #[serde(default)]
    pub health_check_url: Option<String>,
    #[serde(default)]
    pub health_check_interval: Option<i32>,
    #[serde(default)]
    pub health_check_timeout: Option<i32>,
    #[serde(default)]
    pub health_check_retries: Option<i32>,
    #[serde(default)]
    pub sticky_sessions: Option<bool>,
    #[serde(default)]
    pub backends: Vec<CreateLbBackendRequest>,
}

fn default_strategy() -> String {
    "roundrobin".to_owned()
}

fn default_context_path() -> String {
    "/".to_owned()
}

/// Request body for updating a load balancer.
#[derive(Debug, Deserialize)]
pub struct UpdateLoadBalancerRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub strategy: Option<String>,
    #[serde(default)]
    pub context_path: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub health_check_enabled: Option<bool>,
    #[serde(default)]
    pub health_check_url: Option<String>,
    #[serde(default)]
    pub health_check_interval: Option<i32>,
    #[serde(default)]
    pub health_check_timeout: Option<i32>,
    #[serde(default)]
    pub health_check_retries: Option<i32>,
    #[serde(default)]
    pub sticky_sessions: Option<bool>,
}

/// Request body for creating a new backend server.
#[derive(Debug, Deserialize)]
pub struct CreateLbBackendRequest {
    pub address: String,
    #[serde(default = "default_weight")]
    pub weight: i32,
    #[serde(default = "default_max_connections")]
    pub max_connections: i32,
    #[serde(default = "default_init_timeout")]
    pub init_timeout: i32,
    #[serde(default)]
    pub retry_timeout: i32,
    #[serde(default)]
    pub label: Option<String>,
}

fn default_weight() -> i32 {
    1
}
fn default_max_connections() -> i32 {
    100
}
fn default_init_timeout() -> i32 {
    60
}

/// Request body for updating a backend server.
#[derive(Debug, Deserialize)]
pub struct UpdateLbBackendRequest {
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub weight: Option<i32>,
    #[serde(default)]
    pub max_connections: Option<i32>,
    #[serde(default)]
    pub init_timeout: Option<i32>,
    #[serde(default)]
    pub retry_timeout: Option<i32>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub label: Option<String>,
}
