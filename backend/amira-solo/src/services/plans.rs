//! Hosting plan CRUD operations.

use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::plan::{CreatePlanRequest, Plan, UpdatePlanRequest};

pub async fn list_plans(db: &PgPool) -> Result<Vec<Plan>, AppError> {
    let plans = sqlx::query_as::<_, Plan>("SELECT * FROM plans ORDER BY name")
        .fetch_all(db)
        .await?;
    Ok(plans)
}

pub async fn get_plan(db: &PgPool, id: Uuid) -> Result<Plan, AppError> {
    sqlx::query_as::<_, Plan>("SELECT * FROM plans WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or(AppError::NotFound)
}

pub async fn create_plan(db: &PgPool, req: CreatePlanRequest) -> Result<Plan, AppError> {
    let name = req.name.trim();
    if name.is_empty() || name.len() > 100 {
        return Err(AppError::Validation(
            "Plan name must be 1-100 characters".to_owned(),
        ));
    }

    let plan = sqlx::query_as::<_, Plan>(
        r#"
        INSERT INTO plans (
            name, disk_mb, bandwidth_mb, max_domains, max_email_accounts,
            max_databases, max_mysql_connections, cpu_limit_pct, memory_limit_mb,
            max_ftp_accounts, allow_codeserver, allow_terminal, allow_nodejs,
            allow_python, is_active, plan_type, max_accounts, max_total_disk_mb,
            max_total_bandwidth_mb, can_create_plans, max_custom_plans, owner_id,
            allow_docker, max_docker_containers, docker_memory_limit_mb, docker_cpu_limit_pct,
            allow_email_marketing, max_marketing_lists, max_marketing_subscribers, max_campaigns_per_month,
            allow_binary_apps
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31)
        RETURNING *
        "#,
    )
    .bind(name)
    .bind(req.disk_mb)
    .bind(req.bandwidth_mb)
    .bind(req.max_domains)
    .bind(req.max_email_accounts)
    .bind(req.max_databases)
    .bind(req.max_mysql_connections)
    .bind(req.cpu_limit_pct)
    .bind(req.memory_limit_mb)
    .bind(req.max_ftp_accounts)
    .bind(req.allow_codeserver)
    .bind(req.allow_terminal)
    .bind(req.allow_nodejs)
    .bind(req.allow_python)
    .bind(req.is_active)
    .bind(&req.plan_type)
    .bind(req.max_accounts)
    .bind(req.max_total_disk_mb)
    .bind(req.max_total_bandwidth_mb)
    .bind(req.can_create_plans)
    .bind(req.max_custom_plans)
    .bind(req.owner_id)
    .bind(req.allow_docker)
    .bind(req.max_docker_containers)
    .bind(req.docker_memory_limit_mb)
    .bind(req.docker_cpu_limit_pct)
    .bind(req.allow_email_marketing)
    .bind(req.max_marketing_lists)
    .bind(req.max_marketing_subscribers)
    .bind(req.max_campaigns_per_month)
    .bind(req.allow_binary_apps)
    .fetch_one(db)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref dbe) if dbe.constraint() == Some("plans_name_key") => {
            AppError::Conflict(format!("A plan named '{name}' already exists"))
        }
        _ => AppError::Database(e),
    })?;

    Ok(plan)
}

pub async fn update_plan(db: &PgPool, id: Uuid, req: UpdatePlanRequest) -> Result<Plan, AppError> {
    // Verify plan exists.
    let existing = get_plan(db, id).await?;

    let name = req.name.as_deref().unwrap_or(&existing.name);
    let name = name.trim();
    if name.is_empty() || name.len() > 100 {
        return Err(AppError::Validation(
            "Plan name must be 1-100 characters".to_owned(),
        ));
    }

    let plan = sqlx::query_as::<_, Plan>(
        r#"
        UPDATE plans SET
            name = $2,
            disk_mb = $3,
            bandwidth_mb = $4,
            max_domains = $5,
            max_email_accounts = $6,
            max_databases = $7,
            max_mysql_connections = $8,
            cpu_limit_pct = $9,
            memory_limit_mb = $10,
            max_ftp_accounts = $11,
            allow_codeserver = $12,
            allow_terminal = $13,
            allow_nodejs = $14,
            allow_python = $15,
            is_active = $16,
            plan_type = $17,
            max_accounts = $18,
            max_total_disk_mb = $19,
            max_total_bandwidth_mb = $20,
            can_create_plans = $21,
            max_custom_plans = $22,
            owner_id = $23,
            allow_docker = $24,
            max_docker_containers = $25,
            docker_memory_limit_mb = $26,
            docker_cpu_limit_pct = $27,
            allow_email_marketing = $28,
            max_marketing_lists = $29,
            max_marketing_subscribers = $30,
            max_campaigns_per_month = $31,
            allow_binary_apps = $32,
            updated_at = NOW()
        WHERE id = $1
        RETURNING *
        "#,
    )
    .bind(id)
    .bind(name)
    .bind(req.disk_mb.unwrap_or(existing.disk_mb))
    .bind(req.bandwidth_mb.unwrap_or(existing.bandwidth_mb))
    .bind(req.max_domains.unwrap_or(existing.max_domains))
    .bind(
        req.max_email_accounts
            .unwrap_or(existing.max_email_accounts),
    )
    .bind(req.max_databases.unwrap_or(existing.max_databases))
    .bind(
        req.max_mysql_connections
            .unwrap_or(existing.max_mysql_connections),
    )
    .bind(req.cpu_limit_pct.unwrap_or(existing.cpu_limit_pct))
    .bind(req.memory_limit_mb.unwrap_or(existing.memory_limit_mb))
    .bind(req.max_ftp_accounts.unwrap_or(existing.max_ftp_accounts))
    .bind(req.allow_codeserver.unwrap_or(existing.allow_codeserver))
    .bind(req.allow_terminal.unwrap_or(existing.allow_terminal))
    .bind(req.allow_nodejs.unwrap_or(existing.allow_nodejs))
    .bind(req.allow_python.unwrap_or(existing.allow_python))
    .bind(req.is_active.unwrap_or(existing.is_active))
    .bind(req.plan_type.as_deref().unwrap_or(&existing.plan_type))
    .bind(req.max_accounts.or(existing.max_accounts))
    .bind(req.max_total_disk_mb.or(existing.max_total_disk_mb))
    .bind(
        req.max_total_bandwidth_mb
            .or(existing.max_total_bandwidth_mb),
    )
    .bind(req.can_create_plans.unwrap_or(existing.can_create_plans))
    .bind(req.max_custom_plans.or(existing.max_custom_plans))
    .bind(req.owner_id.or(existing.owner_id))
    .bind(req.allow_docker.unwrap_or(existing.allow_docker))
    .bind(
        req.max_docker_containers
            .unwrap_or(existing.max_docker_containers),
    )
    .bind(
        req.docker_memory_limit_mb
            .unwrap_or(existing.docker_memory_limit_mb),
    )
    .bind(
        req.docker_cpu_limit_pct
            .unwrap_or(existing.docker_cpu_limit_pct),
    )
    .bind(
        req.allow_email_marketing
            .unwrap_or(existing.allow_email_marketing),
    )
    .bind(
        req.max_marketing_lists
            .unwrap_or(existing.max_marketing_lists),
    )
    .bind(
        req.max_marketing_subscribers
            .unwrap_or(existing.max_marketing_subscribers),
    )
    .bind(
        req.max_campaigns_per_month
            .unwrap_or(existing.max_campaigns_per_month),
    )
    .bind(req.allow_binary_apps.unwrap_or(existing.allow_binary_apps))
    .fetch_one(db)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref dbe) if dbe.constraint() == Some("plans_name_key") => {
            AppError::Conflict(format!("A plan named '{name}' already exists"))
        }
        _ => AppError::Database(e),
    })?;

    Ok(plan)
}

pub async fn delete_plan(db: &PgPool, id: Uuid) -> Result<(), AppError> {
    // Check if accounts reference this plan.
    let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM accounts WHERE plan_id = $1")
        .bind(id)
        .fetch_one(db)
        .await?;

    if count.0 > 0 {
        return Err(AppError::Conflict(format!(
            "Cannot delete plan: {} account(s) are using it",
            count.0
        )));
    }

    let result = sqlx::query("DELETE FROM plans WHERE id = $1")
        .bind(id)
        .execute(db)
        .await?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }

    Ok(())
}
