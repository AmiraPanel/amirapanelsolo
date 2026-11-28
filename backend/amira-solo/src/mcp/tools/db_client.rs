//! MCP tools for the built-in database client: the AI can look at a
//! database (tables, structure, SELECT) freely, and change it — run
//! INSERT/UPDATE/DELETE/DDL — only after the user confirmed. Ported from
//! Amira Pro (`amira-api/src/mcp/tools/db_client.rs`).
//!
//! Confirmation is two-step and bound to the exact request: a changing call
//! without `confirm_token` changes nothing and returns a preview (the
//! statements and, for row changes, how many rows each would affect from a
//! rolled-back trial run) plus a token derived from this user, this
//! database and this exact SQL. Only a second call with that token applies
//! it; any edit to the SQL needs a new confirmation.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::AppError;
use crate::models::AuthUser;
use crate::services::{audit, db_client};
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{schema, str_type};

/// Rows returned to the model per result (it reads them into its context).
const AI_ROWS: usize = 200;

/// How long a confirm_token stays valid after the preview that issued it.
const CONFIRM_TTL: Duration = Duration::from_secs(15 * 60);

/// Confirmation codes handed out and not used yet: code → (user, request
/// digest, issued). A code works once, for the exact request it was issued
/// for, within [`CONFIRM_TTL`]; a restart forgets them all.
static PENDING: LazyLock<Mutex<HashMap<String, (Uuid, [u8; 32], Instant)>>> = LazyLock::new(Default::default);

fn request_digest(scope: &str) -> [u8; 32] {
    Sha256::digest(scope.as_bytes()).into()
}

/// A fresh single-use code for this user and this exact request.
pub fn issue_token(user: &AuthUser, scope: &str) -> String {
    let code = hex::encode(rand::random::<[u8; 12]>());
    let mut pending = PENDING.lock().unwrap_or_else(|e| e.into_inner());
    pending.retain(|_, (_, _, issued)| issued.elapsed() < CONFIRM_TTL);
    pending.insert(code.clone(), (user.id, request_digest(scope), Instant::now()));
    code
}

/// Whether `args.confirm_token` is an unused, unexpired code issued to this
/// user for this exact request. A matching code is used up.
pub fn take_token(args: &Value, user: &AuthUser, scope: &str) -> bool {
    let Some(given) = args.get("confirm_token").and_then(Value::as_str) else {
        return false;
    };
    let mut pending = PENDING.lock().unwrap_or_else(|e| e.into_inner());
    match pending.get(given) {
        Some((owner, digest, issued))
            if *owner == user.id && *digest == request_digest(scope) && issued.elapsed() < CONFIRM_TTL =>
        {
            pending.remove(given);
            true
        }
        _ => false,
    }
}

/// `None` when `args.confirm_token` confirms this exact request (the code is
/// then used up); otherwise a "needs confirmation" result carrying `preview`
/// and a new code.
pub fn require_confirmation(args: &Value, user: &AuthUser, scope: &str, preview: Value) -> Option<ToolsCallResult> {
    if take_token(args, user, scope) {
        return None;
    }
    let given = args.get("confirm_token").and_then(Value::as_str);
    Some(ToolsCallResult::json(&json!({
        "needs_confirmation": true,
        "applied": false,
        "preview": preview,
        "confirm_token": issue_token(user, scope),
        "instruction": if given.is_some() {
            "That confirmation code is not valid for this exact request: the request changed, the code was already used, or it expired (codes work once, for 15 minutes). Nothing was done. Show the preview to the user, ask them to confirm, then call again with this new confirm_token."
        } else {
            "Nothing was done yet. Show this preview to the user and ask them to confirm. Only if they agree, call the same tool again with the same arguments plus confirm_token."
        },
    })))
}

pub fn confirm_param() -> (&'static str, &'static str, Value) {
    (
        "confirm_token",
        "Leave out on the first call; the tool returns a preview and a token. After the USER confirmed, call again with the same arguments plus this token.",
        str_type(),
    )
}

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "db_list_tables".into(),
            description: "List the tables and views of a database (MySQL or PostgreSQL) with row estimates and sizes. Get database_id from list_databases.".into(),
            input_schema: schema(&[("database_id", "UUID of the database", str_type())], &[]),
        },
        ToolDef {
            name: "db_describe_table".into(),
            description: "Columns (type, null, default, primary key), indexes and foreign keys of one table.".into(),
            input_schema: schema(
                &[("database_id", "UUID of the database", str_type()), ("table", "Table name", str_type())],
                &[("schema", "PostgreSQL schema (default public)", str_type())],
            ),
        },
        ToolDef {
            name: "db_query".into(),
            description: "Run SQL on a database. Reading statements (SELECT, SHOW, EXPLAIN, WITH…) run at once \
                and return up to 200 rows each. Statements that change anything (INSERT, UPDATE, DELETE, CREATE, \
                ALTER, DROP…) are NOT applied on the first call: you get a preview — for row changes, how many rows \
                each would affect — and a confirm_token. Show the preview to the user, ask for confirmation, and \
                only then call again with the same sql plus confirm_token.".into(),
            input_schema: schema(
                &[("database_id", "UUID of the database", str_type()), ("sql", "One or more SQL statements separated by ;", str_type())],
                &[confirm_param()],
            ),
        },
    ]
}

fn db_id(args: &Value) -> Result<Uuid, AppError> {
    args.get("database_id")
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::BadRequest("database_id is required".into()))?
        .parse()
        .map_err(|_| AppError::BadRequest("database_id must be a valid UUID".into()))
}

fn for_ai(results: Vec<db_client::ResultSet>) -> Vec<Value> {
    results
        .into_iter()
        .map(|mut r| {
            let shown = r.rows.len().min(AI_ROWS);
            r.rows.truncate(AI_ROWS);
            json!({
                "statement": r.statement,
                "columns": r.columns.iter().map(|c| c.name.clone()).collect::<Vec<_>>(),
                "rows": r.rows,
                "row_count": r.row_count,
                "rows_shown": shown,
                "affected": r.affected,
                "elapsed_ms": r.elapsed_ms,
                "error": r.error,
            })
        })
        .collect()
}

pub async fn db_list_tables(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let d = db_client::resolve(&state.db, user, db_id(&args)?).await?;
    let tables = db_client::tables(state, &d).await?;
    Ok(ToolsCallResult::json(
        &json!({ "database": d.name, "engine": d.db_type, "tables": tables }),
    ))
}

pub async fn db_describe_table(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let d = db_client::resolve(&state.db, user, db_id(&args)?).await?;
    let table = args
        .get("table")
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::BadRequest("table is required".into()))?;
    let t =
        db_client::table_ref(state, &d, args.get("schema").and_then(Value::as_str), table).await?;
    Ok(ToolsCallResult::json(
        &serde_json::to_value(db_client::structure(state, &d, &t).await?).unwrap_or_default(),
    ))
}

pub async fn db_query(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let d = db_client::resolve(&state.db, user, db_id(&args)?).await?;
    let sql = args
        .get("sql")
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::BadRequest("sql is required".into()))?;
    let stmts = db_client::split_statements_for(db_client::Engine::of(&d)?, sql);
    if stmts.is_empty() {
        return Err(AppError::Validation("sql is empty".into()));
    }
    if stmts.iter().all(|s| db_client::is_reading(s)) {
        let req = db_client::QueryRequest {
            sql: sql.to_owned(),
            read_only: true,
        };
        let results = db_client::query(state, &d, &req).await?;
        return Ok(ToolsCallResult::json(
            &json!({ "database": d.name, "results": for_ai(results) }),
        ));
    }

    let scope = format!("db_query:{}:{}", d.id, sql.trim());
    let preview = if stmts.iter().all(|s| db_client::is_row_change(s)) {
        let trial = db_client::dry_run(state, &d, &stmts).await?;
        json!({
            "database": d.name,
            "statements": stmts,
            "would_affect": trial.iter().map(|r| json!({
                "statement": r.statement,
                "rows": r.affected,
                "error": r.error,
            })).collect::<Vec<_>>(),
            "note": "Tried inside a transaction and rolled back — nothing was changed.",
        })
    } else {
        json!({
            "database": d.name,
            "statements": stmts,
            "note": "These statements change the database structure or settings; they cannot be tried first. Review them carefully.",
        })
    };
    if let Some(ask) = require_confirmation(&args, user, &scope, preview) {
        return Ok(ask);
    }

    let req = db_client::QueryRequest {
        sql: sql.to_owned(),
        read_only: false,
    };
    let results = db_client::query(state, &d, &req).await?;
    audit::log_action(
        &state.db,
        Some(user.id),
        "db_client_query",
        Some("database"),
        Some(d.id),
        Some(json!({ "database": d.name, "statements": db_client::statement_kinds(sql), "via": "mcp" })),
        None,
        None,
    )
    .await;
    Ok(ToolsCallResult::json(
        &json!({ "applied": true, "database": d.name, "results": for_ai(results) }),
    ))
}

/// `db_query` for a call the AI assistant ran WITHOUT asking the user
/// because `services::ai_tool_safety` classified it as reading: the SQL
/// runs only in a read-only transaction (rolled back), whatever it says —
/// a statement that is not reading is refused, never previewed or applied,
/// and `confirm_token` is ignored.
pub async fn db_query_read_only(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let d = db_client::resolve(&state.db, user, db_id(&args)?).await?;
    let sql = args
        .get("sql")
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::BadRequest("sql is required".into()))?;
    let req = db_client::QueryRequest {
        sql: sql.to_owned(),
        read_only: true,
    };
    let results = db_client::query(state, &d, &req).await?;
    Ok(ToolsCallResult::json(
        &json!({ "database": d.name, "read_only": true, "results": for_ai(results) }),
    ))
}

#[cfg(test)]
mod confirm_token_tests {
    use super::*;

    fn user(id: Uuid) -> AuthUser {
        AuthUser {
            id,
            email: String::new(),
            role: "admin".to_owned(),
            is_api_key: false,
            api_key_id: None,
            api_permissions: None,
        }
    }

    #[test]
    fn a_code_confirms_its_request_once() {
        let u = user(Uuid::new_v4());
        let code = issue_token(&u, "tool:delete_app:{\"id\":\"1\"}");
        let args = json!({ "confirm_token": code });
        assert!(take_token(&args, &u, "tool:delete_app:{\"id\":\"1\"}"));
        // Used up: the same call again needs a new confirmation.
        assert!(!take_token(&args, &u, "tool:delete_app:{\"id\":\"1\"}"));
    }

    #[test]
    fn a_code_is_bound_to_user_and_request() {
        let u = user(Uuid::new_v4());
        let code = issue_token(&u, "tool:delete_app:{\"id\":\"1\"}");
        let args = json!({ "confirm_token": code });
        assert!(!take_token(&args, &u, "tool:delete_app:{\"id\":\"2\"}"));
        assert!(!take_token(&args, &user(Uuid::new_v4()), "tool:delete_app:{\"id\":\"1\"}"));
        // Failed attempts do not use it up.
        assert!(take_token(&args, &u, "tool:delete_app:{\"id\":\"1\"}"));
    }

    #[test]
    fn require_confirmation_hands_out_a_working_code() {
        let u = user(Uuid::new_v4());
        let ask = require_confirmation(&json!({}), &u, "scope", json!({})).expect("needs confirmation");
        let body: Value = serde_json::to_value(&ask).unwrap();
        let text = body["content"][0]["text"].as_str().unwrap();
        let code = serde_json::from_str::<Value>(text).unwrap()["confirm_token"].as_str().unwrap().to_owned();
        assert!(require_confirmation(&json!({ "confirm_token": code }), &u, "scope", json!({})).is_none());
        assert!(require_confirmation(&json!({ "confirm_token": code }), &u, "scope", json!({})).is_some());
    }
}
