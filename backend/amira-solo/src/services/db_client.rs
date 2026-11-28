//! Built-in database client (MySQL and PostgreSQL) — browse tables, edit
//! rows, run SQL, import and export — so nobody needs phpMyAdmin (a separate,
//! internet-facing PHP app with its own login and a long security history).
//!
//! Ported from Amira Pro (`amira-api/src/services/db_client.rs`, Pro 1.6.0);
//! keep the two in step when fixing either.
//!
//! Security model:
//! - A user may open a database of their own account; the admin may open any
//!   ([`resolve`]).
//! - SQL never runs as MySQL root or the PostgreSQL admin. Each account gets
//!   ONE helper login (`amc_<account>`), granted access per database: MySQL
//!   `GRANT ALL ON db.*`, PostgreSQL membership of the database's owner role
//!   (sessions run with `role=<owner>` so created objects belong to the
//!   owner). Whatever is typed in the SQL editor can reach only that
//!   account's databases. The helper's password is random per panel process
//!   and never stored.
//! - Every statement has a time limit, results are capped, and the SQL
//!   editor's read-only mode (default) only accepts reading statements inside
//!   a read-only transaction. Writes are audit-logged by the routes.
//! - Imports are executed by the panel itself, statement by statement — never
//!   piped into the `mysql`/`psql` command-line clients, whose client commands
//!   (`\!`, `\connect`, `tee`) would run on the server.
//!
//! Values are fetched with the text protocol (raw SQL), so every cell arrives
//! as text (or NULL) whatever its type — no per-type decoding.

use std::collections::HashSet;
use std::path::Path;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::mysql::{MySqlConnectOptions, MySqlPoolOptions};
use sqlx::pool::PoolConnection;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{Column, Either, Executor, MySql, MySqlPool, PgPool, Postgres, Row, TypeInfo};
use tokio_stream::StreamExt;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::database::ManagedDatabase;
use crate::models::AuthUser;
use crate::services::{mysql_db, pg_user_db};
use crate::state::AppState;

/// Rows kept per result set; the rest is counted, not returned.
pub const MAX_ROWS: usize = 1000;
/// Statements per SQL editor run.
pub const MAX_STATEMENTS: usize = 50;
/// Characters kept per cell.
const MAX_CELL: usize = 10_000;
/// Server-side statement limit.
const STATEMENT_TIMEOUT: Duration = Duration::from_secs(30);
/// Rows a filtered COUNT stops at ("100,000+").
const COUNT_CAP: i64 = 100_000;
/// Largest import the panel accepts, uploaded (compressed or not).
///
/// Lower than Pro's 512 MiB: the whole script is held in memory while it is
/// parsed (roughly twice its size at the peak), and Solo runs on VPSes with
/// as little as 1 GB of RAM. Bigger dumps belong in the terminal.
pub const MAX_IMPORT_BYTES: usize = 256 * 1024 * 1024;
/// Largest script after gzip decompression (a small `.gz` can expand to
/// gigabytes and take the panel down with it).
const MAX_IMPORT_TEXT: u64 = 256 * 1024 * 1024;
/// Whole-import time limit.
const IMPORT_TIMEOUT: Duration = Duration::from_secs(1800);

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Engine {
    Mysql,
    Postgres,
}

impl Engine {
    pub fn of(db: &ManagedDatabase) -> Result<Self, AppError> {
        match db.db_type.as_str() {
            "mysql" => Ok(Self::Mysql),
            "postgresql" => Ok(Self::Postgres),
            other => Err(AppError::Validation(format!(
                "unsupported database type '{other}'"
            ))),
        }
    }
}

// ── Access ────────────────────────────────────────────────────────────────

/// Whether `user` may open databases of every account (the panel admin), or
/// only those of their own account.
fn sees_all(user: &AuthUser) -> bool {
    user.role == "admin"
}

/// A database the user may open, or NotFound (never Forbidden: the id of
/// another account's database is not confirmed to exist).
pub async fn resolve(
    db: &sqlx::PgPool,
    user: &AuthUser,
    id: Uuid,
) -> Result<ManagedDatabase, AppError> {
    let d = sqlx::query_as::<_, ManagedDatabase>("SELECT * FROM databases WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or(AppError::NotFound)?;
    if !sees_all(user) && d.account_id != user.id {
        return Err(AppError::NotFound);
    }
    Ok(d)
}

/// One row of the database picker.
#[derive(Serialize, sqlx::FromRow)]
pub struct DatabaseEntry {
    pub id: Uuid,
    pub name: String,
    pub db_type: String,
    pub size_mb: Option<i32>,
    pub owner: String,
}

/// Databases the user may open (admin: all; others: their own).
pub async fn list_databases(
    db: &sqlx::PgPool,
    user: &AuthUser,
) -> Result<Vec<DatabaseEntry>, AppError> {
    let only: Option<Uuid> = (!sees_all(user)).then_some(user.id);
    Ok(sqlx::query_as::<_, DatabaseEntry>(
        "SELECT d.id, d.name, d.db_type, d.size_mb, a.email AS owner \
         FROM databases d JOIN accounts a ON a.id = d.account_id \
         WHERE $1::uuid IS NULL OR d.account_id = $1 ORDER BY d.name",
    )
    .bind(only)
    .fetch_all(db)
    .await?)
}

// ── Helper logins and pools ───────────────────────────────────────────────

fn helper_name(account_id: Uuid) -> String {
    format!("amc_{}", &account_id.simple().to_string()[..24])
}

fn random_password() -> String {
    rand::thread_rng()
        .sample_iter(&rand::distributions::Alphanumeric)
        .take(32)
        .map(char::from)
        .collect()
}

/// The MySQL server socket, when the configured host is `localhost`.
///
/// The helper login is `'amc_…'@'localhost'`, which the socket always
/// matches. Like the `mysql` client, only the name `localhost` means "the
/// local socket"; an explicit address (`127.0.0.1`, another port) is reached
/// over TCP as configured.
fn mysql_socket(cfg: &crate::config::MysqlConfig) -> Option<&'static str> {
    if cfg.host != "localhost" {
        return None;
    }
    ["/var/run/mysqld/mysqld.sock", "/run/mysqld/mysqld.sock"]
        .into_iter()
        .find(|p| Path::new(p).exists())
}

/// Helper password per (account, engine) for this process.
static PASSWORDS: LazyLock<DashMap<(Uuid, Engine), String>> = LazyLock::new(DashMap::new);
/// Databases the helper was granted this process.
static GRANTED: LazyLock<DashMap<(Uuid, Engine, String), ()>> = LazyLock::new(DashMap::new);
static MYSQL_POOLS: LazyLock<DashMap<Uuid, MySqlPool>> = LazyLock::new(DashMap::new);
static PG_POOLS: LazyLock<DashMap<Uuid, PgPool>> = LazyLock::new(DashMap::new);
/// Serialises helper (re)keying so two first requests cannot race.
static SETUP: LazyLock<tokio::sync::Mutex<()>> = LazyLock::new(|| tokio::sync::Mutex::new(()));

/// Ensure the helper exists with a known password and may use `d`.
async fn prepare_helper(
    state: &AppState,
    d: &ManagedDatabase,
    engine: Engine,
) -> Result<(String, String), AppError> {
    let user = helper_name(d.account_id);
    let key = (d.account_id, engine);
    let password = match PASSWORDS.get(&key) {
        Some(p) => p.clone(),
        None => {
            let pw = random_password();
            match engine {
                Engine::Mysql => {
                    let cfg = state
                        .config
                        .mysql
                        .as_ref()
                        .ok_or_else(|| AppError::Internal("MySQL not configured".into()))?;
                    mysql_db::ensure_client_user(cfg, &user, &pw).await?;
                }
                Engine::Postgres => {
                    let cfg =
                        state.config.postgres_user.as_ref().ok_or_else(|| {
                            AppError::Internal("PostgreSQL not configured".into())
                        })?;
                    pg_user_db::ensure_client_role(cfg, &user, &pw).await?;
                }
            }
            PASSWORDS.insert(key, pw.clone());
            pw
        }
    };
    let gkey = (d.account_id, engine, d.name.clone());
    if !GRANTED.contains_key(&gkey) {
        match engine {
            Engine::Mysql => {
                let cfg = state
                    .config
                    .mysql
                    .as_ref()
                    .ok_or_else(|| AppError::Internal("MySQL not configured".into()))?;
                mysql_db::grant_client(cfg, &user, &d.name).await?;
            }
            Engine::Postgres => {
                let cfg = state
                    .config
                    .postgres_user
                    .as_ref()
                    .ok_or_else(|| AppError::Internal("PostgreSQL not configured".into()))?;
                pg_user_db::grant_client(cfg, &user, &d.db_user).await?;
            }
        }
        GRANTED.insert(gkey, ());
    }
    Ok((user, password))
}

async fn mysql_pool(state: &AppState, d: &ManagedDatabase) -> Result<MySqlPool, AppError> {
    if let Some(p) = MYSQL_POOLS.get(&d.id) {
        return Ok(p.clone());
    }
    let _guard = SETUP.lock().await;
    if let Some(p) = MYSQL_POOLS.get(&d.id) {
        return Ok(p.clone());
    }
    let (user, password) = prepare_helper(state, d, Engine::Mysql).await?;
    let cfg = state
        .config
        .mysql
        .as_ref()
        .ok_or_else(|| AppError::Internal("MySQL not configured".into()))?;
    let mut opts = MySqlConnectOptions::new()
        .username(&user)
        .password(&password)
        .database(&d.name)
        .charset("utf8mb4");
    opts = match mysql_socket(cfg) {
        Some(sock) => opts.socket(sock),
        None => opts.host(&cfg.host).port(cfg.port),
    };
    let timeout_ms = STATEMENT_TIMEOUT.as_millis();
    let pool = MySqlPoolOptions::new()
        .max_connections(2)
        .idle_timeout(Duration::from_secs(300))
        .acquire_timeout(Duration::from_secs(10))
        .after_connect(move |conn, _| {
            Box::pin(async move {
                conn.execute(sqlx::raw_sql(&format!(
                    "SET SESSION max_execution_time = {timeout_ms}"
                )))
                .await?;
                Ok(())
            })
        })
        .connect_with(opts)
        .await
        .map_err(|e| AppError::Internal(format!("could not open the database: {e}")))?;
    MYSQL_POOLS.insert(d.id, pool.clone());
    Ok(pool)
}

async fn pg_pool(state: &AppState, d: &ManagedDatabase) -> Result<PgPool, AppError> {
    if let Some(p) = PG_POOLS.get(&d.id) {
        return Ok(p.clone());
    }
    let _guard = SETUP.lock().await;
    if let Some(p) = PG_POOLS.get(&d.id) {
        return Ok(p.clone());
    }
    let (user, password) = prepare_helper(state, d, Engine::Postgres).await?;
    let cfg = state
        .config
        .postgres_user
        .as_ref()
        .ok_or_else(|| AppError::Internal("PostgreSQL not configured".into()))?;
    let opts = PgConnectOptions::new()
        .host(&cfg.host)
        .port(cfg.port)
        .username(&user)
        .password(&password)
        .database(&d.name)
        .options([
            (
                "statement_timeout",
                STATEMENT_TIMEOUT.as_millis().to_string(),
            ),
            ("role", d.db_user.clone()),
            // The statement splitter reads strings as PostgreSQL does with
            // this on (the database or role default may say otherwise).
            ("standard_conforming_strings", "on".to_owned()),
        ]);
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .idle_timeout(Duration::from_secs(300))
        .acquire_timeout(Duration::from_secs(10))
        .connect_with(opts)
        .await
        .map_err(|e| AppError::Internal(format!("could not open the database: {e}")))?;
    PG_POOLS.insert(d.id, pool.clone());
    Ok(pool)
}

/// Drop cached access to a deleted database and revoke the helper's grant.
pub async fn forget_database(state: &AppState, d: &ManagedDatabase) {
    if let Some((_, p)) = MYSQL_POOLS.remove(&d.id) {
        p.close().await;
    }
    if let Some((_, p)) = PG_POOLS.remove(&d.id) {
        p.close().await;
    }
    let user = helper_name(d.account_id);
    match Engine::of(d) {
        Ok(Engine::Mysql) => {
            GRANTED.remove(&(d.account_id, Engine::Mysql, d.name.clone()));
            if let Some(cfg) = state.config.mysql.as_ref() {
                mysql_db::revoke_client(cfg, &user, &d.name).await;
            }
        }
        Ok(Engine::Postgres) => {
            GRANTED.remove(&(d.account_id, Engine::Postgres, d.name.clone()));
            if let Some(cfg) = state.config.postgres_user.as_ref() {
                pg_user_db::revoke_client(cfg, &user, &d.db_user).await;
            }
        }
        Err(_) => {}
    }
}

enum Conn {
    My(PoolConnection<MySql>, u64),
    Pg(PoolConnection<Postgres>),
}

impl Conn {
    /// Close instead of returning to the pool: after write-mode SQL or an
    /// import the session may carry changed settings (search_path,
    /// FOREIGN_KEY_CHECKS, sql_mode…) that must not leak into later requests.
    fn discard(self) {
        match self {
            Conn::My(c, _) => drop(c.detach()),
            Conn::Pg(c) => drop(c.detach()),
        }
    }
}

async fn acquire(state: &AppState, d: &ManagedDatabase) -> Result<Conn, AppError> {
    let map = |e: sqlx::Error| AppError::Internal(format!("could not open the database: {e}"));
    match Engine::of(d)? {
        Engine::Mysql => {
            let mut c = mysql_pool(state, d).await?.acquire().await.map_err(map)?;
            let id: u64 = sqlx::query_scalar("SELECT CONNECTION_ID()")
                .fetch_one(&mut *c)
                .await
                .map_err(map)?;
            Ok(Conn::My(c, id))
        }
        Engine::Postgres => Ok(Conn::Pg(
            pg_pool(state, d).await?.acquire().await.map_err(map)?,
        )),
    }
}

// ── SQL text helpers ──────────────────────────────────────────────────────

/// Quote an identifier for the engine.
pub fn quote_ident(engine: Engine, name: &str) -> String {
    match engine {
        Engine::Mysql => format!("`{}`", name.replace('`', "``")),
        Engine::Postgres => format!("\"{}\"", name.replace('"', "\"\"")),
    }
}

/// A string literal that cannot break out of its quotes: the value travels
/// hex-encoded (no escaping rules, sql_mode or standard_conforming_strings
/// involved).
pub fn literal(engine: Engine, value: Option<&str>) -> String {
    match value {
        None => "NULL".into(),
        Some("") => "''".into(),
        Some(v) => match engine {
            Engine::Mysql => format!("_utf8mb4 X'{}'", hex::encode(v)),
            Engine::Postgres => {
                format!("convert_from(decode('{}', 'hex'), 'UTF8')", hex::encode(v))
            }
        },
    }
}

/// Which lexical rules the statement splitter applies.
///
/// MySQL and PostgreSQL disagree on two things that decide where a statement
/// ends: `#` starts a comment only in MySQL (in PostgreSQL it is an
/// operator), and `$tag$ … $tag$` quoting exists only in PostgreSQL (in MySQL
/// `$` is an ordinary identifier character, and `DELIMITER $$` is common in
/// hand-written routine scripts). `Both` treats `#` as a comment AND honours
/// dollar quotes — the conservative choice when the engine is unknown.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Dialect {
    Mysql,
    Postgres,
    Both,
}

impl Dialect {
    fn hash_comments(self) -> bool {
        self != Self::Postgres
    }

    fn dollar_quotes(self) -> bool {
        self != Self::Mysql
    }
}

impl From<Engine> for Dialect {
    fn from(e: Engine) -> Self {
        match e {
            Engine::Mysql => Self::Mysql,
            Engine::Postgres => Self::Postgres,
        }
    }
}

/// Split SQL into statements on `;`, honouring quotes, comments and
/// PostgreSQL dollar quotes, when the engine is not known (audit summaries).
pub fn split_statements(sql: &str) -> Vec<String> {
    split_with(sql, ";", Dialect::Both)
}

/// Split SQL into statements on `;` with the engine's own lexical rules.
pub fn split_statements_for(engine: Engine, sql: &str) -> Vec<String> {
    split_with(sql, ";", engine.into())
}

/// [`split_statements`] with another statement delimiter (MySQL `DELIMITER`).
fn split_with(sql: &str, delim: &str, dialect: Dialect) -> Vec<String> {
    let (mut stmts, rest) = split_with_rest(sql, delim, dialect);
    if !strip_comments_in(&rest, dialect).trim().is_empty() {
        stmts.push(rest.trim().to_owned());
    }
    stmts
}

/// Characters that continue an unquoted identifier: a `$` right after one of
/// these is part of the name (`a$b`), not the start of a dollar quote.
fn is_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
}

/// Complete statements, plus the text after the last delimiter (an
/// unfinished statement, comments or nothing).
fn split_with_rest(sql: &str, delim: &str, dialect: Dialect) -> (Vec<String>, String) {
    let d: Vec<char> = delim.chars().collect();
    let b: Vec<char> = sql.chars().collect();
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let next = b.get(i + 1).copied();
        // A custom delimiter (`DELIMITER $$`, `//`) wins over everything but
        // quotes and comments, exactly as the mysql client reads it.
        let opens_quote_or_comment = matches!(c, '\'' | '"' | '`')
            || (c == '-' && next == Some('-'))
            || (c == '#' && dialect.hash_comments())
            || (c == '/' && next == Some('*'));
        if d != [';'] && !opens_quote_or_comment && b[i..].starts_with(&d) {
            if !strip_comments_in(&cur, dialect).trim().is_empty() {
                out.push(cur.trim().to_owned());
            }
            cur.clear();
            i += d.len();
            continue;
        }
        match c {
            // PostgreSQL: a backtick is no quote; a
            // backslash escapes only inside E'...' (standard strings and
            // "identifiers" double their quote only).
            '\'' | '"' | '`' if !(c == '`' && dialect == Dialect::Postgres) => {
                let backslash = dialect != Dialect::Postgres
                    || (c == '\'' && i > 0 && matches!(b[i - 1], 'e' | 'E') && !(i > 1 && is_ident_char(b[i - 2])));
                cur.push(c);
                i += 1;
                while i < b.len() {
                    cur.push(b[i]);
                    if b[i] == '\\' && backslash && c != '`' && i + 1 < b.len() {
                        cur.push(b[i + 1]);
                        i += 2;
                        continue;
                    }
                    if b[i] == c {
                        if b.get(i + 1) == Some(&c) {
                            cur.push(c);
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            '-' if next == Some('-') => {
                // PostgreSQL ends it at CR too.
                let cr_ends = dialect != Dialect::Mysql;
                while i < b.len() && b[i] != '\n' && !(cr_ends && b[i] == '\r') {
                    cur.push(b[i]);
                    i += 1;
                }
                continue;
            }
            '#' if dialect.hash_comments() => {
                while i < b.len() && b[i] != '\n' {
                    cur.push(b[i]);
                    i += 1;
                }
                continue;
            }
            '/' if next == Some('*') => {
                // PostgreSQL block comments nest (`/* a /* b */ c */`).
                cur.push_str("/*");
                i += 2;
                let mut depth = 1;
                while i < b.len() {
                    if dialect == Dialect::Postgres && b[i] == '/' && b.get(i + 1) == Some(&'*') {
                        depth += 1;
                        cur.push_str("/*");
                        i += 2;
                        continue;
                    }
                    if b[i] == '*' && b.get(i + 1) == Some(&'/') {
                        cur.push_str("*/");
                        i += 2;
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                        continue;
                    }
                    cur.push(b[i]);
                    i += 1;
                }
                continue;
            }
            '$' if dialect.dollar_quotes() && !(i > 0 && is_ident_char(b[i - 1])) => {
                // $tag$ ... $tag$ (tag may be empty; it cannot start with a digit)
                let mut j = i + 1;
                while j < b.len() && (b[j].is_alphanumeric() || b[j] == '_') {
                    j += 1;
                }
                let starts_with_digit = b.get(i + 1).is_some_and(char::is_ascii_digit);
                if j < b.len() && b[j] == '$' && !starts_with_digit {
                    let tag = &b[i..=j];
                    let body_start = j + 1;
                    // Search the closing tag in place (no copy of the rest of
                    // a possibly huge import per quote).
                    let end = b[body_start..]
                        .windows(tag.len())
                        .position(|w| w == tag)
                        .map_or(b.len(), |p| body_start + p + tag.len());
                    cur.extend(&b[i..end]);
                    i = end;
                    continue;
                }
                cur.push(c);
            }
            _ if b[i..].starts_with(&d) => {
                if !strip_comments_in(&cur, dialect).trim().is_empty() {
                    out.push(cur.trim().to_owned());
                }
                cur.clear();
                i += d.len();
                continue;
            }
            _ => cur.push(c),
        }
        i += 1;
    }
    (out, cur)
}

/// Text with leading `--`, `#` and `/* */` comments removed (for keyword checks).
fn strip_comments(s: &str) -> String {
    strip_comments_in(s, Dialect::Both)
}

/// [`strip_comments`] with the dialect's rules: in PostgreSQL `#` is no
/// comment and block comments nest.
fn strip_comments_in(s: &str, dialect: Dialect) -> String {
    let mut t = s.trim_start();
    loop {
        if let Some(r) = t.strip_prefix("--") {
            let end = if dialect == Dialect::Mysql { r.find('\n') } else { r.find(['\n', '\r']) };
            t = end.map_or("", |e| &r[e + 1..]).trim_start();
        } else if let Some(r) = t.strip_prefix('#').filter(|_| dialect.hash_comments()) {
            t = r.split_once('\n').map_or("", |(_, rest)| rest).trim_start();
        } else if let Some(r) = t
            .strip_prefix("/*")
            .filter(|r| dialect == Dialect::Postgres || (!r.starts_with('!') && !r.starts_with('+')))
        {
            t = if dialect == Dialect::Postgres { after_nested_comment(r) } else { r.split_once("*/").map_or("", |(_, rest)| rest) }.trim_start();
        } else {
            return t.to_owned();
        }
    }
}

/// The text after a nested PostgreSQL block comment whose opening `/*` was
/// just consumed (`""` when it never closes). Pure.
fn after_nested_comment(r: &str) -> &str {
    let mut depth = 1;
    let mut it = r.char_indices().peekable();
    while let Some((i, c)) = it.next() {
        match (c, it.peek().map(|p| p.1)) {
            ('/', Some('*')) => {
                depth += 1;
                it.next();
            }
            ('*', Some('/')) => {
                it.next();
                depth -= 1;
                if depth == 0 {
                    return &r[i + 2..];
                }
            }
            _ => {}
        }
    }
    ""
}

/// First keyword of a statement, upper-cased.
pub fn first_keyword(stmt: &str) -> String {
    strip_comments(stmt)
        .trim_start_matches('(')
        .split(|c: char| !c.is_ascii_alphabetic())
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase()
}

/// Statements the editor's read-only mode accepts.
pub fn is_reading(stmt: &str) -> bool {
    matches!(
        first_keyword(stmt).as_str(),
        "SELECT" | "SHOW" | "DESCRIBE" | "DESC" | "EXPLAIN" | "WITH" | "VALUES" | "TABLE"
    )
}

// ── Running SQL ───────────────────────────────────────────────────────────

#[derive(Serialize, Clone)]
pub struct ColumnInfo {
    pub name: String,
    #[serde(rename = "type")]
    pub type_name: String,
}

#[derive(Serialize, Default)]
pub struct ResultSet {
    /// The statement (first 300 characters).
    pub statement: String,
    pub columns: Vec<ColumnInfo>,
    pub rows: Vec<Vec<Value>>,
    /// Rows the statement returned (rows beyond MAX_ROWS are not included).
    pub row_count: usize,
    pub truncated: bool,
    pub affected: Option<u64>,
    pub elapsed_ms: u64,
    pub error: Option<String>,
}

fn short(stmt: &str) -> String {
    stmt.chars().take(300).collect()
}

fn cell_text(s: String) -> Value {
    if s.chars().count() > MAX_CELL {
        Value::String(format!("{}…", s.chars().take(MAX_CELL).collect::<String>()))
    } else {
        Value::String(s)
    }
}

macro_rules! cell {
    ($row:expr, $i:expr) => {{
        match $row.try_get_unchecked::<Option<String>, _>($i) {
            Ok(None) => Value::Null,
            Ok(Some(s)) => cell_text(s),
            Err(_) => match $row.try_get_unchecked::<Option<Vec<u8>>, _>($i) {
                Ok(Some(bytes)) => Value::String(format!(
                    "0x{}{}",
                    hex::encode(&bytes[..bytes.len().min(256)]),
                    if bytes.len() > 256 { "…" } else { "" }
                )),
                _ => Value::Null,
            },
        }
    }};
}

/// Run one statement on a connection, collecting at most MAX_ROWS rows.
macro_rules! run_one {
    ($conn:expr, $stmt:expr) => {{
        let started = Instant::now();
        let mut rs = ResultSet {
            statement: short($stmt),
            ..Default::default()
        };
        let mut stream = (&mut **$conn).fetch_many(sqlx::raw_sql($stmt));
        loop {
            match stream.next().await.transpose() {
                Ok(Some(Either::Left(done))) => {
                    if rs.columns.is_empty() {
                        rs.affected = Some(done.rows_affected());
                    }
                }
                Ok(Some(Either::Right(row))) => {
                    if rs.columns.is_empty() {
                        rs.columns = row
                            .columns()
                            .iter()
                            .map(|c| ColumnInfo {
                                name: c.name().to_owned(),
                                type_name: c.type_info().name().to_owned(),
                            })
                            .collect();
                    }
                    rs.row_count += 1;
                    if rs.rows.len() < MAX_ROWS {
                        rs.rows
                            .push((0..row.len()).map(|i| cell!(row, i)).collect());
                    } else {
                        rs.truncated = true;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    rs.error = Some(db_error(&e));
                    break;
                }
            }
        }
        drop(stream);
        rs.elapsed_ms = elapsed_ms(started);
        rs
    }};
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn db_error(e: &sqlx::Error) -> String {
    match e {
        sqlx::Error::Database(d) => d.message().to_owned(),
        other => other.to_string(),
    }
}

async fn exec_simple(conn: &mut Conn, sql: &str) -> Result<(), String> {
    match conn {
        Conn::My(c, _) => (&mut **c)
            .execute(sqlx::raw_sql(sql))
            .await
            .map(|_| ())
            .map_err(|e| db_error(&e)),
        Conn::Pg(c) => (&mut **c)
            .execute(sqlx::raw_sql(sql))
            .await
            .map(|_| ())
            .map_err(|e| db_error(&e)),
    }
}

async fn run_statement(conn: &mut Conn, stmt: &str) -> ResultSet {
    match conn {
        Conn::My(c, _) => run_one!(c, stmt),
        Conn::Pg(c) => run_one!(c, stmt),
    }
}

/// Run statements in order (stopping at the first error). `read_only` wraps
/// them in a read-only transaction that is rolled back.
async fn run_all(conn: &mut Conn, stmts: &[String], read_only: bool) -> Vec<ResultSet> {
    let mut out = Vec::new();
    if read_only {
        let begin = match conn {
            Conn::My(..) => "START TRANSACTION READ ONLY",
            Conn::Pg(_) => "BEGIN READ ONLY",
        };
        if let Err(e) = exec_simple(conn, begin).await {
            out.push(ResultSet {
                statement: begin.into(),
                error: Some(e),
                ..Default::default()
            });
            return out;
        }
    }
    for stmt in stmts {
        let rs = run_statement(conn, stmt).await;
        let failed = rs.error.is_some();
        out.push(rs);
        if failed {
            break;
        }
    }
    if read_only {
        let _ = exec_simple(conn, "ROLLBACK").await;
    }
    out
}

/// Execute `sql` with the statement time limit; a timed-out MySQL statement
/// is killed and its connection discarded.
async fn with_timeout(
    state: &AppState,
    mut conn: Conn,
    stmts: Vec<String>,
    read_only: bool,
) -> Result<Vec<ResultSet>, AppError> {
    let result = tokio::time::timeout(
        STATEMENT_TIMEOUT + Duration::from_secs(5),
        run_all(&mut conn, &stmts, read_only),
    )
    .await;
    match result {
        Ok(r) => {
            if !read_only {
                conn.discard();
            }
            Ok(r)
        }
        Err(_) => {
            match conn {
                Conn::My(c, id) => {
                    if let Some(cfg) = state.config.mysql.as_ref() {
                        mysql_db::kill_query(cfg, id).await;
                    }
                    drop(c.detach());
                }
                Conn::Pg(c) => drop(c.detach()),
            }
            Err(AppError::Validation(format!(
                "The query took longer than {} seconds and was stopped.",
                STATEMENT_TIMEOUT.as_secs()
            )))
        }
    }
}

#[derive(Deserialize)]
pub struct QueryRequest {
    pub sql: String,
    /// Default true: only reading statements, in a read-only transaction.
    #[serde(default = "yes")]
    pub read_only: bool,
}

fn yes() -> bool {
    true
}

/// SQL editor: run the statements in `req.sql`.
pub async fn query(
    state: &AppState,
    d: &ManagedDatabase,
    req: &QueryRequest,
) -> Result<Vec<ResultSet>, AppError> {
    let stmts = split_statements_for(Engine::of(d)?, &req.sql);
    if stmts.is_empty() {
        return Err(AppError::Validation("Type a SQL statement to run.".into()));
    }
    if stmts.len() > MAX_STATEMENTS {
        return Err(AppError::Validation(format!(
            "Run at most {MAX_STATEMENTS} statements at a time."
        )));
    }
    if req.read_only {
        if let Some(bad) = stmts.iter().find(|s| !is_reading(s)) {
            return Err(AppError::Validation(format!(
                "Read-only mode runs only SELECT, SHOW, DESCRIBE, EXPLAIN and WITH statements. \
                 Turn on \"Allow changes\" to run: {}",
                short(bad).chars().take(80).collect::<String>()
            )));
        }
    }
    let conn = acquire(state, d).await?;
    with_timeout(state, conn, stmts, req.read_only).await
}

/// Statements that only change rows (safe to try inside a transaction).
pub fn is_row_change(stmt: &str) -> bool {
    matches!(
        first_keyword(stmt).as_str(),
        "INSERT" | "UPDATE" | "DELETE" | "REPLACE" | "MERGE"
    )
}

/// Run row-changing statements inside a transaction and roll it back, to
/// report how many rows each WOULD affect. Only for INSERT/UPDATE/DELETE/
/// REPLACE/MERGE: MySQL commits DDL implicitly, so it is never tried.
pub async fn dry_run(
    state: &AppState,
    d: &ManagedDatabase,
    stmts: &[String],
) -> Result<Vec<ResultSet>, AppError> {
    if !stmts.iter().all(|s| is_row_change(s)) {
        return Err(AppError::Validation(
            "only row changes can be tried without applying them".into(),
        ));
    }
    let mut conn = acquire(state, d).await?;
    let begin = match conn {
        Conn::My(..) => "START TRANSACTION",
        Conn::Pg(_) => "BEGIN",
    };
    exec_simple(&mut conn, begin)
        .await
        .map_err(AppError::Validation)?;
    let mut out = Vec::new();
    for stmt in stmts {
        let rs = run_statement(&mut conn, stmt).await;
        let failed = rs.error.is_some();
        out.push(rs);
        if failed {
            break;
        }
    }
    let _ = exec_simple(&mut conn, "ROLLBACK").await;
    conn.discard();
    Ok(out)
}

// ── Browsing ──────────────────────────────────────────────────────────────

#[derive(Serialize)]
pub struct TableInfo {
    /// PostgreSQL schema (MySQL: empty).
    pub schema: String,
    pub name: String,
    /// table | view
    pub kind: String,
    pub rows_estimate: Option<i64>,
    pub size_bytes: Option<i64>,
}

fn text(v: &Value) -> Option<String> {
    v.as_str().map(str::to_owned)
}

fn int(v: &Value) -> Option<i64> {
    v.as_str()
        .and_then(|s| s.parse::<f64>().ok())
        .map(|f| f as i64)
}

/// Run one internal (panel-built) statement and return its first result set.
async fn internal(
    state: &AppState,
    d: &ManagedDatabase,
    sql: String,
) -> Result<ResultSet, AppError> {
    let conn = acquire(state, d).await?;
    let mut sets = with_timeout(state, conn, vec![sql], false).await?;
    let rs = sets.pop().unwrap_or_default();
    if let Some(e) = rs.error {
        return Err(AppError::Validation(e));
    }
    Ok(rs)
}

pub async fn tables(state: &AppState, d: &ManagedDatabase) -> Result<Vec<TableInfo>, AppError> {
    let sql = match Engine::of(d)? {
        Engine::Mysql => "SELECT '' AS s, TABLE_NAME, IF(TABLE_TYPE = 'VIEW', 'view', 'table'), TABLE_ROWS, \
                          DATA_LENGTH + INDEX_LENGTH FROM information_schema.TABLES \
                          WHERE TABLE_SCHEMA = DATABASE() ORDER BY TABLE_NAME"
            .to_owned(),
        Engine::Postgres => "SELECT n.nspname, c.relname, CASE WHEN c.relkind IN ('v','m') THEN 'view' ELSE 'table' END, \
                             GREATEST(c.reltuples, 0)::bigint, pg_total_relation_size(c.oid) \
                             FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
                             WHERE c.relkind IN ('r','p','v','m') AND n.nspname NOT IN ('pg_catalog','information_schema') \
                             AND n.nspname NOT LIKE 'pg_toast%' AND n.nspname NOT LIKE 'pg_temp%' \
                             ORDER BY n.nspname <> 'public', n.nspname, c.relname"
            .to_owned(),
    };
    let rs = internal(state, d, sql).await?;
    Ok(rs
        .rows
        .iter()
        .map(|r| TableInfo {
            schema: text(&r[0]).unwrap_or_default(),
            name: text(&r[1]).unwrap_or_default(),
            kind: text(&r[2]).unwrap_or_else(|| "table".into()),
            rows_estimate: int(&r[3]),
            size_bytes: int(&r[4]),
        })
        .collect())
}

/// A table reference validated against the database's own table list.
pub struct TableRef {
    pub engine: Engine,
    pub schema: String,
    pub name: String,
}

impl TableRef {
    fn sql(&self) -> String {
        match self.engine {
            Engine::Mysql => quote_ident(Engine::Mysql, &self.name),
            Engine::Postgres => format!(
                "{}.{}",
                quote_ident(Engine::Postgres, &self.schema),
                quote_ident(Engine::Postgres, &self.name)
            ),
        }
    }
}

pub async fn table_ref(
    state: &AppState,
    d: &ManagedDatabase,
    schema: Option<&str>,
    name: &str,
) -> Result<TableRef, AppError> {
    let engine = Engine::of(d)?;
    let schema = match engine {
        Engine::Mysql => String::new(),
        Engine::Postgres => schema
            .filter(|s| !s.is_empty())
            .unwrap_or("public")
            .to_owned(),
    };
    let known = tables(state, d).await?;
    if !known.iter().any(|t| t.name == name && t.schema == schema) {
        return Err(AppError::NotFound);
    }
    Ok(TableRef {
        engine,
        schema,
        name: name.to_owned(),
    })
}

#[derive(Serialize)]
pub struct ColumnDef {
    pub name: String,
    #[serde(rename = "type")]
    pub type_name: String,
    pub nullable: bool,
    pub default: Option<String>,
    pub primary_key: bool,
    /// auto_increment / identity / generated…
    pub extra: Option<String>,
}

#[derive(Serialize)]
pub struct Structure {
    pub columns: Vec<ColumnDef>,
    pub primary_key: Vec<String>,
    /// [{name, definition}]
    pub indexes: Vec<Value>,
    /// [{name, definition}]
    pub foreign_keys: Vec<Value>,
}

pub async fn structure(
    state: &AppState,
    d: &ManagedDatabase,
    t: &TableRef,
) -> Result<Structure, AppError> {
    let e = t.engine;
    let tl = literal(e, Some(&t.name));
    let (cols_sql, idx_sql, fk_sql) = match e {
        Engine::Mysql => (
            format!(
                "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COLUMN_DEFAULT, COLUMN_KEY = 'PRI', NULLIF(EXTRA, '') \
                 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = {tl} ORDER BY ORDINAL_POSITION"
            ),
            format!(
                "SELECT INDEX_NAME, CONCAT(IF(NON_UNIQUE = 0, 'UNIQUE ', ''), INDEX_TYPE, ' (', \
                 GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX SEPARATOR ', '), ')') \
                 FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = {tl} \
                 GROUP BY INDEX_NAME, NON_UNIQUE, INDEX_TYPE ORDER BY INDEX_NAME = 'PRIMARY' DESC, INDEX_NAME"
            ),
            format!(
                "SELECT CONSTRAINT_NAME, CONCAT('(', GROUP_CONCAT(COLUMN_NAME ORDER BY ORDINAL_POSITION SEPARATOR ', '), ') → ', \
                 REFERENCED_TABLE_NAME, ' (', GROUP_CONCAT(REFERENCED_COLUMN_NAME ORDER BY ORDINAL_POSITION SEPARATOR ', '), ')') \
                 FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = {tl} \
                 AND REFERENCED_TABLE_NAME IS NOT NULL GROUP BY CONSTRAINT_NAME, REFERENCED_TABLE_NAME"
            ),
        ),
        Engine::Postgres => {
            let rel = format!("({}||'.'||{})::regclass", literal(e, Some(&quote_ident(e, &t.schema))), literal(e, Some(&quote_ident(e, &t.name))));
            (
                format!(
                    "SELECT a.attname, format_type(a.atttypid, a.atttypmod), (NOT a.attnotnull)::text, \
                     pg_get_expr(ad.adbin, ad.adrelid), COALESCE(a.attnum = ANY(i.indkey), false)::text, \
                     NULLIF(concat_ws(' ', CASE a.attidentity WHEN 'a' THEN 'identity always' WHEN 'd' THEN 'identity' END, \
                       CASE a.attgenerated WHEN 's' THEN 'generated' END), '') \
                     FROM pg_attribute a LEFT JOIN pg_attrdef ad ON ad.adrelid = a.attrelid AND ad.adnum = a.attnum \
                     LEFT JOIN pg_index i ON i.indrelid = a.attrelid AND i.indisprimary \
                     WHERE a.attrelid = {rel} AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum"
                ),
                format!("SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = {} AND tablename = {tl} ORDER BY indexname", literal(e, Some(&t.schema))),
                format!("SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = {rel} AND contype = 'f' ORDER BY conname"),
            )
        }
    };
    let cols = internal(state, d, cols_sql).await?;
    let truthy = |v: &Value| matches!(v.as_str(), Some("1" | "t" | "true" | "YES"));
    let columns: Vec<ColumnDef> = cols
        .rows
        .iter()
        .map(|r| ColumnDef {
            name: text(&r[0]).unwrap_or_default(),
            type_name: text(&r[1]).unwrap_or_default(),
            nullable: truthy(&r[2]),
            default: text(&r[3]),
            primary_key: truthy(&r[4]),
            extra: text(&r[5]),
        })
        .collect();
    let primary_key = columns
        .iter()
        .filter(|c| c.primary_key)
        .map(|c| c.name.clone())
        .collect();
    let pairs = |rs: ResultSet| -> Vec<Value> {
        rs.rows
            .iter()
            .map(|r| serde_json::json!({ "name": r[0], "definition": r[1] }))
            .collect()
    };
    let indexes = pairs(internal(state, d, idx_sql).await?);
    let foreign_keys = pairs(internal(state, d, fk_sql).await?);
    Ok(Structure {
        columns,
        primary_key,
        indexes,
        foreign_keys,
    })
}

#[derive(Deserialize)]
pub struct RowsQuery {
    pub schema: Option<String>,
    #[serde(default)]
    pub page: u32,
    #[serde(default = "default_page_size")]
    pub page_size: u32,
    pub sort: Option<String>,
    #[serde(default)]
    pub desc: bool,
    pub filter_column: Option<String>,
    /// contains | equals | not_equals | starts_with | gt | lt | is_null | not_null
    pub filter_op: Option<String>,
    pub filter_value: Option<String>,
}

fn default_page_size() -> u32 {
    50
}

#[derive(Serialize)]
pub struct RowsPage {
    pub columns: Vec<ColumnDef>,
    pub primary_key: Vec<String>,
    pub rows: Vec<Vec<Value>>,
    /// Matching rows (capped at 100,000 when counting a filter; estimate
    /// for large unfiltered tables).
    pub total: i64,
    pub total_is_estimate: bool,
    pub page: u32,
    pub page_size: u32,
}

pub async fn rows(
    state: &AppState,
    d: &ManagedDatabase,
    t: &TableRef,
    q: &RowsQuery,
) -> Result<RowsPage, AppError> {
    let e = t.engine;
    let st = structure(state, d, t).await?;
    let col_type = |name: &str| {
        st.columns
            .iter()
            .find(|c| c.name == name)
            .map(|c| c.type_name.clone())
    };
    let page_size = q.page_size.clamp(10, 500);

    let mut where_sql = String::new();
    if let (Some(col), Some(op)) = (q.filter_column.as_deref(), q.filter_op.as_deref()) {
        let ty = col_type(col).ok_or_else(|| AppError::Validation(format!("no column '{col}'")))?;
        let c = quote_ident(e, col);
        let as_text = match e {
            Engine::Mysql => format!("CAST({c} AS CHAR)"),
            Engine::Postgres => format!("{c}::text"),
        };
        let v = q.filter_value.as_deref().unwrap_or("");
        let typed = match e {
            Engine::Mysql => literal(e, Some(v)),
            Engine::Postgres => format!("CAST({} AS {ty})", literal(e, Some(v))),
        };
        let like = match e {
            Engine::Mysql => "LIKE",
            Engine::Postgres => "ILIKE",
        };
        let pattern = |p: String| literal(e, Some(&p));
        let escaped = v
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        where_sql = match op {
            "contains" => format!(
                " WHERE {as_text} {like} {}",
                pattern(format!("%{escaped}%"))
            ),
            "starts_with" => format!(" WHERE {as_text} {like} {}", pattern(format!("{escaped}%"))),
            "equals" => format!(" WHERE {c} = {typed}"),
            "not_equals" => format!(" WHERE {c} <> {typed}"),
            "gt" => format!(" WHERE {c} > {typed}"),
            "lt" => format!(" WHERE {c} < {typed}"),
            "is_null" => format!(" WHERE {c} IS NULL"),
            "not_null" => format!(" WHERE {c} IS NOT NULL"),
            other => return Err(AppError::Validation(format!("unknown filter '{other}'"))),
        };
    }
    let order = match q.sort.as_deref() {
        Some(col) if col_type(col).is_some() => {
            format!(
                " ORDER BY {} {}",
                quote_ident(e, col),
                if q.desc { "DESC" } else { "ASC" }
            )
        }
        Some(col) => return Err(AppError::Validation(format!("no column '{col}'"))),
        None if !st.primary_key.is_empty() => format!(
            " ORDER BY {}",
            st.primary_key
                .iter()
                .map(|c| quote_ident(e, c))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        None => String::new(),
    };
    let offset = u64::from(q.page) * u64::from(page_size);
    let data = internal(
        state,
        d,
        format!(
            "SELECT * FROM {}{where_sql}{order} LIMIT {page_size} OFFSET {offset}",
            t.sql()
        ),
    )
    .await?;

    let estimate = if where_sql.is_empty() {
        tables(state, d)
            .await?
            .into_iter()
            .find(|x| x.name == t.name && x.schema == t.schema)
            .and_then(|x| x.rows_estimate)
    } else {
        None
    };
    let (total, total_is_estimate) = match estimate {
        Some(n) if n > COUNT_CAP => (n, true),
        _ => {
            let c = internal(
                state,
                d,
                format!(
                    "SELECT COUNT(*) FROM (SELECT 1 FROM {}{where_sql} LIMIT {}) x",
                    t.sql(),
                    COUNT_CAP + 1
                ),
            )
            .await?;
            let n = c.rows.first().and_then(|r| int(&r[0])).unwrap_or(0);
            (n.min(COUNT_CAP), n > COUNT_CAP)
        }
    };
    Ok(RowsPage {
        columns: st.columns,
        primary_key: st.primary_key,
        rows: data.rows,
        total,
        total_is_estimate,
        page: q.page,
        page_size,
    })
}

// ── Editing rows ──────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct RowChange {
    pub schema: Option<String>,
    /// Primary-key column → current value (update/delete).
    #[serde(default)]
    pub key: serde_json::Map<String, Value>,
    /// Column → new value (insert/update); JSON null = SQL NULL.
    #[serde(default)]
    pub values: serde_json::Map<String, Value>,
}

fn value_text(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    }
}

/// Insert, update (by primary key) or delete (by primary key) one row.
/// Runs in a transaction and refuses to touch anything but exactly one row.
pub async fn change_row(
    state: &AppState,
    d: &ManagedDatabase,
    t: &TableRef,
    action: &str,
    ch: &RowChange,
) -> Result<u64, AppError> {
    let e = t.engine;
    let st = structure(state, d, t).await?;
    let ty = |name: &str| -> Result<String, AppError> {
        st.columns
            .iter()
            .find(|c| c.name == name)
            .map(|c| c.type_name.clone())
            .ok_or_else(|| AppError::Validation(format!("no column '{name}'")))
    };
    let lit_for = |col: &str, v: &Value| -> Result<String, AppError> {
        let l = literal(e, value_text(v).as_deref());
        Ok(match (e, v) {
            (Engine::Postgres, Value::Null) => l,
            (Engine::Postgres, _) => format!("CAST({l} AS {})", ty(col)?),
            (Engine::Mysql, _) => {
                ty(col)?;
                l
            }
        })
    };
    let where_key = || -> Result<String, AppError> {
        if st.primary_key.is_empty() {
            return Err(AppError::Validation(
                "This table has no primary key, so rows cannot be edited here. Use the SQL editor."
                    .into(),
            ));
        }
        let mut parts = Vec::new();
        for k in &st.primary_key {
            let v = ch
                .key
                .get(k)
                .ok_or_else(|| AppError::Validation(format!("missing key column '{k}'")))?;
            parts.push(format!("{} = {}", quote_ident(e, k), lit_for(k, v)?));
        }
        Ok(parts.join(" AND "))
    };
    let sql = match action {
        "insert" => {
            if ch.values.is_empty() {
                return Err(AppError::Validation("Enter at least one value.".into()));
            }
            let mut cols = Vec::new();
            let mut vals = Vec::new();
            for (k, v) in &ch.values {
                cols.push(quote_ident(e, k));
                vals.push(lit_for(k, v)?);
            }
            format!(
                "INSERT INTO {} ({}) VALUES ({})",
                t.sql(),
                cols.join(", "),
                vals.join(", ")
            )
        }
        "update" => {
            if ch.values.is_empty() {
                return Err(AppError::Validation("Nothing to change.".into()));
            }
            let mut sets = Vec::new();
            for (k, v) in &ch.values {
                sets.push(format!("{} = {}", quote_ident(e, k), lit_for(k, v)?));
            }
            format!(
                "UPDATE {} SET {} WHERE {}",
                t.sql(),
                sets.join(", "),
                where_key()?
            )
        }
        "delete" => format!("DELETE FROM {} WHERE {}", t.sql(), where_key()?),
        other => return Err(AppError::Validation(format!("unknown action '{other}'"))),
    };

    let mut conn = acquire(state, d).await?;
    let begin = match e {
        Engine::Mysql => "START TRANSACTION",
        Engine::Postgres => "BEGIN",
    };
    exec_simple(&mut conn, begin)
        .await
        .map_err(AppError::Validation)?;
    let rs = run_statement(&mut conn, &sql).await;
    if let Some(err) = rs.error {
        let _ = exec_simple(&mut conn, "ROLLBACK").await;
        return Err(AppError::Validation(err));
    }
    let affected = rs.affected.unwrap_or(0);
    if affected != 1 {
        let _ = exec_simple(&mut conn, "ROLLBACK").await;
        return Err(AppError::Validation(format!(
            "Expected to change exactly one row but this would change {affected}; nothing was changed. \
             The row may have been edited or deleted meanwhile — refresh and try again."
        )));
    }
    exec_simple(&mut conn, "COMMIT")
        .await
        .map_err(AppError::Validation)?;
    Ok(affected)
}

// ── Import / export ───────────────────────────────────────────────────────

fn mysql_cli_args(user: &str, cfg: &crate::config::MysqlConfig) -> Vec<String> {
    let mut a = vec![format!("--user={user}")];
    match mysql_socket(cfg) {
        Some(s) => a.push(format!("--socket={s}")),
        None => {
            a.push(format!("--host={}", cfg.host));
            a.push(format!("--port={}", cfg.port));
        }
    }
    a.push("--default-character-set=utf8mb4".into());
    a
}

/// `.sql` dump of the database, produced as the helper login.
pub async fn export_command(
    state: &AppState,
    d: &ManagedDatabase,
) -> Result<tokio::process::Command, AppError> {
    let engine = Engine::of(d)?;
    let (user, password) = {
        let _guard = SETUP.lock().await;
        prepare_helper(state, d, engine).await?
    };
    let mut cmd = match engine {
        Engine::Mysql => {
            let cfg = state
                .config
                .mysql
                .as_ref()
                .ok_or_else(|| AppError::Internal("MySQL not configured".into()))?;
            let mut c = tokio::process::Command::new("mysqldump");
            c.env("MYSQL_PWD", &password)
                .args(mysql_cli_args(&user, cfg))
                .args([
                    "--single-transaction",
                    "--no-tablespaces",
                    "--routines",
                    "--triggers",
                    "--skip-lock-tables",
                ])
                .arg(&d.name);
            c
        }
        Engine::Postgres => {
            let cfg = state
                .config
                .postgres_user
                .as_ref()
                .ok_or_else(|| AppError::Internal("PostgreSQL not configured".into()))?;
            let mut c = tokio::process::Command::new("pg_dump");
            c.env("PGPASSWORD", &password)
                .args(["-h", &cfg.host, "-p", &cfg.port.to_string(), "-U", &user])
                .arg(format!("--role={}", d.db_user))
                .args(["--no-owner", "--no-privileges", "-d", &d.name]);
            c
        }
    };
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    Ok(cmd)
}

#[derive(Serialize)]
pub struct ImportOutcome {
    pub ok: bool,
    /// Last lines of the client's output (errors).
    pub output: String,
    pub elapsed_ms: u64,
}

/// One step of an imported script.
#[derive(Debug, PartialEq)]
pub enum ScriptItem {
    Sql(String),
    /// PostgreSQL `COPY … FROM stdin;` and its data rows (without `\.`).
    CopyIn {
        statement: String,
        data: String,
    },
    /// A psql/mysql client command (`\connect`, `\!`, …): never executed.
    Meta(String),
}

/// MySQL script → statements, honouring the client-side `DELIMITER`
/// directive mysqldump uses around routines and triggers.
pub fn parse_mysql_script(text: &str) -> Vec<ScriptItem> {
    let mut out = Vec::new();
    let mut delim = ";".to_owned();
    let mut chunk = String::new();
    for line in text.split_inclusive('\n') {
        let t = line.trim();
        let directive = t
            .get(..10)
            .is_some_and(|p| p.eq_ignore_ascii_case("delimiter "));
        if directive && strip_comments(&chunk).trim().is_empty()
            || directive && chunk.trim_end().ends_with(delim.as_str())
        {
            out.extend(
                split_with(&chunk, &delim, Dialect::Mysql)
                    .into_iter()
                    .map(ScriptItem::Sql),
            );
            chunk.clear();
            delim = t[10..].trim().to_owned();
            if delim.is_empty() {
                delim = ";".into();
            }
            continue;
        }
        chunk.push_str(line);
    }
    out.extend(
        split_with(&chunk, &delim, Dialect::Mysql)
            .into_iter()
            .map(ScriptItem::Sql),
    );
    out
}

/// PostgreSQL (pg_dump plain format) script → statements, COPY blocks and
/// client meta-commands.
pub fn parse_pg_script(text: &str) -> Vec<ScriptItem> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut lines = text.split_inclusive('\n');
    // Between statements: nothing but comments after the last `;`. It scans
    // the whole buffer, so it is only asked for lines that could start a
    // meta-command or COPY block (asking on every line made long dumps
    // quadratic).
    let at_boundary = |buf: &str| {
        strip_comments_in(&split_with_rest(buf, ";", Dialect::Postgres).1, Dialect::Postgres)
            .trim()
            .is_empty()
    };
    while let Some(line) = lines.next() {
        let t = line.trim_end_matches(['\n', '\r']);
        if t.starts_with('\\') && at_boundary(&buf) {
            out.extend(
                split_statements_for(Engine::Postgres, &buf)
                    .into_iter()
                    .map(ScriptItem::Sql),
            );
            buf.clear();
            out.push(ScriptItem::Meta(t.to_owned()));
            continue;
        }
        let up = t.trim_start().to_ascii_uppercase();
        if up.starts_with("COPY ") && up.trim_end().ends_with("FROM STDIN;") && at_boundary(&buf) {
            out.extend(
                split_statements_for(Engine::Postgres, &buf)
                    .into_iter()
                    .map(ScriptItem::Sql),
            );
            buf.clear();
            let mut data = String::new();
            for d in lines.by_ref() {
                if d.trim_end_matches(['\n', '\r']) == "\\." {
                    break;
                }
                data.push_str(d);
            }
            out.push(ScriptItem::CopyIn {
                statement: t.trim().trim_end_matches(';').to_owned(),
                data,
            });
            continue;
        }
        buf.push_str(line);
    }
    out.extend(
        split_statements_for(Engine::Postgres, &buf)
            .into_iter()
            .map(ScriptItem::Sql),
    );
    out
}

/// Remove `DEFINER=user@host` clauses (mysqldump writes them on views,
/// triggers and routines). Creating an object for another definer needs
/// super-user rights the helper does not have; without the clause the object
/// belongs to the importing login.
pub fn strip_definer(stmt: &str) -> String {
    let lower = stmt.to_ascii_lowercase();
    let mut out = String::with_capacity(stmt.len());
    let mut last = 0;
    let mut search = 0;
    while let Some(pos) = lower[search..].find("definer") {
        let start = search + pos;
        let after = &stmt[start + 7..];
        let trimmed = after.trim_start();
        if let Some(rest) = trimmed.strip_prefix('=') {
            // user@host: each part is `quoted`, 'quoted', "quoted" or a bare word
            let rest_trim = rest.trim_start();
            let mut consumed = stmt.len() - rest_trim.len();
            let part = |s: &str| -> usize {
                let mut ch = s.chars();
                match ch.next() {
                    Some(q @ ('`' | '\'' | '"')) => s[1..].find(q).map_or(s.len(), |e| e + 2),
                    _ => s
                        .find(|c: char| c.is_whitespace() || c == '@' || c == '*')
                        .unwrap_or(s.len()),
                }
            };
            let user_len = part(&stmt[consumed..]);
            consumed += user_len;
            if stmt[consumed..].starts_with('@') {
                consumed += 1;
                consumed += part(&stmt[consumed..]);
            }
            out.push_str(&stmt[last..start]);
            last = consumed;
            search = consumed;
        } else {
            search = start + 7;
        }
    }
    out.push_str(&stmt[last..]);
    out
}

/// psql meta-commands pg_dump writes that are safe to skip.
fn harmless_meta(cmd: &str) -> bool {
    let name = cmd.split_whitespace().next().unwrap_or_default();
    matches!(name, "\\restrict" | "\\unrestrict")
}

/// Run an uploaded `.sql` (optionally gzip-compressed) as the helper login.
///
/// The panel executes the script itself, statement by statement, over the
/// helper's connection. It deliberately does NOT feed it to the `mysql` or
/// `psql` command-line clients: their client commands (`\!` runs a shell
/// command, `\connect` switches database, `tee` writes files) would run on
/// the panel server as the panel user.
pub async fn import(
    state: &AppState,
    d: &ManagedDatabase,
    bytes: Vec<u8>,
) -> Result<ImportOutcome, AppError> {
    let engine = Engine::of(d)?;
    let raw = if bytes.starts_with(&[0x1f, 0x8b]) {
        tokio::task::spawn_blocking(move || gunzip_capped(&bytes, MAX_IMPORT_TEXT))
            .await
            .map_err(|e| AppError::Internal(e.to_string()))??
    } else {
        bytes
    };
    let text = String::from_utf8(raw).map_err(|_| {
        AppError::Validation(
            "The file is not UTF-8 text. Export binary columns as hex (mysqldump --hex-blob) and try again.".into(),
        )
    })?;
    let items = match engine {
        Engine::Mysql => parse_mysql_script(&text),
        Engine::Postgres => parse_pg_script(&text),
    };
    if let Some(ScriptItem::Meta(m)) = items
        .iter()
        .find(|i| matches!(i, ScriptItem::Meta(m) if !harmless_meta(m)))
    {
        return Ok(ImportOutcome {
            ok: false,
            output: format!(
                "Nothing was imported: the file contains the client command `{}`. Commands like \\connect or \\! \
                 are not supported — the file is imported into the database you selected.",
                m.chars().take(60).collect::<String>()
            ),
            elapsed_ms: 0,
        });
    }

    let started = Instant::now();
    // The import never enables an extension by itself: the script's text is
    // not a reliable description of what the server will run (settings
    // computed at run time change how it is read), so nothing privileged is
    // derived from it. The extensions only the
    // root helper may create must already be enabled for the database (the
    // PostGIS switch); a dump that creates one that is not is refused with
    // what to do. Their CREATE EXTENSION / COMMENT ON EXTENSION lines are then
    // skipped (the owner role may not run them; the extension is there).
    let mut enabled_helper_extensions: Vec<&'static str> = Vec::new();
    if engine == Engine::Postgres {
        let needed = helper_extensions_needed(&items);
        if !needed.is_empty() {
            let cfg = state
                .config
                .postgres_user
                .as_ref()
                .ok_or_else(|| AppError::Internal("PostgreSQL not configured".into()))?;
            for ext in needed {
                match pg_user_db::has_extension(cfg, &d.name, ext).await {
                    Ok(true) => enabled_helper_extensions.push(ext),
                    Ok(false) => {
                        return Ok(ImportOutcome {
                            ok: false,
                            output: needs_extension_text(ext),
                            elapsed_ms: 0,
                        })
                    }
                    Err(e) => {
                        return Ok(ImportOutcome {
                            ok: false,
                            output: format!("Nothing was imported: whether {ext} is enabled for this database could not be checked ({e})."),
                            elapsed_ms: 0,
                        })
                    }
                }
            }
        }
    }
    let mut conn = acquire(state, d).await?;
    if let Conn::Pg(_) = conn {
        // Long CREATE INDEX / COPY steps: no per-statement limit during an import.
        let _ = exec_simple(&mut conn, "SET statement_timeout = 0").await;
    }
    let total = items.len();
    let run = async {
        let mut done = 0usize;
        for item in &items {
            let result: Result<(), String> = match (item, &mut conn) {
                (ScriptItem::Sql(stmt), c @ Conn::My(..)) => {
                    exec_simple(c, &strip_definer(stmt)).await
                }
                // A dump of a PostGIS database: the owner role may not create
                // the extension (superuser only), so the panel's root helper
                // does, and its COMMENT ON EXTENSION is skipped.
                (ScriptItem::Sql(stmt), c) => {
                    match pg_user_db::helper_extension_statement(stmt) {
                        // Enabled for the database already (checked above).
                        Some((ext, _)) if enabled_helper_extensions.contains(&ext) => Ok(()),
                        _ => exec_simple(c, stmt).await,
                    }
                }
                (ScriptItem::CopyIn { statement, data }, Conn::Pg(c)) => {
                    async {
                        let mut copy = c.copy_in_raw(statement).await.map_err(|e| db_error(&e))?;
                        if let Err(e) = copy.send(data.as_bytes()).await {
                            let msg = db_error(&e);
                            let _ = copy.abort(msg.clone()).await;
                            return Err(msg);
                        }
                        copy.finish().await.map(|_| ()).map_err(|e| db_error(&e))
                    }
                    .await
                }
                (ScriptItem::CopyIn { .. }, Conn::My(..)) => {
                    Err("COPY … FROM stdin is PostgreSQL syntax".into())
                }
                (ScriptItem::Meta(_), _) => Ok(()),
            };
            if let Err(e) = result {
                let what = match item {
                    ScriptItem::Sql(s) => short(s).chars().take(160).collect::<String>(),
                    ScriptItem::CopyIn { statement, .. } => statement.clone(),
                    ScriptItem::Meta(m) => m.clone(),
                };
                return Err(format!(
                    "Statement {} of {total} failed: {e}\n→ {what}",
                    done + 1
                ));
            }
            done += 1;
        }
        Ok(done)
    };
    let outcome = tokio::time::timeout(IMPORT_TIMEOUT, run).await;
    let elapsed_ms = elapsed_ms(started);
    Ok(match outcome {
        Ok(Ok(n)) => {
            conn.discard();
            ImportOutcome {
                ok: true,
                output: format!("Imported {n} statements."),
                elapsed_ms,
            }
        }
        Ok(Err(msg)) => {
            conn.discard();
            ImportOutcome {
                ok: false,
                output: msg,
                elapsed_ms,
            }
        }
        Err(_) => {
            if let Conn::My(c, id) = conn {
                if let Some(cfg) = state.config.mysql.as_ref() {
                    mysql_db::kill_query(cfg, id).await;
                }
                drop(c.detach());
            }
            ImportOutcome {
                ok: false,
                output: format!(
                    "The import took longer than {} minutes and was stopped.",
                    IMPORT_TIMEOUT.as_secs() / 60
                ),
                elapsed_ms,
            }
        }
    })
}

/// Decompress a gzip upload, refusing output larger than `limit` bytes.
fn gunzip_capped(bytes: &[u8], limit: u64) -> Result<Vec<u8>, AppError> {
    use std::io::Read;
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(bytes)
        .take(limit + 1)
        .read_to_end(&mut out)
        .map_err(|e| AppError::Validation(format!("could not decompress the file: {e}")))?;
    if out.len() as u64 > limit {
        return Err(AppError::Validation(format!(
            "The decompressed file is larger than {} MB. Import big dumps from the terminal \
             (mysql / psql) instead.",
            limit / (1024 * 1024)
        )));
    }
    Ok(out)
}

/// The [`pg_user_db::HELPER_EXTENSIONS`] a PostgreSQL script creates, in its
/// order, each once. Pure.
/// The refusal of a dump that needs a helper extension the database does
/// not have yet. Pure.
fn needs_extension_text(ext: &str) -> String {
    format!(
        "Nothing was imported: this dump needs {ext}. Enable PostGIS for this database first (Databases: the PostGIS switch{}), then import it again.",
        if ext == "postgis" { "" } else { ", with raster or topology as the dump needs" }
    )
}

fn helper_extensions_needed(items: &[ScriptItem]) -> Vec<&'static str> {
    let mut out = Vec::new();
    for item in items {
        if let ScriptItem::Sql(s) = item {
            if let Some((ext, true)) = pg_user_db::helper_extension_statement(s) {
                if !out.contains(&ext) {
                    out.push(ext);
                }
            }
        }
    }
    out
}

/// Distinct first keywords of statements, for the audit log.
pub fn statement_kinds(sql: &str) -> Vec<String> {
    let set: HashSet<String> = split_statements(sql)
        .iter()
        .map(|s| first_keyword(s))
        .collect();
    let mut v: Vec<String> = set.into_iter().collect();
    v.sort();
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A bare CR ends a `--` comment in
    /// PostgreSQL, so the statement after it is seen (and counted).
    #[test]
    fn a_bare_cr_ends_a_postgres_line_comment() {
        let pg = split_statements_for(Engine::Postgres, "select 1 --x\r; select 2;");
        assert_eq!(pg.len(), 2, "{pg:?}");
        let my = split_statements_for(Engine::Mysql, "select 1 -- x\r; select 2;");
        assert_eq!(my.len(), 1, "{my:?}");
        assert_eq!(strip_comments_in("-- x\rselect 2", Dialect::Postgres), "select 2");
    }

    /// One PostgreSQL-aware lexer decides the
    /// statements, which of them create a helper extension (enabled first,
    /// skipped on the tenant's connection) and which only mention one.
    #[test]
    fn helper_extensions_are_recognised_as_postgresql_reads_the_script() {
        let cases: &[(&str, &[&str])] = &[
            ("/* outer comment\n   /* inner comment */\n   CREATE EXTENSION postgis;\n*/\nSELECT 1;", &[]),
            ("create extension postgis;", &["postgis"]),
            ("CREATE /* explanation */ EXTENSION postgis;", &["postgis"]),
            ("CREATE /* x */ EXTENSION IF NOT EXISTS \"postgis\" WITH SCHEMA public CASCADE;", &["postgis"]),
            ("Create Extension If Not Exists PostGIS_Topology;", &["postgis_topology"]),
            ("CREATE EXTENSION \"PostGIS\";", &[]),
            ("SELECT 'CREATE EXTENSION postgis';", &[]),
            ("SELECT E'it\\'s; CREATE EXTENSION postgis';", &[]),
            // A standard string ends at its quote, backslash or not: what
            // follows really runs in PostgreSQL.
            ("SELECT 'a\\'; CREATE EXTENSION postgis_raster; --';", &["postgis_raster"]),
            ("DO $f$ BEGIN PERFORM 'x'; CREATE EXTENSION postgis; END $f$;", &[]),
            ("SELECT 1 AS \"x; CREATE EXTENSION postgis\";", &[]),
            ("-- CREATE EXTENSION postgis\nSELECT 1;", &[]),
            ("COPY t (a) FROM stdin;\nCREATE EXTENSION postgis;\n\\.\nSELECT 2;", &[]),
            ("CREATE EXTENSION pgcrypto; CREATE EXTENSION postgis; COMMENT ON EXTENSION postgis IS 'x';", &["postgis"]),
        ];
        for (sql, want) in cases {
            let items = parse_pg_script(sql);
            assert_eq!(helper_extensions_needed(&items), want.to_vec(), "{sql:?} -> {items:?}");
            // Every recognised one is also skipped on the tenant's connection
            // (the same function decides), and nothing else is.
            let skipped: Vec<String> = items
                .iter()
                .filter_map(|i| match i {
                    ScriptItem::Sql(s) if pg_user_db::helper_extension_statement(s).is_some() => Some(s.clone()),
                    _ => None,
                })
                .collect();
            for s in &skipped {
                assert!(pg_user_db::pg_leading_words(s, 2) == ["create", "extension"] || pg_user_db::pg_leading_words(s, 3) == ["comment", "on", "extension"], "{s:?}");
            }
        }
        // The nested comment is one statement with the SELECT, not two.
        assert_eq!(parse_pg_script("/* a /* b */ CREATE EXTENSION postgis; */ SELECT 1;").len(), 1);
    }

    /// The helper extensions of a script are known
    /// before it runs, in order, once each.
    #[test]
    fn helper_extensions_are_found_before_the_script_runs() {
        let items = parse_pg_script("BEGIN;\nCREATE TABLE example_import (id integer);\nCREATE EXTENSION IF NOT EXISTS postgis;\nINSERT INTO example_import VALUES (1);\nCREATE EXTENSION postgis_topology;\nCREATE EXTENSION IF NOT EXISTS postgis;\nCOMMIT;\n");
        assert_eq!(helper_extensions_needed(&items), vec!["postgis", "postgis_topology"]);
        assert!(helper_extensions_needed(&parse_pg_script("CREATE EXTENSION pgcrypto; SELECT 1;")).is_empty());
        let src = include_str!("db_client.rs");
        let f = &src[src.find("pub async fn import(").unwrap()..];
        assert!(!f[..f.find("\n}\n").unwrap()].contains("set_extension("), "the import never enables an extension itself");
        assert!(needs_extension_text("postgis").contains("Enable PostGIS for this database first"));
    }

    #[test]
    fn pg_dump_postgis_statements_are_recognised_after_their_comments() {
        let dump = "--\n-- Name: postgis; Type: EXTENSION; Schema: -; Owner: -\n--\n\n\
                    CREATE EXTENSION IF NOT EXISTS postgis WITH SCHEMA public;\n\n\
                    --\n-- Name: EXTENSION postgis; Type: COMMENT\n--\n\n\
                    COMMENT ON EXTENSION postgis IS 'PostGIS geometry and geography';\n\n\
                    CREATE TABLE public.places (id integer, geom public.geometry(Point,4326));\n";
        let found: Vec<_> = parse_pg_script(dump)
            .iter()
            .filter_map(|i| match i {
                ScriptItem::Sql(s) => Some(pg_user_db::helper_extension_statement(
                    strip_comments(s).trim(),
                )),
                _ => None,
            })
            .collect();
        assert_eq!(
            found,
            vec![Some(("postgis", true)), Some(("postgis", false)), None]
        );
    }

    #[test]
    fn long_pg_dumps_parse_in_linear_time() {
        use std::time::{Duration, Instant};
        // 40,000 dollar-quoted functions and no COPY block to reset the
        // buffer: the boundary check must not rescan the buffer on every line.
        let mut dump = String::from("\\restrict k\n");
        for n in 0..40_000 {
            dump.push_str(&format!("CREATE FUNCTION f{n}() RETURNS int\n    LANGUAGE sql\n    AS $$ SELECT {n}; $$;\n"));
        }
        dump.push_str("\\unrestrict k\n");
        let started = Instant::now();
        let items = parse_pg_script(&dump);
        assert_eq!(items.len(), 40_002);
        assert!(started.elapsed() < Duration::from_secs(20), "took {:?}", started.elapsed());
    }

    #[test]
    fn splits_statements() {
        let s = split_statements(
            "SELECT 1; SELECT ';' AS x; -- c;\nSELECT \"a;b\"; /* x; */ SELECT `q;`;",
        );
        assert_eq!(
            s,
            vec![
                "SELECT 1",
                "SELECT ';' AS x",
                "-- c;\nSELECT \"a;b\"",
                "/* x; */ SELECT `q;`"
            ]
        );
        let pg = split_statements("CREATE FUNCTION f() RETURNS int AS $$ BEGIN RETURN 1; END $$ LANGUAGE plpgsql; SELECT f()");
        assert_eq!(pg.len(), 2);
        assert!(pg[0].ends_with("plpgsql"));
        assert_eq!(
            split_statements("SELECT 'it''s; fine'; ;  ; -- only a comment"),
            vec!["SELECT 'it''s; fine'"]
        );
        assert_eq!(
            split_statements(r"SELECT 'a\'; b'"),
            vec![r"SELECT 'a\'; b'"]
        );
    }

    #[test]
    fn read_only_classification() {
        assert!(is_reading("  -- hi\n select * from t"));
        assert!(is_reading("(SELECT 1) UNION (SELECT 2)"));
        assert!(is_reading("/* x */ WITH a AS (SELECT 1) SELECT * FROM a"));
        assert!(!is_reading("DELETE FROM t"));
        assert!(!is_reading("SET ROLE postgres"));
        assert!(!is_reading("RESET ROLE"));
    }

    #[test]
    fn literals_cannot_escape() {
        assert_eq!(literal(Engine::Mysql, Some("a'b")), "_utf8mb4 X'612762'");
        assert_eq!(
            literal(Engine::Postgres, Some("x")),
            "convert_from(decode('78', 'hex'), 'UTF8')"
        );
        assert_eq!(literal(Engine::Mysql, None), "NULL");
        assert_eq!(quote_ident(Engine::Mysql, "we`ird"), "`we``ird`");
        assert_eq!(quote_ident(Engine::Postgres, "we\"ird"), "\"we\"\"ird\"");
    }

    #[test]
    fn mysql_scripts_honour_delimiter_and_versioned_comments() {
        let dump = "/*!40101 SET NAMES utf8mb4 */;\nCREATE TABLE t (id int);\nDELIMITER ;;\nCREATE TRIGGER tr BEFORE INSERT ON t FOR EACH ROW BEGIN SET NEW.id = 1; END ;;\nDELIMITER ;\nINSERT INTO t VALUES (1);\n";
        let items = parse_mysql_script(dump);
        assert_eq!(items.len(), 4, "{items:?}");
        assert_eq!(
            items[0],
            ScriptItem::Sql("/*!40101 SET NAMES utf8mb4 */".into())
        );
        assert!(
            matches!(&items[2], ScriptItem::Sql(s) if s.starts_with("CREATE TRIGGER") && s.ends_with("END"))
        );
    }

    #[test]
    fn pg_scripts_split_copy_and_meta() {
        let dump = "\\restrict abc\nSET x = 1;\n--\n-- Data for Name: t; Type: TABLE DATA\n--\n\nCOPY public.t (id, name) FROM stdin;\n1\tO'Brien; a\n2\t\\N\n\\.\nSELECT 1;\n\\! id\n\\unrestrict abc\n";
        let items = parse_pg_script(dump);
        assert_eq!(items[0], ScriptItem::Meta("\\restrict abc".into()));
        assert_eq!(items[1], ScriptItem::Sql("SET x = 1".into()));
        assert_eq!(
            items[2],
            ScriptItem::CopyIn {
                statement: "COPY public.t (id, name) FROM stdin".into(),
                data: "1\tO'Brien; a\n2\t\\N\n".into()
            }
        );
        assert_eq!(items[3], ScriptItem::Sql("SELECT 1".into()));
        assert_eq!(items[4], ScriptItem::Meta("\\! id".into()));
        assert!(
            harmless_meta("\\unrestrict abc")
                && !harmless_meta("\\! id")
                && !harmless_meta("\\connect postgres")
        );
    }

    #[test]
    fn strips_definers() {
        assert_eq!(
            strip_definer("/*!50013 DEFINER=`usr_demo_shop`@`localhost` SQL SECURITY DEFINER */ VIEW v AS SELECT 1"),
            "/*!50013  SQL SECURITY DEFINER */ VIEW v AS SELECT 1"
        );
        assert_eq!(
            strip_definer("CREATE DEFINER = 'a'@'%' TRIGGER t"),
            "CREATE  TRIGGER t"
        );
        assert_eq!(
            strip_definer("CREATE DEFINER=root@localhost PROCEDURE p()"),
            "CREATE  PROCEDURE p()"
        );
        assert_eq!(
            strip_definer("SELECT definer FROM x"),
            "SELECT definer FROM x"
        );
    }

    #[test]
    fn helper_names_fit_mysql_limit() {
        assert!(helper_name(Uuid::new_v4()).len() <= 32);
        // Must also pass the identifier checks of mysql_db / pg_user_db.
        let name = helper_name(Uuid::new_v4());
        assert!(name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
        assert!(name.starts_with("amc_"));
    }

    #[test]
    fn read_only_mode_rejects_hidden_writes() {
        // A write after a read is its own statement and is checked on its own.
        let stmts = split_statements("SELECT 1; DROP TABLE t");
        assert_eq!(stmts.len(), 2);
        assert!(is_reading(&stmts[0]) && !is_reading(&stmts[1]));
        // MySQL executable comments run their content: never "reading".
        assert!(!is_reading("/*!50000 DROP TABLE t */"));
        assert!(!is_reading("/*+ hint */ DELETE FROM t"));
        // Comments in front of a write do not hide it.
        assert!(!is_reading("-- SELECT\nUPDATE t SET a = 1"));
        assert!(!is_reading("# SELECT\nINSERT INTO t VALUES (1)"));
        assert!(!is_reading("/* SELECT */ TRUNCATE t"));
        assert!(!is_reading("CALL p()"));
        assert!(!is_reading("DO pg_sleep(1)"));
        assert!(!is_reading(""));
    }

    #[test]
    fn row_change_classification() {
        assert!(is_row_change("insert into t values (1)"));
        assert!(is_row_change("  UPDATE t SET a = 1"));
        assert!(is_row_change("DELETE FROM t"));
        assert!(!is_row_change("DROP TABLE t"));
        assert!(!is_row_change("ALTER TABLE t ADD c int"));
        assert!(!is_row_change("SELECT 1"));
    }

    #[test]
    fn statement_kinds_are_distinct_and_sorted() {
        assert_eq!(
            statement_kinds("update t set a=1; select 1; UPDATE u SET b=2; -- x\n DELETE FROM t"),
            vec!["DELETE", "SELECT", "UPDATE"]
        );
    }

    #[test]
    fn literals_survive_hostile_values() {
        for v in [
            "'; DROP TABLE t; --",
            "\\'",
            "a\0b",
            "\u{2019}",
            "`x`",
            "$$ x $$",
        ] {
            let my = literal(Engine::Mysql, Some(v));
            let pg = literal(Engine::Postgres, Some(v));
            // Only hex digits travel inside the quotes.
            let inner_my = my.trim_start_matches("_utf8mb4 X'").trim_end_matches('\'');
            assert!(inner_my.chars().all(|c| c.is_ascii_hexdigit()), "{my}");
            let inner_pg = pg
                .trim_start_matches("convert_from(decode('")
                .trim_end_matches("', 'hex'), 'UTF8')");
            assert!(inner_pg.chars().all(|c| c.is_ascii_hexdigit()), "{pg}");
            assert_eq!(hex::decode(inner_my).unwrap(), v.as_bytes());
        }
    }

    #[test]
    fn mysql_delimiter_cannot_swallow_statements() {
        // A DELIMITER line in the middle of a statement is part of it, not a
        // directive (only honoured between statements).
        let items = parse_mysql_script("SELECT 'a\nDELIMITER //\n';\nSELECT 2;\n");
        assert_eq!(items.len(), 2, "{items:?}");
        // Without a closing directive, the custom delimiter keeps applying.
        let items = parse_mysql_script("DELIMITER $$\nSELECT 1 $$\nSELECT 2 $$\n");
        assert_eq!(
            items,
            vec![
                ScriptItem::Sql("SELECT 1".into()),
                ScriptItem::Sql("SELECT 2".into())
            ]
        );
    }

    #[test]
    fn splitting_follows_the_engine() {
        // MySQL: `$` is an identifier character, `#` a comment.
        assert_eq!(
            split_statements_for(
                Engine::Mysql,
                "SELECT a$b$ FROM t; DELETE FROM t; SELECT 1 $b$"
            ),
            vec!["SELECT a$b$ FROM t", "DELETE FROM t", "SELECT 1 $b$"]
        );
        assert_eq!(
            split_statements_for(Engine::Mysql, "SELECT $$; DELETE FROM t; $$"),
            vec!["SELECT $$", "DELETE FROM t", "$$"]
        );
        assert_eq!(
            split_statements_for(Engine::Mysql, "SELECT 1 # ;\n; SELECT 2").len(),
            2
        );
        // PostgreSQL: `#` is an operator, dollar quotes hide `;`.
        assert_eq!(
            split_statements_for(Engine::Postgres, "SELECT 5 # 3; DELETE FROM t"),
            vec!["SELECT 5 # 3", "DELETE FROM t"]
        );
        assert_eq!(
            split_statements_for(
                Engine::Postgres,
                "DO $body$ BEGIN PERFORM 1; END $body$; SELECT 2"
            )
            .len(),
            2
        );
        // `$1` placeholders and `a$b` names are not dollar quotes.
        assert_eq!(
            split_statements_for(
                Engine::Postgres,
                "PREPARE p AS SELECT $1; SELECT x$y$ FROM t; SELECT 3"
            )
            .len(),
            3
        );
        // An unterminated dollar quote swallows the rest (as PostgreSQL would).
        assert_eq!(
            split_statements_for(Engine::Postgres, "SELECT $q$ a; b").len(),
            1
        );
    }

    #[test]
    fn mysql_custom_delimiters_are_not_dollar_quotes() {
        let items = parse_mysql_script(
            "DELIMITER $$\nCREATE PROCEDURE p() BEGIN SELECT 1; SELECT 2; END $$\nDELIMITER ;\nCALL p();\n",
        );
        assert_eq!(
            items,
            vec![
                ScriptItem::Sql("CREATE PROCEDURE p() BEGIN SELECT 1; SELECT 2; END".into()),
                ScriptItem::Sql("CALL p()".into()),
            ]
        );
        let items = parse_mysql_script(
            "DELIMITER //\nCREATE TRIGGER t BEFORE INSERT ON x FOR EACH ROW SET @a = '//'; //\n",
        );
        assert_eq!(items.len(), 1, "{items:?}");
    }

    #[test]
    fn pg_meta_commands_inside_statements_are_data() {
        // `\!` inside a string or a dollar quote is not a client command.
        let items = parse_pg_script("SELECT '\n\\! id\n';\nCREATE FUNCTION f() RETURNS text AS $$\n\\! id\n$$ LANGUAGE sql;\n");
        assert!(
            items.iter().all(|i| matches!(i, ScriptItem::Sql(_))),
            "{items:?}"
        );
        assert_eq!(items.len(), 2);
    }

    #[test]
    fn gzip_uploads_are_capped_after_decompression() {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        enc.write_all(&vec![b'x'; 64 * 1024]).unwrap();
        let gz = enc.finish().unwrap();
        assert!(gz.len() < 1024, "test input should compress well");

        assert_eq!(gunzip_capped(&gz, 64 * 1024).unwrap().len(), 64 * 1024);
        assert!(matches!(
            gunzip_capped(&gz, 1024),
            Err(AppError::Validation(_))
        ));
        assert!(matches!(
            gunzip_capped(b"\x1f\x8bnot gzip", 1024),
            Err(AppError::Validation(_))
        ));
    }

    fn user(role: &str) -> AuthUser {
        AuthUser {
            id: Uuid::new_v4(),
            email: "u@example.com".into(),
            role: role.into(),
            is_api_key: false,
            api_key_id: None,
            api_permissions: None,
        }
    }

    #[test]
    fn only_the_admin_sees_every_account() {
        assert!(sees_all(&user("admin")));
        assert!(!sees_all(&user("user")));
        assert!(!sees_all(&user("")));
    }
}

/// End-to-end checks against real MySQL / PostgreSQL servers. Ignored by
/// default; they create and drop databases, so point them at scratch
/// instances only, e.g.
///
/// ```text
/// mysqld --no-defaults --initialize-insecure --datadir=$D/my
/// mysqld --no-defaults --datadir=$D/my --port=33306 --bind-address=127.0.0.1 --socket=$D/my.sock &
/// initdb -D $D/pg -U postgres --auth=scram-sha-256 --pwfile=<(echo pw)
/// pg_ctl -D $D/pg -o "-p 55433 -k $D -c listen_addresses=127.0.0.1" start
/// # The admin role as production creates it (not a superuser):
/// PGPASSWORD=pw psql -h 127.0.0.1 -p 55433 -U postgres -c \
///   "CREATE ROLE amira_pgadmin LOGIN CREATEDB CREATEROLE PASSWORD 'pw'"
/// DBC_MYSQL_PORT=33306 DBC_PG_PORT=55433 DBC_PG_ADMIN_PASSWORD=pw PGPASSWORD=pw \
///   DBC_PG_SUPERUSER=postgres DBC_PG_SUPERUSER_HOST=127.0.0.1 \
///   cargo test -p amira-solo --lib db_client::live -- --ignored --test-threads=1
/// ```
#[cfg(test)]
mod live {
    use super::*;
    use crate::config::Config;

    fn state() -> Option<AppState> {
        let my_port = std::env::var("DBC_MYSQL_PORT").ok()?;
        let pg_port = std::env::var("DBC_PG_PORT").ok()?;
        let pg_pw = std::env::var("DBC_PG_ADMIN_PASSWORD").ok()?;
        let config: Config = toml::from_str(&format!(
            r#"
            [server]
            [database]
            url = "postgres://unused@127.0.0.1:1/unused"
            [jwt]
            secret = "live-test-secret-live-test-secret-0123456789"
            [mysql]
            host = "127.0.0.1"
            port = {my_port}
            root_user = "root"
            root_password = ""
            [postgres_user]
            host = "127.0.0.1"
            port = {pg_port}
            admin_user = "amira_pgadmin"
            admin_password = "{pg_pw}"
            "#
        ))
        .expect("test config");
        Some(AppState {
            db: sqlx::PgPool::connect_lazy(&config.database.url).expect("lazy pool"),
            config,
            http_client: reqwest::Client::new(),
            scan_semaphore: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
            goaccess_semaphore: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
            docker_build_semaphore: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
            rate_limiter: crate::middleware::rate_limit::RateLimiter::new(),
            cached_hostname: std::sync::Arc::new(tokio::sync::RwLock::new(
                crate::services::settings::CachedHostname::new(),
            )),
            mcp_sessions: std::sync::Arc::new(crate::mcp::session::McpSessionStore::new()),
            cached_license_limits: std::sync::Arc::new(tokio::sync::RwLock::new(
                crate::services::license::free_limits(),
            )),
            webmail: None,
        })
    }

    fn managed(account: Uuid, name: &str, user: &str, db_type: &str) -> ManagedDatabase {
        ManagedDatabase {
            id: Uuid::new_v4(),
            account_id: account,
            name: name.into(),
            db_type: db_type.into(),
            db_user: user.into(),
            db_password_hash: String::new(),
            size_mb: None,
            remote_access: None,
            created_at: None,
            updated_at: None,
            postgis: false,
        }
    }

    fn q(sql: &str, read_only: bool) -> QueryRequest {
        QueryRequest {
            sql: sql.into(),
            read_only,
        }
    }

    fn cells(rs: &ResultSet) -> Vec<Vec<Option<String>>> {
        rs.rows
            .iter()
            .map(|r| r.iter().map(|v| v.as_str().map(str::to_owned)).collect())
            .collect()
    }

    async fn export_text(state: &AppState, d: &ManagedDatabase) -> String {
        let out = export_command(state, d)
            .await
            .unwrap()
            .output()
            .await
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    #[tokio::test]
    #[ignore = "needs scratch MySQL; see module docs"]
    async fn mysql_end_to_end() {
        let Some(state) = state() else { return };
        let cfg = state.config.mysql.clone().unwrap();
        let (me, other) = (Uuid::new_v4(), Uuid::new_v4());
        let _ = mysql_db::drop_database(&cfg, "dbc_live", "dbc_live_u").await;
        let _ = mysql_db::drop_database(&cfg, "dbc_other", "dbc_other_u").await;
        mysql_db::create_database(&cfg, "dbc_live", "dbc_live_u", "pw-Live-12345", 10)
            .await
            .unwrap();
        mysql_db::create_database(&cfg, "dbc_other", "dbc_other_u", "pw-Other-12345", 10)
            .await
            .unwrap();
        let d = managed(me, "dbc_live", "dbc_live_u", "mysql");
        let o = managed(other, "dbc_other", "dbc_other_u", "mysql");

        // Write mode: DDL + rows (a `$` in a name must not break splitting).
        let r = query(&state, &d, &q(
            "CREATE TABLE t (id INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(50), price$usd DECIMAL(8,2)); \
             INSERT INTO t (name, price$usd) VALUES ('a', 1.5), ('O''Brien; x', NULL), ('c', 3)", false)).await.unwrap();
        assert!(
            r.iter().all(|x| x.error.is_none()),
            "{:?}",
            r.iter().map(|x| &x.error).collect::<Vec<_>>()
        );
        assert_eq!(r[1].affected, Some(3));

        // Read-only mode: refuses writes before running anything.
        assert!(matches!(
            query(&state, &d, &q("SELECT 1; UPDATE t SET name = 'x'", true)).await,
            Err(AppError::Validation(_))
        ));
        let r = query(
            &state,
            &d,
            &q("SELECT name, price$usd FROM t ORDER BY id", true),
        )
        .await
        .unwrap();
        assert_eq!(cells(&r[0])[1], vec![Some("O'Brien; x".into()), None]);

        // Isolation: the helper sees only this account's databases.
        let r = query(&state, &d, &q("SHOW DATABASES", true)).await.unwrap();
        let names: Vec<_> = cells(&r[0])
            .into_iter()
            .map(|r| r[0].clone().unwrap())
            .collect();
        assert!(
            names.contains(&"dbc_live".to_owned()) && !names.contains(&"dbc_other".to_owned()),
            "{names:?}"
        );
        let r = query(&state, &d, &q("SELECT * FROM dbc_other.t", true))
            .await
            .unwrap();
        assert!(
            r[0].error.as_deref().unwrap_or_default().contains("denied"),
            "{:?}",
            r[0].error
        );
        let r = query(&state, &d, &q("SELECT * FROM mysql.user", true))
            .await
            .unwrap();
        assert!(r[0].error.is_some());
        // Another account's database gets another helper.
        let r = query(&state, &o, &q("SELECT DATABASE(), CURRENT_USER()", true))
            .await
            .unwrap();
        let row = &cells(&r[0])[0];
        assert_eq!(row[0].as_deref(), Some("dbc_other"));
        assert!(
            row[1].as_deref().unwrap().starts_with(&helper_name(other)),
            "{row:?}"
        );
        // MySQL executable comments are not "reading".
        assert!(query(&state, &d, &q("/*!50000 DROP TABLE t */", true))
            .await
            .is_err());

        // Browse: tables, structure, rows with filter + sort.
        let tl = tables(&state, &d).await.unwrap();
        assert_eq!(tl.len(), 1);
        let t = table_ref(&state, &d, None, "t").await.unwrap();
        assert!(matches!(
            table_ref(&state, &d, None, "nope").await,
            Err(AppError::NotFound)
        ));
        let st = structure(&state, &d, &t).await.unwrap();
        assert_eq!(st.primary_key, vec!["id"]);
        let page = rows(
            &state,
            &d,
            &t,
            &RowsQuery {
                schema: None,
                page: 0,
                page_size: 10,
                sort: Some("name".into()),
                desc: true,
                filter_column: Some("name".into()),
                filter_op: Some("contains".into()),
                filter_value: Some("%".into()),
            },
        )
        .await
        .unwrap();
        assert_eq!(page.total, 0, "a literal % must not match everything");
        let page = rows(
            &state,
            &d,
            &t,
            &RowsQuery {
                schema: None,
                page: 0,
                page_size: 10,
                sort: Some("name".into()),
                desc: true,
                filter_column: None,
                filter_op: None,
                filter_value: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(page.total, 3);
        // utf8mb4_unicode_ci: case-insensitive, so "O'Brien" sorts after "c".
        assert_eq!(page.rows[0][1].as_str(), Some("O'Brien; x"));
        assert!(rows(
            &state,
            &d,
            &t,
            &RowsQuery {
                schema: None,
                page: 0,
                page_size: 10,
                sort: Some("name`; DROP TABLE t; --".into()),
                desc: false,
                filter_column: None,
                filter_op: None,
                filter_value: None,
            }
        )
        .await
        .is_err());

        // Edit one row by primary key; values are hex literals.
        let mut ch = RowChange {
            schema: None,
            key: serde_json::Map::new(),
            values: serde_json::Map::new(),
        };
        ch.key.insert("id".into(), Value::String("1".into()));
        ch.values
            .insert("name".into(), Value::String("x'); DROP TABLE t; --".into()));
        assert_eq!(change_row(&state, &d, &t, "update", &ch).await.unwrap(), 1);
        let r = query(&state, &d, &q("SELECT name FROM t WHERE id = 1", true))
            .await
            .unwrap();
        assert_eq!(cells(&r[0])[0][0].as_deref(), Some("x'); DROP TABLE t; --"));
        ch.key.insert("id".into(), Value::String("99".into()));
        assert!(
            change_row(&state, &d, &t, "update", &ch).await.is_err(),
            "0 rows must be refused"
        );

        // Import: DELIMITER $$ routine + trigger + DEFINER clause; gzip too.
        // Binlog is on by default: without trusted creators MySQL refuses
        // the trigger from the (non-SUPER) helper. The installer and upgrade
        // set this (lib/db_client.sh::write_mysql_hosting_cnf).
        let root = tokio::process::Command::new("mysql")
            .env("MYSQL_PWD", &cfg.root_password)
            .args([
                "-uroot",
                "-h",
                &cfg.host,
                "-P",
                &cfg.port.to_string(),
                "-e",
                "SET GLOBAL log_bin_trust_function_creators = 1",
            ])
            .status()
            .await
            .unwrap();
        assert!(root.success());
        let script = "CREATE TABLE log (id INT AUTO_INCREMENT PRIMARY KEY, msg TEXT);\n\
            DELIMITER $$\n\
            CREATE DEFINER=`root`@`localhost` PROCEDURE p() BEGIN INSERT INTO log (msg) VALUES ('a;b'); SELECT 1; END $$\n\
            CREATE TRIGGER tr AFTER INSERT ON t FOR EACH ROW BEGIN INSERT INTO log (msg) VALUES (NEW.name); END$$\n\
            DELIMITER ;\n\
            CALL p();\n\
            INSERT INTO t (name) VALUES ('via import');\n";
        let out = import(&state, &d, script.as_bytes().to_vec())
            .await
            .unwrap();
        assert!(out.ok, "{}", out.output);
        let r = query(&state, &d, &q("SELECT msg FROM log ORDER BY id", true))
            .await
            .unwrap();
        assert_eq!(cells(&r[0]).len(), 2, "{:?}", cells(&r[0]));
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, b"INSERT INTO t (name) VALUES ('gz');").unwrap();
        let out = import(&state, &d, gz.finish().unwrap()).await.unwrap();
        assert!(out.ok, "{}", out.output);
        // A failing statement stops the import and names it.
        let out = import(&state, &d, b"INSERT INTO t (name) VALUES ('ok');\nINSERT INTO nope VALUES (1);\nINSERT INTO t (name) VALUES ('never');".to_vec()).await.unwrap();
        assert!(
            !out.ok && out.output.contains("Statement 2 of 3"),
            "{}",
            out.output
        );

        // Export as the helper; the dump re-imports.
        let dump = export_text(&state, &d).await;
        assert!(
            dump.contains("CREATE TABLE `t`") && dump.contains("via import"),
            "{}",
            &dump[..dump.len().min(400)]
        );
        query(
            &state,
            &d,
            &q(
                "DROP TRIGGER tr; DROP PROCEDURE p; DROP TABLE t; DROP TABLE log",
                false,
            ),
        )
        .await
        .unwrap();
        let out = import(&state, &d, dump.into_bytes()).await.unwrap();
        assert!(out.ok, "{}", out.output);
        assert_eq!(tables(&state, &d).await.unwrap().len(), 2);

        // Deleted database: grant revoked, pools closed.
        forget_database(&state, &d).await;
        forget_database(&state, &o).await;
        mysql_db::drop_database(&cfg, "dbc_live", "dbc_live_u")
            .await
            .unwrap();
        mysql_db::drop_database(&cfg, "dbc_other", "dbc_other_u")
            .await
            .unwrap();
    }

    /// An import of BEGIN; … CREATE EXTENSION …; COMMIT; keeps its own
    /// transaction (the helper ends the database's older writing
    /// transactions): the helper runs before the first statement, and the
    /// script's own transaction commits.
    #[tokio::test]
    #[ignore = "needs scratch PostgreSQL; see module docs"]
    async fn postgres_transactional_import_with_an_extension() {
        let Some(state) = state() else { return };
        let cfg = state.config.postgres_user.clone().unwrap();
        let me = Uuid::new_v4();
        let _ = pg_user_db::drop_database(&cfg, "dbc_pgx", "dbc_pgx_u").await;
        pg_user_db::create_database(&cfg, "dbc_pgx", "dbc_pgx_u", "pw-Pgx-12345", 10).await.unwrap();
        let d = managed(me, "dbc_pgx", "dbc_pgx_u", "postgresql");
        let script = b"BEGIN;\nCREATE TABLE example_import (id integer);\nCREATE EXTENSION IF NOT EXISTS postgis WITH SCHEMA public;\nCOMMENT ON EXTENSION postgis IS 'PostGIS geometry';\nINSERT INTO example_import VALUES (1);\nCOMMIT;\n".to_vec();
        let _g = crate::sudo::RECORD_LOCK.lock().await;
        // Not enabled yet — refused, and the helper is never asked.
        let (out, calls) = crate::sudo::record_sudo(import(&state, &d, script.clone())).await;
        let out = out.unwrap();
        assert!(!out.ok && out.output.contains("this dump needs postgis"), "{}", out.output);
        assert!(!calls.iter().any(|c| c.iter().any(|a| a.ends_with("pg-extension.sh"))), "{calls:?}");
        // Enabled for the database (here directly as the cluster's
        // superuser, where the test is given it): the dump imports, its
        // extension lines skipped.
        if let Ok(host) = std::env::var("DBC_PG_SUPERUSER_HOST") {
            let st = std::process::Command::new("psql")
                .args(["-X", "-q", "-h", &host, "-p", &cfg.port.to_string(), "-d", "dbc_pgx", "-c", "CREATE EXTENSION postgis"])
                .args(["-U", &std::env::var("DBC_PG_SUPERUSER").unwrap_or_else(|_| "postgres".to_owned())])
                .status()
                .unwrap();
            assert!(st.success());
            let (out, calls) = crate::sudo::record_sudo(import(&state, &d, script)).await;
            let out = out.unwrap();
            assert!(out.ok, "{}", out.output);
            assert!(!calls.iter().any(|c| c.iter().any(|a| a.ends_with("pg-extension.sh"))), "{calls:?}");
            let r = query(&state, &d, &q("SELECT count(*) FROM example_import", true)).await.unwrap();
            assert_eq!(cells(&r[0])[0][0].as_deref(), Some("1"), "the script's own transaction committed");
        }
        let _ = pg_user_db::drop_database(&cfg, "dbc_pgx", "dbc_pgx_u").await;
    }

    #[tokio::test]
    #[ignore = "needs scratch PostgreSQL; see module docs"]
    async fn postgres_end_to_end() {
        let Some(state) = state() else { return };
        let cfg = state.config.postgres_user.clone().unwrap();
        let (me, other) = (Uuid::new_v4(), Uuid::new_v4());
        let _ = pg_user_db::drop_database(&cfg, "dbc_pg", "dbc_pg_u").await;
        let _ = pg_user_db::drop_database(&cfg, "dbc_pg_other", "dbc_pg_other_u").await;
        pg_user_db::create_database(&cfg, "dbc_pg", "dbc_pg_u", "pw-Live-12345", 10)
            .await
            .unwrap();
        pg_user_db::create_database(&cfg, "dbc_pg_other", "dbc_pg_other_u", "pw-Other-12345", 10)
            .await
            .unwrap();
        let d = managed(me, "dbc_pg", "dbc_pg_u", "postgresql");
        let o = managed(other, "dbc_pg_other", "dbc_pg_other_u", "postgresql");

        let r = query(
            &state,
            &d,
            &q(
                "CREATE TABLE t (id serial PRIMARY KEY, name text, n int); \
             CREATE FUNCTION f() RETURNS int AS $$ BEGIN RETURN 1; END $$ LANGUAGE plpgsql; \
             INSERT INTO t (name, n) VALUES ('a', 5 # 3), ('b', NULL)",
                false,
            ),
        )
        .await
        .unwrap();
        assert!(
            r.iter().all(|x| x.error.is_none()),
            "{:?}",
            r.iter().map(|x| &x.error).collect::<Vec<_>>()
        );
        // Objects belong to the database owner, not the helper.
        let r = query(
            &state,
            &d,
            &q(
                "SELECT tableowner FROM pg_tables WHERE tablename = 't'",
                true,
            ),
        )
        .await
        .unwrap();
        assert_eq!(cells(&r[0])[0][0].as_deref(), Some("dbc_pg_u"));
        // Read-only: keyword check, and the read-only transaction behind it.
        assert!(query(&state, &d, &q("DELETE FROM t", true)).await.is_err());
        let r = query(
            &state,
            &d,
            &q(
                "WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x",
                true,
            ),
        )
        .await
        .unwrap();
        assert!(
            r[0].error
                .as_deref()
                .unwrap_or_default()
                .contains("read-only"),
            "{:?}",
            r[0].error
        );
        let r = query(&state, &d, &q("SELECT count(*) FROM t", true))
            .await
            .unwrap();
        assert_eq!(cells(&r[0])[0][0].as_deref(), Some("2"));
        // No superuser powers, no other account's database.
        let r = query(&state, &d, &q("SELECT pg_read_file('/etc/passwd')", true))
            .await
            .unwrap();
        assert!(r[0].error.is_some());
        let r = query(&state, &d, &q("SET ROLE amira_pgadmin", false))
            .await
            .unwrap();
        assert!(r[0].error.is_some(), "helper must not become the admin");
        let r = query(&state, &o, &q("SELECT current_user, session_user", true))
            .await
            .unwrap();
        assert_eq!(cells(&r[0])[0][0].as_deref(), Some("dbc_pg_other_u"));
        assert_eq!(
            cells(&r[0])[0][1].as_deref(),
            Some(helper_name(other).as_str())
        );
        let r = query(&state, &o, &q("SET ROLE dbc_pg_u", false))
            .await
            .unwrap();
        assert!(
            r[0].error.is_some(),
            "another account's helper must not reach this owner role"
        );

        // Browse + edit with a cast per column type.
        let t = table_ref(&state, &d, Some("public"), "t").await.unwrap();
        let st = structure(&state, &d, &t).await.unwrap();
        assert_eq!(st.primary_key, vec!["id"]);
        let mut ch = RowChange {
            schema: Some("public".into()),
            key: serde_json::Map::new(),
            values: serde_json::Map::new(),
        };
        ch.values.insert("name".into(), Value::String("ins".into()));
        ch.values.insert("n".into(), Value::String("7".into()));
        assert_eq!(change_row(&state, &d, &t, "insert", &ch).await.unwrap(), 1);
        let page = rows(
            &state,
            &d,
            &t,
            &RowsQuery {
                schema: Some("public".into()),
                page: 0,
                page_size: 10,
                sort: None,
                desc: false,
                filter_column: Some("n".into()),
                filter_op: Some("gt".into()),
                filter_value: Some("6".into()),
            },
        )
        .await
        .unwrap();
        assert_eq!(page.total, 1);

        // Import: COPY FROM stdin; a client command refuses the whole file.
        let script = "CREATE TABLE c (id int, v text);\nCOPY public.c (id, v) FROM stdin;\n1\tx; y\n2\t\\N\n\\.\nSELECT f();\n";
        let out = import(&state, &d, script.as_bytes().to_vec())
            .await
            .unwrap();
        assert!(out.ok, "{}", out.output);
        let out = import(
            &state,
            &d,
            b"CREATE TABLE z (i int);\n\\! touch /tmp/dbc-pwned\n".to_vec(),
        )
        .await
        .unwrap();
        assert!(
            !out.ok && out.output.contains("Nothing was imported"),
            "{}",
            out.output
        );
        assert!(!Path::new("/tmp/dbc-pwned").exists());
        assert!(tables(&state, &d)
            .await
            .unwrap()
            .iter()
            .all(|t| t.name != "z"));

        // Export (pg_dump as the helper, --role owner) and re-import.
        let dump = export_text(&state, &d).await;
        assert!(
            dump.contains("CREATE TABLE public.c") && dump.contains("COPY public.c"),
            "{}",
            &dump[..dump.len().min(400)]
        );
        query(
            &state,
            &d,
            &q("DROP TABLE t; DROP TABLE c; DROP FUNCTION f()", false),
        )
        .await
        .unwrap();
        let out = import(&state, &d, dump.into_bytes()).await.unwrap();
        assert!(out.ok, "{}", out.output);
        assert_eq!(tables(&state, &d).await.unwrap().len(), 2);

        forget_database(&state, &d).await;
        forget_database(&state, &o).await;
        pg_user_db::drop_database(&cfg, "dbc_pg", "dbc_pg_u")
            .await
            .unwrap();
        pg_user_db::drop_database(&cfg, "dbc_pg_other", "dbc_pg_other_u")
            .await
            .unwrap();
    }
}
