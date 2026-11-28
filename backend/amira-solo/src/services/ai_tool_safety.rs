//! Argument-aware safety for the AI assistant's tool calls.
//!
//! The assistant decides per call whether it may run a tool at once (read)
//! or must ask the administrator first (write / danger). Deciding by tool
//! NAME alone asked for approval of every `db_query`, even a plain SELECT,
//! and of `htaccess` with `action: "read"`. These rules look at the actual
//! arguments — always on the server, from the arguments that will be
//! executed, never from anything the model claims — and only ever LOWER a
//! call to read when the call provably only reads:
//!
//! - [`is_read_only_sql`]: one reading statement and nothing that can
//!   write, lock, sleep or reach outside the database. It is deliberately
//!   conservative (a keyword inside a string literal, a `;` inside a string
//!   or a comment makes it "write": the administrator is simply asked).
//!   Read-classified queries are additionally EXECUTED in a read-only
//!   transaction (`mcp::tools::db_client::db_query_read_only`), so a
//!   misclassification still cannot change data.
//! - [`read_actions`]: multi-action tools whose listed actions only read
//!   (each verified against the tool's implementation in `mcp/tools`).

use serde_json::Value;

/// Statements a read-only query may start with.
const READING_FIRST: &[&str] = &["SELECT", "SHOW", "DESCRIBE", "DESC", "EXPLAIN", "WITH", "VALUES", "TABLE"];

/// Words that never appear in a query that only reads (anywhere: also in
/// comments and string literals — the check does not try to parse SQL).
const WRITE_WORDS: &[&str] = &[
    // Data and structure changes (also inside a CTE or EXPLAIN ANALYZE).
    "insert", "update", "delete", "merge", "upsert", "truncate", "drop", "alter", "create", "rename",
    "grant", "revoke", "call", "execute", "exec", "prepare", "deallocate", "handler", "load", "import",
    "copy", "vacuum", "reindex", "cluster", "refresh", "install", "uninstall", "flush", "kill",
    "shutdown", "purge", "optimize", "repair",
    // SELECT … INTO (a new table in PostgreSQL, a file or variables in MySQL).
    "into", "outfile", "dumpfile",
    // Row locks: FOR UPDATE / FOR SHARE / LOCK IN SHARE MODE.
    "lock", "unlock", "share", "nowait",
    // Transaction and session control (could end the read-only transaction).
    "begin", "start", "commit", "rollback", "savepoint", "release", "set", "reset", "discard",
    "listen", "notify", "unlisten",
    // MySQL SELECT … PROCEDURE ANALYSE.
    "procedure",
];

/// Functions with side effects (sleeping, locks, files, other connections,
/// sequences, settings, server signals).
const SIDE_EFFECT_FUNCTIONS: &[&str] = &[
    "sleep", "benchmark", "load_file", "get_lock", "release_lock", "release_all_locks",
    "master_pos_wait", "source_pos_wait", "wait_for_executed_gtid_set", "wait_until_sql_thread_after_gtids",
    "pg_terminate_backend", "pg_cancel_backend", "pg_reload_conf", "pg_rotate_logfile",
    "pg_read_file", "pg_read_binary_file", "pg_ls_dir", "pg_stat_file", "pg_logical_emit_message",
    "pg_notify", "pg_switch_wal", "pg_create_restore_point", "pg_promote", "set_config",
    "nextval", "setval", "query_to_xml", "query_to_xml_and_xmlschema", "query_to_xmlschema",
    "cursor_to_xml", "cursor_to_xmlschema",
];

/// Name prefixes of side-effect function families.
const SIDE_EFFECT_PREFIXES: &[&str] = &["pg_sleep", "pg_advisory", "pg_try_advisory", "pg_file_", "lo_", "dblink", "sys_"];

/// Longest SQL text auto-run without approval.
const MAX_READ_SQL: usize = 20_000;

/// Words of `sql`, lower-cased: maximal runs of ASCII letters and `_`.
/// Everything else (digits, `$`, quotes, operators, non-ASCII) separates
/// words, so a keyword glued to a digit or a quote is still seen.
fn words(sql: &str) -> impl Iterator<Item = String> + '_ {
    sql.split(|c: char| !(c.is_ascii_alphabetic() || c == '_'))
        .filter(|w| !w.is_empty())
        .map(str::to_ascii_lowercase)
}

/// Whether `sql` is a single statement that only reads.
#[must_use]
pub fn is_read_only_sql(sql: &str) -> bool {
    if sql.len() > MAX_READ_SQL {
        return false;
    }
    // One statement: trailing `;` are fine, any other `;` (even inside a
    // string or a comment) is not — the splitter of either engine can then
    // never disagree with the server about where a statement ends.
    let body = sql.trim().trim_end_matches(|c: char| c == ';' || c.is_whitespace());
    if body.is_empty() || body.contains(';') {
        return false;
    }
    let lower = body.to_ascii_lowercase();
    // MySQL executable comments / optimizer hints run their content;
    // PostgreSQL U&"…" identifiers can spell any function name in escapes.
    if lower.contains("/*!") || lower.contains("/*+") || lower.contains("u&\"") || lower.contains("u&'") {
        return false;
    }
    let first = crate::services::db_client::first_keyword(body);
    if !READING_FIRST.contains(&first.as_str()) {
        return false;
    }
    // SHOW CREATE TABLE / SHOW CREATE PROCEDURE / SHOW PROCEDURE STATUS read.
    let show_ok = |w: &str| first == "SHOW" && matches!(w, "create" | "procedure");
    !words(body).any(|w| {
        (WRITE_WORDS.contains(&w.as_str()) && !show_ok(&w))
            || SIDE_EFFECT_FUNCTIONS.contains(&w.as_str())
            || SIDE_EFFECT_PREFIXES.iter().any(|p| w.starts_with(p))
    })
}

/// For a multi-action tool: the actions that only read, and whether a call
/// WITHOUT `action` runs the (reading) default. Each entry was checked
/// against the tool's implementation; anything not listed stays as the
/// tool's name-based level.
#[must_use]
pub fn read_actions(tool: &str) -> Option<(&'static [&'static str], bool)> {
    Some(match tool {
        "nginx_config" => (&["read"], false),
        "wp_content" => (&["get", "list"], false),
        "wp_theme" => (&["list", "status"], false),
        "wp_plugin" => (&["list"], false),
        "wp_menu" => (&["list", "list_locations"], false),
        "wp_option" => (&["get", "list"], false),
        "wp_media" => (&["list"], false),
        "wp_user" => (&["list", "get"], false),
        "wp_config" => (&["get", "list"], false),
        "wp_maintenance" => (&["verify_checksums", "cron_list"], false),
        "php_hardening" => (&["view"], true),
        "bot_auto_protect" => (&["view"], true),
        "wp_virtual_patches" => (&["view"], true),
        "wp_file_changes" => (&["view"], true),
        "manage_backup_destination" => (&["list"], false),
        "email_manage_spam" => (&["get_config", "list_whitelist"], false),
        "server_reboot" => (&["status"], true),
        "web_server_switch" => (&["status"], true),
        "site_local_proxy" => (&["status"], true),
        "updates_settings" => (&["view"], true),
        "cpanel_import" => (&["list", "status", "report"], false),
        "cpanel_export" => (&["options", "list", "status"], false),
        // email_dns is NOT here: Solo's version applies fixes with
        // `apply: true` instead of an action.
        _ => return None,
    })
}

/// Whether this exact call of `tool` with `args` only reads, judged from
/// the arguments (`false` = keep the tool's name-based level).
#[must_use]
pub fn call_only_reads(tool: &str, args: &Value) -> bool {
    if tool == "db_query" {
        // A confirm_token means the model is applying a previewed change.
        return args.get("confirm_token").is_none()
            && args.get("sql").and_then(Value::as_str).is_some_and(is_read_only_sql);
    }
    let Some((reading, default_reads)) = read_actions(tool) else {
        return false;
    };
    match args.get("action") {
        None | Some(Value::Null) => default_reads,
        // Exact match only: an action the tool would normalise (case,
        // spaces) is not trusted here.
        Some(Value::String(a)) => reading.contains(&a.as_str()),
        Some(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn plain_reads_are_read_only() {
        for sql in [
            "SELECT * FROM wp_posts WHERE post_status = 'publish' LIMIT 20",
            "select count(*) from wp_comments where comment_approved = 'spam';",
            "  -- spam check\n SELECT comment_ID, comment_author FROM wp_comments ORDER BY comment_ID DESC LIMIT 50",
            "SHOW TABLES",
            "SHOW CREATE TABLE wp_options",
            "SHOW PROCEDURE STATUS",
            "DESCRIBE wp_users",
            "EXPLAIN SELECT * FROM wp_postmeta WHERE meta_key = '_edit_lock'",
            "WITH recent AS (SELECT ID FROM wp_posts ORDER BY ID DESC LIMIT 10) SELECT * FROM recent",
            "(SELECT 1) UNION (SELECT 2)",
            "SELECT option_name, LENGTH(option_value) FROM wp_options WHERE autoload = 'yes' ORDER BY 2 DESC",
            "SELECT REPLACE(post_content, 'http://', 'https://') FROM wp_posts LIMIT 1",
            "SELECT updated_at, created_at FROM jobs",
            "SELECT post_title FROM wp_posts WHERE post_content LIKE '%casino%'",
        ] {
            assert!(is_read_only_sql(sql), "{sql}");
        }
    }

    #[test]
    fn writes_and_chains_are_not() {
        for sql in [
            "",
            ";",
            "DELETE FROM wp_comments WHERE comment_approved = 'spam'",
            "UPDATE wp_options SET option_value = 'x'",
            "SELECT 1; DROP TABLE x",
            "SELECT 1;DROP TABLE x;",
            "SELECT 1 ; ; DELETE FROM t",
            "SELECT ';' ; DELETE FROM t",
            "SELECT 1 -- ; DROP TABLE x",
            "-- SELECT\nDELETE FROM t",
            "/* SELECT */ TRUNCATE t",
            "/*!50000 DROP TABLE t */ SELECT 1",
            "SELECT /*+ SET_VAR(sort_buffer_size = 16M) */ 1",
            "SELECT * FROM wp_users INTO OUTFILE '/tmp/u.txt'",
            "select user_pass from wp_users into dumpfile '/var/www/x.php'",
            "SELECT * INTO new_table FROM wp_users",
            "SELECT * FROM wp_posts FOR UPDATE",
            "SELECT * FROM wp_posts FOR SHARE",
            "SELECT * FROM wp_posts LOCK IN SHARE MODE",
            "WITH d AS (DELETE FROM wp_comments RETURNING *) SELECT count(*) FROM d",
            "WITH u AS (UPDATE t SET a = 1 RETURNING a) SELECT * FROM u",
            "WITH x AS (INSERT INTO t VALUES (1) RETURNING 1) SELECT 1",
            "EXPLAIN ANALYZE DELETE FROM t",
            "SELECT SLEEP(10)",
            "SELECT BENCHMARK(100000000, MD5('x'))",
            "SELECT LOAD_FILE('/etc/passwd')",
            "SELECT pg_sleep(10)",
            "SELECT pg_advisory_lock(1)",
            "SELECT nextval('s')",
            "SELECT set_config('transaction_read_only', 'off', false)",
            "SELECT * FROM dblink('dbname=x', 'DELETE FROM t') AS r(a int)",
            "SELECT query_to_xml('dele'||'te from t', true, true, '')",
            "SELECT lo_export(1, '/tmp/x')",
            "SELECT U&\"pg\\005fsleep\"(5)",
            "SELECT 1delete",
            "SELECT sys_exec('id')",
            "SET ROLE postgres",
            "CALL p()",
            "DO $$ BEGIN DELETE FROM t; END $$",
            "COMMIT",
            "SELECT * FROM t PROCEDURE ANALYSE()",
            "SELECT 1 FROM t CREATE",
        ] {
            assert!(!is_read_only_sql(sql), "{sql}");
        }
        assert!(!is_read_only_sql(&format!("SELECT '{}'", "a".repeat(MAX_READ_SQL))));
    }

    #[test]
    fn comments_cannot_hide_statements() {
        // A comment-hidden `;` or keyword makes the query "ask first".
        assert!(!is_read_only_sql("SELECT 1 /* ; DROP TABLE t */"));
        assert!(!is_read_only_sql("SELECT 1 # x\n; DELETE FROM t"));
        // PostgreSQL nested comments: the strip-comments helper would see
        // SELECT first, but the DELETE word is still found.
        assert!(!is_read_only_sql("/* /* */ SELECT 1 */ DELETE FROM t"));
    }

    #[test]
    fn db_query_calls() {
        assert!(call_only_reads("db_query", &json!({ "database_id": "x", "sql": "SELECT 1" })));
        assert!(!call_only_reads("db_query", &json!({ "database_id": "x", "sql": "DELETE FROM t" })));
        assert!(!call_only_reads("db_query", &json!({ "database_id": "x", "sql": "SELECT 1", "confirm_token": "abc" })));
        assert!(!call_only_reads("db_query", &json!({ "database_id": "x" })));
        assert!(!call_only_reads("db_query", &json!({ "database_id": "x", "sql": 5 })));
    }

    #[test]
    fn action_tools() {
        assert!(call_only_reads("nginx_config", &json!({ "domain": "a.com", "action": "read" })));
        assert!(!call_only_reads("nginx_config", &json!({ "domain": "a.com", "action": "write", "content": "x" })));
        assert!(!call_only_reads("nginx_config", &json!({ "domain": "a.com" })));
        assert!(!call_only_reads("nginx_config", &json!({ "domain": "a.com", "action": "READ" })));
        assert!(!call_only_reads("nginx_config", &json!({ "domain": "a.com", "action": ["read"] })));
        assert!(!call_only_reads("email_dns", &json!({ "domain": "a.com", "apply": true })));
        assert!(call_only_reads("cpanel_import", &json!({ "action": "status", "import_id": "x" })));
        assert!(!call_only_reads("cpanel_import", &json!({ "action": "import", "import_id": "x" })));
        assert!(call_only_reads("php_hardening", &json!({})));
        assert!(call_only_reads("php_hardening", &json!({ "action": "view" })));
        assert!(!call_only_reads("php_hardening", &json!({ "action": "set", "on": false })));
        assert!(call_only_reads("wp_plugin", &json!({ "domain": "a.com", "action": "list" })));
        assert!(!call_only_reads("wp_plugin", &json!({ "domain": "a.com", "action": "delete" })));
        assert!(!call_only_reads("wp_plugin", &json!({ "domain": "a.com" })));
        assert!(call_only_reads("wp_user", &json!({ "domain": "a.com", "action": "list" })));
        assert!(!call_only_reads("wp_user", &json!({ "domain": "a.com", "action": "create" })));
        assert!(!call_only_reads("wp_database", &json!({ "domain": "a.com", "action": "export" })));
        assert!(!call_only_reads("delete_files", &json!({ "action": "list" })));
        assert!(call_only_reads("server_reboot", &json!({})));
        assert!(!call_only_reads("server_reboot", &json!({ "action": "force" })));
        assert!(call_only_reads("web_server_switch", &json!({})));
        assert!(call_only_reads("web_server_switch", &json!({ "action": "status" })));
        assert!(!call_only_reads("web_server_switch", &json!({ "action": "switch", "target": "miraserve" })));
        assert!(call_only_reads("updates_settings", &json!({})));
        assert!(!call_only_reads("updates_settings", &json!({ "action": "set", "digest": "off" })));
    }
}
