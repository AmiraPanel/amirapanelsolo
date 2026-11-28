//! Secret environment values never leave the panel through MCP.
//!
//! Tool results that describe an app or container (`docker_rebuild`,
//! `docker_inspect`, `list_containers`, `deploy_*`, …) carry its
//! environment variables, and those hold database passwords, S3 keys and
//! OAuth client secrets. Every MCP client and the built-in AI assistant
//! would receive them and pass them on to their AI provider. Values of
//! secret-looking variables are replaced by [`HIDDEN`] in every tool
//! result (one place, so a new tool cannot forget it), and a [`HIDDEN`]
//! value sent back in an env update is dropped, so a read-modify-write by an
//! AI can never overwrite the real secret with the placeholder.

use serde_json::Value;

use super::protocol::ToolsCallResult;

/// Placeholder shown instead of a secret value.
pub const HIDDEN: &str = "[hidden secret: see the panel]";

/// Object keys whose value is a map of environment variables.
const ENV_KEYS: &[&str] = &["env_vars", "env", "environment", "build_args", "secrets"];

/// Words that mark a variable name as secret.
const SECRET_WORDS: &[&str] = &[
    "SECRET", "PASSWORD", "PASSWD", "PASS", "PWD", "TOKEN", "KEY", "PRIVATE", "CREDENTIAL", "AUTH",
    "SALT", "DSN", "SIGNATURE", "COOKIE", "SESSION",
];

/// Name parts that are not secrets even next to a secret word
/// (`MEDIA__KEY_PREFIX`, `PUBLIC_KEY`, `AUTH_ENABLED`, `TOKEN_TTL`).
const HARMLESS_SUFFIXES: &[&str] = &["PREFIX", "ID", "PATH", "FILE", "ENABLED", "TTL", "EXPIRY", "NAME", "URL_PUBLIC"];

/// Whether an environment variable name looks secret.
#[must_use]
pub fn is_secret_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    let parts: Vec<&str> = upper.split(|c: char| !c.is_ascii_alphanumeric()).filter(|p| !p.is_empty()).collect();
    if parts.last().is_some_and(|p| HARMLESS_SUFFIXES.contains(p)) || upper.contains("PUBLIC") {
        return false;
    }
    parts.iter().any(|p| SECRET_WORDS.iter().any(|w| p == w || (p.len() > w.len() && p.ends_with(w))))
}

/// Whether a value carries credentials itself (`scheme://user:pass@host`).
#[must_use]
pub fn has_inline_credentials(value: &str) -> bool {
    value.split_once("://").is_some_and(|(_, rest)| {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        authority.split_once('@').is_some_and(|(userinfo, _)| userinfo.contains(':'))
    })
}

/// Whether an environment value must be hidden: a secret-looking name with
/// any value but null or "" — a number, a boolean, an array or an object too
/// (not only a string) — or a string that
/// carries credentials itself.
fn env_value_is_secret(name: &str, value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::String(s) => !s.is_empty() && (is_secret_name(name) || has_inline_credentials(s)),
        _ => is_secret_name(name) || value.to_string().split('"').any(has_inline_credentials),
    }
}

fn redact_env_map(map: &mut serde_json::Map<String, Value>) {
    for (name, value) in map.iter_mut() {
        if env_value_is_secret(name, value) {
            *value = Value::String(HIDDEN.to_owned());
            continue;
        }
        // A structured value under a harmless name: its own keys are judged
        // the same way.
        match value {
            Value::Object(inner) => redact_env_map(inner),
            Value::Array(items) => {
                for item in items.iter_mut() {
                    if let Value::Object(inner) = item {
                        redact_env_map(inner);
                    }
                }
            }
            _ => {}
        }
    }
}

fn redact_env_pairs(items: &mut [Value]) {
    for pair in items.iter_mut() {
        if let Some([Value::String(name), value]) = pair.as_array_mut().map(Vec::as_mut_slice) {
            if env_value_is_secret(name, value) {
                *value = Value::String(HIDDEN.to_owned());
            }
        } else {
            redact_value(pair);
        }
    }
}

/// Replace secret env values anywhere in a JSON document.
pub fn redact_value(v: &mut Value) {
    match v {
        Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                if ENV_KEYS.contains(&key.as_str()) {
                    if let Value::Object(env) = child {
                        redact_env_map(env);
                        continue;
                    }
                    // `[[name, value], …]`: how MCP deploys stored app
                    // variables before 1.29.
                    if let Value::Array(items) = child {
                        if items.iter().any(|p| matches!(p.as_array().map(Vec::as_slice), Some([Value::String(_), _]))) {
                            redact_env_pairs(items);
                            continue;
                        }
                    }
                }
                redact_value(child);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(redact_value),
        _ => {}
    }
}

/// Redact every JSON text block of a tool result (plain text stays as is).
pub fn redact_result(result: &mut ToolsCallResult) {
    for c in &mut result.content {
        if let Ok(mut v) = serde_json::from_str::<Value>(&c.text) {
            let before = v.clone();
            redact_value(&mut v);
            if v != before {
                c.text = serde_json::to_string_pretty(&v).unwrap_or_else(|_| c.text.clone());
            }
        }
    }
}

/// Drop placeholder values from the env map of an update call, so the real
/// value is kept.
pub fn strip_placeholders(args: &mut Value) {
    if let Some(Value::Object(env)) = args.get_mut("env_vars") {
        env.retain(|_, v| v.as_str() != Some(HIDDEN));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn secret_names() {
        for s in ["DB_PASSWORD", "EXAMPLE_APP__MEDIA__SECRET_KEY", "EXAMPLE_APP__MEDIA__ACCESS_KEY", "API_TOKEN", "EXAMPLE__CLIENT_SECRET", "STRIPE_KEY", "JWT_SECRET", "SENTRY_DSN", "APIKEY", "PGPASS"] {
            assert!(is_secret_name(s), "{s}");
        }
        for s in ["PORT", "EXAMPLE_APP__MEDIA__KEY_PREFIX", "NODE_ENV", "PUBLIC_KEY", "AUTH_ENABLED", "TOKEN_TTL", "MEDIA__BUCKET", "LOG_LEVEL", "KEYCLOAK_CLIENT_ID"] {
            assert!(!is_secret_name(s), "{s}");
        }
    }

    /// App rows MCP deploys stored as
    /// `[[name, value], …]` are redacted too.
    #[test]
    fn env_pairs_stored_as_an_array_are_redacted() {
        let mut v = json!({"apps": [{"name": "api", "env_vars": [["DB_PASSWORD", "s3cret"], ["DATABASE_URL", "postgres://u:p@h/db"], ["NODE_ENV", "production"]]}]});
        redact_value(&mut v);
        let env = &v["apps"][0]["env_vars"];
        assert_eq!(env[0][1], HIDDEN);
        assert_eq!(env[1][1], HIDDEN);
        assert_eq!(env[2][1], "production");
        // A value of any type is hidden.
        let mut n = json!({"env_vars": {"API_PIN_SECRET": 123456, "DB_PASSWORD": true, "TOKEN": {"a": 1}, "PORT": 8080, "EMPTY_SECRET": null}});
        redact_value(&mut n);
        assert_eq!(n["env_vars"]["API_PIN_SECRET"], HIDDEN);
        assert_eq!(n["env_vars"]["DB_PASSWORD"], HIDDEN);
        assert_eq!(n["env_vars"]["TOKEN"], HIDDEN);
        assert_eq!(n["env_vars"]["PORT"], 8080);
        assert!(n["env_vars"]["EMPTY_SECRET"].is_null());
        let mut q = json!({"env_vars": [["API_PIN_SECRET", 123456], ["PORT", 1]]});
        redact_value(&mut q);
        assert_eq!(q["env_vars"][0][1], HIDDEN);
        assert_eq!(q["env_vars"][1][1], 1);
        // Nested secret keys too.
        let mut nested = json!({"env_vars": {"CONFIG": {"DB_PASSWORD": "x", "MODE": "a", "deep": [{"API_TOKEN": "t"}]}}});
        redact_value(&mut nested);
        assert_eq!(nested["env_vars"]["CONFIG"]["DB_PASSWORD"], HIDDEN);
        assert_eq!(nested["env_vars"]["CONFIG"]["MODE"], "a");
        assert_eq!(nested["env_vars"]["CONFIG"]["deep"][0]["API_TOKEN"], HIDDEN);
        // A plain list under such a key (docker `Env` strings) is left as before.
        let mut d = json!({"env": ["A=1", "B=2"]});
        redact_value(&mut d);
        assert_eq!(d["env"][0], "A=1");
    }

    #[test]
    fn inline_credentials() {
        assert!(has_inline_credentials("postgres://u:p@172.17.0.1:5433/db"));
        assert!(has_inline_credentials("redis://:pw@h:6379"));
        assert!(!has_inline_credentials("https://api.example.com/x?a=b@c"));
        assert!(!has_inline_credentials("https://user@host/path"));
    }

    #[test]
    fn redacts_nested_env_only() {
        let mut v = json!({"name": "app", "password_policy": "x", "env_vars": {"DB_PASSWORD": "s3cret", "PORT": "80", "DATABASE__URL": "postgres://a:b@h/d", "EMPTY_TOKEN": ""}, "items": [{"env": {"API_TOKEN": "t"}}]});
        redact_value(&mut v);
        assert_eq!(v["env_vars"]["DB_PASSWORD"], HIDDEN);
        assert_eq!(v["env_vars"]["DATABASE__URL"], HIDDEN);
        assert_eq!(v["env_vars"]["PORT"], "80");
        assert_eq!(v["env_vars"]["EMPTY_TOKEN"], "");
        assert_eq!(v["items"][0]["env"]["API_TOKEN"], HIDDEN);
        assert_eq!(v["password_policy"], "x");
    }

    #[test]
    fn placeholders_are_not_written_back() {
        let mut a = json!({"container_name": "x", "env_vars": {"DB_PASSWORD": HIDDEN, "NEW": "1"}});
        strip_placeholders(&mut a);
        assert!(a["env_vars"].get("DB_PASSWORD").is_none());
        assert_eq!(a["env_vars"]["NEW"], "1");
    }
}
