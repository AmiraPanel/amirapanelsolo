//! Validation and contextual escaping for user-managed web-server rules.

use std::collections::HashSet;

use url::Url;

use crate::error::AppError;

const MAX_REDIRECT_SOURCE_BYTES: usize = 500;
const MAX_REDIRECT_TARGET_BYTES: usize = 2048;
const MAX_ERROR_PATH_BYTES: usize = 1024;

fn required_trimmed<'a>(
    value: &'a str,
    field: &str,
    max_bytes: usize,
) -> Result<&'a str, AppError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(AppError::Validation(format!("{field} is required")));
    }
    if value.len() > max_bytes || value.chars().any(char::is_control) {
        return Err(AppError::Validation(format!("{field} is invalid")));
    }
    Ok(value)
}

pub fn normalize_redirect_source(value: &str, is_regex: bool) -> Result<String, AppError> {
    let value = required_trimmed(value, "Source path", MAX_REDIRECT_SOURCE_BYTES)?;
    if is_regex {
        regex_lite::Regex::new(value).map_err(|_| {
            AppError::Validation("Source path is not a valid regular expression".to_owned())
        })?;
        return Ok(value.to_owned());
    }

    let value = if value.starts_with('/') {
        value.to_owned()
    } else {
        format!("/{value}")
    };
    if value.starts_with("//")
        || value.contains('?')
        || value.contains('#')
        || value.split('/').any(|part| matches!(part, "." | ".."))
        || !value.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '/' | '-' | '_' | '.' | '~' | '%' | '+' | '@' | '=' | ',')
        })
    {
        return Err(AppError::Validation(
            "Source path must be a safe URL path without a query or fragment".to_owned(),
        ));
    }
    Ok(value)
}

pub fn normalize_redirect_destination(value: &str) -> Result<String, AppError> {
    let value = required_trimmed(value, "Destination URL", MAX_REDIRECT_TARGET_BYTES)?;
    if value.chars().any(char::is_whitespace)
        || value
            .chars()
            .any(|c| matches!(c, '\\' | '"' | '\'' | '`' | '{' | '}' | ';' | '#'))
    {
        return Err(AppError::Validation(
            "Destination URL contains unsafe characters".to_owned(),
        ));
    }

    let mut parse_candidate = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '$' {
            match chars.next() {
                Some(d @ '1'..='9') => {
                    parse_candidate.push('x');
                    parse_candidate.push(d);
                }
                _ => {
                    return Err(AppError::Validation(
                        "Destination URL only permits $1 through $9 capture references".to_owned(),
                    ));
                }
            }
        } else {
            parse_candidate.push(c);
        }
    }

    if parse_candidate.starts_with('/') && !parse_candidate.starts_with("//") {
        return Ok(value.to_owned());
    }
    let parsed = Url::parse(&parse_candidate).map_err(|_| {
        AppError::Validation("Destination URL must be an HTTP(S) URL or absolute path".to_owned())
    })?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(AppError::Validation(
            "Destination URL must be an HTTP(S) URL without credentials".to_owned(),
        ));
    }
    Ok(value.to_owned())
}

pub fn normalize_error_page_path(value: &str) -> Result<String, AppError> {
    let value = required_trimmed(value, "Page path", MAX_ERROR_PATH_BYTES)?;
    if !value.starts_with('/')
        || value.starts_with("//")
        || value.contains('?')
        || value.contains('#')
        || value.split('/').any(|part| matches!(part, "." | ".."))
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.' | '%'))
    {
        return Err(AppError::Validation(
            "Page path must be a safe absolute URL path without a query or fragment".to_owned(),
        ));
    }
    Ok(value.to_owned())
}

pub fn normalize_hotlink_domains(values: &[String]) -> Result<Vec<String>, AppError> {
    if values.len() > 100 {
        return Err(AppError::Validation(
            "At most 100 allowed domains may be configured".to_owned(),
        ));
    }
    let mut seen = HashSet::new();
    let mut result = Vec::with_capacity(values.len());
    for value in values {
        let domain = normalize_hostname(value)?;
        if seen.insert(domain.clone()) {
            result.push(domain);
        }
    }
    Ok(result)
}

pub fn normalize_hostname(value: &str) -> Result<String, AppError> {
    let value = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if value.is_empty() || value.len() > 253 {
        return Err(AppError::Validation("Allowed domain is invalid".to_owned()));
    }
    for label in value.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(AppError::Validation(format!(
                "Allowed domain '{value}' is invalid"
            )));
        }
    }
    Ok(value)
}

pub fn normalize_extensions(value: &str) -> Result<String, AppError> {
    let mut seen = HashSet::new();
    let mut extensions = Vec::new();
    for extension in value.split(',') {
        let extension = extension
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase();
        if extension.is_empty() {
            continue;
        }
        if extension.len() > 16 || !extension.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(AppError::Validation(format!(
                "Protected extension '{extension}' is invalid"
            )));
        }
        if seen.insert(extension.clone()) {
            extensions.push(extension);
        }
        if extensions.len() > 64 {
            return Err(AppError::Validation(
                "At most 64 protected extensions may be configured".to_owned(),
            ));
        }
    }
    if extensions.is_empty() {
        return Err(AppError::Validation(
            "At least one protected extension is required".to_owned(),
        ));
    }
    Ok(extensions.join(","))
}

pub fn apache_quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

pub fn nginx_quote_literal(value: &str) -> String {
    format!(
        "\"{}\"",
        value
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('$', "\\$")
    )
}

/// Quotes a regular expression for a `location ~` / `rewrite` pattern. Unlike
/// [`nginx_quote_literal`], `$` is left alone: Nginx does not expand
/// variables in a regex, and escaping it turns an end anchor into a literal.
pub fn nginx_quote_regex(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

pub fn nginx_quote_target(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_redirect_inputs() {
        assert_eq!(
            normalize_redirect_source("old/page", false).unwrap(),
            "/old/page"
        );
        assert!(normalize_redirect_source("/old page", false).is_err());
        assert!(normalize_redirect_source("([", true).is_err());
        assert!(normalize_redirect_destination("https://example.com/$1").is_ok());
        assert!(normalize_redirect_destination("https://example.com/$request_uri").is_err());
        assert!(normalize_redirect_destination("javascript:alert(1)").is_err());
    }

    #[test]
    fn validates_error_and_hotlink_inputs() {
        assert!(normalize_error_page_path("/errors/404.html").is_ok());
        assert!(normalize_error_page_path("../../etc/passwd").is_err());
        assert_eq!(normalize_extensions(".JPG, png,jpg").unwrap(), "jpg,png");
        assert!(normalize_hostname("example.com").is_ok());
        assert!(normalize_hostname("example.com bad").is_err());
    }
}
