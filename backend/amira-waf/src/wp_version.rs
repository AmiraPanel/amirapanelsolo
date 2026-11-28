//! The WordPress core version of a site, read from its files. Used by the
//! WordPress pages of every edition; `wp_compromise` re-exports it.

/// The core version from `wp-includes/version.php` (`$wp_version = '6.9.4';`),
/// for checks that do not run WordPress.
#[must_use]
pub fn version_from_version_php(content: &str) -> Option<String> {
    for line in content.lines() {
        let l = line.trim();
        let Some(rest) = l.strip_prefix("$wp_version") else { continue };
        let rest = rest.trim_start().strip_prefix('=')?.trim_start();
        let quote = rest.chars().next().filter(|c| *c == '\'' || *c == '"')?;
        let value = rest[1..].split(quote).next()?;
        if !value.is_empty() && value.len() < 32 && value.bytes().all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b)) {
            return Some(value.to_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_version_line() {
        assert_eq!(version_from_version_php("<?php\n$wp_version = '6.9.4';\n").as_deref(), Some("6.9.4"));
        assert_eq!(version_from_version_php("$wp_version = $other;"), None);
    }
}
