//! Writing KDL safely.
//!
//! Everything a panel puts into the web server's file — hostnames, paths,
//! URLs — goes through [`string`]. It refuses what KDL forbids or treats as a
//! line break (so a value can never end its node or start another one) and
//! escapes the two characters that are special inside a quoted string. The
//! output is the same in KDL v1 and v2.

use std::fmt::Write as _;

/// Why a value cannot be written into the configuration.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EscapeError {
    #[error("{field} is empty")]
    Empty { field: String },
    #[error("{field} is too long ({len} bytes, at most {max})")]
    TooLong { field: String, len: usize, max: usize },
    #[error("{field} contains a character that is not allowed in the web server configuration (U+{code:04X})")]
    Forbidden { field: String, code: u32 },
}

/// Longest value accepted (bytes). Paths and URLs are far shorter; the limit
/// keeps one bad record from blowing up the file.
pub const MAX_VALUE_BYTES: usize = 4096;

/// True for a character KDL does not allow in a document, or reads as a line
/// break, or that can hide text from a human reading the file.
#[must_use]
pub fn is_forbidden(c: char) -> bool {
    // C0 and C1 controls (NUL, TAB, LF, VT, FF, CR, ESC, DEL, NEL…).
    c.is_control()
        // Unicode line and paragraph separators: KDL newlines.
        || matches!(c, '\u{2028}' | '\u{2029}')
        // Direction controls: forbidden by KDL v2.
        || matches!(c, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
        // Byte order mark: forbidden by KDL v2 outside the first position.
        || c == '\u{FEFF}'
}

/// `value` as a KDL quoted string, quotes included.
///
/// # Errors
/// [`EscapeError`] when the value is empty, too long or holds a character
/// from [`is_forbidden`]. `field` names the value in the message.
pub fn string(field: &str, value: &str) -> Result<String, EscapeError> {
    if value.is_empty() {
        return Err(EscapeError::Empty { field: field.to_owned() });
    }
    if value.len() > MAX_VALUE_BYTES {
        return Err(EscapeError::TooLong { field: field.to_owned(), len: value.len(), max: MAX_VALUE_BYTES });
    }
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        if is_forbidden(c) {
            return Err(EscapeError::Forbidden { field: field.to_owned(), code: u32::from(c) });
        }
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(c),
        }
    }
    out.push('"');
    Ok(out)
}

/// A KDL document under construction: nodes, one per line, children indented.
/// Node and property NAMES are compile-time literals of this crate; only
/// values come from outside, and only through [`string`].
#[derive(Debug, Default)]
pub struct Doc {
    out: String,
    depth: usize,
}

impl Doc {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn indent(&mut self) {
        for _ in 0..self.depth {
            self.out.push_str("    ");
        }
    }

    /// `// text` on one line. Only letters, digits, spaces and `.,:()_-`
    /// are kept; anything else (line breaks, quotes, comment markers) becomes
    /// `?`, so a comment can neither end early nor confuse a reader.
    pub fn comment(&mut self, text: &str) {
        self.indent();
        self.out.push_str("// ");
        self.out.extend(text.chars().take(200).map(|c| if c.is_alphanumeric() || matches!(c, ' ' | '.' | ',' | ':' | '(' | ')' | '_' | '-') { c } else { '?' }));
        self.out.push('\n');
    }

    /// An empty line between blocks.
    pub fn blank(&mut self) {
        self.out.push('\n');
    }

    /// `name arg arg prop=value`. `rendered` holds already-rendered entries
    /// ([`string`], [`boolean`], numbers, `key=` + value).
    pub fn leaf(&mut self, name: &'static str, rendered: &[String]) {
        self.indent();
        self.out.push_str(name);
        for entry in rendered {
            self.out.push(' ');
            self.out.push_str(entry);
        }
        self.out.push('\n');
    }

    /// `name arg… {` — close it with [`Doc::close`].
    pub fn open(&mut self, name: &'static str, rendered: &[String]) {
        self.indent();
        self.out.push_str(name);
        for entry in rendered {
            self.out.push(' ');
            self.out.push_str(entry);
        }
        self.out.push_str(" {\n");
        self.depth += 1;
    }

    /// `}`.
    pub fn close(&mut self) {
        self.depth = self.depth.saturating_sub(1);
        self.indent();
        self.out.push_str("}\n");
    }

    /// The text written so far.
    #[must_use]
    pub fn finish(self) -> String {
        self.out
    }
}

/// `#true` / `#false`.
#[must_use]
pub fn boolean(value: bool) -> String {
    if value { "#true".to_owned() } else { "#false".to_owned() }
}

/// `key=<rendered>`; `key` is a literal of this crate.
#[must_use]
pub fn prop(key: &'static str, rendered: &str) -> String {
    let mut s = String::with_capacity(key.len() + 1 + rendered.len());
    let _ = write!(s, "{key}={rendered}");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_values_are_quoted() {
        assert_eq!(string("root", "/home/usr_a/public_html/a.com").unwrap(), "\"/home/usr_a/public_html/a.com\"");
        assert_eq!(string("try", "/index.php?{query}").unwrap(), "\"/index.php?{query}\"");
    }

    #[test]
    fn quote_and_backslash_are_escaped() {
        assert_eq!(string("v", "a\"b").unwrap(), "\"a\\\"b\"");
        assert_eq!(string("v", "a\\b").unwrap(), "\"a\\\\b\"");
        // A value that tries to close the string and open a node.
        assert_eq!(string("v", "x\" }\nsite \"evil").unwrap_err(), EscapeError::Forbidden { field: "v".into(), code: 0x0A });
        assert_eq!(string("v", "x\" } site \"evil\" {").unwrap(), "\"x\\\" } site \\\"evil\\\" {\"");
    }

    #[test]
    fn controls_and_line_breaks_are_refused() {
        for bad in ["a\nb", "a\rb", "a\tb", "a\0b", "a\u{0B}b", "a\u{0C}b", "a\u{85}b", "a\u{2028}b", "a\u{2029}b", "a\u{7F}b", "a\u{1B}b", "a\u{202E}b", "a\u{FEFF}b", "a\u{200F}b", "a\u{2066}b"] {
            assert!(matches!(string("v", bad), Err(EscapeError::Forbidden { .. })), "{bad:?} must be refused");
        }
    }

    #[test]
    fn empty_and_huge_are_refused() {
        assert!(matches!(string("v", ""), Err(EscapeError::Empty { .. })));
        assert!(matches!(string("v", &"a".repeat(MAX_VALUE_BYTES + 1)), Err(EscapeError::TooLong { .. })));
    }

    #[test]
    fn comments_stay_on_one_line() {
        let mut d = Doc::new();
        d.comment("site a.com\nserver { } /* \"x\" */");
        assert_eq!(d.finish(), "// site a.com?server ? ? ?? ?x? ??\n");
    }
}
