//! Cleaning untrusted text (log lines, feed summaries, container names)
//! before it is stored or shown. `prompt::sanitize` re-exports [`sanitize`].

use std::sync::LazyLock;

use regex_lite::Regex;

static RE_ANSI: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\x1b\[[0-9;]*[A-Za-z]").unwrap());

/// Strip control characters and ANSI escapes, collapse to a single run, and
/// cap the length. Used on every untrusted string before it enters the case
/// file.
#[must_use]
pub fn sanitize(text: &str, max: usize) -> String {
    let no_ansi = RE_ANSI.replace_all(text, "");
    let cleaned: String = no_ansi
        .chars()
        .map(|c| if c.is_control() && c != ' ' { ' ' } else { c })
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.chars().count() <= max {
        cleaned.to_owned()
    } else {
        let mut s: String = cleaned.chars().take(max).collect();
        s.push_str(" […]");
        s
    }
}
