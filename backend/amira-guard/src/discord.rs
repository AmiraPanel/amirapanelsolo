//! Discord notification channel (coordinator addition, 2026-10-30). A Discord
//! channel is a Discord webhook URL. This pure module validates the URL shape
//! and builds the webhook JSON body within Discord's limits; the products send
//! it (storing the URL encrypted, never logging it) and handle the HTTP 429
//! retry-after. A general notification channel, available in every edition.

use serde_json::{json, Value};

/// Discord: `content` must be ≤ 2000 characters.
pub const MAX_CONTENT: usize = 2000;
/// Discord: an embed `description` must be ≤ 4096 characters.
pub const MAX_EMBED_DESCRIPTION: usize = 4096;
/// Discord: an embed `title` must be ≤ 256 characters.
pub const MAX_EMBED_TITLE: usize = 256;
/// Discord: at most 10 embeds per message.
pub const MAX_EMBEDS: usize = 10;

/// Whether a URL is a valid Discord webhook URL (coordinator spec). Accepts
/// the `discord.com` and legacy `discordapp.com` hosts, https only.
#[must_use]
pub fn is_webhook_url(url: &str) -> bool {
    let url = url.trim();
    (url.starts_with("https://discord.com/api/webhooks/")
        || url.starts_with("https://discordapp.com/api/webhooks/")
        || url.starts_with("https://ptb.discord.com/api/webhooks/")
        || url.starts_with("https://canary.discord.com/api/webhooks/"))
        // A webhook has /webhooks/<id>/<token>; require something after the
        // prefix so a bare prefix is rejected.
        && url.split("/api/webhooks/").nth(1).is_some_and(|rest| {
            let mut parts = rest.split('/').filter(|p| !p.is_empty());
            parts.next().is_some_and(|id| id.chars().all(|c| c.is_ascii_digit())) && parts.next().is_some()
        })
}

/// An embed colour (Discord's decimal RGB) chosen by severity.
#[must_use]
pub fn severity_color(severity: &str) -> u32 {
    match severity {
        "critical" => 0x00e5_3935, // red
        "high" => 0x00fb_8c00,     // orange
        "medium" => 0x00fd_d835,   // amber
        "low" => 0x0043_a047,      // green
        _ => 0x0015_65c0,          // blue (info / Amira blue)
    }
}

/// Truncate to `max` characters, marking the cut.
#[must_use]
pub fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_owned();
    }
    // Leave room for the marker.
    let keep = max.saturating_sub(2);
    let mut out: String = s.chars().take(keep).collect();
    out.push('…');
    out
}

/// Build the Discord webhook JSON body. `title`/`body` are the alert; `url` is
/// the optional panel / approval link shown on the embed and as a clickable
/// title link; `severity` picks the colour. The `content` is a short plain
/// line (so the alert shows in notifications previews), the embed carries the
/// detail.
#[must_use]
pub fn build_payload(title: &str, body: &str, url: Option<&str>, severity: &str) -> Value {
    let content = truncate(title, MAX_CONTENT);
    let mut embed = json!({
        "title": truncate(title, MAX_EMBED_TITLE),
        "description": truncate(body, MAX_EMBED_DESCRIPTION),
        "color": severity_color(severity),
    });
    if let Some(link) = url.filter(|u| u.starts_with("https://") || u.starts_with("http://")) {
        embed["url"] = json!(link);
    }
    json!({
        "content": content,
        // Never ping @everyone/@here or roles from a security alert.
        "allowed_mentions": { "parse": [] },
        "embeds": [embed],
    })
}

/// Parse Discord's `Retry-After` into milliseconds. Discord may send it as a
/// header (seconds, possibly fractional) or in the JSON body (`retry_after`,
/// seconds). Returns a sensible default when absent/garbage.
#[must_use]
pub fn retry_after_ms(header: Option<&str>, body_retry_after: Option<f64>) -> u64 {
    if let Some(h) = header.and_then(|h| h.trim().parse::<f64>().ok()).filter(|v| *v >= 0.0) {
        return (h * 1000.0) as u64;
    }
    if let Some(b) = body_retry_after.filter(|v| *v >= 0.0) {
        return (b * 1000.0) as u64;
    }
    1000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_webhook_urls() {
        assert!(is_webhook_url("https://discord.com/api/webhooks/123456789/abcDEF-token_xyz"));
        assert!(is_webhook_url("https://discordapp.com/api/webhooks/987654321/tok"));
        assert!(!is_webhook_url("https://discord.com/api/webhooks/"));
        assert!(!is_webhook_url("https://discord.com/api/webhooks/notanumber/tok"));
        assert!(!is_webhook_url("http://discord.com/api/webhooks/1/t")); // http
        assert!(!is_webhook_url("https://evil.com/api/webhooks/1/t"));
        assert!(!is_webhook_url("https://discord.com/channels/1/2"));
    }

    #[test]
    fn truncates_to_limits() {
        let long = "x".repeat(3000);
        let p = build_payload(&long, &"y".repeat(5000), None, "critical");
        assert!(p["content"].as_str().unwrap().chars().count() <= MAX_CONTENT);
        assert!(p["embeds"][0]["title"].as_str().unwrap().chars().count() <= MAX_EMBED_TITLE);
        assert!(p["embeds"][0]["description"].as_str().unwrap().chars().count() <= MAX_EMBED_DESCRIPTION);
    }

    #[test]
    fn embeds_count_and_color_and_link() {
        let p = build_payload("t", "b", Some("https://panel.example.com/a"), "high");
        assert_eq!(p["embeds"].as_array().unwrap().len(), 1);
        assert!(p["embeds"].as_array().unwrap().len() <= MAX_EMBEDS);
        assert_eq!(p["embeds"][0]["color"], json!(severity_color("high")));
        assert_eq!(p["embeds"][0]["url"], json!("https://panel.example.com/a"));
        assert_eq!(p["allowed_mentions"]["parse"], json!([]));
    }

    #[test]
    fn retry_after_parsing() {
        assert_eq!(retry_after_ms(Some("2"), None), 2000);
        assert_eq!(retry_after_ms(Some("0.5"), None), 500);
        assert_eq!(retry_after_ms(None, Some(1.5)), 1500);
        assert_eq!(retry_after_ms(None, None), 1000);
        assert_eq!(retry_after_ms(Some("garbage"), None), 1000);
    }
}
