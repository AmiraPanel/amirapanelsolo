//! HTML mail sanitizer.
//!
//! Server-side layer of the HTML safety model (the client adds a sandboxed
//! `srcdoc` iframe with a CSP): an ammonia allowlist removes script, event
//! handlers, forms, iframes, objects, `<base>`, `<meta>` and every URL that
//! is not http(s)/mailto/tel (links) or cid / `data:image/*` (images). CSS is
//! kept — inline and from `<style>` blocks — with `url()`, `expression()`,
//! `image-set()` and friends, `@import`, escapes and `javascript:` removed.
//! `cid:` images point at the attachment endpoint; remote images become a
//! transparent placeholder unless the user allowed them.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// 1×1 transparent GIF used in place of blocked remote images.
pub const PLACEHOLDER_IMAGE: &str = "data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7";

/// Sanitizer input options.
#[derive(Debug, Default, Clone)]
pub struct Options {
    /// Keep remote (http/https) images.
    pub allow_remote: bool,
    /// Content-ID (lowercase, without `<>`) → URL of the inline part.
    pub cid_urls: HashMap<String, String>,
    /// Remote images allowed by `allow_remote` go through the image proxy
    /// (received mail always sets this). `None` keeps them direct, which
    /// only the user's own outgoing HTML uses.
    pub image_proxy: Option<super::image_proxy::Links>,
}

/// Sanitizer output.
#[derive(Debug, Clone)]
pub struct Sanitized {
    pub html: String,
    pub remote_images_blocked: bool,
}

const EXTRA_TAGS: &[&str] = &["font", "big", "center", "address", "section", "article", "main", "aside"];
const EXTRA_ATTRIBUTES: &[&str] = &[
    "style", "class", "dir", "align", "valign", "bgcolor", "width", "height", "border", "cellpadding",
    "cellspacing", "background", "color", "face", "size", "colspan", "rowspan", "nowrap", "start", "type",
];

fn image_url_ok(lower: &str) -> bool {
    ["data:image/png", "data:image/jpeg", "data:image/jpg", "data:image/gif", "data:image/webp"]
        .iter()
        .any(|p| lower.starts_with(p))
}

/// Sanitize an HTML body.
#[must_use]
pub fn sanitize_html(input: &str, opts: &Options) -> Sanitized {
    let (body, css_blocks) = extract_style_blocks(input);
    let blocked = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&blocked);
    let allow_remote = opts.allow_remote;
    let cid_urls = opts.cid_urls.clone();
    let proxy = opts.image_proxy.clone();

    let mut b = ammonia::Builder::default();
    b.add_tags(EXTRA_TAGS)
        .add_clean_content_tags(&["title", "noscript"])
        .add_generic_attributes(EXTRA_ATTRIBUTES)
        .url_schemes(HashSet::from(["http", "https", "mailto", "tel", "cid", "data"]))
        .url_relative(ammonia::UrlRelative::PassThrough)
        .link_rel(Some("noopener noreferrer"))
        .set_tag_attribute_value("a", "target", "_blank")
        .strip_comments(true)
        .attribute_filter(move |element, attribute, value| {
            filter_attribute(element, attribute, value, allow_remote, &cid_urls, proxy.as_ref(), &flag)
        });
    let cleaned = b.clean(&body).to_string();

    let css: String = css_blocks.iter().map(|c| sanitize_css(c)).filter(|c| !c.trim().is_empty()).collect::<Vec<_>>().join("\n");
    let html = if css.is_empty() { cleaned } else { format!("<style>{css}</style>{cleaned}") };
    Sanitized { html, remote_images_blocked: blocked.load(Ordering::Relaxed) }
}

fn filter_attribute<'u>(
    element: &str,
    attribute: &str,
    value: &'u str,
    allow_remote: bool,
    cid_urls: &HashMap<String, String>,
    proxy: Option<&super::image_proxy::Links>,
    blocked: &AtomicBool,
) -> Option<std::borrow::Cow<'u, str>> {
    use std::borrow::Cow;
    let trimmed = value.trim();
    let lower = trimmed.to_ascii_lowercase();
    match attribute {
        "href" => {
            let ok = ["http://", "https://", "mailto:", "tel:"].iter().any(|p| lower.starts_with(p));
            (ok && matches!(element, "a" | "area")).then_some(Cow::Borrowed(value))
        }
        "src" | "background" => {
            if let Some(cid) = lower.strip_prefix("cid:") {
                let key = cid.trim().trim_start_matches('<').trim_end_matches('>');
                let key = String::from_utf8_lossy(&percent_decode(key)).to_lowercase();
                return cid_urls.get(&key).map(|u| Cow::Owned(u.clone()));
            }
            if image_url_ok(&lower) {
                return Some(Cow::Borrowed(value));
            }
            let remote = lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("//");
            if !remote {
                return None;
            }
            if allow_remote {
                let absolute = if lower.starts_with("//") { format!("https:{trimmed}") } else { trimmed.to_owned() };
                return match proxy {
                    // Never loaded directly by the reader's browser.
                    Some(p) => match p.url(&absolute) {
                        Some(u) => Some(Cow::Owned(u)),
                        None => (attribute == "src" && element == "img").then_some(Cow::Borrowed(PLACEHOLDER_IMAGE)),
                    },
                    None => Some(Cow::Owned(absolute)),
                };
            }
            blocked.store(true, Ordering::Relaxed);
            (attribute == "src" && element == "img").then_some(Cow::Borrowed(PLACEHOLDER_IMAGE))
        }
        "style" => {
            let css = sanitize_css(value);
            let css = css.trim();
            (!css.is_empty()).then(|| Cow::Owned(css.to_owned()))
        }
        _ => Some(Cow::Borrowed(value)),
    }
}

fn percent_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = ((b[i + 1] as char).to_digit(16), (b[i + 2] as char).to_digit(16)) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

/// Pull `<style>` blocks out of the document; ammonia drops them, their
/// sanitized CSS is put back in front of the cleaned body.
fn extract_style_blocks(input: &str) -> (String, Vec<String>) {
    let lower = input.to_ascii_lowercase();
    let mut body = String::with_capacity(input.len());
    let mut blocks = Vec::new();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("<style") {
        let start = pos + rel;
        // `<style` must be the whole tag name.
        let after = lower.as_bytes().get(start + 6).copied();
        if !matches!(after, Some(b'>' | b' ' | b'\t' | b'\n' | b'\r' | b'/')) {
            body.push_str(&input[pos..start + 6]);
            pos = start + 6;
            continue;
        }
        let Some(open_end) = lower[start..].find('>').map(|i| start + i + 1) else { break };
        let close = lower[open_end..].find("</style").map(|i| open_end + i);
        body.push_str(&input[pos..start]);
        match close {
            Some(close) => {
                blocks.push(input[open_end..close].to_owned());
                pos = lower[close..].find('>').map_or(lower.len(), |i| close + i + 1);
            }
            None => {
                blocks.push(input[open_end..].to_owned());
                pos = lower.len();
            }
        }
        if blocks.len() > 20 {
            break;
        }
    }
    body.push_str(&input[pos..]);
    (body, blocks)
}

/// CSS functions that fetch resources or run code.
const BANNED_FUNCTIONS: &[&str] = &[
    "url", "expression", "image-set", "-webkit-image-set", "image", "-webkit-image", "cross-fade",
    "-webkit-cross-fade", "element", "-moz-element", "paint", "src", "attr",
];

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// Remove dangerous constructs from CSS text (a style attribute or a
/// `<style>` block).
#[must_use]
pub fn sanitize_css(css: &str) -> String {
    // Escapes could spell `url(` or `</style`: decode them first, then drop
    // `<` so the text can never close a `<style>` element.
    let mut s: String = decode_css_escapes(css).chars().filter(|c| *c != '<' && *c != '\0' && *c != '\\').collect();
    s = remove_comments(&s);
    s = remove_at_rule(&s, "@import");
    s = remove_at_rule(&s, "@charset");
    s = remove_at_rule(&s, "@namespace");
    loop {
        let lower = s.to_ascii_lowercase();
        let bytes = lower.as_bytes();
        let mut found: Option<(usize, usize)> = None;
        for name in BANNED_FUNCTIONS {
            let mut from = 0;
            while let Some(i) = lower[from..].find(name) {
                let at = from + i;
                from = at + name.len();
                if at > 0 && is_ident_byte(bytes[at - 1]) {
                    continue;
                }
                let mut j = at + name.len();
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'(' {
                    if found.is_none_or(|(f, _)| at < f) {
                        found = Some((at, j));
                    }
                    break;
                }
            }
        }
        let Some((start, paren)) = found else { break };
        let end = matching_paren(bytes, paren).map_or(bytes.len(), |e| e + 1);
        s.replace_range(start..end, "none");
    }
    for bad in ["javascript:", "vbscript:", "-moz-binding", "behavior"] {
        loop {
            let lower = s.to_ascii_lowercase();
            let Some(i) = lower.find(bad) else { break };
            s.replace_range(i..i + bad.len(), "x-removed");
        }
    }
    remove_overlay_declarations(&s)
}

/// Drop the declarations a mail could use to lay content over the page:
/// `position` other than `static` / `relative` (fixed, sticky, absolute,
/// `var()`, ...) and every `z-index`. A full-size fixed link over the
/// reading pane is the attack; everything else in the CSS stays.
fn remove_overlay_declarations(css: &str) -> String {
    let mut s = css.to_owned();
    let mut from = 0;
    loop {
        let lower = s.to_ascii_lowercase();
        let bytes = lower.as_bytes();
        let next = ["position", "z-index"]
            .iter()
            .filter_map(|p| find_property(&lower, from, p).map(|(start, colon)| (start, colon, *p)))
            .min_by_key(|(start, _, _)| *start);
        let Some((start, colon, prop)) = next else { break };
        let Some(end) = declaration_end(bytes, colon + 1) else {
            // `prop:` inside a selector (`.position:hover {`): not a declaration.
            from = colon + 1;
            continue;
        };
        let value = lower[colon + 1..end].replace("!important", "");
        let keep = prop == "position" && matches!(value.trim(), "static" | "relative");
        if keep {
            from = end;
            continue;
        }
        // Take the `;` too; a `}` or the end stays.
        let cut = if bytes.get(end) == Some(&b';') { end + 1 } else { end };
        s.replace_range(start..cut, "");
        from = start;
    }
    s
}

/// Next `name` used as a property from `from`: not part of a longer
/// identifier, followed by optional spaces and `:`. Returns (start, colon).
fn find_property(lower: &str, mut from: usize, name: &str) -> Option<(usize, usize)> {
    let bytes = lower.as_bytes();
    while let Some(i) = lower.get(from..)?.find(name) {
        let at = from + i;
        from = at + name.len();
        if at > 0 && is_ident_byte(bytes[at - 1]) {
            continue;
        }
        let mut j = at + name.len();
        if bytes.get(j).copied().is_some_and(is_ident_byte) {
            continue;
        }
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if bytes.get(j) == Some(&b':') {
            return Some((at, j));
        }
    }
    None
}

/// End of a declaration value starting at `from`: the `;` or `}` that ends
/// it (outside quotes and parentheses), or the end of the text. `None` when
/// a `{` comes first (the match was in a selector).
fn declaration_end(bytes: &[u8], from: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    for (i, &b) in bytes.iter().enumerate().skip(from) {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None => match b {
                b'"' | b'\'' => quote = Some(b),
                b'(' => depth += 1,
                b')' => depth = depth.saturating_sub(1),
                b';' | b'}' if depth == 0 => return Some(i),
                b'{' => return None,
                _ => {}
            },
        }
    }
    Some(bytes.len())
}

/// Resolve CSS escapes (`\\72 ` → `r`, `\\(` → `(`, escaped newline removed).
fn decode_css_escapes(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let mut chars = css.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let mut hex = String::new();
        while hex.len() < 6 {
            match chars.peek() {
                Some(h) if h.is_ascii_hexdigit() => {
                    hex.push(*h);
                    chars.next();
                }
                _ => break,
            }
        }
        if hex.is_empty() {
            match chars.next() {
                Some('\n' | '\r' | '\x0c') | None => {}
                Some(other) => out.push(other),
            }
            continue;
        }
        if matches!(chars.peek(), Some(' ' | '\t' | '\n' | '\r' | '\x0c')) {
            chars.next();
        }
        let ch = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32).filter(|c| *c != '\0').unwrap_or('\u{fffd}');
        out.push(ch);
    }
    out
}

fn matching_paren(bytes: &[u8], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    for (i, &b) in bytes.iter().enumerate().skip(open) {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None => match b {
                b'"' | b'\'' => quote = Some(b),
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            },
        }
    }
    None
}

fn remove_comments(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find("/*") {
        out.push_str(&rest[..i]);
        match rest[i + 2..].find("*/") {
            Some(j) => rest = &rest[i + 2 + j + 2..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

fn remove_at_rule(s: &str, rule: &str) -> String {
    let mut out = s.to_owned();
    loop {
        let lower = out.to_ascii_lowercase();
        let Some(i) = lower.find(rule) else { break };
        let end = lower[i..].find(';').map_or(lower.len(), |j| i + j + 1);
        out.replace_range(i..end, "");
    }
    out
}

/// Sanitize HTML the user wrote (compose body, signature): same allowlist,
/// remote images kept, no cid map.
#[must_use]
pub fn sanitize_outgoing(html: &str) -> String {
    sanitize_html(html, &Options { allow_remote: true, cid_urls: HashMap::new(), image_proxy: None }).html
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean(html: &str) -> Sanitized {
        sanitize_html(html, &Options::default())
    }

    #[test]
    fn removes_script_and_event_handlers() {
        let out = clean(r#"<p onclick="alert(1)" onmouseover='x()'>hi</p><script>alert(2)</script><img src=x onerror=alert(3)><svg onload=alert(4)></svg>"#).html;
        assert!(!out.contains("script"), "{out}");
        assert!(!out.to_lowercase().contains("onclick"), "{out}");
        assert!(!out.to_lowercase().contains("onerror"), "{out}");
        assert!(!out.to_lowercase().contains("onload"), "{out}");
        assert!(!out.contains("alert"), "{out}");
        assert!(out.contains("<p>hi</p>"), "{out}");
    }

    #[test]
    fn removes_javascript_and_data_urls() {
        let out = clean(r#"<a href="javascript:alert(1)">x</a><a href=" JaVaScRiPt:alert(1)">y</a><a href="data:text/html,<script>alert(1)</script>">z</a><img src="data:image/svg+xml;base64,AAAA"><img src="data:image/png;base64,iVBORw0KGgo=">"#).html;
        assert!(!out.to_lowercase().contains("javascript"), "{out}");
        assert!(!out.contains("data:text"), "{out}");
        assert!(!out.contains("svg+xml"), "{out}");
        assert!(out.contains("data:image/png;base64,iVBORw0KGgo="), "{out}");
    }

    #[test]
    fn removes_forms_iframes_objects_base_meta() {
        let out = clean(r#"<form action="https://evil.example/"><input name=p><button>go</button></form><iframe src="https://evil.example"></iframe><object data="x.swf"></object><embed src="x.swf"><base href="https://evil.example/"><meta http-equiv="refresh" content="0;url=https://evil.example/"><link rel=stylesheet href="https://evil.example/a.css">"#).html;
        for bad in ["<form", "<input", "<button", "<iframe", "<object", "<embed", "<base", "<meta", "<link", "evil.example"] {
            assert!(!out.to_lowercase().contains(bad), "{bad} in {out}");
        }
    }

    #[test]
    fn css_expression_url_import_removed() {
        let out = clean(r#"<style>@import url("https://evil.example/a.css"); @import 'b.css'; body { background: url(https://t.example/p.gif); width: expression(alert(1)); } .x { color: red }</style><div style="background-image: url('https://t.example/x.png'); color: blue; width: expression(alert(1)); behavior: url(x.htc)">t</div><p style="background:u\72l(https://t.example/e.gif)">e</p>"#).html;
        let lower = out.to_lowercase();
        assert!(!lower.contains("@import"), "{out}");
        assert!(!lower.contains("url("), "{out}");
        assert!(!lower.contains("expression"), "{out}");
        assert!(!lower.contains("t.example"), "{out}");
        assert!(!lower.contains("behavior"), "{out}");
        assert!(lower.contains("color: red"), "{out}");
        assert!(lower.contains("color: blue"), "{out}");
    }

    #[test]
    fn overlay_positioning_removed() {
        let html = r#"<style>.cover { position: fixed; top: 0; left: 0; width: 100%; height: 100%; z-index: 99999; color: red }
.s{position:sticky}.a{POSITION : Absolute !important;background:#fff}.r{position:relative}
div.position:hover { color: green } --position: fixed; .v { position: var(--p) }</style><a class="cover" href="https://phish.example/" style="position:fixed;inset:0;z-index:2147483647;display:block">Click</a><div style="position: relative; z-index: 5; margin: 4px">r</div><p style="position:static">s</p><span style="font-weight:bold; position:-webkit-sticky">w</span>"#;
        let out = clean(html).html;
        let lower = out.to_lowercase();
        for bad in ["fixed", "sticky", "absolute", "z-index", "var(--p)"] {
            assert!(!lower.replace("--position: fixed", "").contains(bad), "{bad} left in {out}");
        }
        // Everything else stays.
        for good in ["top: 0", "width: 100%", "color: red", "background:#fff", "position:relative", "position: relative", "margin: 4px", "position:static", "display:block", "inset:0", "font-weight:bold", "div.position:hover { color: green }"] {
            assert!(out.contains(good), "{good} missing in {out}");
        }
        assert!(out.contains("https://phish.example/"), "the link itself is kept: {out}");
    }

    #[test]
    fn overlay_filter_on_plain_declarations() {
        assert_eq!(sanitize_css("position:fixed"), "");
        assert_eq!(sanitize_css("color:red;position:absolute;margin:0"), "color:red;margin:0");
        assert_eq!(sanitize_css("z-index:1;"), "");
        assert_eq!(sanitize_css("position: relative"), "position: relative");
        assert_eq!(sanitize_css("x{position:fixed}y{z-index:3;color:blue}"), "x{}y{color:blue}");
        assert_eq!(sanitize_css("transition-position:fixed;my-z-index:2"), "transition-position:fixed;my-z-index:2");
    }

    #[test]
    fn style_block_cannot_break_out() {
        let out = clean("<style>p{color:red}</style ><style>a{}</style><p>x</p>").html;
        assert!(out.starts_with("<style>p{color:red}\na{}</style>"), "{out}");
        let out = clean("<style>x{}<\\/style><script>alert(1)</script></style>").html;
        assert!(!out.contains("<script"), "{out}");
    }

    #[test]
    fn cid_images_rewritten() {
        let mut cid_urls = HashMap::new();
        cid_urls.insert("logo@x".to_owned(), "/api/v1/webmail/messages/7/attachments/2?folder=INBOX&inline=1".to_owned());
        let out = sanitize_html(r#"<img src="cid:Logo@x"><img src="cid:missing@x">"#, &Options { allow_remote: false, cid_urls, image_proxy: None });
        assert!(out.html.contains(r#"src="/api/v1/webmail/messages/7/attachments/2?folder=INBOX&amp;inline=1""#), "{}", out.html);
        assert!(!out.html.contains("cid:"), "{}", out.html);
        assert!(!out.remote_images_blocked);
    }

    #[test]
    fn remote_images_blocked_unless_allowed() {
        let html = r#"<img src="https://tracker.example/p.gif"><table background="http://t.example/bg.jpg"><tr><td>x</td></tr></table>"#;
        let blocked = clean(html);
        assert!(blocked.remote_images_blocked);
        assert!(!blocked.html.contains("tracker.example"), "{}", blocked.html);
        assert!(!blocked.html.contains("t.example"), "{}", blocked.html);
        assert!(blocked.html.contains(PLACEHOLDER_IMAGE));

        let allowed = sanitize_html(html, &Options { allow_remote: true, cid_urls: HashMap::new(), image_proxy: None });
        assert!(!allowed.remote_images_blocked);
        assert!(allowed.html.contains("https://tracker.example/p.gif"));

        let none = clean("<p>no images</p>");
        assert!(!none.remote_images_blocked);
    }

    #[test]
    fn remote_images_go_through_the_proxy() {
        let key = super::super::image_proxy::derive_key("k");
        let links = super::super::image_proxy::Links::new(&key, "me@example.com", 1_800_000_000);
        let html = r#"<img src="https://tracker.example/p.gif?id=7"><img src="//cdn.example/a.png"><table background="http://t.example/bg.jpg"><tr><td>x</td></tr></table><img src="data:image/png;base64,iVBORw0KGgo="><img src="ftp://x.example/a.png">"#;
        let shown = sanitize_html(html, &Options { allow_remote: true, cid_urls: HashMap::new(), image_proxy: Some(links.clone()) });
        assert!(!shown.remote_images_blocked);
        for direct in ["tracker.example", "cdn.example", "t.example", "ftp:"] {
            assert!(!shown.html.contains(direct), "{direct} loaded directly: {}", shown.html);
        }
        assert_eq!(shown.html.matches("/api/v1/webmail/image-proxy?u=").count(), 3, "{}", shown.html);
        assert!(shown.html.contains("data:image/png;base64,iVBORw0KGgo="), "inline data images stay");
        // The proxied URL decodes back to the original (scheme-relative → https).
        let src = shown.html.split("src=\"").nth(2).unwrap().split('"').next().unwrap().replace("&amp;", "&");
        let q: HashMap<String, String> = url::Url::parse(&format!("http://h{src}")).unwrap().query_pairs().into_owned().collect();
        let back = super::super::image_proxy::verify(&key, &q["u"], &q["e"], &q["m"], &q["s"], 1_800_000_000).unwrap();
        assert_eq!(back.as_str(), "https://cdn.example/a.png");
        // Blocked: placeholder and the flag, no proxy link.
        let blocked = sanitize_html(html, &Options { allow_remote: false, cid_urls: HashMap::new(), image_proxy: Some(links) });
        assert!(blocked.remote_images_blocked);
        assert!(!blocked.html.contains("image-proxy"), "{}", blocked.html);
        assert!(blocked.html.contains(PLACEHOLDER_IMAGE));
    }

    #[test]
    fn links_open_in_new_tab_without_referrer() {
        let out = clean(r#"<a href="https://example.com/">x</a><a href="/relative">r</a>"#).html;
        assert!(out.contains(r#"target="_blank""#), "{out}");
        assert!(out.contains(r#"rel="noopener noreferrer""#), "{out}");
        assert!(!out.contains("/relative"), "{out}");
    }

    #[test]
    fn title_text_dropped() {
        let out = clean("<html><head><title>Secret title</title></head><body><p>Body</p></body></html>").html;
        assert!(!out.contains("Secret title"), "{out}");
        assert!(out.contains("Body"));
    }
}
