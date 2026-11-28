//! MIME helpers: BODYSTRUCTURE walking, body-part selection, transfer and
//! charset decoding, header parsing and list previews.

use async_imap::imap_proto::types::{BodyContentCommon, BodyContentSinglePart, BodyStructure, ContentEncoding};
use mail_parser::{HeaderValue, MessageParser};
use serde::Serialize;

use super::imap::Addr;

/// Characters of text shown as a list preview.
pub const PREVIEW_CHARS: usize = 140;

/// A non-multipart part of a message, addressed by its IMAP part path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leaf {
    /// IMAP part path (`1`, `2.1`, ...).
    pub path: String,
    /// Lowercase `type/subtype`.
    pub mime_type: String,
    /// Content-Type parameters (keys lowercased).
    pub params: Vec<(String, String)>,
    /// Content-ID without angle brackets.
    pub cid: Option<String>,
    /// Lowercase disposition (`inline`, `attachment`).
    pub disposition: Option<String>,
    /// Content-Disposition parameters (keys lowercased).
    pub disp_params: Vec<(String, String)>,
    /// Lowercase transfer encoding.
    pub encoding: String,
    /// Encoded size in octets.
    pub octets: u32,
}

impl Leaf {
    /// Decoded filename from Content-Disposition or Content-Type `name`.
    #[must_use]
    pub fn filename(&self) -> Option<String> {
        param_value(&self.disp_params, "filename")
            .or_else(|| param_value(&self.params, "name"))
            .map(|n| sanitize_filename(&n))
            .filter(|n| !n.is_empty())
    }

    /// Charset parameter, lowercased.
    #[must_use]
    pub fn charset(&self) -> Option<String> {
        self.params.iter().find(|(k, _)| k == "charset").map(|(_, v)| v.to_ascii_lowercase())
    }

    /// True when the part is meant as a file, not as message text.
    #[must_use]
    pub fn is_attachment(&self) -> bool {
        self.disposition.as_deref() == Some("attachment") || self.filename().is_some()
    }

    /// Approximate decoded size.
    #[must_use]
    pub fn decoded_size(&self) -> u64 {
        if self.encoding == "base64" {
            u64::from(self.octets) * 3 / 4
        } else {
            u64::from(self.octets)
        }
    }
}

fn params_of(p: &async_imap::imap_proto::types::BodyParams<'_>) -> Vec<(String, String)> {
    p.as_ref()
        .map(|v| v.iter().map(|(k, v)| (k.to_ascii_lowercase(), v.to_string())).collect())
        .unwrap_or_default()
}

fn encoding_name(e: &ContentEncoding<'_>) -> String {
    match e {
        ContentEncoding::SevenBit => "7bit".to_owned(),
        ContentEncoding::EightBit => "8bit".to_owned(),
        ContentEncoding::Binary => "binary".to_owned(),
        ContentEncoding::Base64 => "base64".to_owned(),
        ContentEncoding::QuotedPrintable => "quoted-printable".to_owned(),
        ContentEncoding::Other(o) => o.to_ascii_lowercase(),
    }
}

fn make_leaf(common: &BodyContentCommon<'_>, other: &BodyContentSinglePart<'_>, path: &str) -> Leaf {
    Leaf {
        path: path.to_owned(),
        mime_type: format!("{}/{}", common.ty.ty, common.ty.subtype).to_ascii_lowercase(),
        params: params_of(&common.ty.params),
        cid: other
            .id
            .as_ref()
            .map(|id| id.trim().trim_start_matches('<').trim_end_matches('>').to_owned())
            .filter(|s| !s.is_empty()),
        disposition: common.disposition.as_ref().map(|d| d.ty.to_ascii_lowercase()),
        disp_params: common.disposition.as_ref().map(|d| params_of(&d.params)).unwrap_or_default(),
        encoding: encoding_name(&other.transfer_encoding),
        octets: other.octets,
    }
}

fn child_path(path: &str, i: usize) -> String {
    if path.is_empty() {
        (i + 1).to_string()
    } else {
        format!("{path}.{}", i + 1)
    }
}

fn leaf_path(path: &str) -> &str {
    if path.is_empty() { "1" } else { path }
}

/// All leaves in document order (message/rfc822 parts are not entered).
#[must_use]
pub fn leaves(bs: &BodyStructure<'_>) -> Vec<Leaf> {
    fn walk(bs: &BodyStructure<'_>, path: &str, out: &mut Vec<Leaf>) {
        match bs {
            BodyStructure::Multipart { bodies, .. } => {
                for (i, b) in bodies.iter().enumerate() {
                    walk(b, &child_path(path, i), out);
                }
            }
            BodyStructure::Basic { common, other, .. }
            | BodyStructure::Text { common, other, .. }
            | BodyStructure::Message { common, other, .. } => out.push(make_leaf(common, other, leaf_path(path))),
        }
    }
    let mut out = Vec::new();
    walk(bs, "", &mut out);
    out
}

#[derive(Default)]
struct Pick {
    text: Vec<String>,
    html: Vec<String>,
}

const MAX_BODY_PARTS: usize = 8;

/// Part paths that make up the message text: `(text/plain parts, text/html parts)`.
#[must_use]
pub fn body_parts(bs: &BodyStructure<'_>) -> (Vec<String>, Vec<String>) {
    fn choose(bs: &BodyStructure<'_>, path: &str) -> Pick {
        match bs {
            BodyStructure::Text { common, other, .. } => {
                let leaf = make_leaf(common, other, leaf_path(path));
                if leaf.is_attachment() {
                    return Pick::default();
                }
                match leaf.mime_type.as_str() {
                    "text/plain" => Pick { text: vec![leaf.path], html: vec![] },
                    "text/html" => Pick { text: vec![], html: vec![leaf.path] },
                    _ => Pick::default(),
                }
            }
            BodyStructure::Basic { .. } | BodyStructure::Message { .. } => Pick::default(),
            BodyStructure::Multipart { common, bodies, .. } => {
                let sub = common.ty.subtype.to_ascii_lowercase();
                let picks: Vec<Pick> = bodies.iter().enumerate().map(|(i, b)| choose(b, &child_path(path, i))).collect();
                match sub.as_str() {
                    "alternative" => {
                        let text = picks.iter().find(|p| !p.text.is_empty()).map(|p| p.text.clone()).unwrap_or_default();
                        let html = picks.iter().rev().find(|p| !p.html.is_empty()).map(|p| p.html.clone()).unwrap_or_default();
                        Pick { text, html }
                    }
                    "related" | "signed" | "encrypted" => picks.into_iter().next().unwrap_or_default(),
                    _ => {
                        let mut out = Pick::default();
                        for p in picks {
                            out.text.extend(p.text);
                            out.html.extend(p.html);
                        }
                        out
                    }
                }
            }
        }
    }
    let mut p = choose(bs, "");
    p.text.truncate(MAX_BODY_PARTS);
    p.html.truncate(MAX_BODY_PARTS);
    (p.text, p.html)
}

/// Whether the list should show a paperclip.
#[must_use]
pub fn has_attachments(bs: &BodyStructure<'_>) -> bool {
    let (text, html) = body_parts(bs);
    leaves(bs).iter().any(|l| {
        if text.contains(&l.path) || html.contains(&l.path) {
            return false;
        }
        // Inline images referenced from HTML are not attachments.
        let inline_image = l.mime_type.starts_with("image/") && l.cid.is_some() && l.disposition.as_deref() != Some("attachment");
        !inline_image
    })
}

/// `1`, `2.1.3`: digits separated by dots, bounded.
#[must_use]
pub fn valid_part_path(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 32
        && p.split('.').all(|s| !s.is_empty() && s.len() <= 4 && s.bytes().all(|b| b.is_ascii_digit()) && s != "0")
}

// ── Decoding ───────────────────────────────────────────────────────────

/// Undo a Content-Transfer-Encoding.
#[must_use]
pub fn decode_transfer(encoding: &str, data: &[u8]) -> Vec<u8> {
    match encoding {
        "base64" => mail_parser::decoders::base64::base64_decode(data).unwrap_or_else(|| lenient_base64(data)),
        "quoted-printable" => mail_parser::decoders::quoted_printable::quoted_printable_decode(data).unwrap_or_else(|| data.to_vec()),
        _ => data.to_vec(),
    }
}

fn lenient_base64(data: &[u8]) -> Vec<u8> {
    use base64::Engine;
    let clean: Vec<u8> = data.iter().copied().filter(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/')).collect();
    let usable = clean.len() / 4 * 4;
    base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(&clean[..usable])
        .unwrap_or_default()
}

/// Bytes in `charset` → UTF-8 (unknown charsets decode lossily).
#[must_use]
pub fn decode_charset(charset: Option<&str>, bytes: &[u8]) -> String {
    let cs = charset.unwrap_or("utf-8").trim().trim_matches('"').to_ascii_lowercase();
    if matches!(cs.as_str(), "utf-8" | "utf8" | "us-ascii" | "ascii" | "") {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    match mail_parser::decoders::charsets::map::charset_decoder(cs.as_bytes()) {
        Some(f) => f(bytes),
        None => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// A body part (transfer-encoded bytes as fetched) → text.
#[must_use]
pub fn decode_text_part(leaf: &Leaf, raw: &[u8]) -> String {
    let bytes = decode_transfer(&leaf.encoding, raw);
    decode_charset(leaf.charset().as_deref(), &bytes)
}

/// Decode RFC 2047 encoded-words in a header value.
#[must_use]
pub fn decode_words(value: &str) -> String {
    if !value.contains("=?") {
        return value.to_owned();
    }
    let raw = format!("Subject: {}\r\n\r\n", value.replace(['\r', '\n'], " "));
    MessageParser::default()
        .parse_headers(raw.as_bytes())
        .and_then(|m| m.subject().map(str::to_owned))
        .unwrap_or_else(|| value.to_owned())
}

/// A parameter value with RFC 2231 (`name*`, `name*0*`, ...) and RFC 2047 decoding.
fn param_value(params: &[(String, String)], name: &str) -> Option<String> {
    let star = format!("{name}*");
    if let Some((_, v)) = params.iter().find(|(k, _)| *k == star) {
        return Some(decode_2231(v, true));
    }
    let mut segments: Vec<(u32, bool, &str)> = params
        .iter()
        .filter_map(|(k, v)| {
            let rest = k.strip_prefix(&star)?;
            let (num, encoded) = match rest.strip_suffix('*') {
                Some(n) => (n, true),
                None => (rest, false),
            };
            Some((num.parse::<u32>().ok()?, encoded, v.as_str()))
        })
        .collect();
    if !segments.is_empty() {
        segments.sort_by_key(|s| s.0);
        // The charset prefix only appears on the first encoded segment.
        let mut charset: Option<String> = None;
        let mut bytes = Vec::new();
        for (i, (_, encoded, v)) in segments.iter().enumerate() {
            if *encoded {
                let v = if i == 0 {
                    let mut it = v.splitn(3, '\'');
                    match (it.next(), it.next(), it.next()) {
                        (Some(cs), Some(_lang), Some(rest)) => {
                            charset = Some(cs.to_owned());
                            rest
                        }
                        _ => v,
                    }
                } else {
                    v
                };
                bytes.extend(percent_decode(v));
            } else {
                bytes.extend_from_slice(v.as_bytes());
            }
        }
        return Some(decode_charset(charset.as_deref(), &bytes));
    }
    params.iter().find(|(k, _)| k == name).map(|(_, v)| decode_words(v))
}

fn decode_2231(v: &str, with_charset: bool) -> String {
    let mut it = v.splitn(3, '\'');
    match (with_charset, it.next(), it.next(), it.next()) {
        (true, Some(cs), Some(_), Some(rest)) => decode_charset(Some(cs), &percent_decode(rest)),
        _ => String::from_utf8_lossy(&percent_decode(v)).into_owned(),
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

/// A filename safe for Content-Disposition and file systems: no path
/// separators, control characters or quotes.
#[must_use]
pub fn sanitize_filename(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '"' | '\\' | '/'))
        .take(200)
        .collect();
    let cleaned = cleaned.trim().trim_start_matches('.').to_owned();
    cleaned
}

// ── Headers ────────────────────────────────────────────────────────────

fn addrs(a: Option<&mail_parser::Address<'_>>) -> Vec<Addr> {
    a.map(|a| {
        a.iter()
            .filter_map(|x| {
                let address = x.address()?.trim().to_owned();
                if address.is_empty() {
                    return None;
                }
                let name = x.name().map(|n| n.trim().to_owned()).filter(|n| !n.is_empty() && *n != address);
                Some(Addr { name, address })
            })
            .collect()
    })
    .unwrap_or_default()
}

fn first_addr(a: Option<&mail_parser::Address<'_>>) -> Option<Addr> {
    addrs(a).into_iter().next()
}

fn message_ids(v: &HeaderValue<'_>) -> Vec<String> {
    let list: Vec<String> = match v {
        HeaderValue::Text(t) => vec![t.to_string()],
        HeaderValue::TextList(l) => l.iter().map(|t| t.to_string()).collect(),
        _ => Vec::new(),
    };
    list.into_iter()
        .map(|id| id.trim().trim_start_matches('<').trim_end_matches('>').to_owned())
        .filter(|id| !id.is_empty() && !id.contains(['\r', '\n', '<', '>', ' ']))
        .map(|id| format!("<{id}>"))
        .collect()
}

/// Headers the list needs.
pub struct SummaryHeaders {
    pub subject: String,
    pub from: Option<Addr>,
    pub to: Vec<Addr>,
    pub date: Option<String>,
    pub preview: String,
    pub multipart_mixed: bool,
}

/// Parse the HEADER.FIELDS block plus the first bytes of the body.
#[must_use]
pub fn parse_summary_headers(header: &[u8], text_start: &[u8]) -> SummaryHeaders {
    let mut raw = Vec::with_capacity(header.len() + text_start.len() + 4);
    raw.extend_from_slice(header);
    if !header.ends_with(b"\r\n\r\n") && !header.ends_with(b"\n\n") {
        raw.extend_from_slice(b"\r\n");
    }
    raw.extend_from_slice(text_start);
    let parser = MessageParser::default();
    let Some(m) = parser.parse(&raw) else {
        return SummaryHeaders {
            subject: String::new(),
            from: None,
            to: Vec::new(),
            date: None,
            preview: String::new(),
            multipart_mixed: false,
        };
    };
    let multipart_mixed = mail_parser::MimeHeaders::is_content_type(m.root_part(), "multipart", "mixed");
    SummaryHeaders {
        subject: m.subject().unwrap_or_default().to_owned(),
        from: first_addr(m.from()),
        to: addrs(m.to()),
        date: m.date().map(mail_parser::DateTime::to_rfc3339),
        preview: m.body_preview(PREVIEW_CHARS * 2).map(|p| normalize_preview(&p)).unwrap_or_default(),
        multipart_mixed,
    }
}

/// Collapse whitespace and cut to [`PREVIEW_CHARS`] characters.
#[must_use]
pub fn normalize_preview(s: &str) -> String {
    let mut out = String::new();
    let mut count = 0;
    let mut last_space = true;
    for c in s.chars() {
        if count >= PREVIEW_CHARS {
            break;
        }
        if c.is_whitespace() || c.is_control() {
            if !last_space {
                out.push(' ');
                count += 1;
                last_space = true;
            }
        } else {
            out.push(c);
            count += 1;
            last_space = false;
        }
    }
    out.trim_end().to_owned()
}

/// Spam verdict from Rspamd / SpamAssassin headers.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SpamInfo {
    pub score: Option<f64>,
    pub is_spam: bool,
}

/// SPF / DKIM / DMARC results from Authentication-Results.
#[derive(Debug, Clone, Default, Serialize)]
pub struct AuthInfo {
    pub spf: Option<String>,
    pub dkim: Option<String>,
    pub dmarc: Option<String>,
}

/// Parsed message headers for the reading pane.
pub struct HeaderInfo {
    pub subject: String,
    pub from: Option<Addr>,
    pub to: Vec<Addr>,
    pub cc: Vec<Addr>,
    pub bcc: Vec<Addr>,
    pub reply_to: Vec<Addr>,
    pub date: Option<String>,
    pub message_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    pub list_unsubscribe: Option<String>,
    pub spam: SpamInfo,
    pub auth: AuthInfo,
}

/// Parse a full header block.
#[must_use]
pub fn parse_headers(header: &[u8]) -> HeaderInfo {
    let parser = MessageParser::default();
    let m = parser.parse_headers(header);
    let Some(m) = m else {
        return HeaderInfo {
            subject: String::new(),
            from: None,
            to: vec![],
            cc: vec![],
            bcc: vec![],
            reply_to: vec![],
            date: None,
            message_id: None,
            in_reply_to: None,
            references: vec![],
            list_unsubscribe: None,
            spam: SpamInfo::default(),
            auth: AuthInfo::default(),
        };
    };
    let raw = |name: &str| m.header_raw(name).map(|v| v.trim().to_owned());
    HeaderInfo {
        subject: m.subject().unwrap_or_default().to_owned(),
        from: first_addr(m.from()),
        to: addrs(m.to()),
        cc: addrs(m.cc()),
        bcc: addrs(m.bcc()),
        reply_to: addrs(m.reply_to()),
        date: m.date().map(mail_parser::DateTime::to_rfc3339),
        message_id: m
            .message_id()
            .map(|id| id.trim().trim_start_matches('<').trim_end_matches('>').to_owned())
            .filter(|id| !id.is_empty() && !id.contains(['\r', '\n', ' ']))
            .map(|id| format!("<{id}>")),
        in_reply_to: message_ids(m.in_reply_to()).into_iter().next(),
        references: message_ids(m.references()),
        list_unsubscribe: raw("List-Unsubscribe").and_then(|v| pick_unsubscribe(&v)),
        spam: spam_info(
            raw("X-Spam-Status").as_deref(),
            raw("X-Spamd-Result").as_deref(),
            raw("X-Spam-Score").as_deref(),
            raw("X-Spam").as_deref().or(raw("X-Spam-Flag").as_deref()),
        ),
        auth: auth_info(m.header_values("Authentication-Results").filter_map(|v| v.as_text()).collect::<Vec<_>>().join("; ").as_str()),
    }
}

/// The https (else mailto) target of a List-Unsubscribe header.
#[must_use]
pub fn pick_unsubscribe(v: &str) -> Option<String> {
    let urls: Vec<&str> = v
        .split(',')
        .filter_map(|p| {
            let p = p.trim();
            p.strip_prefix('<')?.strip_suffix('>')
        })
        .map(str::trim)
        .collect();
    urls.iter()
        .find(|u| u.starts_with("https://"))
        .or_else(|| urls.iter().find(|u| u.to_ascii_lowercase().starts_with("mailto:")))
        .map(|u| (*u).chars().filter(|c| !c.is_control() && !c.is_whitespace()).collect())
}

fn spam_info(status: Option<&str>, spamd: Option<&str>, score: Option<&str>, flag: Option<&str>) -> SpamInfo {
    let mut info = SpamInfo::default();
    if let Some(f) = flag {
        info.is_spam = f.trim().to_ascii_lowercase().starts_with("yes");
    }
    if let Some(s) = status {
        let lower = s.to_ascii_lowercase();
        if lower.trim_start().starts_with("yes") {
            info.is_spam = true;
        }
        if let Some(i) = lower.find("score=") {
            info.score = lower[i + 6..].split(|c: char| !(c.is_ascii_digit() || c == '.' || c == '-')).next().and_then(|n| n.parse().ok());
        }
    }
    if info.score.is_none() {
        if let Some(s) = spamd {
            // "default: False [3.40 / 15.00]; ..."
            if let Some(i) = s.find('[') {
                info.score = s[i + 1..].split(|c: char| !(c.is_ascii_digit() || c == '.' || c == '-')).next().and_then(|n| n.parse().ok());
            }
            if s.to_ascii_lowercase().contains("default: true") {
                info.is_spam = true;
            }
        }
    }
    if info.score.is_none() {
        info.score = score.and_then(|s| s.trim().parse().ok());
    }
    info
}

fn auth_info(v: &str) -> AuthInfo {
    let find = |key: &str| -> Option<String> {
        let lower = v.to_ascii_lowercase();
        let needle = format!("{key}=");
        let mut start = 0;
        while let Some(i) = lower[start..].find(&needle) {
            let at = start + i;
            let boundary = at == 0 || !lower.as_bytes()[at - 1].is_ascii_alphanumeric();
            if boundary {
                let val: String = lower[at + needle.len()..].chars().take_while(char::is_ascii_alphanumeric).collect();
                if !val.is_empty() {
                    return Some(val);
                }
            }
            start = at + needle.len();
        }
        None
    };
    AuthInfo { spf: find("spf"), dkim: find("dkim"), dmarc: find("dmarc") }
}

/// html → plain text (for messages with only an HTML body).
#[must_use]
pub fn html_to_text(html: &str) -> String {
    mail_parser::decoders::html::html_to_text(html)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_from_multipart_start() {
        let header = b"From: \"Alice\" <alice@example.com>\r\nTo: bob@example.com\r\nSubject: =?UTF-8?B?SMOpbGxv?=\r\nDate: Tue, 1 Oct 2024 10:00:00 +0200\r\nContent-Type: multipart/alternative; boundary=\"b1\"\r\n\r\n";
        let text = b"--b1\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nHi Bob,\r\n\r\nthe   report is =C3=A0 la carte.\r\n--b1\r\nContent-Type: text/html\r\n\r\n<p>Hi";
        let s = parse_summary_headers(header, text);
        assert_eq!(s.subject, "Héllo");
        assert_eq!(s.from, Some(Addr { name: Some("Alice".into()), address: "alice@example.com".into() }));
        assert_eq!(s.to.len(), 1);
        assert!(s.date.as_deref().unwrap().starts_with("2024-10-01T10:00:00"));
        assert_eq!(s.preview, "Hi Bob, the report is à la carte.");
        assert!(!s.multipart_mixed);
    }

    #[test]
    fn preview_is_bounded_and_html_stripped() {
        let header = b"Subject: x\r\nContent-Type: text/html\r\n\r\n";
        let body = format!("<html><body><p>{}</p></body></html>", "word ".repeat(100));
        let s = parse_summary_headers(header, body.as_bytes());
        assert!(s.preview.chars().count() <= PREVIEW_CHARS);
        assert!(s.preview.starts_with("word word"));
        assert!(!s.preview.contains('<'));
    }

    #[test]
    fn rfc2231_and_2047_filenames() {
        let leaf = |disp: Vec<(&str, &str)>, ct: Vec<(&str, &str)>| Leaf {
            path: "2".into(),
            mime_type: "application/pdf".into(),
            params: ct.into_iter().map(|(a, b)| (a.into(), b.into())).collect(),
            cid: None,
            disposition: Some("attachment".into()),
            disp_params: disp.into_iter().map(|(a, b)| (a.into(), b.into())).collect(),
            encoding: "base64".into(),
            octets: 400,
        };
        assert_eq!(leaf(vec![("filename*", "utf-8''na%C3%AFve%20file.pdf")], vec![]).filename().unwrap(), "naïve file.pdf");
        assert_eq!(
            leaf(vec![("filename*0*", "utf-8''part%C3%A9"), ("filename*1", "_two.pdf")], vec![]).filename().unwrap(),
            "parté_two.pdf"
        );
        assert_eq!(leaf(vec![], vec![("name", "=?UTF-8?Q?r=C3=A9sum=C3=A9.pdf?=")]).filename().unwrap(), "résumé.pdf");
        assert_eq!(leaf(vec![("filename", "../../etc/passwd")], vec![]).filename().unwrap(), "passwd");
        assert_eq!(leaf(vec![], vec![]).decoded_size(), 300);
    }

    #[test]
    fn transfer_and_charset_decoding() {
        assert_eq!(decode_transfer("base64", b"SGVs\r\nbG8="), b"Hello");
        assert_eq!(decode_transfer("quoted-printable", b"a=3Db=\r\nc"), b"a=bc");
        assert_eq!(decode_charset(Some("iso-8859-1"), &[0x63, 0x61, 0x66, 0xe9]), "café");
        assert_eq!(decode_charset(None, "ok".as_bytes()), "ok");
    }

    #[test]
    fn part_paths() {
        assert!(valid_part_path("1"));
        assert!(valid_part_path("2.1.3"));
        assert!(!valid_part_path("0"));
        assert!(!valid_part_path("1..2"));
        assert!(!valid_part_path("1.HEADER"));
        assert!(!valid_part_path("1]"));
        assert!(!valid_part_path(""));
    }

    #[test]
    fn spam_auth_unsubscribe() {
        let h = b"Subject: x\r\nX-Spamd-Result: default: False [3.40 / 15.00];\r\nAuthentication-Results: mx.example.com; dkim=pass header.d=a.com; spf=softfail smtp.mailfrom=a.com; dmarc=none\r\nList-Unsubscribe: <mailto:u@a.com?subject=unsub>, <https://a.com/u?x=1>\r\nMessage-ID: <abc@a.com>\r\nReferences: <r1@a.com> <r2@a.com>\r\nIn-Reply-To: <r2@a.com>\r\n\r\n";
        let info = parse_headers(h);
        assert_eq!(info.spam.score, Some(3.4));
        assert!(!info.spam.is_spam);
        assert_eq!(info.auth.dkim.as_deref(), Some("pass"));
        assert_eq!(info.auth.spf.as_deref(), Some("softfail"));
        assert_eq!(info.auth.dmarc.as_deref(), Some("none"));
        assert_eq!(info.list_unsubscribe.as_deref(), Some("https://a.com/u?x=1"));
        assert_eq!(info.message_id.as_deref(), Some("<abc@a.com>"));
        assert_eq!(info.in_reply_to.as_deref(), Some("<r2@a.com>"));
        assert_eq!(info.references, vec!["<r1@a.com>".to_owned(), "<r2@a.com>".to_owned()]);
        let spam = parse_headers(b"X-Spam: Yes\r\n\r\n");
        assert!(spam.spam.is_spam);
    }
}
