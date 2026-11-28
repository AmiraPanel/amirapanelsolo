//! Compose: request validation, MIME building and submission.
//!
//! Every header is produced by lettre's builder, and CR / LF are refused in
//! any address, name, subject or message id before that, so a compose
//! request cannot add headers. The `From` is always the session's mailbox
//! with its display name; the request has no way to set it.

use std::time::{Duration, SystemTime};

use lettre::message::header::{ContentTransferEncoding, ContentType};
use lettre::message::{Attachment, Body, Mailbox, MultiPart, SinglePart};
use lettre::transport::smtp::authentication::{Credentials, Mechanism};
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::{Address, AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde::Deserialize;

use super::{WmError, LOG_TARGET};
use crate::config::WebmailConfig;

/// Most recipients (to + cc + bcc) in one message.
pub const MAX_RECIPIENTS: usize = 100;
/// Longest subject accepted.
pub const MAX_SUBJECT_CHARS: usize = 500;
/// Largest HTML body accepted.
pub const MAX_HTML_BYTES: usize = 5 * 1024 * 1024;

/// A recipient as sent by the client: `"Name <a@b>"`, `"a@b"` or `{name, address}`.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum RecipientInput {
    Text(String),
    Object {
        #[serde(default)]
        name: Option<String>,
        #[serde(alias = "email")]
        address: String,
    },
}

/// `references` as a header string or a list of ids.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum References {
    One(String),
    Many(Vec<String>),
}

/// An attachment of another message to forward.
#[derive(Debug, Clone, Deserialize)]
pub struct ForwardRef {
    pub folder: String,
    pub uid: u32,
    pub part: String,
}

/// Compose body (POST /send, POST /drafts).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ComposeBody {
    #[serde(default)]
    pub to: Vec<RecipientInput>,
    #[serde(default)]
    pub cc: Vec<RecipientInput>,
    #[serde(default)]
    pub bcc: Vec<RecipientInput>,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub html: String,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub attachments: Vec<String>,
    #[serde(default)]
    pub forward_attachments: Vec<ForwardRef>,
    #[serde(default)]
    pub in_reply_to: Option<String>,
    #[serde(default)]
    pub references: Option<References>,
    #[serde(default)]
    pub reply_to_uid: Option<u32>,
    #[serde(default)]
    pub reply_folder: Option<String>,
    #[serde(default)]
    pub draft_uid: Option<u32>,
}

/// A validated recipient.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipient {
    pub name: Option<String>,
    pub address: String,
}

/// A file to attach.
#[derive(Debug, Clone)]
pub struct FilePart {
    pub filename: String,
    pub content_type: String,
    pub data: Vec<u8>,
}

fn has_line_break(s: &str) -> bool {
    s.contains(['\r', '\n', '\0'])
}

/// `local@domain` with an ASCII local part and a valid (IDN-capable) domain.
#[must_use]
pub fn is_plain_address(e: &str) -> bool {
    ascii_address(e).is_some()
}

/// Address in SMTP form: ASCII local part, IDNA domain.
#[must_use]
pub fn ascii_address(e: &str) -> Option<String> {
    let e = e.trim();
    if e.len() > 254 || has_line_break(e) {
        return None;
    }
    let (local, domain) = e.rsplit_once('@')?;
    if local.is_empty()
        || local.len() > 64
        || !local.is_ascii()
        || local.bytes().any(|b| b.is_ascii_control() || b == b' ' || br#"<>()[],;:"\@"#.contains(&b))
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
    {
        return None;
    }
    let domain = domain.trim_end_matches('.');
    let domain = if domain.is_ascii() {
        domain.to_ascii_lowercase()
    } else {
        match url::Host::parse(domain) {
            Ok(url::Host::Domain(d)) => d,
            _ => return None,
        }
    };
    let labels_ok = domain.contains('.')
        && domain.split('.').all(|l| {
            !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    labels_ok.then(|| format!("{local}@{domain}"))
}

/// Parse one recipient. Line breaks anywhere fail the whole request.
pub fn parse_recipient(input: &RecipientInput) -> Result<Recipient, WmError> {
    let (name, addr) = match input {
        RecipientInput::Object { name, address } => (name.clone().unwrap_or_default(), address.clone()),
        RecipientInput::Text(t) => {
            if has_line_break(t) {
                return Err(WmError::bad_request("Line breaks are not allowed in addresses"));
            }
            let t = t.trim();
            match (t.rfind('<'), t.ends_with('>')) {
                (Some(i), true) => (t[..i].trim().trim_matches('"').trim().to_owned(), t[i + 1..t.len() - 1].to_owned()),
                _ => (String::new(), t.to_owned()),
            }
        }
    };
    if has_line_break(&name) || has_line_break(&addr) {
        return Err(WmError::bad_request("Line breaks are not allowed in addresses"));
    }
    let address = ascii_address(&addr).ok_or_else(|| WmError::bad_request(format!("Invalid address: {}", addr.trim())))?;
    let name = name.trim().to_owned();
    if name.chars().count() > 200 || name.chars().any(char::is_control) {
        return Err(WmError::bad_request("Recipient name is too long"));
    }
    Ok(Recipient { name: (!name.is_empty()).then_some(name), address })
}

/// Message ids `<x@y>`; anything else is refused.
fn parse_msg_id(s: &str) -> Result<String, WmError> {
    let s = s.trim();
    if has_line_break(s) {
        return Err(WmError::bad_request("Line breaks are not allowed in message ids"));
    }
    let inner = s.trim_start_matches('<').trim_end_matches('>');
    if inner.is_empty() || inner.len() > 250 || !inner.contains('@') || inner.chars().any(|c| c.is_whitespace() || c.is_control() || c == '<' || c == '>') {
        return Err(WmError::bad_request("Invalid message id"));
    }
    Ok(format!("<{inner}>"))
}

/// In-Reply-To and References for a reply to a message with `orig_id` and
/// `orig_refs`.
#[must_use]
pub fn reply_headers(orig_id: Option<&str>, orig_refs: &[String]) -> (Option<String>, Vec<String>) {
    let Some(id) = orig_id.and_then(|i| parse_msg_id(i).ok()) else {
        return (None, orig_refs.to_vec());
    };
    let mut refs: Vec<String> = orig_refs.iter().filter_map(|r| parse_msg_id(r).ok()).collect();
    if !refs.contains(&id) {
        refs.push(id.clone());
    }
    // Keep the first and the most recent references (RFC 5322 3.6.4 advice).
    if refs.len() > 20 {
        let first = refs[0].clone();
        let tail: Vec<String> = refs[refs.len() - 19..].to_vec();
        refs = std::iter::once(first).chain(tail).collect();
    }
    (Some(id), refs)
}

/// A validated compose request.
#[derive(Debug, Clone)]
pub struct Validated {
    pub to: Vec<Recipient>,
    pub cc: Vec<Recipient>,
    pub bcc: Vec<Recipient>,
    pub subject: String,
    pub html: String,
    pub text: String,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
}

impl Validated {
    /// Every envelope recipient.
    #[must_use]
    pub fn all_recipients(&self) -> Vec<&Recipient> {
        self.to.iter().chain(&self.cc).chain(&self.bcc).collect()
    }
}

/// Validate a compose body. Drafts may have no (or partly typed)
/// recipients: invalid ones are dropped instead of refused.
pub fn validate(body: &ComposeBody, for_draft: bool) -> Result<Validated, WmError> {
    let parse_list = |list: &[RecipientInput]| -> Result<Vec<Recipient>, WmError> {
        let mut out = Vec::new();
        for r in list {
            match parse_recipient(r) {
                Ok(p) => {
                    if !out.iter().any(|x: &Recipient| x.address == p.address) {
                        out.push(p);
                    }
                }
                Err(e) if for_draft && e.message.starts_with("Invalid address") => {}
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    };
    let to = parse_list(&body.to)?;
    let cc = parse_list(&body.cc)?;
    let bcc = parse_list(&body.bcc)?;
    let count = to.len() + cc.len() + bcc.len();
    if count > MAX_RECIPIENTS {
        return Err(WmError::bad_request(format!("At most {MAX_RECIPIENTS} recipients")));
    }
    if count == 0 && !for_draft {
        return Err(WmError::bad_request("Add at least one recipient"));
    }
    if has_line_break(&body.subject) {
        return Err(WmError::bad_request("Line breaks are not allowed in the subject"));
    }
    let subject = body.subject.trim().to_owned();
    if subject.chars().count() > MAX_SUBJECT_CHARS || subject.chars().any(char::is_control) {
        return Err(WmError::bad_request("Subject is too long"));
    }
    if body.html.len() > MAX_HTML_BYTES || body.text.as_ref().is_some_and(|t| t.len() > MAX_HTML_BYTES) {
        return Err(WmError::bad_request("Message is too long"));
    }
    let html = if body.html.trim().is_empty() { String::new() } else { super::sanitize::sanitize_outgoing(&body.html) };
    let text = match body.text.as_deref() {
        Some(t) if !t.trim().is_empty() => t.replace("\r\n", "\n"),
        _ if !html.is_empty() => super::mime::html_to_text(&html),
        _ => String::new(),
    };
    let in_reply_to = body.in_reply_to.as_deref().filter(|s| !s.trim().is_empty()).map(parse_msg_id).transpose()?;
    let references = match &body.references {
        None => Vec::new(),
        Some(References::One(s)) => {
            if has_line_break(s) {
                return Err(WmError::bad_request("Line breaks are not allowed in message ids"));
            }
            s.split_whitespace().map(parse_msg_id).collect::<Result<_, _>>()?
        }
        Some(References::Many(v)) => v.iter().map(|s| parse_msg_id(s)).collect::<Result<_, _>>()?,
    };
    if references.len() > 100 {
        return Err(WmError::bad_request("Too many references"));
    }
    Ok(Validated { to, cc, bcc, subject, html, text, in_reply_to, references })
}

fn mailbox(name: Option<&str>, address: &str) -> Result<Mailbox, WmError> {
    let addr: Address = address.parse().map_err(|_| WmError::bad_request(format!("Invalid address: {address}")))?;
    Ok(Mailbox::new(name.filter(|n| !n.trim().is_empty()).map(str::to_owned), addr))
}

/// Built message: the bytes to submit (no Bcc header), the copy for Sent /
/// Drafts (with Bcc), and its Message-ID.
pub struct Built {
    pub transport_bytes: Vec<u8>,
    pub stored_bytes: Vec<u8>,
    pub message_id: String,
    pub envelope_from: String,
    pub envelope_to: Vec<String>,
}

/// Build the message as `from_address` (the session mailbox).
pub fn build(
    v: &Validated,
    from_address: &str,
    from_name: &str,
    files: &[FilePart],
    for_draft: bool,
) -> Result<Built, WmError> {
    let from = mailbox(Some(from_name).filter(|n| !has_line_break(n)), from_address)?;
    let domain = from_address.rsplit_once('@').map_or("localhost", |(_, d)| d);
    let message_id = format!("<{}.webmail@{domain}>", uuid::Uuid::new_v4().simple());
    let date = SystemTime::now();

    let make = |keep_bcc: bool| -> Result<Message, WmError> {
        let mut b = Message::builder()
            .from(from.clone())
            .subject(v.subject.clone())
            .date(date)
            .message_id(Some(message_id.clone()))
            .user_agent("Amira Webmail".to_owned());
        for r in &v.to {
            b = b.to(mailbox(r.name.as_deref(), &r.address)?);
        }
        for r in &v.cc {
            b = b.cc(mailbox(r.name.as_deref(), &r.address)?);
        }
        for r in &v.bcc {
            b = b.bcc(mailbox(r.name.as_deref(), &r.address)?);
        }
        if let Some(irt) = &v.in_reply_to {
            b = b.in_reply_to(irt.clone());
        }
        if !v.references.is_empty() {
            b = b.references(v.references.join(" "));
        }
        if keep_bcc {
            b = b.keep_bcc();
        }
        if v.all_recipients().is_empty() {
            // Drafts without recipients still need an envelope to build.
            let me: Address = from_address.parse().map_err(|_| WmError::bad_request("Invalid mailbox address"))?;
            b = b.envelope(lettre::address::Envelope::new(Some(me.clone()), vec![me]).map_err(WmError::internal)?);
        }
        let text_part = SinglePart::plain(v.text.clone());
        let body = if v.html.is_empty() {
            MultiPart::mixed().singlepart(text_part)
        } else {
            MultiPart::mixed().multipart(MultiPart::alternative().singlepart(text_part).singlepart(SinglePart::html(v.html.clone())))
        };
        let body = files.iter().try_fold(body, |acc, f| -> Result<MultiPart, WmError> {
            let ct = ContentType::parse(&f.content_type).unwrap_or(ContentType::parse("application/octet-stream").map_err(WmError::internal)?);
            Ok(acc.singlepart(Attachment::new(f.filename.clone()).body(attachment_body(&f.data)?, ct)))
        })?;
        // A single text part needs no multipart wrapper.
        let message = if files.is_empty() && v.html.is_empty() {
            b.singlepart(SinglePart::plain(v.text.clone()))
        } else if files.is_empty() {
            b.multipart(MultiPart::alternative().singlepart(SinglePart::plain(v.text.clone())).singlepart(SinglePart::html(v.html.clone())))
        } else {
            b.multipart(body)
        };
        message.map_err(|e| WmError::bad_request(format!("Could not build the message: {e}")))
    };

    let stored = make(true)?;
    let (transport_bytes, envelope_to) = if for_draft {
        (Vec::new(), Vec::new())
    } else {
        let m = make(false)?;
        let to = m.envelope().to().iter().map(ToString::to_string).collect();
        (m.formatted(), to)
    };
    Ok(Built {
        transport_bytes,
        stored_bytes: stored.formatted(),
        message_id,
        envelope_from: from_address.to_owned(),
        envelope_to,
    })
}

/// Attachment bytes, always base64: a 7bit / quoted-printable part has its
/// line endings rewritten to CRLF on the way (SMTP, IMAP APPEND), so an
/// LF-only text file would come back altered. Base64 keeps every byte.
fn attachment_body(data: &[u8]) -> Result<Body, WmError> {
    Body::new_with_encoding(data.to_vec(), ContentTransferEncoding::Base64)
        .map_err(|_| WmError::internal("base64 attachment encoding refused"))
}

// ── Submission ─────────────────────────────────────────────────────────

const SMTP_UNKNOWN: u8 = 0;
const SMTP_MASTER_OK: u8 = 1;
const SMTP_MASTER_REFUSED: u8 = 2;

/// Submit a built message. Uses submission with the Dovecot master-user
/// SASL login; if that login is refused, falls back (for the life of the
/// process) to the local `sendmail -f <mailbox>`.
pub async fn submit(cfg: &WebmailConfig, state: &std::sync::atomic::AtomicU8, mailbox: &str, built: &Built) -> Result<(), WmError> {
    use std::sync::atomic::Ordering;
    if state.load(Ordering::Relaxed) != SMTP_MASTER_REFUSED {
        match submit_smtp(cfg, mailbox, built).await {
            Ok(()) => {
                state.store(SMTP_MASTER_OK, Ordering::Relaxed);
                return Ok(());
            }
            Err(SmtpFailure::AuthRefused(msg)) => {
                tracing::warn!(target: LOG_TARGET, error = %msg, "submission refused the webmail master login; using local sendmail");
                state.store(SMTP_MASTER_REFUSED, Ordering::Relaxed);
            }
            Err(SmtpFailure::Rejected(msg)) => {
                return Err(WmError::new(axum::http::StatusCode::UNPROCESSABLE_ENTITY, format!("The mail server refused the message: {msg}"), "rejected"));
            }
            Err(SmtpFailure::Unavailable(msg)) => {
                if state.load(Ordering::Relaxed) == SMTP_UNKNOWN {
                    tracing::warn!(target: LOG_TARGET, error = %msg, "submission unavailable; trying local sendmail");
                } else {
                    return Err(WmError::mail_unavailable(format!("The mail server is not reachable: {msg}")));
                }
            }
        }
    }
    submit_sendmail(mailbox, built).await
}

enum SmtpFailure {
    AuthRefused(String),
    Rejected(String),
    Unavailable(String),
}

async fn submit_smtp(cfg: &WebmailConfig, mailbox: &str, built: &Built) -> Result<(), SmtpFailure> {
    let host = cfg.smtp_host.trim_matches(['[', ']']).to_owned();
    let loopback = super::stream::is_loopback(&host);
    let tls = TlsParameters::builder(host.clone())
        .dangerous_accept_invalid_certs(loopback)
        .dangerous_accept_invalid_hostnames(loopback)
        .build()
        .map_err(|e| SmtpFailure::Unavailable(e.to_string()))?;
    let transport = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host)
        .port(cfg.smtp_port)
        .tls(Tls::Required(tls))
        .credentials(Credentials::new(format!("{mailbox}*{}", cfg.master_user), cfg.master_password.clone()))
        .authentication(vec![Mechanism::Plain])
        .timeout(Some(Duration::from_secs(60)))
        .build();
    let from: Address = built.envelope_from.parse().map_err(|_| SmtpFailure::Rejected("invalid sender".to_owned()))?;
    let to: Vec<Address> = built
        .envelope_to
        .iter()
        .map(|a| a.parse())
        .collect::<Result<_, _>>()
        .map_err(|_| SmtpFailure::Rejected("invalid recipient".to_owned()))?;
    let envelope = lettre::address::Envelope::new(Some(from), to).map_err(|e| SmtpFailure::Rejected(e.to_string()))?;
    match transport.send_raw(&envelope, &built.transport_bytes).await {
        Ok(_) => Ok(()),
        Err(e) => {
            let code = e.status().map(|c| c.to_string()).unwrap_or_default();
            let msg = e.to_string();
            if code == "535" || code == "534" || code == "530" {
                Err(SmtpFailure::AuthRefused(msg))
            } else if e.is_permanent() {
                Err(SmtpFailure::Rejected(clean_smtp_text(&msg)))
            } else {
                Err(SmtpFailure::Unavailable(msg))
            }
        }
    }
}

fn clean_smtp_text(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(300).collect()
}

async fn submit_sendmail(mailbox: &str, built: &Built) -> Result<(), WmError> {
    use tokio::io::AsyncWriteExt;
    let mut cmd = tokio::process::Command::new("/usr/sbin/sendmail");
    cmd.arg("-i").arg("-f").arg(mailbox).arg("--");
    for r in &built.envelope_to {
        cmd.arg(r);
    }
    let mut child = cmd
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| WmError::internal(format!("sendmail: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&built.transport_bytes).await.map_err(|e| WmError::internal(format!("sendmail stdin: {e}")))?;
    }
    let out = tokio::time::timeout(Duration::from_secs(60), child.wait_with_output())
        .await
        .map_err(|_| WmError::mail_unavailable("sendmail did not finish"))?
        .map_err(|e| WmError::internal(format!("sendmail: {e}")))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        tracing::error!(target: LOG_TARGET, error = %err.trim(), "sendmail failed");
        return Err(WmError::mail_unavailable("The message could not be queued"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(s: &str) -> RecipientInput {
        RecipientInput::Text(s.to_owned())
    }

    fn body() -> ComposeBody {
        ComposeBody {
            to: vec![text("Bob <bob@example.com>")],
            subject: "Hello".into(),
            html: "<p>Hi <b>Bob</b></p>".into(),
            ..Default::default()
        }
    }

    #[test]
    fn header_injection_refused() {
        let mut b = body();
        b.subject = "Hi\r\nBcc: victim@example.com".into();
        assert!(validate(&b, false).is_err());

        let mut b = body();
        b.to = vec![text("bob@example.com\r\nBcc: victim@example.com")];
        assert!(validate(&b, false).is_err());

        let mut b = body();
        b.to = vec![RecipientInput::Object { name: Some("Bob\nBcc: x@y.com".into()), address: "bob@example.com".into() }];
        assert!(validate(&b, false).is_err());

        let mut b = body();
        b.in_reply_to = Some("<a@b>\r\nX-Evil: 1".into());
        assert!(validate(&b, false).is_err());

        let mut b = body();
        b.references = Some(References::One("<a@b>\nX-Evil: 1".into()));
        assert!(validate(&b, false).is_err());
    }

    #[test]
    fn recipient_rules() {
        assert_eq!(
            parse_recipient(&text("\"Bob B\" <Bob@Example.COM>")).unwrap(),
            Recipient { name: Some("Bob B".into()), address: "Bob@example.com".into() }
        );
        assert!(parse_recipient(&text("not an address")).is_err());
        assert!(parse_recipient(&text("a@b")).is_err());
        assert_eq!(parse_recipient(&text("x@bücher.de")).unwrap().address, "x@xn--bcher-kva.de");
        let mut b = body();
        b.to = (0..101).map(|i| text(&format!("u{i}@example.com"))).collect();
        assert!(validate(&b, false).is_err(), "more than 100 recipients");
        let mut b = body();
        b.to.clear();
        assert!(validate(&b, false).is_err(), "send needs a recipient");
        assert!(validate(&b, true).is_ok(), "drafts may have none");
        b.to = vec![text("bob@")];
        assert!(validate(&b, true).unwrap().to.is_empty(), "drafts drop half-typed addresses");
    }

    #[test]
    fn from_is_forced_and_bcc_hidden_on_the_wire() {
        let mut b = body();
        b.bcc = vec![text("secret@example.com")];
        let v = validate(&b, false).unwrap();
        let built = build(&v, "me@example.org", "Me Myself", &[], false).unwrap();
        let wire = String::from_utf8_lossy(&built.transport_bytes);
        let stored = String::from_utf8_lossy(&built.stored_bytes);
        let from_line = wire.lines().find(|l| l.starts_with("From: ")).unwrap_or_default();
        assert!(from_line.contains("Me Myself") && from_line.ends_with("<me@example.org>"), "{wire}");
        assert!(!wire.contains("secret@example.com"), "Bcc must not be on the wire: {wire}");
        assert!(stored.contains("Bcc: secret@example.com"), "{stored}");
        assert!(built.envelope_to.contains(&"secret@example.com".to_owned()));
        assert!(built.envelope_to.contains(&"bob@example.com".to_owned()));
        assert_eq!(built.envelope_from, "me@example.org");
        assert!(wire.contains(&format!("Message-ID: {}", built.message_id)));
        assert!(wire.contains("multipart/alternative"));
    }

    #[test]
    fn reply_headers_and_attachments() {
        let (irt, refs) = reply_headers(Some("<orig@a.com>"), &["<root@a.com>".to_owned()]);
        assert_eq!(irt.as_deref(), Some("<orig@a.com>"));
        assert_eq!(refs, vec!["<root@a.com>".to_owned(), "<orig@a.com>".to_owned()]);
        let mut b = body();
        b.in_reply_to = irt;
        b.references = Some(References::Many(refs));
        let v = validate(&b, false).unwrap();
        let files = vec![FilePart { filename: "report.pdf".into(), content_type: "application/pdf".into(), data: b"%PDF-1.4".to_vec() }];
        let built = build(&v, "me@example.org", "", &files, false).unwrap();
        let wire = String::from_utf8_lossy(&built.transport_bytes);
        assert!(wire.contains("In-Reply-To: <orig@a.com>"), "{wire}");
        assert!(wire.contains("References: <root@a.com> <orig@a.com>"), "{wire}");
        assert!(wire.contains("multipart/mixed"));
        assert!(wire.contains("filename=\"report.pdf\""), "{wire}");
        assert!(wire.contains("From: me@example.org"), "{wire}");
    }

    /// The base64 body of the part whose headers mention `filename`.
    fn decoded_part(raw: &[u8], filename: &str) -> (String, Vec<u8>) {
        use base64::Engine;
        let text = String::from_utf8_lossy(raw).into_owned();
        let at = text.find(&format!("filename=\"{filename}\"")).expect("attachment part");
        // Headers of this part: from the boundary line before it to the blank line.
        let head_start = text[..at].rfind("\r\n--").map_or(0, |i| i + 2);
        let body_start = at + text[at..].find("\r\n\r\n").expect("part body") + 4;
        let headers = text[head_start..body_start].to_owned();
        let body_end = body_start + text[body_start..].find("\r\n--").expect("closing boundary");
        let b64: String = text[body_start..body_end].split_whitespace().collect();
        (headers, base64::engine::general_purpose::STANDARD.decode(b64).expect("base64 body"))
    }

    #[test]
    fn attachments_are_base64_and_byte_exact() {
        let v = validate(&body(), false).unwrap();
        let lf_text = b"line one\nline two\n\nno CR here\n".to_vec();
        let binary: Vec<u8> = (0u8..=255).collect();
        let files = vec![
            FilePart { filename: "notes.txt".into(), content_type: "text/plain".into(), data: lf_text.clone() },
            FilePart { filename: "blob.bin".into(), content_type: "application/octet-stream".into(), data: binary.clone() },
            // Forwarded parts arrive here the same way (gather_files).
            FilePart { filename: "fwd.csv".into(), content_type: "text/csv".into(), data: b"a,b\n1,2\n".to_vec() },
        ];
        let built = build(&v, "me@example.org", "", &files, false).unwrap();
        for raw in [&built.transport_bytes, &built.stored_bytes] {
            let (h, data) = decoded_part(raw, "notes.txt");
            assert!(h.contains("Content-Transfer-Encoding: base64"), "{h}");
            assert_eq!(data, lf_text, "LF-only text must survive unchanged");
            let (h, data) = decoded_part(raw, "blob.bin");
            assert!(h.contains("Content-Transfer-Encoding: base64"), "{h}");
            assert_eq!(data, binary);
            let (h, data) = decoded_part(raw, "fwd.csv");
            assert!(h.contains("Content-Transfer-Encoding: base64"), "{h}");
            assert_eq!(data, b"a,b\n1,2\n");
        }
    }

    #[test]
    fn draft_without_recipients_builds() {
        let mut b = body();
        b.to.clear();
        let v = validate(&b, true).unwrap();
        let built = build(&v, "me@example.org", "Me", &[], true).unwrap();
        assert!(built.transport_bytes.is_empty());
        assert!(String::from_utf8_lossy(&built.stored_bytes).contains("Subject: Hello"));
    }

    #[test]
    fn outgoing_html_is_sanitized() {
        let mut b = body();
        b.html = "<p>x</p><script>steal()</script>".into();
        let v = validate(&b, false).unwrap();
        assert_eq!(v.html, "<p>x</p>");
        assert!(v.text.contains('x'));
    }
}
