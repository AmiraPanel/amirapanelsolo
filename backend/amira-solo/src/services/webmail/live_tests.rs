//! Live checks against a real Dovecot/Postfix (ignored by default).
//!
//! ```text
//! WM_LIVE_IMAP_PORT=11143 WM_LIVE_SMTP_PORT=11587 WM_LIVE_SIEVE_PORT=14190 \
//! WM_LIVE_USER=alice@example.com WM_LIVE_PEER=bob@example.com WM_LIVE_PASS=... \
//! WM_LIVE_MASTER_PASS=... cargo test -p amira-solo --lib webmail::live -- --ignored --nocapture
//! ```
//! Ports are usually an SSH tunnel to the mail server's loopback services.

use std::sync::Arc;
use std::time::Duration;

use super::compose::{self, ComposeBody, FilePart, RecipientInput};
use super::imap::{self, ListFilter};
use super::{sieve, Webmail};
use crate::config::WebmailConfig;

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| panic!("set {k}"))
}

fn cfg() -> WebmailConfig {
    let mut c: WebmailConfig = toml::from_str(&format!("master_password = \"{}\"", env("WM_LIVE_MASTER_PASS"))).unwrap();
    c.imap_port = env("WM_LIVE_IMAP_PORT").parse().unwrap();
    c.smtp_port = env("WM_LIVE_SMTP_PORT").parse().unwrap();
    c.sieve_port = env("WM_LIVE_SIEVE_PORT").parse().unwrap();
    c.upload_dir = std::env::temp_dir().join("wm-live-uploads").display().to_string();
    c
}

macro_rules! op {
    ($pool:expr, $key:expr, $mb:expr, |$c:ident| $body:expr) => {{
        let mut lease = $pool.lease($key, $mb).await.expect("lease");
        let r = {
            let $c = lease.conn();
            $body.await
        };
        lease.done(r)
    }};
}

#[tokio::test]
#[ignore = "needs a live mail server (see module docs)"]
async fn live_end_to_end() {
    let cfg = cfg();
    let user = env("WM_LIVE_USER");
    let peer = env("WM_LIVE_PEER");
    let pass = env("WM_LIVE_PASS");

    // Password check as the user, both ways.
    assert!(imap::verify_password(&cfg, &user, &pass, Some("127.0.0.1")).await.unwrap(), "good password accepted");
    assert!(!imap::verify_password(&cfg, &user, "definitely-wrong", None).await.unwrap(), "bad password refused");

    let wm = Webmail::from_config(Some(&cfg)).expect("webmail runtime");
    let key_a = vec![1u8; 32];
    let key_b = vec![2u8; 32];

    // Folders + roles, created on first login.
    op!(wm.pool, &key_a, &user, |c| imap::ensure_standard_folders(c)).unwrap();
    let folders = op!(wm.pool, &key_a, &user, |c| imap::list_folders(c, true)).unwrap();
    println!("folders: {:?}", folders.iter().map(|f| (&f.path, f.special_use, f.total, f.unread)).collect::<Vec<_>>());
    for role in ["inbox", "sent", "drafts", "trash", "junk"] {
        assert!(folders.iter().any(|f| f.special_use == Some(role)), "{role} present");
    }

    // Folder create / rename / delete with a non-ASCII name.
    op!(wm.pool, &key_a, &user, |c| imap::create_folder(c, "Prüfung")).unwrap();
    op!(wm.pool, &key_a, &user, |c| imap::rename_folder(c, "Prüfung", "Prüfung 2")).unwrap();
    let f = op!(wm.pool, &key_a, &user, |c| imap::find_folder(c, "Prüfung 2")).unwrap();
    assert!(f.is_some(), "renamed folder listed");
    op!(wm.pool, &key_a, &user, |c| imap::delete_folder(c, "Prüfung 2")).unwrap();

    // IDLE on bob's INBOX picks the delivery up (started before sending).
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    let idle = tokio::spawn(imap::idle_loop(Arc::clone(&wm.cfg), peer.clone(), None, tx));
    let first = tokio::time::timeout(Duration::from_secs(15), rx.recv()).await.expect("initial idle event").expect("event");
    println!("idle initial unread {first}");

    // Send alice → bob with HTML and an attachment through submission (master SASL).
    let subject = format!("wm live {}", uuid::Uuid::new_v4().simple());
    let body = ComposeBody {
        to: vec![RecipientInput::Text(format!("Bob <{peer}>"))],
        subject: subject.clone(),
        html: "<p>Hello <b>Bob</b> — <img src=\"https://tracker.example/p.gif\"></p>".into(),
        ..Default::default()
    };
    let v = compose::validate(&body, false).unwrap();
    let files = vec![FilePart { filename: "notes ü.bin".into(), content_type: "application/octet-stream".into(), data: vec![0u8, 1, 2, 13, 10, 255, 254] }];
    let built = compose::build(&v, &user, "Alice Live", &files, false).unwrap();
    compose::submit(&wm.cfg, &wm.smtp_master_state, &user, &built).await.expect("submit");
    println!("smtp master state: {}", wm.smtp_master_state.load(std::sync::atomic::Ordering::Relaxed));
    let sent = op!(wm.pool, &key_a, &user, |c| imap::role_folder(c, "sent")).unwrap();
    op!(wm.pool, &key_a, &user, |c| imap::append(c, &sent, "(\\Seen)", &built.stored_bytes, None)).unwrap();

    // Draft save + replace.
    let draft_v = compose::validate(&ComposeBody { subject: "draft".into(), ..Default::default() }, true).unwrap();
    let d = compose::build(&draft_v, &user, "", &[], true).unwrap();
    let drafts = op!(wm.pool, &key_a, &user, |c| imap::role_folder(c, "drafts")).unwrap();
    let d_uid = op!(wm.pool, &key_a, &user, |c| imap::append(c, &drafts, "(\\Draft \\Seen)", &d.stored_bytes, Some(&d.message_id))).unwrap();
    println!("draft uid {d_uid:?}");
    assert!(d_uid.is_some(), "draft uid found by Message-ID");
    op!(wm.pool, &key_a, &user, |c| imap::expunge_uids(c, &drafts, &[d_uid.unwrap()])).unwrap();

    // Wait for delivery to bob.
    let mut found = None;
    for _ in 0..30 {
        let (total, list) = op!(wm.pool, &key_b, &peer, |c| imap::list_messages(c, "INBOX", 1, 50, Some(&subject), None, true)).unwrap();
        if total > 0 {
            found = Some(list[0].clone());
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let summary = found.expect("message delivered to peer");
    println!("summary: {}", serde_json::to_string(&summary).unwrap());
    assert_eq!(summary.subject, subject);
    assert_eq!(summary.from.address, user);
    assert!(summary.has_attachments);
    assert!(summary.preview.contains("Hello Bob"), "preview {}", summary.preview);
    let ev = tokio::time::timeout(Duration::from_secs(30), rx.recv()).await.expect("idle change event").expect("event");
    println!("idle unread after delivery {ev}");
    drop(rx);
    let _ = tokio::time::timeout(Duration::from_secs(5), idle).await;

    // Non-ASCII search goes as a LITERAL+ and must not break the command.
    op!(wm.pool, &key_b, &peer, |c| imap::list_messages(c, "INBOX", 1, 10, Some("Grüße \"x\""), None, false)).unwrap();

    // Filters and sorting.
    let (unread_total, _) = op!(wm.pool, &key_b, &peer, |c| imap::list_messages(c, "INBOX", 1, 10, None, Some(ListFilter::Unread), true)).unwrap();
    assert!(unread_total >= 1);

    // Full message, attachment, raw.
    let m = op!(wm.pool, &key_b, &peer, |c| imap::fetch_message(c, "INBOX", summary.uid)).unwrap().expect("message");
    assert_eq!(m.html_parts.len(), 1);
    assert_eq!(m.text_parts.len(), 1);
    let html = super::mime::decode_text_part(&m.html_parts[0].0, &m.html_parts[0].1);
    let clean = super::sanitize::sanitize_html(&html, &super::sanitize::Options::default());
    assert!(clean.remote_images_blocked);
    assert!(clean.html.contains("<b>Bob</b>"));
    let att = m.leaves.iter().find(|l| l.filename().as_deref() == Some("notes ü.bin")).expect("attachment leaf");
    let (_, data) = op!(wm.pool, &key_b, &peer, |c| imap::fetch_part(c, "INBOX", summary.uid, &att.path)).unwrap().expect("part");
    assert_eq!(data, vec![0u8, 1, 2, 13, 10, 255, 254]);
    let raw = op!(wm.pool, &key_b, &peer, |c| imap::fetch_raw(c, "INBOX", summary.uid)).unwrap().expect("raw");
    assert!(String::from_utf8_lossy(&raw).contains(&subject));

    // Flags, move to Junk and back, delete to Trash, expunge from Trash.
    op!(wm.pool, &key_b, &peer, |c| imap::store_flags(c, "INBOX", &[summary.uid], &["\\Seen", "\\Flagged"], &[])).unwrap();
    let junk = op!(wm.pool, &key_b, &peer, |c| imap::role_folder(c, "junk")).unwrap();
    op!(wm.pool, &key_b, &peer, |c| imap::move_messages(c, "INBOX", &[summary.uid], &junk)).unwrap();
    let (jt, jl) = op!(wm.pool, &key_b, &peer, |c| imap::list_messages(c, &junk, 1, 50, Some(&subject), None, true)).unwrap();
    assert_eq!(jt, 1);
    assert!(jl[0].flags.flagged && jl[0].flags.seen);
    op!(wm.pool, &key_b, &peer, |c| imap::delete_messages(c, &junk, &[jl[0].uid])).unwrap();
    let (jt, _) = op!(wm.pool, &key_b, &peer, |c| imap::list_messages(c, &junk, 1, 50, Some(&subject), None, true)).unwrap();
    assert_eq!(jt, 0, "delete from Junk expunges");

    // Quota (Dovecot without the quota plugin reports none).
    let q = op!(wm.pool, &key_b, &peer, |c| imap::quota(c)).unwrap();
    println!("quota: {q:?}");

    // Vacation over ManageSieve with the master user.
    let vac = sieve::Vacation { enabled: true, subject: "Away".into(), body: "Back Monday.".into(), start_date: None, end_date: Some("2099-01-01".into()) };
    sieve::set_vacation(&wm.cfg, &peer, &vac).await.expect("set vacation");
    let got = sieve::get_vacation(&wm.cfg, &peer).await.expect("get vacation");
    assert_eq!(got, vac);
    let off = sieve::Vacation { enabled: false, ..vac.clone() };
    sieve::set_vacation(&wm.cfg, &peer, &off).await.unwrap();
    assert!(!sieve::get_vacation(&wm.cfg, &peer).await.unwrap().enabled);

    wm.pool.drop_session(&key_a);
    wm.pool.drop_session(&key_b);
}
