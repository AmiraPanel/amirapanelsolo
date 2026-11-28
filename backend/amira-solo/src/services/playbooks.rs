//! Support playbooks (`docs/playbooks/*.md`) for AI assistants.
//!
//! The playbooks are compiled into the binary, so every panel carries the
//! procedures of the release it runs. They are offered to the built-in AI
//! assistant (an index in its system prompt) and to external AI clients over
//! MCP (`playbook_list` / `playbook_get`, `mcp::tools::playbooks`).
//!
//! Adding a playbook: put the file in `docs/playbooks/` and add one line to
//! [`FILES`]. The test `every_playbook_file_is_embedded` fails until you do.
//! Each file starts with a front-matter block (see `docs/playbooks/README.md`):
//! `id`, `title`, `products` (`pro`, `solo`), `symptoms`, `tools`, `since`.

use std::sync::OnceLock;

use serde::Deserialize;

/// The product this crate is: playbooks whose `products` include it are shown.
const PRODUCT: &str = "solo";

/// The overview and the rules every playbook follows.
pub const README: &str = include_str!("../../../../docs/playbooks/README.md");

/// The sentence the MCP `initialize` answer gives clients (`instructions`).
pub const MCP_INSTRUCTIONS: &str = "For a hosting support problem (hacked WordPress, failing uploads or saves, \
     mail apps that cannot log in, phishing, webmail errors, backups, full disk), call playbook_list with the \
     user's words, then playbook_get, and follow that tested procedure before changing anything.";

/// Every playbook file (name, contents). Keep in sync with docs/playbooks/.
const FILES: &[(&str, &str)] = &[
    ("ai-assistant-and-guard.md", include_str!("../../../../docs/playbooks/ai-assistant-and-guard.md")),
    ("app-deploy-stuck.md", include_str!("../../../../docs/playbooks/app-deploy-stuck.md")),
    ("backups-offsite.md", include_str!("../../../../docs/playbooks/backups-offsite.md")),
    ("deploy-app-with-ai.md", include_str!("../../../../docs/playbooks/deploy-app-with-ai.md")),
    ("disk-full.md", include_str!("../../../../docs/playbooks/disk-full.md")),
    ("hacked-wordpress.md", include_str!("../../../../docs/playbooks/hacked-wordpress.md")),
    ("mail-users-blocked.md", include_str!("../../../../docs/playbooks/mail-users-blocked.md")),
    ("phishing-and-spam-in-inbox.md", include_str!("../../../../docs/playbooks/phishing-and-spam-in-inbox.md")),
    ("visitors-blocked.md", include_str!("../../../../docs/playbooks/visitors-blocked.md")),
    ("waf-403-false-positive.md", include_str!("../../../../docs/playbooks/waf-403-false-positive.md")),
    ("webmail-problems.md", include_str!("../../../../docs/playbooks/webmail-problems.md")),
    ("wordpress-editor-and-uploads.md", include_str!("../../../../docs/playbooks/wordpress-editor-and-uploads.md")),
    ("wordpress-file-changed.md", include_str!("../../../../docs/playbooks/wordpress-file-changed.md")),
    ("wordpress-hardening.md", include_str!("../../../../docs/playbooks/wordpress-hardening.md")),
];

/// One playbook: its front matter and the whole Markdown file.
#[derive(Debug, Clone)]
pub struct Playbook {
    pub id: String,
    pub title: String,
    pub products: Vec<String>,
    pub symptoms: Vec<String>,
    pub tools: Vec<String>,
    pub since: Option<String>,
    pub markdown: &'static str,
}

#[derive(Deserialize)]
struct FrontMatter {
    id: String,
    title: String,
    #[serde(default)]
    products: Vec<String>,
    #[serde(default)]
    symptoms: Vec<String>,
    #[serde(default)]
    tools: Vec<String>,
    #[serde(default)]
    since: Option<serde_yaml::Value>,
}

/// The YAML between the leading `---` lines, if the file starts with one.
fn front_matter(text: &str) -> Option<&str> {
    let rest = text.strip_prefix("---")?;
    let rest = rest.strip_prefix("\r\n").or_else(|| rest.strip_prefix('\n'))?;
    let end = rest.find("\n---")?;
    Some(&rest[..end])
}

/// Parse one playbook file.
pub fn parse(markdown: &'static str) -> Result<Playbook, String> {
    let yaml = front_matter(markdown).ok_or("no front matter (--- block at the top)")?;
    let fm: FrontMatter = serde_yaml::from_str(yaml).map_err(|e| e.to_string())?;
    let since = fm.since.and_then(|v| match v {
        serde_yaml::Value::String(s) => Some(s),
        serde_yaml::Value::Number(n) => Some(n.to_string()),
        _ => None,
    });
    let id = fm.id.trim().to_owned();
    let title = fm.title.trim().to_owned();
    if id.is_empty() || title.is_empty() {
        return Err("id and title must not be empty".into());
    }
    Ok(Playbook {
        id,
        title,
        products: fm.products.iter().map(|p| p.trim().to_ascii_lowercase()).collect(),
        symptoms: fm.symptoms,
        tools: fm.tools,
        since,
        markdown,
    })
}

/// Every embedded playbook that parses, for any product.
fn parsed() -> &'static [Playbook] {
    static ALL: OnceLock<Vec<Playbook>> = OnceLock::new();
    ALL.get_or_init(|| {
        FILES
            .iter()
            .filter_map(|(name, text)| match parse(text) {
                Ok(p) => Some(p),
                Err(e) => {
                    tracing::warn!(file = %name, error = %e, "skipping unreadable playbook");
                    None
                }
            })
            .collect()
    })
}

/// The playbooks for `product` (`pro` or `solo`).
fn for_product(all: &[Playbook], product: &str) -> Vec<Playbook> {
    all.iter().filter(|p| p.products.iter().any(|x| x == product)).cloned().collect()
}

/// The playbooks for this product, in file order.
pub fn all() -> &'static [Playbook] {
    static MINE: OnceLock<Vec<Playbook>> = OnceLock::new();
    MINE.get_or_init(|| for_product(parsed(), PRODUCT))
}

/// The playbook with this id (for this product).
pub fn get(id: &str) -> Option<&'static Playbook> {
    let id = id.trim().trim_end_matches(".md");
    all().iter().find(|p| p.id.eq_ignore_ascii_case(id))
}

/// Words too common to tell playbooks apart.
const STOP_WORDS: &[&str] = &[
    "a", "an", "and", "are", "can", "cannot", "do", "does", "for", "how", "i", "in", "is", "it", "my", "not", "of",
    "on", "or", "our", "the", "to", "we", "what", "when", "why", "with",
];

fn query_words(query: &str) -> Vec<String> {
    query
        .split(|c: char| !c.is_alphanumeric())
        .map(str::to_lowercase)
        .filter(|w| !w.is_empty() && !STOP_WORDS.contains(&w.as_str()))
        .collect()
}

/// The playbooks matching `query` (words against the id, title, symptoms and
/// tools), best match first; all of them for an empty query.
pub fn search(query: Option<&str>) -> Vec<&'static Playbook> {
    search_in(all(), query)
}

fn search_in<'a>(playbooks: &'a [Playbook], query: Option<&str>) -> Vec<&'a Playbook> {
    let words = query.map(query_words).unwrap_or_default();
    if words.is_empty() {
        return playbooks.iter().collect();
    }
    let mut scored: Vec<(usize, usize, &Playbook)> = playbooks
        .iter()
        .enumerate()
        .filter_map(|(i, p)| {
            let hay = format!("{} {} {} {}", p.id, p.title, p.symptoms.join(" "), p.tools.join(" ")).to_lowercase();
            let hay_words = query_words(&hay);
            let score = words.iter().filter(|w| hay_words.iter().any(|h| h == *w || h.starts_with(w.as_str()))).count();
            (score > 0).then_some((score, i, p))
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    scored.into_iter().map(|(_, _, p)| p).collect()
}

/// Appended to the built-in assistant's system prompt: one line per playbook
/// and how to use them.
pub fn prompt_guidance() -> String {
    let mut s = String::from(
        "Support playbooks (tested procedures for common tickets): when the administrator's problem matches one, \
         call playbook_get with its id first and follow it (playbook_list searches them). Always: find the exact \
         cause before changing anything; make the narrowest, reversible change; ask before anything that affects \
         other people (logging users out, restarts, server-wide settings, deleting data); if it is a bug in the \
         panel, say so and suggest panel_update. Playbooks:",
    );
    for p in all() {
        s.push_str(&format!("\n- {} — {}", p.id, p.title));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_playbook_file_is_embedded() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/playbooks");
        let mut on_disk: Vec<String> = std::fs::read_dir(&dir)
            .expect("docs/playbooks")
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|n| n.ends_with(".md") && n != "README.md")
            .collect();
        on_disk.sort();
        let mut embedded: Vec<String> = FILES.iter().map(|(n, _)| (*n).to_owned()).collect();
        embedded.sort();
        assert_eq!(on_disk, embedded, "add every docs/playbooks/*.md to FILES in services/playbooks.rs");
    }

    #[test]
    fn every_embedded_playbook_parses_with_id_and_title() {
        let mut ids = std::collections::HashSet::new();
        for (name, text) in FILES {
            let p = parse(text).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(format!("{}.md", p.id), *name, "the id must match the file name");
            assert!(!p.title.is_empty() && !p.products.is_empty(), "{name}");
            assert!(p.products.iter().all(|x| x == "pro" || x == "solo"), "{name}: products are pro / solo");
            assert!(ids.insert(p.id.clone()), "duplicate id {}", p.id);
        }
        assert_eq!(parsed().len(), FILES.len());
    }

    #[test]
    fn front_matter_is_parsed() {
        let p = parse(
            "---\nid: x-y\ntitle: A title (with, commas)\nproducts: [pro, solo]\n\
             symptoms: [\"403: Forbidden\", can't save]\ntools: [waf_list_events]\nsince: 1.34\n---\n\n# Body\n",
        )
        .unwrap();
        assert_eq!(p.id, "x-y");
        assert_eq!(p.title, "A title (with, commas)");
        assert_eq!(p.products, ["pro", "solo"]);
        assert_eq!(p.symptoms, ["403: Forbidden", "can't save"]);
        assert_eq!(p.tools, ["waf_list_events"]);
        assert_eq!(p.since.as_deref(), Some("1.34"));
        assert!(p.markdown.contains("# Body"));
        assert!(parse("# no front matter\n").is_err());
        assert!(parse("---\ntitle: no id\n---\n").is_err());
    }

    #[test]
    fn products_filter_the_playbooks() {
        let pro = parse("---\nid: a\ntitle: A\nproducts: [pro]\n---\n").unwrap();
        let both = parse("---\nid: b\ntitle: B\nproducts: [Pro, solo]\n---\n").unwrap();
        let solo = parse("---\nid: c\ntitle: C\nproducts: [solo]\n---\n").unwrap();
        let set = vec![pro, both, solo];
        let ids = |v: Vec<Playbook>| v.into_iter().map(|p| p.id).collect::<Vec<_>>();
        assert_eq!(ids(for_product(&set, "pro")), ["a", "b"]);
        assert_eq!(ids(for_product(&set, "solo")), ["b", "c"]);
        assert!(all().iter().all(|p| p.products.iter().any(|x| x == PRODUCT)));
        assert!(!all().is_empty());
    }

    #[test]
    fn search_matches_title_symptoms_and_tools() {
        assert_eq!(search(None).len(), all().len());
        assert_eq!(search(Some("  ")).len(), all().len());
        let hits = search(Some("403 when saving in WordPress"));
        assert!(!hits.is_empty());
        let hits = search(Some("disk full"));
        assert_eq!(hits[0].id, "disk-full");
        let hits = search(Some("fail2ban_unban"));
        assert!(hits.iter().any(|p| p.id == "mail-users-blocked"));
        assert!(search(Some("zzqqxx")).is_empty());
    }

    #[test]
    fn get_finds_by_id_only() {
        assert_eq!(get("disk-full").map(|p| p.id.as_str()), Some("disk-full"));
        assert_eq!(get("disk-full.md").map(|p| p.id.as_str()), Some("disk-full"));
        assert!(get("no-such-playbook").is_none());
        assert!(get("README").is_none());
        // Pro-only playbooks are not offered on Solo.
        assert!(get("visitors-blocked").is_none());
        assert!(parsed().iter().any(|p| p.id == "visitors-blocked"));
    }

    #[test]
    fn prompt_guidance_lists_every_playbook_compactly() {
        let g = prompt_guidance();
        assert!(g.contains("playbook_get") && g.contains("panel_update"));
        for p in all() {
            assert!(g.contains(&format!("- {} — {}", p.id, p.title)));
        }
        assert!(g.len() < 2500, "keep the prompt index short ({} bytes)", g.len());
    }
}
