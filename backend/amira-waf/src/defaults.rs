//! The panel's default CRS exclusions, rendered just before
//! `Include .../crs-setup.conf` (Pro and Solo alike).
//!
//! Each one fixes a false positive seen on real sites (a production server,
//! 2026-10-23); the attacks seen in the same log stay blocked (tests below,
//! and a replay with libmodsecurity 3.0.12 + CRS 4.0.0).

/// `ctl:requestBodyProcessor=JSON` for JSON request bodies.
pub const JSON_BODY_RULE_ID: u32 = 1_000_010;

/// 400 for a body declared as JSON that does not parse.
pub const JSON_BODY_ERROR_RULE_ID: u32 = 1_000_011;

/// `tx.allowed_methods` with PUT, PATCH and DELETE.
pub const ALLOWED_METHODS_RULE_ID: u32 = 1_000_400;

/// SQLi/XSS rules skip password fields.
pub const PASSWORD_FIELDS_RULE_ID: u32 = 1_000_401;

/// WordPress REST saves with `X-HTTP-Method-Override` allowed on the sites
/// the panel knows as WordPress ([`render_wordpress_method_override`]).
pub const WORDPRESS_METHOD_OVERRIDE_RULE_ID: u32 = 1_000_402;

/// CRS 4.0's `tx.restricted_headers_basic` without `/x-http-method-override/`.
pub const RESTRICTED_HEADERS_BASIC_WITHOUT_OVERRIDE: &str =
    "/content-encoding/ /proxy/ /lock-token/ /content-range/ /if/ /x-http-method/ /x-method-override/";

/// WordPress REST saves (the block editor saves and trashes with `POST
/// /wp-json/wp/v2/posts/<id>` and `X-HTTP-Method-Override: PUT` or
/// `DELETE`; CRS 920450, restricted header, answered 403). For ANY site
/// (no list of WordPress hosts to keep in step with installs, clones,
/// restores and removals): a request whose
/// path is a REST path (`/wp-json/`, also below a folder) or that has a
/// `rest_route` argument in the query, AND whose override header is
/// exactly PUT, PATCH or DELETE, gets CRS's basic restricted-header list
/// without that one header (set before crs-setup.conf: REQUEST-901 keeps a
/// value already set, as for `tx.allowed_methods`). Every other restricted
/// header, and this one on every other request, stays refused. What the
/// relaxation gives on a site that is not WordPress: that one header on
/// those two URL shapes, with a method CRS allows anyway (PUT, PATCH and
/// DELETE are in [`ALLOWED_METHODS`]); the virtual patches match the
/// header itself, so they still see the effective method.
#[must_use]
pub fn render_wordpress_method_override() -> String {
    format!(
        "\n# WordPress REST saves (block editor) send X-HTTP-Method-Override: allowed\n\
         # on REST paths only (CRS 920450).\n\
         SecRule REQUEST_HEADERS:X-HTTP-Method-Override \"@rx ^(?:PUT|PATCH|DELETE)$\" \"id:{WORDPRESS_METHOD_OVERRIDE_RULE_ID},phase:1,pass,nolog,t:none,chain\"\n    \
         SecRule REQUEST_FILENAME|ARGS_GET_NAMES \"@rx (?:^/(?:[a-z0-9._~-]+/)*wp-json/|^rest_route$)\" \"t:none,t:urlDecodeUni,t:normalizePath,t:lowercase,setvar:'tx.restricted_headers_basic={RESTRICTED_HEADERS_BASIC_WITHOUT_OVERRIDE}'\"\n"
    )
}

/// Methods CRS 911100 lets through. CRS's default is `GET HEAD POST
/// OPTIONS`: every REST app (PUT /api/settings, PATCH /api/users/4,
/// DELETE …) got 403. TRACE, CONNECT and made-up methods stay refused.
pub const ALLOWED_METHODS: &str = "GET HEAD POST OPTIONS PUT PATCH DELETE";

/// Form and JSON field names that hold passwords. A password is free text
/// by design ("Test1234!@#" reads as SQL to libinjection, 942100) and is
/// hashed, never put into SQL or HTML, by any sane application. Names are
/// matched case-insensitively by ModSecurity.
pub const PASSWORD_FIELDS: &[&str] = &[
    "password",
    "password2",
    "password_confirmation",
    "password_confirm",
    "confirm_password",
    "confirmpassword",
    "current_password",
    "currentpassword",
    "new_password",
    "newpassword",
    "new_password_confirmation",
    "old_password",
    "oldpassword",
    "passwd",
    "pass",
];

/// The rendered default exclusions (ends with a newline).
///
/// libmodsecurity v3 names JSON body fields `json.<key>` (nested:
/// `json.user.password`, arrays `json.list.array_0`), so every password
/// field is listed under both its form name and its JSON name; `user.` is
/// the one nesting common enough to list (`{"user": {"password": …}}`).
#[must_use]
pub fn render_default_exclusions() -> String {
    let mut targets: Vec<String> = Vec::new();
    for name in PASSWORD_FIELDS {
        targets.push(format!("ARGS:{name}"));
    }
    for name in PASSWORD_FIELDS {
        targets.push(format!("ARGS:json.{name}"));
    }
    for name in ["password", "password_confirmation", "current_password", "new_password"] {
        targets.push(format!("ARGS:json.user.{name}"));
    }
    let mut ctl = String::new();
    for t in &targets {
        for tag in ["attack-sqli", "attack-xss"] {
            ctl.push_str(&format!(",\\\n    ctl:ruleRemoveTargetByTag={tag};{t}"));
        }
    }

    format!(
        r#"
# ── Panel defaults (before the CRS setup) ─────────────────────────────
# JSON request bodies: without a body processor ModSecurity hands the CRS
# no arguments for application/json, so {{"email":"x' OR '1'='1' --"}} was
# never inspected. CRS 4 only sets the URLENCODED fallback itself (901350).
# Disable rule {JSON_BODY_RULE_ID} to stop inspecting JSON server-wide.
SecRule REQUEST_HEADERS:Content-Type "@rx ^application/(?:[a-z0-9.-]+\+)?json(?:[;\s]|$)" "id:{JSON_BODY_RULE_ID},phase:1,pass,nolog,t:none,t:lowercase,ctl:requestBodyProcessor=JSON"
# A body sent as JSON that does not parse has no arguments to inspect;
# refusing it (400) closes that way around the rules. Empty bodies are fine.
# Only bodies ModSecurity read in full (Content-Length within
# SecRequestBodyNoFilesLimit): refusing a longer one answered 400 to every
# large JSON save (bulk edits, page builders). A body over the limit gives
# the rules NO arguments at all (not "inspected up to the limit"); where a
# virtual patch keys on an argument, such a body is refused on the patched
# endpoints instead (vpatch body guard).
SecRule REQBODY_PROCESSOR "@streq JSON" "id:{JSON_BODY_ERROR_RULE_ID},phase:2,deny,status:400,log,t:none,msg:'Request body is not valid JSON',chain"
    SecRule REQBODY_ERROR "!@eq 0" "t:none,chain"
    SecRule REQUEST_HEADERS:Content-Length "@le 1048576" "t:none"

# HTTP methods: CRS 911100 allows only GET HEAD POST OPTIONS, so REST apps
# answered 403 to PUT /api/settings and PATCH /api/users/4. TRACE, CONNECT
# and invented methods stay refused. Set before crs-setup.conf: REQUEST-901
# keeps a value that is already there.
SecAction "id:{ALLOWED_METHODS_RULE_ID},phase:1,pass,nolog,t:none,setvar:'tx.allowed_methods={ALLOWED_METHODS}'"

# Password fields on every site: libinjection (942100) read "Test1234!@#" as
# SQL and a sign-up form answered 403. Passwords are hashed, never put into
# SQL or HTML; every other field and every other rule family (command
# injection, file access, PHP/Node injection) still inspects them.
SecAction "id:{PASSWORD_FIELDS_RULE_ID},phase:1,pass,nolog,t:none{ctl}"
{}"#,
        render_wordpress_method_override()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_have_stable_ids_and_cover_form_and_json_names() {
        let d = render_default_exclusions();
        assert!(d.contains("\"id:1000010,phase:1,pass,nolog,t:none,t:lowercase,ctl:requestBodyProcessor=JSON\""));
        assert!(d.contains("\"id:1000011,phase:2,deny,status:400,log,t:none,msg:'Request body is not valid JSON',chain\"\n    SecRule REQBODY_ERROR \"!@eq 0\" \"t:none,chain\"\n    SecRule REQUEST_HEADERS:Content-Length \"@le 1048576\" \"t:none\"\n"));
        assert!(d.contains(
            "SecAction \"id:1000400,phase:1,pass,nolog,t:none,setvar:'tx.allowed_methods=GET HEAD POST OPTIONS PUT PATCH DELETE'\""
        ));
        for t in [
            "ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:password,",
            "ctl:ruleRemoveTargetByTag=attack-xss;ARGS:password,",
            "ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:password2,",
            "ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:json.password,",
            "ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:json.confirmpassword,",
            "ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:json.user.password,",
            "ctl:ruleRemoveTargetByTag=attack-xss;ARGS:pass,",
            "ctl:ruleRemoveTargetByTag=attack-xss;ARGS:json.user.new_password\"",
        ] {
            assert!(d.contains(t), "missing {t:?}\n{d}");
        }
        // Only the SQLi and XSS families are lifted, nothing else.
        assert!(!d.contains("ruleRemoveById"));
        assert!(!d.contains("ruleRemoveTargetById"));
        assert!(!d.contains("attack-rce") && !d.contains("attack-lfi"));
        let methods = d.lines().find(|l| l.contains("tx.allowed_methods=")).expect("methods");
        assert!(!methods.contains("TRACE") && !methods.contains("CONNECT"));
    }

    /// The block editor's save (`X-HTTP-Method-Override: PUT`) is not
    /// refused by CRS 920450: for every host (no list
    /// to keep in sync), on REST paths only, for exactly PUT/PATCH/DELETE.
    #[test]
    fn wordpress_rest_method_override_is_allowed_narrowly() {
        let t = render_wordpress_method_override();
        assert!(render_default_exclusions().contains(&t), "part of the defaults (every site)");
        assert!(t.contains("SecRule REQUEST_HEADERS:X-HTTP-Method-Override \"@rx ^(?:PUT|PATCH|DELETE)$\" \"id:1000402,phase:1,pass,nolog,t:none,chain\""), "{t}");
        assert!(!t.contains("t:uppercase") && !t.contains("REQUEST_HEADERS:Host"), "exact values, any host");
        assert!(t.contains("SecRule REQUEST_FILENAME|ARGS_GET_NAMES \"@rx (?:^/(?:[a-z0-9._~-]+/)*wp-json/|^rest_route$)\""), "{t}");
        assert!(t.contains("tx.restricted_headers_basic=/content-encoding/ /proxy/ /lock-token/ /content-range/ /if/ /x-http-method/ /x-method-override/'"));
        assert!(!t.contains("ruleRemove") && !t.contains("/x-http-method-override/"));
        let links: Vec<&str> = t.lines().filter(|l| l.contains("SecRule")).collect();
        assert_eq!(links.len(), 2);
        assert!(links[0].ends_with(",chain\"") && !links[1].contains("chain"));
        // The path pattern, as PCRE would read it (the same syntax here).
        let rx = regex_lite::Regex::new("(?:^/(?:[a-z0-9._~-]+/)*wp-json/|^rest_route$)").unwrap();
        for yes in ["/wp-json/wp/v2/posts/15", "/blog/wp-json/wp/v2/posts/15", "rest_route"] {
            assert!(rx.is_match(yes), "{yes}");
        }
        for no in ["/x/wp-jsonx/a", "/wp-admin/post.php", "rest.route", "my_rest_route", "/api/wp-json"] {
            assert!(!rx.is_match(no), "{no}");
        }
    }

    #[test]
    fn continuation_lines_end_in_a_backslash() {
        // A missing `\` would end the directive early and ModSecurity would
        // reject the whole file.
        let d = render_default_exclusions();
        let block = d.split("SecAction \"id:1000401").nth(1).expect("1000401");
        let lines: Vec<&str> = block.lines().collect();
        let last = lines.iter().rposition(|l| l.contains("ctl:")).expect("ctl lines");
        for l in &lines[..last] {
            assert!(l.ends_with('\\'), "{l:?}");
        }
        assert!(lines[last].ends_with('"'));
    }
}
