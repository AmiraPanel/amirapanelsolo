//! CSV exports of the website analytics (the view the page shows): one
//! file with a section per table, UTF-8 with a byte-order mark and CRLF
//! line ends so Excel opens Lao (and every other script) correctly.
//! Pure functions; the routes add the download headers.

use std::borrow::Cow;

use chrono::{DateTime, Utc};

use crate::models::analytics::{AnalyticsOverview, DomainAnalytics, KeyCount};
use crate::services::analytics::UNKNOWN_COUNTRY;
use crate::services::analytics_classify::DIRECT_KEY as DIRECT_REFERRER;
use crate::services::country_names;

/// UTF-8 byte-order mark: without it Excel reads the file as the local
/// code page and Lao turns into mojibake.
pub const BOM: &str = "\u{feff}";

/// One CSV field. Text that a spreadsheet would run as a formula (starting
/// with `=`, `+`, `-`, `@`, tab or CR — page paths and referrers come from
/// visitors) gets a leading `'`; fields with a comma, quote, line break or
/// edge space are quoted, quotes doubled.
#[must_use]
pub fn csv_cell(s: &str) -> Cow<'_, str> {
    let formula = s.starts_with(['=', '+', '-', '@', '\t', '\r']);
    let quote = s.contains([',', '"', '\n', '\r']) || s.starts_with(' ') || s.ends_with(' ');
    if !formula && !quote {
        return Cow::Borrowed(s);
    }
    let body = if formula { Cow::Owned(format!("'{s}")) } else { Cow::Borrowed(s) };
    if quote || (formula && body.contains(['\t', '\r'])) {
        Cow::Owned(format!("\"{}\"", body.replace('"', "\"\"")))
    } else {
        body
    }
}

/// A path as people read it: percent-encoding undone when it decodes to
/// clean UTF-8 (older rows still hold `/%e0%ba%82…/` for Lao paths).
#[must_use]
pub fn readable_path(path: &str) -> Cow<'_, str> {
    if !path.contains('%') {
        return Cow::Borrowed(path);
    }
    match urlencoding::decode(path) {
        Ok(d) if !d.chars().any(char::is_control) => Cow::Owned(d.into_owned()),
        _ => Cow::Borrowed(path),
    }
}

/// A cell that is already a number (or empty).
enum Cell<'a> {
    Text(&'a str),
    Owned(String),
    Int(i64),
    Num(Option<f64>),
}

#[derive(Default)]
struct Csv {
    out: String,
}

impl Csv {
    fn new() -> Self {
        Self { out: BOM.to_owned() }
    }

    fn row(&mut self, cells: &[Cell<'_>]) {
        for (i, c) in cells.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            match c {
                Cell::Text(s) => self.out.push_str(&csv_cell(s)),
                Cell::Owned(s) => self.out.push_str(&csv_cell(s)),
                Cell::Int(n) => self.out.push_str(&n.to_string()),
                Cell::Num(Some(v)) => self.out.push_str(&format_num(*v)),
                Cell::Num(None) => {}
            }
        }
        self.out.push_str("\r\n");
    }

    fn blank(&mut self) {
        self.out.push_str("\r\n");
    }

    fn title(&mut self, s: &str) {
        self.blank();
        self.row(&[Cell::Text(s)]);
    }

    /// A titled two-column table of a top list.
    fn list(&mut self, title: &str, key_head: &str, count_head: &str, items: &[KeyCount], label: impl Fn(&str) -> String) {
        self.title(title);
        self.row(&[Cell::Text(key_head), Cell::Text(count_head)]);
        for kc in items {
            self.row(&[Cell::Owned(label(&kc.key)), Cell::Int(kc.count)]);
        }
    }

    fn finish(self) -> String {
        self.out
    }
}

/// Up to two decimals, no trailing zeros ("12.5", "0.74", "3").
fn format_num(v: f64) -> String {
    if !v.is_finite() {
        return String::new();
    }
    let s = format!("{v:.2}");
    let s = s.trim_end_matches('0').trim_end_matches('.');
    if s == "-0" { "0".to_owned() } else { s.to_owned() }
}

fn pct(share: f64) -> Option<f64> {
    Some(share * 100.0)
}

fn referrer_label(key: &str) -> String {
    if key == DIRECT_REFERRER { "Direct / none".to_owned() } else { key.to_owned() }
}

fn device_label(key: &str) -> String {
    let mut c = key.chars();
    c.next().map_or_else(String::new, |f| f.to_uppercase().chain(c).collect())
}

fn generated(at: DateTime<Utc>) -> String {
    at.format("%Y-%m-%d %H:%M UTC").to_string()
}

/// The file name of an export: `analytics-<site>-<from>-to-<to>.csv`
/// (site names are ASCII: IDNs are stored as punycode).
#[must_use]
pub fn file_name(site: &str, from: &str, to: &str) -> String {
    let safe: String = site
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' })
        .collect();
    format!("analytics-{safe}-{from}-to-{to}.csv")
}

/// A site's report as CSV.
#[must_use]
pub fn domain_report_csv(site: &str, r: &DomainAnalytics, at: DateTime<Utc>) -> String {
    let mut c = Csv::new();
    c.row(&[Cell::Text("Website analytics"), Cell::Text(site)]);
    c.row(&[Cell::Text("Period (UTC days)"), Cell::Text(&r.from), Cell::Text(&r.to)]);
    c.row(&[Cell::Text("Generated"), Cell::Owned(generated(at))]);
    for n in &r.notes {
        c.row(&[Cell::Text("Note"), Cell::Text(n)]);
    }

    let s = &r.summary;
    let visitors_label = if r.range == "24h" {
        "Visitors (different people in the last 24 hours)"
    } else {
        "Visitors (unique visitors per day, added up)"
    };
    c.title("Summary");
    c.row(&[Cell::Text("Metric"), Cell::Text("This period"), Cell::Text("Previous period")]);
    c.row(&[Cell::Text(visitors_label), Cell::Int(s.visitors), Cell::Num(r.previous.visitors.map(|v| v as f64))]);
    c.row(&[Cell::Text("Page views"), Cell::Int(s.pageviews), Cell::Num(r.previous.pageviews.map(|v| v as f64))]);
    c.row(&[Cell::Text("Requests (bots included)"), Cell::Int(s.requests)]);
    c.row(&[Cell::Text("Bot requests"), Cell::Int(s.bot_requests)]);
    c.row(&[Cell::Text("Data sent (bytes)"), Cell::Int(s.bandwidth_bytes)]);
    c.row(&[Cell::Text("Average response (ms)"), Cell::Num(s.avg_response_ms), Cell::Num(r.previous.avg_response_ms)]);
    c.row(&[Cell::Text("95% of answers within (ms)"), Cell::Num(s.p95_response_ms)]);
    c.row(&[Cell::Text("Server error rate (%)"), Cell::Num(pct(s.error_rate)), Cell::Num(pct(r.previous.error_rate))]);

    c.title(if r.granularity == "hour" { "Traffic by hour (UTC)" } else { "Traffic by day (UTC)" });
    c.row(&[
        Cell::Text(if r.granularity == "hour" { "Hour" } else { "Date" }),
        Cell::Text("Visitors"),
        Cell::Text("Page views"),
        Cell::Text("Requests"),
        Cell::Text("Bot requests"),
        Cell::Text("Server errors (5xx)"),
        Cell::Text("Average response (ms)"),
    ]);
    for p in &r.series {
        let t = if p.t.contains('T') { p.t.replacen('T', " ", 1).trim_end_matches('Z').to_owned() } else { p.t.clone() };
        c.row(&[
            Cell::Owned(t),
            Cell::Num(p.visitors.map(|v| v as f64)),
            Cell::Num(p.pageviews.map(|v| v as f64)),
            Cell::Int(p.requests),
            Cell::Int(p.bot_requests),
            Cell::Int(p.errors),
            Cell::Num(p.avg_response_ms),
        ]);
    }

    c.title("Status codes");
    c.row(&[Cell::Text("Answer"), Cell::Text("Requests")]);
    c.row(&[Cell::Text("OK (2xx)"), Cell::Int(r.status.s2xx)]);
    c.row(&[Cell::Text("Redirect (3xx)"), Cell::Int(r.status.s3xx)]);
    c.row(&[Cell::Text("Not found etc. (4xx)"), Cell::Int(r.status.s4xx)]);
    c.row(&[Cell::Text("Server error (5xx)"), Cell::Int(r.status.s5xx)]);

    c.list("Top pages", "Page", "Page views", &r.top_pages, |k| readable_path(k).into_owned());
    c.list("Referrers", "Source", "Visits", &r.referrers, referrer_label);

    c.title("Countries");
    c.row(&[Cell::Text("Country code"), Cell::Text("Country"), Cell::Text("Page views")]);
    for kc in &r.countries {
        let (code, name) = if kc.key == UNKNOWN_COUNTRY {
            ("", "Unknown")
        } else {
            (kc.key.as_str(), country_names::name(&kc.key).unwrap_or(kc.key.as_str()))
        };
        c.row(&[Cell::Text(code), Cell::Text(name), Cell::Int(kc.count)]);
    }

    c.list("Devices", "Device", "Page views", &r.devices, device_label);
    c.list("Browsers", "Browser", "Page views", &r.browsers, str::to_owned);
    c.list("Operating systems", "Operating system", "Page views", &r.os, str::to_owned);
    c.finish()
}

/// The sites overview as CSV. `scope` names whose sites these are.
#[must_use]
pub fn overview_csv(scope: &str, o: &AnalyticsOverview, at: DateTime<Utc>) -> String {
    let mut c = Csv::new();
    c.row(&[Cell::Text("Website analytics"), Cell::Text(scope)]);
    c.row(&[Cell::Text("Period (UTC days)"), Cell::Text(&o.from), Cell::Text(&o.to)]);
    c.row(&[Cell::Text("Generated"), Cell::Owned(generated(at))]);
    for n in &o.notes {
        c.row(&[Cell::Text("Note"), Cell::Text(n)]);
    }

    let t = &o.totals;
    c.title("All sites");
    c.row(&[Cell::Text("Metric"), Cell::Text("This period"), Cell::Text("Previous period")]);
    c.row(&[Cell::Text("Visitors"), Cell::Int(t.visitors), Cell::Num(t.previous.visitors.map(|v| v as f64))]);
    c.row(&[Cell::Text("Page views"), Cell::Int(t.pageviews), Cell::Num(t.previous.pageviews.map(|v| v as f64))]);
    c.row(&[Cell::Text("Visitors change (%)"), Cell::Num(t.change_pct)]);
    c.row(&[Cell::Text("Requests (bots included)"), Cell::Int(t.requests)]);
    c.row(&[Cell::Text("Bot requests"), Cell::Int(t.bot_requests)]);
    c.row(&[Cell::Text("Data sent (bytes)"), Cell::Int(t.bandwidth_bytes)]);
    c.row(&[Cell::Text("Average response (ms)"), Cell::Num(t.avg_response_ms), Cell::Num(t.previous.avg_response_ms)]);
    c.row(&[Cell::Text("Server error rate (%)"), Cell::Num(pct(t.error_rate)), Cell::Num(pct(t.previous.error_rate))]);
    c.row(&[Cell::Text("Bot share (%)"), Cell::Num(pct(t.bot_share))]);

    c.title("Sites");
    c.row(&[
        Cell::Text("Site"),
        Cell::Text("Visitors"),
        Cell::Text("Page views"),
        Cell::Text("Visitors change (%)"),
        Cell::Text("Requests"),
        Cell::Text("Data sent (bytes)"),
        Cell::Text("Average response (ms)"),
        Cell::Text("Server error rate (%)"),
        Cell::Text("Bot share (%)"),
    ]);
    for s in &o.sites {
        c.row(&[
            Cell::Text(&s.domain),
            Cell::Int(s.visitors),
            Cell::Int(s.pageviews),
            Cell::Num(s.change_pct),
            Cell::Int(s.requests),
            Cell::Int(s.bandwidth_bytes),
            Cell::Num(s.avg_response_ms),
            Cell::Num(pct(s.error_rate)),
            Cell::Num(pct(s.bot_share)),
        ]);
    }
    c.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::analytics::{
        AnalyticsSummary, OverviewTotals, PreviousPeriod as AnalyticsPrevious, SeriesPoint as AnalyticsPoint,
        SiteOverview, StatusSplit,
    };

    #[test]
    fn cells_are_quoted_only_when_needed() {
        assert_eq!(csv_cell("plain"), "plain");
        assert_eq!(csv_cell("/ຂ່າວສານ/"), "/ຂ່າວສານ/");
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_cell("line\nbreak"), "\"line\nbreak\"");
        assert_eq!(csv_cell(" edge"), "\" edge\"");
        assert_eq!(csv_cell("ລາວ, ສະບາຍດີ"), "\"ລາວ, ສະບາຍດີ\"");
    }

    #[test]
    fn formulas_from_visitors_are_defused() {
        assert_eq!(csv_cell("=HYPERLINK(\"x\")"), "\"'=HYPERLINK(\"\"x\"\")\"");
        assert_eq!(csv_cell("+1"), "'+1");
        assert_eq!(csv_cell("-2"), "'-2");
        assert_eq!(csv_cell("@SUM(A1)"), "'@SUM(A1)");
        assert_eq!(csv_cell("\tx"), "\"'\tx\"");
        // Paths start with "/": untouched.
        assert_eq!(csv_cell("/=x"), "/=x");
    }

    #[test]
    fn numbers_drop_trailing_zeros() {
        assert_eq!(format_num(12.5), "12.5");
        assert_eq!(format_num(0.7400), "0.74");
        assert_eq!(format_num(3.0), "3");
        assert_eq!(format_num(-0.001), "0");
        assert_eq!(format_num(f64::NAN), "");
    }

    #[test]
    fn lao_paths_are_decoded() {
        assert_eq!(readable_path("/%e0%ba%82%e0%bb%88%e0%ba%b2%e0%ba%a7/"), "/ຂ່າວ/");
        assert_eq!(readable_path("/a%ffb"), "/a%ffb");
        assert_eq!(readable_path("/x%0Ay"), "/x%0Ay");
    }

    fn report() -> DomainAnalytics {
        DomainAnalytics {
            domain_id: uuid::Uuid::nil(),
            domain: "example.la".into(),
            updated_at: None,
            range: "custom".into(),
            summary: AnalyticsSummary {
                visitors: 12,
                pageviews: 30,
                requests: 90,
                bot_requests: 30,
                bandwidth_bytes: 2000,
                avg_response_ms: Some(100.0),
                p95_response_ms: Some(95.0),
                error_rate: 0.0074,
            },
            previous: AnalyticsPrevious { visitors: Some(6), pageviews: None, avg_response_ms: None, error_rate: 0.0 },
            series: vec![
                AnalyticsPoint { t: "2026-10-14".into(), visitors: Some(5), pageviews: Some(10), requests: 30, bot_requests: 10, errors: 1, avg_response_ms: Some(100.0) },
                AnalyticsPoint { t: "2026-10-15".into(), visitors: None, pageviews: None, requests: 0, bot_requests: 0, errors: 0, avg_response_ms: None },
            ],
            top_pages: vec![KeyCount { key: "/%e0%ba%82%e0%bb%88%e0%ba%b2%e0%ba%a7/".into(), count: 7 }, KeyCount { key: "/a,b".into(), count: 2 }],
            referrers: vec![KeyCount { key: DIRECT_REFERRER.into(), count: 3 }],
            browsers: vec![KeyCount { key: "Chrome".into(), count: 30 }],
            os: vec![],
            devices: vec![KeyCount { key: "mobile".into(), count: 30 }],
            countries: vec![KeyCount { key: "LA".into(), count: 20 }, KeyCount { key: UNKNOWN_COUNTRY.into(), count: 10 }],
            status: StatusSplit { s2xx: 80, s3xx: 5, s4xx: 3, s5xx: 2 },
            visitors_since: Some("2026-10-14".into()),
            from: "2026-10-14".into(),
            to: "2026-10-15".into(),
            granularity: "day",
            notes: vec!["Hour-by-hour numbers are kept for 14 days, so this range is shown by day.".into()],
        }
    }

    #[test]
    fn report_csv_has_bom_sections_and_lao() {
        let at = DateTime::parse_from_rfc3339("2026-10-28T10:15:00Z").unwrap().to_utc();
        let csv = domain_report_csv("example.la", &report(), at);
        assert!(csv.starts_with(BOM));
        assert!(csv.contains("\r\n"));
        assert!(!csv.replace("\r\n", "").contains('\n'));
        let lines: Vec<&str> = csv.trim_start_matches(BOM).split("\r\n").collect();
        assert_eq!(lines[0], "Website analytics,example.la");
        assert_eq!(lines[1], "Period (UTC days),2026-10-14,2026-10-15");
        assert_eq!(lines[2], "Generated,2026-10-28 10:15 UTC");
        // The note has a comma: quoted.
        assert!(lines[3].starts_with("Note,\"Hour-by-hour"));
        assert!(lines.contains(&"\"Visitors (unique visitors per day, added up)\",12,6"));
        assert!(lines.contains(&"Page views,30,"));
        assert!(lines.contains(&"Server error rate (%),0.74,0"));
        assert!(lines.contains(&"Traffic by day (UTC)"));
        assert!(lines.contains(&"2026-10-14,5,10,30,10,1,100"));
        // No data = empty cells, not zeros.
        assert!(lines.contains(&"2026-10-15,,,0,0,0,"));
        assert!(lines.contains(&"/ຂ່າວ/,7"));
        assert!(lines.contains(&"\"/a,b\",2"));
        assert!(lines.contains(&"Direct / none,3"));
        assert!(lines.contains(&"LA,Laos,20"));
        assert!(lines.contains(&",Unknown,10"));
        assert!(lines.contains(&"Mobile,30"));
        assert!(lines.contains(&"Server error (5xx),2"));
    }

    #[test]
    fn hourly_points_read_as_date_and_time() {
        let mut r = report();
        r.granularity = "hour";
        r.series[0].t = "2026-10-14T09:00:00Z".into();
        let at = Utc::now();
        let csv = domain_report_csv("example.la", &r, at);
        assert!(csv.contains("Traffic by hour (UTC)\r\nHour,"));
        assert!(csv.contains("\r\n2026-10-14 09:00:00,5,"));
    }

    #[test]
    fn overview_csv_lists_sites_and_totals() {
        let o = AnalyticsOverview {
            range: "7d".into(),
            visitors_since: None,
            totals: OverviewTotals { visitors: 9, pageviews: 20, requests: 50, error_rate: 0.02, ..Default::default() },
            sites: vec![SiteOverview {
                domain_id: uuid::Uuid::nil(),
                domain: "ລາວ.example".into(),
                visitors: 9,
                pageviews: 20,
                requests: 50,
                bot_requests: 5,
                bandwidth_bytes: 1000,
                change_pct: None,
                avg_response_ms: Some(42.0),
                error_rate: 0.02,
                bot_share: 0.1,
            }],
            from: "2026-10-22".into(),
            to: "2026-10-28".into(),
            notes: vec![],
        };
        let csv = overview_csv("All sites", &o, Utc::now());
        assert!(csv.starts_with(BOM));
        assert!(csv.contains("\r\nVisitors,9,\r\n"));
        assert!(csv.contains("\r\nServer error rate (%),2,0\r\n"));
        assert!(csv.contains("\r\nລາວ.example,9,20,,50,1000,42,2,10\r\n"));
    }

    #[test]
    fn file_names_are_safe() {
        assert_eq!(file_name("xn--42c.la", "2026-10-01", "2026-10-07"), "analytics-xn--42c.la-2026-10-01-to-2026-10-07.csv");
        assert_eq!(file_name("all sites", "a", "b"), "analytics-all_sites-a-to-b.csv");
    }
}
