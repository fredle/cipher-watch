//! Pro: the exportable report, as CSV (for a spreadsheet) and HTML (to read
//! or print). Written to the Downloads folder so no file dialog crate is
//! needed; the window then shows where it went.

use std::path::{Path, PathBuf};

use cipher_watch_engine::model::Verdict;
use cipher_watch_engine::store::Record;

use crate::i18n::{fill, lang, s};
use crate::theme::Mark;
use crate::view::{Overview, advice, endpoint_label, mark_of, so_what, technical, Target};

/// One CSV field: quoted when needed, and with a leading `'` when a
/// spreadsheet would otherwise run it as a formula (CSV injection).
pub fn csv_field(text: &str) -> String {
    let guarded = if text.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{text}")
    } else {
        text.to_owned()
    };
    if guarded.contains([',', '"', '\n', '\r']) || guarded.starts_with(' ') || guarded.ends_with(' ') {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

/// Text made safe to place in HTML element content and attribute values.
pub fn html_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// "2026-11-30 08:14 UTC" for Unix milliseconds.
pub fn date_time(ms: u64) -> String {
    let secs = ms / 1000;
    let (y, m, d) = civil(secs / 86_400);
    let rem = secs % 86_400;
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", rem / 3_600, rem % 3_600 / 60)
}

/// "2026-11-30" for Unix milliseconds.
pub fn date(ms: u64) -> String {
    let (y, m, d) = civil(ms / 1000 / 86_400);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Days since 1970-01-01 to (year, month, day). Howard Hinnant's algorithm.
fn civil(days: u64) -> (i64, u32, u32) {
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

fn columns() -> [&'static str; 14] {
    let t = s();
    [
        t.col_app,
        t.col_path,
        t.col_site,
        t.col_port,
        t.col_address,
        t.col_verdict,
        t.col_reason,
        t.col_todo,
        t.col_tech,
        t.col_key,
        t.col_connections,
        t.col_first,
        t.col_last,
        t.col_protocol,
    ]
}

fn fields(r: &Record) -> [String; 14] {
    let f = &r.finding;
    [
        crate::view::display_name(&r.app.name),
        r.app.path.clone().unwrap_or_default(),
        r.endpoint.host.clone(),
        r.endpoint.port.to_string(),
        f.remote.ip().to_string(),
        mark_of(f).label().to_owned(),
        f.reasons.first().map(|r| crate::i18n::reason(r)).unwrap_or_default(),
        advice(f, Target::App).to_owned(),
        technical(f),
        f.auth.as_ref().map(|a| a.label.clone()).unwrap_or_default(),
        r.count.to_string(),
        date_time(f.first_seen),
        date_time(f.last_seen),
        format!("{:?}", f.protocol).to_uppercase(),
    ]
}

pub fn csv(records: &[&Record]) -> String {
    let mut out = columns().iter().map(|c| csv_field(c)).collect::<Vec<_>>().join(",");
    out.push_str("\r\n");
    for r in records {
        let line: Vec<String> = fields(r).iter().map(|f| csv_field(f)).collect();
        out.push_str(&line.join(","));
        out.push_str("\r\n");
    }
    out
}

fn verdict_class(v: Verdict) -> &'static str {
    match v {
        Verdict::QuantumSafe => "safe",
        Verdict::FineToday => "fine",
        Verdict::Exposed => "exposed",
        Verdict::Unknown => "unknown",
    }
}

/// A self-contained HTML report: the headline, the three counts, then one
/// row per kind of connection, worst first.
pub fn html(records: &[&Record], overview: &Overview, generated_ms: u64, scope_note: &str) -> String {
    let mut sorted: Vec<&Record> = records.to_vec();
    sorted.sort_by(|a, b| {
        (mark_of(&a.finding) == Mark::AlreadyOpen)
            .cmp(&(mark_of(&b.finding) == Mark::AlreadyOpen))
            .then(b.finding.verdict.severity().cmp(&a.finding.verdict.severity()))
            .then(a.app.name.cmp(&b.app.name))
    });
    let mut rows = String::new();
    for r in &sorted {
        let f = &r.finding;
        let v = f.verdict;
        rows.push_str(&format!(
            "<tr><td>{app}</td><td>{site}</td><td><span class=\"v {class}\">{label}</span></td><td>{reason}<div class=\"todo\">{todo}</div><div class=\"tech\">{tech}</div></td><td class=\"n\">{count}</td><td>{last}</td></tr>\n",
            app = html_escape(&crate::view::display_name(&r.app.name)),
            site = html_escape(&endpoint_label(&r.endpoint)),
            class = verdict_class(v),
            label = mark_of(f).label(),
            reason = html_escape(&f.reasons.first().map_or_else(|| so_what(v).to_owned(), |r| crate::i18n::reason(r))),
            todo = html_escape(advice(f, Target::App)),
            tech = html_escape(&technical(f)),
            count = r.count,
            last = html_escape(&date_time(f.last_seen)),
        ));
    }
    let t = s();
    let [safe, fine, exposed, unknown] = overview.counts;
    let already_open = if overview.already_open > 0 {
        format!("<div><b>{}</b>{}</div>", overview.already_open, html_escape(s().leg_already_open))
    } else {
        String::new()
    };
    format!(
        r#"<!doctype html>
<html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
:root {{ color-scheme: light dark; --text:#1a1c22; --muted:#5f6471; --bg:#f5f6f8; --card:#fff; --line:#e2e5eb;
  --safe:#17794a; --safe-bg:#e5f4ec; --fine:#1e6487; --fine-bg:#e3f0f6; --bad:#c0302e; --bad-bg:#fcebea; --unk-bg:#e9ebf0; }}
@media (prefers-color-scheme: dark) {{ :root {{ --text:#eaecf1; --muted:#989dab; --bg:#121318; --card:#1b1d24; --line:#2c2f3a;
  --safe:#5ccb8f; --safe-bg:#1b3328; --fine:#7bc0e3; --fine-bg:#17303c; --bad:#ff8a85; --bad-bg:#3e2226; --unk-bg:#2e313c; }} }}
body {{ margin:0; padding:24px 16px; background:var(--bg); color:var(--text); font:14px/1.5 "Segoe UI", system-ui, sans-serif; }}
main {{ max-width:1100px; margin:0 auto; }}
h1 {{ font-size:22px; margin:0 0 4px; }}
p.meta {{ color:var(--muted); margin:0 0 16px; }}
.counts {{ display:flex; gap:12px; flex-wrap:wrap; margin-bottom:16px; }}
.counts div {{ background:var(--card); border:1px solid var(--line); border-radius:12px; padding:10px 16px; }}
.counts b {{ font-size:20px; display:block; }}
.wrap {{ overflow-x:auto; background:var(--card); border:1px solid var(--line); border-radius:12px; }}
table {{ border-collapse:collapse; width:100%; }}
th, td {{ text-align:left; vertical-align:top; padding:10px 12px; border-bottom:1px solid var(--line); }}
th {{ color:var(--muted); font-weight:600; font-size:12px; }}
td.n {{ text-align:right; }}
.v {{ display:inline-block; border-radius:12px; padding:1px 10px; font-weight:600; font-size:12px; white-space:nowrap; }}
.safe {{ color:var(--safe); background:var(--safe-bg); }} .fine {{ color:var(--fine); background:var(--fine-bg); }}
.exposed {{ color:var(--bad); background:var(--bad-bg); }} .unknown {{ color:var(--muted); background:var(--unk-bg); }}
.todo {{ margin-top:4px; }} .tech {{ color:var(--muted); font-size:12px; margin-top:4px; }}
</style></head>
<body><main>
<h1>{headline}</h1>
<p class="meta">{meta}</p>
<div class="counts"><div><b>{safe}</b>{l_safe}</div><div><b>{fine}</b>{l_fine}</div><div><b>{exposed}</b>{l_exposed}</div><div><b>{unknown}</b>{l_unknown}</div>{already_open}</div>
<div class="wrap"><table>
<thead><tr><th>{c_app}</th><th>{c_site}</th><th>{c_verdict}</th><th>{c_why}</th><th>{c_conn}</th><th>{c_last}</th></tr></thead>
<tbody>
{rows}</tbody></table></div>
</main></body></html>
"#,
        lang = lang().code(),
        title = html_escape(&fill(t.rpt_title, &[("date", &date(generated_ms))])),
        headline = html_escape(&overview.headline),
        meta = html_escape(&fill(t.rpt_meta, &[("when", &date_time(generated_ms)), ("scope", scope_note)])),
        l_safe = html_escape(t.leg_quantum_safe),
        l_fine = html_escape(t.leg_fine_today),
        l_exposed = html_escape(t.leg_exposed),
        l_unknown = html_escape(t.leg_not_rated),
        c_app = html_escape(t.col_app),
        c_site = html_escape(t.col_site),
        c_verdict = html_escape(t.col_verdict),
        c_why = html_escape(t.col_why),
        c_conn = html_escape(t.col_connections),
        c_last = html_escape(t.col_last),
    )
}

/// The user's Downloads folder, or the app's data folder if there is none.
pub fn downloads_dir() -> PathBuf {
    let home = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME"));
    match home {
        Ok(h) if Path::new(&h).join("Downloads").is_dir() => Path::new(&h).join("Downloads"),
        _ => crate::settings::data_dir(),
    }
}

/// A file name in `dir` that does not exist yet: `name.ext`, `name (2).ext`...
pub fn free_name(dir: &Path, stem: &str, ext: &str) -> PathBuf {
    let first = dir.join(format!("{stem}.{ext}"));
    if !first.exists() {
        return first;
    }
    (2..1000)
        .map(|n| dir.join(format!("{stem} ({n}).{ext}")))
        .find(|p| !p.exists())
        .unwrap_or(first)
}

/// Writes both reports; returns the HTML report's path, or a sentence.
pub fn write_reports(dir: &Path, records: &[&Record], overview: &Overview, now_ms: u64, scope_note: &str) -> Result<PathBuf, String> {
    let stem = format!("Cipher Watch report {}", date(now_ms));
    let fail = |e: std::io::Error| {
        fill(s().e_report_save, &[("dir", &dir.display().to_string()), ("e", &e.to_string())])
    };
    std::fs::create_dir_all(dir).map_err(fail)?;
    let html_path = free_name(dir, &stem, "html");
    let csv_path = html_path.with_extension("csv");
    std::fs::write(&csv_path, csv(records)).map_err(fail)?;
    std::fs::write(&html_path, html(records, overview, now_ms, scope_note)).map_err(fail)?;
    Ok(html_path)
}

/// Opens the folder holding `path` with the file selected (Windows), or the
/// folder (elsewhere).
pub fn reveal(path: &Path) {
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("explorer").arg(format!("/select,{}", path.display())).spawn();
    }
    #[cfg(not(windows))]
    {
        if let Some(dir) = path.parent() {
            let _ = std::process::Command::new("xdg-open").arg(dir).spawn();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::view::tests::finding;
    use cipher_watch_engine::store::{AppId, Scope, Store};

    #[test]
    fn csv_quotes_and_guards_formulas() {
        assert_eq!(csv_field("plain"), "plain");
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_field("two\nlines"), "\"two\nlines\"");
        assert_eq!(csv_field(" padded"), "\" padded\"");
        assert_eq!(csv_field("=HYPERLINK(\"x\")"), "\"'=HYPERLINK(\"\"x\"\")\"");
        assert_eq!(csv_field("+1"), "'+1");
        assert_eq!(csv_field("-2"), "'-2");
        assert_eq!(csv_field("@SUM(A1)"), "'@SUM(A1)");
        assert_eq!(csv_field("\tx"), "'\tx");
        assert_eq!(csv_field(""), "");
    }

    #[test]
    fn html_escapes_everything_that_matters() {
        assert_eq!(html_escape("<b>\"Tom\" & 'Jerry'</b>"), "&lt;b&gt;&quot;Tom&quot; &amp; &#39;Jerry&#39;&lt;/b&gt;");
        assert_eq!(html_escape("plain"), "plain");
    }

    #[test]
    fn dates_are_utc_and_correct() {
        assert_eq!(date_time(0), "1970-01-01 00:00 UTC");
        assert_eq!(date_time(1_764_489_600_000), "2025-11-30 08:00 UTC");
        assert_eq!(date(951_782_400_000), "2000-02-29");
    }

    fn sample() -> (Store, Overview) {
        let mut s = Store::new();
        let now = cipher_watch_engine::model::unix_ms(std::time::SystemTime::now());
        let evil = AppId::new("=cmd|' /C calc'!A0", None);
        s.record_finding(&evil, None, &finding("<script>x</script>.example", cipher_watch_engine::model::Verdict::Exposed, now));
        s.record_finding(&AppId::new("Edge, \"new\"", None), None, &finding("a.example", cipher_watch_engine::model::Verdict::QuantumSafe, now));
        let snap = crate::view::snapshot(&s, Scope::All);
        (s, snap.overview)
    }

    #[test]
    fn csv_report_has_header_and_one_line_per_record() {
        let (s, _) = sample();
        let records = s.records(Scope::All);
        let text = csv(&records);
        let lines: Vec<&str> = text.split("\r\n").filter(|l| !l.is_empty()).collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("App,Program path,Site or server,Port"));
        assert!(text.contains("\"'=cmd|' /C calc'!A0\"") || text.contains("'=cmd|' /C calc'!A0"));
        assert!(!text.contains(",=cmd"), "formula guard applied");
        assert!(text.contains("\"Edge, \"\"new\"\"\""));
    }

    #[test]
    fn html_report_escapes_names_and_counts_verdicts() {
        let (s, overview) = sample();
        let records = s.records(Scope::All);
        let page = html(&records, &overview, 1_764_489_600_000, "This session only.");
        assert!(page.starts_with("<!doctype html>"));
        assert!(!page.contains("<script>x"));
        assert!(page.contains("&lt;script&gt;x&lt;/script&gt;.example"));
        assert!(page.contains("<b>1</b>exposed"));
        assert!(page.contains("1 of 2 apps made an exposed connection"));
        // Exposed first.
        assert!(page.find("v exposed").unwrap() < page.find("v safe").unwrap());
    }

    #[test]
    fn writes_both_files_without_overwriting() {
        let (s, overview) = sample();
        let records = s.records(Scope::All);
        let dir = std::env::temp_dir().join(format!("cw-export-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let a = write_reports(&dir, &records, &overview, 1_764_489_600_000, "").unwrap();
        let b = write_reports(&dir, &records, &overview, 1_764_489_600_000, "").unwrap();
        assert_ne!(a, b);
        assert!(a.exists() && a.with_extension("csv").exists());
        assert!(b.file_name().unwrap().to_string_lossy().contains("(2)"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
