//! What the window shows, worked out from the engine's `Store` once per
//! change rather than once per frame: list rows, the headline, the detail of
//! the selected row, and the plain-English "so what" and "what can I do"
//! sentences. Plain functions, unit-tested; nothing here draws.

use std::collections::HashMap;

use cipher_watch_engine::classify::{auth_reason, is_already_open};
use cipher_watch_engine::model::{Blame, Finding, KexKind, Protocol, Verdict};
use cipher_watch_engine::store::{AppId, AppSummary, Endpoint, EndpointSummary, Record, Scope, Store, Summary, VerdictCounts};

use crate::i18n::{self, fill, s};
use crate::theme::Mark;

/// What a connection shows: its verdict, or "already open".
pub fn mark_of(f: &Finding) -> Mark {
    if is_already_open(f) { Mark::AlreadyOpen } else { Mark::Verdict(f.verdict) }
}

/// What an app's or site's row shows.
fn summary_mark(s: &Summary) -> Mark {
    if s.already_open_only() { Mark::AlreadyOpen } else { Mark::Verdict(s.worst) }
}

/// The name used for connections whose program could not be found.
pub const UNKNOWN_APP: &str = "Programs not identified";
/// The name the capture layer gives to Windows services.
pub const WINDOWS_SERVICES: &str = "Windows services";
/// Connections listed at most in the detail pane; the rest are counted.
pub const MAX_DETAIL: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListKind {
    Apps,
    Endpoints,
}

/// Identifies a row across rebuilds.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum RowKey {
    App(String),
    Endpoint(Endpoint),
}

/// The store's grouping key for an app (path if known, else name, ignoring
/// case). Mirrors the engine's private `AppId::key`.
pub fn app_key(app: &AppId) -> String {
    match &app.path {
        Some(p) => p.to_lowercase(),
        None => app.name.to_lowercase(),
    }
}

/// "github.com", or "host:port" when the port is not the usual HTTPS one.
pub fn endpoint_label(e: &Endpoint) -> String {
    if e.port == 443 { e.host.clone() } else { format!("{}:{}", e.host, e.port) }
}

/// The name shown for an app. The two groups the capture layer makes up are
/// stored under their English names (history is keyed by them), so they are
/// translated here, at display time.
pub fn display_name(name: &str) -> String {
    if name == UNKNOWN_APP {
        s().unknown_apps.to_owned()
    } else if name == WINDOWS_SERVICES {
        s().windows_services.to_owned()
    } else {
        name.to_owned()
    }
}

/// A stable small number from a name, for an app's tile colour.
pub fn seed(text: &str) -> u64 {
    text.bytes()
        .fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3))
}

fn initial(name: &str) -> String {
    name.chars().find(|c| c.is_alphanumeric()).map(|c| c.to_uppercase().collect()).unwrap_or_default()
}

/// One row of the app or site list, ready to paint.
#[derive(Clone, Debug)]
pub struct Row {
    pub key: RowKey,
    pub title: String,
    pub subtitle: String,
    /// First letter for the stand-in icon, and its colour seed.
    pub initial: String,
    pub seed: u64,
    pub worst: Verdict,
    /// What the row's pill shows (`worst`, or "already open").
    pub mark: Mark,
    /// What a screen reader says for the row.
    pub spoken: String,
    /// Lower-case text the search box matches against.
    haystack: String,
    /// Motion: when the row first appeared (egui time, seconds), and the
    /// verdict it had before its latest change and when that was.
    pub appeared: f64,
    pub previous: Mark,
    pub changed: f64,
}

fn row(key: RowKey, title: String, subtitle: String, summary: &Summary, haystack: String) -> Row {
    let worst = summary.worst;
    let mark = summary_mark(summary);
    let spoken = format!("{title}, {}, {subtitle}", mark.label());
    Row {
        initial: initial(&title),
        seed: seed(&title.to_lowercase()),
        key,
        title,
        subtitle,
        worst,
        mark,
        spoken,
        haystack,
        appeared: f64::NEG_INFINITY,
        previous: mark,
        changed: f64::NEG_INFINITY,
    }
}

pub fn app_rows(apps: &[AppSummary]) -> Vec<Row> {
    apps.iter()
        .map(|a| {
            let subtitle = format!("{} \u{b7} {}", i18n::connections(a.summary.count), i18n::sites(a.endpoints as u64));
            let title = display_name(&a.app.name);
            let haystack = format!("{} {} {}", a.app.name, title, a.app.path.as_deref().unwrap_or("")).to_lowercase();
            row(RowKey::App(app_key(&a.app)), title, subtitle, &a.summary, haystack)
        })
        .collect()
}

/// "Microsoft Edge", "Microsoft Edge and Teams", "Microsoft Edge and 2 more".
pub fn used_by(apps: &[AppId]) -> String {
    let name = |a: &AppId| display_name(&a.name);
    match apps {
        [] => String::new(),
        [a] => name(a),
        [a, b] => fill(s().and_two, &[("a", &name(a)), ("b", &name(b))]),
        [a, rest @ ..] => fill(s().and_more, &[("a", &name(a)), ("n", &rest.len().to_string())]),
    }
}

pub fn endpoint_rows(endpoints: &[EndpointSummary]) -> Vec<Row> {
    endpoints
        .iter()
        .map(|e| {
            let subtitle = format!("{} \u{b7} {}", used_by(&e.apps), i18n::connections(e.summary.count));
            let mut haystack = e.endpoint.host.to_lowercase();
            for a in &e.apps {
                haystack.push(' ');
                haystack.push_str(&a.name.to_lowercase());
            }
            row(
                RowKey::Endpoint(e.endpoint.clone()),
                endpoint_label(&e.endpoint),
                subtitle,
                &e.summary,
                haystack,
            )
        })
        .collect()
}

/// Indices of the rows that pass the search text and the exposed filter.
pub fn filter(rows: &[Row], query: &str, exposed_only: bool) -> Vec<usize> {
    let words: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
    rows.iter()
        .enumerate()
        .filter(|(_, r)| !exposed_only || r.worst == Verdict::Exposed)
        .filter(|(_, r)| words.iter().all(|w| r.haystack.contains(w.as_str())))
        .map(|(i, _)| i)
        .collect()
}

/// Keeps rows' motion state across rebuilds: when each first appeared and
/// when its verdict last changed.
#[derive(Default)]
pub struct Motion {
    seen: HashMap<RowKey, (f64, Mark, Mark, f64)>,
}

impl Motion {
    /// Stamps `rows` with their motion state. New rows get `now` as their
    /// arrival time when `animate` (live data), otherwise they are shown
    /// settled (history, screenshots, switching lists).
    pub fn apply(&mut self, rows: &mut [Row], now: f64, animate: bool) {
        for r in rows {
            let entry = self.seen.entry(r.key.clone()).or_insert_with(|| {
                let at = if animate { now } else { f64::NEG_INFINITY };
                (at, r.mark, r.mark, f64::NEG_INFINITY)
            });
            if entry.1 != r.mark {
                entry.2 = entry.1;
                entry.1 = r.mark;
                entry.3 = if animate { now } else { f64::NEG_INFINITY };
            }
            r.appeared = entry.0;
            r.previous = entry.2;
            r.changed = entry.3;
        }
    }

    pub fn clear(&mut self) {
        self.seen.clear();
    }
}

// ---------------------------------------------------------------- headline

/// The overview above the list.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Overview {
    /// [quantum safe, fine today, exposed, unknown] connections. Connections
    /// already open when watching started are not in it: see `already_open`.
    pub counts: [u64; 4],
    pub already_open: u64,
    pub connections: u64,
    pub apps: usize,
    /// Apps whose worst rated connection is quantum safe.
    pub apps_safe: usize,
    /// Apps sending traffic that could be read later: worst rated
    /// connection harvestable or exposed.
    pub apps_at_risk: usize,
    pub apps_exposed: usize,
    pub sites: usize,
    pub headline: String,
    /// The red second line when some apps are exposed: "2 of them use
    /// encryption that is weak right now".
    pub weak_line: Option<String>,
    /// "61% of this PC's connections can be harvested today", when any are.
    pub share_line: Option<String>,
    /// "212 connections to 31 sites"
    pub detail: String,
    /// What a screen reader says for the bar.
    pub spoken_bar: String,
}

pub fn counts_array(c: &VerdictCounts) -> [u64; 4] {
    [c.quantum_safe, c.fine_today, c.exposed, c.unknown]
}

/// The one-sentence answer, counting apps that send traffic which could be
/// read later (harvestable or exposed), with variants for all safe, some and
/// all of them. `safe` and `at_risk` count apps by their worst rated
/// connection; apps with nothing rated count in neither.
pub fn headline(apps: usize, safe: usize, at_risk: usize, connections: u64) -> String {
    let t = s();
    if connections == 0 || apps == 0 {
        return t.hl_none.into();
    }
    if at_risk == 0 {
        return match (safe, apps) {
            (0, _) => t.hl_unrated.into(),
            (1, 1) => t.hl_safe_one.into(),
            (a, b) if a == b => fill(t.hl_safe_all, &[("n", &b.to_string())]),
            (a, b) => fill(t.hl_safe_part, &[("a", &a.to_string()), ("b", &b.to_string())]),
        };
    }
    if at_risk >= apps {
        return if apps == 1 { t.hl_every_one.into() } else { t.hl_every.into() };
    }
    fill(t.hl_some, &[("a", &at_risk.to_string()), ("b", &apps.to_string())])
}

/// The red line under the headline when some apps use encryption that is
/// weak already.
pub fn weak_line(apps: usize, exposed: usize) -> Option<String> {
    let t = s();
    match exposed {
        0 => None,
        _ if apps == 1 => Some(t.hl_weak_it.into()),
        1 => Some(t.hl_weak_one.into()),
        c => Some(fill(t.hl_weak, &[("c", &c.to_string())])),
    }
}

/// Percentage of rated connections (quantum safe, harvestable, exposed)
/// that can be harvested: harvestable plus exposed. `None` when nothing is
/// rated. Never rounds a non-zero share down to 0 or a partial one up to 100.
pub fn harvest_share(counts: &[u64; 4]) -> Option<u64> {
    let rated = counts[0] + counts[1] + counts[2];
    if rated == 0 {
        return None;
    }
    let bad = counts[1] + counts[2];
    let p = (bad * 100 + rated / 2) / rated;
    Some(match p {
        0 if bad > 0 => 1,
        100 if bad < rated => 99,
        p => p,
    })
}

/// Readiness score for the organisation report: the share of rated
/// connections that already use quantum-safe key exchange (0 to 100).
pub fn readiness_score(counts: &[u64; 4]) -> Option<u64> {
    harvest_share(counts).map(|p| 100 - p)
}

pub fn overview(apps: &[AppSummary], sites: usize, total: &VerdictCounts) -> Overview {
    let counts = counts_array(total);
    let connections = total.total();
    let rated = |a: &&AppSummary| !a.summary.already_open_only();
    let apps_exposed = apps.iter().filter(rated).filter(|a| a.summary.worst == Verdict::Exposed).count();
    let apps_at_risk =
        apps.iter().filter(rated).filter(|a| matches!(a.summary.worst, Verdict::Exposed | Verdict::FineToday)).count();
    let apps_safe = apps.iter().filter(rated).filter(|a| a.summary.worst == Verdict::QuantumSafe).count();
    let share_line = harvest_share(&counts)
        .filter(|p| *p > 0)
        .map(|p| fill(s().hl_share, &[("p", &p.to_string())]));
    let detail = if connections == 0 {
        String::new()
    } else {
        format!("{} \u{b7} {}", i18n::connections(connections), i18n::sites_servers(sites as u64))
    };
    let mut spoken_bar = fill(
        s().spoken_bar,
        &[
            ("a", &counts[0].to_string()),
            ("b", &counts[1].to_string()),
            ("c", &counts[2].to_string()),
            ("d", &counts[3].to_string()),
        ],
    );
    if total.already_open > 0 {
        spoken_bar.push_str(&fill(s().spoken_bar_open, &[("n", &total.already_open.to_string())]));
    }
    Overview {
        counts,
        already_open: total.already_open,
        connections,
        apps: apps.len(),
        apps_safe,
        apps_at_risk,
        apps_exposed,
        sites,
        headline: headline(apps.len(), apps_safe, apps_at_risk, connections),
        weak_line: weak_line(apps.len(), apps_exposed),
        share_line,
        detail,
        spoken_bar,
    }
}

// ---------------------------------------------------------------- sentences

/// "So what?" for a verdict, in one plain sentence.
pub fn so_what(m: impl Into<Mark>) -> &'static str {
    let t = s();
    let v = match m.into() {
        Mark::Verdict(v) => v,
        Mark::AlreadyOpen => return t.so_already_open,
    };
    match v {
        Verdict::QuantumSafe => t.so_safe,
        Verdict::FineToday => t.so_fine,
        Verdict::Exposed => t.so_exposed,
        Verdict::Unknown => t.so_unknown,
    }
}

/// Whose side a "what can I do" line speaks from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    App,
    Endpoint,
}

fn has_outdated_version(f: &Finding) -> bool {
    f.version
        .as_deref()
        .is_some_and(|v| v.starts_with("SSL") || v == "TLS 1.0" || v == "TLS 1.1")
}

fn has_weak_cipher(f: &Finding) -> bool {
    f.cipher.as_deref().is_some_and(|c| {
        let c = c.to_ascii_uppercase();
        ["RC4", "3DES", "_DES_", "NULL", "EXPORT", "IDEA", "RC2"].iter().any(|w| c.contains(w))
    })
}

fn has_short_key(f: &Finding) -> bool {
    f.auth.as_ref().and_then(auth_reason).is_some_and(|(exposed, _)| exposed)
}

/// "What can I do?" for one connection, derived from what made it get its
/// verdict.
pub fn advice(f: &Finding, target: Target) -> &'static str {
    let t = s();
    match f.verdict {
        Verdict::QuantumSafe => t.nothing_to_do,
        Verdict::FineToday => {
            let server = f.blame == Some(Blame::Server);
            match (f.protocol, target) {
                (Protocol::Ssh, _) if server => t.adv_fine_ssh_server,
                (Protocol::Ssh, _) => t.adv_fine_ssh,
                (_, _) if server && f.version.as_deref() == Some("TLS 1.2") => t.adv_tls12,
                (_, Target::App) if server => t.adv_fine_app_server,
                (_, Target::App) => t.adv_fine_app,
                (_, Target::Endpoint) if server => t.adv_fine_site_server,
                (_, Target::Endpoint) => t.adv_fine_site,
            }
        }
        Verdict::Exposed => {
            if f.protocol == Protocol::Ssh {
                t.adv_exp_ssh
            } else if has_short_key(f) {
                t.adv_exp_short_key
            } else if has_outdated_version(f) || has_weak_cipher(f) {
                match target {
                    Target::App => t.adv_exp_old_app,
                    Target::Endpoint => t.adv_exp_old_site,
                }
            } else if matches!(f.key_exchange.kind, KexKind::RsaKeyTransport | KexKind::StaticDh | KexKind::Anonymous) {
                t.adv_exp_rsa
            } else {
                t.adv_exp_other
            }
        }
        Verdict::Unknown => {
            // The finding's reasons are the engine's English sentences.
            if f.reasons.iter().any(|r| r.contains("already open")) { t.adv_unknown_open } else { t.adv_unknown }
        }
    }
}

/// The technical summary in muted text: "TLS 1.3 · X25519MLKEM768 · TLS_AES_128_GCM_SHA256".
pub fn technical(f: &Finding) -> String {
    let mut parts: Vec<&str> = Vec::with_capacity(4);
    if f.protocol == Protocol::Quic {
        parts.push("QUIC");
    }
    match (&f.version, f.protocol) {
        (Some(v), _) => parts.push(v),
        (None, Protocol::Ssh) => parts.push("SSH"),
        (None, _) => parts.push("TLS"),
    }
    if f.key_exchange.kind != KexKind::Unknown {
        parts.push(&f.key_exchange.name);
    }
    if let Some(c) = &f.cipher {
        parts.push(c);
    }
    parts.join(" \u{b7} ")
}

/// Who held back quantum-safe encryption on one connection, in a plain
/// sentence; `None` where the question does not apply (quantum safe,
/// unrated, a weak cipher on a post-quantum key exchange) or was not seen.
pub fn blame_sentence(f: &Finding) -> Option<&'static str> {
    let t = s();
    match f.blame? {
        Blame::Client => Some(t.blame_client),
        Blame::Server => Some(t.blame_server),
    }
}

/// The same, as a short value for report columns. Empty where it does not
/// apply; "not seen" for a classical key exchange whose offer was missed.
pub fn blame_short(f: &Finding) -> &'static str {
    let t = s();
    let applies = matches!(f.verdict, Verdict::FineToday | Verdict::Exposed)
        && !matches!(f.key_exchange.kind, KexKind::Hybrid | KexKind::PostQuantum);
    match f.blame {
        Some(Blame::Client) => t.bl_app,
        Some(Blame::Server) => t.bl_server,
        None if applies => t.bl_not_seen,
        None => "",
    }
}

/// An app's blame over all its connections, for the readiness report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppBlame {
    Client,
    Server,
    /// The app held back some connections, servers others.
    Both,
    /// Classical connections whose offer was not seen.
    NotSeen,
    /// Nothing classical: the question does not apply.
    None,
}

impl AppBlame {
    pub fn label(self) -> &'static str {
        let t = s();
        match self {
            AppBlame::Client => t.bl_app,
            AppBlame::Server => t.bl_server,
            AppBlame::Both => t.bl_both,
            AppBlame::NotSeen => t.bl_not_seen,
            AppBlame::None => "",
        }
    }

    /// The stable key for the JSON inventory.
    pub fn key(self) -> Option<&'static str> {
        match self {
            AppBlame::Client => Some("client"),
            AppBlame::Server => Some("server"),
            AppBlame::Both => Some("both"),
            AppBlame::NotSeen | AppBlame::None => None,
        }
    }
}

pub fn blame_summary(records: &[&Record]) -> AppBlame {
    let client = records.iter().any(|r| r.finding.blame == Some(Blame::Client));
    let server = records.iter().any(|r| r.finding.blame == Some(Blame::Server));
    match (client, server) {
        (true, true) => AppBlame::Both,
        (true, false) => AppBlame::Client,
        (false, true) => AppBlame::Server,
        (false, false) if records.iter().any(|r| !blame_short(&r.finding).is_empty()) => AppBlame::NotSeen,
        (false, false) => AppBlame::None,
    }
}

/// Browsers ship their own encryption: the Windows setting does not change
/// them, and updating them is the fix.
pub fn is_browser(app: &AppId) -> bool {
    let file = app.path.as_deref().and_then(|p| p.rsplit(['\\', '/']).next()).unwrap_or("").to_ascii_lowercase();
    ["chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe"].contains(&file.as_str())
}

/// The Windows Schannel switch: hybrid ML-KEM key exchange in Windows' own
/// TLS, generally available but off by default (Windows 11 24H2/25H2 and
/// Server 2025, KB5089573).
pub const SCHANNEL_COMMAND: &str = "Enable-TlsEccCurve -Name \"X25519_MLKEM768\" -Position 0";
/// Microsoft's FAQ on Windows TLS 1.3 and post-quantum key exchange.
pub const SCHANNEL_GUIDE: &str =
    "https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/windows-tls-1-3-and-post-quantum-crypto-faq/4556389";

/// Whether to show the Windows setting for an app: it is not a browser, and
/// at least one of its harvestable TLS/QUIC connections had no post-quantum
/// offer from the app. Exposed connections are left out: their cause (an old
/// TLS version, RSA key transport, a weak cipher) is one the setting can't
/// change.
pub fn windows_fix_applies(app: &AppId, records: &[&Record]) -> bool {
    !is_browser(app)
        && records.iter().any(|r| {
            let f = &r.finding;
            f.blame == Some(Blame::Client)
                && f.protocol != Protocol::Ssh
                && f.verdict == Verdict::FineToday
        })
}

/// "2026-11-25" for Unix milliseconds (UTC): the same in every language.
pub fn short_date(ms: u64) -> String {
    crate::export::date(ms)
}

/// "just now", "4 min ago", "2 h ago", "yesterday", "5 days ago".
pub fn ago(now_ms: u64, then_ms: u64) -> String {
    let t = s();
    let secs = now_ms.saturating_sub(then_ms) / 1000;
    let n = |n: u64| n.to_string();
    match secs {
        0..60 => t.ago_now.into(),
        60..3_600 => fill(t.ago_min, &[("n", &n(secs / 60))]),
        3_600..86_400 => fill(t.ago_hour, &[("n", &n(secs / 3_600))]),
        86_400..172_800 => t.ago_yesterday.into(),
        _ => fill(t.ago_days, &[("n", &n(secs / 86_400))]),
    }
}

// ---------------------------------------------------------------- detail

/// One connection in the detail pane.
#[derive(Clone, Debug, PartialEq)]
pub struct Conn {
    /// The site (in an app's detail) or the app (in a site's detail).
    pub title: String,
    pub verdict: Verdict,
    pub mark: Mark,
    /// The main plain-English reason.
    pub reason: String,
    /// Further reasons, if any.
    pub more: Vec<String>,
    pub advice: &'static str,
    /// Who held back quantum-safe encryption, when known.
    pub blame: Option<&'static str>,
    pub technical: String,
    /// Certificate details (Pro): the key label and its note.
    pub cert: Option<(String, String)>,
    pub count: u64,
    pub when: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Detail {
    pub key: RowKey,
    pub title: String,
    pub subtitle: String,
    pub initial: String,
    pub seed: u64,
    pub worst: Verdict,
    pub mark: Mark,
    pub so_what: &'static str,
    pub advice: &'static str,
    /// Show the Windows setting that turns on quantum-safe key exchange.
    pub windows_fix: bool,
    pub summary: String,
    pub conns: Vec<Conn>,
    /// Connections beyond [`MAX_DETAIL`], not listed.
    pub hidden: usize,
}

fn conn(r: &Record, title: String, target: Target, now_ms: u64) -> Conn {
    let f = &r.finding;
    let note = f.auth.as_ref().and_then(auth_reason).filter(|(exposed, _)| !exposed);
    let mut reasons = f.reasons.iter().filter(|s| note.as_ref().is_none_or(|(_, n)| n != *s));
    let reason = reasons.next().map(|r| i18n::reason(r)).unwrap_or_else(|| so_what(f.verdict).to_owned());
    Conn {
        title,
        verdict: f.verdict,
        mark: mark_of(f),
        reason,
        more: reasons.map(|r| i18n::reason(r)).collect(),
        advice: advice(f, target),
        blame: blame_sentence(f),
        technical: technical(f),
        cert: f.auth.as_ref().map(|a| {
            let text = i18n::reason(&note.map(|(_, n)| n).unwrap_or_else(|| "The server's identity key.".into()));
            (a.label.clone(), text)
        }),
        count: r.count,
        when: ago(now_ms, f.last_seen),
    }
}

/// The worst record decides the headline advice; ties go to the most recent.
/// Connections already open when watching started only count when there is
/// nothing else.
fn worst_record<'a>(records: &[&'a Record]) -> Option<&'a Record> {
    records
        .iter()
        .copied()
        .max_by_key(|r| (!is_already_open(&r.finding), r.finding.verdict.severity(), r.finding.last_seen))
}

fn sorted_worst_first(mut records: Vec<&Record>) -> Vec<&Record> {
    records.sort_by(|a, b| {
        is_already_open(&a.finding)
            .cmp(&is_already_open(&b.finding))
            .then(b.finding.verdict.severity().cmp(&a.finding.verdict.severity()))
            .then(b.finding.last_seen.cmp(&a.finding.last_seen))
    });
    records
}

/// The app-level "what can I do": the worst connection's advice, made
/// specific with who held back quantum-safe encryption. An app that asks for
/// it (or already uses it somewhere) is not told to update; a browser that
/// does not ask is told to update; any other app that does not ask gets the
/// "update, or ask its maker" line.
pub fn app_advice(app: &AppId, records: &[&Record]) -> &'static str {
    let Some(worst) = worst_record(records) else { return s().nothing_to_do };
    if worst.finding.verdict != Verdict::FineToday {
        return advice(&worst.finding, Target::App);
    }
    let harvestable: Vec<&Finding> =
        records.iter().map(|r| &r.finding).filter(|f| f.verdict == Verdict::FineToday).collect();
    let client = harvestable.iter().find(|f| f.blame == Some(Blame::Client));
    if let Some(f) = client {
        return if is_browser(app) && f.protocol != Protocol::Ssh { s().adv_browser } else { advice(f, Target::App) };
    }
    if let Some(f) = harvestable.iter().find(|f| f.blame == Some(Blame::Server)) {
        return advice(f, Target::App);
    }
    if records.iter().any(|r| r.finding.verdict == Verdict::QuantumSafe) {
        return s().adv_app_safe;
    }
    advice(&worst.finding, Target::App)
}

pub fn app_detail(store: &Store, scope: Scope, app: &AppId, publisher: Option<&str>, now_ms: u64) -> Detail {
    let records = sorted_worst_first(store.records_for_app(app, scope));
    let worst = worst_record(&records);
    let count: u64 = records.iter().map(|r| r.count).sum();
    let mut sites: Vec<&Endpoint> = records.iter().map(|r| &r.endpoint).collect();
    sites.sort();
    sites.dedup();
    let subtitle = match (publisher, &app.path) {
        (Some(p), _) => p.to_owned(),
        (None, Some(path)) => path.clone(),
        (None, None) => String::new(),
    };
    let last = records.iter().map(|r| r.finding.last_seen).max().unwrap_or(0);
    Detail {
        key: RowKey::App(app_key(app)),
        title: display_name(&app.name),
        subtitle,
        initial: initial(&display_name(&app.name)),
        seed: seed(&app.name.to_lowercase()),
        worst: worst.map_or(Verdict::Unknown, |r| r.finding.verdict),
        mark: worst.map_or(Mark::Verdict(Verdict::Unknown), |r| mark_of(&r.finding)),
        so_what: so_what(worst.map_or(Mark::Verdict(Verdict::Unknown), |r| mark_of(&r.finding))),
        advice: app_advice(app, &records),
        windows_fix: windows_fix_applies(app, &records),
        summary: format!(
            "{} \u{b7} {} \u{b7} {}",
            i18n::connections(count),
            i18n::sites(sites.len() as u64),
            fill(s().last_seen, &[("when", &ago(now_ms, last))])
        ),
        hidden: records.len().saturating_sub(MAX_DETAIL),
        conns: records
            .iter()
            .take(MAX_DETAIL)
            .map(|r| conn(r, endpoint_label(&r.endpoint), Target::App, now_ms))
            .collect(),
    }
}

pub fn endpoint_detail(store: &Store, scope: Scope, endpoint: &Endpoint, now_ms: u64) -> Detail {
    let records = sorted_worst_first(store.records_for_endpoint(endpoint, scope));
    let worst = worst_record(&records);
    let count: u64 = records.iter().map(|r| r.count).sum();
    let mut apps: Vec<AppId> = Vec::new();
    for r in &records {
        if !apps.iter().any(|a| app_key(a) == app_key(&r.app)) {
            apps.push(r.app.clone());
        }
    }
    apps.sort_by(|a, b| a.name.cmp(&b.name));
    let address = records.first().map(|r| r.finding.remote.to_string()).unwrap_or_default();
    let subtitle = if records.first().is_some_and(|r| r.finding.server_name.is_some()) {
        address
    } else {
        s().site_name_not_seen.to_owned()
    };
    let last = records.iter().map(|r| r.finding.last_seen).max().unwrap_or(0);
    let title = endpoint_label(endpoint);
    Detail {
        key: RowKey::Endpoint(endpoint.clone()),
        initial: initial(&title),
        seed: seed(&title),
        title,
        subtitle,
        worst: worst.map_or(Verdict::Unknown, |r| r.finding.verdict),
        mark: worst.map_or(Mark::Verdict(Verdict::Unknown), |r| mark_of(&r.finding)),
        so_what: so_what(worst.map_or(Mark::Verdict(Verdict::Unknown), |r| mark_of(&r.finding))),
        advice: worst.map_or(s().nothing_to_do, |r| advice(&r.finding, Target::Endpoint)),
        windows_fix: false,
        summary: format!(
            "{} \u{b7} {} \u{b7} {}",
            i18n::connections(count),
            i18n::apps(apps.len() as u64),
            fill(s().last_seen, &[("when", &ago(now_ms, last))])
        ),
        hidden: records.len().saturating_sub(MAX_DETAIL),
        conns: records
            .iter()
            .take(MAX_DETAIL)
            .map(|r| conn(r, display_name(&r.app.name), Target::Endpoint, now_ms))
            .collect(),
    }
}

/// Everything the list and header need, built in one pass over the store.
pub struct Snapshot {
    pub overview: Overview,
    pub apps: Vec<AppSummary>,
    pub app_rows: Vec<Row>,
    pub endpoint_rows: Vec<Row>,
    /// When the oldest connection in scope was first seen.
    pub since: Option<u64>,
}

pub fn snapshot(store: &Store, scope: Scope) -> Snapshot {
    let apps = store.apps(scope);
    let endpoints = store.endpoints(scope);
    let total = store.overall(scope).by_verdict;
    let since = store.records(scope).iter().map(|r| r.finding.first_seen).min();
    Snapshot {
        since,
        overview: overview(&apps, endpoints.len(), &total),
        app_rows: app_rows(&apps),
        endpoint_rows: endpoint_rows(&endpoints),
        apps,
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use cipher_watch_engine::classify::{R_ALREADY_OPEN, R_CLASSICAL, R_POST_QUANTUM, R_RSA_KEY_TRANSPORT};
    use cipher_watch_engine::model::{AuthKey, KeyExchange, unix_ms};

    pub fn finding(host: &str, verdict: Verdict, at: u64) -> Finding {
        let (kex, reason) = match verdict {
            Verdict::QuantumSafe => (KeyExchange::new(KexKind::Hybrid, "X25519MLKEM768"), R_POST_QUANTUM),
            Verdict::FineToday => (KeyExchange::new(KexKind::EllipticCurve, "x25519"), R_CLASSICAL),
            Verdict::Exposed => (KeyExchange::new(KexKind::RsaKeyTransport, "RSA key transport"), R_RSA_KEY_TRANSPORT),
            Verdict::Unknown => (KeyExchange::unknown(), R_ALREADY_OPEN),
        };
        Finding {
            schema: 1,
            protocol: Protocol::Tls,
            version: Some(if verdict == Verdict::Exposed { "TLS 1.2" } else { "TLS 1.3" }.into()),
            server_name: Some(host.into()),
            remote: "203.0.113.5:443".parse().unwrap(),
            local_port: 50_000,
            key_exchange: kex,
            cipher: Some("TLS_AES_128_GCM_SHA256".into()),
            auth: None,
            verdict,
            reasons: vec![reason.into()],
            first_seen: at,
            last_seen: at,
            blame: None,
        }
    }

    fn store() -> (Store, AppId, AppId) {
        let now = unix_ms(std::time::SystemTime::now());
        let mut s = Store::new();
        let edge = AppId::new("Microsoft Edge", Some("C:\\Edge\\msedge.exe".into()));
        let bird = AppId::new("Thunderbird", None);
        s.record_finding(&edge, None, &finding("www.bing.com", Verdict::QuantumSafe, now));
        s.record_finding(&edge, None, &finding("www.bing.com", Verdict::QuantumSafe, now));
        s.record_finding(&edge, None, &finding("news.example", Verdict::FineToday, now));
        s.record_finding(&bird, None, &finding("imap.example", Verdict::Exposed, now));
        s.record_finding(&bird, None, &finding("news.example", Verdict::FineToday, now));
        (s, edge, bird)
    }

    #[test]
    fn already_open_is_shown_apart() {
        let now = unix_ms(std::time::SystemTime::now());
        let mut s = Store::new();
        let chrome = AppId::new("Google Chrome", None);
        let teams = AppId::new("Microsoft Teams", None);
        s.record_finding(&chrome, None, &finding("a.example", Verdict::Unknown, now));
        s.record_finding(&chrome, None, &finding("b.example", Verdict::QuantumSafe, now));
        s.record_finding(&teams, None, &finding("c.example", Verdict::Unknown, now));
        let snap = snapshot(&s, Scope::Session);

        // Chrome shows its real verdict; Teams, with nothing but connections
        // open before watching, shows "Already open" and sorts last.
        let titles: Vec<&str> = snap.app_rows.iter().map(|r| r.title.as_str()).collect();
        assert_eq!(titles, ["Google Chrome", "Microsoft Teams"]);
        assert_eq!(snap.app_rows[0].mark, Mark::Verdict(Verdict::QuantumSafe));
        assert_eq!(snap.app_rows[1].mark, Mark::AlreadyOpen);
        assert!(snap.app_rows[1].spoken.contains("Already open"));

        // Not "not rated yet", and not in the bar.
        assert_eq!(snap.overview.counts, [1, 0, 0, 0]);
        assert_eq!(snap.overview.already_open, 2);
        assert_eq!(snap.overview.connections, 3);

        let d = app_detail(&s, Scope::Session, &chrome, None, now);
        assert_eq!(d.mark, Mark::Verdict(Verdict::QuantumSafe));
        assert_eq!(d.conns.last().unwrap().mark, Mark::AlreadyOpen);
        let d = app_detail(&s, Scope::Session, &teams, None, now);
        assert_eq!(d.mark, Mark::AlreadyOpen);
        assert!(d.so_what.contains("open before you started watching"), "{}", d.so_what);
    }

    #[test]
    fn rows_roll_up_worst_first_with_counts() {
        let (s, edge, _) = store();
        let snap = snapshot(&s, Scope::Session);
        let titles: Vec<&str> = snap.app_rows.iter().map(|r| r.title.as_str()).collect();
        assert_eq!(titles, ["Thunderbird", "Microsoft Edge"]);
        assert_eq!(snap.app_rows[0].worst, Verdict::Exposed);
        assert_eq!(snap.app_rows[1].subtitle, "Connections: 3 \u{b7} Sites: 2");
        assert_eq!(snap.app_rows[1].key, RowKey::App(app_key(&edge)));
        assert_eq!(snap.app_rows[1].initial, "M");
        assert!(snap.app_rows[0].spoken.contains("Exposed"));

        let sites: Vec<&str> = snap.endpoint_rows.iter().map(|r| r.title.as_str()).collect();
        assert_eq!(sites[0], "imap.example");
        let news = snap.endpoint_rows.iter().find(|r| r.title == "news.example").unwrap();
        assert_eq!(news.subtitle, "Microsoft Edge and Thunderbird \u{b7} Connections: 2");

        assert_eq!(snap.overview.counts, [2, 2, 1, 0]);
        assert_eq!(snap.overview.apps_exposed, 1);
        // Both apps send traffic that could be read later; one is exposed.
        assert_eq!(snap.overview.headline, "Every app on this PC is sending traffic that could be read later");
        assert_eq!(snap.overview.weak_line.as_deref(), Some("1 of them uses encryption that is weak right now"));
        assert_eq!(snap.overview.share_line.as_deref(), Some("60% of this PC's connections can be harvested today"));
        assert_eq!((snap.overview.apps_safe, snap.overview.apps_at_risk), (0, 2));
        assert_eq!(snap.overview.detail, "Connections: 5 \u{b7} Sites and servers: 3");
    }

    #[test]
    fn filter_by_search_and_exposed() {
        let (s, ..) = store();
        let snap = snapshot(&s, Scope::Session);
        assert_eq!(filter(&snap.app_rows, "", false), vec![0, 1]);
        assert_eq!(filter(&snap.app_rows, "", true), vec![0]);
        assert_eq!(filter(&snap.app_rows, "EDGE", false), vec![1]);
        assert_eq!(filter(&snap.app_rows, "msedge", false), vec![1], "matches the path too");
        assert!(filter(&snap.app_rows, "edge", true).is_empty());
        // Sites match the apps that use them.
        let rows = &snap.endpoint_rows;
        let hits: Vec<&str> = filter(rows, "thunder", false).iter().map(|&i| rows[i].title.as_str()).collect();
        assert_eq!(hits.len(), 2);
    }

    #[test]
    fn headline_wording_for_zero_one_and_many() {
        // (apps, safe, at risk, connections)
        assert_eq!(headline(0, 0, 0, 0), "No connections seen yet");
        assert_eq!(headline(1, 1, 0, 4), "The only app seen so far is quantum safe. Nothing recorded today can be read later.");
        assert_eq!(headline(14, 14, 0, 90), "All 14 apps are quantum safe. Nothing recorded today can be read later.");
        assert_eq!(headline(14, 12, 0, 90), "12 of 14 apps are quantum safe. The rest are not rated yet.");
        assert_eq!(headline(3, 0, 0, 5), "Apps seen, but none rated yet");
        assert_eq!(headline(1, 0, 1, 1), "The only app seen so far is sending traffic that could be read later");
        assert_eq!(headline(3, 0, 3, 9), "Every app on this PC is sending traffic that could be read later");
        assert_eq!(headline(18, 10, 8, 200), "8 of 18 apps are sending traffic that could be read later");
        assert_eq!(weak_line(18, 0), None);
        assert_eq!(weak_line(1, 1).as_deref(), Some("It uses encryption that is weak right now"));
        assert_eq!(weak_line(18, 1).as_deref(), Some("1 of them uses encryption that is weak right now"));
        assert_eq!(weak_line(18, 3).as_deref(), Some("3 of them use encryption that is weak right now"));
        assert_eq!(harvest_share(&[0, 0, 0, 5]), None);
        assert_eq!(harvest_share(&[39, 60, 1, 0]), Some(61));
        assert_eq!(harvest_share(&[999, 1, 0, 0]), Some(1), "never rounds a real share to 0");
        assert_eq!(harvest_share(&[1, 999, 0, 0]), Some(99), "never rounds a partial share to 100");
        assert_eq!(readiness_score(&[39, 60, 1, 0]), Some(39));
    }

    #[test]
    fn advice_follows_the_cause() {
        let now = 1_000;
        let mut f = finding("a.example", Verdict::QuantumSafe, now);
        assert_eq!(advice(&f, Target::App), "Nothing to do.");
        f = finding("a.example", Verdict::FineToday, now);
        assert!(advice(&f, Target::App).starts_with("Update this app"));
        assert!(advice(&f, Target::Endpoint).contains("has not switched on quantum-safe encryption"));
        // The app asked; the server said no.
        f.blame = Some(Blame::Server);
        assert!(advice(&f, Target::App).starts_with("This app already asks"));
        assert!(advice(&f, Target::Endpoint).contains("X25519MLKEM768"));
        f.version = Some("TLS 1.2".into());
        assert!(advice(&f, Target::App).contains("TLS 1.2, which can never carry"));
        f.version = Some("TLS 1.3".into());
        f.protocol = Protocol::Ssh;
        assert!(advice(&f, Target::App).contains("Update the server"));
        f.blame = Some(Blame::Client);
        assert!(advice(&f, Target::App).contains("SSH client and server"));

        f = finding("a.example", Verdict::Exposed, now);
        assert!(advice(&f, Target::App).contains("older method"), "RSA key transport is the server's choice");
        f.version = Some("TLS 1.0".into());
        assert!(advice(&f, Target::App).starts_with("Update the app or device"));
        assert!(advice(&f, Target::Endpoint).starts_with("Update the device or service"));
        f.version = Some("TLS 1.2".into());
        f.cipher = Some("TLS_RSA_WITH_3DES_EDE_CBC_SHA".into());
        assert!(advice(&f, Target::App).starts_with("Update the app or device"));
        f.cipher = None;
        f.auth = Some(AuthKey::rsa(Some(1024)));
        assert!(advice(&f, Target::App).contains("considered too weak"));
        f.protocol = Protocol::Ssh;
        assert!(advice(&f, Target::App).contains("SSH client"));

        f = finding("a.example", Verdict::Unknown, now);
        assert!(advice(&f, Target::App).contains("Restart the app"));
        f.reasons = vec!["Something else.".into()];
        assert!(advice(&f, Target::App).contains("once it sees"));
    }

    #[test]
    fn blame_drives_app_advice_and_the_windows_setting() {
        let now = unix_ms(std::time::SystemTime::now());
        let mut s = Store::new();
        let chrome = AppId::new("Google Chrome", Some(r"C:\Chrome\chrome.exe".into()));
        let mail = AppId::new("Mail", Some(r"C:\Mail\mail.exe".into()));
        let tool = AppId::new("Tool", None);
        let mut f = finding("a.example", Verdict::FineToday, now);
        f.blame = Some(Blame::Client);
        s.record_finding(&chrome, None, &f);
        s.record_finding(&mail, None, &f);
        f.blame = Some(Blame::Server);
        s.record_finding(&tool, None, &f);
        assert!(is_browser(&chrome) && !is_browser(&mail));

        let d = app_detail(&s, Scope::Session, &chrome, None, now);
        assert!(d.advice.starts_with("Update the browser"), "{}", d.advice);
        assert!(!d.windows_fix, "browsers bring their own encryption");
        assert_eq!(d.conns[0].blame, Some("The app didn't ask for quantum-safe encryption."));

        let d = app_detail(&s, Scope::Session, &mail, None, now);
        assert!(d.advice.starts_with("Update this app"), "{}", d.advice);
        assert!(d.windows_fix);

        let d = app_detail(&s, Scope::Session, &tool, None, now);
        assert!(d.advice.starts_with("This app already asks"), "{}", d.advice);
        assert!(!d.windows_fix);
        assert_eq!(d.conns[0].blame, Some("The app asked for quantum-safe encryption, but the server said no."));

        // Exports: short values, "not seen" when unknown, empty when it doesn't apply.
        let mut g = finding("b.example", Verdict::FineToday, now);
        assert_eq!(blame_short(&g), "Not seen");
        g.blame = Some(Blame::Server);
        assert_eq!(blame_short(&g), "Server said no");
        assert_eq!(blame_short(&finding("c.example", Verdict::QuantumSafe, now)), "");
        let records = s.records(Scope::Session);
        assert_eq!(blame_summary(&records), AppBlame::Both);
    }

    #[test]
    fn detail_puts_reasons_first_and_separates_certificate_notes() {
        let (mut s, edge, _) = store();
        let now = unix_ms(std::time::SystemTime::now());
        let mut f = finding("cdn.example", Verdict::FineToday, now);
        let note = auth_reason(&AuthKey::ecdsa("P256", Some(256))).unwrap().1;
        f.reasons.push(note.clone());
        f.auth = Some(AuthKey::ecdsa("P256", Some(256)));
        s.record_finding(&edge, None, &f);
        let d = app_detail(&s, Scope::Session, &edge, Some("Microsoft Corporation"), now);
        assert_eq!(d.subtitle, "Microsoft Corporation");
        assert_eq!(d.worst, Verdict::FineToday);
        assert!(d.summary.starts_with("Connections: 4 \u{b7} Sites: 3 \u{b7} last seen"), "{}", d.summary);
        assert!(d.advice.contains("already uses quantum-safe"), "{}", d.advice);
        // Worst first, quantum safe last.
        assert_eq!(d.conns.last().unwrap().verdict, Verdict::QuantumSafe);
        let cdn = d.conns.iter().find(|c| c.title == "cdn.example").unwrap();
        assert_eq!(cdn.reason, R_CLASSICAL);
        assert!(cdn.more.is_empty(), "the identity note is certificate detail, not a reason");
        assert_eq!(cdn.cert, Some(("ECDSA-P256".into(), note)));
        assert_eq!(cdn.technical, "TLS 1.3 \u{b7} x25519 \u{b7} TLS_AES_128_GCM_SHA256");

        let ep = Endpoint { host: "news.example".into(), port: 443 };
        let d = endpoint_detail(&s, Scope::Session, &ep, now);
        assert_eq!(d.conns.len(), 2);
        assert_eq!(d.subtitle, "203.0.113.5:443");
        assert!(d.summary.starts_with("Connections: 2 \u{b7} Apps: 2 \u{b7} last seen"), "{}", d.summary);
    }

    #[test]
    fn motion_marks_new_rows_and_verdict_changes() {
        let (mut s, edge, _) = store();
        let mut motion = Motion::default();
        let mut rows = snapshot(&s, Scope::Session).app_rows;
        motion.apply(&mut rows, 10.0, false);
        assert!(rows.iter().all(|r| r.appeared == f64::NEG_INFINITY), "first load is shown settled");
        let now = unix_ms(std::time::SystemTime::now());
        s.record_finding(&edge, None, &finding("bad.example", Verdict::Exposed, now));
        s.record_finding(&AppId::new("Spotify", None), None, &finding("x.example", Verdict::FineToday, now));
        let mut rows = snapshot(&s, Scope::Session).app_rows;
        motion.apply(&mut rows, 20.0, true);
        let edge_row = rows.iter().find(|r| r.title == "Microsoft Edge").unwrap();
        assert_eq!((edge_row.previous, edge_row.worst, edge_row.changed), (Mark::Verdict(Verdict::FineToday), Verdict::Exposed, 20.0));
        assert_eq!(rows.iter().find(|r| r.title == "Spotify").unwrap().appeared, 20.0);
    }

    #[test]
    fn small_helpers() {
        assert_eq!(ago(100_000, 99_000), "just now");
        assert_eq!(ago(10 * 60_000, 0), "10 min ago");
        assert_eq!(ago(3 * 3_600_000, 0), "3 h ago");
        assert_eq!(ago(30 * 3_600_000, 0), "yesterday");
        assert_eq!(ago(5 * 86_400_000, 0), "5 days ago");
        assert_eq!(endpoint_label(&Endpoint { host: "a.example".into(), port: 443 }), "a.example");
        assert_eq!(endpoint_label(&Endpoint { host: "10.0.0.1".into(), port: 22 }), "10.0.0.1:22");
        assert_eq!(used_by(&[]), "");
        let a = |n: &str| AppId::new(n, None);
        assert_eq!(used_by(&[a("A"), a("B"), a("C")]), "A and 2 more");
        assert_eq!(seed("edge"), seed("edge"));
        assert_eq!(short_date(1_764_489_600_000), "2025-11-30");
        assert_eq!(short_date(0), "1970-01-01");
        assert_eq!(initial("7-Zip"), "7");
    }
}
