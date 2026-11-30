//! What the window shows, worked out from the engine's `Store` once per
//! change rather than once per frame: list rows, the headline, the detail of
//! the selected row, and the plain-English "so what" and "what can I do"
//! sentences. Plain functions, unit-tested; nothing here draws.

use std::collections::HashMap;

use cipher_watch_engine::classify::{auth_reason, is_already_open};
use cipher_watch_engine::model::{Finding, KexKind, Protocol, Verdict};
use cipher_watch_engine::store::{AppId, AppSummary, Endpoint, EndpointSummary, Record, Scope, Store, Summary, VerdictCounts};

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

pub fn plural(n: u64, one: &str, many: &str) -> String {
    if n == 1 { format!("1 {one}") } else { format!("{n} {many}") }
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
            let subtitle = format!(
                "{} \u{b7} {}",
                plural(a.summary.count, "connection", "connections"),
                plural(a.endpoints as u64, "site", "sites")
            );
            let haystack = format!("{} {}", a.app.name, a.app.path.as_deref().unwrap_or("")).to_lowercase();
            row(RowKey::App(app_key(&a.app)), a.app.name.clone(), subtitle, &a.summary, haystack)
        })
        .collect()
}

/// "Microsoft Edge", "Microsoft Edge and Teams", "Microsoft Edge and 2 more".
pub fn used_by(apps: &[AppId]) -> String {
    match apps {
        [] => String::new(),
        [a] => a.name.clone(),
        [a, b] => format!("{} and {}", a.name, b.name),
        [a, rest @ ..] => format!("{} and {} more", a.name, rest.len()),
    }
}

pub fn endpoint_rows(endpoints: &[EndpointSummary]) -> Vec<Row> {
    endpoints
        .iter()
        .map(|e| {
            let subtitle = format!("{} \u{b7} {}", used_by(&e.apps), plural(e.summary.count, "connection", "connections"));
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
    pub apps_exposed: usize,
    pub sites: usize,
    pub headline: String,
    /// "212 connections to 31 sites"
    pub detail: String,
    /// What a screen reader says for the bar.
    pub spoken_bar: String,
}

pub fn counts_array(c: &VerdictCounts) -> [u64; 4] {
    [c.quantum_safe, c.fine_today, c.exposed, c.unknown]
}

/// The one-sentence answer. Counts apps; the verb follows whether there was
/// one exposed connection or several.
pub fn headline(apps: usize, apps_exposed: usize, connections: u64, exposed_connections: u64) -> String {
    if connections == 0 || apps == 0 {
        return "No connections seen yet".into();
    }
    if apps_exposed == 0 {
        return format!("No exposed connections from {}", plural(apps as u64, "app", "apps"));
    }
    let what = if exposed_connections == 1 { "an exposed connection" } else { "exposed connections" };
    if apps_exposed >= apps {
        return if apps == 1 { format!("1 app made {what}") } else { format!("All {apps} apps made {what}") };
    }
    format!("{apps_exposed} of {apps} apps made {what}")
}

pub fn overview(apps: &[AppSummary], sites: usize, total: &VerdictCounts) -> Overview {
    let counts = counts_array(total);
    let connections = total.total();
    let apps_exposed = apps.iter().filter(|a| a.summary.worst == Verdict::Exposed).count();
    let detail = if connections == 0 {
        String::new()
    } else {
        format!(
            "{} to {}",
            plural(connections, "connection", "connections"),
            plural(sites as u64, "site or server", "sites and servers")
        )
    };
    let mut spoken_bar = format!(
        "{} quantum safe, {} fine today, {} exposed, {} unknown",
        counts[0], counts[1], counts[2], counts[3]
    );
    if total.already_open > 0 {
        spoken_bar.push_str(&format!(", {} already open before watching started", total.already_open));
    }
    Overview {
        counts,
        already_open: total.already_open,
        connections,
        apps: apps.len(),
        apps_exposed,
        sites,
        headline: headline(apps.len(), apps_exposed, connections, total.exposed),
        detail,
        spoken_bar,
    }
}

// ---------------------------------------------------------------- sentences

/// "So what?" for a verdict, in one plain sentence.
pub fn so_what(m: impl Into<Mark>) -> &'static str {
    let v = match m.into() {
        Mark::Verdict(v) => v,
        Mark::AlreadyOpen => {
            return "These connections were open before you started watching, so their setup wasn't seen. They are rated when the app connects again.";
        }
    };
    match v {
        Verdict::QuantumSafe => "Traffic recorded today stays private even if RSA and elliptic curves are broken.",
        Verdict::FineToday => {
            "No known practical attack today, but traffic recorded now could be read if quantum computers break the key exchange."
        }
        Verdict::Exposed => {
            "Anyone who records this traffic could read it if RSA is broken, and some of it may use weak settings already."
        }
        Verdict::Unknown => "The connection is encrypted, but Cipher Watch has not seen enough of its start to rate it.",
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
    match f.verdict {
        Verdict::QuantumSafe => "Nothing to do.",
        Verdict::FineToday => match (f.protocol, target) {
            (Protocol::Ssh, _) => "Nothing to do now. Recent SSH versions switch to a quantum-safe key exchange on their own.",
            (_, Target::App) => "Nothing to do now. Keep the app updated: quantum-safe encryption usually arrives in an update.",
            (_, Target::Endpoint) => "Nothing to do now. This changes when the service upgrades its servers.",
        },
        Verdict::Exposed => {
            if f.protocol == Protocol::Ssh {
                "Turn on a modern key exchange (curve25519 or mlkem768) in your SSH client, or update the device's firmware."
            } else if has_short_key(f) {
                "A key this short is considered too weak. Contact the service before trusting it with anything sensitive."
            } else if has_outdated_version(f) || has_weak_cipher(f) {
                match target {
                    Target::App => "Update the app or device. If it is up to date, ask its maker to drop the old encryption.",
                    Target::Endpoint => "Update the device or service if it is yours; otherwise avoid sending anything sensitive to it.",
                }
            } else if matches!(f.key_exchange.kind, KexKind::RsaKeyTransport | KexKind::StaticDh | KexKind::Anonymous) {
                "The server chose the older method. Avoid sending anything sensitive here and ask the service to upgrade."
            } else {
                "Update the app, and contact the service if it keeps happening."
            }
        }
        Verdict::Unknown => {
            if f.reasons.iter().any(|r| r.contains("already open")) {
                "Nothing to do. Restart the app to let Cipher Watch see a fresh connection."
            } else {
                "Nothing to do. Cipher Watch rates it once it sees a handshake it understands."
            }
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

/// "25 Nov" for Unix milliseconds (UTC).
pub fn short_date(ms: u64) -> String {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let date = crate::export::date(ms);
    let month = date[5..7].parse::<usize>().unwrap_or(1).clamp(1, 12);
    let day = date[8..10].trim_start_matches('0');
    format!("{day} {}", MONTHS[month - 1])
}

/// "just now", "4 min ago", "2 h ago", "yesterday", "5 days ago".
pub fn ago(now_ms: u64, then_ms: u64) -> String {
    let s = now_ms.saturating_sub(then_ms) / 1000;
    match s {
        0..60 => "just now".into(),
        60..3_600 => format!("{} min ago", s / 60),
        3_600..86_400 => format!("{} h ago", s / 3_600),
        86_400..172_800 => "yesterday".into(),
        _ => format!("{} days ago", s / 86_400),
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
    pub summary: String,
    pub conns: Vec<Conn>,
    /// Connections beyond [`MAX_DETAIL`], not listed.
    pub hidden: usize,
}

fn conn(r: &Record, title: String, target: Target, now_ms: u64) -> Conn {
    let f = &r.finding;
    let note = f.auth.as_ref().and_then(auth_reason).filter(|(exposed, _)| !exposed);
    let mut reasons = f.reasons.iter().filter(|s| note.as_ref().is_none_or(|(_, n)| n != *s));
    let reason = reasons.next().cloned().unwrap_or_else(|| so_what(f.verdict).to_owned());
    Conn {
        title,
        verdict: f.verdict,
        mark: mark_of(f),
        reason,
        more: reasons.cloned().collect(),
        advice: advice(f, target),
        technical: technical(f),
        cert: f.auth.as_ref().map(|a| {
            let text = note.map(|(_, n)| n).unwrap_or_else(|| "The server's identity key.".into());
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

/// The app-level "what can I do": the worst connection's advice, except
/// that an app which already uses quantum-safe encryption somewhere is not
/// told to update - its classical connections are the sites' choice.
fn app_advice(worst: Option<&Record>, records: &[&Record]) -> &'static str {
    let Some(worst) = worst else { return "Nothing to do." };
    let any_safe = records.iter().any(|r| r.finding.verdict == Verdict::QuantumSafe);
    if worst.finding.verdict == Verdict::FineToday && any_safe {
        return "Nothing to do. This app already uses quantum-safe encryption wherever a site supports it; the rest is up to each site.";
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
        title: app.name.clone(),
        subtitle,
        initial: initial(&app.name),
        seed: seed(&app.name.to_lowercase()),
        worst: worst.map_or(Verdict::Unknown, |r| r.finding.verdict),
        mark: worst.map_or(Mark::Verdict(Verdict::Unknown), |r| mark_of(&r.finding)),
        so_what: so_what(worst.map_or(Mark::Verdict(Verdict::Unknown), |r| mark_of(&r.finding))),
        advice: app_advice(worst, &records),
        summary: format!(
            "{} to {}, last seen {}",
            plural(count, "connection", "connections"),
            plural(sites.len() as u64, "site", "sites"),
            ago(now_ms, last)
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
        "Site name not seen".into()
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
        advice: worst.map_or("Nothing to do.", |r| advice(&r.finding, Target::Endpoint)),
        summary: format!(
            "{} from {}, last seen {}",
            plural(count, "connection", "connections"),
            plural(apps.len() as u64, "app", "apps"),
            ago(now_ms, last)
        ),
        hidden: records.len().saturating_sub(MAX_DETAIL),
        conns: records
            .iter()
            .take(MAX_DETAIL)
            .map(|r| conn(r, r.app.name.clone(), Target::Endpoint, now_ms))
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
        assert_eq!(snap.app_rows[1].subtitle, "3 connections \u{b7} 2 sites");
        assert_eq!(snap.app_rows[1].key, RowKey::App(app_key(&edge)));
        assert_eq!(snap.app_rows[1].initial, "M");
        assert!(snap.app_rows[0].spoken.contains("Exposed"));

        let sites: Vec<&str> = snap.endpoint_rows.iter().map(|r| r.title.as_str()).collect();
        assert_eq!(sites[0], "imap.example");
        let news = snap.endpoint_rows.iter().find(|r| r.title == "news.example").unwrap();
        assert_eq!(news.subtitle, "Microsoft Edge and Thunderbird \u{b7} 2 connections");

        assert_eq!(snap.overview.counts, [2, 2, 1, 0]);
        assert_eq!(snap.overview.apps_exposed, 1);
        assert_eq!(snap.overview.headline, "1 of 2 apps made an exposed connection");
        assert_eq!(snap.overview.detail, "5 connections to 3 sites and servers");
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
        assert_eq!(headline(0, 0, 0, 0), "No connections seen yet");
        assert_eq!(headline(1, 0, 4, 0), "No exposed connections from 1 app");
        assert_eq!(headline(14, 0, 90, 0), "No exposed connections from 14 apps");
        assert_eq!(headline(1, 1, 1, 1), "1 app made an exposed connection");
        assert_eq!(headline(1, 1, 5, 3), "1 app made exposed connections");
        assert_eq!(headline(3, 3, 9, 4), "All 3 apps made exposed connections");
        assert_eq!(headline(18, 1, 200, 1), "1 of 18 apps made an exposed connection");
        assert_eq!(headline(18, 3, 200, 7), "3 of 18 apps made exposed connections");
        assert_eq!(plural(1, "site", "sites"), "1 site");
        assert_eq!(plural(0, "site", "sites"), "0 sites");
    }

    #[test]
    fn advice_follows_the_cause() {
        let now = 1_000;
        let mut f = finding("a.example", Verdict::QuantumSafe, now);
        assert_eq!(advice(&f, Target::App), "Nothing to do.");
        f = finding("a.example", Verdict::FineToday, now);
        assert!(advice(&f, Target::App).contains("Keep the app updated"));
        assert!(advice(&f, Target::Endpoint).contains("service upgrades"));
        f.protocol = Protocol::Ssh;
        assert!(advice(&f, Target::App).contains("SSH"));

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
        assert!(d.summary.starts_with("4 connections to 3 sites"));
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
        assert!(d.summary.starts_with("2 connections from 2 apps"));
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
        assert_eq!(short_date(1_764_489_600_000), "30 Nov");
        assert_eq!(short_date(0), "1 Jan");
        assert_eq!(initial("7-Zip"), "7");
    }
}
