//! In-memory aggregate of findings, grouped by app and by endpoint, with
//! JSON persistence of the history.
//!
//! Identical connections (same app, endpoint and crypto) are folded into one
//! [`Record`] with a count, so a long session stays small. Live updates for
//! one connection (same [`FindingUpdate::id`]) move it between records as
//! its finding improves (for example from `Unknown` to a real verdict).
//!
//! The store does no I/O of its own beyond [`Store::load`] / [`Store::save`],
//! which take the file path from the caller (the app passes
//! `settings::data_dir().join(HISTORY_FILE)`).

use crate::model::{Finding, FindingUpdate, SCHEMA_VERSION, Verdict, unix_ms};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::time::SystemTime;

/// Suggested history file name inside the app's data directory.
pub const HISTORY_FILE: &str = "history.json";
/// Records kept at most; the least recently seen are dropped beyond this.
pub const MAX_RECORDS: usize = 20_000;
const MAX_LIVE: usize = 50_000;

/// The program a connection belongs to.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AppId {
    /// Friendly name ("Microsoft Edge").
    pub name: String,
    /// Executable path when known; the grouping key when present.
    pub path: Option<String>,
}

impl AppId {
    pub fn new(name: impl Into<String>, path: Option<String>) -> Self {
        Self {
            name: name.into(),
            path,
        }
    }

    fn key(&self) -> String {
        match &self.path {
            Some(p) => p.to_lowercase(),
            None => self.name.to_lowercase(),
        }
    }
}

/// A server as the user would recognise it: host name if known, else IP.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

impl Endpoint {
    pub fn of(f: &Finding) -> Self {
        let host = f
            .server_name
            .clone()
            .unwrap_or_else(|| f.remote.ip().to_string());
        Self {
            host,
            port: f.remote.port(),
        }
    }
}

/// One distinct kind of connection, with how often it was seen.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub app: AppId,
    pub endpoint: Endpoint,
    /// The latest finding of this kind (`first_seen` is the earliest).
    pub finding: Finding,
    pub count: u64,
}

/// Counts per verdict.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VerdictCounts {
    pub quantum_safe: u64,
    pub fine_today: u64,
    pub exposed: u64,
    /// Unrated, other than [`VerdictCounts::already_open`].
    pub unknown: u64,
    /// Already open when watching started (see [`crate::classify::is_already_open`]).
    #[serde(default)]
    pub already_open: u64,
}

impl VerdictCounts {
    fn add(&mut self, f: &Finding, n: u64) {
        if crate::classify::is_already_open(f) {
            self.already_open += n;
            return;
        }
        match f.verdict {
            Verdict::QuantumSafe => self.quantum_safe += n,
            Verdict::FineToday => self.fine_today += n,
            Verdict::Exposed => self.exposed += n,
            Verdict::Unknown => self.unknown += n,
        }
    }

    pub fn total(&self) -> u64 {
        self.quantum_safe + self.fine_today + self.exposed + self.unknown + self.already_open
    }
}

/// Aggregate over a group of records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    /// Connections in the group.
    pub count: u64,
    /// Worst verdict by [`Verdict::severity`], leaving out connections that
    /// were already open when watching started unless that is all there is
    /// (`Unknown` if the group is empty; see [`Summary::already_open_only`]).
    pub worst: Verdict,
    pub by_verdict: VerdictCounts,
    pub last_seen: u64,
}

impl Default for Summary {
    fn default() -> Self {
        Self {
            count: 0,
            worst: Verdict::Unknown,
            by_verdict: VerdictCounts::default(),
            last_seen: 0,
        }
    }
}

impl Summary {
    /// Every connection in the group was already open when watching started.
    pub fn already_open_only(&self) -> bool {
        self.count > 0 && self.by_verdict.already_open == self.count
    }

    fn add(&mut self, r: &Record) {
        if !crate::classify::is_already_open(&r.finding) {
            let rated_so_far = self.count - self.by_verdict.already_open;
            self.worst = if rated_so_far == 0 {
                r.finding.verdict
            } else {
                self.worst.worst(r.finding.verdict)
            };
        }
        self.count += r.count;
        self.by_verdict.add(&r.finding, r.count);
        self.last_seen = self.last_seen.max(r.finding.last_seen);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppSummary {
    pub app: AppId,
    pub summary: Summary,
    /// Distinct endpoints this app talked to.
    pub endpoints: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointSummary {
    pub endpoint: Endpoint,
    pub summary: Summary,
    /// Apps that talked to this endpoint, sorted by name.
    pub apps: Vec<AppId>,
}

/// Which records a query covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Only connections seen since this store was created.
    Session,
    /// Everything, including loaded history.
    All,
}

/// Records are folded together when everything the user sees about them
/// matches.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct RecordKey {
    app: String,
    endpoint: Endpoint,
    finding: String,
}

fn record_key(app: &AppId, f: &Finding) -> RecordKey {
    let finding = serde_json::json!([
        f.protocol,
        f.version,
        f.key_exchange,
        f.cipher,
        f.auth,
        f.verdict,
        f.reasons,
        f.blame
    ])
    .to_string();
    RecordKey {
        app: app.key(),
        endpoint: Endpoint::of(f),
        finding,
    }
}

#[derive(Serialize, Deserialize)]
struct HistoryFile {
    schema_version: u32,
    records: Vec<Record>,
}

/// The aggregate. Not thread-safe; wrap in a `Mutex` to share.
#[derive(Debug)]
pub struct Store {
    records: HashMap<RecordKey, Record>,
    /// Live connection id -> the record it currently counts towards.
    live: HashMap<u64, RecordKey>,
    session_start_ms: u64,
}

impl Default for Store {
    fn default() -> Self {
        Self::new()
    }
}

impl Store {
    /// An empty store whose session starts now.
    pub fn new() -> Self {
        Self {
            records: HashMap::new(),
            live: HashMap::new(),
            session_start_ms: unix_ms(SystemTime::now()),
        }
    }

    /// Start of the current session (Unix ms).
    pub fn session_start_ms(&self) -> u64 {
        self.session_start_ms
    }

    /// Record a tracker update attributed to `app`.
    pub fn record(&mut self, app: &AppId, update: &FindingUpdate) {
        self.record_finding(app, Some(update.id), &update.finding);
    }

    /// Record a finding. Updates with the same `live_id` replace each other;
    /// `None` always counts as a new connection.
    pub fn record_finding(&mut self, app: &AppId, live_id: Option<u64>, f: &Finding) {
        let key = record_key(app, f);
        let first_seen = f.first_seen;
        if let Some(id) = live_id
            && let Some(old) = self.live.get(&id).cloned()
        {
            if old == key {
                if let Some(r) = self.records.get_mut(&key) {
                    r.finding.last_seen = r.finding.last_seen.max(f.last_seen);
                }
                return;
            }
            self.release(&old);
        }
        let r = self.records.entry(key.clone()).or_insert_with(|| Record {
            app: app.clone(),
            endpoint: Endpoint::of(f),
            finding: f.clone(),
            count: 0,
        });
        r.count += 1;
        let earliest = r.finding.first_seen.min(first_seen);
        r.finding = f.clone();
        r.finding.first_seen = earliest;
        r.app = app.clone();
        if let Some(id) = live_id {
            if self.live.len() >= MAX_LIVE {
                self.live.clear();
            }
            self.live.insert(id, key);
        }
        self.enforce_cap();
    }

    fn release(&mut self, key: &RecordKey) {
        if let Some(r) = self.records.get_mut(key) {
            r.count = r.count.saturating_sub(1);
            if r.count == 0 {
                self.records.remove(key);
            }
        }
    }

    fn enforce_cap(&mut self) {
        while self.records.len() > MAX_RECORDS {
            let Some(oldest) = self
                .records
                .iter()
                .min_by_key(|(_, r)| r.finding.last_seen)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.records.remove(&oldest);
            self.live.retain(|_, k| *k != oldest);
        }
    }

    fn in_scope(&self, scope: Scope) -> impl Iterator<Item = &Record> {
        let since = match scope {
            Scope::Session => self.session_start_ms,
            Scope::All => 0,
        };
        self.records
            .values()
            .filter(move |r| r.finding.last_seen >= since)
    }

    /// All records in scope, most recently seen first.
    pub fn records(&self, scope: Scope) -> Vec<&Record> {
        let mut v: Vec<&Record> = self.in_scope(scope).collect();
        v.sort_by(|a, b| {
            b.finding
                .last_seen
                .cmp(&a.finding.last_seen)
                .then(a.endpoint.cmp(&b.endpoint))
        });
        v
    }

    /// Records of one app, most recently seen first.
    pub fn records_for_app(&self, app: &AppId, scope: Scope) -> Vec<&Record> {
        let key = app.key();
        self.records(scope)
            .into_iter()
            .filter(|r| r.app.key() == key)
            .collect()
    }

    /// Records of one endpoint, most recently seen first.
    pub fn records_for_endpoint(&self, endpoint: &Endpoint, scope: Scope) -> Vec<&Record> {
        self.records(scope)
            .into_iter()
            .filter(|r| &r.endpoint == endpoint)
            .collect()
    }

    /// Per-app summaries, worst verdict first, then most connections.
    pub fn apps(&self, scope: Scope) -> Vec<AppSummary> {
        let mut map: HashMap<String, (AppId, Summary, Vec<Endpoint>)> = HashMap::new();
        for r in self.in_scope(scope) {
            let e = map
                .entry(r.app.key())
                .or_insert_with(|| (r.app.clone(), Summary::default(), Vec::new()));
            e.1.add(r);
            if !e.2.contains(&r.endpoint) {
                e.2.push(r.endpoint.clone());
            }
        }
        let mut out: Vec<AppSummary> = map
            .into_values()
            .map(|(app, summary, eps)| AppSummary {
                app,
                summary,
                endpoints: eps.len(),
            })
            .collect();
        out.sort_by(|a, b| order(&a.summary, &b.summary).then_with(|| a.app.name.cmp(&b.app.name)));
        out
    }

    /// Per-endpoint summaries, worst verdict first, then most connections.
    pub fn endpoints(&self, scope: Scope) -> Vec<EndpointSummary> {
        let mut map: HashMap<Endpoint, (Summary, Vec<AppId>)> = HashMap::new();
        for r in self.in_scope(scope) {
            let e = map.entry(r.endpoint.clone()).or_default();
            e.0.add(r);
            if !e.1.iter().any(|a| a.key() == r.app.key()) {
                e.1.push(r.app.clone());
            }
        }
        let mut out: Vec<EndpointSummary> = map
            .into_iter()
            .map(|(endpoint, (summary, mut apps))| {
                apps.sort_by(|a, b| a.name.cmp(&b.name));
                EndpointSummary {
                    endpoint,
                    summary,
                    apps,
                }
            })
            .collect();
        out.sort_by(|a, b| order(&a.summary, &b.summary).then_with(|| a.endpoint.cmp(&b.endpoint)));
        out
    }

    /// Totals over everything in scope.
    pub fn overall(&self, scope: Scope) -> Summary {
        let mut s = Summary::default();
        for r in self.in_scope(scope) {
            s.add(r);
        }
        s
    }

    /// Drop records last seen before `ms` (history retention).
    pub fn prune_before(&mut self, ms: u64) {
        self.records.retain(|_, r| r.finding.last_seen >= ms);
        let records = &self.records;
        self.live.retain(|_, k| records.contains_key(k));
    }

    /// Write the history as JSON to `path` (via a temporary file and rename).
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let mut records: Vec<Record> = self.records.values().cloned().collect();
        records.sort_by_key(|r| r.finding.first_seen);
        let file = HistoryFile {
            schema_version: SCHEMA_VERSION,
            records,
        };
        let json = serde_json::to_vec_pretty(&file).map_err(io::Error::other)?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, json)?;
        std::fs::rename(&tmp, path)
    }

    /// Merge history saved by [`Store::save`] into this store. A missing
    /// file is not an error; a file from a newer schema is ignored.
    pub fn load(&mut self, path: &Path) -> io::Result<()> {
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        let file: HistoryFile = serde_json::from_slice(&bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if file.schema_version > SCHEMA_VERSION {
            return Ok(());
        }
        for r in file.records {
            let key = record_key(&r.app, &r.finding);
            match self.records.get_mut(&key) {
                Some(existing) => {
                    existing.count += r.count;
                    existing.finding.first_seen =
                        existing.finding.first_seen.min(r.finding.first_seen);
                    if r.finding.last_seen > existing.finding.last_seen {
                        existing.finding.last_seen = r.finding.last_seen;
                    }
                }
                None => {
                    self.records.insert(key, r);
                }
            }
        }
        self.enforce_cap();
        Ok(())
    }
}

fn order(a: &Summary, b: &Summary) -> std::cmp::Ordering {
    // Groups that are only "already open" go last: there is nothing to act on.
    a.already_open_only()
        .cmp(&b.already_open_only())
        .then(b.worst.severity().cmp(&a.worst.severity()))
        .then(b.count.cmp(&a.count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AuthKey, ClientEvidence, KexKind, KeyExchange, Protocol, Transport};

    fn finding(host: &str, verdict: Verdict, at: u64) -> Finding {
        Finding {
            schema: crate::model::SCHEMA_VERSION,
            protocol: Protocol::Tls,
            version: Some("TLS 1.3".into()),
            server_name: Some(host.into()),
            remote: "203.0.113.5:443".parse().unwrap(),
            local_port: 50000,
            key_exchange: KeyExchange::new(KexKind::EllipticCurve, "x25519"),
            cipher: Some("TLS_AES_128_GCM_SHA256".into()),
            auth: Some(AuthKey::ecdsa("P256", Some(256))),
            verdict,
            reasons: vec![format!("{verdict:?}")],
            first_seen: at,
            last_seen: at,
            blame: None,
        }
    }

    fn update(id: u64, f: Finding) -> FindingUpdate {
        FindingUpdate {
            id,
            transport: Transport::Tcp,
            client: "10.0.0.2:50000".parse().unwrap(),
            server: f.remote,
            client_evidence: ClientEvidence::Syn,
            finding: f,
            probe_suggested: false,
        }
    }

    fn already_open(host: &str, at: u64) -> Finding {
        let mut f = finding(host, Verdict::Unknown, at);
        f.key_exchange = KeyExchange::unknown();
        f.reasons = vec![crate::classify::R_ALREADY_OPEN.into()];
        f
    }

    #[test]
    fn already_open_is_counted_apart_and_does_not_set_the_worst() {
        let now = unix_ms(SystemTime::now());
        let mut s = Store::new();
        let chrome = AppId::new("Chrome", None);
        let teams = AppId::new("Teams", None);
        s.record(&chrome, &update(1, already_open("a.example", now)));
        s.record(&chrome, &update(2, finding("b.example", Verdict::QuantumSafe, now)));
        s.record(&chrome, &update(3, already_open("c.example", now)));
        s.record(&teams, &update(4, already_open("d.example", now)));

        let apps = s.apps(Scope::All);
        let c = apps.iter().find(|a| a.app.name == "Chrome").unwrap();
        assert_eq!(c.summary.worst, Verdict::QuantumSafe);
        assert!(!c.summary.already_open_only());
        assert_eq!((c.summary.by_verdict.already_open, c.summary.by_verdict.unknown), (2, 0));
        assert_eq!(c.summary.by_verdict.total(), 3);

        let t = apps.iter().find(|a| a.app.name == "Teams").unwrap();
        assert!(t.summary.already_open_only());
        assert_eq!(t.summary.worst, Verdict::Unknown);
        // Nothing to act on, so it sorts after apps with real verdicts.
        assert_eq!(apps.last().unwrap().app.name, "Teams");

        // A real unrated connection still counts as unknown and still wins.
        s.record(&chrome, &update(5, finding("e.example", Verdict::Unknown, now)));
        let apps = s.apps(Scope::All);
        let c = apps.iter().find(|a| a.app.name == "Chrome").unwrap();
        assert_eq!(c.summary.worst, Verdict::Unknown);
        assert_eq!((c.summary.by_verdict.already_open, c.summary.by_verdict.unknown), (2, 1));
    }

    #[test]
    fn old_history_without_already_open_still_loads() {
        let c: VerdictCounts = serde_json::from_str(r#"{"quantum_safe":1,"fine_today":2,"exposed":3,"unknown":4}"#).unwrap();
        assert_eq!((c.unknown, c.already_open, c.total()), (4, 0, 10));
    }

    #[test]
    fn groups_by_app_and_endpoint_worst_wins() {
        let now = unix_ms(SystemTime::now());
        let mut s = Store::new();
        let edge = AppId::new("Edge", Some("C:\\Edge\\msedge.exe".into()));
        let mail = AppId::new("Mail", None);
        for i in 0..3 {
            s.record(
                &edge,
                &update(i, finding("a.example", Verdict::FineToday, now + i)),
            );
        }
        s.record(
            &edge,
            &update(10, finding("b.example", Verdict::QuantumSafe, now)),
        );
        s.record(
            &mail,
            &update(11, finding("a.example", Verdict::Exposed, now)),
        );
        s.record(
            &mail,
            &update(12, finding("c.example", Verdict::Unknown, now)),
        );

        assert_eq!(
            s.records(Scope::All).len(),
            4,
            "identical connections fold into one record"
        );
        let apps = s.apps(Scope::Session);
        assert_eq!(apps[0].app, mail);
        assert_eq!(apps[0].summary.worst, Verdict::Exposed);
        assert_eq!(apps[1].summary.count, 4);
        assert_eq!(apps[1].summary.worst, Verdict::FineToday);
        assert_eq!(apps[1].endpoints, 2);
        assert_eq!(apps[1].summary.by_verdict.fine_today, 3);

        let eps = s.endpoints(Scope::All);
        assert_eq!(
            eps[0].endpoint,
            Endpoint {
                host: "a.example".into(),
                port: 443
            }
        );
        assert_eq!(eps[0].summary.worst, Verdict::Exposed);
        assert_eq!(eps[0].apps, vec![edge.clone(), mail.clone()]);
        let c = eps.iter().find(|e| e.endpoint.host == "c.example").unwrap();
        assert_eq!(c.summary.worst, Verdict::Unknown);
        assert_eq!(s.overall(Scope::All).count, 6);
        // One unknown connection keeps an otherwise quantum-safe app from
        // being called quantum safe.
        let pq = AppId::new("PQ", None);
        s.record(
            &pq,
            &update(20, finding("q.example", Verdict::QuantumSafe, now)),
        );
        let get = |s: &Store| {
            s.apps(Scope::All)
                .into_iter()
                .find(|a| a.app == pq)
                .unwrap()
                .summary
                .worst
        };
        assert_eq!(get(&s), Verdict::QuantumSafe);
        s.record(
            &pq,
            &update(21, finding("r.example", Verdict::Unknown, now)),
        );
        assert_eq!(get(&s), Verdict::Unknown);
        assert_eq!(s.records_for_app(&edge, Scope::All).len(), 2);
    }

    #[test]
    fn live_updates_move_between_records() {
        let now = unix_ms(SystemTime::now());
        let mut s = Store::new();
        let app = AppId::new("App", None);
        s.record(
            &app,
            &update(1, finding("x.example", Verdict::Unknown, now)),
        );
        s.record(
            &app,
            &update(1, finding("x.example", Verdict::FineToday, now + 5)),
        );
        let recs = s.records(Scope::All);
        assert_eq!(recs.len(), 1);
        assert_eq!(
            (recs[0].finding.verdict, recs[0].count),
            (Verdict::FineToday, 1)
        );
        // Same update again only refreshes last_seen.
        s.record(
            &app,
            &update(1, finding("x.example", Verdict::FineToday, now + 9)),
        );
        assert_eq!(s.records(Scope::All)[0].count, 1);
    }

    #[test]
    fn endpoint_falls_back_to_ip() {
        let mut f = finding("x", Verdict::FineToday, 0);
        f.server_name = None;
        assert_eq!(
            Endpoint::of(&f),
            Endpoint {
                host: "203.0.113.5".into(),
                port: 443
            }
        );
    }

    #[test]
    fn save_load_round_trip_and_scope() {
        let dir = std::env::temp_dir().join(format!("cw-store-{}", std::process::id()));
        let path = dir.join(HISTORY_FILE);
        let mut s = Store::new();
        let app = AppId::new("App", Some("/usr/bin/app".into()));
        s.record_finding(&app, None, &finding("old.example", Verdict::Exposed, 1_000));
        s.record_finding(&app, None, &finding("old.example", Verdict::Exposed, 2_000));
        s.save(&path).unwrap();

        let mut fresh = Store::new();
        fresh.load(&path).unwrap();
        let all = fresh.records(Scope::All);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].count, 2);
        assert_eq!(all[0].finding.first_seen, 1_000);
        assert!(
            fresh.records(Scope::Session).is_empty(),
            "history is not this session"
        );
        // Loading twice merges counts.
        fresh.load(&path).unwrap();
        assert_eq!(fresh.records(Scope::All)[0].count, 4);
        fresh.prune_before(5_000);
        assert!(fresh.records(Scope::All).is_empty());
        // Missing file is fine; garbage is an error, not a panic.
        assert!(Store::new().load(&dir.join("nope.json")).is_ok());
        std::fs::write(&path, b"{not json").unwrap();
        assert!(Store::new().load(&path).is_err());
        let text = serde_json::to_string(&HistoryFile {
            schema_version: 1,
            records: vec![],
        })
        .unwrap();
        assert_eq!(text, r#"{"schema_version":1,"records":[]}"#);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
