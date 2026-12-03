//! Sample findings for `--demo`, screenshots and development off Windows.
//! Well-known Windows apps and sites with a realistic mix: most connections
//! quantum safe or harvestable (`Verdict::FineToday`), a few exposed for different reasons (an old
//! printer, an old router, a mail server still on RSA key exchange).
//!
//! Every exposed example is a made-up app from a made-up vendor talking to a
//! local device or a made-up provider. Real products and real companies'
//! servers only ever appear as quantum safe, harvestable or not rated: the
//! screenshots must never present a real product as insecure.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::time::Duration;

use cipher_watch_engine::classify::{
    R_ALREADY_OPEN, R_CLASSICAL, R_NO_REPLY, R_POST_QUANTUM, R_RSA_KEY_TRANSPORT, auth_reason, ssh_kex,
};
use cipher_watch_engine::model::{
    AuthKey, Blame, ClientEvidence, Finding, FindingUpdate, KexKind, KeyExchange, Protocol, SCHEMA_VERSION, Transport,
    Verdict, unix_ms,
};
use cipher_watch_engine::store::AppId;

use super::{AppInfo, CaptureState, Event, Handle};

/// A program in the sample set.
struct SampleApp {
    name: &'static str,
    path: Option<&'static str>,
    publisher: &'static str,
    /// Give it a drawn icon, to exercise real icons next to stand-ins.
    icon: Option<[u8; 3]>,
}

const APPS: &[SampleApp] = &[
    SampleApp { name: "Microsoft Edge", path: Some(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"), publisher: "Microsoft Corporation", icon: None },
    SampleApp { name: "Google Chrome", path: Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe"), publisher: "Google LLC", icon: None },
    SampleApp { name: "Microsoft Teams", path: Some(r"C:\Program Files\WindowsApps\MSTeams_8wekyb3d8bbwe\ms-teams.exe"), publisher: "Microsoft Corporation", icon: None },
    SampleApp { name: "Outlook", path: Some(r"C:\Program Files\WindowsApps\Microsoft.OutlookForWindows_8wekyb3d8bbwe\olk.exe"), publisher: "Microsoft Corporation", icon: None },
    SampleApp { name: "OneDrive", path: Some(r"C:\Program Files\Microsoft OneDrive\OneDrive.exe"), publisher: "Microsoft Corporation", icon: None },
    SampleApp { name: "Spotify", path: Some(r"C:\Users\alex\AppData\Roaming\Spotify\Spotify.exe"), publisher: "Spotify AB", icon: None },
    SampleApp { name: "Discord", path: Some(r"C:\Users\alex\AppData\Local\Discord\app-1.0.9200\Discord.exe"), publisher: "Discord Inc.", icon: None },
    SampleApp { name: "Steam", path: Some(r"C:\Program Files (x86)\Steam\steam.exe"), publisher: "Valve Corporation", icon: None },
    SampleApp { name: "Zoom Workplace", path: Some(r"C:\Users\alex\AppData\Roaming\Zoom\bin\Zoom.exe"), publisher: "Zoom Communications, Inc.", icon: None },
    SampleApp { name: "Slack", path: Some(r"C:\Users\alex\AppData\Local\slack\slack.exe"), publisher: "Slack Technologies, LLC", icon: None },
    SampleApp { name: "Windows Update", path: None, publisher: "Microsoft Windows", icon: Some([0x2F, 0x6F, 0xDB]) },
    SampleApp { name: "Visual Studio Code", path: Some(r"C:\Users\alex\AppData\Local\Programs\Microsoft VS Code\Code.exe"), publisher: "Microsoft Corporation", icon: None },
    SampleApp { name: "OpenSSH client", path: Some(r"C:\Program Files\Git\usr\bin\ssh.exe"), publisher: "The Git Development Community", icon: None },
    // Fictional: an old router admin tool.
    SampleApp { name: "RouterDesk", path: Some(r"C:\Program Files\RouterDesk\routerdesk.exe"), publisher: "Fernhill Tools", icon: None },
    // Fictional: a mail client set up with an old provider.
    SampleApp { name: "Ledgerly Mail", path: Some(r"C:\Program Files\Ledgerly\ledgerly-mail.exe"), publisher: "Ledgerly Ltd", icon: None },
    // Fictional: a printer helper talking to an old printer.
    SampleApp { name: "PrintHub Utility", path: Some(r"C:\Program Files\PrintHub\printhub.exe"), publisher: "PrintHub Software", icon: Some([0x4B, 0x5B, 0x73]) },
    SampleApp { name: "Dropbox", path: Some(r"C:\Program Files (x86)\Dropbox\Client\Dropbox.exe"), publisher: "Dropbox, Inc.", icon: None },
    SampleApp { name: "Microsoft Defender", path: Some(r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe"), publisher: "Microsoft Corporation", icon: Some([0x1F, 0x7A, 0x5A]) },
    SampleApp { name: "Firefox", path: Some(r"C:\Program Files\Mozilla Firefox\firefox.exe"), publisher: "Mozilla Corporation", icon: None },
    SampleApp { name: "Thunderbird", path: Some(r"C:\Program Files\Mozilla Thunderbird\thunderbird.exe"), publisher: "Mozilla Corporation", icon: None },
];

/// How a sample connection was set up.
#[derive(Clone, Copy)]
enum Kind {
    PqTls,
    PqQuic,
    Tls13X25519,
    Tls13P256,
    Tls12Ecdhe,
    RsaKeyTransport,
    /// An old device: TLS 1.0, RSA key transport, 3DES, a 1024-bit key.
    OldDevice,
    SshPq,
    SshCurve,
    /// An old router: diffie-hellman-group1 and a 1024-bit host key.
    SshGroup1,
    /// Already open when watching started.
    AlreadyOpen,
}

struct Sample {
    /// Index into `APPS`, or `None` for a program that could not be found.
    app: Option<usize>,
    host: Option<&'static str>,
    ip: &'static str,
    port: u16,
    kind: Kind,
    /// How many connections of this kind a typical hour has.
    weight: u32,
}

const fn s(app: usize, host: &'static str, ip: &'static str, port: u16, kind: Kind, weight: u32) -> Sample {
    Sample { app: Some(app), host: Some(host), ip, port, kind, weight }
}

const fn ip(app: usize, ip: &'static str, port: u16, kind: Kind, weight: u32) -> Sample {
    Sample { app: Some(app), host: None, ip, port, kind, weight }
}

use Kind::*;

const SAMPLES: &[Sample] = &[
    s(0, "www.bing.com", "204.79.197.200", 443, PqQuic, 8),
    s(1, "www.google.com", "142.250.179.196", 443, PqQuic, 9),
    s(2, "teams.microsoft.com", "52.113.194.132", 443, PqTls, 4),
    s(14, "mail.northwind-isp.net", "198.51.100.24", 993, RsaKeyTransport, 3),
    s(5, "spclient.wg.spotify.com", "35.186.224.24", 443, Tls13X25519, 5),
    s(0, "login.microsoftonline.com", "20.190.160.1", 443, PqTls, 4),
    s(3, "outlook.office.com", "52.97.211.18", 443, PqTls, 5),
    s(6, "gateway.discord.gg", "162.159.135.234", 443, PqTls, 3),
    s(10, "fe3cr.delivery.mp.microsoft.com", "20.12.23.50", 443, Tls12Ecdhe, 2),
    s(0, "www.youtube.com", "142.250.180.14", 443, PqQuic, 6),
    ip(15, "192.168.1.47", 443, OldDevice, 2),
    s(2, "teams.events.data.microsoft.com", "52.168.117.170", 443, Tls13X25519, 6),
    s(4, "onedrive.live.com", "13.107.42.13", 443, Tls13X25519, 3),
    s(1, "mail.google.com", "142.250.200.37", 443, PqQuic, 5),
    s(9, "app.slack.com", "3.66.31.36", 443, Tls13X25519, 3),
    s(7, "api.steampowered.com", "23.62.96.149", 443, Tls12Ecdhe, 2),
    s(11, "marketplace.visualstudio.com", "13.107.6.175", 443, PqTls, 2),
    ip(12, "140.82.121.3", 22, SshPq, 2),
    s(8, "zoom.us", "170.114.52.2", 443, Tls12Ecdhe, 3),
    s(16, "client.dropbox.com", "162.125.21.3", 443, Tls13X25519, 2),
    s(18, "www.mozilla.org", "151.101.65.91", 443, PqTls, 2),
    ip(13, "192.168.1.1", 22, SshGroup1, 1),
    s(1, "www.reddit.com", "151.101.1.140", 443, Tls13X25519, 3),
    s(17, "wdcp.microsoft.com", "20.42.73.29", 443, Tls12Ecdhe, 2),
    s(0, "github.com", "140.82.121.4", 443, PqTls, 3),
    s(5, "audio-ak.spotifycdn.com", "23.55.124.66", 443, Tls13P256, 4),
    s(3, "substrate.office.com", "52.97.146.162", 443, Tls13X25519, 3),
    s(0, "www.bbc.co.uk", "151.101.0.81", 443, Tls13X25519, 3),
    s(6, "cdn.discordapp.com", "162.159.130.233", 443, PqQuic, 3),
    s(19, "imap.gmail.com", "142.250.153.108", 993, Tls13P256, 2),
    s(19, "outlook.office365.com", "52.97.183.162", 993, PqTls, 1),
    s(7, "steamcommunity.com", "23.199.63.184", 443, Tls12Ecdhe, 2),
    s(1, "www.netflix.com", "52.31.19.70", 443, Tls13P256, 2),
    ip(12, "192.168.1.20", 22, SshCurve, 2),
    s(8, "us05web.zoom.us", "170.114.10.85", 443, Tls13X25519, 2),
    s(18, "www.theguardian.com", "151.101.61.111", 443, Tls13X25519, 2),
    s(16, "bolt.dropbox.com", "162.125.19.131", 443, Tls12Ecdhe, 2),
    s(11, "api.github.com", "140.82.121.6", 443, PqTls, 1),
    s(0, "en.wikipedia.org", "185.15.59.224", 443, Tls13X25519, 2),
    s(14, "mail.northwind-isp.net", "198.51.100.24", 465, RsaKeyTransport, 1),
    s(4, "my.microsoftpersonalcontent.com", "13.107.139.11", 443, Tls13X25519, 2),
    s(9, "wss-primary.slack.com", "3.66.31.40", 443, Tls13X25519, 2),
    s(17, "smartscreen.microsoft.com", "20.73.200.3", 443, PqTls, 1),
    s(1, "docs.google.com", "142.250.187.206", 443, PqTls, 3),
    s(0, "www.amazon.co.uk", "52.95.116.115", 443, Tls13P256, 2),
    Sample { app: None, host: None, ip: "20.54.89.106", port: 443, kind: AlreadyOpen, weight: 1 },
];

/// A sample app as the capture layer would report it.
fn app_info(i: usize) -> AppInfo {
    let a = &APPS[i];
    AppInfo {
        id: AppId::new(a.name, a.path.map(str::to_owned)),
        publisher: Some(a.publisher.to_owned()),
        icon_rgba: a.icon.map(system_icon),
    }
}

/// A simple 32x32 icon for Windows components: a rounded tile in `rgb`
/// with a white ring. Stands in for the icons capture reads from exes.
fn system_icon(rgb: [u8; 3]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 * 32 * 4);
    for y in 0..32 {
        for x in 0..32 {
            let (fx, fy) = (x as f32 + 0.5, y as f32 + 0.5);
            // Rounded square, radius 7, inset 1.
            let dx = (fx - 16.0).abs() - 8.0;
            let dy = (fy - 16.0).abs() - 8.0;
            let corner = (dx.max(0.0).powi(2) + dy.max(0.0).powi(2)).sqrt() + dx.max(dy).min(0.0) - 7.0;
            let tile = (0.5 - corner).clamp(0.0, 1.0);
            let r = ((fx - 16.0).powi(2) + (fy - 16.0).powi(2)).sqrt();
            let ring = (1.0 - ((r - 7.0).abs() - 1.6).max(0.0)).clamp(0.0, 1.0);
            let mix = |c: u8| (c as f32 + (255.0 - c as f32) * ring).round() as u8;
            out.extend_from_slice(&[mix(rgb[0]), mix(rgb[1]), mix(rgb[2]), (tile * 255.0) as u8]);
        }
    }
    out
}

fn tls_kex(kind: Kind) -> KeyExchange {
    let (k, name, group) = match kind {
        PqTls | PqQuic => (KexKind::Hybrid, "X25519MLKEM768", Some(0x11EC)),
        Tls13X25519 | Tls12Ecdhe => (KexKind::EllipticCurve, "x25519", Some(0x001D)),
        Tls13P256 => (KexKind::EllipticCurve, "secp256r1", Some(0x0017)),
        RsaKeyTransport | OldDevice => (KexKind::RsaKeyTransport, "RSA key transport", None),
        _ => (KexKind::Unknown, "unknown", None),
    };
    KeyExchange { kind: k, name: name.into(), group, bits: None }
}

/// Who held back quantum-safe encryption in a sample. Only claimed where it
/// is known or made up: browsers ask for it (the site said no); Windows'
/// own components use Windows' encryption, where it is off by default; the
/// made-up apps don't ask; the OpenSSH client asks and an old home server
/// says no. Other real products are left unknown.
fn demo_blame(sample: &Sample) -> Option<Blame> {
    if matches!(sample.kind, PqTls | PqQuic | SshPq | AlreadyOpen) {
        return None;
    }
    match sample.app? {
        0 | 1 | 18 | 12 => Some(Blame::Server),
        10 | 17 | 13 | 14 | 15 => Some(Blame::Client),
        _ => None,
    }
}

/// The finding the engine would produce for a sample.
fn finding(sample: &Sample, at_ms: u64, local_port: u16) -> Finding {
    let remote = format!("{}:{}", sample.ip, sample.port).parse().expect("sample address");
    let mut f = Finding {
        schema: SCHEMA_VERSION,
        protocol: Protocol::Tls,
        version: Some("TLS 1.3".into()),
        server_name: sample.host.map(str::to_owned),
        remote,
        local_port,
        key_exchange: tls_kex(sample.kind),
        cipher: Some("TLS_AES_128_GCM_SHA256".into()),
        auth: None,
        verdict: Verdict::FineToday,
        reasons: vec![R_CLASSICAL.into()],
        first_seen: at_ms,
        last_seen: at_ms,
        blame: demo_blame(sample),
    };
    let with_auth = |f: &mut Finding, key: AuthKey| {
        if let Some((exposed, reason)) = auth_reason(&key) {
            if exposed {
                f.verdict = Verdict::Exposed;
            }
            f.reasons.push(reason);
        }
        f.auth = Some(key);
    };
    match sample.kind {
        PqTls | PqQuic => {
            f.verdict = Verdict::QuantumSafe;
            f.reasons = vec![R_POST_QUANTUM.into()];
            if matches!(sample.kind, PqQuic) {
                f.protocol = Protocol::Quic;
            }
        }
        Tls13X25519 => f.cipher = Some("TLS_AES_256_GCM_SHA384".into()),
        Tls13P256 => {}
        Tls12Ecdhe => {
            f.version = Some("TLS 1.2".into());
            f.cipher = Some("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into());
            with_auth(&mut f, AuthKey::rsa(Some(2048)));
        }
        RsaKeyTransport => {
            f.version = Some("TLS 1.2".into());
            f.cipher = Some("TLS_RSA_WITH_AES_128_CBC_SHA".into());
            f.verdict = Verdict::Exposed;
            f.reasons = vec![R_RSA_KEY_TRANSPORT.into()];
            with_auth(&mut f, AuthKey::rsa(Some(2048)));
        }
        OldDevice => {
            f.version = Some("TLS 1.0".into());
            f.cipher = Some("TLS_RSA_WITH_3DES_EDE_CBC_SHA".into());
            f.verdict = Verdict::Exposed;
            f.reasons = vec![
                "The connection uses TLS 1.0, an outdated version with known weaknesses.".into(),
                R_RSA_KEY_TRANSPORT.into(),
                "The encryption method (3DES) is outdated and can leak data on long connections.".into(),
            ];
            with_auth(&mut f, AuthKey::rsa(Some(1024)));
        }
        SshPq | SshCurve | SshGroup1 => {
            let name = match sample.kind {
                SshPq => "sntrup761x25519-sha512@openssh.com",
                SshCurve => "curve25519-sha256",
                _ => "diffie-hellman-group1-sha1",
            };
            let (kex, verdict, reason) = ssh_kex(name, None);
            f.protocol = Protocol::Ssh;
            f.version = Some("SSH 2.0".into());
            f.key_exchange = kex;
            f.verdict = verdict;
            f.reasons = vec![reason];
            f.cipher = Some(if matches!(sample.kind, SshGroup1) { "aes128-cbc" } else { "chacha20-poly1305@openssh.com" }.into());
            let key = if matches!(sample.kind, SshGroup1) { AuthKey::rsa(Some(1024)) } else { AuthKey::ed25519() };
            with_auth(&mut f, key);
        }
        AlreadyOpen => {
            f.version = None;
            f.cipher = None;
            f.verdict = Verdict::Unknown;
            f.reasons = vec![R_ALREADY_OPEN.into()];
        }
    }
    f
}

fn update(sample: &Sample, id: u64, at_ms: u64) -> FindingUpdate {
    let local_port = 49_152 + (id % 16_000) as u16;
    let f = finding(sample, at_ms, local_port);
    FindingUpdate {
        id,
        transport: if f.protocol == Protocol::Quic { Transport::Udp } else { Transport::Tcp },
        client: format!("192.168.1.23:{local_port}").parse().expect("client address"),
        server: f.remote,
        client_evidence: ClientEvidence::Syn,
        probe_suggested: f.version.as_deref() == Some("TLS 1.3") && f.auth.is_none(),
        finding: f,
    }
}

fn event(sample: &Sample, id: u64, at_ms: u64) -> Event {
    Event::Finding { app: sample.app.map(app_info), update: update(sample, id, at_ms) }
}

/// A small deterministic generator, so the demo plays the same each time.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

/// Picks a sample, weighted by how common it is.
fn pick(rng: &mut Rng) -> &'static Sample {
    let total: u64 = SAMPLES.iter().map(|s| s.weight as u64).sum();
    let mut n = rng.below(total);
    for s in SAMPLES {
        if n < s.weight as u64 {
            return s;
        }
        n -= s.weight as u64;
    }
    &SAMPLES[0]
}

/// The whole sample set at once, as if it had been watched for a while:
/// every sample `weight` times (times `scale`), spread over the last
/// `spread_ms` before `now_ms`. For screenshots and tests.
pub fn snapshot_events(now_ms: u64, spread_ms: u64, scale: u32) -> Vec<(Option<AppInfo>, FindingUpdate)> {
    let mut rng = Rng(0x5eed_cafe);
    let mut out = Vec::new();
    let mut id = 1;
    for sample in SAMPLES {
        for _ in 0..sample.weight * scale {
            let at = now_ms.saturating_sub(rng.below(spread_ms.max(1)));
            out.push((sample.app.map(app_info), update(sample, id, at)));
            id += 1;
        }
    }
    out
}

/// Starts the demo source. It reports "waiting" for a moment, then sends
/// connections in the order a fresh session would see them - quickly at
/// first, then a steady trickle - with now and then a connection whose
/// verdict is settled a second later, and a certificate probe result.
pub fn start(events: Sender<Event>, wake: impl Fn() + Send + Sync + 'static) -> Handle {
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let thread = std::thread::spawn(move || {
        let sleep = |ms: u64| {
            // Short steps, so dropping the handle stops the demo at once.
            let mut left = ms;
            while left > 0 && !flag.load(Ordering::Relaxed) {
                let step = left.min(50);
                std::thread::sleep(Duration::from_millis(step));
                left -= step;
            }
            !flag.load(Ordering::Relaxed)
        };
        let send = |e: Event| events.send(e).is_ok();
        if !send(Event::State(CaptureState::Waiting)) {
            return;
        }
        wake();
        if !sleep(1_400) {
            return;
        }
        let mut rng = Rng(0x0c1f_e4a7);
        let mut id: u64 = 1_000_000;
        // Pending second halves of connections first seen without a reply.
        let mut settle: Option<(u64, &'static Sample, u32)> = None;
        let mut n: u32 = 0;
        loop {
            let now = unix_ms(std::time::SystemTime::now());
            // The first pass walks the list in order so every app shows up
            // early; after that, connections come weighted by how common
            // they are.
            let sample = if (n as usize) < SAMPLES.len() { &SAMPLES[n as usize] } else { pick(&mut rng) };
            id += 1;
            let mut ok = true;
            if n % 9 == 4 && settle.is_none() && matches!(sample.kind, Tls13X25519 | PqTls | Tls13P256) {
                // Seen starting, server reply not yet: unknown for a moment.
                let mut ev = update(sample, id, now);
                ev.finding.verdict = Verdict::Unknown;
                ev.finding.key_exchange = KeyExchange::unknown();
                ev.finding.version = None;
                ev.finding.cipher = None;
                ev.finding.reasons = vec![R_NO_REPLY.into()];
                ev.finding.blame = None;
                ok &= send(Event::Finding { app: sample.app.map(app_info), update: ev });
                settle = Some((id, sample, n + 2));
            } else {
                ok &= send(event(sample, id, now));
            }
            if n == 0 {
                ok &= send(Event::State(CaptureState::Watching));
            }
            if let Some((sid, ssample, at)) = settle
                && n >= at
            {
                ok &= send(event(ssample, sid, now));
                settle = None;
            }
            if n == 14 {
                ok &= send(Event::Probe {
                    host: "teams.microsoft.com".into(),
                    port: 443,
                    auth: AuthKey::rsa(Some(2048)),
                });
            }
            if !ok {
                return;
            }
            wake();
            n += 1;
            let pause = if (n as usize) <= SAMPLES.len() { 300 + rng.below(700) } else { 1_500 + rng.below(2_500) };
            if !sleep(pause) {
                return;
            }
        }
    });
    Handle::new(move || {
        stop.store(true, Ordering::Relaxed);
        let _ = thread.join();
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cipher_watch_engine::store::{Scope, Store};

    #[test]
    fn sample_mix_is_realistic() {
        let mut store = Store::new();
        let now = unix_ms(std::time::SystemTime::now());
        for (app, u) in snapshot_events(now, 60_000, 1) {
            let id = app.map(|a| a.id).unwrap_or_else(|| AppId::new(crate::view::UNKNOWN_APP, None));
            store.record(&id, &u);
        }
        let all = store.overall(Scope::All).by_verdict;
        let total = all.total();
        assert!(total > 100);
        // Mostly quantum safe or fine today, a few exposed, very few unknown.
        assert!((all.quantum_safe + all.fine_today) * 100 / total >= 85, "{all:?}");
        assert!(all.exposed >= 3 && all.exposed * 100 / total <= 10, "{all:?}");
        let apps = store.apps(Scope::All);
        let exposed: Vec<&str> = apps
            .iter()
            .filter(|a| a.summary.worst == Verdict::Exposed)
            .map(|a| a.app.name.as_str())
            .collect();
        assert_eq!(exposed.len(), 3, "{exposed:?}");
        // Exposed for different reasons.
        let reasons: std::collections::HashSet<String> = store
            .records(Scope::All)
            .iter()
            .filter(|r| r.finding.verdict == Verdict::Exposed)
            .map(|r| r.finding.reasons[0].clone())
            .collect();
        assert!(reasons.len() >= 3, "{reasons:?}");
    }

    #[test]
    fn icons_are_32_by_32_rgba() {
        assert_eq!(system_icon([1, 2, 3]).len(), 32 * 32 * 4);
        assert!(APPS.iter().any(|a| a.icon.is_some()));
    }

    #[test]
    fn demo_sends_waiting_then_findings_and_stops_on_drop() {
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = start(tx, || {});
        let first = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(matches!(first, Event::State(CaptureState::Waiting)));
        let next = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(next, Event::Finding { .. }));
        drop(handle);
        // The thread has ended: the channel closes once its sender is gone.
        while rx.recv_timeout(Duration::from_secs(2)).is_ok() {}
    }
}
