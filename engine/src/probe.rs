//! Certificate probe for TLS 1.3 endpoints, whose certificate is encrypted
//! on the wire. Opens a second connection and sends a hand-built
//! ClientHello that offers only TLS 1.2 (no supported_versions extension)
//! with ECDHE-ECDSA and ECDHE-RSA suites, then reads the plaintext
//! Certificate message to learn the server's identity key. The handshake is
//! abandoned right after; no crypto is performed and nothing is sent after
//! the ClientHello.
//!
//! Caveats: a server that only speaks TLS 1.3 cannot be probed this way
//! ([`ProbeError::Tls12NotSupported`]), and a server with several
//! certificates may pick a different one for TLS 1.2 than it uses for 1.3.
//!
//! [`probe_cert`] is one uncached attempt. [`Prober`] adds the per
//! (host, port) cache, rate limiting and an off switch; the app should go
//! through a `Prober`.

use crate::model::AuthKey;
use crate::tls::{self, StreamStatus};
use crate::x509::CertInfo;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

/// Connect and read timeout of one probe.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
/// Most bytes read from the server before giving up.
const MAX_READ: usize = 64 * 1024;

/// Why a probe produced no identity key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeError {
    /// Probing is switched off.
    Disabled,
    /// Too many probes recently; try again later.
    RateLimited,
    /// A probe of this endpoint is already running.
    InProgress,
    /// Could not connect.
    Connect(String),
    /// The server did not answer in time.
    Timeout,
    /// Reading or writing failed.
    Io(String),
    /// The server only accepts TLS 1.3, so its certificate stays encrypted.
    Tls12NotSupported,
    /// The server rejected the probe with this TLS alert.
    Alert(u8),
    /// The server did not answer with TLS.
    NotTls,
    /// The server finished its hello without a certificate.
    NoCertificate,
}

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProbeError::Disabled => write!(f, "Certificate checks are switched off."),
            ProbeError::RateLimited => write!(
                f,
                "Too many certificate checks just now. Cipher Watch will try again later."
            ),
            ProbeError::InProgress => {
                write!(f, "This server's certificate is already being checked.")
            }
            ProbeError::Connect(e) => write!(
                f,
                "Couldn't connect to the server to check its certificate ({e})."
            ),
            ProbeError::Timeout => {
                write!(f, "The server didn't answer the certificate check in time.")
            }
            ProbeError::Io(e) => write!(f, "The certificate check was cut off ({e})."),
            ProbeError::Tls12NotSupported => write!(
                f,
                "The server only uses the newest TLS, which hides its certificate."
            ),
            ProbeError::Alert(a) => {
                write!(f, "The server refused the certificate check (alert {a}).")
            }
            ProbeError::NotTls => write!(f, "The server didn't answer with TLS."),
            ProbeError::NoCertificate => write!(f, "The server didn't send a certificate."),
        }
    }
}

impl std::error::Error for ProbeError {}

/// Suites offered: ECDHE with ECDSA or RSA certificates only.
const SUITES: &[u16] = &[
    0xC02B, 0xC02C, 0xCCA9, // ECDHE_ECDSA AES-GCM, CHACHA20
    0xC02F, 0xC030, 0xCCA8, // ECDHE_RSA AES-GCM, CHACHA20
    0xC009, 0xC00A, 0xC013, 0xC014, // ECDHE CBC
    0xC023, 0xC024, 0xC027, 0xC028, // ECDHE CBC-SHA2
];
const GROUPS: &[u16] = &[0x001D, 0x0017, 0x0018, 0x0019];
const SIG_ALGS: &[u16] = &[
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0603, 0x0806, 0x0601, 0x0807, 0x0808, 0x0203,
    0x0201,
];

fn push_u16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_be_bytes());
}

fn push_ext(v: &mut Vec<u8>, ty: u16, data: &[u8]) {
    push_u16(v, ty);
    push_u16(v, data.len() as u16);
    v.extend_from_slice(data);
}

/// Build the probe's ClientHello as one TLS record. `host` becomes SNI
/// unless it is empty or an IP literal (RFC 6066 forbids those).
pub fn client_hello(host: &str, random: [u8; 32]) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(&random);
    body.push(0); // no session id
    push_u16(&mut body, (SUITES.len() * 2 + 2) as u16);
    for &s in SUITES {
        push_u16(&mut body, s);
    }
    push_u16(&mut body, 0x00FF); // TLS_EMPTY_RENEGOTIATION_INFO_SCSV
    body.extend_from_slice(&[1, 0]); // null compression

    let mut exts = Vec::new();
    let host = host.trim_end_matches('.');
    if !host.is_empty() && host.len() <= 253 && host.parse::<IpAddr>().is_err() && host.is_ascii() {
        let name = host.as_bytes();
        let mut sni = Vec::new();
        push_u16(&mut sni, (name.len() + 3) as u16);
        sni.push(0);
        push_u16(&mut sni, name.len() as u16);
        sni.extend_from_slice(name);
        push_ext(&mut exts, 0, &sni);
    }
    let mut groups = Vec::new();
    push_u16(&mut groups, (GROUPS.len() * 2) as u16);
    GROUPS.iter().for_each(|&g| push_u16(&mut groups, g));
    push_ext(&mut exts, 10, &groups);
    push_ext(&mut exts, 11, &[1, 0]); // ec_point_formats: uncompressed
    let mut sigs = Vec::new();
    push_u16(&mut sigs, (SIG_ALGS.len() * 2) as u16);
    SIG_ALGS.iter().for_each(|&s| push_u16(&mut sigs, s));
    push_ext(&mut exts, 13, &sigs);
    push_ext(&mut exts, 23, &[]); // extended_master_secret
    push_u16(&mut body, exts.len() as u16);
    body.extend_from_slice(&exts);

    let mut hs = vec![
        tls::HS_CLIENT_HELLO,
        0,
        (body.len() >> 8) as u8,
        body.len() as u8,
    ];
    hs.extend_from_slice(&body);
    let mut rec = vec![
        tls::CONTENT_HANDSHAKE,
        3,
        1,
        (hs.len() >> 8) as u8,
        hs.len() as u8,
    ];
    rec.extend_from_slice(&hs);
    rec
}

fn fresh_random(addr: SocketAddr) -> [u8; 32] {
    // Not secret: the handshake is never completed. Unique enough.
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut h = Sha256::new();
    h.update(format!(
        "{:?}{}{addr}",
        SystemTime::now(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    h.finalize().into()
}

/// One uncached probe with [`DEFAULT_TIMEOUT`]; returns the identity key.
pub fn probe_cert(host: &str, addr: SocketAddr) -> Result<AuthKey, ProbeError> {
    probe_cert_info(host, addr, DEFAULT_TIMEOUT).map(|c| c.key)
}

/// One uncached probe; returns the key and the certificate's signature algorithm.
pub fn probe_cert_info(
    host: &str,
    addr: SocketAddr,
    timeout: Duration,
) -> Result<CertInfo, ProbeError> {
    let io = |e: std::io::Error| match e.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => ProbeError::Timeout,
        _ => ProbeError::Io(e.to_string()),
    };
    let mut stream = TcpStream::connect_timeout(&addr, timeout).map_err(|e| match e.kind() {
        std::io::ErrorKind::TimedOut => ProbeError::Timeout,
        _ => ProbeError::Connect(e.to_string()),
    })?;
    stream.set_read_timeout(Some(timeout)).map_err(io)?;
    stream.set_write_timeout(Some(timeout)).map_err(io)?;
    stream
        .write_all(&client_hello(host, fresh_random(addr)))
        .map_err(io)?;
    let deadline = Instant::now() + timeout * 2;
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).map_err(io)?;
        if n == 0 {
            return Err(if buf.is_empty() {
                ProbeError::Io("connection closed".into())
            } else {
                ProbeError::NoCertificate
            });
        }
        buf.extend_from_slice(&chunk[..n]);
        let mut hs = tls::Handshake::default();
        let status = hs.feed_server_records(&buf);
        if let Some(cert) = hs.certificate {
            return Ok(cert);
        }
        match status {
            // 70 protocol_version: the server will not speak TLS 1.2.
            StreamStatus::Alert(a) if a.description == 70 => {
                return Err(ProbeError::Tls12NotSupported);
            }
            StreamStatus::Alert(a) => return Err(ProbeError::Alert(a.description)),
            StreamStatus::NotTls => return Err(ProbeError::NotTls),
            StreamStatus::Encrypted => return Err(ProbeError::NoCertificate),
            StreamStatus::NeedMore => {}
        }
        if hs.server_hello_done
            || hs
                .server_hello
                .as_ref()
                .is_some_and(|sh| sh.version() >= 0x0304)
        {
            return Err(ProbeError::NoCertificate);
        }
        if buf.len() >= MAX_READ || Instant::now() >= deadline {
            return Err(ProbeError::Timeout);
        }
    }
}

/// Probe policy.
#[derive(Clone, Debug)]
pub struct ProbeConfig {
    pub enabled: bool,
    pub timeout: Duration,
    /// How long a learnt key is reused.
    pub success_ttl: Duration,
    /// How long a failure is remembered before the endpoint is tried again.
    pub failure_ttl: Duration,
    /// Least time between two probe starts.
    pub min_interval: Duration,
    /// Most probe starts in any rolling hour.
    pub max_per_hour: usize,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            timeout: DEFAULT_TIMEOUT,
            success_ttl: Duration::from_secs(24 * 3600),
            failure_ttl: Duration::from_secs(3600),
            min_interval: Duration::from_secs(2),
            max_per_hour: 120,
        }
    }
}

const MAX_CACHE: usize = 4096;

type CacheKey = (String, u16);

#[derive(Default)]
struct ProberState {
    cache: HashMap<CacheKey, (Instant, Result<CertInfo, ProbeError>)>,
    in_flight: HashSet<CacheKey>,
    starts: VecDeque<Instant>,
}

/// Cached, rate-limited probing. Safe to share between threads; the lock
/// is not held while a probe's network I/O runs.
pub struct Prober {
    config: Mutex<ProbeConfig>,
    state: Mutex<ProberState>,
}

impl Default for Prober {
    fn default() -> Self {
        Self::new(ProbeConfig::default())
    }
}

impl Prober {
    pub fn new(config: ProbeConfig) -> Self {
        Self {
            config: Mutex::new(config),
            state: Mutex::new(ProberState::default()),
        }
    }

    fn config(&self) -> ProbeConfig {
        self.config.lock().map(|c| c.clone()).unwrap_or_default()
    }

    /// Switch probing on or off (the user setting).
    pub fn set_enabled(&self, enabled: bool) {
        if let Ok(mut c) = self.config.lock() {
            c.enabled = enabled;
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.config().enabled
    }

    fn key(host: &str, addr: SocketAddr) -> CacheKey {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        (
            if h.is_empty() {
                addr.ip().to_string()
            } else {
                h
            },
            addr.port(),
        )
    }

    /// A still-valid cached result for this endpoint, without probing.
    pub fn cached(&self, host: &str, addr: SocketAddr) -> Option<Result<CertInfo, ProbeError>> {
        let cfg = self.config();
        let key = Self::key(host, addr);
        let state = self.state.lock().ok()?;
        let (at, res) = state.cache.get(&key)?;
        let ttl = if res.is_ok() {
            cfg.success_ttl
        } else {
            cfg.failure_ttl
        };
        (at.elapsed() < ttl).then(|| res.clone())
    }

    /// Learn the identity key of `host` at `addr`, from the cache or with a
    /// probe if the rate limit allows. Blocks for up to about twice the
    /// configured timeout.
    pub fn probe(&self, host: &str, addr: SocketAddr) -> Result<AuthKey, ProbeError> {
        let timeout = self.config().timeout;
        self.probe_with(host, addr, || probe_cert_info(host, addr, timeout))
            .map(|c| c.key)
    }

    fn probe_with(
        &self,
        host: &str,
        addr: SocketAddr,
        run: impl FnOnce() -> Result<CertInfo, ProbeError>,
    ) -> Result<CertInfo, ProbeError> {
        let cfg = self.config();
        if !cfg.enabled {
            return Err(ProbeError::Disabled);
        }
        if let Some(res) = self.cached(host, addr) {
            return res;
        }
        let key = Self::key(host, addr);
        {
            let mut st = self
                .state
                .lock()
                .map_err(|_| ProbeError::Io("lock poisoned".into()))?;
            if st.in_flight.contains(&key) {
                return Err(ProbeError::InProgress);
            }
            let now = Instant::now();
            while st
                .starts
                .front()
                .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(3600))
            {
                st.starts.pop_front();
            }
            let too_soon = st
                .starts
                .back()
                .is_some_and(|t| now.duration_since(*t) < cfg.min_interval);
            if too_soon || st.starts.len() >= cfg.max_per_hour {
                return Err(ProbeError::RateLimited);
            }
            st.starts.push_back(now);
            st.in_flight.insert(key.clone());
        }
        let res = run();
        if let Ok(mut st) = self.state.lock() {
            st.in_flight.remove(&key);
            if st.cache.len() >= MAX_CACHE {
                let ttl = cfg.success_ttl.max(cfg.failure_ttl);
                st.cache.retain(|_, (at, _)| at.elapsed() < ttl);
                if st.cache.len() >= MAX_CACHE
                    && let Some(oldest) = st
                        .cache
                        .iter()
                        .min_by_key(|(_, (at, _))| *at)
                        .map(|(k, _)| k.clone())
                {
                    st.cache.remove(&oldest);
                }
            }
            st.cache.insert(key, (Instant::now(), res.clone()));
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::AuthAlgorithm;
    use std::net::TcpListener;
    use std::process::{Child, Command, Stdio};

    #[test]
    fn client_hello_is_tls12_only_with_sni() {
        let rec = client_hello("Example.COM.", [7; 32]);
        let mut hs = tls::Handshake::default();
        hs.feed_client_records(&rec);
        let ch = hs.client_hello.unwrap();
        assert_eq!(ch.legacy_version, 0x0303);
        assert_eq!(ch.server_name.as_deref(), Some("example.com"));
        assert!(ch.supported_versions.is_empty(), "no TLS 1.3 offered");
        assert!(ch.key_share_groups.is_empty());
        assert!(ch.cipher_suites.contains(&0xC02B) && ch.cipher_suites.contains(&0xC02F));
        assert!(
            !ch.cipher_suites
                .iter()
                .any(|s| (0x1301..=0x1305).contains(s))
        );
        let ip = client_hello("192.0.2.1", [7; 32]);
        let mut hs = tls::Handshake::default();
        hs.feed_client_records(&ip);
        assert_eq!(hs.client_hello.unwrap().server_name, None);
    }

    fn fake_cert() -> CertInfo {
        CertInfo {
            key: AuthKey::rsa(Some(2048)),
            signature_algorithm: "x".into(),
        }
    }

    #[test]
    fn prober_caches_rate_limits_and_switches_off() {
        let addr: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let cfg = ProbeConfig {
            min_interval: Duration::from_millis(0),
            max_per_hour: 3,
            ..Default::default()
        };
        let p = Prober::new(cfg);
        let mut runs = 0;
        let r = p.probe_with("a.example", addr, || {
            runs += 1;
            Ok(fake_cert())
        });
        assert_eq!(r.unwrap().key.label, "RSA-2048");
        // Cached: case and trailing dot do not matter; no second run.
        let r = p.probe_with("A.example.", addr, || {
            runs += 1;
            Err(ProbeError::Timeout)
        });
        assert!(r.is_ok());
        assert_eq!(runs, 1);
        // Failures are cached too.
        assert_eq!(
            p.probe_with("b.example", addr, || Err(ProbeError::Tls12NotSupported)),
            Err(ProbeError::Tls12NotSupported)
        );
        assert_eq!(
            p.probe_with("b.example", addr, || Ok(fake_cert())),
            Err(ProbeError::Tls12NotSupported)
        );
        // Hourly budget of 3 starts.
        assert!(p.probe_with("c.example", addr, || Ok(fake_cert())).is_ok());
        assert_eq!(
            p.probe_with("d.example", addr, || Ok(fake_cert())),
            Err(ProbeError::RateLimited)
        );
        p.set_enabled(false);
        assert_eq!(
            p.probe_with("a.example", addr, || Ok(fake_cert())),
            Err(ProbeError::Disabled)
        );

        let p = Prober::new(ProbeConfig {
            min_interval: Duration::from_secs(60),
            ..Default::default()
        });
        assert!(p.probe_with("a.example", addr, || Ok(fake_cert())).is_ok());
        assert_eq!(
            p.probe_with("e.example", addr, || Ok(fake_cert())),
            Err(ProbeError::RateLimited)
        );
    }

    #[test]
    fn in_flight_probe_is_not_duplicated() {
        let addr: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let p = Prober::new(ProbeConfig {
            min_interval: Duration::ZERO,
            ..Default::default()
        });
        let r = p.probe_with("a.example", addr, || {
            assert_eq!(
                p.probe_with("a.example", addr, || Ok(fake_cert())),
                Err(ProbeError::InProgress)
            );
            Ok(fake_cert())
        });
        assert!(r.is_ok());
    }

    #[test]
    fn connection_refused_is_reported() {
        let port = free_port();
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        assert!(matches!(
            probe_cert("x.test", addr),
            Err(ProbeError::Connect(_))
        ));
    }

    // ---- against a real local `openssl s_server` (skipped without openssl) ----

    struct Server {
        child: Child,
        dir: std::path::PathBuf,
    }

    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn free_port() -> u16 {
        TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .map(|a| a.port())
            .unwrap()
    }

    fn openssl_available() -> bool {
        Command::new("openssl")
            .arg("version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    /// Start `openssl s_server` with a fresh self-signed key made by
    /// `newkey` (e.g. "rsa:2048") and extra server arguments.
    fn server(name: &str, newkey: &[&str], extra: &[&str]) -> Option<(Server, SocketAddr)> {
        if !openssl_available() {
            eprintln!("openssl not found; skipping probe test {name}");
            return None;
        }
        let dir = std::env::temp_dir().join(format!("cw-probe-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).ok()?;
        let (key, crt) = (dir.join("k.pem"), dir.join("c.pem"));
        let ok = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-nodes",
                "-days",
                "2",
                "-subj",
                "/CN=probe.test",
                "-newkey",
            ])
            .args(newkey)
            .arg("-keyout")
            .arg(&key)
            .arg("-out")
            .arg(&crt)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok()?
            .success();
        assert!(ok, "openssl req failed for {name}");
        let port = free_port();
        let child = Command::new("openssl")
            .args(["s_server", "-quiet", "-accept"])
            .arg(format!("127.0.0.1:{port}"))
            .arg("-cert")
            .arg(&crt)
            .arg("-key")
            .arg(&key)
            .args(extra)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let srv = Server { child, dir };
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let start = Instant::now();
        while TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_err() {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "s_server did not start"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        Some((srv, addr))
    }

    #[test]
    fn probes_real_rsa_server() {
        let Some((_srv, addr)) = server("rsa", &["rsa:2048"], &[]) else {
            return;
        };
        let info = probe_cert_info("probe.test", addr, DEFAULT_TIMEOUT).unwrap();
        assert_eq!(info.key, AuthKey::rsa(Some(2048)));
        assert_eq!(info.signature_algorithm, "sha256WithRSAEncryption");
    }

    #[test]
    fn probes_real_ecdsa_and_ed25519_servers() {
        if let Some((_srv, addr)) =
            server("p384", &["ec", "-pkeyopt", "ec_paramgen_curve:P-384"], &[])
        {
            let key = probe_cert("probe.test", addr).unwrap();
            assert_eq!(
                (key.algorithm, key.label.as_str()),
                (AuthAlgorithm::Ecdsa, "ECDSA-P384")
            );
        }
        if let Some((_srv, addr)) = server("ed25519", &["ed25519"], &[]) {
            assert_eq!(probe_cert("probe.test", addr).unwrap(), AuthKey::ed25519());
        }
    }

    #[test]
    fn tls13_only_server_cannot_be_probed() {
        let Some((_srv, addr)) = server("tls13", &["rsa:2048"], &["-tls1_3"]) else {
            return;
        };
        assert_eq!(
            probe_cert("probe.test", addr),
            Err(ProbeError::Tls12NotSupported)
        );
    }

    #[test]
    fn prober_against_real_server() {
        let Some((_srv, addr)) = server("prober", &["rsa:2048"], &[]) else {
            return;
        };
        let p = Prober::default();
        assert_eq!(
            p.probe("probe.test", addr).unwrap(),
            AuthKey::rsa(Some(2048))
        );
        // Second call is served from the cache despite the 2 s min interval.
        assert_eq!(
            p.probe("probe.test", addr).unwrap(),
            AuthKey::rsa(Some(2048))
        );
    }
}
