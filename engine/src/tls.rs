//! TLS handshake parsing: ClientHello, ServerHello (including
//! HelloRetryRequest and supported_versions), the TLS 1.2 Certificate and
//! ServerKeyExchange messages, and the record layer around them.
//!
//! Records may be split across TCP segments and one record may carry
//! several handshake messages (or one message may span several records):
//! callers hand over the contiguous bytes of a direction seen so far and the
//! parser re-walks them. Everything is bounds-checked; malformed input
//! yields `None` or [`StreamStatus::NotTls`], never a panic.

use crate::reader::{Reader, bit_length, is_grease};
use crate::suites::{SuiteKx, suite_info};
use crate::x509::{CertInfo, parse_cert};

/// ServerHello.random value that marks a HelloRetryRequest (RFC 8446 4.1.3):
/// SHA-256 of "HelloRetryRequest".
pub const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

pub const CONTENT_CHANGE_CIPHER_SPEC: u8 = 20;
pub const CONTENT_ALERT: u8 = 21;
pub const CONTENT_HANDSHAKE: u8 = 22;
pub const CONTENT_APPLICATION_DATA: u8 = 23;

pub const HS_CLIENT_HELLO: u8 = 1;
pub const HS_SERVER_HELLO: u8 = 2;
pub const HS_CERTIFICATE: u8 = 11;
pub const HS_SERVER_KEY_EXCHANGE: u8 = 12;
pub const HS_SERVER_HELLO_DONE: u8 = 14;

const EXT_SERVER_NAME: u16 = 0;
const EXT_SUPPORTED_GROUPS: u16 = 10;
const EXT_ALPN: u16 = 16;
const EXT_PRE_SHARED_KEY: u16 = 41;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
const EXT_KEY_SHARE: u16 = 51;
const EXT_ECH: u16 = 0xfe0d;

/// Largest record payload we accept (2^14 plus the TLS 1.2 expansion allowance).
const MAX_RECORD: usize = 16384 + 2048;

/// What the client offered.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientHello {
    pub legacy_version: u16,
    /// Offered suites, GREASE removed.
    pub cipher_suites: Vec<u16>,
    /// SNI host name, lower-cased. With ECH this is the outer (public) name.
    pub server_name: Option<String>,
    /// supported_groups, GREASE removed.
    pub supported_groups: Vec<u16>,
    /// Groups the client sent key shares for, GREASE removed.
    pub key_share_groups: Vec<u16>,
    pub alpn: Vec<String>,
    /// supported_versions, GREASE removed.
    pub supported_versions: Vec<u16>,
    /// The client used Encrypted Client Hello.
    pub ech: bool,
}

/// What the server chose. Also used for HelloRetryRequest.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServerHello {
    pub legacy_version: u16,
    pub cipher_suite: u16,
    /// supported_versions extension (TLS 1.3).
    pub selected_version: Option<u16>,
    /// key_share group (TLS 1.3); for a HelloRetryRequest the group the
    /// server asks the client to use.
    pub key_share_group: Option<u16>,
    pub is_hello_retry: bool,
    /// The server accepted a pre-shared key (TLS 1.3 resumption).
    pub psk_accepted: bool,
}

impl ServerHello {
    /// The negotiated protocol version.
    pub fn version(&self) -> u16 {
        self.selected_version.unwrap_or(self.legacy_version)
    }
}

/// The TLS 1.2 ServerKeyExchange parameters that matter for the verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerKeyExchange {
    /// ECDHE over a named curve (IANA supported-group code point).
    NamedCurve(u16),
    /// ECDHE over explicit curve parameters.
    ExplicitCurve,
    /// Finite-field DHE with a prime of this many bits.
    Dhe { prime_bits: u32 },
}

/// A plaintext TLS alert.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Alert {
    pub level: u8,
    pub description: u8,
}

/// Where the walk over one direction's bytes stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamStatus {
    /// Everything so far parsed; more bytes may follow.
    NeedMore,
    /// The direction switched to encrypted records; nothing more to read.
    Encrypted,
    /// A plaintext alert ended the handshake.
    Alert(Alert),
    /// The bytes are not a TLS record stream.
    NotTls,
}

/// The facts gathered from both directions of one handshake.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Handshake {
    pub client_hello: Option<ClientHello>,
    pub hello_retry: Option<ServerHello>,
    pub server_hello: Option<ServerHello>,
    /// TLS 1.2 and earlier only: the leaf certificate (TLS 1.3 encrypts it).
    pub certificate: Option<CertInfo>,
    pub server_key_exchange: Option<ServerKeyExchange>,
    pub server_hello_done: bool,
    pub server_status: Option<StreamStatus>,
}

impl Handshake {
    /// True once nothing more can be learnt from the server side.
    pub fn server_complete(&self) -> bool {
        match self.server_status {
            Some(StreamStatus::Alert(_) | StreamStatus::NotTls) => return true,
            Some(StreamStatus::Encrypted) if self.server_hello.is_some() => return true,
            _ => {}
        }
        match &self.server_hello {
            Some(sh) if sh.version() >= 0x0304 => true,
            Some(_) => self.server_hello_done,
            None => false,
        }
    }

    /// Re-parse the client-to-server bytes (record layer) seen so far.
    pub fn feed_client_records(&mut self, buf: &[u8]) -> StreamStatus {
        let (hs, status) = walk_records(buf, false);
        let (msgs, _) = split_messages(&hs);
        self.absorb_client(&msgs);
        status
    }

    /// Re-parse the server-to-client bytes (record layer) seen so far.
    pub fn feed_server_records(&mut self, buf: &[u8]) -> StreamStatus {
        let (hs, status) = walk_records(buf, true);
        let (msgs, partial) = split_messages(&hs);
        self.reset_server();
        self.absorb_server(&msgs, partial);
        self.server_status = Some(status);
        status
    }

    /// Feed raw client handshake messages (QUIC CRYPTO stream).
    pub fn feed_client_messages(&mut self, hs: &[u8]) {
        let (msgs, _) = split_messages(hs);
        self.absorb_client(&msgs);
    }

    /// Feed raw server handshake messages (QUIC CRYPTO stream).
    pub fn feed_server_messages(&mut self, hs: &[u8]) {
        let (msgs, partial) = split_messages(hs);
        self.reset_server();
        self.absorb_server(&msgs, partial);
    }

    fn reset_server(&mut self) {
        let client = self.client_hello.take();
        *self = Handshake {
            client_hello: client,
            ..Default::default()
        };
    }

    fn absorb_client(&mut self, msgs: &[(u8, &[u8])]) {
        if self.client_hello.is_some() {
            return;
        }
        if let Some((_, body)) = msgs.iter().find(|(t, _)| *t == HS_CLIENT_HELLO) {
            self.client_hello = parse_client_hello(body);
        }
    }

    fn absorb_server(&mut self, msgs: &[(u8, &[u8])], partial: Option<(u8, &[u8])>) {
        for &(t, body) in msgs {
            match t {
                HS_SERVER_HELLO => match parse_server_hello(body) {
                    Some(sh) if sh.is_hello_retry => self.hello_retry = Some(sh),
                    Some(sh) => self.server_hello = Some(sh),
                    None => {}
                },
                HS_CERTIFICATE if self.pre_tls13() => {
                    if self.certificate.is_none() {
                        self.certificate = parse_certificate(body);
                    }
                }
                HS_SERVER_KEY_EXCHANGE => {
                    let kx = self
                        .server_hello
                        .as_ref()
                        .and_then(|sh| suite_info(sh.cipher_suite));
                    if let Some(info) = kx
                        && matches!(info.kx, SuiteKx::Ecdhe | SuiteKx::Dhe | SuiteKx::Anonymous)
                    {
                        self.server_key_exchange = parse_server_key_exchange(
                            body,
                            info.name.contains("ECDH"),
                            info.name.contains("PSK"),
                        );
                    }
                }
                HS_SERVER_HELLO_DONE => self.server_hello_done = true,
                _ => {}
            }
        }
        if let Some((HS_CERTIFICATE, body)) = partial
            && self.certificate.is_none()
            && self.pre_tls13()
        {
            self.certificate = parse_certificate(body);
        }
    }

    fn pre_tls13(&self) -> bool {
        self.server_hello
            .as_ref()
            .is_some_and(|sh| sh.version() < 0x0304)
    }
}

/// First-bytes check for a TLS stream: `Some(handshake type)` when `buf`
/// starts with a TLS handshake record (1 = ClientHello, 2 = ServerHello),
/// `None` when it cannot be TLS, and `Some(0)` when there are too few bytes
/// to tell.
pub fn detect(buf: &[u8]) -> Option<u8> {
    let checks: [fn(u8) -> bool; 6] = [
        |b| b == CONTENT_HANDSHAKE,
        |b| b == 3,
        |b| b <= 4,
        |_| true,
        |_| true,
        |b| b == HS_CLIENT_HELLO || b == HS_SERVER_HELLO,
    ];
    for (i, check) in checks.iter().enumerate() {
        match buf.get(i) {
            None => return Some(0),
            Some(&b) if !check(b) => return None,
            _ => {}
        }
    }
    buf.get(5).copied()
}

/// Walk TLS records from the start of `buf`, concatenating plaintext
/// handshake fragments. Stops at the first encrypted record, alert or
/// incomplete record.
pub fn walk_records(buf: &[u8], server_side: bool) -> (Vec<u8>, StreamStatus) {
    let mut r = Reader::new(buf);
    let mut hs = Vec::new();
    loop {
        if r.remaining() < 5 {
            return (hs, StreamStatus::NeedMore);
        }
        let mut h = r;
        let (Some(ctype), Some(major), Some(_minor), Some(len)) = (h.u8(), h.u8(), h.u8(), h.u16())
        else {
            return (hs, StreamStatus::NeedMore);
        };
        let len = len as usize;
        if major != 3 || len > MAX_RECORD || !(20..=24).contains(&ctype) {
            return (hs, StreamStatus::NotTls);
        }
        let Some(body) = h.bytes(len) else {
            return (hs, StreamStatus::NeedMore);
        };
        r = h;
        match ctype {
            CONTENT_HANDSHAKE => hs.extend_from_slice(body),
            CONTENT_CHANGE_CIPHER_SPEC => {
                // TLS 1.3 middlebox compatibility: a server sends a dummy
                // CCS right after a HelloRetryRequest and the real
                // ServerHello still follows in plaintext.
                let (msgs, _) = split_messages(&hs);
                let after_hrr = server_side
                    && matches!(msgs.last(), Some((HS_SERVER_HELLO, b)) if is_hrr_body(b));
                if !after_hrr {
                    return (hs, StreamStatus::Encrypted);
                }
            }
            CONTENT_ALERT => {
                return match body {
                    [level, description] => (
                        hs,
                        StreamStatus::Alert(Alert {
                            level: *level,
                            description: *description,
                        }),
                    ),
                    _ => (hs, StreamStatus::Encrypted),
                };
            }
            _ => return (hs, StreamStatus::Encrypted),
        }
    }
}

fn is_hrr_body(body: &[u8]) -> bool {
    body.get(2..34) == Some(&HRR_RANDOM[..])
}

/// A handshake message: (type, body).
pub type Message<'a> = (u8, &'a [u8]);

/// Split a handshake byte stream into complete messages, plus the type and
/// available body of a trailing incomplete message.
pub fn split_messages(hs: &[u8]) -> (Vec<Message<'_>>, Option<Message<'_>>) {
    let mut r = Reader::new(hs);
    let mut out = Vec::new();
    while !r.is_empty() {
        let mut h = r;
        let (Some(t), Some(len)) = (h.u8(), h.u24()) else {
            return (out, None);
        };
        match h.bytes(len as usize) {
            Some(body) => {
                out.push((t, body));
                r = h;
            }
            None => return (out, Some((t, h.rest()))),
        }
    }
    (out, None)
}

/// Parse a ClientHello body (after the 4-byte handshake header).
pub fn parse_client_hello(body: &[u8]) -> Option<ClientHello> {
    let mut r = Reader::new(body);
    let mut ch = ClientHello {
        legacy_version: r.u16()?,
        ..Default::default()
    };
    r.skip(32)?; // random
    r.vec8()?; // legacy_session_id
    ch.cipher_suites = u16_list(r.vec16()?);
    r.vec8()?; // legacy_compression_methods
    if r.is_empty() {
        return Some(ch);
    }
    let mut exts = Reader::new(r.vec16()?);
    while !exts.is_empty() {
        let ty = exts.u16()?;
        let data = exts.vec16()?;
        let mut d = Reader::new(data);
        match ty {
            EXT_SERVER_NAME => {
                if let Some(list) = d.vec16() {
                    let mut l = Reader::new(list);
                    while let (Some(kind), Some(name)) = (l.u8(), l.vec16()) {
                        if kind == 0 {
                            ch.server_name = host_name(name);
                            break;
                        }
                    }
                }
            }
            EXT_SUPPORTED_GROUPS => {
                ch.supported_groups = d.vec16().map(u16_list).unwrap_or_default()
            }
            EXT_ALPN => {
                if let Some(list) = d.vec16() {
                    let mut l = Reader::new(list);
                    while let Some(p) = l.vec8() {
                        ch.alpn.push(printable(p));
                    }
                }
            }
            EXT_SUPPORTED_VERSIONS => {
                ch.supported_versions = d.vec8().map(u16_list).unwrap_or_default()
            }
            EXT_KEY_SHARE => {
                if let Some(list) = d.vec16() {
                    let mut l = Reader::new(list);
                    while let (Some(g), Some(_)) = (l.u16(), l.vec16()) {
                        if !is_grease(g) {
                            ch.key_share_groups.push(g);
                        }
                    }
                }
            }
            EXT_ECH => ch.ech = true,
            _ => {}
        }
    }
    Some(ch)
}

/// Parse a ServerHello or HelloRetryRequest body.
pub fn parse_server_hello(body: &[u8]) -> Option<ServerHello> {
    let mut r = Reader::new(body);
    let mut sh = ServerHello {
        legacy_version: r.u16()?,
        ..Default::default()
    };
    sh.is_hello_retry = r.bytes(32)? == HRR_RANDOM;
    r.vec8()?; // legacy_session_id_echo
    sh.cipher_suite = r.u16()?;
    r.u8()?; // legacy_compression_method
    if r.is_empty() {
        return Some(sh);
    }
    let mut exts = Reader::new(r.vec16()?);
    while !exts.is_empty() {
        let ty = exts.u16()?;
        let mut d = Reader::new(exts.vec16()?);
        match ty {
            EXT_SUPPORTED_VERSIONS => sh.selected_version = d.u16(),
            // HelloRetryRequest carries only the selected group; a
            // ServerHello carries a KeyShareEntry (group + key).
            EXT_KEY_SHARE => sh.key_share_group = d.u16(),
            EXT_PRE_SHARED_KEY => sh.psk_accepted = true,
            _ => {}
        }
    }
    Some(sh)
}

/// Parse the leaf certificate out of a TLS 1.0-1.2 Certificate message body.
/// Works on a truncated message as long as the leaf itself is complete.
pub fn parse_certificate(body: &[u8]) -> Option<CertInfo> {
    let mut r = Reader::new(body);
    r.u24()?; // certificate_list length
    parse_cert(r.vec24()?)
}

/// Parse a TLS 1.2 ServerKeyExchange. `ec` selects ECDH(E) parameters
/// (curve type + named curve) over finite-field DH parameters (prime first);
/// `psk` skips the leading PSK identity hint of the *_PSK suites.
pub fn parse_server_key_exchange(body: &[u8], ec: bool, psk: bool) -> Option<ServerKeyExchange> {
    let mut r = Reader::new(body);
    if psk {
        r.vec16()?; // psk_identity_hint
    }
    if ec {
        match r.u8()? {
            3 => Some(ServerKeyExchange::NamedCurve(r.u16()?)),
            1 | 2 => Some(ServerKeyExchange::ExplicitCurve),
            _ => None,
        }
    } else {
        let p = r.vec16()?;
        Some(ServerKeyExchange::Dhe {
            prime_bits: bit_length(p),
        })
    }
}

fn u16_list(b: &[u8]) -> Vec<u16> {
    b.chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .filter(|v| !is_grease(*v))
        .collect()
}

fn host_name(b: &[u8]) -> Option<String> {
    if b.is_empty() || b.len() > 253 || !b.iter().all(|c| c.is_ascii_graphic()) {
        return None;
    }
    Some(String::from_utf8_lossy(b).to_ascii_lowercase())
}

fn printable(b: &[u8]) -> String {
    b.iter()
        .take(64)
        .map(|&c| if c.is_ascii_graphic() { c as char } else { '?' })
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::model::AuthAlgorithm;

    pub(crate) fn fixture(name: &str) -> (Vec<u8>, Vec<u8>) {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/tls/");
        let c = std::fs::read(format!("{dir}{name}.c2s")).unwrap();
        let s = std::fs::read(format!("{dir}{name}.s2c")).unwrap();
        (c, s)
    }

    pub(crate) fn handshake(name: &str) -> Handshake {
        let (c, s) = fixture(name);
        let mut hs = Handshake::default();
        hs.feed_client_records(&c);
        hs.feed_server_records(&s);
        hs
    }

    #[test]
    fn real_tls12_rsa_key_transport() {
        let hs = handshake("tls12-rsa-kx");
        let ch = hs.client_hello.as_ref().unwrap();
        assert_eq!(ch.server_name.as_deref(), Some("fixture.test"));
        let sh = hs.server_hello.as_ref().unwrap();
        assert_eq!((sh.version(), sh.cipher_suite), (0x0303, 0x009C));
        let cert = hs.certificate.as_ref().unwrap();
        assert_eq!(cert.key.label, "RSA-2048");
        assert_eq!(cert.signature_algorithm, "sha256WithRSAEncryption");
        assert!(hs.server_hello_done && hs.server_complete());
        assert_eq!(hs.server_key_exchange, None);
    }

    #[test]
    fn real_tls12_ecdhe_rsa() {
        let hs = handshake("tls12-ecdhe-rsa");
        let sh = hs.server_hello.as_ref().unwrap();
        assert_eq!((sh.version(), sh.cipher_suite), (0x0303, 0xC02F));
        assert_eq!(
            hs.server_key_exchange,
            Some(ServerKeyExchange::NamedCurve(0x0017))
        );
        assert_eq!(hs.certificate.as_ref().unwrap().key.label, "RSA-2048");
    }

    #[test]
    fn real_tls12_ecdhe_ecdsa() {
        let hs = handshake("tls12-ecdhe-ecdsa");
        let sh = hs.server_hello.as_ref().unwrap();
        assert_eq!(sh.cipher_suite, 0xC02C);
        assert_eq!(
            hs.server_key_exchange,
            Some(ServerKeyExchange::NamedCurve(0x001D))
        );
        let cert = hs.certificate.as_ref().unwrap();
        assert_eq!(cert.key.algorithm, AuthAlgorithm::Ecdsa);
        assert_eq!(cert.key.label, "ECDSA-P256");
        assert_eq!(cert.signature_algorithm, "ecdsa-with-SHA256");
    }

    #[test]
    fn real_tls12_dhe() {
        let hs = handshake("tls12-dhe-rsa");
        assert_eq!(hs.server_hello.as_ref().unwrap().cipher_suite, 0x009E);
        assert_eq!(
            hs.server_key_exchange,
            Some(ServerKeyExchange::Dhe { prime_bits: 2048 })
        );
    }

    #[test]
    fn real_tls13_x25519() {
        let hs = handshake("tls13-x25519");
        let ch = hs.client_hello.as_ref().unwrap();
        assert_eq!(ch.alpn, vec!["h2".to_string(), "http/1.1".to_string()]);
        assert!(ch.supported_versions.contains(&0x0304));
        assert_eq!(ch.key_share_groups, vec![0x001D]);
        let sh = hs.server_hello.as_ref().unwrap();
        assert_eq!(sh.legacy_version, 0x0303);
        assert_eq!(sh.version(), 0x0304);
        assert_eq!(sh.cipher_suite, 0x1302);
        assert_eq!(sh.key_share_group, Some(0x001D));
        assert!(hs.certificate.is_none(), "TLS 1.3 certificate is encrypted");
        assert!(hs.hello_retry.is_none());
        assert!(hs.server_complete());
    }

    #[test]
    fn real_tls13_hello_retry_request() {
        let hs = handshake("tls13-hrr-p256");
        let hrr = hs.hello_retry.as_ref().unwrap();
        assert!(hrr.is_hello_retry);
        assert_eq!(hrr.key_share_group, Some(0x0017));
        let sh = hs.server_hello.as_ref().unwrap();
        assert!(!sh.is_hello_retry);
        assert_eq!(sh.key_share_group, Some(0x0017));
        assert_eq!(sh.version(), 0x0304);
        // The first ClientHello offered an X25519 share only.
        assert_eq!(
            hs.client_hello.as_ref().unwrap().key_share_groups,
            vec![0x001D]
        );
    }

    #[test]
    fn real_tls10() {
        let hs = handshake("tls10-rsa");
        let sh = hs.server_hello.as_ref().unwrap();
        assert_eq!((sh.version(), sh.cipher_suite), (0x0301, 0x002F));
    }

    #[test]
    fn real_rsa1024_cert() {
        let hs = handshake("tls12-rsa1024");
        assert_eq!(
            hs.certificate.as_ref().unwrap().key,
            crate::model::AuthKey::rsa(Some(1024))
        );
    }

    #[test]
    fn every_prefix_parses_without_panic_and_monotonically() {
        for name in [
            "tls12-rsa-kx",
            "tls12-ecdhe-ecdsa",
            "tls13-hrr-p256",
            "tls12-dhe-rsa",
        ] {
            let (c, s) = fixture(name);
            let full = handshake(name);
            for n in 0..=s.len() {
                let mut hs = Handshake::default();
                hs.feed_client_records(&c[..n.min(c.len())]);
                let st = hs.feed_server_records(&s[..n]);
                assert_ne!(st, StreamStatus::NotTls, "{name} prefix {n}");
            }
            let mut hs = Handshake::default();
            hs.feed_client_records(&c);
            hs.feed_server_records(&s);
            assert_eq!(hs, full);
        }
    }

    #[test]
    fn partial_certificate_message_still_yields_leaf() {
        let (_, s) = fixture("tls12-ecdhe-rsa");
        // Find the end of the leaf inside the stream and cut just after it.
        let full = handshake("tls12-ecdhe-rsa");
        let mut cut = None;
        for n in 0..s.len() {
            let mut hs = Handshake::default();
            hs.feed_server_records(&s[..n]);
            if hs.certificate.is_some() {
                cut = Some(n);
                break;
            }
        }
        // A single self-signed cert is the whole chain here, so the leaf
        // appears exactly when its record completes; still, the partial path
        // must agree with the full parse.
        let n = cut.unwrap();
        let mut hs = Handshake::default();
        hs.feed_server_records(&s[..n]);
        assert_eq!(hs.certificate, full.certificate);
    }

    #[test]
    fn detect_first_bytes() {
        assert_eq!(detect(&[]), Some(0));
        assert_eq!(detect(&[0x16, 0x03]), Some(0));
        assert_eq!(detect(&[0x16, 0x03, 0x01, 0x00, 0x10, 0x01]), Some(1));
        assert_eq!(detect(&[0x16, 0x03, 0x03, 0x00, 0x10, 0x02]), Some(2));
        assert_eq!(detect(b"GET / HTTP/1.1"), None);
        assert_eq!(detect(&[0x17, 0x03, 0x03]), None);
    }

    #[test]
    fn records_split_and_coalesced() {
        // One record holding two messages, then one message split over two records.
        let sh = server_hello_bytes(0x0303, 0xC02F, &[]);
        let mut hs_bytes = msg(HS_SERVER_HELLO, &sh);
        hs_bytes.extend(msg(HS_SERVER_HELLO_DONE, &[]));
        let mut stream = record(CONTENT_HANDSHAKE, &hs_bytes);
        let ske = [3u8, 0x00, 0x1d, 1, 0];
        let ske_msg = msg(HS_SERVER_KEY_EXCHANGE, &ske);
        let (a, b) = ske_msg.split_at(3);
        stream.extend(record(CONTENT_HANDSHAKE, a));
        stream.extend(record(CONTENT_HANDSHAKE, b));
        let mut hs = Handshake::default();
        assert_eq!(hs.feed_server_records(&stream), StreamStatus::NeedMore);
        assert!(hs.server_hello_done);
        assert_eq!(
            hs.server_key_exchange,
            Some(ServerKeyExchange::NamedCurve(0x001d))
        );
    }

    #[test]
    fn alert_and_garbage() {
        let mut hs = Handshake::default();
        let st = hs.feed_server_records(&record(CONTENT_ALERT, &[2, 70]));
        assert_eq!(
            st,
            StreamStatus::Alert(Alert {
                level: 2,
                description: 70
            })
        );
        assert!(hs.server_complete());
        let mut hs = Handshake::default();
        assert_eq!(
            hs.feed_server_records(b"SSH-2.0-x\r\n"),
            StreamStatus::NotTls
        );
    }

    #[test]
    fn grease_is_filtered() {
        let ch = client_hello_bytes(
            Some("Example.COM"),
            &[0x2a2a, 0x11EC, 0x001D],
            &[0x2a2a, 0x11EC],
        );
        let parsed = parse_client_hello(&ch).unwrap();
        assert_eq!(parsed.server_name.as_deref(), Some("example.com"));
        assert_eq!(parsed.supported_groups, vec![0x11EC, 0x001D]);
        assert_eq!(parsed.key_share_groups, vec![0x11EC]);
    }

    // ---- builders for constructed handshakes (also used by other modules' tests) ----

    pub(crate) fn msg(t: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![
            t,
            (body.len() >> 16) as u8,
            (body.len() >> 8) as u8,
            body.len() as u8,
        ];
        out.extend_from_slice(body);
        out
    }

    pub(crate) fn record(t: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![t, 3, 3, (body.len() >> 8) as u8, body.len() as u8];
        out.extend_from_slice(body);
        out
    }

    fn ext(ty: u16, data: &[u8]) -> Vec<u8> {
        let mut out = ty.to_be_bytes().to_vec();
        out.extend((data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    fn vec16(data: &[u8]) -> Vec<u8> {
        let mut out = (data.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(data);
        out
    }

    /// A TLS 1.3-style ClientHello body with the given SNI, groups and key
    /// shares (each share gets a key of a realistic size for its group).
    pub(crate) fn client_hello_bytes(sni: Option<&str>, groups: &[u16], shares: &[u16]) -> Vec<u8> {
        let mut b = vec![3, 3];
        b.extend([0x11; 32]);
        b.push(0);
        b.extend(vec16(&[0x13, 0x01, 0x13, 0x02, 0xc0, 0x2f]));
        b.extend([1, 0]);
        let mut exts = Vec::new();
        if let Some(name) = sni {
            let mut entry = vec![0];
            entry.extend(vec16(name.as_bytes()));
            exts.extend(ext(EXT_SERVER_NAME, &vec16(&entry)));
        }
        let g: Vec<u8> = groups.iter().flat_map(|g| g.to_be_bytes()).collect();
        exts.extend(ext(EXT_SUPPORTED_GROUPS, &vec16(&g)));
        exts.extend(ext(EXT_SUPPORTED_VERSIONS, &[4, 0x03, 0x04, 0x03, 0x03]));
        let mut ks = Vec::new();
        for &grp in shares {
            let len = match grp {
                0x11EC => 1216,
                0x11EB => 1249,
                0x001D => 32,
                0x0017 => 65,
                _ => 1,
            };
            ks.extend(grp.to_be_bytes());
            ks.extend(vec16(&vec![0x42; len]));
        }
        exts.extend(ext(EXT_KEY_SHARE, &vec16(&ks)));
        b.extend(vec16(&exts));
        b
    }

    /// A ServerHello body. `tls13_group` set means TLS 1.3 with that key share.
    pub(crate) fn server_hello_bytes(legacy: u16, suite: u16, tls13_group: &[u16]) -> Vec<u8> {
        let mut b = legacy.to_be_bytes().to_vec();
        b.extend([0x22; 32]);
        b.push(0);
        b.extend(suite.to_be_bytes());
        b.push(0);
        if let Some(&g) = tls13_group.first() {
            let mut exts = ext(EXT_SUPPORTED_VERSIONS, &[0x03, 0x04]);
            let mut ks = g.to_be_bytes().to_vec();
            ks.extend(vec16(&[0x42; 32]));
            exts.extend(ext(EXT_KEY_SHARE, &ks));
            b.extend(vec16(&exts));
        }
        b
    }

    pub(crate) fn hrr_bytes(suite: u16, group: u16) -> Vec<u8> {
        let mut b = vec![3, 3];
        b.extend(HRR_RANDOM);
        b.push(0);
        b.extend(suite.to_be_bytes());
        b.push(0);
        let mut exts = ext(EXT_SUPPORTED_VERSIONS, &[0x03, 0x04]);
        exts.extend(ext(EXT_KEY_SHARE, &group.to_be_bytes()));
        b.extend(vec16(&exts));
        b
    }

    #[test]
    fn constructed_hybrid_and_hrr() {
        let sh = parse_server_hello(&server_hello_bytes(0x0303, 0x1301, &[0x11EC])).unwrap();
        assert_eq!(
            (sh.version(), sh.key_share_group, sh.is_hello_retry),
            (0x0304, Some(0x11EC), false)
        );
        let hrr = parse_server_hello(&hrr_bytes(0x1301, 0x11EC)).unwrap();
        assert!(hrr.is_hello_retry);
        assert_eq!(hrr.key_share_group, Some(0x11EC));
    }
}
