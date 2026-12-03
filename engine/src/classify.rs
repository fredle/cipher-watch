//! Pure functions from parsed handshake facts to a [`Verdict`] and
//! plain-English reasons. No I/O, no state.
//!
//! Rules (SPEC.md verdict table):
//! - `QuantumSafe`: hybrid / post-quantum key exchange (TLS groups
//!   X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM*,
//!   X25519Kyber768Draft00; SSH mlkem768x25519-sha256, sntrup761x25519-*).
//! - `FineToday`: classical ephemeral (EC)DH.
//! - `Exposed`: RSA key transport, TLS < 1.2 / SSL / SSH-1, export, NULL,
//!   RC4, DES, 3DES and other 64-bit block ciphers, RSA/DSA identity keys
//!   under 2048 bits, (EC)DH groups that are small enough to break today,
//!   static or anonymous DH.
//! - `Unknown`: handshake not seen or not understood.
//!
//! Any `Exposed` finding wins over the key-exchange verdict. An RSA or
//! elliptic-curve identity key on its own only adds a note.

use crate::model::{AuthAlgorithm, AuthKey, Blame, Finding, KexKind, KeyExchange, Verdict};
use crate::ssh;
use crate::suites::{BulkWeakness, GroupClass, SuiteKx, group_info, suite_info, version_name};
use crate::tls::{self, ServerKeyExchange};

/// Reason: post-quantum key exchange.
pub const R_POST_QUANTUM: &str = "The key exchange includes post-quantum protection, so recorded traffic stays private even if RSA and elliptic curves are broken.";
/// Reason: classical ephemeral key exchange.
pub const R_CLASSICAL: &str = "Anyone recording this connection can keep it and read it once quantum computers break its key exchange, which no computer can do today. It matters for anything that must stay private for years.";
/// The `R_CLASSICAL` wording up to 0.1.3, still found in saved history.
pub const R_CLASSICAL_0_1_3: &str = "The key exchange has no known practical attack today, but a future quantum computer could read recorded traffic.";
/// Reason: RSA key transport.
pub const R_RSA_KEY_TRANSPORT: &str =
    "The key exchange uses RSA, so recorded traffic could be read later if RSA is broken.";
pub const R_STATIC_DH: &str = "The server uses the same fixed key for every connection, so anyone who obtains it could read recorded traffic.";
pub const R_ANONYMOUS: &str =
    "The server doesn't prove who it is, so anyone on the network could intercept the connection.";
pub const R_NO_REPLY: &str =
    "Cipher Watch saw this encrypted connection start but not the server's reply.";
pub const R_UNKNOWN_SUITE: &str =
    "The server picked an encryption method Cipher Watch doesn't recognise.";
pub const R_UNKNOWN_KEX: &str = "The server picked a key exchange Cipher Watch doesn't recognise.";
pub const R_RESUMED: &str = "This connection resumed an earlier session, so its safety depends on how that session started.";
pub const R_PSK: &str =
    "This connection uses a key agreed in advance, which Cipher Watch can't rate.";
pub const R_ALREADY_OPEN: &str =
    "This connection was already open when watching started, so its setup wasn't seen.";
/// True for a connection that was already open when watching started: its
/// setup was never seen, so it can't be rated. Shown apart from other
/// unrated connections, and left out of an app's or site's worst verdict
/// when anything else is known about it.
pub fn is_already_open(f: &Finding) -> bool {
    f.verdict == Verdict::Unknown && f.reasons.iter().any(|r| r == R_ALREADY_OPEN)
}

pub const R_NOT_RECOGNISED: &str =
    "This connection is encrypted in a way Cipher Watch doesn't recognise.";
pub const R_REFUSED: &str = "The server refused the connection before it was set up.";
pub const R_PQ_SIGNATURE: &str = "The server proves its identity with a post-quantum signature.";

/// The verdict and the presentational facts of one handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assessment {
    pub verdict: Verdict,
    pub reasons: Vec<String>,
    pub version: Option<String>,
    pub key_exchange: KeyExchange,
    pub cipher: Option<String>,
    pub auth: Option<AuthKey>,
    pub server_name: Option<String>,
    /// Which end held back a post-quantum key exchange (see [`Blame`]).
    pub blame: Option<Blame>,
}

impl Assessment {
    /// An `Unknown` assessment with one reason.
    pub fn unknown(reason: &str) -> Self {
        Self {
            verdict: Verdict::Unknown,
            reasons: vec![reason.to_string()],
            version: None,
            key_exchange: KeyExchange::unknown(),
            cipher: None,
            auth: None,
            server_name: None,
            blame: None,
        }
    }
}

/// Collects (verdict, reason) pairs; problems first, then the key exchange,
/// then notes.
#[derive(Default)]
struct Verdicts {
    problems: Vec<String>,
    kex: Option<(Verdict, String)>,
    notes: Vec<String>,
}

impl Verdicts {
    fn problem(&mut self, reason: impl Into<String>) {
        let r = reason.into();
        if !self.problems.contains(&r) {
            self.problems.push(r);
        }
    }

    fn kex(&mut self, v: Verdict, reason: impl Into<String>) {
        if v == Verdict::Exposed {
            self.problem(reason);
            self.kex.get_or_insert((Verdict::Exposed, String::new()));
        } else {
            self.kex = Some((v, reason.into()));
        }
    }

    fn finish(self) -> (Verdict, Vec<String>) {
        let mut reasons = self.problems;
        let verdict = if !reasons.is_empty() {
            Verdict::Exposed
        } else {
            self.kex.as_ref().map(|k| k.0).unwrap_or(Verdict::Unknown)
        };
        if let Some((v, r)) = self.kex
            && v != Verdict::Exposed
            && !r.is_empty()
        {
            reasons.push(r);
        }
        reasons.extend(self.notes);
        (verdict, reasons)
    }
}

fn group_kex(code: u16) -> (KeyExchange, Verdict, String) {
    let Some(info) = group_info(code) else {
        let mut k = KeyExchange::new(KexKind::Unknown, format!("group 0x{code:04x}"));
        k.group = Some(code);
        return (k, Verdict::Unknown, R_UNKNOWN_KEX.into());
    };
    let (kind, bits, verdict, reason) = match info.class {
        GroupClass::Hybrid => (
            KexKind::Hybrid,
            None,
            Verdict::QuantumSafe,
            R_POST_QUANTUM.to_string(),
        ),
        GroupClass::PostQuantum => (
            KexKind::PostQuantum,
            None,
            Verdict::QuantumSafe,
            R_POST_QUANTUM.to_string(),
        ),
        GroupClass::EllipticCurve { bits, weak: true } => (
            KexKind::EllipticCurve,
            Some(bits),
            Verdict::Exposed,
            weak_key(bits),
        ),
        GroupClass::EllipticCurve { bits, weak: false } => (
            KexKind::EllipticCurve,
            Some(bits),
            Verdict::FineToday,
            R_CLASSICAL.into(),
        ),
        GroupClass::FiniteField { bits } => (
            KexKind::FiniteField,
            Some(bits),
            Verdict::FineToday,
            R_CLASSICAL.into(),
        ),
    };
    let k = KeyExchange {
        kind,
        name: info.name.to_string(),
        group: Some(code),
        bits,
    };
    (k, verdict, reason)
}

fn weak_key(bits: u32) -> String {
    format!("The key exchange uses a short key ({bits} bits), which is considered too weak.")
}

fn old_version(v: &str) -> String {
    format!("The connection uses {v}, an outdated version with known weaknesses.")
}

fn weakness_reason(w: BulkWeakness) -> &'static str {
    match w {
        BulkWeakness::Null => "The data is not encrypted at all, only protected against tampering.",
        BulkWeakness::Export | BulkWeakness::Rc2 => {
            "The connection uses deliberately weakened encryption, which is considered too weak."
        }
        BulkWeakness::Rc4 => "The encryption method (RC4) has known flaws that can expose data.",
        BulkWeakness::Des => "The encryption method (DES) is short enough to be broken today.",
        BulkWeakness::TripleDes => {
            "The encryption method (3DES) is outdated and can leak data on long connections."
        }
        BulkWeakness::Idea => {
            "The encryption method (IDEA) is outdated and can leak data on long connections."
        }
    }
}

/// The reason sentence for an identity key, and whether it makes the
/// connection `Exposed` on its own (RSA or DSA under 2048 bits).
pub fn auth_reason(key: &AuthKey) -> Option<(bool, String)> {
    let short = matches!(key.algorithm, AuthAlgorithm::Rsa | AuthAlgorithm::Dsa)
        && key.bits.is_some_and(|b| b < 2048);
    if short {
        let bits = key.bits.unwrap_or(0);
        let name = if key.algorithm == AuthAlgorithm::Rsa {
            "RSA"
        } else {
            "DSA"
        };
        return Some((
            true,
            format!(
                "The server proves its identity with a short {name} key ({bits} bits), which is considered too weak."
            ),
        ));
    }
    if key.is_classical() {
        return Some((
            false,
            format!(
                "The server's identity key ({}) could be forged once quantum computers break it, but that would not expose traffic recorded earlier.",
                key.label
            ),
        ));
    }
    matches!(key.algorithm, AuthAlgorithm::MlDsa | AuthAlgorithm::SlhDsa)
        .then(|| (false, R_PQ_SIGNATURE.to_string()))
}

fn add_auth(v: &mut Verdicts, key: &AuthKey) {
    if let Some((exposed, reason)) = auth_reason(key) {
        if exposed {
            v.problem(reason)
        } else {
            v.notes.push(reason)
        }
    }
}

/// Classify a TLS handshake (TLS over TCP or the TLS inside QUIC).
pub fn classify_tls(hs: &tls::Handshake) -> Assessment {
    let server_name = hs.client_hello.as_ref().and_then(|c| c.server_name.clone());
    let sh = match (&hs.server_hello, &hs.hello_retry) {
        (Some(sh), _) => sh,
        (None, Some(hrr)) => {
            // Only the HelloRetryRequest was seen: its group is the one the
            // final ServerHello must use.
            let mut a = classify_tls13(hrr, hrr.key_share_group, hs);
            a.server_name = server_name;
            a.blame = tls_blame(hs, &a.key_exchange);
            return a;
        }
        (None, None) => {
            let reason = match hs.server_status {
                Some(tls::StreamStatus::Alert(_)) => R_REFUSED,
                Some(tls::StreamStatus::NotTls) => R_NOT_RECOGNISED,
                _ => R_NO_REPLY,
            };
            let mut a = Assessment::unknown(reason);
            a.server_name = server_name;
            return a;
        }
    };
    let mut a = if sh.version() >= 0x0304 {
        classify_tls13(sh, sh.key_share_group, hs)
    } else {
        classify_tls12(sh, hs)
    };
    a.server_name = server_name;
    a.blame = tls_blame(hs, &a.key_exchange);
    a
}

/// True for key exchanges that already have post-quantum protection.
fn is_pq_kex(kind: KexKind) -> bool {
    matches!(kind, KexKind::Hybrid | KexKind::PostQuantum)
}

/// True when the key exchange is a classical one the blame question applies
/// to (not post-quantum, not unknown, not a resumed or pre-shared key).
fn blameable(kind: KexKind) -> bool {
    !is_pq_kex(kind) && !matches!(kind, KexKind::Unknown | KexKind::PreSharedKey)
}

/// True for a TLS group with post-quantum protection (hybrid or ML-KEM).
pub fn is_pq_group(code: u16) -> bool {
    group_info(code).is_some_and(|g| matches!(g.class, GroupClass::Hybrid | GroupClass::PostQuantum))
}

/// Who held back a post-quantum key exchange in a TLS (or QUIC) handshake:
/// the client, when its ClientHello offered no post-quantum group (in
/// supported_groups or key_share); otherwise the server, which chose a
/// classical group or a TLS version (1.2 or older) that cannot carry one.
/// `None` when the key exchange is post-quantum or unknown, or the
/// ClientHello was not seen.
pub fn tls_blame(hs: &tls::Handshake, kex: &KeyExchange) -> Option<Blame> {
    if !blameable(kex.kind) {
        return None;
    }
    let ch = hs.client_hello.as_ref()?;
    let offered = ch.supported_groups.iter().chain(&ch.key_share_groups).any(|g| is_pq_group(*g));
    Some(if offered { Blame::Server } else { Blame::Client })
}

/// True for an SSH key exchange name with post-quantum protection.
pub fn is_pq_ssh_kex(name: &str) -> bool {
    is_pq_kex(ssh_kex(name, None).0.kind)
}

/// Who held back a post-quantum key exchange in an SSH handshake. SSH picks
/// the first algorithm in the client's list that the server also has, so:
/// the client is to blame when it lists no post-quantum method, or lists one
/// the server also has but put a classical one first; the server when the
/// client lists post-quantum methods and the server has none of them.
pub fn ssh_blame(hs: &ssh::Handshake, kex: &KeyExchange) -> Option<Blame> {
    if !blameable(kex.kind) {
        return None;
    }
    let client = hs.client.kexinit.as_ref()?;
    let server = hs.server.kexinit.as_ref()?;
    let client_pq: Vec<&String> = client.kex.iter().filter(|n| is_pq_ssh_kex(n)).collect();
    if client_pq.is_empty() || client_pq.iter().any(|n| server.kex.contains(n)) {
        Some(Blame::Client)
    } else {
        Some(Blame::Server)
    }
}

fn classify_tls13(sh: &tls::ServerHello, group: Option<u16>, hs: &tls::Handshake) -> Assessment {
    let mut v = Verdicts::default();
    let suite = suite_info(sh.cipher_suite);
    if let Some(w) = suite.and_then(|s| s.weakness) {
        v.problem(weakness_reason(w));
    }
    let key_exchange = match group {
        Some(g) => {
            let (k, verdict, reason) = group_kex(g);
            v.kex(verdict, reason);
            k
        }
        None if sh.psk_accepted => {
            v.kex(Verdict::Unknown, R_RESUMED);
            KeyExchange::new(KexKind::PreSharedKey, "resumed session")
        }
        None => {
            v.kex(Verdict::Unknown, R_UNKNOWN_KEX);
            KeyExchange::unknown()
        }
    };
    if let Some(cert) = &hs.certificate {
        add_auth(&mut v, &cert.key);
    }
    let (verdict, reasons) = v.finish();
    Assessment {
        verdict,
        reasons,
        version: Some(version_name(0x0304)),
        key_exchange,
        cipher: Some(suite_name(sh.cipher_suite)),
        auth: hs.certificate.as_ref().map(|c| c.key.clone()),
        server_name: None,
        blame: None,
    }
}

fn suite_name(code: u16) -> String {
    suite_info(code)
        .map(|s| s.name.to_string())
        .unwrap_or_else(|| format!("0x{code:04X}"))
}

fn classify_tls12(sh: &tls::ServerHello, hs: &tls::Handshake) -> Assessment {
    let mut v = Verdicts::default();
    let version = sh.version();
    let vname = version_name(version);
    if version < 0x0303 {
        v.problem(old_version(&vname));
    }
    let suite = suite_info(sh.cipher_suite);
    let key_exchange = match suite.map(|s| s.kx) {
        None => {
            v.kex(Verdict::Unknown, R_UNKNOWN_SUITE);
            KeyExchange::unknown()
        }
        Some(SuiteKx::Rsa) => {
            v.kex(Verdict::Exposed, R_RSA_KEY_TRANSPORT);
            KeyExchange::new(KexKind::RsaKeyTransport, "RSA key transport")
        }
        Some(SuiteKx::Ecdhe) => match hs.server_key_exchange {
            Some(ServerKeyExchange::NamedCurve(g)) => {
                let (k, verdict, reason) = group_kex(g);
                v.kex(verdict, reason);
                k
            }
            _ => {
                v.kex(Verdict::FineToday, R_CLASSICAL);
                KeyExchange::new(KexKind::EllipticCurve, "ECDHE (curve not seen)")
            }
        },
        Some(SuiteKx::Dhe) => {
            let bits = match hs.server_key_exchange {
                Some(ServerKeyExchange::Dhe { prime_bits }) => Some(prime_bits),
                _ => None,
            };
            match bits {
                Some(b) if b < 2048 => v.kex(Verdict::Exposed, weak_key(b)),
                _ => v.kex(Verdict::FineToday, R_CLASSICAL),
            }
            KeyExchange {
                kind: KexKind::FiniteField,
                name: "DHE".into(),
                group: None,
                bits,
            }
        }
        Some(SuiteKx::StaticDh) => {
            v.kex(Verdict::Exposed, R_STATIC_DH);
            KeyExchange::new(KexKind::StaticDh, "static DH")
        }
        Some(SuiteKx::Anonymous) => {
            v.kex(Verdict::Exposed, R_ANONYMOUS);
            KeyExchange::new(KexKind::Anonymous, "anonymous DH")
        }
        Some(SuiteKx::Psk) => {
            v.kex(Verdict::Unknown, R_PSK);
            KeyExchange::new(KexKind::PreSharedKey, "pre-shared key")
        }
        Some(SuiteKx::Tls13) | Some(SuiteKx::Other) => {
            v.kex(Verdict::Unknown, R_UNKNOWN_SUITE);
            KeyExchange::unknown()
        }
    };
    if let Some(w) = suite.and_then(|s| s.weakness) {
        v.problem(weakness_reason(w));
    }
    if let Some(cert) = &hs.certificate {
        add_auth(&mut v, &cert.key);
    }
    let (verdict, reasons) = v.finish();
    Assessment {
        verdict,
        reasons,
        version: Some(vname),
        key_exchange,
        cipher: Some(suite_name(sh.cipher_suite)),
        auth: hs.certificate.as_ref().map(|c| c.key.clone()),
        server_name: None,
        blame: None,
    }
}

/// Classify an SSH key exchange algorithm name.
pub fn ssh_kex(name: &str, gex_bits: Option<u32>) -> (KeyExchange, Verdict, String) {
    let k = |kind, bits| KeyExchange {
        kind,
        name: name.to_string(),
        group: None,
        bits,
    };
    let base = name.strip_prefix("gss-").unwrap_or(name);
    if [
        "mlkem768x25519-sha256",
        "mlkem768nistp256-sha256",
        "mlkem1024nistp384-sha384",
    ]
    .contains(&name)
        || name.starts_with("sntrup761x25519-sha512")
    {
        return (
            k(KexKind::Hybrid, None),
            Verdict::QuantumSafe,
            R_POST_QUANTUM.into(),
        );
    }
    if name.starts_with("rsa1024-") || name.starts_with("rsa2048-") {
        return (
            k(KexKind::RsaKeyTransport, None),
            Verdict::Exposed,
            R_RSA_KEY_TRANSPORT.into(),
        );
    }
    if base.starts_with("curve25519-")
        || base.starts_with("curve448-")
        || base.starts_with("ecdh-sha2-")
        || base.starts_with("nistp")
    {
        return (
            k(KexKind::EllipticCurve, None),
            Verdict::FineToday,
            R_CLASSICAL.into(),
        );
    }
    let fixed_group = [
        ("group1-", 1024),
        ("group14-", 2048),
        ("group15-", 3072),
        ("group16-", 4096),
        ("group17-", 6144),
        ("group18-", 8192),
    ];
    for (marker, bits) in fixed_group {
        if base.contains(marker)
            && (base.starts_with("diffie-hellman-") || name.starts_with("gss-"))
        {
            return if bits < 2048 {
                (
                    k(KexKind::FiniteField, Some(bits)),
                    Verdict::Exposed,
                    weak_key(bits),
                )
            } else {
                (
                    k(KexKind::FiniteField, Some(bits)),
                    Verdict::FineToday,
                    R_CLASSICAL.into(),
                )
            };
        }
    }
    if base.starts_with("diffie-hellman-group-exchange-") || name.starts_with("gss-gex-") {
        return match gex_bits {
            Some(b) if b < 2048 => (
                k(KexKind::FiniteField, Some(b)),
                Verdict::Exposed,
                weak_key(b),
            ),
            b => (
                k(KexKind::FiniteField, b),
                Verdict::FineToday,
                R_CLASSICAL.into(),
            ),
        };
    }
    (
        k(KexKind::Unknown, None),
        Verdict::Unknown,
        R_UNKNOWN_KEX.into(),
    )
}

fn ssh_cipher_problem(name: &str) -> Option<String> {
    Some(match name {
        "none" => "The data is not encrypted at all.".into(),
        n if n.starts_with("arcfour") => weakness_reason(BulkWeakness::Rc4).into(),
        n if n.starts_with("3des") => weakness_reason(BulkWeakness::TripleDes).into(),
        n if n.starts_with("des") => weakness_reason(BulkWeakness::Des).into(),
        n if n.starts_with("blowfish") || n.starts_with("cast128") || n.starts_with("idea") => {
            format!(
                "The encryption method ({n}) is outdated and can leak data on long connections."
            )
        }
        _ => return None,
    })
}

/// Classify an SSH handshake.
pub fn classify_ssh(hs: &ssh::Handshake) -> Assessment {
    let version = hs
        .server
        .banner
        .as_deref()
        .or(hs.client.banner.as_deref())
        .and_then(ssh::protocol_version);
    let old = version.as_deref().is_some_and(|v| v.starts_with("SSH 1"));
    let mut v = Verdicts::default();
    if old {
        v.problem(old_version(version.as_deref().unwrap_or("SSH 1")));
    }
    let Some(neg) = hs.negotiated() else {
        let (verdict, mut reasons) = v.finish();
        if reasons.is_empty() {
            reasons.push(
                if hs.server.invalid || hs.client.invalid {
                    R_NOT_RECOGNISED
                } else {
                    R_NO_REPLY
                }
                .into(),
            );
        }
        return Assessment {
            verdict,
            reasons,
            version,
            ..Assessment::unknown("")
        };
    };
    let key_exchange = match &neg.kex {
        Some(name) => {
            let (k, verdict, reason) = ssh_kex(name, hs.gex_prime_bits());
            v.kex(verdict, reason);
            k
        }
        None => {
            v.kex(Verdict::Unknown, R_UNKNOWN_KEX);
            KeyExchange::unknown()
        }
    };
    if let Some(p) = neg.cipher.as_deref().and_then(ssh_cipher_problem) {
        v.problem(p);
    }
    let auth = hs
        .host_key()
        .or_else(|| neg.host_key.as_deref().and_then(ssh::host_key_from_name));
    if let Some(key) = &auth {
        add_auth(&mut v, key);
    }
    let (verdict, reasons) = v.finish();
    let blame = ssh_blame(hs, &key_exchange);
    Assessment {
        verdict,
        reasons,
        version,
        key_exchange,
        cipher: neg.cipher,
        auth,
        server_name: None,
        blame,
    }
}

/// Fold an identity key learnt later (from `probe::probe_cert`) into a
/// finding: sets `auth`, replaces the previous identity-key reason, and
/// escalates the verdict to `Exposed` for a short RSA/DSA key.
pub fn apply_auth(finding: &mut Finding, auth: AuthKey) {
    if let Some(old) = finding.auth.as_ref().and_then(auth_reason) {
        finding.reasons.retain(|r| *r != old.1);
    }
    if let Some((exposed, reason)) = auth_reason(&auth) {
        if exposed {
            finding.verdict = Verdict::Exposed;
            finding.reasons.insert(0, reason);
        } else {
            finding.reasons.push(reason);
        }
    }
    finding.auth = Some(auth);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::tests::{client_hello_bytes, handshake, hrr_bytes, server_hello_bytes};
    use crate::tls::{Handshake, parse_client_hello, parse_server_hello};
    use crate::x509::CertInfo;
    use Verdict::*;

    fn tls13(group: u16) -> Assessment {
        let hs = Handshake {
            client_hello: parse_client_hello(&client_hello_bytes(
                Some("a.example"),
                &[group],
                &[group],
            )),
            server_hello: parse_server_hello(&server_hello_bytes(0x0303, 0x1301, &[group])),
            ..Default::default()
        };
        classify_tls(&hs)
    }

    fn tls12(suite: u16, ske: Option<ServerKeyExchange>, cert: Option<AuthKey>) -> Assessment {
        let hs = Handshake {
            server_hello: parse_server_hello(&server_hello_bytes(0x0303, suite, &[])),
            server_key_exchange: ske,
            certificate: cert.map(|key| CertInfo {
                key,
                signature_algorithm: "x".into(),
            }),
            server_hello_done: true,
            ..Default::default()
        };
        classify_tls(&hs)
    }

    #[test]
    fn tls13_group_decides() {
        for g in [0x11EC, 0x11EB, 0x11ED, 0x6399, 0x0200, 0x0201, 0x0202] {
            let a = tls13(g);
            assert_eq!(a.verdict, QuantumSafe, "group {g:04x}");
            assert_eq!(a.reasons, vec![R_POST_QUANTUM.to_string()]);
        }
        assert_eq!(tls13(0x11EC).key_exchange.name, "X25519MLKEM768");
        assert_eq!(tls13(0x11EC).key_exchange.kind, KexKind::Hybrid);
        for g in [
            0x001D, 0x001E, 0x0017, 0x0018, 0x0019, 0x0100, 0x0104, 0x001F,
        ] {
            assert_eq!(tls13(g).verdict, FineToday, "group {g:04x}");
        }
        assert_eq!(tls13(0x0013).verdict, Exposed); // secp192r1
        let a = tls13(0x7777);
        assert_eq!(a.verdict, Unknown);
        assert_eq!(a.reasons, vec![R_UNKNOWN_KEX.to_string()]);
        let a = tls13(0x001D);
        assert_eq!(a.version.as_deref(), Some("TLS 1.3"));
        assert_eq!(a.cipher.as_deref(), Some("TLS_AES_128_GCM_SHA256"));
        assert_eq!(a.server_name.as_deref(), Some("a.example"));
    }

    #[test]
    fn tls13_suite_is_not_the_key_exchange() {
        // Same suite, different groups, different verdicts.
        assert_ne!(tls13(0x11EC).verdict, tls13(0x001D).verdict);
        // Integrity-only TLS 1.3 suite (RFC 9150) is exposed even with a PQ group.
        let hs = Handshake {
            server_hello: parse_server_hello(&server_hello_bytes(0x0303, 0xC0B4, &[0x11EC])),
            ..Default::default()
        };
        assert_eq!(classify_tls(&hs).verdict, Exposed);
    }

    #[test]
    fn hello_retry_request() {
        // Client offered only an X25519 share; server asked for X25519MLKEM768.
        let hrr = parse_server_hello(&hrr_bytes(0x1301, 0x11EC)).unwrap();
        let mut hs = Handshake {
            hello_retry: Some(hrr),
            ..Default::default()
        };
        assert_eq!(classify_tls(&hs).verdict, QuantumSafe);
        hs.server_hello = parse_server_hello(&server_hello_bytes(0x0303, 0x1301, &[0x11EC]));
        assert_eq!(classify_tls(&hs).verdict, QuantumSafe);
        // Real HRR capture (X25519 offered, server insisted on P-256).
        let a = classify_tls(&handshake("tls13-hrr-p256"));
        assert_eq!(
            (a.verdict, a.key_exchange.name.as_str()),
            (FineToday, "secp256r1")
        );
    }

    #[test]
    fn tls13_resumption_without_key_share() {
        let mut sh = parse_server_hello(&server_hello_bytes(0x0303, 0x1301, &[0x001D])).unwrap();
        sh.key_share_group = None;
        sh.psk_accepted = true;
        let a = classify_tls(&Handshake {
            server_hello: Some(sh),
            ..Default::default()
        });
        assert_eq!(
            (a.verdict, a.key_exchange.kind),
            (Unknown, KexKind::PreSharedKey)
        );
        assert_eq!(a.reasons, vec![R_RESUMED.to_string()]);
    }

    #[test]
    fn tls12_suites() {
        let rsa = tls12(0x009C, None, Some(AuthKey::rsa(Some(2048))));
        assert_eq!(rsa.verdict, Exposed);
        assert_eq!(rsa.reasons[0], R_RSA_KEY_TRANSPORT);
        assert_eq!(rsa.key_exchange.kind, KexKind::RsaKeyTransport);
        assert!(rsa.reasons[1].contains("RSA-2048"));
        for s in [0x002F, 0x0035, 0x003C, 0x009D, 0xC09C, 0x0094] {
            assert_eq!(tls12(s, None, None).verdict, Exposed, "suite {s:04x}");
        }
        let ec = tls12(
            0xC02F,
            Some(ServerKeyExchange::NamedCurve(0x001D)),
            Some(AuthKey::rsa(Some(2048))),
        );
        assert_eq!(
            (ec.verdict, ec.key_exchange.name.as_str()),
            (FineToday, "x25519")
        );
        assert_eq!(ec.reasons[0], R_CLASSICAL);
        // ECDHE whose ServerKeyExchange was missed is still fine today.
        assert_eq!(tls12(0xCCA9, None, None).verdict, FineToday);
        assert_eq!(
            tls12(0xC02B, Some(ServerKeyExchange::NamedCurve(0x0013)), None).verdict,
            Exposed
        );
        assert_eq!(
            tls12(
                0x009E,
                Some(ServerKeyExchange::Dhe { prime_bits: 2048 }),
                None
            )
            .verdict,
            FineToday
        );
        let logjam = tls12(
            0x009E,
            Some(ServerKeyExchange::Dhe { prime_bits: 1024 }),
            None,
        );
        assert_eq!(logjam.verdict, Exposed);
        assert!(logjam.reasons[0].contains("1024 bits"));
        assert_eq!(tls12(0xC012, None, None).verdict, Exposed); // ECDHE + 3DES
        assert_eq!(tls12(0xC011, None, None).verdict, Exposed); // ECDHE + RC4
        assert_eq!(tls12(0xC010, None, None).verdict, Exposed); // ECDHE + NULL
        assert_eq!(tls12(0x0014, None, None).verdict, Exposed); // export
        assert_eq!(tls12(0xC02D, None, None).verdict, Exposed); // static ECDH
        assert_eq!(tls12(0x00A6, None, None).verdict, Exposed); // DH_anon
        assert_eq!(tls12(0x00A8, None, None).verdict, Unknown); // PSK
        assert_eq!(tls12(0xC0FF, None, None).verdict, Unknown); // unregistered here
        assert_eq!(
            tls12(0xD001, Some(ServerKeyExchange::NamedCurve(0x0017)), None).verdict,
            FineToday
        );
    }

    #[test]
    fn identity_keys() {
        let weak = tls12(
            0xC02F,
            Some(ServerKeyExchange::NamedCurve(0x001D)),
            Some(AuthKey::rsa(Some(1024))),
        );
        assert_eq!(weak.verdict, Exposed);
        assert!(weak.reasons[0].contains("short RSA key (1024 bits)"));
        let ecdsa = tls12(0xC02B, None, Some(AuthKey::ecdsa("P256", Some(256))));
        assert_eq!(ecdsa.verdict, FineToday);
        assert!(
            ecdsa
                .reasons
                .iter()
                .any(|r| r.contains("ECDSA-P256")
                    && r.contains("not expose traffic recorded earlier"))
        );
        let pq = tls12(0xC02B, None, Some(AuthKey::ml_dsa(65)));
        assert!(pq.reasons.contains(&R_PQ_SIGNATURE.to_string()));
    }

    #[test]
    fn old_versions() {
        let a = classify_tls(&handshake("tls10-rsa"));
        assert_eq!(a.verdict, Exposed);
        assert_eq!(a.version.as_deref(), Some("TLS 1.0"));
        assert!(a.reasons[0].contains("TLS 1.0, an outdated version"));
        let mut sh = parse_server_hello(&server_hello_bytes(0x0300, 0xC02F, &[])).unwrap();
        sh.legacy_version = 0x0300;
        let a = classify_tls(&Handshake {
            server_hello: Some(sh),
            ..Default::default()
        });
        assert_eq!(a.verdict, Exposed);
        assert!(a.reasons[0].contains("SSL 3.0"));
    }

    #[test]
    fn real_captures() {
        let cases = [
            ("tls12-rsa-kx", Exposed, KexKind::RsaKeyTransport),
            ("tls12-ecdhe-rsa", FineToday, KexKind::EllipticCurve),
            ("tls12-ecdhe-ecdsa", FineToday, KexKind::EllipticCurve),
            ("tls12-dhe-rsa", FineToday, KexKind::FiniteField),
            ("tls13-x25519", FineToday, KexKind::EllipticCurve),
            ("tls13-hrr-p256", FineToday, KexKind::EllipticCurve),
            ("tls10-rsa", Exposed, KexKind::RsaKeyTransport),
            ("tls12-rsa1024", Exposed, KexKind::EllipticCurve),
        ];
        for (name, verdict, kind) in cases {
            let a = classify_tls(&handshake(name));
            assert_eq!(
                (a.verdict, a.key_exchange.kind),
                (verdict, kind),
                "{name}: {:?}",
                a.reasons
            );
            assert_eq!(a.server_name.as_deref(), Some("fixture.test"));
        }
        assert_eq!(
            classify_tls(&handshake("tls12-ecdhe-ecdsa"))
                .auth
                .unwrap()
                .label,
            "ECDSA-P256"
        );
    }

    #[test]
    fn no_reply_and_refused() {
        let hs = Handshake {
            client_hello: parse_client_hello(&client_hello_bytes(None, &[0x1d], &[0x1d])),
            ..Default::default()
        };
        assert_eq!(classify_tls(&hs).reasons, vec![R_NO_REPLY.to_string()]);
        let mut hs = hs;
        hs.server_status = Some(tls::StreamStatus::Alert(tls::Alert {
            level: 2,
            description: 40,
        }));
        let a = classify_tls(&hs);
        assert_eq!((a.verdict, a.reasons[0].as_str()), (Unknown, R_REFUSED));
    }

    #[test]
    fn ssh_kex_table() {
        let cases = [
            ("mlkem768x25519-sha256", QuantumSafe),
            ("sntrup761x25519-sha512", QuantumSafe),
            ("sntrup761x25519-sha512@openssh.com", QuantumSafe),
            ("mlkem1024nistp384-sha384", QuantumSafe),
            ("curve25519-sha256", FineToday),
            ("curve25519-sha256@libssh.org", FineToday),
            ("curve448-sha512", FineToday),
            ("ecdh-sha2-nistp256", FineToday),
            ("diffie-hellman-group14-sha1", FineToday),
            ("diffie-hellman-group14-sha256", FineToday),
            ("diffie-hellman-group16-sha512", FineToday),
            ("diffie-hellman-group18-sha512", FineToday),
            ("diffie-hellman-group-exchange-sha256", FineToday),
            ("gss-group14-sha256-toWM5Slw5Ew8Mqkay+al2g==", FineToday),
            ("diffie-hellman-group1-sha1", Exposed),
            ("gss-group1-sha1-toWM5Slw5Ew8Mqkay+al2g==", Exposed),
            ("rsa1024-sha1", Exposed),
            ("rsa2048-sha256", Exposed),
            ("made-up-kex@example.com", Unknown),
        ];
        for (name, want) in cases {
            assert_eq!(ssh_kex(name, None).1, want, "{name}");
        }
        assert_eq!(
            ssh_kex("diffie-hellman-group-exchange-sha1", Some(1024)).1,
            Exposed
        );
        assert_eq!(
            ssh_kex("diffie-hellman-group1-sha1", None).0.bits,
            Some(1024)
        );
    }

    #[test]
    fn ssh_handshakes() {
        use crate::ssh::tests::*;
        use crate::ssh::{Handshake as SshHs, Side};
        let (c, s) = exchange(
            &["mlkem768x25519-sha256", "curve25519-sha256"],
            &["ssh-ed25519"],
            &ed25519_blob(),
        );
        let a = classify_ssh(&SshHs {
            client: Side::parse(&c),
            server: Side::parse(&s),
        });
        assert_eq!(a.verdict, QuantumSafe);
        assert_eq!(a.version.as_deref(), Some("SSH 2.0"));
        assert_eq!(a.auth, Some(AuthKey::ed25519()));
        assert_eq!(a.cipher.as_deref(), Some("chacha20-poly1305@openssh.com"));
        assert_eq!(a.reasons[0], R_POST_QUANTUM);

        let (c, s) = exchange(&["curve25519-sha256"], &["rsa-sha2-512"], &rsa_blob(1024));
        let a = classify_ssh(&SshHs {
            client: Side::parse(&c),
            server: Side::parse(&s),
        });
        assert_eq!(a.verdict, Exposed);
        assert!(a.reasons[0].contains("short RSA key (1024 bits)"));

        // Only one side seen.
        let a = classify_ssh(&SshHs {
            client: Side::parse(&c),
            server: Side::default(),
        });
        assert_eq!((a.verdict, a.reasons[0].as_str()), (Unknown, R_NO_REPLY));
    }

    #[test]
    fn apply_auth_replaces_note_and_escalates() {
        let a = tls13(0x11EC);
        let mut f = Finding {
            schema: crate::model::SCHEMA_VERSION,
            protocol: crate::model::Protocol::Tls,
            version: a.version,
            server_name: None,
            remote: "192.0.2.1:443".parse().unwrap(),
            local_port: 1,
            key_exchange: a.key_exchange,
            cipher: a.cipher,
            auth: None,
            verdict: a.verdict,
            reasons: a.reasons,
            first_seen: 0,
            last_seen: 0,
            blame: a.blame,
        };
        apply_auth(&mut f, AuthKey::ecdsa("P256", Some(256)));
        assert_eq!(f.verdict, QuantumSafe);
        assert_eq!(f.reasons.len(), 2);
        apply_auth(&mut f, AuthKey::rsa(Some(1024)));
        assert_eq!(f.verdict, Exposed);
        assert_eq!(f.reasons.len(), 2, "{:?}", f.reasons);
        assert!(f.reasons[0].contains("1024"));
    }

    #[test]
    fn blame_tls_client_or_server() {
        // Client offered only x25519: the app didn't ask.
        let hs = |offered: &[u16], shares: &[u16], chosen: u16| Handshake {
            client_hello: parse_client_hello(&client_hello_bytes(Some("a.example"), offered, shares)),
            server_hello: parse_server_hello(&server_hello_bytes(0x0303, 0x1301, &[chosen])),
            ..Default::default()
        };
        assert_eq!(classify_tls(&hs(&[0x001D, 0x0017], &[0x001D], 0x001D)).blame, Some(Blame::Client));
        // Client offered X25519MLKEM768 (share and group); server chose x25519.
        assert_eq!(classify_tls(&hs(&[0x11EC, 0x001D], &[0x11EC, 0x001D], 0x001D)).blame, Some(Blame::Server));
        // Offered in supported_groups only, no share: still the server's choice.
        assert_eq!(classify_tls(&hs(&[0x11EC, 0x001D], &[0x001D], 0x001D)).blame, Some(Blame::Server));
        // Post-quantum result: nobody to blame.
        assert_eq!(classify_tls(&hs(&[0x11EC], &[0x11EC], 0x11EC)).blame, None);
        // ClientHello not seen: unknown.
        assert_eq!(tls13(0x001D).blame, Some(Blame::Client), "the helper sends a ClientHello with only that group");
        let only_server = Handshake {
            server_hello: parse_server_hello(&server_hello_bytes(0x0303, 0x1301, &[0x001D])),
            ..Default::default()
        };
        assert_eq!(classify_tls(&only_server).blame, None);
        // TLS 1.2 chosen although the client offered a hybrid group: the server.
        let hs12 = Handshake {
            client_hello: parse_client_hello(&client_hello_bytes(None, &[0x11EC, 0x001D], &[0x11EC])),
            server_hello: parse_server_hello(&server_hello_bytes(0x0303, 0xC02F, &[])),
            server_key_exchange: Some(ServerKeyExchange::NamedCurve(0x001D)),
            ..Default::default()
        };
        let a = classify_tls(&hs12);
        assert_eq!((a.verdict, a.blame), (FineToday, Some(Blame::Server)));
        // Real captures carry a ClientHello.
        assert!(classify_tls(&handshake("tls13-x25519")).blame.is_some());
        assert_eq!(classify_tls(&handshake("tls13-x25519")).blame, Some(Blame::Client));
    }

    #[test]
    fn blame_ssh_follows_negotiation() {
        use crate::ssh::{Handshake as SshHs, KexInit, Side};
        let side = |kex: &[&str]| Side {
            kexinit: Some(KexInit { kex: kex.iter().map(|s| s.to_string()).collect(), ..Default::default() }),
            ..Default::default()
        };
        let classical = KeyExchange::new(KexKind::EllipticCurve, "curve25519-sha256");
        let hs = |c: &[&str], s: &[&str]| SshHs { client: side(c), server: side(s) };
        // Client lists no post-quantum method.
        assert_eq!(ssh_blame(&hs(&["curve25519-sha256"], &["mlkem768x25519-sha256", "curve25519-sha256"]), &classical), Some(Blame::Client));
        // Client lists one, the server has none.
        assert_eq!(ssh_blame(&hs(&["mlkem768x25519-sha256", "curve25519-sha256"], &["curve25519-sha256"]), &classical), Some(Blame::Server));
        // Both have one, but the client put a classical one first.
        assert_eq!(ssh_blame(&hs(&["curve25519-sha256", "mlkem768x25519-sha256"], &["mlkem768x25519-sha256", "curve25519-sha256"]), &classical), Some(Blame::Client));
        // Post-quantum chosen, or one side unseen: none.
        let pq = KeyExchange::new(KexKind::Hybrid, "mlkem768x25519-sha256");
        assert_eq!(ssh_blame(&hs(&["mlkem768x25519-sha256"], &["mlkem768x25519-sha256"]), &pq), None);
        let one_side = SshHs { client: side(&["curve25519-sha256"]), server: Side::default() };
        assert_eq!(ssh_blame(&one_side, &classical), None);
    }

    #[test]
    fn reasons_are_plain_sentences() {
        let mut all: Vec<String> = [
            R_POST_QUANTUM,
            R_CLASSICAL,
            R_RSA_KEY_TRANSPORT,
            R_STATIC_DH,
            R_ANONYMOUS,
            R_NO_REPLY,
            R_UNKNOWN_SUITE,
            R_UNKNOWN_KEX,
            R_RESUMED,
            R_PSK,
            R_ALREADY_OPEN,
            R_NOT_RECOGNISED,
            R_REFUSED,
            R_PQ_SIGNATURE,
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        for w in [
            BulkWeakness::Null,
            BulkWeakness::Export,
            BulkWeakness::Rc4,
            BulkWeakness::Des,
            BulkWeakness::TripleDes,
            BulkWeakness::Idea,
        ] {
            all.push(weakness_reason(w).into());
        }
        for r in all {
            assert!(r.ends_with('.'), "{r}");
            assert!(r.chars().next().unwrap().is_uppercase(), "{r}");
            assert!(!r.contains('!'), "{r}");
        }
    }
}
