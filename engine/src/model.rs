//! The data the engine hands to the rest of the app, and over the wire as
//! JSON. Field names, enum spellings and units here are part of the stable
//! record format (see [`SCHEMA_VERSION`]); change them only together with a
//! schema version bump.

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

/// Version of the JSON form of [`Finding`] and of the persisted history.
/// Bump when a field is renamed, removed or changes meaning; adding an
/// optional field does not need a bump.
pub const SCHEMA_VERSION: u32 = 1;

/// How well a connection's encryption holds up if RSA and elliptic-curve
/// cryptography are broken. Serialised as `"quantum_safe"`, `"fine_today"`,
/// `"exposed"`, `"unknown"`.
///
/// `FineToday` is shown to users as "Harvestable" (since 0.1.3): safe from
/// today's computers, readable later by anyone who recorded it. The variant
/// and its wire spelling stay `fine_today` because saved history and the
/// Mac app's records use it.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Post-quantum or hybrid key exchange: recorded traffic stays private.
    QuantumSafe,
    /// Classical (EC)DHE key exchange: no practical attack today.
    FineToday,
    /// RSA key transport, outdated protocol versions, weak ciphers or keys.
    Exposed,
    /// Encrypted, but the handshake was not seen or not understood.
    Unknown,
}

impl Verdict {
    /// Severity for "worst wins" aggregation, higher is worse. `Unknown`
    /// sits between `QuantumSafe` and `FineToday`: it never hides a fine-today
    /// or exposed connection, but an app with one unknown connection is not
    /// claimed to be quantum safe either. (Same order as the Mac app.)
    pub fn severity(self) -> u8 {
        match self {
            Verdict::QuantumSafe => 0,
            Verdict::Unknown => 1,
            Verdict::FineToday => 2,
            Verdict::Exposed => 3,
        }
    }

    /// The worse of two verdicts, by [`Verdict::severity`].
    pub fn worst(self, other: Verdict) -> Verdict {
        if other.severity() > self.severity() {
            other
        } else {
            self
        }
    }

    /// Short consumer label for a pill, in sentence case.
    pub fn label(self) -> &'static str {
        match self {
            Verdict::QuantumSafe => "Quantum safe",
            Verdict::FineToday => "Harvestable",
            Verdict::Exposed => "Exposed",
            Verdict::Unknown => "Unknown",
        }
    }
}

/// Why a connection did not get a post-quantum key exchange: which end held
/// it back. Serialised as `"client"` or `"server"`. Only set when the key
/// exchange is classical and the client's offer was seen.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Blame {
    /// The client (the app, when the PC is the client) did not offer a
    /// post-quantum key exchange, or offered one but preferred a classical
    /// one the server also had (SSH).
    Client,
    /// The client offered a post-quantum key exchange; the server chose a
    /// classical one (or an older protocol version that cannot carry one).
    Server,
}

/// Which handshake the finding came from.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    /// TLS over TCP (HTTPS, IMAPS, ...).
    Tls,
    /// QUIC (HTTP/3); the handshake inside is TLS 1.3.
    Quic,
    /// SSH.
    Ssh,
}

/// Transport-layer protocol of a flow.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Tcp,
    Udp,
}

/// Family of the key exchange that protects the session keys.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum KexKind {
    /// Classical plus post-quantum (e.g. X25519MLKEM768).
    Hybrid,
    /// Post-quantum only (e.g. MLKEM768).
    PostQuantum,
    /// Ephemeral elliptic-curve Diffie-Hellman (x25519, P-256, ...).
    EllipticCurve,
    /// Ephemeral finite-field Diffie-Hellman.
    FiniteField,
    /// The client encrypts the session secret to the server's RSA key.
    RsaKeyTransport,
    /// Static (non-ephemeral) DH/ECDH: no forward secrecy.
    StaticDh,
    /// Unauthenticated DH/ECDH ("anon" suites).
    Anonymous,
    /// Pre-shared key only, or a resumed TLS 1.3 session without a fresh
    /// key share.
    PreSharedKey,
    /// Not seen or not recognised.
    Unknown,
}

/// The key exchange of a connection, as a kind plus the technical name
/// shown in muted text.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub struct KeyExchange {
    pub kind: KexKind,
    /// Technical name: TLS group name ("X25519MLKEM768", "x25519",
    /// "secp256r1"), SSH algorithm name, or a description such as
    /// "RSA key transport" / "ECDHE (curve not seen)".
    pub name: String,
    /// IANA TLS supported-group code point, when the group is known.
    pub group: Option<u16>,
    /// Key size in bits where it matters (finite-field DH prime size).
    pub bits: Option<u32>,
}

impl KeyExchange {
    pub fn new(kind: KexKind, name: impl Into<String>) -> Self {
        Self {
            kind,
            name: name.into(),
            group: None,
            bits: None,
        }
    }

    pub fn unknown() -> Self {
        Self::new(KexKind::Unknown, "unknown")
    }
}

/// Algorithm family of the server's identity (certificate or host) key.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum AuthAlgorithm {
    Rsa,
    Ecdsa,
    Ed25519,
    Ed448,
    Dsa,
    MlDsa,
    SlhDsa,
    Other,
}

/// The server's identity key: type and size.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub struct AuthKey {
    pub algorithm: AuthAlgorithm,
    /// Key size in bits (RSA modulus, DSA prime, curve size), when known.
    pub bits: Option<u32>,
    /// Display label: "RSA-2048", "ECDSA-P256", "Ed25519", "ML-DSA-65".
    pub label: String,
}

impl AuthKey {
    pub fn rsa(bits: Option<u32>) -> Self {
        let label = match bits {
            Some(b) => format!("RSA-{b}"),
            None => "RSA".to_string(),
        };
        Self {
            algorithm: AuthAlgorithm::Rsa,
            bits,
            label,
        }
    }

    pub fn dsa(bits: Option<u32>) -> Self {
        let label = match bits {
            Some(b) => format!("DSA-{b}"),
            None => "DSA".to_string(),
        };
        Self {
            algorithm: AuthAlgorithm::Dsa,
            bits,
            label,
        }
    }

    /// `curve` is a short name such as "P256", "P384", "secp256k1".
    pub fn ecdsa(curve: &str, bits: Option<u32>) -> Self {
        Self {
            algorithm: AuthAlgorithm::Ecdsa,
            bits,
            label: format!("ECDSA-{curve}"),
        }
    }

    pub fn ed25519() -> Self {
        Self {
            algorithm: AuthAlgorithm::Ed25519,
            bits: Some(256),
            label: "Ed25519".into(),
        }
    }

    pub fn ed448() -> Self {
        Self {
            algorithm: AuthAlgorithm::Ed448,
            bits: Some(456),
            label: "Ed448".into(),
        }
    }

    /// `level` is 44, 65 or 87.
    pub fn ml_dsa(level: u32) -> Self {
        Self {
            algorithm: AuthAlgorithm::MlDsa,
            bits: None,
            label: format!("ML-DSA-{level}"),
        }
    }

    pub fn slh_dsa() -> Self {
        Self {
            algorithm: AuthAlgorithm::SlhDsa,
            bits: None,
            label: "SLH-DSA".into(),
        }
    }

    pub fn other(label: impl Into<String>) -> Self {
        Self {
            algorithm: AuthAlgorithm::Other,
            bits: None,
            label: label.into(),
        }
    }

    /// True for identity keys a quantum computer could forge (RSA, DSA and
    /// elliptic-curve signatures).
    pub fn is_classical(&self) -> bool {
        matches!(
            self.algorithm,
            AuthAlgorithm::Rsa
                | AuthAlgorithm::Ecdsa
                | AuthAlgorithm::Ed25519
                | AuthAlgorithm::Ed448
                | AuthAlgorithm::Dsa
        )
    }
}

/// One rated connection (or several identical ones, when aggregated by the
/// store). This is the stable wire record: see [`SCHEMA_VERSION`].
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// [`SCHEMA_VERSION`] of the producer, so stored or forwarded records
    /// describe themselves. Defaults to 1 when absent.
    #[serde(default = "default_schema")]
    pub schema: u32,
    pub protocol: Protocol,
    /// "TLS 1.3", "TLS 1.2", "SSL 3.0", "SSH 2.0"; `None` if not seen.
    pub version: Option<String>,
    /// Host name the client asked for (TLS SNI), or the host name the flow
    /// source supplied. `None` for SSH and for TLS without SNI.
    pub server_name: Option<String>,
    /// The server's address, serialised as `"203.0.113.7:443"` or
    /// `"[2001:db8::1]:443"`.
    pub remote: SocketAddr,
    /// The client's port. When the PC is the client (the usual case) this is
    /// the local port that identifies the owning process.
    pub local_port: u16,
    pub key_exchange: KeyExchange,
    /// Negotiated cipher: IANA TLS suite name or SSH cipher name.
    pub cipher: Option<String>,
    /// The server's identity key, when seen (TLS 1.2 certificate, SSH host
    /// key, or a certificate probe for TLS 1.3).
    pub auth: Option<AuthKey>,
    pub verdict: Verdict,
    /// Plain-English sentences, most important first.
    pub reasons: Vec<String>,
    /// Unix time in milliseconds.
    pub first_seen: u64,
    /// Unix time in milliseconds.
    pub last_seen: u64,
    /// Which end held back a post-quantum key exchange; `None` when the key
    /// exchange is post-quantum, or the client's offer was not seen.
    /// Optional, added in 0.1.3; absent from older records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blame: Option<Blame>,
}

fn default_schema() -> u32 {
    1
}

/// Which end of a flow is the client, and how the tracker decided.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ClientEvidence {
    /// The client sent the TCP SYN.
    Syn,
    /// The client sent the TLS ClientHello / QUIC client Initial.
    Hello,
    /// Guessed from ports (the well-known or lower port is the server).
    Ports,
    /// Given by the flow source (`Tracker::on_flow_data`).
    Declared,
}

/// A new or changed finding for one tracked connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FindingUpdate {
    /// Identifies the connection for the tracker's lifetime; later updates
    /// for the same connection carry the same id and replace earlier ones.
    /// For flows fed with `on_flow_data` this is the caller's flow id.
    pub id: u64,
    pub transport: Transport,
    /// The client end. For packet input this is the real address; for flow
    /// input the IP is unspecified (`0.0.0.0` / `::`) and the port is the
    /// local port.
    pub client: SocketAddr,
    /// The server end.
    pub server: SocketAddr,
    pub client_evidence: ClientEvidence,
    pub finding: Finding,
    /// True when the server's certificate is encrypted on the wire (TLS 1.3,
    /// QUIC) so `probe::probe_cert` would be needed to learn the identity key.
    pub probe_suggested: bool,
}

/// Unix milliseconds for a `SystemTime` (0 before the epoch).
pub fn unix_ms(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Finding {
        Finding {
            schema: SCHEMA_VERSION,
            protocol: Protocol::Tls,
            version: Some("TLS 1.2".into()),
            server_name: Some("bank.example".into()),
            remote: "203.0.113.7:443".parse().unwrap(),
            local_port: 51234,
            key_exchange: KeyExchange::new(KexKind::RsaKeyTransport, "RSA key transport"),
            cipher: Some("TLS_RSA_WITH_AES_128_GCM_SHA256".into()),
            auth: Some(AuthKey::rsa(Some(2048))),
            verdict: Verdict::Exposed,
            reasons: vec![
                "The key exchange uses RSA, so recorded traffic could be read later if RSA is broken."
                    .into(),
            ],
            first_seen: 1_764_489_600_000,
            last_seen: 1_764_489_601_500,
            blame: None,
        }
    }

    /// The golden wire form. If this test fails, the JSON contract changed:
    /// bump SCHEMA_VERSION and tell every consumer.
    const GOLDEN: &str = r#"{"schema":1,"protocol":"tls","version":"TLS 1.2","server_name":"bank.example","remote":"203.0.113.7:443","local_port":51234,"key_exchange":{"kind":"rsa_key_transport","name":"RSA key transport","group":null,"bits":null},"cipher":"TLS_RSA_WITH_AES_128_GCM_SHA256","auth":{"algorithm":"rsa","bits":2048,"label":"RSA-2048"},"verdict":"exposed","reasons":["The key exchange uses RSA, so recorded traffic could be read later if RSA is broken."],"first_seen":1764489600000,"last_seen":1764489601500}"#;

    #[test]
    fn finding_json_matches_golden_and_round_trips() {
        assert_eq!(SCHEMA_VERSION, 1);
        let json = serde_json::to_string(&sample()).unwrap();
        assert_eq!(json, GOLDEN);
        let back: Finding = serde_json::from_str(GOLDEN).unwrap();
        assert_eq!(back, sample());
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let mut f = sample();
        f.remote = v6;
        let json = serde_json::to_string(&f).unwrap();
        assert!(json.contains(r#""remote":"[2001:db8::1]:443""#));
        assert_eq!(serde_json::from_str::<Finding>(&json).unwrap(), f);
        // Blame is optional: written only when known, read back as given.
        f.blame = Some(Blame::Server);
        let json = serde_json::to_string(&f).unwrap();
        assert!(json.ends_with(r#""blame":"server"}"#), "{json}");
        assert_eq!(serde_json::from_str::<Finding>(&json).unwrap(), f);
    }

    #[test]
    fn worst_wins_and_unknown_is_lowest() {
        use Verdict::*;
        assert_eq!(FineToday.worst(Exposed), Exposed);
        assert_eq!(QuantumSafe.worst(FineToday), FineToday);
        assert_eq!(Unknown.worst(QuantumSafe), Unknown);
        assert_eq!(Unknown.worst(FineToday), FineToday);
        assert_eq!(Unknown.worst(Unknown), Unknown);
        assert_eq!(Exposed.worst(Unknown), Exposed);
    }
}
