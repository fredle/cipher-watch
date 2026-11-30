//! Minimal DER walk over an X.509 certificate: just enough to read the
//! SubjectPublicKeyInfo (key algorithm, RSA modulus size, EC curve) and the
//! certificate's signature algorithm. No validation of any kind - the
//! engine rates the key, it does not trust the certificate.

use crate::model::AuthKey;
use crate::reader::{Reader, bit_length};
use serde::{Deserialize, Serialize};

/// What the engine learns from a server certificate.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CertInfo {
    /// The subject's public key: the server's identity key.
    pub key: AuthKey,
    /// The issuer's signature algorithm, e.g. "sha256WithRSAEncryption",
    /// or the dotted OID when not recognised.
    pub signature_algorithm: String,
}

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OID: u8 = 0x06;

/// Read one DER TLV; returns (tag, contents). Only single-byte tags and
/// definite lengths of up to four bytes are accepted.
fn tlv<'a>(r: &mut Reader<'a>) -> Option<(u8, &'a [u8])> {
    let tag = r.u8()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let first = r.u8()?;
    let len = if first < 0x80 {
        first as usize
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for &b in r.bytes(n)? {
            len = (len << 8) | b as usize;
        }
        len
    };
    Some((tag, r.bytes(len)?))
}

fn expect<'a>(r: &mut Reader<'a>, tag: u8) -> Option<&'a [u8]> {
    let (t, v) = tlv(r)?;
    (t == tag).then_some(v)
}

/// Dotted-decimal form of an OID's contents.
pub(crate) fn oid_string(der: &[u8]) -> Option<String> {
    let mut parts: Vec<u64> = Vec::new();
    let mut acc: u64 = 0;
    for (i, &b) in der.iter().enumerate() {
        if acc > (u64::MAX >> 7) {
            return None;
        }
        acc = (acc << 7) | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            if parts.is_empty() {
                let (a, b) = match acc {
                    0..=39 => (0, acc),
                    40..=79 => (1, acc - 40),
                    _ => (2, acc - 80),
                };
                parts.push(a);
                parts.push(b);
            } else {
                parts.push(acc);
            }
            acc = 0;
        } else if i + 1 == der.len() {
            return None;
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(
        parts
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join("."),
    )
}

/// Parse a DER certificate. `None` if it is not a certificate we can walk.
pub fn parse_cert(der: &[u8]) -> Option<CertInfo> {
    let mut outer = Reader::new(der);
    let cert = expect(&mut outer, SEQUENCE)?;
    let mut c = Reader::new(cert);
    let tbs = expect(&mut c, SEQUENCE)?;
    let sig_alg = expect(&mut c, SEQUENCE)?;
    let sig_oid = oid_string(expect(&mut Reader::new(sig_alg), OID)?)?;
    let signature_algorithm = signature_name(&sig_oid)
        .map(str::to_string)
        .unwrap_or(sig_oid);

    let mut t = Reader::new(tbs);
    if t.peek_u8() == Some(0xa0) {
        tlv(&mut t)?; // [0] EXPLICIT version
    }
    expect(&mut t, INTEGER)?; // serialNumber
    expect(&mut t, SEQUENCE)?; // signature
    expect(&mut t, SEQUENCE)?; // issuer
    expect(&mut t, SEQUENCE)?; // validity
    expect(&mut t, SEQUENCE)?; // subject
    let spki = expect(&mut t, SEQUENCE)?;
    let key = parse_spki(spki)?;
    Some(CertInfo {
        key,
        signature_algorithm,
    })
}

/// Parse the contents of a SubjectPublicKeyInfo SEQUENCE.
pub(crate) fn parse_spki(spki: &[u8]) -> Option<AuthKey> {
    let mut r = Reader::new(spki);
    let alg = expect(&mut r, SEQUENCE)?;
    let key_bits = expect(&mut r, BIT_STRING)?;
    let mut a = Reader::new(alg);
    let oid = oid_string(expect(&mut a, OID)?)?;
    let key = key_bits.get(1..).unwrap_or(&[]); // skip unused-bits byte
    Some(match oid.as_str() {
        // rsaEncryption, RSASSA-PSS
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => {
            let mut k = Reader::new(key);
            let bits = expect(&mut k, SEQUENCE)
                .and_then(|seq| expect(&mut Reader::new(seq), INTEGER))
                .map(bit_length);
            AuthKey::rsa(bits)
        }
        // id-ecPublicKey with a named curve parameter
        "1.2.840.10045.2.1" => {
            let curve = expect(&mut a, OID).and_then(oid_string);
            let (name, bits) = match curve.as_deref() {
                Some("1.2.840.10045.3.1.7") => ("P256", Some(256)),
                Some("1.3.132.0.34") => ("P384", Some(384)),
                Some("1.3.132.0.35") => ("P521", Some(521)),
                Some("1.3.132.0.10") => ("secp256k1", Some(256)),
                Some("1.3.36.3.3.2.8.1.1.7") => ("brainpoolP256r1", Some(256)),
                Some("1.3.36.3.3.2.8.1.1.11") => ("brainpoolP384r1", Some(384)),
                Some("1.3.36.3.3.2.8.1.1.13") => ("brainpoolP512r1", Some(512)),
                _ => ("unknown curve", None),
            };
            AuthKey::ecdsa(name, bits)
        }
        "1.3.101.112" => AuthKey::ed25519(),
        "1.3.101.113" => AuthKey::ed448(),
        // id-dsa: parameters are SEQUENCE { p, q, g }
        "1.2.840.10040.4.1" => {
            let bits = expect(&mut a, SEQUENCE)
                .and_then(|seq| expect(&mut Reader::new(seq), INTEGER))
                .map(bit_length);
            AuthKey::dsa(bits)
        }
        // id-ml-dsa-44/65/87 (FIPS 204, NIST CSOR)
        "2.16.840.1.101.3.4.3.17" => AuthKey::ml_dsa(44),
        "2.16.840.1.101.3.4.3.18" => AuthKey::ml_dsa(65),
        "2.16.840.1.101.3.4.3.19" => AuthKey::ml_dsa(87),
        o if slh_dsa_oid(o) => AuthKey::slh_dsa(),
        other => AuthKey::other(other),
    })
}

/// id-slh-dsa-* (FIPS 205): 2.16.840.1.101.3.4.3.20 to .31.
fn slh_dsa_oid(o: &str) -> bool {
    o.strip_prefix("2.16.840.1.101.3.4.3.")
        .and_then(|n| n.parse::<u32>().ok())
        .is_some_and(|n| (20..=31).contains(&n))
}

fn signature_name(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "1.2.840.113549.1.1.4" => "md5WithRSAEncryption",
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.10" => "RSASSA-PSS",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.10045.4.1" => "ecdsa-with-SHA1",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::AuthAlgorithm;

    #[test]
    fn oid_strings() {
        assert_eq!(
            oid_string(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]).as_deref(),
            Some("1.2.840.113549.1.1.1")
        );
        assert_eq!(
            oid_string(&[0x2b, 0x65, 0x70]).as_deref(),
            Some("1.3.101.112")
        );
        assert_eq!(
            oid_string(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]).as_deref(),
            Some("2.16.840.1.101.3.4.3.18")
        );
        assert_eq!(oid_string(&[0x86]), None);
        assert_eq!(oid_string(&[]), None);
    }

    /// Build a SubjectPublicKeyInfo around an algorithm OID (and optional
    /// curve OID) for keys we have no certificate fixture for.
    fn spki(alg_oid: &[u8], param_oid: Option<&[u8]>, key: &[u8]) -> Vec<u8> {
        fn wrap(tag: u8, v: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if v.len() < 0x80 {
                out.push(v.len() as u8);
            } else {
                out.extend_from_slice(&[0x82, (v.len() >> 8) as u8, v.len() as u8]);
            }
            out.extend_from_slice(v);
            out
        }
        let mut alg = wrap(OID, alg_oid);
        if let Some(p) = param_oid {
            alg.extend(wrap(OID, p));
        }
        let mut bits = vec![0u8];
        bits.extend_from_slice(key);
        let mut body = wrap(SEQUENCE, &alg);
        body.extend(wrap(BIT_STRING, &bits));
        body
    }

    #[test]
    fn spki_variants() {
        let ed = spki(&[0x2b, 0x65, 0x70], None, &[0u8; 32]);
        assert_eq!(parse_spki(&ed).unwrap(), AuthKey::ed25519());
        let mldsa = spki(
            &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12],
            None,
            &[0; 8],
        );
        assert_eq!(parse_spki(&mldsa).unwrap().label, "ML-DSA-65");
        let p384 = spki(
            &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01],
            Some(&[0x2b, 0x81, 0x04, 0x00, 0x22]),
            &[4; 97],
        );
        let k = parse_spki(&p384).unwrap();
        assert_eq!(
            (k.algorithm, k.label.as_str(), k.bits),
            (AuthAlgorithm::Ecdsa, "ECDSA-P384", Some(384))
        );
        // RSA with a 1024-bit modulus (leading 0x00 sign byte, top bit set).
        let mut n = vec![0x00, 0x80];
        n.extend_from_slice(&[0x11; 127]);
        let mut rsakey = vec![0x30, 0x81, 0x00];
        let mut inner = vec![INTEGER, 0x81, n.len() as u8];
        inner.extend_from_slice(&n);
        inner.extend_from_slice(&[INTEGER, 0x03, 0x01, 0x00, 0x01]);
        rsakey[2] = inner.len() as u8;
        rsakey.extend(inner);
        let rsa = spki(
            &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
            None,
            &rsakey,
        );
        assert_eq!(parse_spki(&rsa).unwrap(), AuthKey::rsa(Some(1024)));
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_cert(&[]).is_none());
        assert!(parse_cert(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]).is_none());
        assert!(parse_cert(&[0x30, 0x03, 0x30, 0x01, 0x00]).is_none());
        assert!(parse_cert(&[0x1f, 0x00]).is_none());
    }
}
