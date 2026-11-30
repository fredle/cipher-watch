//! Offline-verified licence keys (SPEC.md, "Licence / paywall").
//!
//! A key looks like `CW1-ABCDE-FGHIJ-...`: the prefix `CW1-` followed by
//! unpadded RFC 4648 base32 of `payload || signature`, shown in groups of
//! five. Base32 has no case, so the parser ignores case, whitespace, line
//! breaks and `-` after the prefix.
//!
//! Payload (big endian, 12 to 36 bytes):
//!   version u8 (=1) | tier u8 (1 = Pro) | key id u32 | issued u32 (days since
//!   1970-01-01) | expires u32 (days, 0 = never) | label length u8 | label (utf-8)
//! Signature: Ed25519 over the payload bytes, 64 bytes.
//!
//! This file is also compiled by `tools/licence-keygen` (via `#[path]`), which
//! provides a stub `settings` module. Keep it free of other crate-internal
//! dependencies.

#![allow(dead_code)]

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

/// Release key. The matching private key is kept outside every repository
/// (on the owner's PC and in the licence server's secrets) and signs every
/// Pro key sold. Rotating it invalidates all keys issued so far.
pub const PUBLIC_KEY: [u8; 32] = [0x41, 0x6e, 0xb4, 0xd7, 0x10, 0x13, 0x59, 0xfb, 0xfa, 0xea, 0x87, 0x63, 0xbf, 0x7d, 0x3a, 0x8b, 0xf2, 0xe4, 0x6c, 0x14, 0x86, 0x80, 0xad, 0x5a, 0x1c, 0x59, 0x73, 0x72, 0xdb, 0x69, 0x84, 0xca];

/// The development key used while building the prototype. Its private half
/// was never protected, so a build that still trusts it would accept keys
/// anyone could make. `release_key_is_not_the_dev_key` fails if it returns.
#[cfg(test)]
const DEV_PUBLIC_KEY: [u8; 32] = [0x1d, 0xd9, 0xa3, 0x11, 0x92, 0x37, 0xd1, 0x36, 0x3d, 0xbf, 0x2d, 0xc6, 0xd1, 0x99, 0x37, 0xbb, 0x3d, 0xbd, 0x7b, 0xbc, 0xb4, 0xef, 0x43, 0xe5, 0x09, 0xda, 0x2b, 0x35, 0x85, 0x50, 0xda, 0xdb];

const PREFIX: &str = "CW1-";
const VERSION: u8 = 1;
const MAX_LABEL: usize = 24;
const KEY_FILE: &str = "licence.key";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier {
    Free,
    Pro,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Feature {
    History,
    Alerts,
    Export,
    ProbeDetails,
    BackgroundTray,
}

pub fn allows(tier: Tier, feature: Feature) -> bool {
    match tier {
        Tier::Pro => true,
        Tier::Free => match feature {
            Feature::History
            | Feature::Alerts
            | Feature::Export
            | Feature::ProbeDetails
            | Feature::BackgroundTray => false,
        },
    }
}

/// A calendar day as days since 1970-01-01.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Date(pub u32);

impl Date {
    pub fn from_unix(secs: u64) -> Date {
        Date((secs / 86_400) as u32)
    }

    pub fn from_ymd(y: i64, m: i64, d: i64) -> Option<Date> {
        if !(1..=12).contains(&m) || d < 1 || d > days_in_month(y, m) {
            return None;
        }
        // Howard Hinnant's days_from_civil.
        let y = if m <= 2 { y - 1 } else { y };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let mp = (m + 9) % 12;
        let doy = (153 * mp + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + doe - 719_468;
        u32::try_from(days).ok().map(Date)
    }

    pub fn ymd(self) -> (i64, i64, i64) {
        let z = self.0 as i64 + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = yoe + era * 400 + i64::from(m <= 2);
        (y, m, d)
    }

    /// Parses `YYYY-MM-DD`.
    pub fn parse(s: &str) -> Option<Date> {
        let mut it = s.trim().split('-');
        let (y, m, d) = (it.next()?, it.next()?, it.next()?);
        if it.next().is_some() || y.len() != 4 || m.len() != 2 || d.len() != 2 {
            return None;
        }
        Date::from_ymd(y.parse().ok()?, m.parse().ok()?, d.parse().ok()?)
    }
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

impl std::fmt::Display for Date {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (y, m, d) = self.ymd();
        write!(f, "{y:04}-{m:02}-{d:02}")
    }
}

/// What a signed key says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Licence {
    pub tier: Tier,
    pub key_id: u32,
    pub issued: Date,
    pub expires: Option<Date>,
    pub label: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LicenceError {
    Empty,
    /// Not a Cipher Watch key at all (wrong prefix).
    NotAKey,
    /// Right prefix but damaged or incomplete (typo, cut off).
    Damaged,
    /// Well formed but the signature does not match.
    BadSignature,
    /// Made by a newer version of the app.
    Unsupported,
    Expired(Date),
}

impl std::fmt::Display for LicenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LicenceError::Empty => write!(f, "Paste your licence key first."),
            LicenceError::NotAKey => {
                write!(f, "That does not look like a Cipher Watch key. Keys start with CW1-.")
            }
            LicenceError::Damaged => write!(
                f,
                "This key looks incomplete or has a typo. Copy the whole key from your email and paste it again."
            ),
            LicenceError::BadSignature => write!(
                f,
                "This key is not valid. Check it was copied exactly, or contact support with your receipt."
            ),
            LicenceError::Unsupported => {
                write!(f, "This key needs a newer version of Cipher Watch. Update the app and try again.")
            }
            LicenceError::Expired(d) => write!(f, "This key expired on {d}."),
        }
    }
}

impl std::error::Error for LicenceError {}

/// What the UI shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    Free,
    Pro { expires: Option<Date> },
    Expired { on: Date },
    Invalid,
}

impl State {
    pub fn tier(&self) -> Tier {
        match self {
            State::Pro { .. } => Tier::Pro,
            _ => Tier::Free,
        }
    }

    pub fn label(&self) -> String {
        match self {
            State::Free => "Free".into(),
            State::Pro { expires: None } => "Pro".into(),
            State::Pro { expires: Some(d) } => format!("Pro - expires {d}"),
            State::Expired { on } => format!("Key expired on {on}"),
            State::Invalid => "Key not valid".into(),
        }
    }
}

// ---------------------------------------------------------------- encoding

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn b32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((acc >> bits) & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(B32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Decodes base32, ignoring case. Rejects any other character and non-zero
/// trailing bits.
fn b32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c.to_ascii_uppercase() {
            c @ b'A'..=b'Z' => c - b'A',
            c @ b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        acc = (acc << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (acc == 0).then_some(out)
}

fn payload_bytes(l: &Licence) -> Vec<u8> {
    let label = truncate_label(&l.label);
    let mut p = vec![VERSION, 1];
    p.extend_from_slice(&l.key_id.to_be_bytes());
    p.extend_from_slice(&l.issued.0.to_be_bytes());
    p.extend_from_slice(&l.expires.map_or(0, |d| d.0).to_be_bytes());
    p.push(label.len() as u8);
    p.extend_from_slice(label.as_bytes());
    p
}

fn truncate_label(s: &str) -> &str {
    let mut n = s.len().min(MAX_LABEL);
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    &s[..n]
}

fn parse_payload(p: &[u8]) -> Result<Licence, LicenceError> {
    if p.len() < 15 {
        return Err(LicenceError::Damaged);
    }
    if p[0] != VERSION || p[1] != 1 {
        return Err(LicenceError::Unsupported);
    }
    let u32_at = |i: usize| u32::from_be_bytes([p[i], p[i + 1], p[i + 2], p[i + 3]]);
    let n = p[14] as usize;
    if p.len() != 15 + n || n > MAX_LABEL {
        return Err(LicenceError::Damaged);
    }
    let label = std::str::from_utf8(&p[15..]).map_err(|_| LicenceError::Damaged)?;
    Ok(Licence {
        tier: Tier::Pro,
        key_id: u32_at(2),
        issued: Date(u32_at(6)),
        expires: match u32_at(10) {
            0 => None,
            d => Some(Date(d)),
        },
        label: label.to_string(),
    })
}

/// Builds the text of a key. Used by the keygen tool and tests.
pub fn sign(key: &SigningKey, licence: &Licence) -> String {
    let payload = payload_bytes(licence);
    let sig = key.sign(&payload);
    let mut raw = payload;
    raw.extend_from_slice(&sig.to_bytes());
    let text = b32_encode(&raw);
    let mut out = String::from("CW1");
    for chunk in text.as_bytes().chunks(5) {
        out.push('-');
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
    }
    out
}

/// Checks format and signature only, not the dates.
pub fn verify_signature(text: &str, public_key: &[u8; 32]) -> Result<Licence, LicenceError> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return Err(LicenceError::Empty);
    }
    // The dash after CW1 is optional so mail clients that eat hyphens are fine.
    let word = &PREFIX[..3];
    if !compact.get(..3).is_some_and(|p| p.eq_ignore_ascii_case(word)) {
        return Err(LicenceError::NotAKey);
    }
    let body: String = compact[3..].chars().filter(|&c| c != '-').collect();
    let raw = b32_decode(&body).ok_or(LicenceError::Damaged)?;
    if raw.len() < 15 + 64 {
        return Err(LicenceError::Damaged);
    }
    let (payload, sig) = raw.split_at(raw.len() - 64);
    let sig = Signature::from_slice(sig).map_err(|_| LicenceError::Damaged)?;
    let vk = VerifyingKey::from_bytes(public_key).map_err(|_| LicenceError::BadSignature)?;
    vk.verify_strict(payload, &sig).map_err(|_| LicenceError::BadSignature)?;
    parse_payload(payload)
}

/// Full check against an explicit public key. A key is valid through its
/// expiry date inclusive.
pub fn parse_and_verify_with(
    text: &str,
    now_unix: u64,
    public_key: &[u8; 32],
) -> Result<Licence, LicenceError> {
    let l = verify_signature(text, public_key)?;
    if let Some(exp) = l.expires {
        if Date::from_unix(now_unix) > exp {
            return Err(LicenceError::Expired(exp));
        }
    }
    Ok(l)
}

impl Licence {
    /// Verifies against the compiled-in public key. `now_unix` is seconds
    /// since the Unix epoch (UTC).
    pub fn parse_and_verify(text: &str, now_unix: u64) -> Result<Licence, LicenceError> {
        parse_and_verify_with(text, now_unix, &PUBLIC_KEY)
    }
}

/// State for stored key text (None = nothing stored), against an explicit key.
pub fn state_with(stored: Option<&str>, now_unix: u64, public_key: &[u8; 32]) -> State {
    let Some(text) = stored.filter(|t| !t.trim().is_empty()) else {
        return State::Free;
    };
    match parse_and_verify_with(text, now_unix, public_key) {
        Ok(l) => State::Pro { expires: l.expires },
        Err(LicenceError::Expired(on)) => State::Expired { on },
        Err(_) => State::Invalid,
    }
}

pub fn state(stored: Option<&str>, now_unix: u64) -> State {
    state_with(stored, now_unix, &PUBLIC_KEY)
}

// ------------------------------------------------------------------ storage

fn key_path() -> std::path::PathBuf {
    crate::settings::data_dir().join(KEY_FILE)
}

/// The stored key text, if any. Never deleted when invalid or expired.
pub fn load() -> Option<String> {
    std::fs::read_to_string(key_path()).ok().filter(|t| !t.trim().is_empty())
}

pub fn save(text: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(crate::settings::data_dir())?;
    std::fs::write(key_path(), text.trim())
}

pub fn clear() {
    let _ = std::fs::remove_file(key_path());
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Throwaway test keys; not related to PUBLIC_KEY.
    fn test_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }
    fn pubkey(k: &SigningKey) -> [u8; 32] {
        k.verifying_key().to_bytes()
    }
    fn day(s: &str) -> Date {
        Date::parse(s).unwrap()
    }

    #[test]
    fn release_key_is_not_the_dev_key() {
        assert_ne!(PUBLIC_KEY, DEV_PUBLIC_KEY, "the shipped build must not trust the development licence key");
    }
    fn at(s: &str) -> u64 {
        day(s).0 as u64 * 86_400 + 12 * 3600
    }
    fn sample(expires: Option<&str>) -> Licence {
        Licence {
            tier: Tier::Pro,
            key_id: 0xDEAD_BEEF,
            issued: day("2026-03-01"),
            expires: expires.map(day),
            label: "Ada L.".into(),
        }
    }

    #[test]
    fn valid_key_round_trips() {
        let k = test_key(1);
        let text = sign(&k, &sample(Some("2027-01-01")));
        assert!(text.starts_with("CW1-"));
        let l = parse_and_verify_with(&text, at("2026-11-30"), &pubkey(&k)).unwrap();
        assert_eq!(l, sample(Some("2027-01-01")));
        let perpetual = sign(&k, &sample(None));
        let l = parse_and_verify_with(&perpetual, at("2090-01-01"), &pubkey(&k)).unwrap();
        assert_eq!(l.expires, None);
    }

    #[test]
    fn tampered_payload_fails() {
        let k = test_key(1);
        let text = sign(&k, &sample(None));
        let mut raw = b32_decode(&text[4..].replace('-', "")).unwrap();
        raw[7] ^= 1; // issued date
        let bad = format!("CW1-{}", b32_encode(&raw));
        assert_eq!(
            parse_and_verify_with(&bad, at("2026-11-30"), &pubkey(&k)),
            Err(LicenceError::BadSignature)
        );
    }

    #[test]
    fn tampered_signature_fails() {
        let k = test_key(1);
        let text = sign(&k, &sample(None));
        let mut raw = b32_decode(&text[4..].replace('-', "")).unwrap();
        let n = raw.len();
        raw[n - 3] ^= 0x10;
        let bad = format!("CW1-{}", b32_encode(&raw));
        assert!(matches!(
            parse_and_verify_with(&bad, at("2026-11-30"), &pubkey(&k)),
            Err(LicenceError::BadSignature | LicenceError::Damaged)
        ));
    }

    #[test]
    fn wrong_public_key_fails() {
        let text = sign(&test_key(1), &sample(None));
        assert_eq!(
            parse_and_verify_with(&text, at("2026-11-30"), &pubkey(&test_key(2))),
            Err(LicenceError::BadSignature)
        );
    }

    #[test]
    fn expiry_boundary() {
        let k = test_key(1);
        let text = sign(&k, &sample(Some("2027-01-01")));
        let p = pubkey(&k);
        // Whole of the expiry day is still valid, even the last second.
        assert!(parse_and_verify_with(&text, at("2027-01-01"), &p).is_ok());
        assert!(parse_and_verify_with(&text, at("2027-01-01") + 12 * 3600 - 1, &p).is_ok());
        assert_eq!(
            parse_and_verify_with(&text, at("2027-01-02") - 12 * 3600, &p),
            Err(LicenceError::Expired(day("2027-01-01")))
        );
        assert_eq!(
            parse_and_verify_with(&text, at("2027-01-02"), &p),
            Err(LicenceError::Expired(day("2027-01-01")))
        );
    }

    #[test]
    fn garbage_input() {
        let p = pubkey(&test_key(1));
        let now = at("2026-11-30");
        assert_eq!(parse_and_verify_with("", now, &p), Err(LicenceError::Empty));
        assert_eq!(parse_and_verify_with(" \n\t", now, &p), Err(LicenceError::Empty));
        assert_eq!(parse_and_verify_with("hello world", now, &p), Err(LicenceError::NotAKey));
        assert_eq!(parse_and_verify_with("CW1-", now, &p), Err(LicenceError::Damaged));
        assert_eq!(parse_and_verify_with("CW1-!!!!-????", now, &p), Err(LicenceError::Damaged));
        assert_eq!(parse_and_verify_with("CW1-AAAA", now, &p), Err(LicenceError::Damaged));
        assert_eq!(parse_and_verify_with("\u{1F600}\u{1F600}", now, &p), Err(LicenceError::NotAKey));
        for e in [LicenceError::Empty, LicenceError::NotAKey, LicenceError::Damaged] {
            assert!(e.to_string().ends_with('.'));
        }
    }

    #[test]
    fn truncated_key_is_damaged_or_bad() {
        let k = test_key(1);
        let text = sign(&k, &sample(None));
        let cut = &text[..text.len() - 12];
        assert!(parse_and_verify_with(cut, at("2026-11-30"), &pubkey(&k)).is_err());
    }

    #[test]
    fn whitespace_wrapping_and_case_are_tolerated() {
        let k = test_key(1);
        let text = sign(&k, &sample(Some("2027-01-01")));
        let p = pubkey(&k);
        let now = at("2026-11-30");
        let wrapped: String = text
            .chars()
            .enumerate()
            .flat_map(|(i, c)| if i % 23 == 22 { vec![c, '\r', '\n', ' '] } else { vec![c] })
            .collect();
        assert!(parse_and_verify_with(&format!("  {wrapped}\n\n"), now, &p).is_ok());
        assert!(parse_and_verify_with(&text.to_lowercase(), now, &p).is_ok());
        assert!(parse_and_verify_with(&text.replace('-', ""), now, &p).is_ok());
        assert!(parse_and_verify_with(&text.replace('-', " "), now, &p).is_ok());
    }

    #[test]
    fn label_is_capped_and_utf8_safe() {
        let k = test_key(1);
        let mut l = sample(None);
        l.label = "é".repeat(30);
        let text = sign(&k, &l);
        let got = parse_and_verify_with(&text, at("2026-11-30"), &pubkey(&k)).unwrap();
        assert_eq!(got.label, "é".repeat(12));
    }

    #[test]
    fn feature_table() {
        use Feature::*;
        for f in [History, Alerts, Export, ProbeDetails, BackgroundTray] {
            assert!(!allows(Tier::Free, f), "{f:?} must be Pro only");
            assert!(allows(Tier::Pro, f), "{f:?} must be in Pro");
        }
    }

    #[test]
    fn state_labels_and_fallback() {
        let k = test_key(1);
        let p = pubkey(&k);
        let now = at("2026-11-30");
        let text = sign(&k, &sample(Some("2027-01-01")));
        assert_eq!(state_with(None, now, &p), State::Free);
        assert_eq!(state_with(Some("  "), now, &p), State::Free);
        let s = state_with(Some(&text), now, &p);
        assert_eq!(s.label(), "Pro - expires 2027-01-01");
        assert_eq!(s.tier(), Tier::Pro);
        let perpetual = sign(&k, &sample(None));
        assert_eq!(state_with(Some(&perpetual), now, &p).label(), "Pro");
        let s = state_with(Some(&text), at("2027-06-01"), &p);
        assert_eq!(s.label(), "Key expired on 2027-01-01");
        assert_eq!(s.tier(), Tier::Free);
        let s = state_with(Some("CW1-AAAA"), now, &p);
        assert_eq!(s.label(), "Key not valid");
        assert_eq!(s.tier(), Tier::Free);
        assert_eq!(State::Free.label(), "Free");
    }

    #[test]
    fn dates() {
        assert_eq!(Date::parse("1970-01-01"), Some(Date(0)));
        assert_eq!(day("2000-02-29").to_string(), "2000-02-29");
        assert_eq!(day("2026-11-30").to_string(), "2026-11-30");
        assert_eq!(Date::from_unix(86_399), Date(0));
        assert_eq!(Date::from_unix(86_400), Date(1));
        for bad in ["2026-02-29", "2026-13-01", "2026-1-1", "x", "2026-01-01-01", "1969-12-31"] {
            assert_eq!(Date::parse(bad), None, "{bad}");
        }
        for n in (0..60_000).step_by(37) {
            assert_eq!(Date::parse(&Date(n).to_string()), Some(Date(n)));
        }
    }

    #[test]
    fn b32_round_trip() {
        for n in 0..40 {
            let data: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(b32_decode(&b32_encode(&data)).unwrap(), data);
        }
        assert_eq!(b32_encode(b"foobar"), "MZXW6YTBOI");
    }
}
