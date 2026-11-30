//! IANA TLS registries the classifier needs: cipher suites and supported
//! groups, with the properties that decide a verdict derived from the
//! registered names. Code points are checked against OpenSSL's own table in
//! the tests (`fixtures/openssl-ciphers.txt`).

/// How a TLS 1.0-1.2 cipher suite agrees the session secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuiteKx {
    /// TLS 1.3 suite: says nothing about key exchange (the key_share group decides).
    Tls13,
    /// RSA key transport (`TLS_RSA_*`, `TLS_RSA_PSK_*`).
    Rsa,
    /// Ephemeral finite-field DH (`TLS_DHE_*`, `TLS_DHE_PSK_*`).
    Dhe,
    /// Ephemeral elliptic-curve DH (`TLS_ECDHE_*`, `TLS_ECDHE_PSK_*`).
    Ecdhe,
    /// Static DH or ECDH (`TLS_DH_RSA_*`, `TLS_ECDH_ECDSA_*`, ...).
    StaticDh,
    /// Unauthenticated (`TLS_DH_anon_*`, `TLS_ECDH_anon_*`, `TLS_NULL_WITH_NULL_NULL`).
    Anonymous,
    /// Pre-shared key only (`TLS_PSK_*`).
    Psk,
    /// SRP, Kerberos, GOST and other families the classifier does not rate.
    Other,
}

/// A bulk-encryption property that is a problem on its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BulkWeakness {
    /// No encryption at all.
    Null,
    /// Deliberately weakened export-grade suite.
    Export,
    Rc4,
    /// Single DES (56-bit key).
    Des,
    /// 3DES and other 64-bit block ciphers (Sweet32).
    TripleDes,
    Rc2,
    Idea,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuiteInfo {
    pub code: u16,
    pub name: &'static str,
    pub kx: SuiteKx,
    pub weakness: Option<BulkWeakness>,
}

/// Look up a cipher suite by IANA code point.
pub fn suite_info(code: u16) -> Option<SuiteInfo> {
    let idx = SUITES.binary_search_by_key(&code, |&(c, _)| c).ok()?;
    let (code, name) = SUITES[idx];
    let (kx, weakness) = analyse_name(name);
    Some(SuiteInfo {
        code,
        name,
        kx,
        weakness,
    })
}

/// Derive the key exchange family and bulk weakness from a registered
/// suite name ("TLS_<kx>_WITH_<bulk>_<mac>").
fn analyse_name(name: &str) -> (SuiteKx, Option<BulkWeakness>) {
    let body = name.strip_prefix("TLS_").unwrap_or(name);
    let Some((kx, bulk)) = body.split_once("_WITH_") else {
        // TLS 1.3 suites: TLS_AES_128_GCM_SHA256, TLS_SHA256_SHA256 (RFC 9150, integrity only).
        let weak = matches!(body, "SHA256_SHA256" | "SHA384_SHA384").then_some(BulkWeakness::Null);
        return (SuiteKx::Tls13, weak);
    };
    let export = kx.contains("EXPORT");
    let kx_base = kx.split("_EXPORT").next().unwrap_or(kx);
    let family = match kx_base {
        "NULL" => SuiteKx::Anonymous,
        "RSA" | "RSA_PSK" => SuiteKx::Rsa,
        "DHE_RSA" | "DHE_DSS" | "DHE_PSK" | "PSK_DHE" => SuiteKx::Dhe,
        "ECDHE_RSA" | "ECDHE_ECDSA" | "ECDHE_PSK" => SuiteKx::Ecdhe,
        "DH_RSA" | "DH_DSS" | "ECDH_RSA" | "ECDH_ECDSA" => SuiteKx::StaticDh,
        "DH_anon" | "ECDH_anon" => SuiteKx::Anonymous,
        "PSK" => SuiteKx::Psk,
        _ => SuiteKx::Other,
    };
    let weakness = if bulk.starts_with("NULL") {
        Some(BulkWeakness::Null)
    } else if export || bulk.contains("_40_") || bulk.starts_with("DES40") {
        Some(BulkWeakness::Export)
    } else if bulk.starts_with("RC4") {
        Some(BulkWeakness::Rc4)
    } else if bulk.starts_with("3DES") {
        Some(BulkWeakness::TripleDes)
    } else if bulk.starts_with("DES_") {
        Some(BulkWeakness::Des)
    } else if bulk.starts_with("RC2") {
        Some(BulkWeakness::Rc2)
    } else if bulk.starts_with("IDEA") {
        Some(BulkWeakness::Idea)
    } else {
        None
    };
    (family, weakness)
}

/// IANA TLS cipher suite registry entries (sorted by code point). Covers
/// every RSA / DH / DHE / ECDH / ECDHE / anon / PSK suite with AES, AES-GCM,
/// AES-CCM, CHACHA20, CAMELLIA, SEED, 3DES, DES, RC4, RC2, IDEA and NULL
/// bulk ciphers, plus TLS 1.3. Missing families (ARIA, SRP, KRB5, GOST)
/// classify as `Unknown` rather than guess.
const SUITES: &[(u16, &str)] = &[
    (0x0000, "TLS_NULL_WITH_NULL_NULL"),
    (0x0001, "TLS_RSA_WITH_NULL_MD5"),
    (0x0002, "TLS_RSA_WITH_NULL_SHA"),
    (0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5"),
    (0x0004, "TLS_RSA_WITH_RC4_128_MD5"),
    (0x0005, "TLS_RSA_WITH_RC4_128_SHA"),
    (0x0006, "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5"),
    (0x0007, "TLS_RSA_WITH_IDEA_CBC_SHA"),
    (0x0008, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA"),
    (0x0009, "TLS_RSA_WITH_DES_CBC_SHA"),
    (0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x000B, "TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA"),
    (0x000C, "TLS_DH_DSS_WITH_DES_CBC_SHA"),
    (0x000D, "TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA"),
    (0x000E, "TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA"),
    (0x000F, "TLS_DH_RSA_WITH_DES_CBC_SHA"),
    (0x0010, "TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x0011, "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA"),
    (0x0012, "TLS_DHE_DSS_WITH_DES_CBC_SHA"),
    (0x0013, "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA"),
    (0x0014, "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA"),
    (0x0015, "TLS_DHE_RSA_WITH_DES_CBC_SHA"),
    (0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x0017, "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5"),
    (0x0018, "TLS_DH_anon_WITH_RC4_128_MD5"),
    (0x0019, "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA"),
    (0x001A, "TLS_DH_anon_WITH_DES_CBC_SHA"),
    (0x001B, "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA"),
    (0x002C, "TLS_PSK_WITH_NULL_SHA"),
    (0x002D, "TLS_DHE_PSK_WITH_NULL_SHA"),
    (0x002E, "TLS_RSA_PSK_WITH_NULL_SHA"),
    (0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA"),
    (0x0030, "TLS_DH_DSS_WITH_AES_128_CBC_SHA"),
    (0x0031, "TLS_DH_RSA_WITH_AES_128_CBC_SHA"),
    (0x0032, "TLS_DHE_DSS_WITH_AES_128_CBC_SHA"),
    (0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA"),
    (0x0034, "TLS_DH_anon_WITH_AES_128_CBC_SHA"),
    (0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA"),
    (0x0036, "TLS_DH_DSS_WITH_AES_256_CBC_SHA"),
    (0x0037, "TLS_DH_RSA_WITH_AES_256_CBC_SHA"),
    (0x0038, "TLS_DHE_DSS_WITH_AES_256_CBC_SHA"),
    (0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA"),
    (0x003A, "TLS_DH_anon_WITH_AES_256_CBC_SHA"),
    (0x003B, "TLS_RSA_WITH_NULL_SHA256"),
    (0x003C, "TLS_RSA_WITH_AES_128_CBC_SHA256"),
    (0x003D, "TLS_RSA_WITH_AES_256_CBC_SHA256"),
    (0x003E, "TLS_DH_DSS_WITH_AES_128_CBC_SHA256"),
    (0x003F, "TLS_DH_RSA_WITH_AES_128_CBC_SHA256"),
    (0x0040, "TLS_DHE_DSS_WITH_AES_128_CBC_SHA256"),
    (0x0041, "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA"),
    (0x0042, "TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA"),
    (0x0043, "TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA"),
    (0x0044, "TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA"),
    (0x0045, "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA"),
    (0x0046, "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA"),
    (0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256"),
    (0x0068, "TLS_DH_DSS_WITH_AES_256_CBC_SHA256"),
    (0x0069, "TLS_DH_RSA_WITH_AES_256_CBC_SHA256"),
    (0x006A, "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256"),
    (0x006B, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256"),
    (0x006C, "TLS_DH_anon_WITH_AES_128_CBC_SHA256"),
    (0x006D, "TLS_DH_anon_WITH_AES_256_CBC_SHA256"),
    (0x0084, "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA"),
    (0x0085, "TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA"),
    (0x0086, "TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA"),
    (0x0087, "TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA"),
    (0x0088, "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA"),
    (0x0089, "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA"),
    (0x008A, "TLS_PSK_WITH_RC4_128_SHA"),
    (0x008B, "TLS_PSK_WITH_3DES_EDE_CBC_SHA"),
    (0x008C, "TLS_PSK_WITH_AES_128_CBC_SHA"),
    (0x008D, "TLS_PSK_WITH_AES_256_CBC_SHA"),
    (0x008E, "TLS_DHE_PSK_WITH_RC4_128_SHA"),
    (0x008F, "TLS_DHE_PSK_WITH_3DES_EDE_CBC_SHA"),
    (0x0090, "TLS_DHE_PSK_WITH_AES_128_CBC_SHA"),
    (0x0091, "TLS_DHE_PSK_WITH_AES_256_CBC_SHA"),
    (0x0092, "TLS_RSA_PSK_WITH_RC4_128_SHA"),
    (0x0093, "TLS_RSA_PSK_WITH_3DES_EDE_CBC_SHA"),
    (0x0094, "TLS_RSA_PSK_WITH_AES_128_CBC_SHA"),
    (0x0095, "TLS_RSA_PSK_WITH_AES_256_CBC_SHA"),
    (0x0096, "TLS_RSA_WITH_SEED_CBC_SHA"),
    (0x0097, "TLS_DH_DSS_WITH_SEED_CBC_SHA"),
    (0x0098, "TLS_DH_RSA_WITH_SEED_CBC_SHA"),
    (0x0099, "TLS_DHE_DSS_WITH_SEED_CBC_SHA"),
    (0x009A, "TLS_DHE_RSA_WITH_SEED_CBC_SHA"),
    (0x009B, "TLS_DH_anon_WITH_SEED_CBC_SHA"),
    (0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256"),
    (0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384"),
    (0x009E, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"),
    (0x009F, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"),
    (0x00A0, "TLS_DH_RSA_WITH_AES_128_GCM_SHA256"),
    (0x00A1, "TLS_DH_RSA_WITH_AES_256_GCM_SHA384"),
    (0x00A2, "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256"),
    (0x00A3, "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384"),
    (0x00A4, "TLS_DH_DSS_WITH_AES_128_GCM_SHA256"),
    (0x00A5, "TLS_DH_DSS_WITH_AES_256_GCM_SHA384"),
    (0x00A6, "TLS_DH_anon_WITH_AES_128_GCM_SHA256"),
    (0x00A7, "TLS_DH_anon_WITH_AES_256_GCM_SHA384"),
    (0x00A8, "TLS_PSK_WITH_AES_128_GCM_SHA256"),
    (0x00A9, "TLS_PSK_WITH_AES_256_GCM_SHA384"),
    (0x00AA, "TLS_DHE_PSK_WITH_AES_128_GCM_SHA256"),
    (0x00AB, "TLS_DHE_PSK_WITH_AES_256_GCM_SHA384"),
    (0x00AC, "TLS_RSA_PSK_WITH_AES_128_GCM_SHA256"),
    (0x00AD, "TLS_RSA_PSK_WITH_AES_256_GCM_SHA384"),
    (0x00AE, "TLS_PSK_WITH_AES_128_CBC_SHA256"),
    (0x00AF, "TLS_PSK_WITH_AES_256_CBC_SHA384"),
    (0x00B0, "TLS_PSK_WITH_NULL_SHA256"),
    (0x00B1, "TLS_PSK_WITH_NULL_SHA384"),
    (0x00B2, "TLS_DHE_PSK_WITH_AES_128_CBC_SHA256"),
    (0x00B3, "TLS_DHE_PSK_WITH_AES_256_CBC_SHA384"),
    (0x00B4, "TLS_DHE_PSK_WITH_NULL_SHA256"),
    (0x00B5, "TLS_DHE_PSK_WITH_NULL_SHA384"),
    (0x00B6, "TLS_RSA_PSK_WITH_AES_128_CBC_SHA256"),
    (0x00B7, "TLS_RSA_PSK_WITH_AES_256_CBC_SHA384"),
    (0x00B8, "TLS_RSA_PSK_WITH_NULL_SHA256"),
    (0x00B9, "TLS_RSA_PSK_WITH_NULL_SHA384"),
    (0x00BA, "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256"),
    (0x00BB, "TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA256"),
    (0x00BC, "TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA256"),
    (0x00BD, "TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256"),
    (0x00BE, "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256"),
    (0x00BF, "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256"),
    (0x00C0, "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256"),
    (0x00C1, "TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA256"),
    (0x00C2, "TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA256"),
    (0x00C3, "TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256"),
    (0x00C4, "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256"),
    (0x00C5, "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256"),
    (0x1301, "TLS_AES_128_GCM_SHA256"),
    (0x1302, "TLS_AES_256_GCM_SHA384"),
    (0x1303, "TLS_CHACHA20_POLY1305_SHA256"),
    (0x1304, "TLS_AES_128_CCM_SHA256"),
    (0x1305, "TLS_AES_128_CCM_8_SHA256"),
    (0xC001, "TLS_ECDH_ECDSA_WITH_NULL_SHA"),
    (0xC002, "TLS_ECDH_ECDSA_WITH_RC4_128_SHA"),
    (0xC003, "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA"),
    (0xC004, "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA"),
    (0xC005, "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA"),
    (0xC006, "TLS_ECDHE_ECDSA_WITH_NULL_SHA"),
    (0xC007, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA"),
    (0xC008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA"),
    (0xC009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"),
    (0xC00A, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"),
    (0xC00B, "TLS_ECDH_RSA_WITH_NULL_SHA"),
    (0xC00C, "TLS_ECDH_RSA_WITH_RC4_128_SHA"),
    (0xC00D, "TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0xC00E, "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA"),
    (0xC00F, "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA"),
    (0xC010, "TLS_ECDHE_RSA_WITH_NULL_SHA"),
    (0xC011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA"),
    (0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
    (0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"),
    (0xC015, "TLS_ECDH_anon_WITH_NULL_SHA"),
    (0xC016, "TLS_ECDH_anon_WITH_RC4_128_SHA"),
    (0xC017, "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA"),
    (0xC018, "TLS_ECDH_anon_WITH_AES_128_CBC_SHA"),
    (0xC019, "TLS_ECDH_anon_WITH_AES_256_CBC_SHA"),
    (0xC023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"),
    (0xC024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384"),
    (0xC025, "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256"),
    (0xC026, "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384"),
    (0xC027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"),
    (0xC028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"),
    (0xC029, "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256"),
    (0xC02A, "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384"),
    (0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
    (0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"),
    (0xC02D, "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256"),
    (0xC02E, "TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384"),
    (0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
    (0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
    (0xC031, "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256"),
    (0xC032, "TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384"),
    (0xC033, "TLS_ECDHE_PSK_WITH_RC4_128_SHA"),
    (0xC034, "TLS_ECDHE_PSK_WITH_3DES_EDE_CBC_SHA"),
    (0xC035, "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA"),
    (0xC036, "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA"),
    (0xC037, "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256"),
    (0xC038, "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384"),
    (0xC039, "TLS_ECDHE_PSK_WITH_NULL_SHA"),
    (0xC03A, "TLS_ECDHE_PSK_WITH_NULL_SHA256"),
    (0xC03B, "TLS_ECDHE_PSK_WITH_NULL_SHA384"),
    (0xC072, "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256"),
    (0xC073, "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384"),
    (0xC074, "TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256"),
    (0xC075, "TLS_ECDH_ECDSA_WITH_CAMELLIA_256_CBC_SHA384"),
    (0xC076, "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256"),
    (0xC077, "TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384"),
    (0xC078, "TLS_ECDH_RSA_WITH_CAMELLIA_128_CBC_SHA256"),
    (0xC079, "TLS_ECDH_RSA_WITH_CAMELLIA_256_CBC_SHA384"),
    (0xC094, "TLS_PSK_WITH_CAMELLIA_128_CBC_SHA256"),
    (0xC095, "TLS_PSK_WITH_CAMELLIA_256_CBC_SHA384"),
    (0xC096, "TLS_DHE_PSK_WITH_CAMELLIA_128_CBC_SHA256"),
    (0xC097, "TLS_DHE_PSK_WITH_CAMELLIA_256_CBC_SHA384"),
    (0xC098, "TLS_RSA_PSK_WITH_CAMELLIA_128_CBC_SHA256"),
    (0xC099, "TLS_RSA_PSK_WITH_CAMELLIA_256_CBC_SHA384"),
    (0xC09A, "TLS_ECDHE_PSK_WITH_CAMELLIA_128_CBC_SHA256"),
    (0xC09B, "TLS_ECDHE_PSK_WITH_CAMELLIA_256_CBC_SHA384"),
    (0xC09C, "TLS_RSA_WITH_AES_128_CCM"),
    (0xC09D, "TLS_RSA_WITH_AES_256_CCM"),
    (0xC09E, "TLS_DHE_RSA_WITH_AES_128_CCM"),
    (0xC09F, "TLS_DHE_RSA_WITH_AES_256_CCM"),
    (0xC0A0, "TLS_RSA_WITH_AES_128_CCM_8"),
    (0xC0A1, "TLS_RSA_WITH_AES_256_CCM_8"),
    (0xC0A2, "TLS_DHE_RSA_WITH_AES_128_CCM_8"),
    (0xC0A3, "TLS_DHE_RSA_WITH_AES_256_CCM_8"),
    (0xC0A4, "TLS_PSK_WITH_AES_128_CCM"),
    (0xC0A5, "TLS_PSK_WITH_AES_256_CCM"),
    (0xC0A6, "TLS_DHE_PSK_WITH_AES_128_CCM"),
    (0xC0A7, "TLS_DHE_PSK_WITH_AES_256_CCM"),
    (0xC0A8, "TLS_PSK_WITH_AES_128_CCM_8"),
    (0xC0A9, "TLS_PSK_WITH_AES_256_CCM_8"),
    (0xC0AA, "TLS_PSK_DHE_WITH_AES_128_CCM_8"),
    (0xC0AB, "TLS_PSK_DHE_WITH_AES_256_CCM_8"),
    (0xC0AC, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM"),
    (0xC0AD, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM"),
    (0xC0AE, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8"),
    (0xC0AF, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8"),
    (0xC0B4, "TLS_SHA256_SHA256"),
    (0xC0B5, "TLS_SHA384_SHA384"),
    (0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0xCCAA, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0xCCAB, "TLS_PSK_WITH_CHACHA20_POLY1305_SHA256"),
    (0xCCAC, "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256"),
    (0xCCAD, "TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256"),
    (0xCCAE, "TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256"),
    (0xD001, "TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256"),
    (0xD002, "TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384"),
    (0xD003, "TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256"),
    (0xD005, "TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256"),
];

/// What kind of key exchange a TLS supported group is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupClass {
    /// Classical + ML-KEM / Kyber hybrid.
    Hybrid,
    /// ML-KEM on its own.
    PostQuantum,
    /// Elliptic curve. `weak` for curves under 224 bits.
    EllipticCurve { bits: u32, weak: bool },
    /// RFC 7919 finite-field group.
    FiniteField { bits: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupInfo {
    pub code: u16,
    pub name: &'static str,
    pub class: GroupClass,
}

/// Look up a TLS supported group (IANA "TLS Supported Groups" registry).
pub fn group_info(code: u16) -> Option<GroupInfo> {
    use GroupClass::*;
    let ec = |bits: u32| EllipticCurve {
        bits,
        weak: bits < 224,
    };
    let (name, class) = match code {
        0x0001 => ("sect163k1", ec(163)),
        0x0002 => ("sect163r1", ec(163)),
        0x0003 => ("sect163r2", ec(163)),
        0x0004 => ("sect193r1", ec(193)),
        0x0005 => ("sect193r2", ec(193)),
        0x0006 => ("sect233k1", ec(233)),
        0x0007 => ("sect233r1", ec(233)),
        0x0008 => ("sect239k1", ec(239)),
        0x0009 => ("sect283k1", ec(283)),
        0x000A => ("sect283r1", ec(283)),
        0x000B => ("sect409k1", ec(409)),
        0x000C => ("sect409r1", ec(409)),
        0x000D => ("sect571k1", ec(571)),
        0x000E => ("sect571r1", ec(571)),
        0x000F => ("secp160k1", ec(160)),
        0x0010 => ("secp160r1", ec(160)),
        0x0011 => ("secp160r2", ec(160)),
        0x0012 => ("secp192k1", ec(192)),
        0x0013 => ("secp192r1", ec(192)),
        0x0014 => ("secp224k1", ec(224)),
        0x0015 => ("secp224r1", ec(224)),
        0x0016 => ("secp256k1", ec(256)),
        0x0017 => ("secp256r1", ec(256)),
        0x0018 => ("secp384r1", ec(384)),
        0x0019 => ("secp521r1", ec(521)),
        0x001A => ("brainpoolP256r1", ec(256)),
        0x001B => ("brainpoolP384r1", ec(384)),
        0x001C => ("brainpoolP512r1", ec(512)),
        0x001D => ("x25519", ec(255)),
        0x001E => ("x448", ec(448)),
        0x001F => ("brainpoolP256r1tls13", ec(256)),
        0x0020 => ("brainpoolP384r1tls13", ec(384)),
        0x0021 => ("brainpoolP512r1tls13", ec(512)),
        0x0100 => ("ffdhe2048", FiniteField { bits: 2048 }),
        0x0101 => ("ffdhe3072", FiniteField { bits: 3072 }),
        0x0102 => ("ffdhe4096", FiniteField { bits: 4096 }),
        0x0103 => ("ffdhe6144", FiniteField { bits: 6144 }),
        0x0104 => ("ffdhe8192", FiniteField { bits: 8192 }),
        0x0200 => ("MLKEM512", PostQuantum),
        0x0201 => ("MLKEM768", PostQuantum),
        0x0202 => ("MLKEM1024", PostQuantum),
        0x11EB => ("SecP256r1MLKEM768", Hybrid),
        0x11EC => ("X25519MLKEM768", Hybrid),
        0x11ED => ("SecP384r1MLKEM1024", Hybrid),
        0x6399 => ("X25519Kyber768Draft00", Hybrid),
        0x639A => ("SecP256r1Kyber768Draft00", Hybrid),
        _ => return None,
    };
    Some(GroupInfo { code, name, class })
}

/// TLS protocol version label ("TLS 1.2", "SSL 3.0").
pub fn version_name(v: u16) -> String {
    match v {
        0x0002 => "SSL 2.0".into(),
        0x0300 => "SSL 3.0".into(),
        0x0301 => "TLS 1.0".into(),
        0x0302 => "TLS 1.1".into(),
        0x0303 => "TLS 1.2".into(),
        0x0304 => "TLS 1.3".into(),
        other => format!("TLS 0x{other:04x}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_sorted_and_unique() {
        assert!(SUITES.windows(2).all(|w| w[0].0 < w[1].0));
    }

    #[test]
    fn spec_code_points() {
        // From the SPEC verdict table and the IANA registries.
        assert_eq!(group_info(0x11EC).unwrap().name, "X25519MLKEM768");
        assert_eq!(group_info(0x11EB).unwrap().name, "SecP256r1MLKEM768");
        assert_eq!(group_info(0x11ED).unwrap().name, "SecP384r1MLKEM1024");
        assert_eq!(group_info(0x6399).unwrap().name, "X25519Kyber768Draft00");
        for g in [0x11EB, 0x11EC, 0x11ED, 0x6399] {
            assert_eq!(group_info(g).unwrap().class, GroupClass::Hybrid);
        }
        assert_eq!(group_info(0x001D).unwrap().name, "x25519");
        assert_eq!(group_info(0x0017).unwrap().name, "secp256r1");
        assert!(matches!(
            group_info(0x0013).unwrap().class,
            GroupClass::EllipticCurve { weak: true, .. }
        ));
        assert!(group_info(0x0a0a).is_none());
    }

    #[test]
    fn name_analysis() {
        let s = |c| suite_info(c).unwrap();
        assert_eq!((s(0x009C).kx, s(0x009C).weakness), (SuiteKx::Rsa, None));
        assert_eq!(s(0x002F).kx, SuiteKx::Rsa);
        assert_eq!(s(0xC02F).kx, SuiteKx::Ecdhe);
        assert_eq!(s(0xCCA9).kx, SuiteKx::Ecdhe);
        assert_eq!(s(0x009E).kx, SuiteKx::Dhe);
        assert_eq!(s(0xC0AA).kx, SuiteKx::Dhe); // TLS_PSK_DHE_WITH_* (RFC 6655 spelling)
        assert_eq!(s(0x1301).kx, SuiteKx::Tls13);
        assert_eq!(s(0xC0B4).weakness, Some(BulkWeakness::Null));
        assert_eq!(s(0x000A).weakness, Some(BulkWeakness::TripleDes));
        assert_eq!(s(0x0005).weakness, Some(BulkWeakness::Rc4));
        assert_eq!(s(0x0003).weakness, Some(BulkWeakness::Export));
        assert_eq!(s(0x0014).weakness, Some(BulkWeakness::Export));
        assert_eq!(s(0x0009).weakness, Some(BulkWeakness::Des));
        assert_eq!(s(0x0007).weakness, Some(BulkWeakness::Idea));
        assert_eq!(s(0xC010).weakness, Some(BulkWeakness::Null));
        assert_eq!(s(0x0034).kx, SuiteKx::Anonymous);
        assert_eq!(s(0xC004).kx, SuiteKx::StaticDh);
        assert_eq!(s(0x00A8).kx, SuiteKx::Psk);
        assert_eq!(s(0x0000).kx, SuiteKx::Anonymous);
        assert!(suite_info(0x00FF).is_none()); // renegotiation SCSV is not a suite
    }

    /// Cross-check against OpenSSL's table (`openssl ciphers -stdname -V
    /// 'ALL:COMPLEMENTOFALL:@SECLEVEL=0'`, saved by tools/fixtures-tls.sh):
    /// every suite OpenSSL knows must have the same IANA name here, and our
    /// key exchange family must agree with OpenSSL's Kx= column.
    #[test]
    fn agrees_with_openssl_table() {
        let text = include_str!("../fixtures/openssl-ciphers.txt");
        let mut checked = 0;
        for line in text.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 6 || !cols[0].starts_with("0x") {
                continue;
            }
            let hex = cols[0].replace("0x", "").replace(',', "");
            let code = u16::from_str_radix(&hex, 16).unwrap();
            let iana = cols[2];
            let kx = cols.iter().find_map(|c| c.strip_prefix("Kx=")).unwrap();
            let enc = cols.iter().find_map(|c| c.strip_prefix("Enc=")).unwrap();
            let Some(info) = suite_info(code) else {
                // OpenSSL also lists ARIA and GOST suites, which we leave unrated.
                assert!(
                    iana.contains("ARIA") || iana.contains("GOST") || iana.contains("SRP"),
                    "missing {iana}"
                );
                continue;
            };
            assert_eq!(info.name, iana, "name for 0x{code:04x}");
            let want = match kx {
                "RSA" | "RSAPSK" => SuiteKx::Rsa,
                "DH" | "DHEPSK" => SuiteKx::Dhe,
                "ECDH" | "ECDHEPSK" => {
                    if iana.contains("anon") {
                        SuiteKx::Anonymous
                    } else {
                        SuiteKx::Ecdhe
                    }
                }
                "PSK" => SuiteKx::Psk,
                "any" => SuiteKx::Tls13,
                other => panic!("unexpected Kx={other} for {iana}"),
            };
            let want = if kx == "DH" && iana.contains("anon") {
                SuiteKx::Anonymous
            } else {
                want
            };
            assert_eq!(info.kx, want, "kx for {iana}");
            assert_eq!(
                info.weakness == Some(BulkWeakness::Null),
                enc == "None",
                "enc for {iana}"
            );
            checked += 1;
        }
        assert!(checked > 100, "only {checked} suites checked");
    }
}
