//! SSH version banners and the cleartext start of the binary protocol
//! (RFC 4253): SSH_MSG_KEXINIT from both sides, the server's key exchange
//! reply (which carries the host key) and, for group exchange, the group
//! the server picked. Algorithms are negotiated the RFC 4253 way: the
//! first algorithm on the client's list that the server also lists.

use crate::model::AuthKey;
use crate::reader::{Reader, bit_length};

pub const MSG_KEXINIT: u8 = 20;
pub const MSG_NEWKEYS: u8 = 21;
/// KEXDH_REPLY, KEX_ECDH_REPLY, KEX_HYBRID_REPLY; also KEX_DH_GEX_GROUP.
pub const MSG_KEX_31: u8 = 31;
pub const MSG_KEX_DH_GEX_REPLY: u8 = 33;

/// Most bytes of lines we skip before the version banner (RFC 4253 4.2
/// lets a server send other lines first).
const MAX_PREAMBLE: usize = 4096;
/// Largest packet we accept before NEWKEYS (RFC 4253 asks for 35000).
const MAX_PACKET: usize = 35_000;

/// The name-lists from one side's SSH_MSG_KEXINIT.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KexInit {
    pub kex: Vec<String>,
    pub host_key: Vec<String>,
    pub cipher_c2s: Vec<String>,
    pub cipher_s2c: Vec<String>,
    pub mac_c2s: Vec<String>,
    pub mac_s2c: Vec<String>,
}

/// Everything learnt from one direction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Side {
    /// The version line without CR LF, e.g. "SSH-2.0-OpenSSH_9.6".
    pub banner: Option<String>,
    pub kexinit: Option<KexInit>,
    /// Cleartext packets after KEXINIT and before NEWKEYS: (message number, payload).
    pub kex_messages: Vec<(u8, Vec<u8>)>,
    pub newkeys: bool,
    /// The bytes are not SSH.
    pub invalid: bool,
}

impl Side {
    /// Re-parse one direction's contiguous bytes from the start.
    pub fn parse(buf: &[u8]) -> Side {
        let mut side = Side::default();
        let Some((banner, rest)) = split_banner(buf) else {
            side.invalid =
                buf.len() > MAX_PREAMBLE || (buf.len() >= 4 && !looks_like_preamble(buf));
            return side;
        };
        side.banner = Some(banner);
        let mut r = Reader::new(rest);
        while r.remaining() >= 5 {
            let mut p = r;
            let (Some(len), Some(pad)) = (p.u32(), p.u8()) else {
                break;
            };
            let len = len as usize;
            if !(5..=MAX_PACKET).contains(&len) || (pad as usize) + 1 > len {
                side.invalid = side.kexinit.is_none();
                break;
            }
            let Some(payload) = p.bytes(len - 1 - pad as usize) else {
                break;
            };
            if p.skip(pad as usize).is_none() {
                break;
            }
            r = p;
            let Some(&code) = payload.first() else {
                continue;
            };
            match code {
                MSG_KEXINIT if side.kexinit.is_none() => side.kexinit = parse_kexinit(payload),
                MSG_NEWKEYS => {
                    side.newkeys = true;
                    break;
                }
                30..=49 if side.kex_messages.len() < 4 => {
                    side.kex_messages
                        .push((code, payload.get(1..).unwrap_or(&[]).to_vec()));
                }
                _ => {}
            }
        }
        side
    }
}

fn looks_like_preamble(buf: &[u8]) -> bool {
    // Before the banner only printable lines may appear.
    buf.iter()
        .all(|&b| b == b'\r' || b == b'\n' || b == b'\t' || (0x20..0x7f).contains(&b))
}

/// Find the "SSH-" version line; returns it and the bytes after its LF.
fn split_banner(buf: &[u8]) -> Option<(String, &[u8])> {
    let mut start = 0;
    while start < buf.len().min(MAX_PREAMBLE) {
        let nl = buf.get(start..)?.iter().position(|&b| b == b'\n')? + start;
        let line = buf.get(start..nl)?;
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.starts_with(b"SSH-") {
            let text: String = line
                .iter()
                .take(255)
                .map(|&b| {
                    if (0x20..0x7f).contains(&b) {
                        b as char
                    } else {
                        '?'
                    }
                })
                .collect();
            return Some((text, buf.get(nl + 1..)?));
        }
        start = nl + 1;
    }
    None
}

/// First bytes check: `Some(true)` for an SSH banner, `Some(false)` when
/// it cannot be one, `None` when there are too few bytes.
pub fn detect(buf: &[u8]) -> Option<bool> {
    let n = buf.len().min(4);
    if buf[..n] != b"SSH-"[..n] {
        return Some(false);
    }
    (n == 4).then_some(true)
}

fn parse_kexinit(payload: &[u8]) -> Option<KexInit> {
    let mut r = Reader::new(payload);
    r.u8()?; // message number
    r.skip(16)?; // cookie
    let mut lists: Vec<Vec<String>> = Vec::with_capacity(10);
    for _ in 0..10 {
        let raw = r.vec32()?;
        lists.push(
            raw.split(|&b| b == b',')
                .filter(|n| !n.is_empty())
                .take(64)
                .map(|n| String::from_utf8_lossy(n).into_owned())
                .collect(),
        );
    }
    let mut it = lists.into_iter();
    Some(KexInit {
        kex: it.next()?,
        host_key: it.next()?,
        cipher_c2s: it.next()?,
        cipher_s2c: it.next()?,
        mac_c2s: it.next()?,
        mac_s2c: it.next()?,
    })
}

/// The outcome of negotiation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Negotiated {
    pub kex: Option<String>,
    pub host_key: Option<String>,
    pub cipher: Option<String>,
}

/// RFC 4253 7.1: the first client algorithm the server also supports.
pub fn negotiate(client: &KexInit, server: &KexInit) -> Negotiated {
    let pick = |c: &[String], s: &[String]| c.iter().find(|a| s.contains(a)).cloned();
    Negotiated {
        kex: pick(&client.kex, &server.kex),
        host_key: pick(&client.host_key, &server.host_key),
        cipher: pick(&client.cipher_c2s, &server.cipher_c2s),
    }
}

/// Both directions of one SSH connection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Handshake {
    pub client: Side,
    pub server: Side,
}

impl Handshake {
    pub fn negotiated(&self) -> Option<Negotiated> {
        Some(negotiate(
            self.client.kexinit.as_ref()?,
            self.server.kexinit.as_ref()?,
        ))
    }

    /// The server's host key, read from its key exchange reply.
    pub fn host_key(&self) -> Option<AuthKey> {
        let kex = self.negotiated()?.kex?;
        let gex = kex.starts_with("diffie-hellman-group-exchange");
        let want = if gex {
            MSG_KEX_DH_GEX_REPLY
        } else {
            MSG_KEX_31
        };
        let (_, body) = self.server.kex_messages.iter().find(|(c, _)| *c == want)?;
        parse_host_key_blob(Reader::new(body).vec32()?)
    }

    /// For group exchange: the bit length of the prime the server chose.
    pub fn gex_prime_bits(&self) -> Option<u32> {
        let kex = self.negotiated()?.kex?;
        if !kex.starts_with("diffie-hellman-group-exchange") {
            return None;
        }
        let (_, body) = self
            .server
            .kex_messages
            .iter()
            .find(|(c, _)| *c == MSG_KEX_31)?;
        Some(bit_length(Reader::new(body).vec32()?))
    }

    /// True once both KEXINITs and the server's host key are known, the
    /// server switched to encrypted packets after the client's KEXINIT was
    /// seen, or either side turned out not to be SSH.
    pub fn complete(&self) -> bool {
        if self.server.invalid || self.client.invalid {
            return true;
        }
        let server_done =
            self.server.newkeys || (self.server.kexinit.is_some() && self.host_key().is_some());
        server_done && self.client.kexinit.is_some()
    }
}

/// Parse an SSH public key blob (RFC 4253 6.6, RFC 5656, RFC 8709).
pub fn parse_host_key_blob(blob: &[u8]) -> Option<AuthKey> {
    let mut r = Reader::new(blob);
    let ty = r.vec32()?;
    Some(match ty {
        b"ssh-rsa" => {
            r.vec32()?; // e
            AuthKey::rsa(Some(bit_length(r.vec32()?)))
        }
        b"ssh-dss" => AuthKey::dsa(Some(bit_length(r.vec32()?))),
        b"ssh-ed25519" => AuthKey::ed25519(),
        b"ssh-ed448" => AuthKey::ed448(),
        b"ecdsa-sha2-nistp256" => AuthKey::ecdsa("P256", Some(256)),
        b"ecdsa-sha2-nistp384" => AuthKey::ecdsa("P384", Some(384)),
        b"ecdsa-sha2-nistp521" => AuthKey::ecdsa("P521", Some(521)),
        other => host_key_from_name(&String::from_utf8_lossy(other))?,
    })
}

/// Best guess at the host key from a negotiated host key algorithm name,
/// for when the key itself was not seen (no size for RSA then).
pub fn host_key_from_name(name: &str) -> Option<AuthKey> {
    let base = name.split("-cert-v01@openssh.com").next().unwrap_or(name);
    Some(match base {
        "ssh-rsa" | "rsa-sha2-256" | "rsa-sha2-512" => AuthKey::rsa(None),
        "ssh-dss" => AuthKey::dsa(None),
        "ssh-ed25519" | "sk-ssh-ed25519@openssh.com" => AuthKey::ed25519(),
        "ssh-ed448" => AuthKey::ed448(),
        "ecdsa-sha2-nistp256" | "sk-ecdsa-sha2-nistp256@openssh.com" => {
            AuthKey::ecdsa("P256", Some(256))
        }
        "ecdsa-sha2-nistp384" => AuthKey::ecdsa("P384", Some(384)),
        "ecdsa-sha2-nistp521" => AuthKey::ecdsa("P521", Some(521)),
        _ => return None,
    })
}

/// "SSH 2.0" from "SSH-2.0-OpenSSH_9.6" (1.99 means a 2.0-capable server).
pub fn protocol_version(banner: &str) -> Option<String> {
    let v = banner.strip_prefix("SSH-")?.split('-').next()?;
    Some(if v == "1.99" {
        "SSH 2.0".to_string()
    } else {
        format!("SSH {v}")
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn name_list(names: &[&str]) -> Vec<u8> {
        let joined = names.join(",");
        let mut out = (joined.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(joined.as_bytes());
        out
    }

    fn string(b: &[u8]) -> Vec<u8> {
        let mut out = (b.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(b);
        out
    }

    /// Wrap a payload in the unencrypted binary packet format.
    pub(crate) fn packet(payload: &[u8]) -> Vec<u8> {
        let mut pad = 8 - (payload.len() + 5) % 8;
        if pad < 4 {
            pad += 8;
        }
        let len = payload.len() + pad + 1;
        let mut out = (len as u32).to_be_bytes().to_vec();
        out.push(pad as u8);
        out.extend_from_slice(payload);
        out.extend(vec![0u8; pad]);
        out
    }

    pub(crate) fn kexinit(kex: &[&str], host: &[&str], ciphers: &[&str]) -> Vec<u8> {
        let mut p = vec![MSG_KEXINIT];
        p.extend([0x5a; 16]);
        let macs = [
            "umac-64-etm@openssh.com",
            "hmac-sha2-256-etm@openssh.com",
            "hmac-sha2-256",
        ];
        for l in [
            kex,
            host,
            ciphers,
            ciphers,
            &macs,
            &macs,
            &["none", "zlib@openssh.com"],
            &["none", "zlib@openssh.com"],
            &[],
            &[],
        ] {
            p.extend(name_list(l));
        }
        p.push(0);
        p.extend([0, 0, 0, 0]);
        packet(&p)
    }

    /// Modelled on the OpenSSH 10.0 client default KEX order (mlkem768x25519
    /// first); constructed from documentation, not captured from a real client.
    pub(crate) const OPENSSH_CLIENT_KEX: &[&str] = &[
        "mlkem768x25519-sha256",
        "sntrup761x25519-sha512",
        "sntrup761x25519-sha512@openssh.com",
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
        "ecdh-sha2-nistp256",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
        "diffie-hellman-group-exchange-sha256",
        "diffie-hellman-group16-sha512",
        "diffie-hellman-group18-sha512",
        "diffie-hellman-group14-sha256",
        "ext-info-c",
        "kex-strict-c-v00@openssh.com",
    ];
    pub(crate) const OPENSSH_HOSTKEYS: &[&str] = &[
        "ssh-ed25519-cert-v01@openssh.com",
        "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "rsa-sha2-512",
        "rsa-sha2-256",
    ];
    pub(crate) const OPENSSH_CIPHERS: &[&str] = &[
        "chacha20-poly1305@openssh.com",
        "aes128-ctr",
        "aes192-ctr",
        "aes256-ctr",
        "aes128-gcm@openssh.com",
        "aes256-gcm@openssh.com",
    ];

    /// Server reply carrying a host key blob (KEX_ECDH_REPLY layout).
    pub(crate) fn kex_reply(code: u8, host_key_blob: &[u8]) -> Vec<u8> {
        let mut p = vec![code];
        p.extend(string(host_key_blob));
        p.extend(string(&[0x42; 32]));
        p.extend(string(&[0x43; 83]));
        packet(&p)
    }

    pub(crate) fn rsa_blob(bits: usize) -> Vec<u8> {
        let mut n = vec![0u8, 0xc5];
        n.extend(vec![0x11; bits / 8 - 1]);
        let mut b = string(b"ssh-rsa");
        b.extend(string(&[1, 0, 1]));
        b.extend(string(&n));
        b
    }

    pub(crate) fn ed25519_blob() -> Vec<u8> {
        let mut b = string(b"ssh-ed25519");
        b.extend(string(&[7; 32]));
        b
    }

    /// A full client and server cleartext exchange.
    pub(crate) fn exchange(
        server_kex: &[&str],
        server_host: &[&str],
        blob: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        let mut c = b"SSH-2.0-OpenSSH_10.0\r\n".to_vec();
        c.extend(kexinit(
            OPENSSH_CLIENT_KEX,
            OPENSSH_HOSTKEYS,
            OPENSSH_CIPHERS,
        ));
        let mut init = vec![30u8];
        init.extend(string(&[9; 32]));
        c.extend(packet(&init));
        let mut s = b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n".to_vec();
        s.extend(kexinit(server_kex, server_host, OPENSSH_CIPHERS));
        s.extend(kex_reply(MSG_KEX_31, blob));
        s.extend(packet(&[MSG_NEWKEYS]));
        s.extend([0xde; 64]); // encrypted from here on
        (c, s)
    }

    #[test]
    fn negotiates_first_client_choice_server_supports() {
        // OpenSSH 8.2 server: no PQ hybrid in its list, sntrup only @openssh.com.
        let server_kex = [
            "sntrup4591761x25519-sha512@tinyssh.org",
            "curve25519-sha256",
            "curve25519-sha256@libssh.org",
            "ecdh-sha2-nistp256",
            "diffie-hellman-group14-sha256",
            "kex-strict-s-v00@openssh.com",
        ];
        let (c, s) = exchange(
            &server_kex,
            &["rsa-sha2-512", "ssh-ed25519"],
            &ed25519_blob(),
        );
        let hs = Handshake {
            client: Side::parse(&c),
            server: Side::parse(&s),
        };
        assert_eq!(hs.client.banner.as_deref(), Some("SSH-2.0-OpenSSH_10.0"));
        let n = hs.negotiated().unwrap();
        assert_eq!(n.kex.as_deref(), Some("curve25519-sha256"));
        assert_eq!(n.host_key.as_deref(), Some("ssh-ed25519"));
        assert_eq!(n.cipher.as_deref(), Some("chacha20-poly1305@openssh.com"));
        assert_eq!(hs.host_key(), Some(AuthKey::ed25519()));
        assert!(hs.server.newkeys && hs.complete());
    }

    #[test]
    fn rsa_host_key_size_from_reply() {
        let (c, s) = exchange(
            &["mlkem768x25519-sha256"],
            &["rsa-sha2-256"],
            &rsa_blob(3072),
        );
        let hs = Handshake {
            client: Side::parse(&c),
            server: Side::parse(&s),
        };
        assert_eq!(
            hs.negotiated().unwrap().kex.as_deref(),
            Some("mlkem768x25519-sha256")
        );
        assert_eq!(hs.host_key(), Some(AuthKey::rsa(Some(3072))));
    }

    #[test]
    fn group_exchange_prime_size() {
        let mut c = b"SSH-2.0-PuTTY_Release_0.70\r\n".to_vec();
        c.extend(kexinit(
            &["diffie-hellman-group-exchange-sha256"],
            &["ssh-rsa"],
            &["aes256-ctr"],
        ));
        let mut s = b"SSH-2.0-dropbear\r\n".to_vec();
        s.extend(kexinit(
            &["diffie-hellman-group-exchange-sha256"],
            &["ssh-rsa"],
            &["aes256-ctr"],
        ));
        let mut group = vec![MSG_KEX_31];
        let mut p = vec![0u8, 0xff];
        p.extend(vec![0xff; 127]);
        group.extend(string(&p));
        group.extend(string(&[2]));
        s.extend(packet(&group));
        s.extend(kex_reply(MSG_KEX_DH_GEX_REPLY, &rsa_blob(2048)));
        let hs = Handshake {
            client: Side::parse(&c),
            server: Side::parse(&s),
        };
        assert_eq!(hs.gex_prime_bits(), Some(1024));
        assert_eq!(hs.host_key(), Some(AuthKey::rsa(Some(2048))));
    }

    #[test]
    fn preamble_lines_and_partial_input() {
        let mut s = b"Welcome\r\nSSH-2.0-srv\r\n".to_vec();
        s.extend(kexinit(
            &["curve25519-sha256"],
            &["ssh-ed25519"],
            &["aes128-ctr"],
        ));
        let side = Side::parse(&s);
        assert_eq!(side.banner.as_deref(), Some("SSH-2.0-srv"));
        assert!(side.kexinit.is_some());
        for n in 0..s.len() {
            let p = Side::parse(&s[..n]);
            assert!(!p.invalid, "prefix {n}");
        }
        assert!(Side::parse(b"\x16\x03\x01\x00\x10").invalid);
        assert_eq!(protocol_version("SSH-1.99-old"), Some("SSH 2.0".into()));
        assert_eq!(protocol_version("SSH-1.5-ancient"), Some("SSH 1.5".into()));
        assert_eq!(detect(b"SS"), None);
        assert_eq!(detect(b"SSH-2.0"), Some(true));
        assert_eq!(detect(b"GET "), Some(false));
    }
}
