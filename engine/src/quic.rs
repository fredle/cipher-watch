//! QUIC v1 (RFC 9000/9001) and v2 (RFC 9369) Initial packets: derive the
//! Initial keys from the client's Destination Connection ID, remove header
//! protection, decrypt, and collect CRYPTO frames into per-direction
//! handshake streams for [`crate::tls`].
//!
//! Initial keys are public by design (anyone on the path can derive them),
//! so this reads only the ClientHello and ServerHello - no secrets are
//! involved and nothing after the Initial packets can be decrypted.

use crate::reader::Reader;
use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{Aead, Payload};
use hkdf::Hkdf;
use sha2::Sha256;
use std::collections::BTreeMap;

pub const VERSION_1: u32 = 0x0000_0001;
pub const VERSION_2: u32 = 0x6b33_43cf;

const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// Most bytes of CRYPTO data kept per direction. A post-quantum
/// ClientHello is about 1.8 KB; this leaves room for large extensions.
pub const MAX_CRYPTO_BYTES: usize = 16 * 1024;

/// Packet protection keys for one direction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitialKeys {
    pub key: [u8; 16],
    pub iv: [u8; 12],
    pub hp: [u8; 16],
}

fn expand_label(prk: &Hkdf<Sha256>, label: &str, out: &mut [u8]) {
    let full = format!("tls13 {label}");
    let mut info = Vec::with_capacity(4 + full.len());
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend_from_slice(full.as_bytes());
    info.push(0);
    // Output lengths here (12..32 bytes) are always within HKDF's limit.
    let _ = prk.expand(&info, out);
}

/// Derive the Initial keys of `version` for the client (`server == false`)
/// or server direction from the client's first Destination Connection ID.
/// `None` for versions other than v1 and v2.
pub fn initial_keys(version: u32, dcid: &[u8], server: bool) -> Option<InitialKeys> {
    let (salt, prefix) = match version {
        VERSION_1 => (&SALT_V1, "quic"),
        VERSION_2 => (&SALT_V2, "quicv2"),
        _ => return None,
    };
    let (_, initial) = Hkdf::<Sha256>::extract(Some(salt), dcid);
    let mut secret = [0u8; 32];
    expand_label(
        &initial,
        if server { "server in" } else { "client in" },
        &mut secret,
    );
    let dir = Hkdf::<Sha256>::from_prk(&secret).ok()?;
    let mut keys = InitialKeys {
        key: [0; 16],
        iv: [0; 12],
        hp: [0; 16],
    };
    expand_label(&dir, &format!("{prefix} key"), &mut keys.key);
    expand_label(&dir, &format!("{prefix} iv"), &mut keys.iv);
    expand_label(&dir, &format!("{prefix} hp"), &mut keys.hp);
    Some(keys)
}

/// The cleartext parts of one long-header packet inside a datagram.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LongHeader<'a> {
    pub version: u32,
    pub is_initial: bool,
    pub dcid: &'a [u8],
    pub scid: &'a [u8],
    /// Offset of the (protected) packet number within the packet.
    pub pn_offset: usize,
    /// Total length of this packet within the datagram.
    pub packet_len: usize,
}

/// Parse the long header at the start of `pkt`. `None` for short headers,
/// unknown versions, Version Negotiation and malformed packets.
pub fn parse_long_header(pkt: &[u8]) -> Option<LongHeader<'_>> {
    let mut r = Reader::new(pkt);
    let first = r.u8()?;
    if first & 0xc0 != 0xc0 {
        return None;
    }
    let version = r.u32()?;
    let ty = (first >> 4) & 0x03;
    let (is_initial, is_retry) = match version {
        VERSION_1 => (ty == 0, ty == 3),
        VERSION_2 => (ty == 1, ty == 0),
        _ => return None,
    };
    let dcid = r.vec8()?;
    let scid = r.vec8()?;
    if dcid.len() > 20 || scid.len() > 20 {
        return None;
    }
    if is_retry {
        // Retry has no Length field and runs to the end of the datagram.
        return Some(LongHeader {
            version,
            is_initial,
            dcid,
            scid,
            pn_offset: pkt.len(),
            packet_len: pkt.len(),
        });
    }
    if is_initial {
        let token_len = usize::try_from(r.varint()?).ok()?;
        r.skip(token_len)?;
    }
    let len = usize::try_from(r.varint()?).ok()?;
    let pn_offset = r.position();
    let packet_len = pn_offset.checked_add(len)?;
    if packet_len > pkt.len() {
        return None;
    }
    Some(LongHeader {
        version,
        is_initial,
        dcid,
        scid,
        pn_offset,
        packet_len,
    })
}

/// Remove header protection and decrypt one Initial packet (`pkt` holds
/// exactly the packet, see [`LongHeader::packet_len`]). Returns the frame
/// payload, or `None` when the keys do not authenticate it.
pub fn decrypt_initial(pkt: &[u8], hdr: &LongHeader<'_>, keys: &InitialKeys) -> Option<Vec<u8>> {
    let sample_at = hdr.pn_offset.checked_add(4)?;
    let sample = pkt.get(sample_at..sample_at + 16)?;
    let hp = Aes128::new_from_slice(&keys.hp).ok()?;
    let mut mask = aes::Block::default();
    mask.copy_from_slice(sample);
    hp.encrypt_block(&mut mask);

    let mut header = pkt.get(..hdr.pn_offset)?.to_vec();
    let first = header.first_mut()?;
    *first ^= mask[0] & 0x0f;
    let pn_len = (*first & 0x03) as usize + 1;
    let pn_end = hdr.pn_offset + pn_len;
    let mut pn: u64 = 0;
    for (i, &b) in pkt.get(hdr.pn_offset..pn_end)?.iter().enumerate() {
        let clear = b ^ mask[1 + i];
        header.push(clear);
        pn = (pn << 8) | u64::from(clear);
    }
    let mut nonce = keys.iv;
    for (n, p) in nonce.iter_mut().rev().zip(pn.to_be_bytes().iter().rev()) {
        *n ^= p;
    }
    let ciphertext = pkt.get(pn_end..hdr.packet_len)?;
    let aead = Aes128Gcm::new_from_slice(&keys.key).ok()?;
    aead.decrypt(
        &nonce.into(),
        Payload {
            msg: ciphertext,
            aad: &header,
        },
    )
    .ok()
}

/// CRYPTO frames (offset, data) in an Initial packet's decrypted payload.
/// Stops at the first frame type that may not appear in Initial packets.
pub fn crypto_frames(payload: &[u8]) -> Vec<(u64, &[u8])> {
    let mut out = Vec::new();
    let mut r = Reader::new(payload);
    while let Some(ty) = r.varint() {
        match ty {
            0x00 | 0x01 => {} // PADDING, PING
            0x02 | 0x03 => {
                // ACK: largest, delay, range count, first range, ranges, [ECN]
                let (Some(_), Some(_), Some(count), Some(_)) =
                    (r.varint(), r.varint(), r.varint(), r.varint())
                else {
                    break;
                };
                for _ in 0..count.min(1024) {
                    if r.varint().is_none() || r.varint().is_none() {
                        return out;
                    }
                }
                if ty == 0x03
                    && (r.varint().is_none() || r.varint().is_none() || r.varint().is_none())
                {
                    break;
                }
            }
            0x06 => {
                let (Some(off), Some(len)) = (r.varint(), r.varint()) else {
                    break;
                };
                let Some(data) = usize::try_from(len).ok().and_then(|l| r.bytes(l)) else {
                    break;
                };
                out.push((off, data));
            }
            0x1c => break, // CONNECTION_CLOSE
            _ => break,
        }
    }
    out
}

/// Reassembles one direction's CRYPTO stream from out-of-order frames.
#[derive(Clone, Debug, Default)]
pub struct CryptoStream {
    data: Vec<u8>,
    pending: BTreeMap<u64, Vec<u8>>,
    pending_bytes: usize,
}

impl CryptoStream {
    /// Add one frame; returns true when the contiguous prefix grew.
    pub fn insert(&mut self, offset: u64, bytes: &[u8]) -> bool {
        let before = self.data.len();
        let end = offset.saturating_add(bytes.len() as u64);
        if end <= self.data.len() as u64 || offset >= MAX_CRYPTO_BYTES as u64 {
            return false;
        }
        if offset > self.data.len() as u64 {
            if self.pending_bytes + bytes.len() <= MAX_CRYPTO_BYTES
                && !self.pending.contains_key(&offset)
            {
                self.pending_bytes += bytes.len();
                self.pending.insert(offset, bytes.to_vec());
            }
            return false;
        }
        self.append_from(offset, bytes);
        while let Some((&off, _)) = self.pending.iter().next() {
            if off > self.data.len() as u64 {
                break;
            }
            if let Some(chunk) = self.pending.remove(&off) {
                self.pending_bytes -= chunk.len();
                self.append_from(off, &chunk);
            }
        }
        self.data.len() > before
    }

    fn append_from(&mut self, offset: u64, bytes: &[u8]) {
        let skip = (self.data.len() as u64).saturating_sub(offset) as usize;
        let room = MAX_CRYPTO_BYTES.saturating_sub(self.data.len());
        if let Some(new) = bytes.get(skip..) {
            self.data.extend_from_slice(&new[..new.len().min(room)]);
        }
    }

    /// The contiguous bytes from offset 0.
    pub fn contiguous(&self) -> &[u8] {
        &self.data
    }

    pub fn memory(&self) -> usize {
        self.data.capacity() + self.pending_bytes
    }
}

/// Iterate the long-header packets coalesced in one UDP datagram.
pub fn long_packets(datagram: &[u8]) -> Vec<(LongHeader<'_>, &[u8])> {
    let mut out = Vec::new();
    let mut rest = datagram;
    while let Some(hdr) = parse_long_header(rest) {
        let len = hdr.packet_len;
        let Some(pkt) = rest.get(..len) else { break };
        let next = rest.get(len..).unwrap_or(&[]);
        out.push((hdr, pkt));
        if len == 0 || out.len() >= 8 {
            break;
        }
        rest = next;
    }
    out
}

/// True when `datagram` starts with something shaped like a QUIC packet
/// (long header of a known version, or a short header with the fixed bit).
pub fn looks_like_quic(datagram: &[u8]) -> bool {
    match datagram.first() {
        Some(b) if b & 0x80 != 0 => parse_long_header(datagram).is_some(),
        Some(b) => b & 0x40 != 0 && datagram.len() >= 20,
        None => false,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::tls::Handshake;

    pub(crate) fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/fixtures/quic/{name}.bin",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    pub(crate) const RFC_DCID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc9001_a1_keys() {
        let c = initial_keys(VERSION_1, &RFC_DCID, false).unwrap();
        assert_eq!(c.key.to_vec(), hex("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(c.iv.to_vec(), hex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(c.hp.to_vec(), hex("9f50449e04a0e810283a1e9933adedd2"));
        let s = initial_keys(VERSION_1, &RFC_DCID, true).unwrap();
        assert_eq!(s.key.to_vec(), hex("cf3a5331653c364c88f0f379b6067e37"));
        assert_eq!(s.iv.to_vec(), hex("0ac1493ca1905853b0bba03e"));
        assert_eq!(s.hp.to_vec(), hex("c206b8d9b9f0f37644430b490eeaa314"));
    }

    #[test]
    fn rfc9369_a1_keys() {
        let c = initial_keys(VERSION_2, &RFC_DCID, false).unwrap();
        assert_eq!(c.key.to_vec(), hex("8b1a0bc121284290a29e0971b5cd045d"));
        assert_eq!(c.iv.to_vec(), hex("91f73e2351d8fa91660e909f"));
        assert_eq!(c.hp.to_vec(), hex("45b95e15235d6f45a6b19cbcb0294ba9"));
        let s = initial_keys(VERSION_2, &RFC_DCID, true).unwrap();
        assert_eq!(s.key.to_vec(), hex("82db637861d55e1d011f19ea71d5d2a7"));
        assert_eq!(s.iv.to_vec(), hex("dd13c276499c0249d3310652"));
        assert_eq!(s.hp.to_vec(), hex("edf6d05c83121201b436e16877593c3a"));
    }

    fn decrypt_fixture(name: &str, version: u32, server: bool) -> Vec<u8> {
        let pkt = fixture(name);
        let packets = long_packets(&pkt);
        assert_eq!(packets.len(), 1);
        let (hdr, p) = &packets[0];
        assert_eq!(hdr.version, version);
        assert!(hdr.is_initial);
        let keys = initial_keys(version, &RFC_DCID, server).unwrap();
        decrypt_initial(p, hdr, &keys).expect("decrypts")
    }

    #[test]
    fn rfc_vectors_decrypt_to_client_and_server_hello() {
        for (v, ver) in [("v1", VERSION_1), ("v2", VERSION_2)] {
            let client = decrypt_fixture(&format!("{v}-client-initial"), ver, false);
            assert_eq!(client.len(), 1162);
            let frames = crypto_frames(&client);
            assert_eq!(frames.len(), 1);
            assert_eq!(frames[0].0, 0);
            let mut hs = Handshake::default();
            hs.feed_client_messages(frames[0].1);
            let ch = hs.client_hello.clone().unwrap();
            assert_eq!(ch.server_name.as_deref(), Some("example.com"));
            assert_eq!(ch.key_share_groups, vec![0x001d]);
            assert_eq!(ch.supported_groups, vec![0x001d, 0x0017, 0x0018]);
            assert_eq!(ch.alpn, vec!["alpn".to_string()]);

            let server = decrypt_fixture(&format!("{v}-server-initial"), ver, true);
            let frames = crypto_frames(&server);
            assert_eq!(frames.len(), 1, "ACK skipped, one CRYPTO frame");
            hs.feed_server_messages(frames[0].1);
            let sh = hs.server_hello.unwrap();
            assert_eq!(
                (sh.version(), sh.cipher_suite, sh.key_share_group),
                (0x0304, 0x1301, Some(0x001d))
            );
        }
    }

    #[test]
    fn wrong_keys_and_tampering_fail_cleanly() {
        let pkt = fixture("v1-client-initial");
        let (hdr, p) = long_packets(&pkt).remove(0);
        let wrong = initial_keys(VERSION_1, &[1, 2, 3, 4], false).unwrap();
        assert!(decrypt_initial(p, &hdr, &wrong).is_none());
        let server_keys = initial_keys(VERSION_1, &RFC_DCID, true).unwrap();
        assert!(decrypt_initial(p, &hdr, &server_keys).is_none());
        let mut bad = pkt.clone();
        bad[100] ^= 1;
        let (hdr, p) = long_packets(&bad).remove(0);
        let keys = initial_keys(VERSION_1, &RFC_DCID, false).unwrap();
        assert!(decrypt_initial(p, &hdr, &keys).is_none());
    }

    #[test]
    fn crypto_stream_reorders_and_bounds() {
        let mut s = CryptoStream::default();
        assert!(!s.insert(5, b"fghij"));
        assert!(!s.insert(10, b"klm"));
        assert!(s.insert(0, b"abcdefg")); // overlaps the pending frame
        assert_eq!(s.contiguous(), b"abcdefghijklm");
        assert!(!s.insert(2, b"cd"));
        assert!(!s.insert(u64::MAX - 1, b"zz"));
        let mut s = CryptoStream::default();
        s.insert(0, &vec![0; MAX_CRYPTO_BYTES + 100]);
        assert_eq!(s.contiguous().len(), MAX_CRYPTO_BYTES);
    }

    // ---- building protected Initial packets, for multi-packet ClientHello tests ----

    /// Protect `frames` as a QUIC v1 Initial with a 2-byte packet number.
    pub(crate) fn build_initial(
        version: u32,
        dcid: &[u8],
        scid: &[u8],
        key_dcid: &[u8],
        server: bool,
        pn: u16,
        frames: &[u8],
    ) -> Vec<u8> {
        use aes_gcm::aead::Aead;
        let keys = initial_keys(version, key_dcid, server).unwrap();
        let ty: u8 = if version == VERSION_2 { 1 } else { 0 };
        let mut payload = frames.to_vec();
        if !server && payload.len() < 1162 {
            payload.resize(1162, 0);
        }
        let len = 2 + payload.len() + 16;
        let mut hdr = vec![0xc0 | (ty << 4) | 0x01];
        hdr.extend(version.to_be_bytes());
        hdr.push(dcid.len() as u8);
        hdr.extend_from_slice(dcid);
        hdr.push(scid.len() as u8);
        hdr.extend_from_slice(scid);
        hdr.push(0); // token length
        hdr.extend([0x40 | (len >> 8) as u8, len as u8]);
        let pn_offset = hdr.len();
        hdr.extend(pn.to_be_bytes());
        let mut nonce = keys.iv;
        nonce[10] ^= (pn >> 8) as u8;
        nonce[11] ^= pn as u8;
        let aead = Aes128Gcm::new_from_slice(&keys.key).unwrap();
        let ct = aead
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: &payload,
                    aad: &hdr,
                },
            )
            .unwrap();
        let mut pkt = hdr;
        pkt.extend(ct);
        let hp = Aes128::new_from_slice(&keys.hp).unwrap();
        let mut mask = aes::Block::default();
        mask.copy_from_slice(&pkt[pn_offset + 4..pn_offset + 20]);
        hp.encrypt_block(&mut mask);
        pkt[0] ^= mask[0] & 0x0f;
        pkt[pn_offset] ^= mask[1];
        pkt[pn_offset + 1] ^= mask[2];
        pkt
    }

    pub(crate) fn crypto_frame(offset: u64, data: &[u8]) -> Vec<u8> {
        let mut f = vec![0x06];
        f.extend([
            0x80 | (offset >> 24) as u8,
            (offset >> 16) as u8,
            (offset >> 8) as u8,
            offset as u8,
        ]);
        f.extend([0x40 | (data.len() >> 8) as u8, data.len() as u8]);
        f.extend_from_slice(data);
        f
    }

    #[test]
    fn built_packet_round_trips() {
        let frames = crypto_frame(0, b"hello");
        let pkt = build_initial(VERSION_1, &RFC_DCID, &[], &RFC_DCID, false, 7, &frames);
        let (hdr, p) = long_packets(&pkt).remove(0);
        let out =
            decrypt_initial(p, &hdr, &initial_keys(VERSION_1, &RFC_DCID, false).unwrap()).unwrap();
        assert_eq!(crypto_frames(&out), vec![(0, &b"hello"[..])]);
    }
}
