//! Packet helpers for the capture threads. Plain functions, no Windows APIs,
//! so they are unit-tested on any OS.
//!
//! What a `SIO_RCVALL` raw socket hands us, and what we do about it:
//!
//! - IPv4 (`AF_INET`, `SOCK_RAW`, `IPPROTO_IP`): the whole datagram from the
//!   IPv4 header on, in both directions. With large send offload the stack
//!   hands the NIC one large packet that the NIC segments later; the raw
//!   socket sees that large packet (up to 64 KB) and some drivers leave its
//!   Total Length at 0. [`fix_ipv4_total_length`] patches that so the engine
//!   does not reject it. Receive segment coalescing likewise merges inbound
//!   segments into one large packet; that is harmless for the tracker.
//! - IPv6 (`AF_INET6`, `SOCK_RAW`, `IPPROTO_IPV6`): Microsoft documents that
//!   an IPv6 raw socket receives "everything after the last IPv6 header" and
//!   never the IPv6 header itself. The engine wants packets that start at
//!   the IP header, so [`normalize_ipv6`] rebuilds a 40-byte header from the
//!   source address (`WSARecvMsg` `name`) and the destination address
//!   (`IPV6_PKTINFO` control message). The next-header value is not reported
//!   at all, so it is inferred from the payload ([`guess_ipv6_transport`]).
//!   If a Windows build does deliver the header, it is detected and passed
//!   through unchanged.
//! - Loopback traffic (127.0.0.1, ::1) never reaches a `SIO_RCVALL` socket:
//!   it does not pass through an interface. Not captured, by design.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::SystemTime;

pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
const IPPROTO_IPV6_LEVEL: i32 = 41;
const IPV6_PKTINFO: i32 = 19;

/// One captured packet on its way from a capture thread to the tracker.
pub struct Packet {
    /// Starts at the IP header.
    pub data: Vec<u8>,
    pub at: SystemTime,
    /// A TCP SYN or a QUIC long-header packet: a connection is starting, so
    /// the owner tables are worth a fresh snapshot while it is still listed.
    pub new_conn: bool,
}

/// What a capture thread should do with a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Triage {
    /// Not TCP/UDP, or a bare TCP ACK: nothing the tracker can use.
    Skip,
    Keep,
    /// Keep, and it starts a connection (see [`Packet::new_conn`]).
    KeepNewConn,
}

/// Source and destination addresses of an IPv4/IPv6 packet.
pub fn endpoints(p: &[u8]) -> Option<(IpAddr, IpAddr)> {
    match p.first()? >> 4 {
        4 if p.len() >= 20 => {
            let s: [u8; 4] = p[12..16].try_into().ok()?;
            let d: [u8; 4] = p[16..20].try_into().ok()?;
            Some((Ipv4Addr::from(s).into(), Ipv4Addr::from(d).into()))
        }
        6 if p.len() >= 40 => {
            let s: [u8; 16] = p[8..24].try_into().ok()?;
            let d: [u8; 16] = p[24..40].try_into().ok()?;
            Some((Ipv6Addr::from(s).into(), Ipv6Addr::from(d).into()))
        }
        _ => None,
    }
}

/// True when either end of the packet is one of this PC's addresses.
/// `SIO_RCVALL` can put the adapter into promiscuous mode, so on a shared
/// wired segment other machines' traffic can show up; it must not be
/// reported as this PC's.
pub fn involves_local(p: &[u8], local: &[IpAddr]) -> bool {
    match endpoints(p) {
        Some((s, d)) => local.iter().any(|a| *a == s || *a == d),
        None => false,
    }
}

/// Transport protocol and the offset of its header, for packets with no
/// IPv6 extension headers (others are kept without triage).
fn l4(p: &[u8]) -> Option<(u8, usize)> {
    match p.first()? >> 4 {
        4 => {
            let ihl = usize::from(p[0] & 0x0f) * 4;
            let frag = u16::from_be_bytes([*p.get(6)?, *p.get(7)?]);
            if ihl < 20 || frag & 0x1fff != 0 {
                return None; // later fragments have no L4 header
            }
            Some((*p.get(9)?, ihl))
        }
        6 => Some((*p.get(6)?, 40)),
        _ => None,
    }
}

/// Decide cheaply whether the tracker needs this packet. Bare TCP ACKs
/// (no payload, no SYN/FIN/RST) are about a third of all traffic and carry
/// nothing the tracker uses, so they are skipped before any copy.
pub fn triage(p: &[u8]) -> Triage {
    let Some((proto, off)) = l4(p) else {
        return Triage::Skip;
    };
    match proto {
        PROTO_TCP => {
            let Some(h) = p.get(off..off + 20) else {
                return Triage::Skip;
            };
            let doff = usize::from(h[12] >> 4) * 4;
            let flags = h[13];
            let ip_end = ip_payload_end(p).unwrap_or(p.len());
            let payload = ip_end.saturating_sub(off + doff);
            let syn = flags & 0x02 != 0;
            let ack = flags & 0x10 != 0;
            if syn && !ack {
                Triage::KeepNewConn
            } else if payload > 0 || flags & 0x07 != 0 {
                Triage::Keep
            } else {
                Triage::Skip
            }
        }
        PROTO_UDP => {
            let Some(h) = p.get(off..off + 8) else {
                return Triage::Skip;
            };
            let sport = u16::from_be_bytes([h[0], h[1]]);
            let dport = u16::from_be_bytes([h[2], h[3]]);
            let long_header = p.get(off + 8).is_some_and(|b| b & 0xc0 == 0xc0);
            if long_header && (sport == 443 || dport == 443) {
                Triage::KeepNewConn
            } else {
                Triage::Keep
            }
        }
        // Extension headers or other protocols: let the engine decide.
        0 | 43 | 44 | 51 | 60 if p[0] >> 4 == 6 => Triage::Keep,
        _ => Triage::Skip,
    }
}

/// End of the IP payload according to the header's length field.
fn ip_payload_end(p: &[u8]) -> Option<usize> {
    match p.first()? >> 4 {
        4 => {
            let total = usize::from(u16::from_be_bytes([*p.get(2)?, *p.get(3)?]));
            (total != 0).then_some(total.min(p.len()))
        }
        6 => {
            let plen = usize::from(u16::from_be_bytes([*p.get(4)?, *p.get(5)?]));
            (plen != 0).then_some((40 + plen).min(p.len()))
        }
        _ => None,
    }
}

/// Large-send-offload packets can carry an IPv4 Total Length of 0; set it
/// to the received length so the engine accepts the packet.
pub fn fix_ipv4_total_length(p: &mut [u8]) {
    if p.len() >= 20 && p[0] >> 4 == 4 && p[2] == 0 && p[3] == 0 {
        let n = u16::try_from(p.len()).unwrap_or(u16::MAX);
        p[2..4].copy_from_slice(&n.to_be_bytes());
    }
}

/// Internet checksum over the IPv6 pseudo-header and `data`; 0 means valid
/// when `data` includes its own checksum field.
pub fn ipv6_l4_checksum(src: &Ipv6Addr, dst: &Ipv6Addr, next: u8, data: &[u8]) -> u16 {
    let mut sum: u64 = 0;
    let mut add = |bytes: &[u8]| {
        let mut chunks = bytes.chunks_exact(2);
        for c in &mut chunks {
            sum += u64::from(u16::from_be_bytes([c[0], c[1]]));
        }
        if let [last] = chunks.remainder() {
            sum += u64::from(u16::from_be_bytes([*last, 0]));
        }
    };
    add(&src.octets());
    add(&dst.octets());
    add(&(data.len() as u32).to_be_bytes());
    add(&[0, 0, 0, next]);
    add(data);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn tcp_plausible(d: &[u8]) -> bool {
    if d.len() < 20 {
        return false;
    }
    let doff = usize::from(d[12] >> 4) * 4;
    let flags = d[13];
    (20..=60).contains(&doff) && doff <= d.len() && flags & 0x3f != 0
}

fn udp_plausible(d: &[u8]) -> bool {
    d.len() >= 8 && usize::from(u16::from_be_bytes([d[4], d[5]])) == d.len()
}

/// Which transport a header-less IPv6 payload is: TCP (6), UDP (17) or
/// neither. A valid checksum decides first (inbound packets carry correct
/// checksums; outbound ones may not, because checksum offload fills them
/// in later in the NIC). Otherwise the structure decides: a UDP length
/// field equal to the payload length is strong evidence, then a sane TCP
/// header.
pub fn guess_ipv6_transport(d: &[u8], src: &Ipv6Addr, dst: &Ipv6Addr) -> Option<u8> {
    let tcp = tcp_plausible(d);
    let udp = udp_plausible(d);
    if tcp && ipv6_l4_checksum(src, dst, PROTO_TCP, d) == 0 {
        return Some(PROTO_TCP);
    }
    if udp && ipv6_l4_checksum(src, dst, PROTO_UDP, d) == 0 {
        return Some(PROTO_UDP);
    }
    if udp {
        Some(PROTO_UDP)
    } else if tcp {
        Some(PROTO_TCP)
    } else {
        None
    }
}

/// Append a synthesised IPv6 header and `payload` to `out`.
pub fn synthesize_ipv6(
    payload: &[u8],
    src: &Ipv6Addr,
    dst: &Ipv6Addr,
    next: u8,
    out: &mut Vec<u8>,
) {
    // Payload Length 0 when it does not fit (an offloaded super-packet);
    // the engine then uses the received length.
    let plen = u16::try_from(payload.len()).unwrap_or(0);
    out.reserve(40 + payload.len());
    out.extend_from_slice(&[0x60, 0, 0, 0]);
    out.extend_from_slice(&plen.to_be_bytes());
    out.push(next);
    out.push(64); // hop limit: unknown, any value works for the engine
    out.extend_from_slice(&src.octets());
    out.extend_from_slice(&dst.octets());
    out.extend_from_slice(payload);
}

/// True when `d` already starts with an IPv6 header from `src`.
fn has_ipv6_header(d: &[u8], src: &Ipv6Addr) -> bool {
    d.len() >= 40 && d[0] >> 4 == 6 && d[8..24] == src.octets()
}

/// Turn what an IPv6 raw socket delivered into a packet starting at an
/// IPv6 header, appended to `out`. `src` is the sender (from the receive
/// call's address), `dst` the destination from `IPV6_PKTINFO` if Windows
/// gave one, `bound` the address the socket is bound to. Returns false when
/// the packet cannot be rebuilt (unknown transport, or an outbound packet
/// with no destination).
pub fn normalize_ipv6(
    d: &[u8],
    src: &Ipv6Addr,
    dst: Option<&Ipv6Addr>,
    bound: &Ipv6Addr,
    out: &mut Vec<u8>,
) -> bool {
    if has_ipv6_header(d, src) {
        out.extend_from_slice(d);
        return true;
    }
    let dst = match dst {
        Some(a) => *a,
        // Without PKTINFO an inbound packet is addressed to us; an outbound
        // one's destination is unknown.
        None if src != bound => *bound,
        None => return false,
    };
    let Some(next) = guess_ipv6_transport(d, src, &dst) else {
        return false;
    };
    synthesize_ipv6(d, src, &dst, next, out);
    true
}

/// Walk a `WSAMSG` control buffer (`WSACMSGHDR` records) and return the
/// `IPV6_PKTINFO` destination address and interface index. `word` is
/// `size_of::<usize>()`: `cmsg_len` is a `SIZE_T`, records are aligned to
/// it, and the data starts at the header size rounded up to it
/// (`WSA_CMSG_DATA`, `WSA_CMSGHDR_ALIGN` in ws2def.h).
pub fn pktinfo6(control: &[u8], word: usize) -> Option<(Ipv6Addr, u32)> {
    let align = |n: usize| (n + word - 1) & !(word - 1);
    let hdr = align(word + 8);
    let mut off = 0usize;
    while off + hdr <= control.len() {
        let len_bytes = &control[off..off + word];
        let len = if word == 8 {
            u64::from_ne_bytes(len_bytes.try_into().ok()?) as usize
        } else {
            u32::from_ne_bytes(len_bytes.try_into().ok()?) as usize
        };
        let level = i32::from_ne_bytes(control[off + word..off + word + 4].try_into().ok()?);
        let ty = i32::from_ne_bytes(control[off + word + 4..off + word + 8].try_into().ok()?);
        if len < hdr || off + len > control.len() {
            return None;
        }
        if level == IPPROTO_IPV6_LEVEL && ty == IPV6_PKTINFO && len >= hdr + 20 {
            let d = &control[off + hdr..off + hdr + 20];
            let addr: [u8; 16] = d[..16].try_into().ok()?;
            let ifindex = u32::from_ne_bytes(d[16..20].try_into().ok()?);
            return Some((Ipv6Addr::from(addr), ifindex));
        }
        off += align(len);
    }
    None
}

/// Recycled packet buffers, so the hot path does not allocate per packet.
pub struct Pool {
    free: Mutex<Vec<Vec<u8>>>,
    max_free: usize,
}

/// Buffers that grew beyond this (offloaded super-packets) are not kept.
const MAX_POOLED_CAPACITY: usize = 16 * 1024;
const DEFAULT_CAPACITY: usize = 2048;

impl Pool {
    pub fn new(max_free: usize) -> Self {
        Self {
            free: Mutex::new(Vec::with_capacity(max_free)),
            max_free,
        }
    }

    /// An empty buffer, recycled when one is free.
    pub fn get(&self) -> Vec<u8> {
        self.free
            .lock()
            .ok()
            .and_then(|mut f| f.pop())
            .unwrap_or_else(|| Vec::with_capacity(DEFAULT_CAPACITY))
    }

    /// Give a buffer back.
    pub fn put(&self, mut v: Vec<u8>) {
        if v.capacity() > MAX_POOLED_CAPACITY {
            return;
        }
        v.clear();
        if let Ok(mut f) = self.free.lock()
            && f.len() < self.max_free
        {
            f.push(v);
        }
    }

    #[cfg(test)]
    fn free_count(&self) -> usize {
        self.free.lock().map(|f| f.len()).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a6(s: &str) -> Ipv6Addr {
        s.parse().unwrap()
    }

    fn tcp_segment(sport: u16, dport: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(&sport.to_be_bytes());
        t.extend_from_slice(&dport.to_be_bytes());
        t.extend_from_slice(&1000u32.to_be_bytes());
        t.extend_from_slice(&0u32.to_be_bytes());
        t.push(5 << 4);
        t.push(flags);
        t.extend_from_slice(&[0xff, 0xff, 0, 0, 0, 0]); // window, checksum, urgent
        t.extend_from_slice(payload);
        t
    }

    fn udp_datagram(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut u = Vec::new();
        u.extend_from_slice(&sport.to_be_bytes());
        u.extend_from_slice(&dport.to_be_bytes());
        u.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        u.extend_from_slice(&[0, 0]);
        u.extend_from_slice(payload);
        u
    }

    fn with_checksum(
        mut seg: Vec<u8>,
        at: usize,
        src: &Ipv6Addr,
        dst: &Ipv6Addr,
        next: u8,
    ) -> Vec<u8> {
        seg[at..at + 2].copy_from_slice(&[0, 0]);
        let c = ipv6_l4_checksum(src, dst, next, &seg);
        seg[at..at + 2].copy_from_slice(&c.to_be_bytes());
        seg
    }

    fn ipv4(proto: u8, l4: &[u8], total: Option<u16>) -> Vec<u8> {
        let mut p = vec![0x45, 0];
        let len = total.unwrap_or((20 + l4.len()) as u16);
        p.extend_from_slice(&len.to_be_bytes());
        p.extend_from_slice(&[0, 0, 0x40, 0, 64, proto, 0, 0]);
        p.extend_from_slice(&[192, 168, 1, 10]);
        p.extend_from_slice(&[93, 184, 216, 34]);
        p.extend_from_slice(l4);
        p
    }

    #[test]
    fn synthesised_ipv6_tcp_packet_parses_in_the_engine() {
        let src = a6("2001:db8::10");
        let dst = a6("2606:4700::1");
        let hello = [0x16, 0x03, 0x01, 0x00, 0x05, 1, 0, 0, 1, 0];
        let seg = with_checksum(
            tcp_segment(50000, 443, 0x18, &hello),
            16,
            &src,
            &dst,
            PROTO_TCP,
        );
        let mut out = Vec::new();
        assert!(normalize_ipv6(&seg, &src, Some(&dst), &src, &mut out));
        assert_eq!(out.len(), 40 + seg.len());
        assert_eq!(out[0] >> 4, 6);
        assert_eq!(u16::from_be_bytes([out[4], out[5]]) as usize, seg.len());
        assert_eq!(out[6], PROTO_TCP);
        assert_eq!(&out[8..24], &src.octets());
        assert_eq!(&out[24..40], &dst.octets());
        assert_eq!(&out[40..], &seg[..]);
        assert_eq!(endpoints(&out), Some((IpAddr::V6(src), IpAddr::V6(dst))));
        // The engine accepts it as a packet (no panic, flow created).
        let mut t = cipher_watch_engine::flow::Tracker::new();
        let _ = t.on_packet(&out, SystemTime::now());
        assert_eq!(t.flow_count(), 1);
    }

    #[test]
    fn ipv6_udp_is_recognised_by_its_length_field() {
        let src = a6("2606:4700::1");
        let dst = a6("2001:db8::10");
        // Checksum left wrong on purpose (offload): the length field decides.
        let d = udp_datagram(443, 50000, &[0xc3, 0, 0, 0, 1, 8]);
        assert_eq!(guess_ipv6_transport(&d, &src, &dst), Some(PROTO_UDP));
        let mut out = Vec::new();
        // Inbound without PKTINFO: destination is the bound address.
        assert!(normalize_ipv6(&d, &src, None, &dst, &mut out));
        assert_eq!(out[6], PROTO_UDP);
        assert_eq!(&out[24..40], &dst.octets());
    }

    #[test]
    fn ipv6_checksum_beats_structure() {
        let src = a6("2001:db8::1");
        let dst = a6("2001:db8::2");
        // A TCP segment whose sequence number high half happens to equal
        // the segment length would look like UDP; the valid checksum wins.
        let mut seg = tcp_segment(50000, 443, 0x18, &[1, 2, 3, 4]);
        let n = seg.len() as u16;
        seg[4..6].copy_from_slice(&n.to_be_bytes());
        let seg = with_checksum(seg, 16, &src, &dst, PROTO_TCP);
        assert_eq!(guess_ipv6_transport(&seg, &src, &dst), Some(PROTO_TCP));
    }

    #[test]
    fn ipv6_outbound_without_pktinfo_is_dropped_and_garbage_rejected() {
        let me = a6("2001:db8::10");
        let d = udp_datagram(50000, 443, &[0xc3]);
        let mut out = Vec::new();
        assert!(!normalize_ipv6(&d, &me, None, &me, &mut out));
        assert!(out.is_empty());
        assert_eq!(guess_ipv6_transport(&[1, 2, 3], &me, &me), None);
    }

    #[test]
    fn ipv6_header_already_present_is_passed_through() {
        let src = a6("2001:db8::10");
        let dst = a6("2001:db8::20");
        let mut full = Vec::new();
        synthesize_ipv6(&udp_datagram(1, 2, &[]), &src, &dst, PROTO_UDP, &mut full);
        let mut out = Vec::new();
        assert!(normalize_ipv6(&full, &src, Some(&dst), &src, &mut out));
        assert_eq!(out, full);
    }

    #[test]
    fn oversized_ipv6_payload_gets_zero_length() {
        let src = a6("::1");
        let big = vec![0u8; 70_000];
        let mut out = Vec::new();
        synthesize_ipv6(&big, &src, &src, PROTO_TCP, &mut out);
        assert_eq!(&out[4..6], &[0, 0]);
        assert_eq!(out.len(), 70_040);
    }

    #[test]
    fn checksum_matches_known_value() {
        // Verifying a correctly checksummed segment gives 0.
        let src = a6("fe80::1");
        let dst = a6("fe80::2");
        let seg = with_checksum(udp_datagram(53, 5353, b"abc"), 6, &src, &dst, PROTO_UDP);
        assert_eq!(ipv6_l4_checksum(&src, &dst, PROTO_UDP, &seg), 0);
        let mut bad = seg.clone();
        bad[8] ^= 1;
        assert_ne!(ipv6_l4_checksum(&src, &dst, PROTO_UDP, &bad), 0);
    }

    #[test]
    fn ipv4_zero_total_length_is_fixed() {
        let mut p = ipv4(PROTO_TCP, &tcp_segment(1, 443, 0x18, &[1; 100]), Some(0));
        fix_ipv4_total_length(&mut p);
        assert_eq!(u16::from_be_bytes([p[2], p[3]]) as usize, p.len());
        let mut q = ipv4(PROTO_TCP, &tcp_segment(1, 443, 0x18, &[1; 10]), None);
        let before = q.clone();
        fix_ipv4_total_length(&mut q);
        assert_eq!(q, before);
    }

    #[test]
    fn triage_skips_bare_acks_and_flags_new_connections() {
        let syn = ipv4(PROTO_TCP, &tcp_segment(50000, 443, 0x02, &[]), None);
        let synack = ipv4(PROTO_TCP, &tcp_segment(443, 50000, 0x12, &[]), None);
        let ack = ipv4(PROTO_TCP, &tcp_segment(50000, 443, 0x10, &[]), None);
        let data = ipv4(PROTO_TCP, &tcp_segment(50000, 443, 0x18, &[1, 2]), None);
        let fin = ipv4(PROTO_TCP, &tcp_segment(50000, 443, 0x11, &[]), None);
        let quic = ipv4(
            PROTO_UDP,
            &udp_datagram(50000, 443, &[0xc3, 0, 0, 0, 1]),
            None,
        );
        let dns = ipv4(PROTO_UDP, &udp_datagram(50000, 53, &[0x12, 0x34]), None);
        let icmp = ipv4(1, &[8, 0, 0, 0], None);
        assert_eq!(triage(&syn), Triage::KeepNewConn);
        assert_eq!(triage(&synack), Triage::Keep);
        assert_eq!(triage(&ack), Triage::Skip);
        assert_eq!(triage(&data), Triage::Keep);
        assert_eq!(triage(&fin), Triage::Keep);
        assert_eq!(triage(&quic), Triage::KeepNewConn);
        assert_eq!(triage(&dns), Triage::Keep);
        assert_eq!(triage(&icmp), Triage::Skip);
        assert_eq!(triage(&[0x45]), Triage::Skip);
        // Ethernet padding after a bare ACK is not payload.
        let mut padded = ack.clone();
        padded.extend_from_slice(&[0; 6]);
        assert_eq!(triage(&padded), Triage::Skip);
    }

    #[test]
    fn local_filter() {
        let p = ipv4(PROTO_TCP, &tcp_segment(1, 2, 0x18, &[1]), None);
        let me: IpAddr = "192.168.1.10".parse().unwrap();
        let other: IpAddr = "192.168.1.11".parse().unwrap();
        assert!(involves_local(&p, &[other, me]));
        assert!(!involves_local(&p, &[other]));
    }

    fn cmsg(word: usize, level: i32, ty: i32, data: &[u8]) -> Vec<u8> {
        let hdr = (word + 8 + word - 1) & !(word - 1);
        let len = hdr + data.len();
        let mut v = Vec::new();
        if word == 8 {
            v.extend_from_slice(&(len as u64).to_ne_bytes());
        } else {
            v.extend_from_slice(&(len as u32).to_ne_bytes());
        }
        v.extend_from_slice(&level.to_ne_bytes());
        v.extend_from_slice(&ty.to_ne_bytes());
        v.resize(hdr, 0);
        v.extend_from_slice(data);
        let padded = (v.len() + word - 1) & !(word - 1);
        v.resize(padded, 0);
        v
    }

    #[test]
    fn pktinfo_is_found_after_other_control_messages() {
        let dst = a6("2001:db8::99");
        let mut info = dst.octets().to_vec();
        info.extend_from_slice(&7u32.to_ne_bytes());
        for word in [8usize, 4] {
            let mut buf = cmsg(word, 41, 21, &[1, 2, 3]); // IPV6_HOPLIMIT-like
            buf.extend(cmsg(word, IPPROTO_IPV6_LEVEL, IPV6_PKTINFO, &info));
            assert_eq!(pktinfo6(&buf, word), Some((dst, 7)), "word {word}");
        }
        assert_eq!(pktinfo6(&[], 8), None);
        assert_eq!(pktinfo6(&[0xff; 7], 8), None);
        // A length running past the buffer is rejected, not trusted.
        let mut bad = cmsg(8, IPPROTO_IPV6_LEVEL, IPV6_PKTINFO, &info);
        bad[0] = 200;
        assert_eq!(pktinfo6(&bad, 8), None);
    }

    #[test]
    fn pool_recycles_and_caps() {
        let pool = Pool::new(2);
        let mut a = pool.get();
        a.extend_from_slice(&[1, 2, 3]);
        pool.put(a);
        let b = pool.get();
        assert!(b.is_empty());
        assert!(b.capacity() >= 3);
        pool.put(Vec::with_capacity(10));
        pool.put(Vec::with_capacity(10));
        pool.put(Vec::with_capacity(10));
        assert_eq!(pool.free_count(), 2);
        pool.put(Vec::with_capacity(MAX_POOLED_CAPACITY + 1));
        assert_eq!(pool.free_count(), 2);
    }
}
