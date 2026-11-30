//! End-to-end tests of the tracker: real captured TLS byte streams and the
//! RFC QUIC vectors wrapped into synthetic IPv4/IPv6 packets, segmented at
//! awkward boundaries and delivered out of order; the same streams fed
//! through the flow-level input; constructed SSH and post-quantum QUIC
//! handshakes; limits and malformed input.

use super::*;
use crate::classify::{R_ALREADY_OPEN, R_NO_REPLY, R_POST_QUANTUM};
use crate::model::{KexKind, Verdict};
use crate::quic::tests::{build_initial, crypto_frame, fixture as quic_fixture};
use crate::tls::tests::{client_hello_bytes, fixture as tls_fixture, msg, server_hello_bytes};
use std::time::{Duration, UNIX_EPOCH};

fn t(ms: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_millis(1_764_489_600_000 + ms)
}

/// Deterministic xorshift for shuffles and fuzzing.
pub(crate) struct Rng(u64);
impl Rng {
    pub(crate) fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub(crate) fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

const SYN: u8 = 0x02;
const ACK: u8 = 0x10;
const PSH: u8 = 0x08;
const FIN: u8 = 0x01;

fn checksum_free_ip(src: SocketAddr, dst: SocketAddr, proto: u8, l4: &[u8]) -> Vec<u8> {
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let total = 20 + l4.len();
            let mut p = vec![
                0x45,
                0,
                (total >> 8) as u8,
                total as u8,
                0,
                1,
                0x40,
                0,
                64,
                proto,
                0,
                0,
            ];
            p.extend(s.octets());
            p.extend(d.octets());
            p.extend_from_slice(l4);
            p
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let mut p = vec![
                0x60,
                0,
                0,
                0,
                (l4.len() >> 8) as u8,
                l4.len() as u8,
                proto,
                64,
            ];
            p.extend(s.octets());
            p.extend(d.octets());
            p.extend_from_slice(l4);
            p
        }
        _ => panic!("mixed families"),
    }
}

pub(crate) fn tcp_packet(
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut l4 = Vec::new();
    l4.extend(src.port().to_be_bytes());
    l4.extend(dst.port().to_be_bytes());
    l4.extend(seq.to_be_bytes());
    l4.extend(0u32.to_be_bytes());
    l4.extend([0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
    l4.extend_from_slice(payload);
    checksum_free_ip(src, dst, 6, &l4)
}

pub(crate) fn udp_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let len = 8 + payload.len();
    let mut l4 = Vec::new();
    l4.extend(src.port().to_be_bytes());
    l4.extend(dst.port().to_be_bytes());
    l4.extend([(len >> 8) as u8, len as u8, 0, 0]);
    l4.extend_from_slice(payload);
    checksum_free_ip(src, dst, 17, &l4)
}

/// Cut `data` into segments of awkward sizes (1, 2, 5, 17, ...).
fn segments(data: &[u8], rng: &mut Rng) -> Vec<(usize, Vec<u8>)> {
    let sizes = [1usize, 2, 5, 17, 100, 3, 517, 1400, 7];
    let mut out = Vec::new();
    let mut off = 0;
    let mut i = rng.below(sizes.len());
    while off < data.len() {
        let n = sizes[i % sizes.len()].min(data.len() - off);
        out.push((off, data[off..off + n].to_vec()));
        off += n;
        i += 1;
    }
    out
}

struct Conn {
    client: SocketAddr,
    server: SocketAddr,
    cisn: u32,
    sisn: u32,
}

impl Conn {
    fn v4() -> Self {
        Conn {
            client: "10.0.0.2:51515".parse().unwrap(),
            server: "203.0.113.9:443".parse().unwrap(),
            cisn: 0xfffffff0,
            sisn: 1000,
        }
    }
    fn v6() -> Self {
        Conn {
            client: "[2001:db8::2]:40000".parse().unwrap(),
            server: "[2001:db8::99]:443".parse().unwrap(),
            cisn: 7,
            sisn: 0x7fff_fff0,
        }
    }

    /// All packets of a connection carrying the two streams; `syn` adds the
    /// handshake, `shuffle` reorders data packets (within a direction and
    /// across directions), `dup` retransmits some segments.
    fn packets(
        &self,
        c2s: &[u8],
        s2c: &[u8],
        syn: bool,
        shuffle: bool,
        dup: bool,
        rng: &mut Rng,
    ) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if syn {
            out.push(tcp_packet(self.client, self.server, self.cisn, SYN, &[]));
            out.push(tcp_packet(
                self.server,
                self.client,
                self.sisn,
                SYN | ACK,
                &[],
            ));
        }
        let mut data = Vec::new();
        for (off, seg) in segments(c2s, rng) {
            data.push(tcp_packet(
                self.client,
                self.server,
                self.cisn.wrapping_add(1 + off as u32),
                ACK | PSH,
                &seg,
            ));
        }
        for (off, seg) in segments(s2c, rng) {
            data.push(tcp_packet(
                self.server,
                self.client,
                self.sisn.wrapping_add(1 + off as u32),
                ACK | PSH,
                &seg,
            ));
        }
        if dup {
            let extra: Vec<_> = data.iter().step_by(3).cloned().collect();
            data.extend(extra);
        }
        if shuffle && syn {
            for i in (1..data.len()).rev() {
                let j = rng.below(i + 1);
                data.swap(i, j);
            }
        } else if shuffle {
            // Without a SYN the tracker must find the stream start among
            // what it has seen, so keep reordering local (as on real links).
            for i in (1..data.len()).rev() {
                let j = i.saturating_sub(rng.below(4));
                data.swap(i, j);
            }
        }
        out.extend(data);
        out
    }
}

fn run(tracker: &mut Tracker, packets: &[Vec<u8>]) -> Vec<FindingUpdate> {
    let mut out = Vec::new();
    for (i, p) in packets.iter().enumerate() {
        out.extend(tracker.on_packet(p, t(i as u64)));
    }
    out
}

const CASES: &[(&str, Verdict, KexKind)] = &[
    ("tls12-rsa-kx", Verdict::Exposed, KexKind::RsaKeyTransport),
    (
        "tls12-ecdhe-rsa",
        Verdict::FineToday,
        KexKind::EllipticCurve,
    ),
    (
        "tls12-ecdhe-ecdsa",
        Verdict::FineToday,
        KexKind::EllipticCurve,
    ),
    ("tls12-dhe-rsa", Verdict::FineToday, KexKind::FiniteField),
    ("tls13-x25519", Verdict::FineToday, KexKind::EllipticCurve),
    ("tls13-hrr-p256", Verdict::FineToday, KexKind::EllipticCurve),
    ("tls10-rsa", Verdict::Exposed, KexKind::RsaKeyTransport),
    ("tls12-rsa1024", Verdict::Exposed, KexKind::EllipticCurve),
];

#[test]
fn real_tls_captures_through_packets_in_every_delivery_order() {
    for seed in 1..=12u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        for &(name, verdict, kind) in CASES {
            let (c2s, s2c) = tls_fixture(name);
            let conn = if seed % 2 == 0 {
                Conn::v6()
            } else {
                Conn::v4()
            };
            let syn = seed % 3 != 0;
            let pkts = conn.packets(&c2s, &s2c, syn, seed > 2, seed % 4 == 1, &mut rng);
            let mut tr = Tracker::new();
            let ups = run(&mut tr, &pkts);
            let last = ups
                .last()
                .unwrap_or_else(|| panic!("{name} seed {seed}: no update"));
            let f = &last.finding;
            assert_eq!(
                (f.verdict, f.key_exchange.kind),
                (verdict, kind),
                "{name} seed {seed}: {:?}",
                f.reasons
            );
            assert_eq!(f.protocol, Protocol::Tls);
            assert_eq!(
                f.server_name.as_deref(),
                Some("fixture.test"),
                "{name} seed {seed}"
            );
            assert_eq!(last.client, conn.client, "{name} seed {seed}");
            assert_eq!(last.server, conn.server);
            assert_eq!(f.remote, conn.server);
            assert_eq!(f.local_port, conn.client.port());
            let want = if syn {
                ClientEvidence::Syn
            } else {
                ClientEvidence::Hello
            };
            assert_eq!(last.client_evidence, want, "{name} seed {seed}");
            assert!(ups.iter().all(|u| u.id == last.id));
            let tls13 = name.starts_with("tls13");
            assert_eq!(last.probe_suggested, tls13, "{name}");
            if !tls13 {
                assert!(
                    f.auth.is_some(),
                    "{name} seed {seed}: certificate not parsed"
                );
            }
            // Classified flows drop their buffers.
            assert_eq!(tr.buffered_bytes(), 0, "{name} seed {seed}");
        }
    }
}

#[test]
fn trailing_packets_after_classification_do_not_reemit() {
    let mut rng = Rng(5);
    let (c2s, s2c) = tls_fixture("tls13-x25519");
    let conn = Conn::v4();
    let pkts = conn.packets(&c2s, &s2c, true, false, false, &mut rng);
    let mut tr = Tracker::new();
    let ups = run(&mut tr, &pkts);
    assert_eq!(ups.len(), 1, "{ups:#?}");
    // More application data, then FIN both ways.
    let more = tcp_packet(
        conn.client,
        conn.server,
        99_999,
        ACK | PSH,
        &[0x17, 3, 3, 0, 2, 1, 2],
    );
    assert!(tr.on_packet(&more, t(1000)).is_empty());
    assert!(
        tr.on_packet(
            &tcp_packet(conn.client, conn.server, 1, FIN | ACK, &[]),
            t(1001)
        )
        .is_empty()
    );
    assert!(
        tr.on_packet(
            &tcp_packet(conn.server, conn.client, 1, FIN | ACK, &[]),
            t(1002)
        )
        .is_empty()
    );
    assert_eq!(tr.flow_count(), 1, "tombstone kept");
    // A new connection on the same 4-tuple is tracked afresh.
    let again = run(
        &mut tr,
        &conn.packets(&c2s, &s2c, true, false, false, &mut rng),
    );
    assert_eq!(again.len(), 1);
    assert_ne!(again[0].id, ups[0].id);
}

#[test]
fn client_hello_only_expires_to_unknown() {
    let (c2s, _) = tls_fixture("tls13-x25519");
    let conn = Conn::v4();
    let mut tr = Tracker::new();
    let mut ups = run(
        &mut tr,
        &conn.packets(&c2s, &[], true, false, false, &mut Rng(3)),
    );
    assert!(ups.is_empty());
    ups = tr.expire(t(61_000));
    assert_eq!(ups.len(), 1);
    let f = &ups[0].finding;
    assert_eq!(f.verdict, Verdict::Unknown);
    assert_eq!(f.reasons, vec![R_NO_REPLY.to_string()]);
    assert_eq!(f.server_name.as_deref(), Some("fixture.test"));
    assert!(tr.expire(t(70_000)).is_empty());
    tr.expire(t(400_000));
    assert_eq!(tr.flow_count(), 0);
}

#[test]
fn rst_on_unanswered_hello_reports_unknown() {
    let (c2s, _) = tls_fixture("tls12-rsa-kx");
    let conn = Conn::v4();
    let mut tr = Tracker::new();
    run(
        &mut tr,
        &conn.packets(&c2s, &[], true, false, false, &mut Rng(3)),
    );
    let ups = tr.on_packet(
        &tcp_packet(conn.server, conn.client, 1001, 0x04, &[]),
        t(50),
    );
    assert_eq!(ups.len(), 1);
    assert_eq!(ups[0].finding.verdict, Verdict::Unknown);
}

#[test]
fn already_open_connection_on_watched_port() {
    let conn = Conn::v4();
    let mut tr = Tracker::new();
    let mut ups = Vec::new();
    for i in 0..30u32 {
        let rec = [0x17, 3, 3, 0, 4, 1, 2, 3, 4];
        ups.extend(tr.on_packet(
            &tcp_packet(conn.server, conn.client, 5000 + i * 9, ACK | PSH, &rec),
            t(u64::from(i)),
        ));
    }
    assert_eq!(ups.len(), 1);
    assert_eq!(ups[0].finding.reasons, vec![R_ALREADY_OPEN.to_string()]);
    assert_eq!(ups[0].client, conn.client, "server is the end on port 443");
    assert_eq!(ups[0].client_evidence, ClientEvidence::Ports);
}

#[test]
fn plain_http_is_ignored_and_dropped() {
    let c: SocketAddr = "10.0.0.2:50000".parse().unwrap();
    let s: SocketAddr = "198.51.100.1:80".parse().unwrap();
    let mut tr = Tracker::new();
    let mut ups = tr.on_packet(&tcp_packet(c, s, 1, SYN, &[]), t(0));
    ups.extend(tr.on_packet(
        &tcp_packet(c, s, 2, ACK | PSH, b"GET / HTTP/1.1\r\n\r\n"),
        t(1),
    ));
    ups.extend(tr.on_packet(
        &tcp_packet(s, c, 9, ACK | PSH, b"HTTP/1.1 200 OK\r\n"),
        t(2),
    ));
    assert!(ups.is_empty());
    assert_eq!(tr.buffered_bytes(), 0);
    // Non-TLS bytes on a watched port after a SYN: not recognised.
    let s443: SocketAddr = "198.51.100.1:443".parse().unwrap();
    tr.on_packet(&tcp_packet(c, s443, 1, SYN, &[]), t(3));
    let ups = tr.on_packet(&tcp_packet(c, s443, 2, ACK | PSH, b"\x00\x01garbage"), t(4));
    assert_eq!(ups.len(), 1);
    assert_eq!(ups[0].finding.verdict, Verdict::Unknown);
}

fn ssh_streams() -> (Vec<u8>, Vec<u8>) {
    use crate::ssh::tests::{ed25519_blob, exchange};
    exchange(
        &["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"],
        &["ssh-ed25519"],
        &ed25519_blob(),
    )
}

#[test]
fn ssh_through_packets_without_syn() {
    let (c2s, s2c) = ssh_streams();
    let conn = Conn {
        client: "192.168.1.5:50022".parse().unwrap(),
        server: "192.168.1.1:22".parse().unwrap(),
        cisn: 1,
        sisn: 2,
    };
    for seed in 1..6 {
        let mut rng = Rng(seed);
        let mut tr = Tracker::new();
        let ups = run(
            &mut tr,
            &conn.packets(&c2s, &s2c, false, true, false, &mut rng),
        );
        let last = ups.last().unwrap();
        assert_eq!(last.finding.protocol, Protocol::Ssh);
        assert_eq!(last.finding.verdict, Verdict::QuantumSafe, "{ups:#?}");
        assert_eq!(
            last.finding.key_exchange.name,
            "sntrup761x25519-sha512@openssh.com"
        );
        assert_eq!(last.client, conn.client);
        assert_eq!(last.client_evidence, ClientEvidence::Ports);
        assert_eq!(last.finding.auth.as_ref().unwrap().label, "Ed25519");
        assert!(!last.probe_suggested);
    }
}

fn quic_conn() -> (SocketAddr, SocketAddr) {
    (
        "10.0.0.2:55000".parse().unwrap(),
        "203.0.113.9:443".parse().unwrap(),
    )
}

#[test]
fn quic_rfc_vectors_through_packets_both_orders() {
    let (c, s) = quic_conn();
    for version in ["v1", "v2"] {
        let ci = udp_packet(c, s, &quic_fixture(&format!("{version}-client-initial")));
        let si = udp_packet(s, c, &quic_fixture(&format!("{version}-server-initial")));
        for order in [[&ci, &si], [&si, &ci]] {
            let mut tr = Tracker::new();
            let ups = run(&mut tr, &[order[0].clone(), order[1].clone()]);
            assert_eq!(ups.len(), 1, "{version}");
            let u = &ups[0];
            assert_eq!(u.finding.protocol, Protocol::Quic);
            assert_eq!(u.finding.verdict, Verdict::FineToday);
            assert_eq!(u.finding.key_exchange.name, "x25519");
            assert_eq!(u.finding.server_name.as_deref(), Some("example.com"));
            assert_eq!(u.finding.cipher.as_deref(), Some("TLS_AES_128_GCM_SHA256"));
            assert_eq!((u.client, u.server, u.transport), (c, s, Transport::Udp));
            assert_eq!(u.client_evidence, ClientEvidence::Hello);
            assert!(u.probe_suggested);
        }
    }
}

/// A post-quantum ClientHello (X25519MLKEM768 share, ~1.4 KB) split over
/// two Initial packets in three CRYPTO frames, delivered out of order, the
/// way Chrome sends it. Returns (client datagrams, server datagram).
fn pq_quic_datagrams() -> (Vec<Vec<u8>>, Vec<u8>) {
    let ch = msg(
        1,
        &client_hello_bytes(Some("pq.example"), &[0x11EC, 0x001D], &[0x11EC, 0x001D]),
    );
    assert!(
        ch.len() > 1200,
        "ClientHello must not fit one packet: {}",
        ch.len()
    );
    let (a, rest) = ch.split_at(700);
    let (b, c) = rest.split_at(300);
    // Packet 1 carries frames 3 and 1 (Chrome-style reordering inside a
    // packet); packet 2 carries frame 2.
    let mut p1 = crypto_frame((a.len() + b.len()) as u64, c);
    p1.extend(crypto_frame(0, a));
    let p2 = crypto_frame(a.len() as u64, b);
    let dcid = [9u8, 8, 7, 6, 5, 4, 3, 2];
    let scid = [1u8, 1, 1, 1];
    let c1 = build_initial(quic::VERSION_1, &dcid, &scid, &dcid, false, 0, &p1);
    let c2 = build_initial(quic::VERSION_1, &dcid, &scid, &dcid, false, 1, &p2);
    let sh = msg(2, &server_hello_bytes(0x0303, 0x1301, &[0x11EC]));
    let mut sframes = vec![0x02, 0x00, 0x00, 0x00, 0x00];
    sframes.extend(crypto_frame(0, &sh));
    let s1 = build_initial(
        quic::VERSION_1,
        &scid,
        &[5, 5, 5, 5],
        &dcid,
        true,
        0,
        &sframes,
    );
    (vec![c2, c1], s1)
}

#[test]
fn quic_multi_packet_post_quantum_client_hello() {
    let (c, s) = quic_conn();
    let (client_dgrams, server_dgram) = pq_quic_datagrams();
    let mut tr = Tracker::new();
    let mut ups = Vec::new();
    for d in &client_dgrams {
        ups.extend(tr.on_packet(&udp_packet(c, s, d), t(0)));
    }
    assert!(ups.is_empty());
    ups.extend(tr.on_packet(&udp_packet(s, c, &server_dgram), t(5)));
    assert_eq!(ups.len(), 1);
    let f = &ups[0].finding;
    assert_eq!(f.verdict, Verdict::QuantumSafe);
    assert_eq!(f.key_exchange.name, "X25519MLKEM768");
    assert_eq!(f.server_name.as_deref(), Some("pq.example"));
    assert_eq!(f.reasons[0], R_POST_QUANTUM);
}

fn flow_key(id: u64, transport: Transport, remote: &str) -> FlowKey {
    FlowKey {
        id,
        transport,
        remote: remote.parse().unwrap(),
        remote_host: Some("host.from.source".into()),
        local_port: 50123,
    }
}

#[test]
fn flow_input_with_arbitrary_chunks() {
    for chunk in [1usize, 3, 64, 1000, 100_000] {
        for (i, &(name, verdict, kind)) in CASES.iter().enumerate() {
            let (c2s, s2c) = tls_fixture(name);
            let key = flow_key(i as u64, Transport::Tcp, "203.0.113.9:443");
            let mut tr = Tracker::new();
            let mut ups = Vec::new();
            // Interleave: all client chunks, then server chunks.
            for part in c2s.chunks(chunk) {
                ups.extend(tr.on_flow_data(&key, Direction::Outbound, part, t(0)));
            }
            for part in s2c.chunks(chunk) {
                ups.extend(tr.on_flow_data(&key, Direction::Inbound, part, t(1)));
            }
            let u = ups.last().unwrap_or_else(|| panic!("{name} chunk {chunk}"));
            assert_eq!(
                (u.finding.verdict, u.finding.key_exchange.kind),
                (verdict, kind),
                "{name} chunk {chunk}"
            );
            assert_eq!(u.id, key.id);
            assert_eq!(u.client_evidence, ClientEvidence::Declared);
            assert_eq!(u.finding.local_port, 50123);
            assert_eq!(u.finding.remote, key.remote);
            assert_eq!(u.client, "0.0.0.0:50123".parse().unwrap());
            assert_eq!(
                u.finding.server_name.as_deref(),
                Some("fixture.test"),
                "SNI wins over the source's host"
            );
            assert!(tr.is_done(key.id));
            assert!(tr.flow_closed(key.id, t(2)).is_empty(), "already reported");
            assert_eq!(tr.flow_count(), 0);
        }
    }
}

#[test]
fn flow_input_ssh_and_quic() {
    let (c2s, s2c) = ssh_streams();
    let key = flow_key(7, Transport::Tcp, "[2001:db8::22]:22");
    let mut tr = Tracker::new();
    let mut ups = Vec::new();
    let (mut cs, mut ss) = (c2s.chunks(11), s2c.chunks(13));
    loop {
        let (a, b) = (cs.next(), ss.next());
        if a.is_none() && b.is_none() {
            break;
        }
        if let Some(a) = a {
            ups.extend(tr.on_flow_data(&key, Direction::Outbound, a, t(0)));
        }
        if let Some(b) = b {
            ups.extend(tr.on_flow_data(&key, Direction::Inbound, b, t(0)));
        }
    }
    let u = ups.last().unwrap();
    assert_eq!(
        (u.finding.protocol, u.finding.verdict),
        (Protocol::Ssh, Verdict::QuantumSafe)
    );
    assert_eq!(u.client, "[::]:50123".parse().unwrap());

    let qkey = flow_key(8, Transport::Udp, "203.0.113.9:443");
    let (client_dgrams, server_dgram) = pq_quic_datagrams();
    let mut ups = Vec::new();
    for d in &client_dgrams {
        ups.extend(tr.on_flow_data(&qkey, Direction::Outbound, d, t(0)));
    }
    ups.extend(tr.on_flow_data(&qkey, Direction::Inbound, &server_dgram, t(1)));
    assert_eq!(ups.len(), 1);
    assert_eq!(ups[0].finding.verdict, Verdict::QuantumSafe);
    assert_eq!(ups[0].finding.protocol, Protocol::Quic);
}

#[test]
fn flow_closed_before_reply_reports_unknown() {
    let (c2s, _) = tls_fixture("tls13-x25519");
    let key = flow_key(1, Transport::Tcp, "203.0.113.9:443");
    let mut tr = Tracker::new();
    assert!(
        tr.on_flow_data(&key, Direction::Outbound, &c2s, t(0))
            .is_empty()
    );
    let ups = tr.flow_closed(1, t(10));
    assert_eq!(ups.len(), 1);
    assert_eq!(ups[0].finding.verdict, Verdict::Unknown);
    assert_eq!(ups[0].finding.reasons, vec![R_NO_REPLY.to_string()]);
    assert!(tr.flow_closed(1, t(11)).is_empty());
}

#[test]
fn memory_stays_bounded_under_flood() {
    let limits = Limits {
        max_flows: 300,
        max_active: 50,
        ..Limits::default()
    };
    let mut tr = Tracker::with_limits(limits.clone());
    let mut rng = Rng(42);
    let (c2s, _) = tls_fixture("tls12-dhe-rsa");
    for i in 0..5000u32 {
        let client = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i)), 40000);
        let server: SocketAddr = "203.0.113.9:443".parse().unwrap();
        // Half-open handshakes: ClientHello, out-of-order fragments that never fill.
        tr.on_packet(&tcp_packet(client, server, 100, SYN, &[]), t(u64::from(i)));
        let off = 1 + rng.below(c2s.len()) as u32;
        tr.on_packet(
            &tcp_packet(
                client,
                server,
                101 + off + 50,
                ACK,
                &c2s[..c2s.len().min(200)],
            ),
            t(u64::from(i)),
        );
        tr.on_packet(
            &tcp_packet(client, server, 101, ACK, &c2s[..10]),
            t(u64::from(i)),
        );
        assert!(tr.flow_count() <= limits.max_flows);
        assert!(tr.buffered_bytes() <= limits.max_active * 4 * limits.dir_cap);
    }
}

#[test]
fn malformed_packets_never_panic() {
    let mut rng = Rng(0xdead_beef);
    let mut tr = Tracker::with_limits(Limits {
        max_flows: 64,
        max_active: 16,
        ..Limits::default()
    });
    // Pure noise, with plausible IP version nibbles.
    for i in 0..20_000u64 {
        let len = rng.below(200);
        let mut p: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        if let Some(b) = p.first_mut() {
            *b = if i % 2 == 0 { 0x45 } else { 0x60 };
        }
        tr.on_packet(&p, t(i));
    }
    // Real packets, truncated at every length and with random bit flips.
    let (c2s, s2c) = tls_fixture("tls12-ecdhe-ecdsa");
    let mut pkts = Conn::v4().packets(&c2s, &s2c, true, true, true, &mut rng);
    pkts.extend(Conn::v6().packets(&c2s, &s2c, false, true, false, &mut rng));
    let (c, s) = quic_conn();
    pkts.push(udp_packet(c, s, &quic_fixture("v1-client-initial")));
    pkts.push(udp_packet(s, c, &quic_fixture("v1-server-initial")));
    for (i, p) in pkts.iter().enumerate() {
        for cut in 0..p.len().min(120) {
            tr.on_packet(&p[..cut], t(i as u64));
        }
        for _ in 0..20 {
            let mut q = p.clone();
            let at = rng.below(q.len());
            q[at] ^= 1 << rng.below(8);
            tr.on_packet(&q, t(i as u64));
        }
    }
    // Flow input with noise.
    for i in 0..2000u64 {
        let key = flow_key(
            i % 37,
            if i % 3 == 0 {
                Transport::Udp
            } else {
                Transport::Tcp
            },
            "203.0.113.9:443",
        );
        let len = rng.below(300);
        let mut bytes: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        if i % 5 == 0 && !bytes.is_empty() {
            bytes[0] = 0x16;
        }
        let dir = if i % 2 == 0 {
            Direction::Outbound
        } else {
            Direction::Inbound
        };
        tr.on_flow_data(&key, dir, &bytes, t(i));
        if i % 11 == 0 {
            tr.flow_closed(i % 37, t(i));
        }
    }
}

#[test]
fn parsers_survive_random_and_truncated_input() {
    use crate::{quic as q, ssh as sh, tls as tl, x509};
    let mut rng = Rng(77);
    let mut corpus: Vec<Vec<u8>> = Vec::new();
    for &(name, _, _) in CASES {
        let (c, s) = tls_fixture(name);
        corpus.push(c);
        corpus.push(s);
    }
    let (sc, ss) = ssh_streams();
    corpus.push(sc);
    corpus.push(ss);
    for v in [
        "v1-client-initial",
        "v1-server-initial",
        "v2-client-initial",
    ] {
        corpus.push(quic_fixture(v));
    }
    for _ in 0..300 {
        let len = rng.below(400);
        corpus.push((0..len).map(|_| rng.next() as u8).collect());
    }
    for data in &corpus {
        let mut variants = vec![data.clone()];
        for _ in 0..10 {
            let mut m = data.clone();
            if !m.is_empty() {
                let at = rng.below(m.len());
                m[at] = rng.next() as u8;
            }
            variants.push(m);
        }
        for v in &variants {
            for cut in [
                0,
                1,
                5,
                6,
                40,
                v.len() / 3,
                v.len() / 2,
                v.len().saturating_sub(1),
                v.len(),
            ] {
                let b = &v[..cut.min(v.len())];
                let mut hs = tl::Handshake::default();
                hs.feed_client_records(b);
                hs.feed_server_records(b);
                hs.feed_client_messages(b);
                hs.feed_server_messages(b);
                crate::classify::classify_tls(&hs);
                let _ = tl::parse_client_hello(b);
                let _ = tl::parse_server_hello(b);
                let _ = tl::parse_certificate(b);
                let _ = tl::parse_server_key_exchange(b, true, true);
                let _ = tl::parse_server_key_exchange(b, false, false);
                let _ = x509::parse_cert(b);
                let side = sh::Side::parse(b);
                crate::classify::classify_ssh(&sh::Handshake {
                    client: side.clone(),
                    server: side,
                });
                let _ = sh::parse_host_key_blob(b);
                for (hdr, pkt) in q::long_packets(b) {
                    if let Some(keys) = q::initial_keys(hdr.version, hdr.dcid, false) {
                        let _ = q::decrypt_initial(pkt, &hdr, &keys);
                    }
                }
                let _ = q::crypto_frames(b);
            }
        }
    }
}
