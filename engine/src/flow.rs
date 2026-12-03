//! Connection tracking: turns raw IP packets (or per-flow byte chunks from a
//! flow-level source such as a macOS content filter) into [`FindingUpdate`]s.
//!
//! Two inputs share one per-flow protocol state machine:
//! - [`Tracker::on_packet`]: raw IPv4/IPv6 packets starting at the IP
//!   header, as a Windows `SIO_RCVALL` raw socket delivers them. Direction
//!   agnostic: the client end is inferred from the TCP SYN, the TLS
//!   ClientHello / QUIC client Initial, or (for SSH picked up mid-flow) the
//!   ports. TCP payloads go through minimal reassembly of the first bytes
//!   of each direction (out-of-order and overlapping segments are handled).
//! - [`Tracker::on_flow_data`] / [`Tracker::flow_closed`]: in-order stream
//!   chunks (TCP) or datagram payloads (UDP) of a flow the caller already
//!   identified, with an explicit direction.
//!
//! Memory is bounded: at most [`Limits::max_flows`] flows (closed ones keep
//! only a small tombstone), at most [`Limits::max_active`] with buffers, and
//! at most [`Limits::dir_cap`] buffered bytes per direction. A flow's
//! buffers are dropped as soon as it is classified.

use crate::classify::{self, Assessment, R_ALREADY_OPEN, R_NO_REPLY, R_NOT_RECOGNISED};
use crate::model::{ClientEvidence, Finding, FindingUpdate, Protocol, Transport, unix_ms};
use crate::quic::{self, CryptoStream};
use crate::reader::Reader;
use crate::{ssh, tls};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::SystemTime;

/// TCP ports where traffic is expected to be encrypted; flows on these
/// ports whose handshake is not seen are reported as `Unknown`.
pub const WATCHED_TCP_PORTS: &[u16] = &[
    22, 443, 465, 563, 636, 853, 989, 990, 992, 993, 994, 995, 5061, 8443,
];
/// UDP ports where QUIC is expected.
pub const WATCHED_UDP_PORTS: &[u16] = &[443];

/// Bounds on the tracker's memory and patience.
#[derive(Clone, Debug)]
pub struct Limits {
    /// Flows remembered at once, including tombstones of finished ones.
    pub max_flows: usize,
    /// Flows holding reassembly buffers at once.
    pub max_active: usize,
    /// Bytes buffered per direction of a flow (plus as much again for
    /// out-of-order segments).
    pub dir_cap: usize,
    /// An unfinished handshake is given up after this long without packets.
    pub idle_timeout_ms: u64,
    /// A finished flow's tombstone is forgotten after this long idle.
    pub done_timeout_ms: u64,
    /// A flow picked up mid-stream is declared "already open" after this
    /// many data segments without a recognisable handshake start.
    pub max_unrecognised_segments: u32,
    /// QUIC Initial packets examined per flow before giving up.
    pub max_quic_packets: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_flows: 8192,
            max_active: 512,
            dir_cap: 16 * 1024,
            idle_timeout_ms: 60_000,
            done_timeout_ms: 180_000,
            max_unrecognised_segments: 24,
            max_quic_packets: 32,
        }
    }
}

/// Direction of bytes given to [`Tracker::on_flow_data`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// From the local machine (the client) to the remote server.
    Outbound,
    /// From the remote server to the local machine.
    Inbound,
}

/// Identity of a flow from a flow-level source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowKey {
    /// Caller-chosen id, unique among open flows; reused as
    /// [`FindingUpdate::id`].
    pub id: u64,
    pub transport: Transport,
    pub remote: SocketAddr,
    /// Remote host name if the source knows it; used as `server_name` when
    /// the handshake carries no SNI.
    pub remote_host: Option<String>,
    pub local_port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Key {
    Packet {
        transport: Transport,
        a: SocketAddr,
        b: SocketAddr,
    },
    External(u64),
}

#[derive(Debug, Default)]
struct TcpDir {
    /// Sequence number of stream byte 0, once known.
    base: Option<u32>,
    /// Out-of-order segments (absolute sequence number, bytes).
    pending: Vec<(u32, Vec<u8>)>,
    pending_bytes: usize,
    fin: bool,
}

impl TcpDir {
    /// Feed one segment; contiguous bytes are appended to `out` (up to `cap`).
    fn on_segment(&mut self, seq: u32, syn: bool, payload: &[u8], out: &mut Vec<u8>, cap: usize) {
        if syn && self.base.is_none() {
            self.base = Some(seq.wrapping_add(1));
            self.flush(out, cap);
            return; // data on a SYN is not used by any protocol we parse
        }
        if payload.is_empty() {
            return;
        }
        if self.base.is_none() {
            // Picked up without a SYN: the stream starts at the first
            // segment whose bytes (joined with any stashed segments that
            // follow it) look like a TLS or SSH handshake start.
            self.stash(seq, payload, cap);
            self.find_start();
            if self.base.is_none() {
                return;
            }
        }
        self.deliver(seq, payload, out, cap);
        self.flush(out, cap);
    }

    fn find_start(&mut self) {
        let mut seqs: Vec<u32> = self.pending.iter().map(|(s, _)| *s).collect();
        seqs.sort_unstable();
        for start in seqs {
            let mut head: Vec<u8> = Vec::with_capacity(16);
            let mut next = start;
            while head.len() < 16 {
                let Some((s, d)) = self
                    .pending
                    .iter()
                    .filter(|(s, d)| {
                        s.wrapping_sub(next) as i32 <= 0
                            && (s.wrapping_add(d.len() as u32)).wrapping_sub(next) as i32 > 0
                    })
                    .max_by_key(|(_, d)| d.len())
                else {
                    break;
                };
                let skip = next.wrapping_sub(*s) as usize;
                let take = &d[skip.min(d.len())..];
                let take = &take[..take.len().min(16 - head.len())];
                head.extend_from_slice(take);
                next = next.wrapping_add(take.len() as u32);
                if take.is_empty() {
                    break;
                }
            }
            if is_stream_start(&head) {
                self.base = Some(start);
                return;
            }
        }
    }

    fn rel(&self, seq: u32) -> Option<i64> {
        self.base.map(|b| i64::from(seq.wrapping_sub(b) as i32))
    }

    fn deliver(&mut self, seq: u32, payload: &[u8], out: &mut Vec<u8>, cap: usize) {
        let Some(off) = self.rel(seq) else { return };
        let have = out.len() as i64;
        let end = off + payload.len() as i64;
        if off > have {
            self.stash(seq, payload, cap);
        } else if end > have {
            let skip = (have - off) as usize;
            let room = cap.saturating_sub(out.len());
            if let Some(new) = payload.get(skip..) {
                out.extend_from_slice(&new[..new.len().min(room)]);
            }
        }
    }

    fn stash(&mut self, seq: u32, payload: &[u8], cap: usize) {
        if self.pending.len() < 64
            && self.pending_bytes + payload.len() <= cap
            && !self
                .pending
                .iter()
                .any(|(s, p)| *s == seq && p.len() >= payload.len())
        {
            self.pending_bytes += payload.len();
            self.pending.push((seq, payload.to_vec()));
        }
    }

    fn flush(&mut self, out: &mut Vec<u8>, cap: usize) {
        if self.base.is_none() {
            return;
        }
        loop {
            let have = out.len() as i64;
            let ready = self
                .pending
                .iter()
                .position(|(s, _)| self.rel(*s).is_some_and(|o| o <= have));
            let Some(i) = ready else { break };
            let (seq, data) = self.pending.swap_remove(i);
            self.pending_bytes -= data.len();
            if out.len() < cap {
                self.deliver(seq, &data, out, cap);
            }
        }
        // Drop anything that can no longer fit.
        if out.len() >= cap {
            self.pending.clear();
            self.pending_bytes = 0;
        }
    }

    fn memory(&self) -> usize {
        self.pending_bytes
    }
}

#[derive(Debug)]
struct QuicState {
    /// Destination Connection IDs the client used: candidates for Initial keys.
    dcids: Vec<Vec<u8>>,
    /// CRYPTO streams by role: 0 = client, 1 = server.
    streams: [CryptoStream; 2],
    packets: u32,
    /// Initial packets that could not be decrypted yet (a server Initial
    /// seen before the client's), retried once a client Initial decrypts.
    deferred: Vec<(usize, Vec<u8>)>,
}

impl QuicState {
    fn new() -> Box<Self> {
        Box::new(Self {
            dcids: Vec::new(),
            streams: Default::default(),
            packets: 0,
            deferred: Vec::new(),
        })
    }
}

#[derive(Debug)]
enum Proto {
    Undetermined,
    Tls(Box<tls::Handshake>),
    Ssh,
    Quic(Box<QuicState>, Box<tls::Handshake>),
}

#[derive(Debug)]
struct Session {
    tcp: [TcpDir; 2],
    /// Contiguous stream bytes sent by each end.
    bufs: [Vec<u8>; 2],
    proto: Proto,
    saw_syn: bool,
    data_segments: u32,
    last: Option<Assessment>,
}

impl Session {
    fn new() -> Self {
        Self {
            tcp: [TcpDir::default(), TcpDir::default()],
            bufs: [Vec::new(), Vec::new()],
            proto: Proto::Undetermined,
            saw_syn: false,
            data_segments: 0,
            last: None,
        }
    }
}

#[derive(Debug)]
struct Flow {
    id: u64,
    transport: Transport,
    /// The two ends. Packet flows: canonical order. Flow-source flows:
    /// [local (unspecified address), remote].
    ends: [SocketAddr; 2],
    client: Option<usize>,
    evidence: ClientEvidence,
    remote_host: Option<String>,
    first_ms: u64,
    last_ms: u64,
    /// `None` once finished: a tombstone that swallows later packets.
    session: Option<Box<Session>>,
}

/// What one round of analysis concluded.
struct Outcome {
    update: Option<FindingUpdate>,
    done: bool,
}

impl Flow {
    fn watched(&self) -> bool {
        let ports = match self.transport {
            Transport::Tcp => WATCHED_TCP_PORTS,
            Transport::Udp => WATCHED_UDP_PORTS,
        };
        match self.client {
            Some(c) => ports.contains(&self.ends[1 - c].port()),
            None => self.ends.iter().any(|e| ports.contains(&e.port())),
        }
    }

    /// Client end by port when nothing better is known: the end on a
    /// watched port (else the lower port) is the server.
    fn guess_client(&mut self) -> usize {
        if let Some(c) = self.client {
            return c;
        }
        let ports = match self.transport {
            Transport::Tcp => WATCHED_TCP_PORTS,
            Transport::Udp => WATCHED_UDP_PORTS,
        };
        let w0 = ports.contains(&self.ends[0].port());
        let w1 = ports.contains(&self.ends[1].port());
        let server = if w0 != w1 {
            usize::from(w1)
        } else {
            usize::from(self.ends[1].port() < self.ends[0].port())
        };
        self.client = Some(1 - server);
        self.evidence = ClientEvidence::Ports;
        1 - server
    }

    fn set_client(&mut self, c: usize, evidence: ClientEvidence) {
        if self.client.is_none() || self.evidence == ClientEvidence::Ports {
            self.client = Some(c);
            self.evidence = evidence;
        }
    }

    fn make_update(&self, a: &Assessment, protocol: Protocol, now_ms: u64) -> FindingUpdate {
        let c = self.client.unwrap_or(0);
        let client = self.ends[c];
        let server = self.ends[1 - c];
        let probe_suggested = matches!(protocol, Protocol::Tls | Protocol::Quic)
            && a.version.as_deref() == Some("TLS 1.3")
            && a.auth.is_none();
        FindingUpdate {
            id: self.id,
            transport: self.transport,
            client,
            server,
            client_evidence: self.evidence,
            probe_suggested,
            finding: Finding {
                schema: crate::model::SCHEMA_VERSION,
                protocol,
                version: a.version.clone(),
                server_name: a.server_name.clone().or_else(|| self.remote_host.clone()),
                remote: server,
                local_port: client.port(),
                key_exchange: a.key_exchange.clone(),
                cipher: a.cipher.clone(),
                auth: a.auth.clone(),
                verdict: a.verdict,
                reasons: a.reasons.clone(),
                first_seen: self.first_ms,
                last_seen: now_ms,
                blame: a.blame,
            },
        }
    }

    /// Emit `a` if it differs from what was last emitted.
    fn emit(&mut self, a: Assessment, protocol: Protocol, now_ms: u64) -> Option<FindingUpdate> {
        let sess = self.session.as_mut()?;
        if sess.last.as_ref() == Some(&a) {
            return None;
        }
        sess.last = Some(a.clone());
        Some(self.make_update(&a, protocol, now_ms))
    }

    /// Re-examine a TCP flow's buffers after they grew.
    fn analyze_stream(&mut self, now_ms: u64, cap: usize) -> Outcome {
        let none = Outcome {
            update: None,
            done: false,
        };
        let Some(sess) = self.session.as_mut() else {
            return none;
        };
        if matches!(sess.proto, Proto::Undetermined) {
            // (is_tls, client end if the bytes say so), or None to wait.
            let mut decided: Option<(bool, Option<usize>)> = None;
            let mut opaque = false;
            for e in 0..2 {
                let buf = &sess.bufs[e];
                if buf.is_empty() {
                    continue;
                }
                match (tls::detect(buf), ssh::detect(buf)) {
                    (Some(1), _) => decided = Some((true, Some(e))),
                    (Some(2), _) => decided = Some((true, Some(1 - e))),
                    (_, Some(true)) => decided = Some((false, None)),
                    (Some(0), _) | (_, None) => {}
                    _ => opaque = true,
                }
                if decided.is_some() || opaque {
                    break;
                }
            }
            if opaque {
                // Neither TLS nor SSH.
                let saw_syn = sess.saw_syn;
                self.session = None;
                if self.watched() {
                    let reason = if saw_syn {
                        R_NOT_RECOGNISED
                    } else {
                        R_ALREADY_OPEN
                    };
                    let mut a = Assessment::unknown(reason);
                    a.server_name = self.remote_host.clone();
                    self.guess_client();
                    return Outcome {
                        update: Some(self.make_update(&a, Protocol::Tls, now_ms)),
                        done: true,
                    };
                }
                return Outcome {
                    update: None,
                    done: true,
                };
            }
            let Some((is_tls, client)) = decided else {
                return none;
            };
            if let Some(c) = client {
                self.set_client(c, ClientEvidence::Hello);
            }
            let Some(sess) = self.session.as_mut() else {
                return none;
            };
            sess.proto = if is_tls {
                Proto::Tls(Box::default())
            } else {
                Proto::Ssh
            };
        }
        let c = self.client.unwrap_or_else(|| self.guess_client());
        let Some(sess) = self.session.as_mut() else {
            return none;
        };
        let full = sess.bufs.iter().all(|b| b.len() >= cap);
        match &mut sess.proto {
            Proto::Tls(hs) => {
                hs.feed_client_records(&sess.bufs[c]);
                hs.feed_server_records(&sess.bufs[1 - c]);
                let not_tls = hs.server_status == Some(tls::StreamStatus::NotTls);
                let seen = hs.server_hello.is_some() || hs.hello_retry.is_some();
                let done = (hs.server_complete() && hs.client_hello.is_some()) || not_tls || full;
                let a = classify::classify_tls(hs);
                let update = if seen || done {
                    self.emit(a, Protocol::Tls, now_ms)
                } else {
                    None
                };
                Outcome { update, done }
            }
            Proto::Ssh => {
                let hs = ssh::Handshake {
                    client: ssh::Side::parse(&sess.bufs[c]),
                    server: ssh::Side::parse(&sess.bufs[1 - c]),
                };
                let done = hs.complete() || full;
                let a = classify::classify_ssh(&hs);
                let update = if hs.negotiated().is_some() || done {
                    self.emit(a, Protocol::Ssh, now_ms)
                } else {
                    None
                };
                Outcome { update, done }
            }
            _ => none,
        }
    }

    /// Process one UDP datagram sent by end `from`.
    fn on_datagram(
        &mut self,
        from: usize,
        datagram: &[u8],
        now_ms: u64,
        limits: &Limits,
    ) -> Outcome {
        let none = Outcome {
            update: None,
            done: false,
        };
        let known_role = self.client.map(|c| usize::from(from != c));
        let Some(sess) = self.session.as_mut() else {
            return none;
        };
        let Proto::Quic(q, hs) = &mut sess.proto else {
            return none;
        };
        let mut role_found = None;
        let mut queue: Vec<(usize, Vec<u8>)> = vec![(from, datagram.to_vec())];
        while let Some((from, datagram)) = queue.pop() {
            let mut undecrypted = false;
            for (hdr, pkt) in quic::long_packets(&datagram) {
                if !hdr.is_initial {
                    continue;
                }
                q.packets += 1;
                if q.packets > limits.max_quic_packets {
                    break;
                }
                let mut plain = None;
                if known_role != Some(1) {
                    let own = std::iter::once(hdr.dcid.to_vec());
                    for dcid in q.dcids.clone().into_iter().chain(own) {
                        let Some(keys) = quic::initial_keys(hdr.version, &dcid, false) else {
                            continue;
                        };
                        if let Some(p) = quic::decrypt_initial(pkt, &hdr, &keys) {
                            if !q.dcids.contains(&dcid) && q.dcids.len() < 4 {
                                q.dcids.push(dcid);
                            }
                            plain = Some((0usize, p));
                            break;
                        }
                    }
                }
                if plain.is_none() && known_role != Some(0) {
                    for dcid in &q.dcids {
                        let Some(keys) = quic::initial_keys(hdr.version, dcid, true) else {
                            continue;
                        };
                        if let Some(p) = quic::decrypt_initial(pkt, &hdr, &keys) {
                            plain = Some((1, p));
                            break;
                        }
                    }
                }
                let Some((role, payload)) = plain else {
                    undecrypted = true;
                    continue;
                };
                if role == 0 && !q.deferred.is_empty() {
                    queue.append(&mut q.deferred);
                }
                role_found = Some((role, from));
                let mut grew = false;
                for (off, data) in quic::crypto_frames(&payload) {
                    grew |= q.streams[role].insert(off, data);
                }
                if grew {
                    if role == 0 {
                        hs.feed_client_messages(q.streams[0].contiguous());
                    } else {
                        hs.feed_server_messages(q.streams[1].contiguous());
                    }
                }
            }
            if undecrypted && q.dcids.is_empty() && q.deferred.len() < 4 {
                q.deferred.push((from, datagram));
            }
        }
        let gave_up = q.packets > limits.max_quic_packets;
        let seen = hs.server_hello.is_some() || hs.hello_retry.is_some();
        let done = (hs.server_hello.is_some() && hs.client_hello.is_some()) || gave_up;
        let a = classify::classify_tls(hs);
        let has_client_hello = hs.client_hello.is_some();
        if let Some((role, from)) = role_found {
            let client = if role == 0 { from } else { 1 - from };
            self.set_client(client, ClientEvidence::Hello);
        }
        let update = if seen || (gave_up && has_client_hello) {
            self.emit(a, Protocol::Quic, now_ms)
        } else {
            None
        };
        Outcome { update, done }
    }

    /// The flow ends (closed, idle, evicted): report what is known if
    /// nothing was reported yet, then drop the buffers.
    fn finish(&mut self, now_ms: u64) -> Option<FindingUpdate> {
        let sess = self.session.take()?;
        if sess.last.is_some() {
            return None;
        }
        let watched = self.watched();
        let (a, protocol) = match &sess.proto {
            Proto::Tls(hs) => (classify::classify_tls(hs), Protocol::Tls),
            Proto::Quic(_, hs) if hs.client_hello.is_some() => {
                (classify::classify_tls(hs), Protocol::Quic)
            }
            Proto::Ssh => {
                let c = self.client.unwrap_or_else(|| self.guess_client());
                let hs = ssh::Handshake {
                    client: ssh::Side::parse(&sess.bufs[c]),
                    server: ssh::Side::parse(&sess.bufs[1 - c]),
                };
                (classify::classify_ssh(&hs), Protocol::Ssh)
            }
            Proto::Undetermined if watched && !sess.saw_syn && sess.data_segments > 0 => {
                (Assessment::unknown(R_ALREADY_OPEN), Protocol::Tls)
            }
            _ => return None,
        };
        self.guess_client();
        let mut a = a;
        if a.reasons.is_empty() {
            a.reasons.push(R_NO_REPLY.into());
        }
        Some(self.make_update(&a, protocol, now_ms))
    }

    fn memory(&self) -> usize {
        self.session.as_ref().map_or(0, |s| {
            let quic = match &s.proto {
                Proto::Quic(q, _) => q.streams.iter().map(CryptoStream::memory).sum(),
                _ => 0,
            };
            s.bufs.iter().map(Vec::capacity).sum::<usize>()
                + s.tcp.iter().map(TcpDir::memory).sum::<usize>()
                + quic
        })
    }
}

/// A parsed IP packet: transport, ends, TCP details and payload.
struct Packet<'a> {
    transport: Transport,
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    syn: bool,
    ack: bool,
    fin: bool,
    rst: bool,
    payload: &'a [u8],
}

fn parse_packet(p: &[u8]) -> Option<Packet<'_>> {
    let version = p.first()? >> 4;
    let (proto, src_ip, dst_ip, l4) = match version {
        4 => {
            let ihl = usize::from(p.first()? & 0x0f) * 4;
            let total = usize::from(u16::from_be_bytes([*p.get(2)?, *p.get(3)?]));
            let frag = u16::from_be_bytes([*p.get(6)?, *p.get(7)?]);
            if ihl < 20 || total < ihl || frag & 0x3fff != 0 {
                return None; // fragments (MF set or non-zero offset) are skipped
            }
            let src: [u8; 4] = p.get(12..16)?.try_into().ok()?;
            let dst: [u8; 4] = p.get(16..20)?.try_into().ok()?;
            let end = total.min(p.len());
            (
                *p.get(9)?,
                IpAddr::V4(Ipv4Addr::from(src)),
                IpAddr::V4(Ipv4Addr::from(dst)),
                p.get(ihl..end)?,
            )
        }
        6 => {
            let plen = usize::from(u16::from_be_bytes([*p.get(4)?, *p.get(5)?]));
            let src: [u8; 16] = p.get(8..24)?.try_into().ok()?;
            let dst: [u8; 16] = p.get(24..40)?.try_into().ok()?;
            let end = if plen == 0 {
                p.len()
            } else {
                (40 + plen).min(p.len())
            };
            let mut next = *p.get(6)?;
            let mut off = 40;
            for _ in 0..8 {
                match next {
                    0 | 43 | 60 => {
                        next = *p.get(off)?;
                        off += (usize::from(*p.get(off + 1)?) + 1) * 8;
                    }
                    44 => {
                        let fo = u16::from_be_bytes([*p.get(off + 2)?, *p.get(off + 3)?]);
                        if fo != 0 {
                            return None; // fragmented
                        }
                        next = *p.get(off)?;
                        off += 8;
                    }
                    51 => {
                        next = *p.get(off)?;
                        off += (usize::from(*p.get(off + 1)?) + 2) * 4;
                    }
                    _ => break,
                }
            }
            (
                next,
                IpAddr::V6(Ipv6Addr::from(src)),
                IpAddr::V6(Ipv6Addr::from(dst)),
                p.get(off..end)?,
            )
        }
        _ => return None,
    };
    let mut r = Reader::new(l4);
    let sport = r.u16()?;
    let dport = r.u16()?;
    let src = SocketAddr::new(src_ip, sport);
    let dst = SocketAddr::new(dst_ip, dport);
    match proto {
        6 => {
            let seq = r.u32()?;
            r.u32()?; // ack number
            let off = usize::from(r.u8()? >> 4) * 4;
            let flags = r.u8()?;
            if off < 20 {
                return None;
            }
            Some(Packet {
                transport: Transport::Tcp,
                src,
                dst,
                seq,
                syn: flags & 0x02 != 0,
                ack: flags & 0x10 != 0,
                fin: flags & 0x01 != 0,
                rst: flags & 0x04 != 0,
                payload: l4.get(off..)?,
            })
        }
        17 => {
            let len = usize::from(r.u16()?);
            let end = if len >= 8 {
                len.min(l4.len())
            } else {
                l4.len()
            };
            Some(Packet {
                transport: Transport::Udp,
                src,
                dst,
                seq: 0,
                syn: false,
                ack: false,
                fin: false,
                rst: false,
                payload: l4.get(8..end)?,
            })
        }
        _ => None,
    }
}

/// The first bytes of a TLS or SSH handshake stream.
fn is_stream_start(head: &[u8]) -> bool {
    matches!(tls::detect(head), Some(1 | 2)) || ssh::detect(head) == Some(true)
}

fn is_quic_initial(datagram: &[u8]) -> bool {
    quic::parse_long_header(datagram).is_some_and(|h| h.is_initial)
}

/// The tracker. Not thread-safe; feed it from one capture thread.
#[derive(Debug)]
pub struct Tracker {
    flows: HashMap<Key, Flow>,
    limits: Limits,
    next_id: u64,
    last_sweep_ms: u64,
}

impl Default for Tracker {
    fn default() -> Self {
        Self::new()
    }
}

/// Ids the tracker assigns to packet flows start here, so they do not
/// collide with small caller-chosen ids from `on_flow_data`.
const PACKET_ID_BASE: u64 = 1 << 62;

impl Tracker {
    /// A tracker with default [`Limits`].
    pub fn new() -> Self {
        Self::with_limits(Limits::default())
    }

    pub fn with_limits(limits: Limits) -> Self {
        Self {
            flows: HashMap::new(),
            limits,
            next_id: PACKET_ID_BASE,
            last_sweep_ms: 0,
        }
    }

    /// Number of flows currently remembered (active and finished).
    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }

    /// Approximate bytes held in reassembly buffers.
    pub fn buffered_bytes(&self) -> usize {
        self.flows.values().map(Flow::memory).sum()
    }

    /// Feed one raw IP packet (starting at the IPv4/IPv6 header) seen at
    /// `now`. Returns new or changed findings. Malformed, fragmented and
    /// non-TCP/UDP packets are ignored.
    pub fn on_packet(&mut self, packet: &[u8], now: SystemTime) -> Vec<FindingUpdate> {
        let now_ms = unix_ms(now);
        let mut out = self.maybe_sweep(now_ms);
        let Some(p) = parse_packet(packet) else {
            return out;
        };
        let (a, b) = if (p.src.ip(), p.src.port()) <= (p.dst.ip(), p.dst.port()) {
            (p.src, p.dst)
        } else {
            (p.dst, p.src)
        };
        let key = Key::Packet {
            transport: p.transport,
            a,
            b,
        };
        let from = usize::from(p.src != a);

        let fresh_syn = p.transport == Transport::Tcp && p.syn && !p.ack;
        let exists = match self.flows.get(&key) {
            Some(f) => !(fresh_syn && f.session.is_none()), // new connection reusing the 4-tuple
            None => false,
        };
        if !exists {
            let wanted = match p.transport {
                Transport::Tcp => !p.rst && (p.syn || !p.payload.is_empty()),
                Transport::Udp => {
                    is_quic_initial(p.payload)
                        || WATCHED_UDP_PORTS.contains(&p.dst.port())
                            && quic::looks_like_quic(p.payload)
                }
            };
            if !wanted {
                return out;
            }
            out.extend(self.make_room(now_ms));
            let id = self.next_id;
            self.next_id += 1;
            let proto = if p.transport == Transport::Udp && is_quic_initial(p.payload) {
                Proto::Quic(QuicState::new(), Box::default())
            } else {
                Proto::Undetermined
            };
            let mut session = Box::new(Session::new());
            session.proto = proto;
            let flow = Flow {
                id,
                transport: p.transport,
                ends: [a, b],
                client: None,
                evidence: ClientEvidence::Ports,
                remote_host: None,
                first_ms: now_ms,
                last_ms: now_ms,
                session: Some(session),
            };
            self.flows.insert(key.clone(), flow);
        }
        let limits = self.limits.clone();
        let Some(flow) = self.flows.get_mut(&key) else {
            return out;
        };
        flow.last_ms = now_ms;
        let Some(sess) = flow.session.as_mut() else {
            return out;
        };

        let outcome = match p.transport {
            Transport::Udp => {
                if matches!(sess.proto, Proto::Quic(..)) {
                    flow.on_datagram(from, p.payload, now_ms, &limits)
                } else {
                    // Short-header QUIC on a watched port: already open.
                    flow.guess_client();
                    let a = Assessment::unknown(R_ALREADY_OPEN);
                    let u = flow.make_update(&a, Protocol::Quic, now_ms);
                    Outcome {
                        update: Some(u),
                        done: true,
                    }
                }
            }
            Transport::Tcp => {
                if p.syn {
                    sess.saw_syn = true;
                    let client = if p.ack { 1 - from } else { from };
                    flow.client = Some(client);
                    flow.evidence = ClientEvidence::Syn;
                }
                let Some(sess) = flow.session.as_mut() else {
                    return out;
                };
                if !p.payload.is_empty() {
                    sess.data_segments = sess.data_segments.saturating_add(1);
                }
                let before = sess.bufs[from].len();
                let (tcp, bufs) = (&mut sess.tcp[from], &mut sess.bufs[from]);
                tcp.on_segment(p.seq, p.syn, p.payload, bufs, limits.dir_cap);
                if p.fin {
                    tcp.fin = true;
                }
                let grew = sess.bufs[from].len() > before;
                let undetermined = matches!(sess.proto, Proto::Undetermined);
                let stuck = undetermined
                    && !sess.saw_syn
                    && sess.tcp.iter().all(|t| t.base.is_none())
                    && sess.data_segments >= limits.max_unrecognised_segments;
                let closed = p.rst || sess.tcp.iter().all(|t| t.fin);
                let mut outcome = if grew {
                    flow.analyze_stream(now_ms, limits.dir_cap)
                } else {
                    Outcome {
                        update: None,
                        done: false,
                    }
                };
                if outcome.update.is_none() && (stuck || closed) && !outcome.done {
                    outcome = Outcome {
                        update: flow.finish(now_ms),
                        done: true,
                    };
                }
                outcome
            }
        };
        if let Some(u) = outcome.update {
            out.push(u);
        }
        if outcome.done
            && let Some(f) = self.flows.get_mut(&key)
        {
            f.session = None;
        }
        out
    }

    /// Feed bytes of a flow from a flow-level source: an in-order TCP stream
    /// chunk, or one UDP datagram payload. `Outbound` is client to server.
    pub fn on_flow_data(
        &mut self,
        key: &FlowKey,
        dir: Direction,
        bytes: &[u8],
        now: SystemTime,
    ) -> Vec<FindingUpdate> {
        let now_ms = unix_ms(now);
        let mut out = self.maybe_sweep(now_ms);
        let k = Key::External(key.id);
        if !self.flows.contains_key(&k) {
            if key.transport == Transport::Udp && !is_quic_initial(bytes) {
                // Only QUIC handshakes are of interest on UDP.
                if !(dir == Direction::Outbound
                    && WATCHED_UDP_PORTS.contains(&key.remote.port())
                    && quic::looks_like_quic(bytes))
                {
                    return out;
                }
            }
            out.extend(self.make_room(now_ms));
            let local_ip = match key.remote {
                SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            };
            let mut session = Box::new(Session::new());
            session.saw_syn = true; // the source saw the connection open
            if key.transport == Transport::Udp && is_quic_initial(bytes) {
                session.proto = Proto::Quic(QuicState::new(), Box::default());
            }
            self.flows.insert(
                k.clone(),
                Flow {
                    id: key.id,
                    transport: key.transport,
                    ends: [SocketAddr::new(local_ip, key.local_port), key.remote],
                    client: Some(0),
                    evidence: ClientEvidence::Declared,
                    remote_host: key.remote_host.clone(),
                    first_ms: now_ms,
                    last_ms: now_ms,
                    session: Some(session),
                },
            );
        }
        let limits = self.limits.clone();
        let Some(flow) = self.flows.get_mut(&k) else {
            return out;
        };
        flow.last_ms = now_ms;
        let from = usize::from(dir == Direction::Inbound);
        let Some(sess) = flow.session.as_mut() else {
            return out;
        };
        let outcome = match key.transport {
            Transport::Udp => {
                if matches!(sess.proto, Proto::Quic(..)) {
                    flow.on_datagram(from, bytes, now_ms, &limits)
                } else {
                    let a = Assessment::unknown(R_ALREADY_OPEN);
                    Outcome {
                        update: Some(flow.make_update(&a, Protocol::Quic, now_ms)),
                        done: true,
                    }
                }
            }
            Transport::Tcp => {
                let buf = &mut sess.bufs[from];
                let room = limits.dir_cap.saturating_sub(buf.len());
                if room == 0 || bytes.is_empty() {
                    Outcome {
                        update: None,
                        done: false,
                    }
                } else {
                    buf.extend_from_slice(&bytes[..bytes.len().min(room)]);
                    sess.data_segments = sess.data_segments.saturating_add(1);
                    flow.analyze_stream(now_ms, limits.dir_cap)
                }
            }
        };
        if let Some(u) = outcome.update {
            out.push(u);
        }
        if outcome.done
            && let Some(f) = self.flows.get_mut(&k)
        {
            f.session = None;
        }
        out
    }

    /// True when flow `id` (from `on_flow_data`) needs no more bytes: it was
    /// classified, given up on, or is not tracked. A flow-level source can
    /// stop delivering data for it (it should still call `flow_closed`).
    pub fn is_done(&self, id: u64) -> bool {
        self.flows
            .get(&Key::External(id))
            .is_none_or(|f| f.session.is_none())
    }

    /// The flow-level source reports that flow `id` ended. Returns a final
    /// `Unknown` finding if the handshake was never classified.
    pub fn flow_closed(&mut self, id: u64, now: SystemTime) -> Vec<FindingUpdate> {
        let now_ms = unix_ms(now);
        let mut out = Vec::new();
        if let Some(mut f) = self.flows.remove(&Key::External(id))
            && let Some(u) = f.finish(now_ms)
        {
            out.push(u);
        }
        out
    }

    /// Give up on idle handshakes and forget old tombstones. `on_packet`
    /// calls this every few seconds; call it from a timer when traffic is
    /// quiet so pending `Unknown` findings still appear.
    pub fn expire(&mut self, now: SystemTime) -> Vec<FindingUpdate> {
        self.sweep(unix_ms(now))
    }

    fn maybe_sweep(&mut self, now_ms: u64) -> Vec<FindingUpdate> {
        if now_ms.saturating_sub(self.last_sweep_ms) >= 5_000 {
            self.sweep(now_ms)
        } else {
            Vec::new()
        }
    }

    fn sweep(&mut self, now_ms: u64) -> Vec<FindingUpdate> {
        self.last_sweep_ms = now_ms;
        let mut out = Vec::new();
        let limits = &self.limits;
        self.flows.retain(|_, f| {
            let idle = now_ms.saturating_sub(f.last_ms);
            if f.session.is_some() {
                if idle >= limits.idle_timeout_ms {
                    out.extend(f.finish(now_ms));
                }
                true
            } else {
                idle < limits.done_timeout_ms
            }
        });
        out
    }

    /// Keep within `max_flows` / `max_active` before adding a flow.
    fn make_room(&mut self, now_ms: u64) -> Vec<FindingUpdate> {
        let mut out = Vec::new();
        if self.flows.len() >= self.limits.max_flows {
            let victim = self
                .flows
                .iter()
                .min_by_key(|(_, f)| (f.session.is_some(), f.last_ms))
                .map(|(k, _)| k.clone());
            if let Some(mut f) = victim.and_then(|k| self.flows.remove(&k)) {
                out.extend(f.finish(now_ms));
            }
        }
        let active = self.flows.values().filter(|f| f.session.is_some()).count();
        if active >= self.limits.max_active
            && let Some(f) = self
                .flows
                .values_mut()
                .filter(|f| f.session.is_some())
                .min_by_key(|f| f.last_ms)
        {
            out.extend(f.finish(now_ms));
        }
        out
    }
}

#[cfg(test)]
mod tests;
