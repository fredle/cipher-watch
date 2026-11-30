//! Which process owns a connection: parsing of the owner tables that
//! `GetExtendedTcpTable` / `GetExtendedUdpTable` fill in, and a cache of
//! recent rows so short-lived connections can still be attributed after
//! they left the table. Plain functions, unit-tested on any OS.
//!
//! Table layouts (iphlpapi, `windows-sys` 0.61; all fields 4-byte aligned,
//! so rows start right after the `dwNumEntries` count at offset 4):
//! - `MIB_TCPROW_OWNER_PID`: state, local addr, local port, remote addr,
//!   remote port, pid - 6 x u32 = 24 bytes.
//! - `MIB_TCP6ROW_OWNER_PID`: local addr [16], local scope, local port,
//!   remote addr [16], remote scope, remote port, state, pid = 56 bytes.
//! - `MIB_UDPROW_OWNER_PID`: local addr, local port, pid = 12 bytes.
//! - `MIB_UDP6ROW_OWNER_PID`: local addr [16], local scope, local port,
//!   pid = 28 bytes.
//!
//! Addresses are in network byte order in memory. Ports are a DWORD whose
//! first two bytes in memory are the port in network byte order. Counts,
//! states and pids are native (little-endian) DWORDs.

use cipher_watch_engine::model::Transport;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const TCP4_ROW: usize = 24;
pub const TCP6_ROW: usize = 56;
pub const UDP4_ROW: usize = 12;
pub const UDP6_ROW: usize = 28;
/// `MIB_TCP_STATE_LISTEN`.
const TCP_LISTEN: u32 = 2;

/// One row of an owner table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerRow {
    pub transport: Transport,
    pub local: SocketAddr,
    /// The remote end of an established TCP connection; `None` for UDP and
    /// listening sockets.
    pub remote: Option<SocketAddr>,
    pub pid: u32,
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn port_at(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

fn v4_at(b: &[u8], off: usize) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(b[off], b[off + 1], b[off + 2], b[off + 3]))
}

fn v6_at(b: &[u8], off: usize) -> IpAddr {
    let mut a = [0u8; 16];
    a.copy_from_slice(&b[off..off + 16]);
    IpAddr::V6(Ipv6Addr::from(a))
}

/// The rows of a table buffer, never trusting the count beyond the buffer.
fn rows(buf: &[u8], row: usize) -> impl Iterator<Item = &[u8]> {
    let count = if buf.len() >= 4 {
        u32_at(buf, 0) as usize
    } else {
        0
    };
    let fit = buf.len().saturating_sub(4) / row;
    buf.get(4..)
        .unwrap_or(&[])
        .chunks_exact(row)
        .take(count.min(fit))
}

/// Parse a `MIB_TCPTABLE_OWNER_PID` buffer.
pub fn parse_tcp4(buf: &[u8]) -> Vec<OwnerRow> {
    rows(buf, TCP4_ROW)
        .map(|r| {
            let state = u32_at(r, 0);
            let local = SocketAddr::new(v4_at(r, 4), port_at(r, 8));
            let remote = SocketAddr::new(v4_at(r, 12), port_at(r, 16));
            OwnerRow {
                transport: Transport::Tcp,
                local,
                remote: (state != TCP_LISTEN).then_some(remote),
                pid: u32_at(r, 20),
            }
        })
        .collect()
}

/// Parse a `MIB_TCP6TABLE_OWNER_PID` buffer.
pub fn parse_tcp6(buf: &[u8]) -> Vec<OwnerRow> {
    rows(buf, TCP6_ROW)
        .map(|r| {
            let local = SocketAddr::new(v6_at(r, 0), port_at(r, 20));
            let remote = SocketAddr::new(v6_at(r, 24), port_at(r, 44));
            let state = u32_at(r, 48);
            OwnerRow {
                transport: Transport::Tcp,
                local,
                remote: (state != TCP_LISTEN).then_some(remote),
                pid: u32_at(r, 52),
            }
        })
        .collect()
}

/// Parse a `MIB_UDPTABLE_OWNER_PID` buffer.
pub fn parse_udp4(buf: &[u8]) -> Vec<OwnerRow> {
    rows(buf, UDP4_ROW)
        .map(|r| OwnerRow {
            transport: Transport::Udp,
            local: SocketAddr::new(v4_at(r, 0), port_at(r, 4)),
            remote: None,
            pid: u32_at(r, 8),
        })
        .collect()
}

/// Parse a `MIB_UDP6TABLE_OWNER_PID` buffer.
pub fn parse_udp6(buf: &[u8]) -> Vec<OwnerRow> {
    rows(buf, UDP6_ROW)
        .map(|r| OwnerRow {
            transport: Transport::Udp,
            local: SocketAddr::new(v6_at(r, 0), port_at(r, 20)),
            remote: None,
            pid: u32_at(r, 24),
        })
        .collect()
}

/// IPv4-mapped IPv6 addresses (dual-stack sockets) compare as IPv4.
fn canon(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

fn canon_sa(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(canon(a.ip()), a.port())
}

#[derive(Clone, Debug)]
struct Entry {
    local_ip: IpAddr,
    remote: Option<SocketAddr>,
    pid: u32,
    first_ms: u64,
    last_ms: u64,
}

/// Recent owner rows keyed by (transport, local port), remembered for
/// `ttl_ms` after they were last listed. A port that is reused by another
/// process gets a second entry; lookups prefer an exact 4-tuple match,
/// then the most recently listed owner.
pub struct OwnerCache {
    map: HashMap<(Transport, u16), Vec<Entry>>,
    ttl_ms: u64,
    entries: usize,
}

/// Rows remembered at most; beyond this the oldest are dropped first.
const MAX_ENTRIES: usize = 65_536;
/// Rows remembered per (transport, local port), e.g. a busy local server
/// port; the least recently listed is dropped first.
const MAX_PER_PORT: usize = 64;

impl OwnerCache {
    pub fn new(ttl_ms: u64) -> Self {
        Self {
            map: HashMap::new(),
            ttl_ms,
            entries: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.entries
    }

    pub fn is_empty(&self) -> bool {
        self.entries == 0
    }

    /// Fold in one table snapshot taken at `now_ms`. Rows owned by pid 0
    /// (TIME_WAIT and other kernel-held states) are skipped: they would
    /// otherwise replace the real owner of a connection that just closed.
    pub fn ingest(&mut self, rows: impl IntoIterator<Item = OwnerRow>, now_ms: u64) {
        for r in rows {
            if r.pid == 0 {
                continue;
            }
            let local_ip = canon(r.local.ip());
            let remote = r.remote.map(canon_sa);
            let list = self.map.entry((r.transport, r.local.port())).or_default();
            match list
                .iter_mut()
                .find(|e| e.local_ip == local_ip && e.remote == remote && e.pid == r.pid)
            {
                Some(e) => e.last_ms = now_ms,
                None => {
                    if list.len() >= MAX_PER_PORT
                        && let Some(oldest) = (0..list.len()).min_by_key(|&i| list[i].last_ms)
                    {
                        list.swap_remove(oldest);
                        self.entries -= 1;
                    }
                    list.push(Entry {
                        local_ip,
                        remote,
                        pid: r.pid,
                        first_ms: now_ms,
                        last_ms: now_ms,
                    });
                    self.entries += 1;
                }
            }
        }
        if self.entries > MAX_ENTRIES {
            self.trim(now_ms);
        }
    }

    /// Forget rows not listed for `ttl_ms`.
    pub fn expire(&mut self, now_ms: u64) {
        let ttl = self.ttl_ms;
        let mut n = 0;
        self.map.retain(|_, list| {
            list.retain(|e| now_ms.saturating_sub(e.last_ms) < ttl);
            n += list.len();
            !list.is_empty()
        });
        self.entries = n;
    }

    fn trim(&mut self, now_ms: u64) {
        self.expire(now_ms);
        if self.entries <= MAX_ENTRIES {
            return;
        }
        let mut ages: Vec<u64> = self.map.values().flatten().map(|e| e.last_ms).collect();
        ages.sort_unstable();
        let cut = ages[self.entries - MAX_ENTRIES * 3 / 4];
        let mut n = 0;
        self.map.retain(|_, list| {
            list.retain(|e| e.last_ms > cut);
            n += list.len();
            !list.is_empty()
        });
        self.entries = n;
    }

    /// The pid owning the local end `local` of a connection to `remote`.
    pub fn lookup(
        &self,
        transport: Transport,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Option<u32> {
        let list = self.map.get(&(transport, local.port()))?;
        let lip = canon(local.ip());
        let remote = canon_sa(remote);
        list.iter()
            .filter_map(|e| {
                let local_score = if e.local_ip == lip {
                    2
                } else if e.local_ip.is_unspecified() {
                    1
                } else {
                    return None;
                };
                let remote_score = match e.remote {
                    Some(r) if r == remote => 2,
                    None => 1,    // UDP, or a listening TCP socket
                    Some(_) => 0, // same port, other connection: weak
                };
                Some(((remote_score, local_score, e.last_ms, e.first_ms), e.pid))
            })
            .max_by_key(|(score, _)| *score)
            .map(|(_, pid)| pid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn port_dword(p: u16) -> [u8; 4] {
        let b = p.to_be_bytes();
        [b[0], b[1], 0, 0]
    }

    fn table(rows: &[Vec<u8>]) -> Vec<u8> {
        let mut v = (rows.len() as u32).to_ne_bytes().to_vec();
        for r in rows {
            v.extend_from_slice(r);
        }
        v
    }

    fn tcp4_row(state: u32, local: &str, remote: &str, pid: u32) -> Vec<u8> {
        let (l, r) = (sa(local), sa(remote));
        let ip4 = |a: SocketAddr| match a.ip() {
            IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut v = state.to_ne_bytes().to_vec();
        v.extend_from_slice(&ip4(l));
        v.extend_from_slice(&port_dword(l.port()));
        v.extend_from_slice(&ip4(r));
        v.extend_from_slice(&port_dword(r.port()));
        v.extend_from_slice(&pid.to_ne_bytes());
        assert_eq!(v.len(), TCP4_ROW);
        v
    }

    fn ip6(a: SocketAddr) -> [u8; 16] {
        match a.ip() {
            IpAddr::V6(v) => v.octets(),
            _ => unreachable!(),
        }
    }

    fn tcp6_row(state: u32, local: &str, remote: &str, pid: u32) -> Vec<u8> {
        let (l, r) = (sa(local), sa(remote));
        let mut v = ip6(l).to_vec();
        v.extend_from_slice(&3u32.to_ne_bytes()); // scope
        v.extend_from_slice(&port_dword(l.port()));
        v.extend_from_slice(&ip6(r));
        v.extend_from_slice(&0u32.to_ne_bytes());
        v.extend_from_slice(&port_dword(r.port()));
        v.extend_from_slice(&state.to_ne_bytes());
        v.extend_from_slice(&pid.to_ne_bytes());
        assert_eq!(v.len(), TCP6_ROW);
        v
    }

    #[test]
    fn parses_tcp4_table() {
        let buf = table(&[
            tcp4_row(5, "192.168.1.10:50123", "93.184.216.34:443", 4242),
            tcp4_row(TCP_LISTEN, "0.0.0.0:135", "0.0.0.0:0", 1000),
        ]);
        let rows = parse_tcp4(&buf);
        assert_eq!(
            rows,
            vec![
                OwnerRow {
                    transport: Transport::Tcp,
                    local: sa("192.168.1.10:50123"),
                    remote: Some(sa("93.184.216.34:443")),
                    pid: 4242
                },
                OwnerRow {
                    transport: Transport::Tcp,
                    local: sa("0.0.0.0:135"),
                    remote: None,
                    pid: 1000
                },
            ]
        );
    }

    #[test]
    fn parses_tcp6_table() {
        let buf = table(&[tcp6_row(
            5,
            "[2001:db8::10]:50000",
            "[2606:4700::1]:443",
            77,
        )]);
        let rows = parse_tcp6(&buf);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].local, sa("[2001:db8::10]:50000"));
        assert_eq!(rows[0].remote, Some(sa("[2606:4700::1]:443")));
        assert_eq!(rows[0].pid, 77);
    }

    #[test]
    fn parses_udp_tables() {
        let mut r4 = vec![0, 0, 0, 0];
        r4.extend_from_slice(&port_dword(5353));
        r4.extend_from_slice(&9u32.to_ne_bytes());
        let rows = parse_udp4(&table(&[r4]));
        assert_eq!(rows[0].local, sa("0.0.0.0:5353"));
        assert_eq!(rows[0].pid, 9);
        assert_eq!(rows[0].transport, Transport::Udp);

        let mut r6 = ip6(sa("[2001:db8::10]:0")).to_vec();
        r6.extend_from_slice(&0u32.to_ne_bytes());
        r6.extend_from_slice(&port_dword(61000));
        r6.extend_from_slice(&12u32.to_ne_bytes());
        assert_eq!(r6.len(), UDP6_ROW);
        let rows = parse_udp6(&table(&[r6]));
        assert_eq!(rows[0].local, sa("[2001:db8::10]:61000"));
        assert_eq!(rows[0].pid, 12);
    }

    #[test]
    fn truncated_or_lying_tables_are_safe() {
        assert!(parse_tcp4(&[]).is_empty());
        assert!(parse_tcp4(&[1, 0]).is_empty());
        let mut buf = table(&[tcp4_row(5, "1.2.3.4:1", "5.6.7.8:2", 1)]);
        buf[0] = 200; // claims 200 rows
        assert_eq!(parse_tcp4(&buf).len(), 1);
        buf.truncate(10);
        assert!(parse_tcp4(&buf).is_empty());
    }

    fn row(t: Transport, local: &str, remote: Option<&str>, pid: u32) -> OwnerRow {
        OwnerRow {
            transport: t,
            local: sa(local),
            remote: remote.map(sa),
            pid,
        }
    }

    #[test]
    fn exact_tcp_match_wins_and_survives_the_row_leaving() {
        let mut c = OwnerCache::new(60_000);
        c.ingest(
            [row(
                Transport::Tcp,
                "10.0.0.2:50000",
                Some("1.1.1.1:443"),
                100,
            )],
            0,
        );
        // Connection closed: it is gone from the next snapshots.
        c.ingest([], 1000);
        assert_eq!(
            c.lookup(Transport::Tcp, sa("10.0.0.2:50000"), sa("1.1.1.1:443")),
            Some(100)
        );
    }

    #[test]
    fn port_reuse_prefers_the_matching_remote_then_the_newest() {
        let mut c = OwnerCache::new(60_000);
        c.ingest(
            [row(
                Transport::Tcp,
                "10.0.0.2:50000",
                Some("1.1.1.1:443"),
                100,
            )],
            0,
        );
        c.ingest(
            [row(
                Transport::Tcp,
                "10.0.0.2:50000",
                Some("8.8.8.8:443"),
                200,
            )],
            5000,
        );
        assert_eq!(
            c.lookup(Transport::Tcp, sa("10.0.0.2:50000"), sa("1.1.1.1:443")),
            Some(100)
        );
        assert_eq!(
            c.lookup(Transport::Tcp, sa("10.0.0.2:50000"), sa("8.8.8.8:443")),
            Some(200)
        );
        // Unknown remote on that port: the most recent owner.
        assert_eq!(
            c.lookup(Transport::Tcp, sa("10.0.0.2:50000"), sa("9.9.9.9:443")),
            Some(200)
        );
        // UDP port reuse: newest wins.
        c.ingest([row(Transport::Udp, "0.0.0.0:60000", None, 7)], 0);
        c.ingest([row(Transport::Udp, "0.0.0.0:60000", None, 8)], 10);
        assert_eq!(
            c.lookup(Transport::Udp, sa("10.0.0.2:60000"), sa("1.1.1.1:443")),
            Some(8)
        );
    }

    #[test]
    fn specific_local_address_beats_wildcard_and_mismatch_is_excluded() {
        let mut c = OwnerCache::new(60_000);
        c.ingest(
            [
                row(Transport::Udp, "0.0.0.0:5000", None, 1),
                row(Transport::Udp, "10.0.0.2:5000", None, 2),
                row(Transport::Udp, "10.0.0.9:6000", None, 3),
            ],
            0,
        );
        assert_eq!(
            c.lookup(Transport::Udp, sa("10.0.0.2:5000"), sa("1.1.1.1:443")),
            Some(2)
        );
        assert_eq!(
            c.lookup(Transport::Udp, sa("10.0.0.3:5000"), sa("1.1.1.1:443")),
            Some(1)
        );
        assert_eq!(
            c.lookup(Transport::Udp, sa("10.0.0.2:6000"), sa("1.1.1.1:443")),
            None
        );
        assert_eq!(
            c.lookup(Transport::Tcp, sa("10.0.0.2:5000"), sa("1.1.1.1:443")),
            None
        );
    }

    #[test]
    fn pid_zero_rows_do_not_overwrite_the_owner() {
        let mut c = OwnerCache::new(60_000);
        c.ingest(
            [row(
                Transport::Tcp,
                "10.0.0.2:50000",
                Some("1.1.1.1:443"),
                100,
            )],
            0,
        );
        c.ingest(
            [row(
                Transport::Tcp,
                "10.0.0.2:50000",
                Some("1.1.1.1:443"),
                0,
            )],
            10,
        );
        assert_eq!(
            c.lookup(Transport::Tcp, sa("10.0.0.2:50000"), sa("1.1.1.1:443")),
            Some(100)
        );
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn dual_stack_mapped_addresses_match_ipv4() {
        let mut c = OwnerCache::new(60_000);
        c.ingest(
            [row(
                Transport::Tcp,
                "[::ffff:10.0.0.2]:50000",
                Some("[::ffff:1.1.1.1]:443"),
                5,
            )],
            0,
        );
        assert_eq!(
            c.lookup(Transport::Tcp, sa("10.0.0.2:50000"), sa("1.1.1.1:443")),
            Some(5)
        );
    }

    #[test]
    fn rows_expire_after_ttl_and_refresh_keeps_them() {
        let mut c = OwnerCache::new(1000);
        let r = row(Transport::Tcp, "10.0.0.2:1", Some("1.1.1.1:443"), 9);
        c.ingest([r], 0);
        c.ingest([r], 900);
        c.expire(1500);
        assert_eq!(c.len(), 1);
        c.expire(1900);
        assert_eq!(c.len(), 0);
        assert_eq!(
            c.lookup(Transport::Tcp, sa("10.0.0.2:1"), sa("1.1.1.1:443")),
            None
        );
    }

    #[test]
    fn cache_is_bounded() {
        let mut c = OwnerCache::new(u64::MAX);
        // Many local addresses on one port: capped per port.
        for i in 0..200u32 {
            let r = OwnerRow {
                transport: Transport::Tcp,
                local: SocketAddr::new(IpAddr::V4(Ipv4Addr::from(i)), 1),
                remote: None,
                pid: i + 1,
            };
            c.ingest([r], u64::from(i));
        }
        assert_eq!(c.len(), MAX_PER_PORT);
        // The newest survive.
        assert_eq!(
            c.lookup(
                Transport::Tcp,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::from(199)), 1),
                sa("1.1.1.1:1")
            ),
            Some(200)
        );
        // Many ports and remotes: capped overall.
        let mut c = OwnerCache::new(u64::MAX);
        for i in 0..(MAX_ENTRIES as u32 + 10) {
            let r = OwnerRow {
                transport: Transport::Udp,
                local: SocketAddr::new(IpAddr::V4(Ipv4Addr::from(i >> 16)), i as u16),
                remote: None,
                pid: 1,
            };
            c.ingest([r], u64::from(i));
        }
        assert!(c.len() <= MAX_ENTRIES);
    }
}
