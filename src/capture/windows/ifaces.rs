//! Which capture sockets to have open. `SIO_RCVALL` delivers every packet
//! that passes through the *interface* the socket is bound to, so one
//! socket per (interface, IP version) is enough; binding one per address
//! would deliver each packet several times on interfaces with many IPv6
//! addresses. Plain functions, unit-tested on any OS.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

/// One unicast address of an adapter, as `GetAdaptersAddresses` lists it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IfAddr {
    pub if_index: u32,
    pub addr: IpAddr,
    /// IPv6 scope id (needed to bind a link-local address).
    pub scope_id: u32,
    /// Duplicate address detection finished (`IpDadStatePreferred`);
    /// tentative addresses cannot be bound yet.
    pub preferred: bool,
    pub loopback: bool,
    pub up: bool,
}

/// A capture socket's identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SockKey {
    pub if_index: u32,
    pub v6: bool,
}

/// The address a capture socket binds to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BindAddr {
    pub ip: IpAddr,
    pub scope_id: u32,
}

fn usable(a: &IfAddr) -> bool {
    a.up && !a.loopback
        && !a.addr.is_unspecified()
        && !a.addr.is_loopback()
        && !a.addr.is_multicast()
}

/// Higher is better: settled addresses, then global over link-local
/// (IPv6 fe80::/10, IPv4 169.254/16).
fn rank(a: &IfAddr) -> (bool, bool) {
    let link_local = match a.addr {
        IpAddr::V4(v) => v.is_link_local(),
        IpAddr::V6(v) => v.segments()[0] & 0xffc0 == 0xfe80,
    };
    (a.preferred, !link_local)
}

/// The socket to have per (interface, IP version). An address already in
/// use is kept while it is still listed and usable, so temporary IPv6
/// addresses rotating do not churn sockets; otherwise the best-ranked
/// address wins, ties broken by the lowest address for stability.
pub fn plan(addrs: &[IfAddr], current: &HashMap<SockKey, BindAddr>) -> BTreeMap<SockKey, BindAddr> {
    let mut best: BTreeMap<SockKey, &IfAddr> = BTreeMap::new();
    for a in addrs.iter().filter(|a| usable(a)) {
        let key = SockKey {
            if_index: a.if_index,
            v6: a.addr.is_ipv6(),
        };
        if current.get(&key).is_some_and(|b| b.ip == a.addr) && a.preferred {
            best.insert(key, a);
            continue;
        }
        match best.get(&key) {
            Some(b) if current.get(&key).is_some_and(|c| c.ip == b.addr) && b.preferred => {}
            Some(b)
                if (rank(b), std::cmp::Reverse(b.addr)) >= (rank(a), std::cmp::Reverse(a.addr)) => {
            }
            _ => {
                best.insert(key, a);
            }
        }
    }
    best.into_iter()
        .map(|(k, a)| {
            (
                k,
                BindAddr {
                    ip: a.addr,
                    scope_id: a.scope_id,
                },
            )
        })
        .collect()
}

/// Every address of this PC (for telling its own traffic from other
/// machines' on a promiscuous adapter). Loopback included: harmless.
pub fn local_ips(addrs: &[IfAddr]) -> Vec<IpAddr> {
    let mut v: Vec<IpAddr> = addrs.iter().map(|a| a.addr).collect();
    v.sort();
    v.dedup();
    v
}

/// Retry delay after an interface's socket failed to open or died:
/// 2 s doubling to at most 60 s.
pub fn next_backoff(prev: Option<std::time::Duration>) -> std::time::Duration {
    use std::time::Duration;
    match prev {
        None => Duration::from_secs(2),
        Some(d) => (d * 2).min(Duration::from_secs(60)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(if_index: u32, addr: &str) -> IfAddr {
        IfAddr {
            if_index,
            addr: addr.parse().unwrap(),
            scope_id: if_index,
            preferred: true,
            loopback: false,
            up: true,
        }
    }

    fn key(if_index: u32, v6: bool) -> SockKey {
        SockKey { if_index, v6 }
    }

    #[test]
    fn one_socket_per_interface_and_family() {
        let addrs = [
            a(7, "192.168.1.10"),
            a(7, "fe80::1"),
            a(7, "2001:db8::aaaa"),
            a(7, "2001:db8::1"),
            a(9, "10.8.0.2"), // VPN
            IfAddr {
                loopback: true,
                ..a(1, "127.0.0.1")
            },
            IfAddr {
                up: false,
                ..a(12, "172.16.0.5")
            },
        ];
        let p = plan(&addrs, &HashMap::new());
        assert_eq!(p.len(), 3);
        assert_eq!(
            p[&key(7, false)].ip,
            "192.168.1.10".parse::<IpAddr>().unwrap()
        );
        // Global beats link-local; lowest address breaks the tie.
        assert_eq!(
            p[&key(7, true)].ip,
            "2001:db8::1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(p[&key(9, false)].ip, "10.8.0.2".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn link_local_only_interface_keeps_its_scope() {
        let p = plan(&[a(4, "fe80::5")], &HashMap::new());
        assert_eq!(p[&key(4, true)].scope_id, 4);
    }

    #[test]
    fn tentative_addresses_lose_to_settled_ones() {
        let addrs = [
            IfAddr {
                preferred: false,
                ..a(3, "2001:db8::1")
            },
            a(3, "2001:db8::9"),
        ];
        let p = plan(&addrs, &HashMap::new());
        assert_eq!(
            p[&key(3, true)].ip,
            "2001:db8::9".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn current_binding_is_kept_while_listed() {
        let mut cur = HashMap::new();
        cur.insert(
            key(7, true),
            BindAddr {
                ip: "2001:db8::aaaa".parse().unwrap(),
                scope_id: 7,
            },
        );
        let addrs = [a(7, "2001:db8::1"), a(7, "2001:db8::aaaa")];
        assert_eq!(
            plan(&addrs, &cur)[&key(7, true)].ip,
            "2001:db8::aaaa".parse::<IpAddr>().unwrap()
        );
        // Order does not matter.
        let addrs = [a(7, "2001:db8::aaaa"), a(7, "2001:db8::1")];
        assert_eq!(
            plan(&addrs, &cur)[&key(7, true)].ip,
            "2001:db8::aaaa".parse::<IpAddr>().unwrap()
        );
        // Once it disappears, the next best is chosen.
        let addrs = [a(7, "2001:db8::1")];
        assert_eq!(
            plan(&addrs, &cur)[&key(7, true)].ip,
            "2001:db8::1".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn local_ip_list_and_backoff() {
        let l = local_ips(&[a(1, "10.0.0.1"), a(2, "10.0.0.1"), a(2, "::2")]);
        assert_eq!(l.len(), 2);
        let d = next_backoff(None);
        assert_eq!(d.as_secs(), 2);
        let mut x = d;
        for _ in 0..10 {
            x = next_backoff(Some(x));
        }
        assert_eq!(x.as_secs(), 60);
    }
}
