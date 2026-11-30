//! Replays a pcap (raw IP, link type 101, as the Windows app's capture
//! diagnostics write it, or Ethernet, link type 1) through the tracker and
//! prints every finding with its reasons, plus a count per verdict.
//!
//!   cargo run --release --example replay -- capture.pcap

use cipher_watch_engine::flow::Tracker;
use std::collections::BTreeMap;
use std::time::{Duration, UNIX_EPOCH};

fn main() {
    let path = std::env::args().nth(1).expect("usage: replay <file.pcap>");
    let data = std::fs::read(&path).expect("read pcap");
    assert!(data.len() >= 24, "not a pcap");
    let le = data[0..4] == [0xd4, 0xc3, 0xb2, 0xa1];
    let u32_at = |i: usize| {
        let b = [data[i], data[i + 1], data[i + 2], data[i + 3]];
        if le { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) }
    };
    let linktype = u32_at(20);
    let skip = match linktype {
        101 => 0,
        1 => 14,
        other => panic!("link type {other} not supported"),
    };
    let mut tracker = Tracker::new();
    let mut latest = BTreeMap::new();
    let (mut i, mut packets) = (24usize, 0u64);
    let mut last = UNIX_EPOCH;
    while i + 16 <= data.len() {
        let (secs, micros, caplen) = (u32_at(i), u32_at(i + 4), u32_at(i + 8) as usize);
        let at = UNIX_EPOCH + Duration::from_secs(secs.into()) + Duration::from_micros(micros.into());
        let Some(pkt) = data.get(i + 16..i + 16 + caplen) else { break };
        i += 16 + caplen;
        packets += 1;
        last = at;
        if let Some(p) = pkt.get(skip..) {
            for u in tracker.on_packet(p, at) {
                latest.insert(u.id, u);
            }
        }
    }
    for u in tracker.expire(last + Duration::from_secs(3600)) {
        latest.insert(u.id, u);
    }
    let mut counts = BTreeMap::new();
    for u in latest.values() {
        let f = &u.finding;
        *counts.entry(format!("{:?}", f.verdict)).or_insert(0) += 1;
        println!(
            "{:?} {:?} {} -> {} {} {}: {}",
            f.verdict,
            f.protocol,
            u.client,
            u.server,
            f.server_name.as_deref().unwrap_or("-"),
            f.key_exchange.name,
            f.reasons.join(" | ")
        );
    }
    println!("\n{packets} packets, {} connections: {counts:?}", latest.len());
}
