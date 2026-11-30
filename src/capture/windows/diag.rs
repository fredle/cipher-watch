//! Opt-in capture diagnostics, for working out why connections end up
//! unrated on a particular PC. Off unless the file `debug-capture` exists in
//! the app's data folder (`%LOCALAPPDATA%\CipherWatch`); nothing in the app
//! creates it. While on, a capture session writes next to it:
//!
//! - `capture.log`: the capture layer's own log lines (sockets opened,
//!   packets kept, dropped and too big, flows), with timestamps.
//! - `capture.pcap`: the packets the tracker was given, exactly as it got
//!   them (raw IP, link type 101), for ports 443 and 22 only so ordinary web
//!   pages over plain HTTP are never written. Capped at 64 MB.
//!
//! Both stay on the PC. Delete the marker file to switch this off.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const MARKER: &str = "debug-capture";
const PCAP_CAP: u64 = 64 * 1024 * 1024;

struct State {
    log: File,
    pcap: BufWriter<File>,
    pcap_bytes: u64,
}

fn state() -> &'static Option<Mutex<State>> {
    static S: OnceLock<Option<Mutex<State>>> = OnceLock::new();
    S.get_or_init(|| {
        let dir = crate::settings::data_dir();
        if !dir.join(MARKER).exists() {
            return None;
        }
        let log = File::create(dir.join("capture.log")).ok()?;
        let mut pcap = BufWriter::new(File::create(dir.join("capture.pcap")).ok()?);
        // pcap global header: magic, v2.4, tz 0, sigfigs 0, snaplen, LINKTYPE_RAW.
        let mut h = Vec::with_capacity(24);
        h.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
        h.extend_from_slice(&2u16.to_le_bytes());
        h.extend_from_slice(&4u16.to_le_bytes());
        h.extend_from_slice(&[0; 8]);
        h.extend_from_slice(&262_144u32.to_le_bytes());
        h.extend_from_slice(&101u32.to_le_bytes());
        pcap.write_all(&h).ok()?;
        Some(Mutex::new(State { log, pcap, pcap_bytes: 24 }))
    })
}

pub fn enabled() -> bool {
    state().is_some()
}

pub fn log(msg: &str) {
    if let Some(m) = state()
        && let Ok(mut s) = m.lock()
    {
        let t = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let _ = writeln!(s.log, "{}.{:03} {msg}", t.as_secs(), t.subsec_millis());
    }
}

/// Records one packet if it is TCP or UDP to or from port 443 or 22.
pub fn record(p: &[u8], at: SystemTime) {
    let Some(m) = state() else { return };
    if !interesting(p) {
        return;
    }
    let Ok(mut s) = m.lock() else { return };
    let len = p.len() as u64;
    if s.pcap_bytes + 16 + len > PCAP_CAP {
        return;
    }
    let t = at.duration_since(UNIX_EPOCH).unwrap_or_default();
    let mut rec = Vec::with_capacity(16);
    rec.extend_from_slice(&(t.as_secs() as u32).to_le_bytes());
    rec.extend_from_slice(&t.subsec_micros().to_le_bytes());
    rec.extend_from_slice(&(p.len() as u32).to_le_bytes());
    rec.extend_from_slice(&(p.len() as u32).to_le_bytes());
    if s.pcap.write_all(&rec).and_then(|_| s.pcap.write_all(p)).is_ok() {
        s.pcap_bytes += 16 + len;
    }
}

pub fn flush() {
    if let Some(m) = state()
        && let Ok(mut s) = m.lock()
    {
        let _ = s.pcap.flush();
        let _ = s.log.flush();
    }
}

fn interesting(p: &[u8]) -> bool {
    let (proto, off) = match p.first().map(|b| b >> 4) {
        Some(4) if p.len() >= 20 => (p[9], usize::from(p[0] & 0x0f) * 4),
        Some(6) if p.len() >= 40 => (p[6], 40),
        _ => return false,
    };
    if proto != 6 && proto != 17 {
        return false;
    }
    let Some(ports) = p.get(off..off + 4) else { return false };
    let sport = u16::from_be_bytes([ports[0], ports[1]]);
    let dport = u16::from_be_bytes([ports[2], ports[3]]);
    [443, 22].iter().any(|&w| sport == w || dport == w)
}
