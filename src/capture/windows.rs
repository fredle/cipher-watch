//! Live capture on Windows: raw sockets with `SIO_RCVALL` (no driver), the
//! engine's `Tracker`, per-process attribution and certificate probes.
//!
//! Threads (all joined when the [`Handle`] drops, see `stop`):
//!
//! ```text
//!  capture x N ──packets──▶ tracker ──updates──▶ attribution ──Event──▶ window
//!  (one per interface      (bounded 4096,       (bounded 1024)   │
//!   and IP version)         drop when full)                      └─jobs─▶ probe x 2
//!          ▲                                                      (bounded 32)
//!  supervisor: opens/closes capture sockets as addresses change, reports state
//! ```
//!
//! - One blocking thread per capture socket. A PC has one to four of them
//!   (Wi-Fi, Ethernet, VPN; IPv4 and IPv6), so a thread each is cheaper to
//!   get right than overlapped I/O, and each blocks in the kernel with a
//!   250 ms receive timeout so shutdown is prompt. The kernel buffer
//!   (8 MB per socket) absorbs bursts.
//! - Capture threads copy only packets the tracker can use (bare TCP ACKs
//!   and other machines' traffic are skipped before the copy) into pooled
//!   buffers and `try_send` them; when the tracker falls behind, packets
//!   are dropped and counted, never queued without bound.
//! - One tracker thread owns the engine's `Tracker` (not thread-safe).
//! - The attribution thread snapshots the owner tables every second, when
//!   a connection starts (TCP SYN / QUIC Initial) and on a lookup miss, so
//!   short-lived connections are caught while still listed.
//!
//! Known Windows behaviour (see also `windows/packet.rs`):
//! - Needs administrator rights; `SIO_RCVALL` fails with WSAEACCES
//!   otherwise, and some security products block it even when elevated
//!   (reported to the user as `CaptureState::Failed`).
//! - Loopback traffic is not captured.
//! - Windows Defender Firewall can stop inbound packets reaching a raw
//!   socket for a program it has no rule for; outbound packets are still
//!   seen, which covers ClientHellos but not ServerHellos.
//! - Our own probe connections are captured too; findings owned by this
//!   process are not reported.

mod diag;
mod firewall;
mod icon;
mod ifaces;
mod naming;
mod owners;
mod packet;
mod sys;

use super::{AppInfo, CaptureState, Event, Handle, StartError};
use cipher_watch_engine::flow::Tracker;
use cipher_watch_engine::model::FindingUpdate;
use cipher_watch_engine::probe::{ProbeConfig, ProbeError, Prober};
use cipher_watch_engine::store::AppId;
use ifaces::{BindAddr, SockKey};
use packet::{Packet, Pool, Triage};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

// ---------------------------------------------------------------- public API

static PROBE_ENABLED: AtomicBool = AtomicBool::new(true);

/// Switch certificate probes on or off (the user setting). Takes effect for
/// the next probe, also while capture runs; may be called before [`start`].
/// Probes are on by default.
pub fn set_probe_enabled(enabled: bool) {
    PROBE_ENABLED.store(enabled, Ordering::Relaxed);
}

/// Whether certificate probes are on.
pub fn probe_enabled() -> bool {
    PROBE_ENABLED.load(Ordering::Relaxed)
}

/// True when this process is elevated (administrator), so capture can run.
pub fn is_elevated() -> bool {
    sys::is_elevated()
}

/// Starts an elevated copy of this exe with `args` via the consent prompt.
/// Blocks until Windows has launched it or the user declined; `Err` is a
/// sentence for the user.
pub fn relaunch_elevated(args: &[&str]) -> Result<(), String> {
    sys::relaunch_elevated(&naming::join_args(args))
}

/// Start live capture. Returns at once; sockets open in the background and
/// progress is reported as [`Event::State`].
pub fn start(
    events: Sender<Event>,
    wake: impl Fn() + Send + Sync + 'static,
) -> Result<Handle, StartError> {
    if !sys::is_elevated() {
        return Err(StartError::NeedsElevation);
    }
    sys::wsa_startup().map_err(|e| {
        StartError::Other(format!(
            "Windows networking isn't available to Cipher Watch right now (error {e}). Restart \
             your PC and try again."
        ))
    })?;
    // Without this, Windows Firewall hides inbound TCP from the capture
    // socket on Public networks and TLS over TCP stays unrated.
    let firewall_ok = firewall::allow_replies();
    debug_log(&format!("firewall rule for replies: {}", if firewall_ok { "in place" } else { "could not be added" }));
    let wake: Wake = Arc::new(wake);
    let shared = Arc::new(Shared::default());
    let pool = Arc::new(Pool::new(1024));

    let (pkt_tx, pkt_rx) = mpsc::sync_channel::<Packet>(PACKET_QUEUE);
    let (attr_tx, attr_rx) = mpsc::sync_channel::<AttrMsg>(UPDATE_QUEUE);
    let (probe_tx, probe_rx) = mpsc::sync_channel::<ProbeJob>(PROBE_QUEUE);
    let probe_rx = Arc::new(Mutex::new(probe_rx));

    let _ = events.send(Event::State(CaptureState::Waiting));
    wake();

    let spawn = |name: &str, f: Box<dyn FnOnce() + Send>| {
        std::thread::Builder::new()
            .name(format!("capture-{name}"))
            .spawn(f)
            .map_err(|e| StartError::Other(crate::i18n::fill(crate::i18n::s().e_start_failed, &[("e", &e.to_string())])))
    };

    let mut threads: Vec<JoinHandle<()>> = Vec::new();
    let mut probes: Vec<JoinHandle<()>> = Vec::new();
    let result = (|| -> Result<(), StartError> {
        threads.push(spawn("supervisor", {
            let (shared, pool, events, wake) =
                (shared.clone(), pool.clone(), events.clone(), wake.clone());
            Box::new(move || supervisor(shared, pkt_tx, pool, events, wake))
        })?);
        threads.push(spawn("tracker", {
            let (shared, pool) = (shared.clone(), pool.clone());
            Box::new(move || tracker_loop(shared, pkt_rx, pool, attr_tx))
        })?);
        threads.push(spawn("attribution", {
            let (shared, events, wake) = (shared.clone(), events.clone(), wake.clone());
            Box::new(move || attribution_loop(shared, attr_rx, events, wake, probe_tx))
        })?);
        let prober = Arc::new(Prober::new(ProbeConfig {
            timeout: PROBE_TIMEOUT,
            ..ProbeConfig::default()
        }));
        for i in 0..PROBE_WORKERS {
            probes.push(spawn(&format!("probe{i}"), {
                let (shared, rx, prober, events, wake) = (
                    shared.clone(),
                    probe_rx.clone(),
                    prober.clone(),
                    events.clone(),
                    wake.clone(),
                );
                Box::new(move || probe_loop(shared, rx, prober, events, wake))
            })?);
        }
        Ok(())
    })();

    let stop = {
        let shared = shared.clone();
        let wake = wake.clone();
        move || {
            shared.stop.store(true, Ordering::Release);
            shared.notify();
            for t in threads {
                let _ = t.join();
            }
            // A probe in flight can block in connect/read for up to the
            // probe timeout and the engine cannot cancel it; wait briefly,
            // then let it finish on its own (it sends nothing after stop).
            let deadline = Instant::now() + Duration::from_millis(500);
            for t in probes {
                while !t.is_finished() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(10));
                }
                if t.is_finished() {
                    let _ = t.join();
                }
            }
            debug_log(&format!(
                "stopped: {} packets kept, {} dropped (queue full), {} too big",
                shared.kept.load(Ordering::Relaxed),
                shared.dropped.load(Ordering::Relaxed),
                shared.too_big.load(Ordering::Relaxed),
            ));
            sys::wsa_cleanup();
            firewall::remove();
            let _ = events.send(Event::State(CaptureState::Stopped));
            wake();
        }
    };
    match result {
        Ok(()) => Ok(Handle::new(stop)),
        Err(e) => {
            stop();
            Err(e)
        }
    }
}

// ---------------------------------------------------------------- shared state

type Wake = Arc<dyn Fn() + Send + Sync>;

/// Packets queued between capture threads and the tracker.
const PACKET_QUEUE: usize = 4096;
/// Finding updates queued for attribution.
const UPDATE_QUEUE: usize = 1024;
/// Probe jobs queued.
const PROBE_QUEUE: usize = 32;
const PROBE_WORKERS: usize = 2;
const PROBE_TIMEOUT: Duration = Duration::from_secs(4);
/// Receive buffer: the largest IPv4/IPv6 packet (offloaded super-packets
/// included) plus slack.
const RECV_BUFFER: usize = 65_536 + 256;
/// Re-enumerate interfaces at least this often even without notifications.
const REENUMERATE: Duration = Duration::from_secs(10);
/// Owner tables are re-read this often in the background.
const SNAPSHOT_EVERY: Duration = Duration::from_secs(1);
/// Least time between two on-demand snapshots.
const SNAPSHOT_MIN_GAP: Duration = Duration::from_millis(50);
/// Owner rows are remembered this long after they leave the tables.
const OWNER_TTL_MS: u64 = 120_000;

#[derive(Default)]
struct Shared {
    stop: AtomicBool,
    /// Supervisor wake-up: address change, dead socket, or stop.
    signal: Mutex<bool>,
    cond: Condvar,
    /// This PC's addresses, bumped generation on change.
    local: RwLock<Arc<Vec<IpAddr>>>,
    local_gen: AtomicU64,
    /// A finding has been reported (state is `Watching`).
    watching: AtomicBool,
    /// Capture `Failed` is currently shown.
    failed: AtomicBool,
    kept: AtomicU64,
    dropped: AtomicU64,
    too_big: AtomicU64,
    updates_dropped: AtomicU64,
}

impl Shared {
    fn stopping(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    fn notify(&self) {
        if let Ok(mut s) = self.signal.lock() {
            *s = true;
        }
        self.cond.notify_all();
    }

    /// Sleep until notified or `timeout`.
    fn wait(&self, timeout: Duration) {
        if let Ok(guard) = self.signal.lock()
            && let Ok((mut g, _)) = self.cond.wait_timeout_while(guard, timeout, |s| !*s)
        {
            *g = false;
        }
    }
}

fn debug_log(msg: &str) {
    if cfg!(debug_assertions) {
        eprintln!("[capture] {msg}");
    }
    diag::log(msg);
}

// ---------------------------------------------------------------- supervisor

struct Running {
    sock: Arc<sys::RawSocket>,
    stop: Arc<AtomicBool>,
    error: Arc<AtomicI32>,
    thread: JoinHandle<()>,
}

fn supervisor(
    shared: Arc<Shared>,
    pkt_tx: SyncSender<Packet>,
    pool: Arc<Pool>,
    events: Sender<Event>,
    wake: Wake,
) {
    let _watch = {
        let s = Arc::downgrade(&shared);
        sys::AddressWatch::new(move || {
            if let Some(s) = s.upgrade() {
                s.notify();
            }
        })
    };
    let mut running: HashMap<SockKey, Running> = HashMap::new();
    let mut backoff: HashMap<SockKey, (Instant, Duration)> = HashMap::new();
    let mut last_error: Option<i32> = None;

    while !shared.stopping() {
        // Reap capture threads that died.
        let dead: Vec<SockKey> = running
            .iter()
            .filter(|(_, r)| r.thread.is_finished())
            .map(|(k, _)| *k)
            .collect();
        for k in dead {
            if let Some(r) = running.remove(&k) {
                let _ = r.thread.join();
                let e = r.error.load(Ordering::Relaxed);
                debug_log(&format!("socket {k:?} stopped with error {e}"));
                if e != 0 {
                    last_error = Some(e);
                }
                let prev = backoff.get(&k).map(|b| b.1);
                let d = ifaces::next_backoff(prev);
                backoff.insert(k, (Instant::now() + d, d));
            }
        }

        match sys::adapter_addresses() {
            Ok(addrs) => {
                let ips = ifaces::local_ips(&addrs);
                if let Ok(mut l) = shared.local.write()
                    && **l != ips
                {
                    *l = Arc::new(ips);
                    shared.local_gen.fetch_add(1, Ordering::Release);
                }
                let current: HashMap<SockKey, BindAddr> =
                    running.iter().map(|(k, r)| (*k, r.sock.bound)).collect();
                let desired = ifaces::plan(&addrs, &current);
                // Close sockets for interfaces that went away or rebound.
                let stale: Vec<SockKey> = running
                    .iter()
                    .filter(|(k, r)| desired.get(k) != Some(&r.sock.bound))
                    .map(|(k, _)| *k)
                    .collect();
                for k in stale {
                    if let Some(r) = running.remove(&k) {
                        stop_sockets(vec![r]);
                    }
                }
                backoff.retain(|k, _| desired.contains_key(k));
                let mut attempted_and_failed = false;
                for (k, b) in &desired {
                    if running.contains_key(k)
                        || backoff.get(k).is_some_and(|(at, _)| Instant::now() < *at)
                    {
                        continue;
                    }
                    match sys::RawSocket::open(*b) {
                        Ok(sock) => {
                            debug_log(&format!("watching {k:?} on {}", b.ip));
                            match spawn_capture(&shared, sock, &pkt_tx, &pool) {
                                Some(r) => {
                                    backoff.remove(k);
                                    running.insert(*k, r);
                                }
                                None => attempted_and_failed = true,
                            }
                        }
                        Err(e) => {
                            debug_log(&format!("couldn't open {k:?} on {}: error {e}", b.ip));
                            last_error = Some(e);
                            attempted_and_failed = true;
                            let prev = backoff.get(k).map(|b| b.1);
                            let d = ifaces::next_backoff(prev);
                            backoff.insert(*k, (Instant::now() + d, d));
                        }
                    }
                }
                // State: failed only when there is something to watch and
                // nothing could be opened; offline PCs simply wait.
                let none_running = running.is_empty();
                if !desired.is_empty()
                    && none_running
                    && (attempted_and_failed || last_error.is_some())
                {
                    if !shared.failed.swap(true, Ordering::AcqRel) {
                        let code = last_error.unwrap_or(0);
                        let _ = events.send(Event::State(CaptureState::Failed(
                            naming::capture_failure_sentence(code),
                        )));
                        wake();
                    }
                } else if !none_running {
                    last_error = None;
                    if shared.failed.swap(false, Ordering::AcqRel) {
                        let s = if shared.watching.load(Ordering::Acquire) {
                            CaptureState::Watching
                        } else {
                            CaptureState::Waiting
                        };
                        let _ = events.send(Event::State(s));
                        wake();
                    }
                }
            }
            Err(e) => debug_log(&format!("GetAdaptersAddresses failed: {e}")),
        }

        // Next round: on an address change, a dead socket, stop, a pending
        // retry, or the periodic re-check.
        let next_retry = backoff
            .values()
            .map(|(at, _)| at.saturating_duration_since(Instant::now()))
            .min();
        let wait = next_retry.map_or(REENUMERATE, |d| {
            d.clamp(Duration::from_millis(100), REENUMERATE)
        });
        shared.wait(wait);
    }
    stop_sockets(running.into_values().collect());
}

/// Stop capture threads: ask them to stop (they notice within the receive
/// timeout), and close the socket of any that does not, which aborts its
/// blocked receive. Then join all.
fn stop_sockets(list: Vec<Running>) {
    for r in &list {
        r.stop.store(true, Ordering::Release);
    }
    let deadline = Instant::now() + Duration::from_millis(u64::from(sys::RECV_TIMEOUT_MS) * 3);
    while Instant::now() < deadline && list.iter().any(|r| !r.thread.is_finished()) {
        std::thread::sleep(Duration::from_millis(10));
    }
    for r in &list {
        if !r.thread.is_finished() {
            r.sock.close();
        }
    }
    for r in list {
        let _ = r.thread.join();
    }
}

fn spawn_capture(
    shared: &Arc<Shared>,
    sock: sys::RawSocket,
    tx: &SyncSender<Packet>,
    pool: &Arc<Pool>,
) -> Option<Running> {
    let sock = Arc::new(sock);
    let stop = Arc::new(AtomicBool::new(false));
    let error = Arc::new(AtomicI32::new(0));
    let thread = std::thread::Builder::new()
        .name("capture-socket".into())
        .spawn({
            let (sock, stop, error, shared, tx, pool) = (
                sock.clone(),
                stop.clone(),
                error.clone(),
                shared.clone(),
                tx.clone(),
                pool.clone(),
            );
            move || {
                let e = capture_loop(&sock, &stop, &shared, &tx, &pool);
                error.store(e, Ordering::Relaxed);
                sock.close();
                if !stop.load(Ordering::Acquire) {
                    shared.notify(); // died on its own: let the supervisor reopen
                }
            }
        })
        .ok()?;
    Some(Running {
        sock,
        stop,
        error,
        thread,
    })
}

// ---------------------------------------------------------------- capture

/// Receive until stopped or the socket fails; returns the WSA error (0 on
/// a requested stop). The hot path: one receive, a header triage, one copy
/// into a pooled buffer, one `try_send`.
fn capture_loop(
    sock: &sys::RawSocket,
    stop: &AtomicBool,
    shared: &Shared,
    tx: &SyncSender<Packet>,
    pool: &Pool,
) -> i32 {
    let mut buf = vec![0u8; RECV_BUFFER];
    let mut control = [0u8; 128];
    let mut local: Arc<Vec<IpAddr>> = Arc::new(Vec::new());
    let mut local_gen = u64::MAX;
    let bound6 = match sock.bound.ip {
        IpAddr::V6(a) => Some(a),
        IpAddr::V4(_) => None,
    };
    loop {
        if stop.load(Ordering::Acquire) || shared.stopping() {
            return 0;
        }
        let gen_now = shared.local_gen.load(Ordering::Acquire);
        if gen_now != local_gen
            && let Ok(l) = shared.local.read()
        {
            local = l.clone();
            local_gen = gen_now;
        }
        let (len, src6, dst6) = match sock.recv(&mut buf, &mut control) {
            sys::Recv::Data { len, src6, dst6 } => (len, src6, dst6),
            sys::Recv::Timeout => continue,
            sys::Recv::TooBig => {
                shared.too_big.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            sys::Recv::Error(e) => {
                if stop.load(Ordering::Acquire) || shared.stopping() {
                    return 0;
                }
                return e;
            }
        };
        let at = SystemTime::now();
        let mut out = pool.get();
        match bound6 {
            None => {
                let p = &buf[..len];
                if triage_skip(p, &local) {
                    pool.put(out);
                    continue;
                }
                out.extend_from_slice(p);
                packet::fix_ipv4_total_length(&mut out);
            }
            Some(bound) => {
                let src = src6.unwrap_or(bound);
                if !packet::normalize_ipv6(&buf[..len], &src, dst6.as_ref(), &bound, &mut out)
                    || triage_skip(&out, &local)
                {
                    pool.put(out);
                    continue;
                }
            }
        }
        let new_conn = packet::triage(&out) == Triage::KeepNewConn;
        match tx.try_send(Packet {
            data: out,
            at,
            new_conn,
        }) {
            Ok(()) => {
                shared.kept.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Full(p)) => {
                shared.dropped.fetch_add(1, Ordering::Relaxed);
                pool.put(p.data);
            }
            Err(TrySendError::Disconnected(_)) => return 0,
        }
    }
}

fn triage_skip(p: &[u8], local: &[IpAddr]) -> bool {
    packet::triage(p) == Triage::Skip || (!local.is_empty() && !packet::involves_local(p, local))
}

// ---------------------------------------------------------------- tracker

enum AttrMsg {
    /// A connection is starting: snapshot the owner tables now.
    NewConnection,
    Update(Box<FindingUpdate>),
}

fn tracker_loop(
    shared: Arc<Shared>,
    rx: Receiver<Packet>,
    pool: Arc<Pool>,
    tx: SyncSender<AttrMsg>,
) {
    let mut tracker = Tracker::new();
    let mut last_expire = Instant::now();
    let mut last_hint = Instant::now() - Duration::from_secs(1);
    let mut last_log = Instant::now();
    let forward = |u: FindingUpdate| {
        if tx.try_send(AttrMsg::Update(Box::new(u))).is_err() {
            shared.updates_dropped.fetch_add(1, Ordering::Relaxed);
        }
    };
    while !shared.stopping() {
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(p) => {
                if p.new_conn && last_hint.elapsed() >= SNAPSHOT_MIN_GAP {
                    last_hint = Instant::now();
                    let _ = tx.try_send(AttrMsg::NewConnection);
                }
                diag::record(&p.data, p.at);
                for u in tracker.on_packet(&p.data, p.at) {
                    if diag::enabled() {
                        diag::log(&format!(
                            "finding {} -> {} {:?} {:?}: {}",
                            u.client,
                            u.server,
                            u.finding.protocol,
                            u.finding.verdict,
                            u.finding.reasons.join(" | ")
                        ));
                    }
                    forward(u);
                }
                pool.put(p.data);
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if last_expire.elapsed() >= Duration::from_secs(1) {
            last_expire = Instant::now();
            for u in tracker.expire(SystemTime::now()) {
                forward(u);
            }
        }
        let log_every = if diag::enabled() { 5 } else { 30 };
        if last_log.elapsed() >= Duration::from_secs(log_every) {
            last_log = Instant::now();
            diag::flush();
            debug_log(&format!(
                "{} packets kept, {} dropped (queue full), {} too big, {} updates dropped, {} flows, {} bytes buffered",
                shared.kept.load(Ordering::Relaxed),
                shared.dropped.load(Ordering::Relaxed),
                shared.too_big.load(Ordering::Relaxed),
                shared.updates_dropped.load(Ordering::Relaxed),
                tracker.flow_count(),
                tracker.buffered_bytes(),
            ));
        }
    }
    diag::flush();
}

// ---------------------------------------------------------------- attribution

struct ProbeJob {
    host: String,
    addr: SocketAddr,
}

/// What a flow id was attributed to.
#[derive(Clone)]
enum Owner {
    App(Option<AppInfo>),
    /// This process (our own probes): not reported.
    Ourselves,
}

struct Attributor {
    owners: owners::OwnerCache,
    epoch: Instant,
    last_snapshot: Instant,
    own_pid: u32,
    /// Flow id -> owner, so later updates of a connection keep its app even
    /// after the port was reused.
    flows: HashMap<u64, Owner>,
    /// pid -> (resolved at, creation time, app).
    pids: HashMap<u32, (Instant, Option<u64>, Option<AppInfo>)>,
    /// Lower-case exe path -> app (version info and icon read once).
    exes: HashMap<String, AppInfo>,
    services: Option<(Instant, HashMap<u32, Vec<String>>)>,
    processes: Option<(Instant, ProcessList)>,
}

/// pid -> (parent pid, exe file name).
type ProcessList = HashMap<u32, (u32, String)>;

const MAX_FLOW_CACHE: usize = 20_000;
const PID_TTL: Duration = Duration::from_secs(30);
const LIST_TTL: Duration = Duration::from_secs(5);
const SERVICE_TTL: Duration = Duration::from_secs(60);

impl Attributor {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            owners: owners::OwnerCache::new(OWNER_TTL_MS),
            epoch: now,
            last_snapshot: now - Duration::from_secs(10),
            own_pid: sys::current_pid(),
            flows: HashMap::new(),
            pids: HashMap::new(),
            exes: HashMap::new(),
            services: None,
            processes: None,
        }
    }

    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    fn snapshot(&mut self) {
        let now = self.now_ms();
        let mut rows = owners::parse_tcp4(&sys::tcp_table(false));
        rows.extend(owners::parse_tcp6(&sys::tcp_table(true)));
        rows.extend(owners::parse_udp4(&sys::udp_table(false)));
        rows.extend(owners::parse_udp6(&sys::udp_table(true)));
        self.owners.ingest(rows, now);
        self.owners.expire(now);
        self.last_snapshot = Instant::now();
    }

    fn snapshot_if_due(&mut self, gap: Duration) {
        if self.last_snapshot.elapsed() >= gap {
            self.snapshot();
        }
    }

    fn lookup_pid(&self, u: &FindingUpdate) -> Option<u32> {
        // Usually this PC is the client; for a server on this PC the local
        // end is the server.
        self.owners
            .lookup(u.transport, u.client, u.server)
            .or_else(|| self.owners.lookup(u.transport, u.server, u.client))
    }

    fn owner_of(&mut self, u: &FindingUpdate) -> Owner {
        if let Some(o) = self.flows.get(&u.id) {
            return o.clone();
        }
        let mut pid = self.lookup_pid(u);
        if pid.is_none() {
            self.snapshot_if_due(SNAPSHOT_MIN_GAP);
            pid = self.lookup_pid(u);
        }
        let Some(pid) = pid else {
            // Not cached: a later update may still find it.
            return Owner::App(None);
        };
        let owner = if pid == self.own_pid {
            Owner::Ourselves
        } else {
            Owner::App(self.app_for_pid(pid))
        };
        if self.flows.len() >= MAX_FLOW_CACHE {
            self.flows.clear();
        }
        self.flows.insert(u.id, owner.clone());
        owner
    }

    fn process_list(&mut self) -> &ProcessList {
        if self
            .processes
            .as_ref()
            .is_none_or(|(at, _)| at.elapsed() >= LIST_TTL)
        {
            self.processes = Some((Instant::now(), sys::process_list()));
        }
        &self.processes.as_ref().expect("just set").1
    }

    fn service_names(&mut self, pid: u32) -> Vec<String> {
        if self
            .services
            .as_ref()
            .is_none_or(|(at, _)| at.elapsed() >= SERVICE_TTL)
        {
            self.services = Some((Instant::now(), sys::service_names()));
        }
        self.services
            .as_ref()
            .and_then(|(_, m)| m.get(&pid).cloned())
            .unwrap_or_default()
    }

    fn app_for_pid(&mut self, pid: u32) -> Option<AppInfo> {
        let started = sys::process_started(pid);
        if let Some((at, s, app)) = self.pids.get(&pid)
            && at.elapsed() < PID_TTL
            && *s == started
        {
            return app.clone();
        }
        let app = self.resolve_pid(pid);
        if self.pids.len() > 4096 {
            self.pids.retain(|_, (at, _, _)| at.elapsed() < PID_TTL);
        }
        self.pids
            .insert(pid, (Instant::now(), started, app.clone()));
        app
    }

    fn resolve_pid(&mut self, pid: u32) -> Option<AppInfo> {
        if pid == 4 {
            // The kernel ("System"): SMB, kernel-mode HTTP and the like.
            return Some(system_app());
        }
        let Some(path) = sys::process_image(pid) else {
            // Protected or already gone: fall back to the name in the
            // process list, without a path.
            let name = self.process_list().get(&pid).map(|(_, n)| n.clone())?;
            return Some(AppInfo {
                id: AppId::new(naming::exe_stem(&name), None),
                publisher: None,
                icon_rgba: None,
            });
        };
        let file = naming::exe_file_name(&path).to_ascii_lowercase();
        if file == "svchost.exe" {
            let names = self.service_names(pid);
            let base = self.app_for_exe(&path);
            return Some(AppInfo {
                id: AppId::new(naming::service_app_name(&names), None),
                ..base
            });
        }
        if naming::is_helper(&file)
            && let Some(host) = self.host_of(pid, &file)
        {
            return Some(host);
        }
        Some(self.app_for_exe(&path))
    }

    /// For a helper process, the app it works for: walk up the parent
    /// chain (checking creation times, since parent pids can be reused).
    fn host_of(&mut self, pid: u32, file: &str) -> Option<AppInfo> {
        let list = self.process_list().clone();
        let mut chain_pids = vec![pid];
        let mut chain_names = vec![file.to_string()];
        let mut child_started = sys::process_started(pid);
        let mut cur = pid;
        for _ in 0..6 {
            let Some((parent, _)) = list.get(&cur) else {
                break;
            };
            let Some((_, pname)) = list.get(parent) else {
                break;
            };
            if *parent == 0 || *parent == cur {
                break;
            }
            let parent_started = sys::process_started(*parent);
            if let (Some(c), Some(p)) = (child_started, parent_started)
                && p > c
            {
                break; // the real parent exited and its pid was reused
            }
            chain_pids.push(*parent);
            chain_names.push(pname.to_ascii_lowercase());
            child_started = parent_started;
            cur = *parent;
        }
        let names: Vec<&str> = chain_names.iter().map(String::as_str).collect();
        let i = naming::host_index(&names)?;
        let path = sys::process_image(chain_pids[i])?;
        Some(self.app_for_exe(&path))
    }

    fn app_for_exe(&mut self, path: &str) -> AppInfo {
        let key = path.to_lowercase();
        if let Some(a) = self.exes.get(&key) {
            return a.clone();
        }
        let v = sys::version_strings(path);
        let app = AppInfo {
            id: AppId::new(
                naming::friendly_name(v.description.as_deref(), v.product.as_deref(), path),
                Some(path.to_string()),
            ),
            publisher: v.company,
            icon_rgba: sys::exe_icon(path),
        };
        if self.exes.len() > 1024 {
            self.exes.clear();
        }
        self.exes.insert(key, app.clone());
        app
    }
}

fn system_app() -> AppInfo {
    AppInfo {
        id: AppId::new(naming::SYSTEM_NAME, None),
        publisher: Some("Microsoft Corporation".to_string()),
        icon_rgba: None,
    }
}

fn attribution_loop(
    shared: Arc<Shared>,
    rx: Receiver<AttrMsg>,
    events: Sender<Event>,
    wake: Wake,
    probes: SyncSender<ProbeJob>,
) {
    let mut a = Attributor::new();
    a.snapshot();
    while !shared.stopping() {
        let wait = SNAPSHOT_EVERY.saturating_sub(a.last_snapshot.elapsed());
        let first = match rx.recv_timeout(wait.clamp(Duration::from_millis(10), Duration::from_millis(250))) {
            Ok(m) => Some(m),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        a.snapshot_if_due(SNAPSHOT_EVERY);
        let mut sent = false;
        // Handle what is queued now, then wake the window once.
        let mut next = first;
        while let Some(msg) = next.take() {
            match msg {
                AttrMsg::NewConnection => a.snapshot_if_due(SNAPSHOT_MIN_GAP),
                AttrMsg::Update(u) => {
                    let app = match a.owner_of(&u) {
                        Owner::Ourselves => {
                            next = rx.try_recv().ok();
                            continue;
                        }
                        Owner::App(app) => app,
                    };
                    if u.probe_suggested && probe_enabled() {
                        let host = u
                            .finding
                            .server_name
                            .clone()
                            .unwrap_or_else(|| u.server.ip().to_string());
                        let _ = probes.try_send(ProbeJob {
                            host,
                            addr: u.server,
                        });
                    }
                    if !shared.watching.swap(true, Ordering::AcqRel) {
                        let _ = events.send(Event::State(CaptureState::Watching));
                    }
                    if events.send(Event::Finding { app, update: *u }).is_err() {
                        return; // window gone
                    }
                    sent = true;
                }
            }
            next = rx.try_recv().ok();
        }
        if sent {
            wake();
        }
    }
}

// ---------------------------------------------------------------- probes

fn probe_loop(
    shared: Arc<Shared>,
    rx: Arc<Mutex<Receiver<ProbeJob>>>,
    prober: Arc<Prober>,
    events: Sender<Event>,
    wake: Wake,
) {
    loop {
        let job = {
            let Ok(r) = rx.lock() else { return };
            r.recv_timeout(Duration::from_millis(250))
        };
        let job = match job {
            Ok(j) => j,
            Err(RecvTimeoutError::Timeout) => {
                if shared.stopping() {
                    return;
                }
                continue;
            }
            Err(RecvTimeoutError::Disconnected) => return,
        };
        // The rate limiter refuses bursts; retry a few times rather than
        // lose the endpoint.
        for _ in 0..3 {
            if shared.stopping() || !probe_enabled() {
                break;
            }
            prober.set_enabled(true);
            match prober.probe(&job.host, job.addr) {
                Ok(auth) => {
                    if !shared.stopping() {
                        let _ = events.send(Event::Probe {
                            host: job.host.clone(),
                            port: job.addr.port(),
                            auth,
                        });
                        wake();
                    }
                    break;
                }
                Err(ProbeError::RateLimited) => {
                    for _ in 0..20 {
                        if shared.stopping() {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(100));
                    }
                }
                Err(e) => {
                    debug_log(&format!(
                        "probe {}:{} failed: {e}",
                        job.host,
                        job.addr.port()
                    ));
                    break;
                }
            }
        }
    }
}
