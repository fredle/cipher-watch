//! Thin wrappers over the Win32 calls the capture layer needs. Everything
//! that can be decided without Windows lives in the sibling modules; this
//! file only moves bytes in and out of the APIs. Signatures, structs and
//! constants are from `windows-sys` 0.61.

use super::ifaces::{BindAddr, IfAddr};
use super::naming;
use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_BUFFER_OVERFLOW, ERROR_CANCELLED, ERROR_INSUFFICIENT_BUFFER,
    ERROR_MORE_DATA, FILETIME, GetLastError, HANDLE, INVALID_HANDLE_VALUE, NO_ERROR,
};
use windows_sys::Win32::Graphics::Gdi::{
    BI_RGB, BITMAP, BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS, DeleteObject, GetDC, GetDIBits,
    GetObjectW, HBITMAP, ReleaseDC,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
    GAA_FLAG_SKIP_FRIENDLY_NAME, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses,
    GetExtendedTcpTable, GetExtendedUdpTable, IF_TYPE_SOFTWARE_LOOPBACK, IP_ADAPTER_ADDRESSES_LH,
    MIB_NOTIFICATION_TYPE, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
    MIB_UDPROW_OWNER_PID, MIB_UNICASTIPADDRESS_ROW, NotifyUnicastIpAddressChange,
    TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, INVALID_SOCKET, IPPROTO_IP, IPPROTO_IPV6, IPV6_PKTINFO,
    IpDadStatePreferred, LPFN_WSARECVMSG, RCVALL_ON, SIO_GET_EXTENSION_FUNCTION_POINTER,
    SIO_RCVALL, SO_RCVBUF, SO_RCVTIMEO, SOCK_RAW, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
    SOCKADDR_STORAGE, SOCKET, SOCKET_ERROR, SOL_SOCKET, WSABUF, WSACleanup, WSADATA, WSAEINVAL,
    WSAGetLastError, WSAID_WSARECVMSG, WSAIoctl, WSAMSG, WSAStartup, bind, closesocket, recv,
    setsockopt, socket,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW,
    SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_WIN32,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetProcessTimes, OpenProcess, OpenProcessToken,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows_sys::Win32::UI::Shell::{
    ExtractIconExW, SEE_MASK_NOASYNC, SHDefExtractIconW, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DestroyIcon, GetIconInfo, HICON, ICONINFO, SW_SHOWNORMAL,
};

// Layouts the pure parsers in `owners.rs` rely on.
const _: () = assert!(size_of::<MIB_TCPROW_OWNER_PID>() == super::owners::TCP4_ROW);
const _: () = assert!(size_of::<MIB_TCP6ROW_OWNER_PID>() == super::owners::TCP6_ROW);
const _: () = assert!(size_of::<MIB_UDPROW_OWNER_PID>() == super::owners::UDP4_ROW);
const _: () = assert!(size_of::<MIB_UDP6ROW_OWNER_PID>() == super::owners::UDP6_ROW);

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wide_to_string(w: &[u16]) -> String {
    let end = w.iter().position(|&c| c == 0).unwrap_or(w.len());
    String::from_utf16_lossy(&w[..end])
}

/// Closes a kernel handle on drop.
struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: we own the handle and close it once.
            unsafe { CloseHandle(self.0) };
        }
    }
}

// ---------------------------------------------------------------- elevation

/// True when this process token is elevated (administrator).
pub fn is_elevated() -> bool {
    // SAFETY: plain token query on our own process; buffers are sized.
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let token = Handle(token);
        let mut elevation = TOKEN_ELEVATION::default();
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token.0,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

/// Start the current exe with the `runas` verb (shows the consent prompt).
/// Blocks until the new process is launched or the prompt is declined.
pub fn relaunch_elevated(params: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|_| {
        "Cipher Watch couldn't find its own program file to restart it.".to_string()
    })?;
    let file = wide(&exe.to_string_lossy());
    let verb = wide("runas");
    let params = wide(params);
    // SAFETY: all strings outlive the call; the struct is zero-initialised
    // and cbSize set as the API requires.
    unsafe {
        let mut info: SHELLEXECUTEINFOW = zeroed();
        info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOASYNC;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = params.as_ptr();
        info.nShow = SW_SHOWNORMAL;
        if ShellExecuteExW(&mut info) != 0 {
            return Ok(());
        }
        match GetLastError() {
            ERROR_CANCELLED => Err("Windows didn't give Cipher Watch permission, so it can't \
                 watch connections yet. Choose Start watching again and answer Yes to continue."
                .to_string()),
            e => Err(format!(
                "Windows couldn't restart Cipher Watch with administrator rights (error {e})."
            )),
        }
    }
}

// ---------------------------------------------------------------- winsock

/// Winsock 2.2 for this capture session; paired with [`wsa_cleanup`].
pub fn wsa_startup() -> Result<(), i32> {
    // SAFETY: WSADATA is plain data filled in by the call.
    unsafe {
        let mut data: WSADATA = zeroed();
        match WSAStartup(0x0202, &mut data) {
            0 => Ok(()),
            e => Err(e),
        }
    }
}

pub fn wsa_cleanup() {
    // SAFETY: paired with a successful wsa_startup.
    unsafe { WSACleanup() };
}

/// How long a blocking receive waits before checking for shutdown.
pub const RECV_TIMEOUT_MS: u32 = 250;
/// Kernel receive buffer per capture socket. Bursts (a page load opens
/// dozens of connections) must not overflow it while the thread is busy.
const RCVBUF_BYTES: i32 = 8 * 1024 * 1024;

/// A bound raw socket with `SIO_RCVALL` on. Closed once, by whoever calls
/// [`RawSocket::close`] first (the capture thread on exit, or the
/// supervisor if that thread is stuck at shutdown).
pub struct RawSocket {
    sock: SOCKET,
    closed: AtomicBool,
    recvmsg: LPFN_WSARECVMSG,
    pub bound: BindAddr,
}

// SAFETY: a SOCKET is a kernel handle usable from any thread; `closed`
// guards against a double close.
unsafe impl Send for RawSocket {}
unsafe impl Sync for RawSocket {}

/// One receive result.
pub enum Recv {
    /// `len` bytes; for IPv6 also the sender and, if reported, the
    /// destination from `IPV6_PKTINFO`.
    Data {
        len: usize,
        src6: Option<Ipv6Addr>,
        dst6: Option<Ipv6Addr>,
    },
    /// Nothing within [`RECV_TIMEOUT_MS`].
    Timeout,
    /// Packet larger than the buffer (dropped by Windows).
    TooBig,
    Error(i32),
}

fn sockaddr_of(b: &BindAddr) -> (SOCKADDR_STORAGE, i32) {
    // SAFETY: SOCKADDR_STORAGE is large and aligned enough for both forms.
    unsafe {
        let mut ss: SOCKADDR_STORAGE = zeroed();
        match b.ip {
            IpAddr::V4(v4) => {
                let sin = (&mut ss as *mut SOCKADDR_STORAGE).cast::<SOCKADDR_IN>();
                (*sin).sin_family = AF_INET;
                (*sin).sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
                (ss, size_of::<SOCKADDR_IN>() as i32)
            }
            IpAddr::V6(v6) => {
                let sin6 = (&mut ss as *mut SOCKADDR_STORAGE).cast::<SOCKADDR_IN6>();
                (*sin6).sin6_family = AF_INET6;
                (*sin6).sin6_addr.u.Byte = v6.octets();
                (*sin6).Anonymous.sin6_scope_id = b.scope_id;
                (ss, size_of::<SOCKADDR_IN6>() as i32)
            }
        }
    }
}

/// Read an IP address out of a `SOCKADDR`.
///
/// # Safety
/// `sa` must point to a valid `SOCKADDR_IN` or `SOCKADDR_IN6`.
unsafe fn ip_of(sa: *const SOCKADDR) -> Option<(IpAddr, u32)> {
    // SAFETY: the family field says which struct `sa` points to.
    unsafe {
        match (*sa).sa_family {
            AF_INET => {
                let sin = sa.cast::<SOCKADDR_IN>();
                Some((
                    IpAddr::V4(Ipv4Addr::from((*sin).sin_addr.S_un.S_addr.to_ne_bytes())),
                    0,
                ))
            }
            AF_INET6 => {
                let sin6 = sa.cast::<SOCKADDR_IN6>();
                Some((
                    IpAddr::V6(Ipv6Addr::from((*sin6).sin6_addr.u.Byte)),
                    (*sin6).Anonymous.sin6_scope_id,
                ))
            }
            _ => None,
        }
    }
}

impl RawSocket {
    /// Open, bind and switch on `SIO_RCVALL`. Needs elevation. The error is
    /// a WSA error code.
    pub fn open(bound: BindAddr) -> Result<RawSocket, i32> {
        match bound.ip {
            IpAddr::V4(_) => Self::open_with(bound, IPPROTO_IP),
            // Microsoft's SIO_RCVALL page names IPPROTO_IPV6 for IPv6
            // sockets; some builds are reported to want IPPROTO_IP (0,
            // hop-by-hop) instead, so try that if the first is refused.
            IpAddr::V6(_) => match Self::open_with(bound, IPPROTO_IPV6) {
                Err(WSAEINVAL) => Self::open_with(bound, IPPROTO_IP),
                r => r,
            },
        }
    }

    fn open_with(bound: BindAddr, protocol: i32) -> Result<RawSocket, i32> {
        let v6 = bound.ip.is_ipv6();
        let family = if v6 { AF_INET6 } else { AF_INET };
        // SAFETY: standard Winsock calls on a socket we own; every pointer
        // passed refers to a live local of the stated size.
        unsafe {
            let sock = socket(i32::from(family), SOCK_RAW, protocol);
            if sock == INVALID_SOCKET {
                return Err(WSAGetLastError());
            }
            let s = RawSocket {
                sock,
                closed: AtomicBool::new(false),
                recvmsg: None,
                bound,
            };
            let fail = |s: &RawSocket| {
                let e = WSAGetLastError();
                s.close();
                e
            };
            let (addr, len) = sockaddr_of(&bound);
            if bind(sock, (&addr as *const SOCKADDR_STORAGE).cast(), len) == SOCKET_ERROR {
                return Err(fail(&s));
            }
            // Best effort: a smaller buffer still works, it just drops more.
            let rcvbuf = RCVBUF_BYTES;
            setsockopt(
                sock,
                SOL_SOCKET,
                SO_RCVBUF,
                (&rcvbuf as *const i32).cast(),
                4,
            );
            // SO_RCVTIMEO on Windows is a DWORD of milliseconds.
            let timeout = RECV_TIMEOUT_MS;
            if setsockopt(
                sock,
                SOL_SOCKET,
                SO_RCVTIMEO,
                (&timeout as *const u32).cast(),
                4,
            ) == SOCKET_ERROR
            {
                return Err(fail(&s));
            }
            let mut s = s;
            if v6 {
                // Ask for the destination address of each packet; the IPv6
                // header itself is not delivered (see packet.rs).
                let on: u32 = 1;
                setsockopt(
                    sock,
                    IPPROTO_IPV6,
                    IPV6_PKTINFO,
                    (&on as *const u32).cast(),
                    4,
                );
                let mut f: LPFN_WSARECVMSG = None;
                let mut got = 0u32;
                let guid = WSAID_WSARECVMSG;
                if WSAIoctl(
                    sock,
                    SIO_GET_EXTENSION_FUNCTION_POINTER,
                    (&guid as *const windows_sys::core::GUID).cast(),
                    size_of::<windows_sys::core::GUID>() as u32,
                    (&mut f as *mut LPFN_WSARECVMSG).cast(),
                    size_of::<LPFN_WSARECVMSG>() as u32,
                    &mut got,
                    null_mut(),
                    None,
                ) == SOCKET_ERROR
                    || f.is_none()
                {
                    return Err(fail(&s));
                }
                s.recvmsg = f;
            }
            let on: u32 = RCVALL_ON as u32;
            let mut got = 0u32;
            if WSAIoctl(
                sock,
                SIO_RCVALL,
                (&on as *const u32).cast(),
                4,
                null_mut(),
                0,
                &mut got,
                null_mut(),
                None,
            ) == SOCKET_ERROR
            {
                return Err(fail(&s));
            }
            Ok(s)
        }
    }

    /// Blocking receive of one packet into `buf` (IPv6 sockets also fill
    /// `control` with `IPV6_PKTINFO`).
    pub fn recv(&self, buf: &mut [u8], control: &mut [u8]) -> Recv {
        use windows_sys::Win32::Networking::WinSock::{WSAEMSGSIZE, WSAETIMEDOUT};
        let len = buf.len().min(i32::MAX as usize);
        // SAFETY: the buffers outlive the call and their lengths are passed.
        unsafe {
            let n: i32;
            let mut src6 = None;
            let mut dst6 = None;
            if let Some(recvmsg) = self.recvmsg {
                let mut from: SOCKADDR_STORAGE = zeroed();
                let mut data = WSABUF {
                    len: len as u32,
                    buf: buf.as_mut_ptr(),
                };
                let mut msg = WSAMSG {
                    name: (&mut from as *mut SOCKADDR_STORAGE).cast(),
                    namelen: size_of::<SOCKADDR_STORAGE>() as i32,
                    lpBuffers: &mut data,
                    dwBufferCount: 1,
                    Control: WSABUF {
                        len: control.len() as u32,
                        buf: control.as_mut_ptr(),
                    },
                    dwFlags: 0,
                };
                let mut got = 0u32;
                if recvmsg(self.sock, &mut msg, &mut got, null_mut(), None) == SOCKET_ERROR {
                    n = SOCKET_ERROR;
                } else {
                    n = got as i32;
                    if let Some((IpAddr::V6(a), _)) =
                        ip_of((&from as *const SOCKADDR_STORAGE).cast())
                    {
                        src6 = Some(a);
                    }
                    let clen = (msg.Control.len as usize).min(control.len());
                    dst6 = super::packet::pktinfo6(&control[..clen], size_of::<usize>())
                        .map(|(a, _)| a);
                }
            } else {
                n = recv(self.sock, buf.as_mut_ptr(), len as i32, 0);
            }
            if n == SOCKET_ERROR {
                return match WSAGetLastError() {
                    WSAETIMEDOUT => Recv::Timeout,
                    WSAEMSGSIZE => Recv::TooBig,
                    e => Recv::Error(e),
                };
            }
            Recv::Data {
                len: n as usize,
                src6,
                dst6,
            }
        }
    }

    /// Close the socket (idempotent). A receive blocked in another thread
    /// returns with an error.
    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            // SAFETY: closed exactly once thanks to the flag.
            unsafe { closesocket(self.sock) };
        }
    }
}

impl Drop for RawSocket {
    fn drop(&mut self) {
        self.close();
    }
}

// ---------------------------------------------------------------- interfaces

/// All unicast addresses of all adapters. The error is a Win32 code.
pub fn adapter_addresses() -> Result<Vec<IfAddr>, u32> {
    let flags = GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_DNS_SERVER
        | GAA_FLAG_SKIP_FRIENDLY_NAME;
    let mut size: u32 = 32 * 1024;
    for _ in 0..4 {
        // u64 backing keeps the linked structs 8-byte aligned.
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let head = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: `size` is the buffer's byte length; the API fills it with
        // a linked list that points only into the buffer.
        let r =
            unsafe { GetAdaptersAddresses(u32::from(AF_UNSPEC), flags, null(), head, &mut size) };
        if r == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if r != NO_ERROR {
            return Err(r);
        }
        let mut out = Vec::new();
        let mut a = head as *const IP_ADAPTER_ADDRESSES_LH;
        // SAFETY: walking the list the API built inside `buf`.
        unsafe {
            while !a.is_null() {
                let ad = &*a;
                let loopback = ad.IfType == IF_TYPE_SOFTWARE_LOOPBACK;
                let up = ad.OperStatus == IfOperStatusUp;
                let mut u = ad.FirstUnicastAddress as *const windows_sys::Win32::NetworkManagement::IpHelper::IP_ADAPTER_UNICAST_ADDRESS_LH;
                while !u.is_null() {
                    let ua = &*u;
                    if !ua.Address.lpSockaddr.is_null()
                        && let Some((ip, scope)) = ip_of(ua.Address.lpSockaddr)
                    {
                        let if_index = if ip.is_ipv6() {
                            ad.Ipv6IfIndex
                        } else {
                            ad.Anonymous1.Anonymous.IfIndex
                        };
                        out.push(IfAddr {
                            if_index,
                            addr: ip,
                            scope_id: scope,
                            preferred: ua.DadState == IpDadStatePreferred,
                            loopback,
                            up,
                        });
                    }
                    u = ua.Next;
                }
                a = ad.Next;
            }
        }
        return Ok(out);
    }
    Err(ERROR_BUFFER_OVERFLOW)
}

/// Calls `notify` whenever a unicast address is added, removed or changes
/// (Wi-Fi join, VPN up/down, DHCP renew). Cancelled on drop.
pub struct AddressWatch {
    handle: HANDLE,
    ctx: *mut Box<dyn Fn() + Send + Sync>,
}

// SAFETY: the handle and context are only touched on drop, after
// CancelMibChangeNotify2 has waited for running callbacks.
unsafe impl Send for AddressWatch {}

unsafe extern "system" fn address_changed(
    ctx: *const c_void,
    _row: *const MIB_UNICASTIPADDRESS_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    if !ctx.is_null() {
        // SAFETY: ctx is the Box leaked in AddressWatch::new, freed only
        // after the notification is cancelled.
        let f = unsafe { &*ctx.cast::<Box<dyn Fn() + Send + Sync>>() };
        f();
    }
}

impl AddressWatch {
    pub fn new(notify: impl Fn() + Send + Sync + 'static) -> Option<AddressWatch> {
        let boxed: Box<Box<dyn Fn() + Send + Sync>> = Box::new(Box::new(notify));
        let ctx = Box::into_raw(boxed);
        let mut handle: HANDLE = null_mut();
        // SAFETY: ctx stays valid until drop; the callback has the
        // documented signature.
        let r = unsafe {
            NotifyUnicastIpAddressChange(
                AF_UNSPEC,
                Some(address_changed),
                ctx as *const c_void,
                false,
                &mut handle,
            )
        };
        if r != NO_ERROR {
            // SAFETY: registration failed, nobody else holds ctx.
            drop(unsafe { Box::from_raw(ctx) });
            return None;
        }
        Some(AddressWatch { handle, ctx })
    }
}

impl Drop for AddressWatch {
    fn drop(&mut self) {
        // SAFETY: cancel first (it waits for callbacks in progress), then
        // free the context.
        unsafe {
            CancelMibChangeNotify2(self.handle);
            drop(Box::from_raw(self.ctx));
        }
    }
}

// ---------------------------------------------------------------- owner tables

fn owner_table(call: impl Fn(*mut c_void, *mut u32) -> u32) -> Vec<u8> {
    let mut size: u32 = 64 * 1024;
    for _ in 0..4 {
        let mut buf = vec![0u8; size as usize];
        let r = call(buf.as_mut_ptr().cast(), &mut size);
        if r == NO_ERROR {
            buf.truncate(size as usize);
            return buf;
        }
        if r != ERROR_INSUFFICIENT_BUFFER {
            return Vec::new();
        }
        // The table can grow between calls; leave room.
        size += size / 4 + 4096;
    }
    Vec::new()
}

/// Raw `MIB_TCPTABLE_OWNER_PID` / `MIB_TCP6TABLE_OWNER_PID` bytes, all
/// states (empty on failure).
pub fn tcp_table(v6: bool) -> Vec<u8> {
    let af = u32::from(if v6 { AF_INET6 } else { AF_INET });
    owner_table(|p, size| {
        // SAFETY: p/size describe a live buffer.
        unsafe { GetExtendedTcpTable(p, size, 0, af, TCP_TABLE_OWNER_PID_ALL, 0) }
    })
}

/// Raw `MIB_UDPTABLE_OWNER_PID` / `MIB_UDP6TABLE_OWNER_PID` bytes.
pub fn udp_table(v6: bool) -> Vec<u8> {
    let af = u32::from(if v6 { AF_INET6 } else { AF_INET });
    owner_table(|p, size| {
        // SAFETY: p/size describe a live buffer.
        unsafe { GetExtendedUdpTable(p, size, 0, af, UDP_TABLE_OWNER_PID, 0) }
    })
}

// ---------------------------------------------------------------- processes

pub fn current_pid() -> u32 {
    // SAFETY: no arguments.
    unsafe { GetCurrentProcessId() }
}

fn open_limited(pid: u32) -> Option<Handle> {
    // SAFETY: plain open; the handle is closed by `Handle`.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    (!h.is_null()).then_some(Handle(h))
}

/// Full Win32 path of a process's executable.
pub fn process_image(pid: u32) -> Option<String> {
    let h = open_limited(pid)?;
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: buf/len describe a live buffer.
    let ok =
        unsafe { QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) };
    (ok != 0 && len > 0).then(|| String::from_utf16_lossy(&buf[..len as usize]))
}

/// Process creation time (100 ns ticks since 1601), to detect pid reuse.
pub fn process_started(pid: u32) -> Option<u64> {
    let h = open_limited(pid)?;
    // SAFETY: four FILETIME outputs.
    unsafe {
        let (mut c, mut e, mut k, mut u): (FILETIME, FILETIME, FILETIME, FILETIME) =
            (zeroed(), zeroed(), zeroed(), zeroed());
        (GetProcessTimes(h.0, &mut c, &mut e, &mut k, &mut u) != 0)
            .then(|| (u64::from(c.dwHighDateTime) << 32) | u64::from(c.dwLowDateTime))
    }
}

/// Every process: pid -> (parent pid, exe file name).
pub fn process_list() -> HashMap<u32, (u32, String)> {
    let mut out = HashMap::new();
    // SAFETY: toolhelp snapshot walk with dwSize set.
    unsafe {
        let snap = Handle(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
        if snap.0 == INVALID_HANDLE_VALUE {
            return out;
        }
        let mut e: PROCESSENTRY32W = zeroed();
        e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap.0, &mut e);
        while ok != 0 {
            out.insert(
                e.th32ProcessID,
                (e.th32ParentProcessID, wide_to_string(&e.szExeFile)),
            );
            ok = Process32NextW(snap.0, &mut e);
        }
    }
    out
}

/// Running Win32 services: pid -> display names.
pub fn service_names() -> HashMap<u32, Vec<String>> {
    let mut out: HashMap<u32, Vec<String>> = HashMap::new();
    // SAFETY: SCM enumeration into an 8-byte aligned buffer; entries and
    // their strings point into that buffer.
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_ENUMERATE_SERVICE);
        if scm.is_null() {
            return out;
        }
        let mut buf = vec![0u64; 64 * 1024 / 8];
        let mut resume = 0u32;
        for _ in 0..16 {
            let mut needed = 0u32;
            let mut count = 0u32;
            let ok = EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                buf.as_mut_ptr().cast(),
                (buf.len() * 8) as u32,
                &mut needed,
                &mut count,
                &mut resume,
                null(),
            );
            let more = ok == 0 && GetLastError() == ERROR_MORE_DATA;
            if ok == 0 && !more {
                break;
            }
            let entries = std::slice::from_raw_parts(
                buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(),
                count as usize,
            );
            for e in entries {
                let pid = e.ServiceStatusProcess.dwProcessId;
                if pid == 0 || e.lpDisplayName.is_null() {
                    continue;
                }
                let mut n = 0;
                while n < 512 && *e.lpDisplayName.add(n) != 0 {
                    n += 1;
                }
                let name = String::from_utf16_lossy(std::slice::from_raw_parts(e.lpDisplayName, n));
                out.entry(pid).or_default().push(name);
            }
            if !more {
                break;
            }
            if needed as usize > buf.len() * 8 {
                buf = vec![0u64; (needed as usize).div_ceil(8).min(256 * 1024 / 8)];
            }
        }
        CloseServiceHandle(scm);
    }
    for names in out.values_mut() {
        names.sort();
    }
    out
}

// ---------------------------------------------------------------- exe metadata

/// Strings from an executable's version resource.
#[derive(Default, Clone, Debug)]
pub struct VersionStrings {
    pub description: Option<String>,
    pub product: Option<String>,
    pub company: Option<String>,
}

/// `VerQueryValueW` on a copied version block: the value's offset into
/// `data` and the length the API reports (bytes for binary values, UTF-16
/// units for strings). `None` if missing or pointing outside `data`.
fn ver_query(data: &[u8], sub: &str) -> Option<(usize, usize)> {
    let q = wide(sub);
    let mut p: *mut c_void = null_mut();
    let mut len = 0u32;
    // SAFETY: `data` is a block filled by GetFileVersionInfoW; the call
    // returns a pointer into it (checked below before any use).
    let ok = unsafe { VerQueryValueW(data.as_ptr().cast(), q.as_ptr(), &mut p, &mut len) };
    if ok == 0 || p.is_null() {
        return None;
    }
    let off = (p as usize).checked_sub(data.as_ptr() as usize)?;
    (off < data.len()).then_some((off, len as usize))
}

pub fn version_strings(path: &str) -> VersionStrings {
    let w = wide(path);
    let mut out = VersionStrings::default();
    let mut handle = 0u32;
    // SAFETY: sizes the block for the next call.
    let size = unsafe { GetFileVersionInfoSizeW(w.as_ptr(), &mut handle) };
    if size == 0 {
        return out;
    }
    let mut data = vec![0u8; size as usize];
    // SAFETY: `data` has the size the previous call asked for.
    if unsafe { GetFileVersionInfoW(w.as_ptr(), 0, size, data.as_mut_ptr().cast()) } == 0 {
        return out;
    }
    // Translation: (language, code page) u16 pairs; length in bytes.
    let translations: Vec<(u16, u16)> = ver_query(&data, "\\VarFileInfo\\Translation")
        .map(|(off, len)| {
            data[off..(off + len).min(data.len())]
                .chunks_exact(4)
                .map(|c| {
                    (
                        u16::from_le_bytes([c[0], c[1]]),
                        u16::from_le_bytes([c[2], c[3]]),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let blocks = naming::version_blocks(&translations);
    // String values: length in UTF-16 units, including the NUL.
    let get = |q: &str| -> Option<String> {
        let (off, units) = ver_query(&data, q)?;
        let end = (off + units * 2).min(data.len());
        let u: Vec<u16> = data[off..end]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        naming::clean_version_string(&u)
    };
    out.description = naming::pick_version_string(&blocks, "FileDescription", get);
    out.product = naming::pick_version_string(&blocks, "ProductName", get);
    out.company = naming::pick_version_string(&blocks, "CompanyName", get);
    out
}

/// The exe's main icon as 32x32 straight RGBA, if it has one.
pub fn exe_icon(path: &str) -> Option<Vec<u8>> {
    let w = wide(path);
    let mut icon: HICON = null_mut();
    // SAFETY: icon extraction into a local; destroyed below.
    unsafe {
        // Exact 32 px (LOWORD of nIconSize), whatever the display scale.
        let hr = SHDefExtractIconW(w.as_ptr(), 0, 0, &mut icon, null_mut(), 32);
        if hr != 0 || icon.is_null() {
            icon = null_mut();
            // Fallback: the system large-icon size; resized below.
            if ExtractIconExW(w.as_ptr(), 0, &mut icon, null_mut(), 1) == 0 || icon.is_null() {
                return None;
            }
        }
        let rgba = icon_rgba(icon);
        DestroyIcon(icon);
        rgba
    }
}

/// Read an HICON's pixels.
///
/// # Safety
/// `icon` must be a valid icon handle.
unsafe fn icon_rgba(icon: HICON) -> Option<Vec<u8>> {
    // SAFETY: GDI reads into buffers sized from the bitmap header; both
    // bitmaps GetIconInfo created are deleted before returning.
    unsafe {
        let mut ii: ICONINFO = zeroed();
        if GetIconInfo(icon, &mut ii) == 0 {
            return None;
        }
        let result = (|| {
            if ii.hbmColor.is_null() {
                return None; // monochrome icon
            }
            let mut bm: BITMAP = zeroed();
            if GetObjectW(
                ii.hbmColor,
                size_of::<BITMAP>() as i32,
                (&mut bm as *mut BITMAP).cast(),
            ) == 0
            {
                return None;
            }
            let (w, h) = (bm.bmWidth, bm.bmHeight);
            if !(1..=256).contains(&w) || !(1..=256).contains(&h) {
                return None;
            }
            let color = dib_bits(ii.hbmColor, w, h)?;
            let mask = if ii.hbmMask.is_null() {
                None
            } else {
                dib_bits(ii.hbmMask, w, h)
            };
            let rgba = super::icon::bgra_to_rgba(&color, mask.as_deref());
            super::icon::resize_to_icon(&rgba, w as usize, h as usize)
        })();
        if !ii.hbmColor.is_null() {
            DeleteObject(ii.hbmColor);
        }
        if !ii.hbmMask.is_null() {
            DeleteObject(ii.hbmMask);
        }
        result
    }
}

/// A bitmap's pixels as top-down 32-bit BGRA.
///
/// # Safety
/// `bmp` must be a valid bitmap not selected into a DC.
unsafe fn dib_bits(bmp: HBITMAP, w: i32, h: i32) -> Option<Vec<u8>> {
    // SAFETY: the buffer holds w*h 32-bit pixels, as the header requests.
    unsafe {
        let mut bi: BITMAPINFO = zeroed();
        bi.bmiHeader = BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: w,
            biHeight: -h, // negative: top-down rows
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            ..Default::default()
        };
        let mut px = vec![0u8; (w * h * 4) as usize];
        let dc = GetDC(null_mut());
        if dc.is_null() {
            return None;
        }
        let lines = GetDIBits(
            dc,
            bmp,
            0,
            h as u32,
            px.as_mut_ptr().cast(),
            &mut bi,
            DIB_RGB_COLORS,
        );
        ReleaseDC(null_mut(), dc);
        (lines == h).then_some(px)
    }
}
