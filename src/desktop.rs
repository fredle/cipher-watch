//! Living in the notification area (Pro), on Windows:
//!
//! - [`Tray`]: the notification-area icon, its menu and its notifications,
//!   run on a thread of its own with its own message loop, so it keeps
//!   answering while the window is hidden.
//! - [`Instance`]: one Cipher Watch per sign-in. Opening the app again shows
//!   the copy that is already running (it may be hidden in the tray)
//!   instead of starting a second one.
//! - [`autostart`]: "Start with Windows", an entry in the user's own Run key
//!   that opens the app in the tray at sign-in, without administrator rights.
//!
//! Elsewhere (Linux, for development) these are inert.

use eframe::egui;

/// What the tray asks the window to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayCommand {
    Open,
    ToggleWatching,
    Quit,
}

/// The command-line switch that starts the app hidden in the tray.
pub const BACKGROUND_ARG: &str = "--background";

#[cfg(windows)]
pub use win::{Instance, Tray, autostart};

#[cfg(not(windows))]
pub use other::{Instance, Tray, autostart};

#[cfg(not(windows))]
mod other {
    use super::*;

    pub struct Tray;
    impl Tray {
        pub fn new(_ctx: egui::Context, _rgba: &[u8]) -> Option<Tray> {
            None
        }
        pub fn commands(&self) -> Vec<TrayCommand> {
            Vec::new()
        }
        pub fn set_state(&self, _tip: &str, _watching: bool) {}
        pub fn notify(&self, _title: &str, _body: &str) {}
    }

    pub struct Instance;
    impl Instance {
        pub fn acquire(_wait_for_handover: bool) -> Option<Instance> {
            Some(Instance)
        }
        pub fn on_show_request(&self, _ctx: egui::Context, _flag: std::sync::Arc<std::sync::atomic::AtomicBool>) {}
    }

    pub mod autostart {
        pub fn set(_on: bool) -> Result<(), String> {
            Ok(())
        }
        pub fn remove() {}
    }
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{Receiver, Sender, channel};
    use std::sync::{Arc, Mutex, OnceLock};

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HWND, LPARAM, LRESULT, POINT,
        WAIT_ABANDONED, WAIT_OBJECT_0, WPARAM,
    };
    use windows_sys::Win32::Graphics::Gdi::{
        BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateBitmap, CreateDIBSection, DIB_RGB_COLORS, DeleteObject,
    };
    use windows_sys::Win32::Security::{
        InitializeSecurityDescriptor, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
        SetSecurityDescriptorDacl,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::SystemServices::SECURITY_DESCRIPTOR_REVISION;
    use windows_sys::Win32::System::Threading::{
        CreateEventW, CreateMutexW, INFINITE, ReleaseMutex, SetEvent, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::Shell::{
        NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
        Shell_NotifyIconW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyMenu,
        DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, HICON, ICONINFO, MF_SEPARATOR, MF_STRING, MSG,
        PostMessageW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW, SetForegroundWindow, TPM_RETURNCMD,
        TPM_RIGHTBUTTON, TrackPopupMenu, TranslateMessage, WM_APP, WM_CLOSE, WM_CONTEXTMENU, WM_DESTROY,
        WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WM_USER, WNDCLASSW, WS_OVERLAPPED,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Copies `s` into a fixed UTF-16 field, cut to fit, always terminated.
    fn put(dst: &mut [u16], s: &str) {
        let mut n = 0;
        for u in s.encode_utf16().take(dst.len() - 1) {
            dst[n] = u;
            n += 1;
        }
        dst[n] = 0;
    }

    // ------------------------------------------------------------- tray

    const WM_TRAY: u32 = WM_APP + 1;
    const WM_REFRESH: u32 = WM_APP + 2;
    const NIN_BALLOONUSERCLICK: u32 = WM_USER + 5;
    const ID_OPEN: usize = 1;
    const ID_TOGGLE: usize = 2;
    const ID_QUIT: usize = 3;

    /// What the window wants the tray to show; read on the tray thread.
    #[derive(Default)]
    struct Wanted {
        tip: String,
        watching: bool,
        balloon: Option<(String, String)>,
    }

    struct Shared {
        tx: Sender<TrayCommand>,
        ctx: egui::Context,
        wanted: Mutex<Wanted>,
        taskbar_created: u32,
        icon: isize,
    }

    // One tray per process; the window procedure finds it here.
    static SHARED: OnceLock<Mutex<Option<Arc<Shared>>>> = OnceLock::new();

    fn shared() -> Option<Arc<Shared>> {
        SHARED.get().and_then(|m| m.lock().ok()?.clone())
    }

    pub struct Tray {
        hwnd: isize,
        rx: Receiver<TrayCommand>,
        state: Arc<Shared>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Tray {
        /// Adds the icon. `rgba` is the 64 x 64 window icon. `None` if
        /// Windows refused (no notification area, for example).
        pub fn new(ctx: egui::Context, rgba: &[u8]) -> Option<Tray> {
            let (tx, rx) = channel();
            let icon = make_icon(rgba)? as isize;
            let taskbar_created = unsafe { RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()) };
            let state = Arc::new(Shared {
                tx,
                ctx,
                wanted: Mutex::new(Wanted { tip: "Cipher Watch".into(), ..Default::default() }),
                taskbar_created,
                icon,
            });
            *SHARED.get_or_init(|| Mutex::new(None)).lock().ok()? = Some(state.clone());
            let (ready_tx, ready_rx) = channel::<isize>();
            let thread = std::thread::Builder::new()
                .name("tray".into())
                .spawn(move || tray_thread(ready_tx))
                .ok()?;
            let hwnd = ready_rx.recv().ok().filter(|h| *h != 0)?;
            Some(Tray { hwnd, rx, state, thread: Some(thread) })
        }

        /// Menu choices and clicks since the last call.
        pub fn commands(&self) -> Vec<TrayCommand> {
            self.rx.try_iter().collect()
        }

        /// The tooltip, and whether the menu offers Pause or Start.
        pub fn set_state(&self, tip: &str, watching: bool) {
            if let Ok(mut w) = self.state.wanted.lock() {
                if w.tip == tip && w.watching == watching {
                    return;
                }
                w.tip = tip.to_owned();
                w.watching = watching;
            }
            unsafe { PostMessageW(self.hwnd as HWND, WM_REFRESH, 0, 0) };
        }

        /// A Windows notification from the tray icon; clicking it opens the
        /// window.
        pub fn notify(&self, title: &str, body: &str) {
            if let Ok(mut w) = self.state.wanted.lock() {
                w.balloon = Some((title.to_owned(), body.to_owned()));
            }
            unsafe { PostMessageW(self.hwnd as HWND, WM_REFRESH, 0, 0) };
        }
    }

    impl Drop for Tray {
        fn drop(&mut self) {
            unsafe { PostMessageW(self.hwnd as HWND, WM_CLOSE, 0, 0) };
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
            if let Some(m) = SHARED.get()
                && let Ok(mut g) = m.lock()
            {
                *g = None;
            }
            unsafe { DestroyIcon(self.state.icon as HICON) };
        }
    }

    fn tray_thread(ready: Sender<isize>) {
        unsafe {
            let hinst = GetModuleHandleW(std::ptr::null());
            let class = wide("CipherWatchTray");
            let wc = WNDCLASSW {
                lpfnWndProc: Some(wnd_proc),
                hInstance: hinst,
                lpszClassName: class.as_ptr(),
                ..Default::default()
            };
            RegisterClassW(&wc);
            // A real (never shown) top-level window, not a message-only one:
            // only top-level windows hear "TaskbarCreated" after Explorer
            // restarts, which is when the icon has to be added again.
            let hwnd = CreateWindowExW(
                0,
                class.as_ptr(),
                wide("Cipher Watch tray").as_ptr(),
                WS_OVERLAPPED,
                0,
                0,
                0,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                hinst,
                std::ptr::null(),
            );
            if hwnd.is_null() || !add_icon(hwnd) {
                if !hwnd.is_null() {
                    DestroyWindow(hwnd);
                }
                let _ = ready.send(0);
                return;
            }
            let _ = ready.send(hwnd as isize);
            let mut msg = MSG::default();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }

    fn base_data(hwnd: HWND) -> NOTIFYICONDATAW {
        NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: 1,
            ..Default::default()
        }
    }

    unsafe fn add_icon(hwnd: HWND) -> bool {
        let Some(s) = shared() else { return false };
        let mut nid = base_data(hwnd);
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAY;
        nid.hIcon = s.icon as HICON;
        if let Ok(w) = s.wanted.lock() {
            put(&mut nid.szTip, &w.tip);
        }
        unsafe { Shell_NotifyIconW(NIM_ADD, &nid) != 0 }
    }

    unsafe fn refresh(hwnd: HWND) {
        let Some(s) = shared() else { return };
        let (tip, balloon) = match s.wanted.lock() {
            Ok(mut w) => (w.tip.clone(), w.balloon.take()),
            Err(_) => return,
        };
        let mut nid = base_data(hwnd);
        nid.uFlags = NIF_TIP;
        put(&mut nid.szTip, &tip);
        if let Some((title, body)) = balloon {
            nid.uFlags |= NIF_INFO;
            put(&mut nid.szInfoTitle, &title);
            put(&mut nid.szInfo, &body);
            nid.dwInfoFlags = NIIF_INFO;
        }
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) };
    }

    fn send(cmd: TrayCommand) {
        if let Some(s) = shared() {
            let _ = s.tx.send(cmd);
            s.ctx.request_repaint();
        }
    }

    unsafe fn show_menu(hwnd: HWND) {
        let watching = shared().and_then(|s| s.wanted.lock().ok().map(|w| w.watching)).unwrap_or(false);
        unsafe {
            let menu = CreatePopupMenu();
            if menu.is_null() {
                return;
            }
            AppendMenuW(menu, MF_STRING, ID_OPEN, wide("Open Cipher Watch").as_ptr());
            let toggle = if watching { "Pause watching" } else { "Start watching" };
            AppendMenuW(menu, MF_STRING, ID_TOGGLE, wide(toggle).as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
            AppendMenuW(menu, MF_STRING, ID_QUIT, wide("Quit").as_ptr());
            let mut pt = POINT::default();
            GetCursorPos(&mut pt);
            // Without this the menu does not close when clicking elsewhere.
            SetForegroundWindow(hwnd);
            let chosen = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, std::ptr::null());
            PostMessageW(hwnd, WM_NULL, 0, 0);
            DestroyMenu(menu);
            match chosen as usize {
                ID_OPEN => send(TrayCommand::Open),
                ID_TOGGLE => send(TrayCommand::ToggleWatching),
                ID_QUIT => send(TrayCommand::Quit),
                _ => {}
            }
        }
    }

    unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        unsafe {
            match msg {
                WM_TRAY => {
                    match (lparam as u32) & 0xffff {
                        WM_LBUTTONUP | NIN_BALLOONUSERCLICK => send(TrayCommand::Open),
                        WM_RBUTTONUP | WM_CONTEXTMENU => show_menu(hwnd),
                        _ => {}
                    }
                    0
                }
                WM_REFRESH => {
                    refresh(hwnd);
                    0
                }
                WM_CLOSE => {
                    Shell_NotifyIconW(NIM_DELETE, &base_data(hwnd));
                    DestroyWindow(hwnd);
                    0
                }
                WM_DESTROY => {
                    PostQuitMessage(0);
                    0
                }
                m if shared().is_some_and(|s| s.taskbar_created != 0 && s.taskbar_created == m) => {
                    add_icon(hwnd);
                    0
                }
                _ => DefWindowProcW(hwnd, msg, wparam, lparam),
            }
        }
    }

    /// An icon handle from 64 x 64 RGBA pixels.
    fn make_icon(rgba: &[u8]) -> Option<HICON> {
        const N: i32 = 64;
        if rgba.len() != (N * N * 4) as usize {
            return None;
        }
        unsafe {
            let mut bi = BITMAPINFO::default();
            bi.bmiHeader = BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: N,
                biHeight: -N, // top-down rows
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                ..Default::default()
            };
            let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
            let color = CreateDIBSection(std::ptr::null_mut(), &bi, DIB_RGB_COLORS, &mut bits, std::ptr::null_mut(), 0);
            if color.is_null() || bits.is_null() {
                return None;
            }
            let out = std::slice::from_raw_parts_mut(bits as *mut u8, rgba.len());
            for (o, i) in out.chunks_exact_mut(4).zip(rgba.chunks_exact(4)) {
                o.copy_from_slice(&[i[2], i[1], i[0], i[3]]); // BGRA
            }
            let mask_bits = vec![0u8; (N * N / 8) as usize];
            let mask = CreateBitmap(N, N, 1, 1, mask_bits.as_ptr().cast());
            let info = ICONINFO { fIcon: 1, xHotspot: 0, yHotspot: 0, hbmMask: mask, hbmColor: color };
            let icon = CreateIconIndirect(&info);
            DeleteObject(color);
            DeleteObject(mask);
            (!icon.is_null()).then_some(icon)
        }
    }

    // --------------------------------------------------------- instance

    /// Named objects any process of this sign-in may use: the elevated copy
    /// (while watching) and a normal launch must both reach them.
    struct OpenToSession {
        _sd: Box<SECURITY_DESCRIPTOR>,
        sa: SECURITY_ATTRIBUTES,
    }

    impl OpenToSession {
        fn new() -> Option<OpenToSession> {
            let mut sd = Box::new(SECURITY_DESCRIPTOR::default());
            let psd = &mut *sd as *mut SECURITY_DESCRIPTOR as PSECURITY_DESCRIPTOR;
            unsafe {
                if InitializeSecurityDescriptor(psd, SECURITY_DESCRIPTOR_REVISION) == 0 {
                    return None;
                }
                // No DACL: the objects live in this sign-in's Local namespace
                // and carry no data, only "already running" and "show".
                if SetSecurityDescriptorDacl(psd, 1, std::ptr::null(), 0) == 0 {
                    return None;
                }
            }
            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: psd,
                bInheritHandle: 0,
            };
            Some(OpenToSession { _sd: sd, sa })
        }
    }

    const MUTEX_NAME: &str = "Local\\CipherWatch.Instance";
    const SHOW_NAME: &str = "Local\\CipherWatch.Show";

    pub struct Instance {
        mutex: isize,
        show: isize,
    }

    impl Instance {
        /// `Some` when this is the only Cipher Watch of this sign-in. If
        /// another is running, asks it to show its window and returns `None`.
        /// `wait_for_handover`: this copy was just started elevated by the
        /// running one, which is closing; wait for it rather than give up.
        pub fn acquire(wait_for_handover: bool) -> Option<Instance> {
            let open = OpenToSession::new();
            let sa = open.as_ref().map_or(std::ptr::null(), |o| &o.sa as *const SECURITY_ATTRIBUTES);
            unsafe {
                let show = CreateEventW(sa, 0, 0, wide(SHOW_NAME).as_ptr());
                let mutex = CreateMutexW(sa, 0, wide(MUTEX_NAME).as_ptr());
                let err = GetLastError();
                if mutex.is_null() && err == ERROR_ACCESS_DENIED {
                    // Running, but its mutex can't be opened: just ask it to show.
                    signal(show);
                    return None;
                }
                if mutex.is_null() {
                    // Can't tell; run rather than refuse to start.
                    return Some(Instance { mutex: 0, show: show as isize });
                }
                let timeout = if err == ERROR_ALREADY_EXISTS && !wait_for_handover { 0 } else { 15_000 };
                let _ = INFINITE;
                match WaitForSingleObject(mutex, timeout) {
                    WAIT_OBJECT_0 | WAIT_ABANDONED => Some(Instance { mutex: mutex as isize, show: show as isize }),
                    _ => {
                        signal(show);
                        CloseHandle(mutex);
                        if !show.is_null() {
                            CloseHandle(show);
                        }
                        None
                    }
                }
            }
        }

        /// Sets `flag` and wakes the window whenever another launch asks this
        /// copy to show itself.
        pub fn on_show_request(&self, ctx: egui::Context, flag: Arc<AtomicBool>) {
            let show = self.show;
            if show == 0 {
                return;
            }
            let _ = std::thread::Builder::new().name("show-request".into()).spawn(move || loop {
                if unsafe { WaitForSingleObject(show as HANDLE, INFINITE) } != WAIT_OBJECT_0 {
                    return;
                }
                flag.store(true, Ordering::SeqCst);
                ctx.request_repaint();
            });
        }
    }

    impl Drop for Instance {
        fn drop(&mut self) {
            if self.mutex != 0 {
                unsafe {
                    ReleaseMutex(self.mutex as HANDLE);
                    CloseHandle(self.mutex as HANDLE);
                }
            }
        }
    }

    fn signal(show: HANDLE) {
        if !show.is_null() {
            unsafe { SetEvent(show) };
        }
    }

    // -------------------------------------------------------- autostart

    pub mod autostart {
        use super::wide;
        use windows_sys::Win32::System::Registry::{
            HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, REG_SZ, RegCloseKey, RegDeleteValueW, RegOpenKeyExW,
            RegSetValueExW,
        };

        const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
        const VALUE: &str = "Cipher Watch";

        fn with_run_key<T>(f: impl FnOnce(HKEY) -> T) -> Option<T> {
            let mut key: HKEY = std::ptr::null_mut();
            unsafe {
                if RegOpenKeyExW(HKEY_CURRENT_USER, wide(RUN_KEY).as_ptr(), 0, KEY_SET_VALUE, &mut key) != 0 {
                    return None;
                }
                let out = f(key);
                RegCloseKey(key);
                Some(out)
            }
        }

        /// The command Windows runs at sign-in: this exe, hidden in the tray.
        /// Velopack keeps the exe at the same path across updates.
        fn command() -> Option<String> {
            let exe = std::env::current_exe().ok()?;
            Some(format!("\"{}\" {}", exe.display(), super::super::BACKGROUND_ARG))
        }

        /// Adds or removes the sign-in entry for the current user.
        pub fn set(on: bool) -> Result<(), String> {
            if !on {
                remove();
                return Ok(());
            }
            let cmd = command().ok_or("Could not find the Cipher Watch program file.")?;
            let data: Vec<u8> = wide(&cmd).iter().flat_map(|u| u.to_le_bytes()).collect();
            let status = with_run_key(|key| unsafe {
                RegSetValueExW(key, wide(VALUE).as_ptr(), 0, REG_SZ, data.as_ptr(), data.len() as u32)
            });
            match status {
                Some(0) => Ok(()),
                _ => Err("Windows did not allow Cipher Watch to start with Windows.".into()),
            }
        }

        /// Removes the sign-in entry, if there is one.
        pub fn remove() {
            let _ = with_run_key(|key| unsafe { RegDeleteValueW(key, wide(VALUE).as_ptr()) });
        }
    }
}
