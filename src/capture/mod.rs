//! Where findings come from. The window (`app.rs`) only knows this module:
//! it starts a source, drains [`Event`]s from the channel each frame, and
//! records findings in the engine's `Store`.
//!
//! - `windows.rs` (Windows only): live capture with raw sockets and
//!   per-process attribution. Needs elevation.
//! - `demo.rs` (every OS): replays believable sample findings, for `--demo`,
//!   screenshots and development on other systems.
//!
//! This file is the contract between the capture layer and the window; keep
//! it small and change it deliberately.

#![allow(dead_code)]

use std::sync::mpsc::Sender;

use cipher_watch_engine::model::FindingUpdate;
use cipher_watch_engine::store::AppId;

pub mod demo;
#[cfg(windows)]
pub mod windows;

/// Which source to start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceKind {
    /// Real traffic. Windows only, and only when [`is_elevated`].
    Live,
    /// Sample findings on a timer.
    Demo,
}

/// The application behind a connection, as shown in a row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppInfo {
    /// Friendly name and executable path (the store's grouping key).
    pub id: AppId,
    /// Publisher from the executable's version info, when known.
    pub publisher: Option<String>,
    /// 32x32 RGBA icon pixels (4096 bytes), when one could be read.
    pub icon_rgba: Option<Vec<u8>>,
}

/// What the capture layer is doing, for the header and the designed states.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptureState {
    /// Started, no handshake seen yet.
    Waiting,
    /// Seeing traffic.
    Watching,
    /// Stopped on request.
    Stopped,
    /// Could not start or stopped by an error; a sentence for the user.
    Failed(String),
}

pub enum Event {
    /// A new or changed finding. `app` is `None` when the owning process
    /// could not be found (already exited, or a system process).
    Finding { app: Option<AppInfo>, update: FindingUpdate },
    /// A certificate probe finished for an endpoint; fold it into matching
    /// findings with `classify::apply_auth`.
    Probe { host: String, port: u16, auth: cipher_watch_engine::model::AuthKey },
    State(CaptureState),
}

/// Why a source could not be started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartError {
    /// Live capture needs administrator rights; offer [`relaunch_elevated`].
    NeedsElevation,
    /// Live capture is not available on this operating system.
    Unsupported,
    Other(String),
}

/// A running source. Dropping it stops capture and joins its threads.
pub struct Handle {
    stop: Box<dyn FnOnce() + Send>,
}

impl Handle {
    pub fn new(stop: impl FnOnce() + Send + 'static) -> Self {
        Self { stop: Box::new(stop) }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        let stop = std::mem::replace(&mut self.stop, Box::new(|| {}));
        stop();
    }
}

/// Starts a source that sends [`Event`]s until the handle is dropped. `wake`
/// is called after events are sent so the window can repaint.
pub fn start(
    kind: SourceKind,
    events: Sender<Event>,
    wake: impl Fn() + Send + Sync + 'static,
) -> Result<Handle, StartError> {
    match kind {
        SourceKind::Demo => Ok(demo::start(events, wake)),
        SourceKind::Live => {
            #[cfg(windows)]
            {
                windows::start(events, wake)
            }
            #[cfg(not(windows))]
            {
                let _ = (events, wake);
                Err(StartError::Unsupported)
            }
        }
    }
}

/// True when this process can capture (administrator on Windows).
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        windows::is_elevated()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Starts a second, elevated copy of the app with `args` (shows the Windows
/// consent prompt) and returns once it has been launched. `Err` carries a
/// sentence for the user, including when they declined the prompt.
pub fn relaunch_elevated(args: &[&str]) -> Result<(), String> {
    #[cfg(windows)]
    {
        windows::relaunch_elevated(args)
    }
    #[cfg(not(windows))]
    {
        let _ = args;
        Err("Watching live traffic is only available on Windows.".into())
    }
}
