//! Small persisted preferences in %LOCALAPPDATA%\CipherWatch\settings.json.
//! Add app-specific fields here, always with `#[serde(default)]` so older
//! settings files keep loading.

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Settings {
    /// Check for updates in the background and install them silently.
    #[serde(default = "default_true")]
    pub auto_update: bool,
    /// Unix seconds of the last background update check, to throttle to once
    /// a day.
    #[serde(default)]
    pub last_update_check: u64,
    /// Open a second connection to TLS 1.3 servers to learn their
    /// certificate key type (SPEC "probe"). On by default; can be switched off.
    #[serde(default = "default_true")]
    pub probe_certificates: bool,
    /// Pro: tell the user when an app makes a new exposed connection.
    #[serde(default = "default_true")]
    pub alerts: bool,
    /// Pro: keep watching from the notification area when the window closes.
    #[serde(default)]
    pub run_in_tray: bool,
    /// Pro: open in the notification area when signing in to Windows
    /// (needs `run_in_tray`). Kept in step with the user's Run key.
    #[serde(default)]
    pub start_with_windows: bool,
    /// The list shown last: false = apps, true = sites and servers.
    #[serde(default)]
    pub show_endpoints: bool,
    /// The "Exposed only" filter.
    #[serde(default)]
    pub exposed_only: bool,
    /// Pro: show all saved history rather than this session only.
    #[serde(default)]
    pub show_history: bool,
    /// The first-run story has been seen and watching started once.
    #[serde(default)]
    pub has_watched: bool,
    /// Display language; `None` follows Windows.
    #[serde(default)]
    pub language: Option<crate::i18n::Lang>,
    /// "Rate it on the Store" bookkeeping (src/rate.rs). Local only.
    #[serde(default)]
    pub rate: crate::rate::RateState,
}

fn default_true() -> bool {
    true
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            auto_update: true,
            last_update_check: 0,
            probe_certificates: true,
            alerts: true,
            run_in_tray: false,
            start_with_windows: false,
            show_endpoints: false,
            exposed_only: false,
            show_history: false,
            has_watched: false,
            language: None,
            rate: Default::default(),
        }
    }
}

pub fn data_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".into()))
        .join("CipherWatch")
}

fn settings_path() -> std::path::PathBuf {
    data_dir().join("settings.json")
}

pub fn load() -> Settings {
    std::fs::read_to_string(settings_path())
        .ok()
        .and_then(|s| parse(&s))
        .unwrap_or_default()
}

/// Settings from the file's text; `None` when it is not valid JSON.
fn parse(text: &str) -> Option<Settings> {
    serde_json::from_str(text).ok()
}

pub fn save(settings: &Settings) {
    let _ = std::fs::create_dir_all(data_dir());
    if let Ok(json) = serde_json::to_string_pretty(settings) {
        let _ = std::fs::write(settings_path(), json);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_every_field() {
        let s = Settings {
            auto_update: false,
            last_update_check: 42,
            probe_certificates: false,
            alerts: false,
            run_in_tray: true,
            start_with_windows: true,
            show_endpoints: true,
            exposed_only: true,
            show_history: true,
            has_watched: true,
            language: Some(crate::i18n::Lang::ZhHant),
            rate: crate::rate::RateState { good_sessions: 2, shown_version: "0.1.4".into(), closed: true },
        };
        let json = serde_json::to_string(&s).unwrap();
        assert_eq!(parse(&json), Some(s));
    }

    #[test]
    fn older_files_keep_loading_with_defaults() {
        // A file written by the template, before the app's own fields.
        let old = r#"{ "auto_update": false, "last_update_check": 7 }"#;
        let s = parse(old).unwrap();
        assert!(!s.auto_update);
        assert_eq!(s.last_update_check, 7);
        assert!(s.probe_certificates, "probe defaults to on");
        assert!(s.alerts);
        assert!(!s.run_in_tray && !s.start_with_windows && !s.exposed_only && !s.has_watched);
        assert_eq!(parse("{}"), Some(Settings::default()));
        assert_eq!(parse("not json"), None);
    }
}
