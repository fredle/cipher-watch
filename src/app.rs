//! The window. This file holds the app's state and what happens over time
//! (capture events, rebuilding the view, history, licence, elevation); the
//! drawing is split by area into the submodules:
//!
//! - `header`: the status, headline sentence, three-part bar, main button
//! - `body`: the Apps | Sites switch, the virtualised list, the detail pane
//! - `pages`: first run, waiting, the Pro page, more options, the footer
//! - `scenes`: the made-up states for Store screenshots
//!
//! The footer with the auto-update toggle and version is required on every
//! factory app (it is in `pages`).

mod body;
mod header;
mod pages;
mod scenes;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, channel};

use cipher_watch_engine::classify::apply_auth;
use cipher_watch_engine::model::{AuthKey, Finding, FindingUpdate, Verdict, unix_ms};
use cipher_watch_engine::store::{AppId, HISTORY_FILE, Scope, Store};
use eframe::egui;

use crate::capture::{self, CaptureState, Event, SourceKind, StartError};
use crate::licence::{self, Feature, Tier};
use crate::shots::Shots;
use crate::theme;
use crate::view::{self, Detail, ListKind, Motion, RowKey, Snapshot};

const WIDTH: f32 = 1100.0;
const HEIGHT: f32 = 780.0;
const MIN_WIDTH: f32 = 900.0;
const MIN_HEIGHT: f32 = 620.0;
/// How many scenes screenshot mode captures (see `show_scene`).
const SHOT_SCENES: usize = 4;
/// With `--review`, screenshot mode also captures every designed state.
const REVIEW_SCENES: usize = 14;
/// The list is rebuilt at most this often while connections stream in.
const REBUILD_SECS: f64 = 0.25;
/// History is saved at most this often (Pro).
const SAVE_SECS: f64 = 60.0;
/// Events handled per frame at most, so a flood never stalls the window.
const EVENTS_PER_FRAME: usize = 5_000;
/// Live connections remembered for folding in certificate probe results.
const MAX_PROBE_PENDING: usize = 4_096;

/// The app's own icon for the title bar and taskbar, drawn by
/// `assets/make-icon.ps1`. Without it the window shows egui's logo.
fn window_icon() -> egui::IconData {
    egui::IconData {
        rgba: include_bytes!("../assets/icon-64.rgba").to_vec(),
        width: 64,
        height: 64,
    }
}

pub fn run(args: Vec<String>) -> eframe::Result<()> {
    let viewport = egui::ViewportBuilder::default()
        .with_title("Cipher Watch")
        .with_inner_size([WIDTH, HEIGHT])
        .with_min_inner_size([MIN_WIDTH, MIN_HEIGHT])
        .with_icon(window_icon());
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "Cipher Watch",
        options,
        Box::new(move |cc| Ok(Box::new(App::new(&args, &cc.egui_ctx)))),
    )
}

/// Where watching stands, for the header and the designed states.
#[derive(Clone, Debug, PartialEq)]
enum Watch {
    /// Not started in this window.
    Idle,
    /// Windows' permission prompt is open (it may be behind this window).
    Elevating,
    /// A source is running: waiting for the first connection, or seeing them.
    Running(CaptureState),
    Paused,
    /// Windows' permission prompt was declined or could not be shown.
    NeedsAdmin(String),
    Failed(String),
    /// Live capture is not available on this system.
    Unsupported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Page {
    Main,
    Pro,
}

#[derive(Clone, Debug, PartialEq)]
enum ToastKind {
    /// A new exposed connection (Pro alert); the row to show.
    Alert(RowKey),
    /// A report was saved here.
    Saved(PathBuf),
    Problem,
}

#[derive(Clone, Debug)]
struct Toast {
    kind: ToastKind,
    text: String,
}

/// What the window knows about an app beyond the store: its publisher and
/// icon, from the capture layer.
struct AppMeta {
    id: AppId,
    publisher: Option<String>,
}

pub struct App {
    settings: crate::settings::Settings,
    version: String,
    shots: Option<Shots>,
    review: bool,

    // Data.
    store: Store,
    tx: Sender<Event>,
    rx: Receiver<Event>,
    source: Option<capture::Handle>,
    source_kind: Option<SourceKind>,
    watch: Watch,
    /// The answer to Windows' permission prompt, from a helper thread.
    elevation: Option<Receiver<Result<(), String>>>,
    meta: HashMap<String, AppMeta>,
    icons: HashMap<String, egui::TextureHandle>,
    /// Live connections waiting on a certificate probe, by update id.
    probe_pending: HashMap<u64, (AppId, FindingUpdate)>,
    /// Probe results, applied to later connections to the same endpoint.
    probes: HashMap<(String, u16), AuthKey>,
    /// Apps already alerted about this session.
    alerted: HashSet<String>,
    dirty: bool,
    last_build: f64,
    history_dirty: bool,
    last_save: f64,
    /// egui time of the newest connection, for the live indicator.
    last_event: f64,

    // What is shown.
    snap: Snapshot,
    motion: Motion,
    visible: Vec<usize>,
    kind: ListKind,
    query: String,
    selected: Option<RowKey>,
    detail: Option<Detail>,
    detail_at: f64,
    page: Page,
    options_open: bool,
    confirm_clear: bool,
    toast: Option<Toast>,
    focus_search: bool,
    /// A row to give keyboard focus to when it is next drawn.
    focus_row: Option<RowKey>,

    // Licence.
    licence: licence::State,
    licence_text: String,
    licence_error: Option<String>,
}

/// Tells live capture whether to run certificate probes.
fn apply_probe_setting(on: bool) {
    #[cfg(windows)]
    capture::windows::set_probe_enabled(on);
    #[cfg(not(windows))]
    let _ = on;
}

fn now_ms() -> u64 {
    unix_ms(std::time::SystemTime::now())
}

fn history_path() -> PathBuf {
    crate::settings::data_dir().join(HISTORY_FILE)
}

impl App {
    fn new(args: &[String], ctx: &egui::Context) -> Self {
        theme::apply(ctx);
        theme::install_fonts(ctx);
        // For checking both looks without changing Windows' setting.
        if let Some(theme) = crate::shots::theme_from_args(args) {
            ctx.set_theme(theme);
        }
        let shots = Shots::from_args(args);
        let (tx, rx) = channel();
        let stored_key = licence::load();
        let mut app = Self {
            settings: crate::settings::load(),
            version: crate::update::current_version(),
            shots,
            review: args.iter().any(|a| a == "--review"),
            store: Store::new(),
            tx,
            rx,
            source: None,
            source_kind: None,
            watch: Watch::Idle,
            elevation: None,
            meta: HashMap::new(),
            icons: HashMap::new(),
            probe_pending: HashMap::new(),
            probes: HashMap::new(),
            alerted: HashSet::new(),
            dirty: false,
            last_build: f64::NEG_INFINITY,
            history_dirty: false,
            last_save: 0.0,
            last_event: f64::NEG_INFINITY,
            snap: view::snapshot(&Store::new(), Scope::Session),
            motion: Motion::default(),
            visible: Vec::new(),
            kind: ListKind::Apps,
            query: String::new(),
            selected: None,
            detail: None,
            detail_at: 0.0,
            page: Page::Main,
            options_open: false,
            confirm_clear: false,
            toast: None,
            focus_search: false,
            focus_row: None,
            licence: licence::state(stored_key.as_deref(), licence::now_unix()),
            licence_text: String::new(),
            licence_error: None,
        };
        if app.shots.is_some() {
            // Screenshots show the app as a new user first sees it, settled
            // (no motion), at 100% unless `--scale` asks for another.
            let scale = args
                .iter()
                .position(|a| a == "--scale")
                .and_then(|i| args.get(i + 1))
                .and_then(|s| s.parse::<f32>().ok())
                .filter(|s| (0.5..=3.0).contains(s))
                .unwrap_or(1.0);
            ctx.set_pixels_per_point(scale);
            // Keep the same logical size, so 150% shows the same layout
            // larger; `--size 900x620` checks another size (the minimum).
            let size = args
                .iter()
                .position(|a| a == "--size")
                .and_then(|i| args.get(i + 1))
                .and_then(|s| s.split_once('x'))
                .and_then(|(w, h)| Some(egui::vec2(w.parse().ok()?, h.parse().ok()?)))
                .unwrap_or(egui::vec2(WIDTH, HEIGHT));
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(size));
            theme::set_motion(ctx, false);
            app.settings = crate::settings::Settings::default();
            app.version = env!("CARGO_PKG_VERSION").to_owned();
            app.licence = licence::State::Free;
            return app;
        }
        apply_probe_setting(app.settings.probe_certificates);
        app.kind = if app.settings.show_endpoints { ListKind::Endpoints } else { ListKind::Apps };
        if app.allows(Feature::History) {
            // A damaged history file is set aside, not fatal.
            if app.store.load(&history_path()).is_err() {
                let _ = std::fs::rename(history_path(), history_path().with_extension("json.damaged"));
            }
        }
        app.rebuild(0.0, false);
        if args.iter().any(|a| a == "--demo") {
            app.start(ctx, SourceKind::Demo);
        } else if args.iter().any(|a| a == "--watch") {
            app.start(ctx, SourceKind::Live);
        }
        app
    }

    /// Saves settings, except in screenshot mode.
    fn save(&self) {
        if self.shots.is_none() {
            crate::settings::save(&self.settings);
        }
    }

    fn tier(&self) -> Tier {
        self.licence.tier()
    }

    fn allows(&self, feature: Feature) -> bool {
        licence::allows(self.tier(), feature)
    }

    /// Session only, unless Pro and the history view is on.
    fn scope(&self) -> Scope {
        if self.settings.show_history && self.allows(Feature::History) { Scope::All } else { Scope::Session }
    }

    fn is_demo(&self) -> bool {
        self.source_kind == Some(SourceKind::Demo)
    }

    // ------------------------------------------------------------ watching

    /// Starts a source. Live capture without administrator rights relaunches
    /// the app elevated (Windows' prompt) and closes this window.
    fn start(&mut self, ctx: &egui::Context, kind: SourceKind) {
        self.source = None;
        let wake_ctx = ctx.clone();
        match capture::start(kind, self.tx.clone(), move || wake_ctx.request_repaint()) {
            Ok(handle) => {
                self.source = Some(handle);
                self.source_kind = Some(kind);
                self.watch = Watch::Running(CaptureState::Waiting);
                if !self.settings.has_watched {
                    self.settings.has_watched = true;
                    self.save();
                }
            }
            Err(StartError::NeedsElevation) => {
                // The prompt blocks until answered, so ask from a helper
                // thread and keep the window responsive meanwhile.
                let (tx, rx) = channel();
                let wake = ctx.clone();
                std::thread::spawn(move || {
                    let _ = tx.send(capture::relaunch_elevated(&["--watch"]));
                    wake.request_repaint();
                });
                self.elevation = Some(rx);
                self.watch = Watch::Elevating;
            }
            Err(StartError::Unsupported) => self.watch = Watch::Unsupported,
            Err(StartError::Other(sentence)) => self.watch = Watch::Failed(sentence),
        }
    }

    /// Picks up the answer to Windows' permission prompt: on yes the
    /// elevated copy takes over and this window closes.
    fn poll_elevation(&mut self, ctx: &egui::Context) {
        let Some(rx) = &self.elevation else { return };
        match rx.try_recv() {
            Ok(Ok(())) => {
                self.elevation = None;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Ok(Err(sentence)) => {
                self.elevation = None;
                self.watch = Watch::NeedsAdmin(sentence);
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.elevation = None;
                self.watch = Watch::NeedsAdmin("Windows did not answer the permission request.".into());
            }
        }
    }

    fn pause(&mut self) {
        self.source = None;
        self.watch = Watch::Paused;
    }

    /// The header's one button.
    fn primary_pressed(&mut self, ctx: &egui::Context) {
        match &self.watch {
            Watch::Running(_) => self.pause(),
            Watch::Elevating => {}
            Watch::Unsupported => self.start(ctx, SourceKind::Demo),
            Watch::Paused => {
                let kind = self.source_kind.unwrap_or(SourceKind::Live);
                self.start(ctx, kind);
            }
            Watch::Idle | Watch::NeedsAdmin(_) | Watch::Failed(_) => {
                let kind = if self.is_demo() { SourceKind::Demo } else { SourceKind::Live };
                self.start(ctx, kind);
            }
        }
    }

    /// Takes whatever the source has sent since the last frame.
    fn drain(&mut self, ctx: &egui::Context, now: f64) {
        for _ in 0..EVENTS_PER_FRAME {
            let Ok(event) = self.rx.try_recv() else { break };
            match event {
                Event::Finding { app, update } => {
                    let id = match app {
                        Some(info) => {
                            let key = view::app_key(&info.id);
                            if let Some(rgba) = info.icon_rgba.as_deref().filter(|p| p.len() == 32 * 32 * 4)
                                && !self.icons.contains_key(&key)
                            {
                                let image = egui::ColorImage::from_rgba_unmultiplied([32, 32], rgba);
                                let texture = ctx.load_texture(format!("icon-{key}"), image, egui::TextureOptions::LINEAR);
                                self.icons.insert(key.clone(), texture);
                            }
                            let id = info.id.clone();
                            self.meta.entry(key).or_insert(AppMeta { id: info.id, publisher: info.publisher });
                            id
                        }
                        None => AppId::new(view::UNKNOWN_APP, None),
                    };
                    self.take_finding(ctx, id, update, true);
                    self.last_event = now;
                    if self.watch == Watch::Running(CaptureState::Waiting) {
                        self.watch = Watch::Running(CaptureState::Watching);
                    }
                }
                Event::Probe { host, port, auth } => {
                    if self.settings.probe_certificates {
                        self.take_probe(host, port, auth);
                    }
                }
                Event::State(state) => match state {
                    // The source keeps running: live capture recovers by
                    // itself when a network adapter comes back.
                    CaptureState::Failed(sentence) => self.watch = Watch::Failed(sentence),
                    CaptureState::Stopped => {
                        if matches!(self.watch, Watch::Running(_)) {
                            self.source = None;
                            self.watch = Watch::Paused;
                        }
                    }
                    CaptureState::Waiting if !self.snap.app_rows.is_empty() || self.dirty => {
                        self.watch = Watch::Running(CaptureState::Watching);
                    }
                    other => self.watch = Watch::Running(other),
                },
            }
        }
    }

    /// Records one connection; raises a Pro alert for an app's first exposed
    /// connection this session.
    fn take_finding(&mut self, ctx: &egui::Context, id: AppId, mut update: FindingUpdate, live: bool) {
        if let Some(auth) = update
            .finding
            .server_name
            .as_ref()
            .and_then(|h| self.probes.get(&(h.clone(), update.finding.remote.port())))
            && update.finding.auth.is_none()
        {
            apply_auth(&mut update.finding, auth.clone());
        }
        let key = view::app_key(&id);
        if live
            && update.finding.verdict == Verdict::Exposed
            && self.alerted.insert(key.clone())
            && self.allows(Feature::Alerts)
            && self.settings.alerts
        {
            self.alert(ctx, &id, &update.finding, key);
        }
        self.store.record(&id, &update);
        if update.probe_suggested {
            if self.probe_pending.len() >= MAX_PROBE_PENDING {
                self.probe_pending.clear();
            }
            self.probe_pending.insert(update.id, (id, update));
        }
        self.dirty = true;
        self.history_dirty = true;
    }

    fn alert(&mut self, ctx: &egui::Context, id: &AppId, f: &Finding, key: String) {
        let site = view::endpoint_label(&cipher_watch_engine::store::Endpoint::of(f));
        self.toast = Some(Toast {
            kind: ToastKind::Alert(RowKey::App(key)),
            text: format!("{} just made an exposed connection to {site}.", id.name),
        });
        let focused = ctx.input(|i| i.viewport().focused).unwrap_or(true);
        if !focused && self.shots.is_none() {
            ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(egui::UserAttentionType::Informational));
        }
    }

    /// Folds a certificate probe result into the connections it belongs to.
    fn take_probe(&mut self, host: String, port: u16, auth: AuthKey) {
        for (app, update) in self.probe_pending.values_mut() {
            let f = &update.finding;
            if f.server_name.as_deref() == Some(host.as_str()) && f.remote.port() == port && f.auth.is_none() {
                apply_auth(&mut update.finding, auth.clone());
                self.store.record(app, update);
                self.dirty = true;
            }
        }
        self.probes.insert((host, port), auth);
    }

    /// Rebuilds rows, headline and detail from the store.
    fn rebuild(&mut self, now: f64, animate: bool) {
        self.snap = view::snapshot(&self.store, self.scope());
        self.motion.apply(&mut self.snap.app_rows, now, animate);
        self.motion.apply(&mut self.snap.endpoint_rows, now, animate);
        self.refilter();
        self.rebuild_detail(now);
        self.dirty = false;
        self.last_build = now;
    }

    fn rows(&self) -> &[view::Row] {
        match self.kind {
            ListKind::Apps => &self.snap.app_rows,
            ListKind::Endpoints => &self.snap.endpoint_rows,
        }
    }

    fn refilter(&mut self) {
        self.visible = view::filter(self.rows(), &self.query, self.settings.exposed_only);
    }

    fn rebuild_detail(&mut self, now: f64) {
        self.detail_at = now;
        let scope = self.scope();
        self.detail = match &self.selected {
            None => None,
            Some(RowKey::App(key)) => {
                let summary = self.snap.apps.iter().find(|a| view::app_key(&a.app) == *key);
                let meta = self.meta.get(key);
                let id = summary.map(|a| a.app.clone()).or_else(|| meta.map(|m| m.id.clone()));
                id.map(|id| {
                    view::app_detail(&self.store, scope, &id, meta.and_then(|m| m.publisher.as_deref()), now_ms())
                })
            }
            Some(RowKey::Endpoint(endpoint)) => Some(view::endpoint_detail(&self.store, scope, endpoint, now_ms())),
        };
        if self.detail.as_ref().is_some_and(|d| d.conns.is_empty()) {
            self.detail = None;
        }
    }

    fn select(&mut self, key: Option<RowKey>, now: f64) {
        if self.selected != key {
            self.selected = key;
            self.rebuild_detail(now);
        }
    }

    fn set_kind(&mut self, kind: ListKind, now: f64) {
        if self.kind != kind {
            self.kind = kind;
            self.settings.show_endpoints = kind == ListKind::Endpoints;
            self.save();
            self.selected = None;
            self.detail = None;
            self.refilter();
            let _ = now;
        }
    }

    fn save_history(&mut self, now: f64) {
        if self.shots.is_none() && self.history_dirty && self.allows(Feature::History) {
            let _ = self.store.save(&history_path());
            self.history_dirty = false;
            self.last_save = now;
        }
    }

    fn clear_history(&mut self, now: f64) {
        if self.shots.is_none() {
            let _ = std::fs::remove_file(history_path());
        }
        self.store = Store::new();
        self.probe_pending.clear();
        self.alerted.clear();
        self.motion.clear();
        self.selected = None;
        self.history_dirty = false;
        self.rebuild(now, false);
    }

    fn export(&mut self) {
        let scope = self.scope();
        let records = self.store.records(scope);
        let note = match scope {
            Scope::Session => "Connections seen since Cipher Watch was opened.",
            Scope::All => "All saved history.",
        };
        let dir = crate::export::downloads_dir();
        self.toast = Some(match crate::export::write_reports(&dir, &records, &self.snap.overview, now_ms(), note) {
            Ok(path) => Toast {
                text: format!(
                    "Report saved as {} in {}, with a CSV copy beside it.",
                    path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
                    dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
                ),
                kind: ToastKind::Saved(path),
            },
            Err(sentence) => Toast { kind: ToastKind::Problem, text: sentence },
        });
    }

    fn unlock(&mut self) {
        match licence::Licence::parse_and_verify(&self.licence_text, licence::now_unix()) {
            Ok(l) => match licence::save(&self.licence_text) {
                Ok(()) => {
                    self.licence = licence::State::Pro { expires: l.expires };
                    self.licence_error = None;
                    self.licence_text.clear();
                    // History starts from now on; load anything saved before.
                    let _ = self.store.load(&history_path());
                    self.dirty = true;
                }
                Err(e) => self.licence_error = Some(format!("The key is valid but could not be saved: {e}.")),
            },
            Err(e) => self.licence_error = Some(e.to_string()),
        }
    }

    fn remove_key(&mut self) {
        licence::clear();
        self.licence = licence::State::Free;
        self.settings.show_history = false;
        self.save();
        self.dirty = true;
    }

    /// Per-frame bookkeeping: events in, view rebuilt when due, history
    /// saved, and repaints requested only while something changes.
    fn tick(&mut self, ctx: &egui::Context) {
        let now = ctx.input(|i| i.time);
        self.poll_elevation(ctx);
        self.drain(ctx, now);
        if self.dirty {
            let wait = self.last_build + REBUILD_SECS - now;
            if wait <= 0.0 {
                self.rebuild(now, true);
            } else {
                ctx.request_repaint_after(std::time::Duration::from_secs_f64(wait));
            }
        }
        if matches!(self.watch, Watch::Running(_)) {
            // "4 min ago" stays true, and the live dot's ripple plays out.
            if now - self.detail_at > 30.0 {
                self.rebuild_detail(now);
            }
            ctx.request_repaint_after(std::time::Duration::from_secs(30));
            if now - self.last_event < theme::RIPPLE_SECS {
                ctx.request_repaint();
            }
        }
        if self.history_dirty && now - self.last_save > SAVE_SECS {
            self.save_history(now);
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui_root: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui_root.ctx().clone();
        let scenes = if self.review { REVIEW_SCENES } else { SHOT_SCENES };
        if let Some(scene) = self.shots.as_mut().and_then(|shots| shots.drive(&ctx, scenes)) {
            self.show_scene(&ctx, scene);
        }
        self.tick(&ctx);
        self.keys(&ctx);
        let p = theme::palette(&ctx);
        egui::Panel::bottom("footer")
            .frame(egui::Frame::new().fill(p.bg).inner_margin(egui::Margin::symmetric(16, 8)))
            .show_separator_line(false)
            .show(ui_root, |ui| self.footer(ui));
        if self.options_open && self.page == Page::Main {
            egui::Panel::bottom("options")
                .frame(egui::Frame::new().fill(p.bg).inner_margin(egui::Margin { left: 16, right: 16, top: 0, bottom: 0 }))
                .show_separator_line(false)
                .show(ui_root, |ui| self.options(ui));
        }
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(p.bg).inner_margin(egui::Margin { left: 16, right: 16, top: 16, bottom: 4 }))
            .show(ui_root, |ui| match self.page {
                Page::Main => self.main_ui(ui),
                Page::Pro => self.pro_page(ui),
            });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.source = None;
        self.save_history(f64::INFINITY);
    }
}
