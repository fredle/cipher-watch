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
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Instant;

use cipher_watch_engine::classify::apply_auth;
use cipher_watch_engine::model::{AuthKey, Finding, FindingUpdate, Verdict, unix_ms};
use cipher_watch_engine::store::{AppId, HISTORY_FILE, Scope, Store};
use eframe::egui;

use crate::capture::{self, CaptureState, Event, SourceKind, StartError};
use crate::desktop::{self, TrayCommand};
use crate::i18n::{self, Lang, fill, s};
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
const REVIEW_SCENES: usize = 17;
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
/// Microsoft Store product id, for the review link (src/rate.rs).
const STORE_ID: &str = "XPFBZ2C60JCQ85";
/// Live watching, uninterrupted and with results, for this long before the
/// session counts as a good one (src/rate.rs).
const GOOD_WATCH_SECS: f64 = 600.0;

const ICON_RGBA: &[u8] = include_bytes!("../assets/icon-64.rgba");

fn window_icon() -> egui::IconData {
    egui::IconData {
        rgba: ICON_RGBA.to_vec(),
        width: 64,
        height: 64,
    }
}

pub fn run(args: Vec<String>) -> eframe::Result<()> {
    let shots = args.iter().any(|a| a == "--shots");
    // One Cipher Watch per sign-in: a second launch shows the first one's
    // window (it may be hidden in the tray) and ends here. The elevated copy
    // started by "Start watching" waits for the copy that launched it.
    let instance = if shots {
        None
    } else {
        match desktop::Instance::acquire(args.iter().any(|a| a == "--watch")) {
            Some(instance) => Some(instance),
            None => return Ok(()),
        }
    };
    let hidden = !shots && args.iter().any(|a| a == desktop::BACKGROUND_ARG) && tray_wanted_at_start();
    let viewport = egui::ViewportBuilder::default()
        .with_title("Cipher Watch")
        .with_inner_size([WIDTH, HEIGHT])
        .with_min_inner_size([MIN_WIDTH, MIN_HEIGHT])
        .with_icon(window_icon())
        .with_visible(!hidden);
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "Cipher Watch",
        options,
        Box::new(move |cc| Ok(Box::new(App::new(&args, &cc.egui_ctx, instance, hidden)))),
    )
}

/// Whether the app may start hidden in the tray: Pro with the tray option
/// on. Otherwise a `--background` start shows the window as usual.
fn tray_wanted_at_start() -> bool {
    let tier = licence::state(licence::load().as_deref(), licence::now_unix()).tier();
    crate::settings::load().run_in_tray && licence::allows(tier, Feature::BackgroundTray)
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
    /// The preview of the share card.
    Share,
}

/// The share card preview: what is on it and what the user chose.
struct ShareState {
    card: crate::share_card::Card,
    include_names: bool,
    /// Set once "Save and copy" is pressed: the card's place in the window,
    /// waiting for the screenshot it is cut from.
    capture: Option<egui::Rect>,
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
    /// The display language: the setting, else Windows' own.
    lang: Lang,
    version: String,
    /// "What would make this better?" (src/feedback.rs).
    feedback: crate::feedback::Feedback,
    /// The "Rate it on the Store" line (src/rate.rs).
    rate: crate::rate::RatePrompt,
    /// When live watching last started or recovered without a problem.
    good_since: Option<f64>,
    /// Something failed this session: no rating line.
    had_problem: bool,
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
    /// When history was last saved; wall clock, because egui's time stands
    /// still while the window is hidden.
    save_clock: Instant,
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
    /// The share card being previewed (Page::Share).
    share: Option<ShareState>,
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

    // The notification area (Pro).
    tray: Option<desktop::Tray>,
    instance: Option<desktop::Instance>,
    /// Another launch asked this copy to show its window.
    show_requested: Arc<AtomicBool>,
    /// The window is hidden in the tray.
    hidden: bool,
    /// Closing for real (Quit, or handing over to the elevated copy), not
    /// hiding to the tray.
    quitting: bool,
    told_about_tray: bool,
    /// The licence changed: create or remove the tray on the next tick.
    wants_tray_sync: bool,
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
    fn new(args: &[String], ctx: &egui::Context, instance: Option<desktop::Instance>, hidden: bool) -> Self {
        theme::apply(ctx);
        let settings = crate::settings::load();
        let shots = Shots::from_args(args);
        // Screenshots are English unless `--lang xx` asks for another.
        let lang = if shots.is_some() {
            args.iter()
                .position(|a| a == "--lang")
                .and_then(|i| args.get(i + 1))
                .and_then(|code| Lang::from_code(code))
                .unwrap_or(Lang::En)
        } else {
            settings.language.unwrap_or_else(Lang::system)
        };
        i18n::set(lang);
        theme::install_fonts(ctx, &[lang, Lang::system()]);
        // For checking both looks without changing Windows' setting.
        if let Some(theme) = crate::shots::theme_from_args(args) {
            ctx.set_theme(theme);
        }
        let (tx, rx) = channel();
        let stored_key = licence::load();
        let mut app = Self {
            settings,
            lang,
            version: crate::update::current_version(),
            rate: Default::default(),
            good_since: None,
            had_problem: false,
            feedback: {
                let mut f = crate::feedback::Feedback::default();
                f.set_texts(lang.feedback_texts());
                f
            },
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
            save_clock: Instant::now(),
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
            share: None,
            options_open: false,
            confirm_clear: false,
            toast: None,
            focus_search: false,
            focus_row: None,
            licence: licence::state(stored_key.as_deref(), licence::now_unix()),
            licence_text: String::new(),
            licence_error: None,
            tray: None,
            instance,
            show_requested: Arc::new(AtomicBool::new(false)),
            hidden,
            quitting: false,
            told_about_tray: false,
            wants_tray_sync: false,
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
        if let Some(instance) = &app.instance {
            instance.on_show_request(ctx.clone(), app.show_requested.clone());
        }
        app.sync_tray(ctx);
        let _ = app.sync_autostart();
        if app.hidden {
            // eframe shows a new window after its first frame whatever the
            // builder said; ask again so a --background start stays hidden.
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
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

    /// Switches the display language: everything built from text (the list,
    /// the headline, the detail) is rebuilt, and the fonts for the new
    /// language are loaded.
    fn set_language(&mut self, lang: Lang, ctx: &egui::Context) {
        self.lang = lang;
        self.feedback.set_texts(lang.feedback_texts());
        i18n::set(lang);
        theme::install_fonts(ctx, &[lang, Lang::system()]);
        self.settings.language = Some(lang);
        self.save();
        let now = ctx.input(|i| i.time);
        self.rebuild(now, false);
        ctx.request_repaint();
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
                // From the tray, the elevated copy starts in the tray too.
                let args: Vec<&'static str> =
                    if self.hidden { vec!["--watch", desktop::BACKGROUND_ARG] } else { vec!["--watch"] };
                std::thread::spawn(move || {
                    let _ = tx.send(capture::relaunch_elevated(&args));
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
                self.quitting = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Ok(Err(sentence)) => {
                self.elevation = None;
                self.watch = Watch::NeedsAdmin(sentence);
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.elevation = None;
                self.watch = Watch::NeedsAdmin(s().e_no_answer.into());
            }
        }
    }

    /// Sample data is on screen: the header's button and the tray's offer
    /// real watching instead of pausing the sample.
    fn sample_showing(&self) -> bool {
        self.is_demo() && matches!(self.watch, Watch::Running(_) | Watch::Paused)
    }

    /// Drops everything the sample put on screen, so real watching starts
    /// clean (with Pro's saved history, if there is any).
    fn leave_sample(&mut self) {
        self.source = None;
        self.source_kind = None;
        self.watch = Watch::Idle;
        // Whatever the sample had still queued goes with the old channel.
        (self.tx, self.rx) = channel();
        self.store = Store::new();
        if self.shots.is_none() && self.allows(Feature::History) {
            let _ = self.store.load(&history_path());
        }
        self.meta.clear();
        self.icons.clear();
        self.probe_pending.clear();
        self.probes.clear();
        self.alerted.clear();
        self.motion.clear();
        self.query.clear();
        self.selected = None;
        self.focus_row = None;
        self.detail = None;
        self.share = None;
        self.toast = None;
        self.history_dirty = false;
        self.last_event = f64::NEG_INFINITY;
        self.rebuild(0.0, false);
    }

    fn pause(&mut self) {
        self.source = None;
        self.watch = Watch::Paused;
    }

    /// The header's one button.
    fn primary_pressed(&mut self, ctx: &egui::Context) {
        if self.sample_showing() {
            self.leave_sample();
            self.start(ctx, SourceKind::Live);
            return;
        }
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
            text: fill(s().alert_text, &[("app", &view::display_name(&id.name)), ("site", &site)]),
        });
        let focused = ctx.input(|i| i.viewport().focused).unwrap_or(true);
        if (self.hidden || !focused) && self.shots.is_none() {
            if let Some(tray) = &self.tray {
                tray.notify(
                    s().alert_title,
                    &fill(s().alert_text, &[("app", &view::display_name(&id.name)), ("site", &site)]),
                );
            } else {
                ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                    egui::UserAttentionType::Informational,
                ));
            }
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

    fn save_history(&mut self) {
        // Sample findings never go into the user's history.
        if self.shots.is_none() && !self.is_demo() && self.history_dirty && self.allows(Feature::History) {
            let _ = self.store.save(&history_path());
            self.history_dirty = false;
            self.save_clock = Instant::now();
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
            Scope::Session => s().note_session,
            Scope::All => s().note_all,
        };
        let dir = crate::export::downloads_dir();
        self.toast = Some(match crate::export::write_reports(&dir, &records, &self.snap.overview, now_ms(), note) {
            Ok(path) => Toast {
                text: fill(
                    s().saved_text,
                    &[
                        ("file", &path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()),
                        ("folder", &dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()),
                    ],
                ),
                kind: ToastKind::Saved(path),
            },
            Err(sentence) => Toast { kind: ToastKind::Problem, text: sentence },
        });
    }

    /// "Share result": opens the preview of the share card (free for
    /// everyone). Nothing opens when no app has been rated yet.
    fn open_share(&mut self) {
        let card = {
            let records = self.store.records(self.scope());
            crate::share_card::Card::from_records(&records, now_ms())
        };
        if card.has_result() {
            self.share = Some(ShareState { card, include_names: false, capture: None });
            self.page = Page::Share;
        }
    }

    /// Once the screenshot asked for by "Save and copy" arrives: cut the
    /// card out of it, save it as a PNG in Downloads and put it on the
    /// clipboard.
    fn finish_share(&mut self, ctx: &egui::Context) {
        let Some(rect) = self.share.as_ref().and_then(|share| share.capture) else { return };
        let image = ctx.input(|i| {
            i.raw.events.iter().find_map(|event| match event {
                egui::Event::Screenshot { image, .. } => Some(image.clone()),
                _ => None,
            })
        });
        let Some(image) = image else { return };
        let Some(share) = self.share.take() else { return };
        self.page = Page::Main;
        let ppp = ctx.pixels_per_point();
        let x = ((rect.min.x * ppp).round().max(0.0) as usize).min(image.width().saturating_sub(1));
        let y = ((rect.min.y * ppp).round().max(0.0) as usize).min(image.height().saturating_sub(1));
        let w = ((rect.width() * ppp).round() as usize).min(image.width() - x);
        let h = ((rect.height() * ppp).round() as usize).min(image.height() - y);
        let card = image.region_by_pixels([x, y], [w, h]);
        let dir = crate::export::downloads_dir();
        let path = dir.join(crate::share_card::file_name(&share.card.date));
        let _ = std::fs::create_dir_all(&dir);
        self.toast = Some(match crate::shots::write_png(&path, card.width(), card.height(), card.as_raw()) {
            Ok(()) => {
                ctx.copy_image(card);
                Toast {
                    text: fill(
                        s().sc_saved_copied,
                        &[
                            ("file", &path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()),
                            ("folder", &dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()),
                        ],
                    ),
                    kind: ToastKind::Saved(path),
                }
            }
            Err(e) => Toast {
                kind: ToastKind::Problem,
                text: fill(s().e_report_save, &[("dir", &dir.display().to_string()), ("e", &e.to_string())]),
            },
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
                    self.wants_tray_sync = true;
                }
                Err(e) => self.licence_error = Some(fill(s().key_save_failed, &[("e", &e.to_string())])),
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
        self.wants_tray_sync = true;
    }

    // ------------------------------------------------------------ tray

    fn tray_on(&self) -> bool {
        self.shots.is_none() && self.settings.run_in_tray && self.allows(Feature::BackgroundTray)
    }

    /// Adds or removes the tray icon to match the setting and licence.
    fn sync_tray(&mut self, ctx: &egui::Context) {
        if self.tray_on() {
            if self.tray.is_none() {
                self.tray = desktop::Tray::new(ctx.clone(), ICON_RGBA);
            }
        } else {
            self.tray = None;
        }
        if self.hidden && self.tray.is_none() {
            // Never leave a hidden window with no way back to it.
            self.show_window(ctx);
        }
    }

    /// Adds or removes "Start with Windows" to match the setting and licence.
    fn sync_autostart(&self) -> Result<(), String> {
        if self.shots.is_some() {
            return Ok(());
        }
        desktop::autostart::set(self.tray_on() && self.settings.start_with_windows)
    }

    fn hide_window(&mut self, ctx: &egui::Context) {
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        self.hidden = true;
        if !self.told_about_tray
            && let Some(tray) = &self.tray
        {
            tray.notify(s().tray_title, s().tray_body);
            self.told_about_tray = true;
        }
    }

    fn show_window(&mut self, ctx: &egui::Context) {
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        self.hidden = false;
        self.dirty = true;
        ctx.request_repaint();
    }

    fn quit(&mut self, ctx: &egui::Context) {
        self.quitting = true;
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        ctx.request_repaint();
    }

    /// Show requests from other launches, tray clicks and menu choices, and
    /// the tray's tooltip.
    fn tray_tick(&mut self, ctx: &egui::Context) {
        if self.wants_tray_sync {
            self.wants_tray_sync = false;
            self.sync_tray(ctx);
            let _ = self.sync_autostart();
        }
        if self.show_requested.swap(false, Ordering::SeqCst) {
            self.show_window(ctx);
        }
        let commands = self.tray.as_ref().map(desktop::Tray::commands).unwrap_or_default();
        for command in commands {
            match command {
                TrayCommand::Open => self.show_window(ctx),
                TrayCommand::ToggleWatching => {
                    if !matches!(self.watch, Watch::Elevating) {
                        self.primary_pressed(ctx);
                    }
                }
                TrayCommand::Quit => self.quit(ctx),
            }
        }
        if let Some(tray) = &self.tray {
            // With sample data up, the menu says "Start watching".
            let watching = matches!(self.watch, Watch::Running(_)) && !self.is_demo();
            let t = s();
            let tip = match &self.watch {
                Watch::Running(_) if self.is_demo() => t.tip_sample,
                Watch::Running(_) => t.tip_watching,
                Watch::Paused => t.tip_paused,
                _ => "Cipher Watch",
            };
            tray.set_state(tip, watching);
        }
    }

    /// Per-frame bookkeeping: events in, view rebuilt when due, history
    /// saved, and repaints requested only while something changes.
    /// The "Rate it on the Store" signals (src/rate.rs). A good session is
    /// live watching with results, for ten minutes, nothing failing, never the
    /// sample data. Any failure, a problem toast or the feedback box takes the
    /// line away for this session.
    fn rate_tick(&mut self, now: f64) {
        let failing = matches!(self.watch, Watch::Failed(_) | Watch::NeedsAdmin(_))
            || self.toast.as_ref().is_some_and(|t| matches!(t.kind, ToastKind::Problem))
            || self.licence_error.is_some();
        if failing {
            self.had_problem = true;
        }
        if self.had_problem || self.feedback.in_use() {
            self.rate.bad_moment();
            self.good_since = None;
            return;
        }
        let watching = self.watch == Watch::Running(CaptureState::Watching)
            && !self.is_demo()
            && !self.snap.app_rows.is_empty()
            && self.shots.is_none();
        if !watching {
            self.good_since = None;
            return;
        }
        let since = *self.good_since.get_or_insert(now);
        if now - since >= GOOD_WATCH_SECS
            && self.rate.good_moment(&mut self.settings.rate, &self.version, STORE_ID)
        {
            self.save();
        }
    }

    fn tick(&mut self, ctx: &egui::Context) {
        let now = ctx.input(|i| i.time);
        self.tray_tick(ctx);
        self.poll_elevation(ctx);
        self.drain(ctx, now);
        // Hidden, egui's time stands still: rebuild when shown again.
        if self.dirty && !self.hidden {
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
        self.rate_tick(now);
        if self.history_dirty && self.save_clock.elapsed().as_secs_f64() > SAVE_SECS {
            self.save_history();
        }
    }
}

impl eframe::App for App {
    /// Runs before every frame, and also while the window is hidden in the
    /// tray (whenever a repaint is requested), so watching, alerts and
    /// history carry on there.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.tick(ctx);
    }

    fn ui(&mut self, ui_root: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui_root.ctx().clone();
        let scenes = if self.review { REVIEW_SCENES } else { SHOT_SCENES };
        if let Some(scene) = self.shots.as_mut().and_then(|shots| shots.drive(&ctx, scenes)) {
            self.show_scene(&ctx, scene);
        }
        if ctx.input(|i| i.viewport().close_requested()) && !self.quitting && self.tray.is_some() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.hide_window(&ctx);
        }
        self.finish_share(&ctx);
        self.keys(&ctx);
        let p = theme::palette(&ctx);
        egui::Panel::bottom("footer")
            .frame(egui::Frame::new().fill(p.bg).inner_margin(egui::Margin::symmetric(16, 8)))
            .show_separator_line(false)
            .show(ui_root, |ui| self.footer(ui));
        self.feedback.show(&ctx, &self.version, self.shots.is_some());
        if self.rate.visible() && self.page == Page::Main && !self.settings.rate.closed {
            let lang = self.lang.code();
            let mut changed = false;
            egui::Panel::bottom("rate")
                .frame(egui::Frame::new().fill(p.bg).inner_margin(egui::Margin::symmetric(16, 0)))
                .show_separator_line(false)
                .show(ui_root, |ui| {
                    changed = self.rate.show(ui, &mut self.settings.rate, STORE_ID, Some(lang), false);
                });
            if changed {
                App::save(self);
            }
        }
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
                Page::Share => self.share_page(ui),
            });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.source = None;
        self.save_history();
        // The tray icon goes before the process does, not after.
        self.tray = None;
    }
}

#[cfg(test)]
mod sample_tests {
    use super::*;

    /// With sample data up the button is "Start watching", and taking it
    /// leaves no sample row behind. (Live capture itself is not started:
    /// it would raise Windows' permission prompt.)
    #[test]
    fn sample_data_offers_real_watching_and_clears_away() {
        let ctx = egui::Context::default();
        let args = ["--shots".to_owned(), "unused".to_owned()];
        let mut app = App::new(&args, &ctx, None, false);
        app.show_scene(&ctx, 0);
        app.source_kind = Some(SourceKind::Demo);
        app.rebuild(0.0, false);
        assert!(!app.snap.app_rows.is_empty());
        for watch in [Watch::Running(CaptureState::Watching), Watch::Paused] {
            app.watch = watch;
            assert!(app.sample_showing());
            assert_eq!(app.header_button(), s().b_start);
        }
        app.leave_sample();
        assert!(app.snap.app_rows.is_empty());
        assert!(!app.is_demo());
        assert_eq!(app.watch, Watch::Idle);
    }
}
