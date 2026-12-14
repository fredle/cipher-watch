//! Made-up states for Store screenshots (the first `SHOT_SCENES`) and, with
//! `--review`, every other designed state, so all of them can be looked at.

use cipher_watch_engine::store::{AppId, Endpoint, Store};
use eframe::egui;

use super::{App, Page, Toast, ToastKind, Watch};
use crate::capture::{CaptureState, Event, demo};
use crate::licence;
use crate::view::{self, ListKind, Motion, RowKey};

const MINUTE: u64 = 60_000;

impl App {
    /// Back to a fresh window: no data, nothing selected, free tier.
    fn reset_scene(&mut self) {
        self.store = Store::new();
        self.source = None;
        self.source_kind = None;
        self.watch = super::Watch::Idle;
        self.meta.clear();
        self.probe_pending.clear();
        self.probes.clear();
        self.alerted.clear();
        self.motion = Motion::default();
        self.kind = ListKind::Apps;
        self.query.clear();
        self.selected = None;
        self.focus_row = None;
        self.detail = None;
        self.page = Page::Main;
        self.share = None;
        self.options_open = false;
        self.confirm_clear = false;
        self.toast = None;
        self.licence = licence::State::Free;
        self.licence_text.clear();
        self.licence_error = None;
        self.settings = crate::settings::Settings::default();
    }

    /// Fills the store with the sample set, as if watched for `minutes`.
    fn fill(&mut self, ctx: &egui::Context, minutes: u64, scale: u32) {
        // The store's session starts when it is made, and its scope is by
        // last-seen time, so the session's connections were first seen over
        // the last `minutes` and last seen now.
        let now = super::now_ms().max(self.store.session_start_ms());
        for (app, mut update) in demo::snapshot_events(now, minutes * MINUTE, scale) {
            update.finding.last_seen = now;
            let _ = self.tx.send(Event::Finding { app, update });
        }
        self.drain(ctx, 0.0);
        self.last_event = f64::NEG_INFINITY;
    }

    /// Older sessions, for the history scene: seen days ago, so only "All
    /// history" includes them.
    fn fill_history(&mut self) {
        let now = super::now_ms();
        let days = 24 * 60 * MINUTE;
        for (app, update) in demo::snapshot_events(now - 2 * days, 5 * days, 3) {
            let id = app.map(|a| a.id).unwrap_or_else(|| AppId::new(view::UNKNOWN_APP, None));
            self.store.record_finding(&id, None, &update.finding);
        }
    }

    fn select_app(&mut self, name: &str) {
        let key = self.snap.apps.iter().find(|a| a.app.name == name).map(|a| view::app_key(&a.app));
        self.selected = key.map(RowKey::App);
        self.rebuild_detail(0.0);
    }

    /// Puts the app into made-up state number `scene` (0-based) for a
    /// screenshot. Nothing real starts.
    pub(super) fn show_scene(&mut self, ctx: &egui::Context, scene: usize) {
        self.reset_scene();
        let watching = Watch::Running(CaptureState::Watching);
        match scene {
            // 1-overview: the answer first, then every app with a verdict.
            0 => {
                self.fill(ctx, 40, 2);
                self.watch = watching;
            }
            // 2-app-detail: an app's connections, reasons and what to do.
            1 => {
                self.fill(ctx, 40, 2);
                self.watch = watching;
                self.rebuild(0.0, false);
                self.select_app("Ledgerly Mail");
            }
            // 3-endpoints: sites and servers, exposed only.
            2 => {
                self.fill(ctx, 40, 2);
                self.watch = watching;
                self.kind = ListKind::Endpoints;
                self.settings.exposed_only = true;
                self.rebuild(0.0, false);
                self.selected = Some(RowKey::Endpoint(Endpoint { host: "192.168.1.47".into(), port: 443 }));
            }
            // 4-history: Pro history, an alert, certificate details.
            3 => {
                self.licence = licence::State::Pro { expires: None };
                self.settings.show_history = true;
                self.fill_history();
                self.fill(ctx, 20, 1);
                self.watch = watching;
                self.rebuild(0.0, false);
                self.select_app("PrintHub Utility");
                self.toast = Some(Toast {
                    kind: ToastKind::Alert(RowKey::App("c:\\program files\\routerdesk\\routerdesk.exe".into())),
                    text: "RouterDesk just made an exposed connection to 192.168.1.1:22.".into(),
                });
            }
            // Review only: every other designed state.
            4 => {}
            5 => self.watch = Watch::Running(CaptureState::Waiting),
            6 => {
                self.fill(ctx, 15, 1);
                self.watch = Watch::Paused;
                self.rebuild(0.0, false);
                self.select_app("Microsoft Edge");
            }
            7 => {
                self.watch = Watch::NeedsAdmin("Windows' permission prompt was declined.".into());
            }
            8 => {
                self.fill(ctx, 15, 1);
                self.watch = Watch::Failed(
                    "The network adapter stopped answering. Check that you are connected, then try again.".into(),
                );
            }
            9 => self.watch = Watch::Unsupported,
            10 => {
                self.fill(ctx, 15, 1);
                self.page = Page::Pro;
                self.licence_text = "CW1-ABCDE-FGHIJ-KLMN".into();
                self.licence_error = Some(licence::LicenceError::Damaged.to_string());
            }
            11 => {
                self.fill(ctx, 15, 1);
                self.watch = watching;
                self.options_open = true;
            }
            12 => {
                self.fill(ctx, 15, 1);
                self.watch = watching;
                self.query = "micro".into();
                self.rebuild(0.0, false);
                if let Some(&i) = self.visible.get(1) {
                    let key = self.snap.app_rows[i].key.clone();
                    self.focus_row = Some(key.clone());
                    self.selected = Some(key);
                }
            }
            // A harvestable app that didn't ask: blame and the Windows setting.
            14 => {
                self.fill(ctx, 15, 1);
                self.watch = watching;
                self.rebuild(0.0, false);
                self.select_app("Windows Update");
            }
            // A browser whose sites said no.
            15 => {
                self.fill(ctx, 15, 1);
                self.watch = watching;
                self.rebuild(0.0, false);
                self.select_app("Microsoft Edge");
            }
            // Review only: the share card preview, with app names.
            16 => {
                self.fill(ctx, 15, 1);
                self.watch = watching;
                self.rebuild(0.0, false);
                let card = {
                    let records = self.store.records(self.scope());
                    crate::share_card::Card::from_records(&records, 1_797_000_000_000)
                };
                self.share = Some(super::ShareState { card, include_names: true, capture: None });
                self.page = Page::Share;
            }
            _ => {
                self.licence = licence::State::Pro { expires: None };
                self.fill(ctx, 15, 1);
                self.watch = Watch::Paused;
                self.kind = ListKind::Endpoints;
                self.toast = Some(Toast {
                    kind: ToastKind::Saved("Cipher Watch report.html".into()),
                    text: "Report saved as Cipher Watch report 2026-11-30.html in Downloads, with a CSV copy beside it.".into(),
                });
            }
        }
        self.rebuild(0.0, false);
    }
}
