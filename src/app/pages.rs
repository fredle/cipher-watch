//! The rest of the window: the first-run story, waiting for the first
//! connection, alerts and confirmations, the Pro page, more options and the
//! required footer.

use eframe::egui::{self, RichText, Sense, vec2};

use super::{App, Page, ToastKind, Watch};
use crate::capture::SourceKind;
use crate::licence::{self, Feature};
use crate::theme::{self, Icon, Palette};
use crate::view::{ListKind, RowKey};

/// Where "Buy Pro" goes: the licence server redirects to the Stripe Payment
/// Link, so the price or link can change without an app release.
const BUY_URL: &str = "https://cipherwatch.highbough.org/buy";

/// The three beats of the first run: what it looks for, why Windows asks,
/// then live results.
const BEATS: [(&str, &str); 3] = [
    (
        "It reads how each connection starts",
        "Every app's connection begins with a handshake that picks the encryption. Cipher Watch reads only that part, rates it, and never decrypts, blocks or uploads anything.",
    ),
    (
        "Windows asks for permission each time you start watching",
        "Reading network traffic needs administrator rights, so Windows shows a prompt when you start watching. Nothing is installed and no driver is added.",
    ),
    (
        "Results appear as apps connect",
        "Each app shows up with a plain verdict a few seconds after it goes online, with the reasons and what you can do.",
    ),
];

impl App {
    pub(super) fn first_run(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(ui.ctx());
        let mut demo = false;
        theme::card(p).inner_margin(egui::Margin::symmetric(28, 24)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_top(|ui| {
                let (r, _) = ui.allocate_exact_size(vec2(150.0, 120.0), Sense::hover());
                theme::paint_motif(ui.painter(), r.center() + vec2(0.0, 6.0), 1.25, p);
                ui.add_space(20.0);
                ui.vertical(|ui| {
                    theme::section_label(ui, "How it works", p);
                    ui.add_space(4.0);
                    // The second beat is where the user is: the next thing
                    // that happens is Windows' prompt.
                    let active = match self.watch {
                        Watch::NeedsAdmin(_) => 2,
                        _ => 1,
                    };
                    for (i, (title, body)) in BEATS.iter().enumerate() {
                        ui.horizontal_top(|ui| {
                            let (r, _) = ui.allocate_exact_size(vec2(30.0, 28.0), Sense::hover());
                            theme::step_badge(ui.painter(), r.center(), i + 1, i + 1 == active, p);
                            ui.add_space(6.0);
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 2.0;
                                ui.add_space(4.0);
                                ui.label(RichText::new(*title).font(theme::strong()).color(p.text));
                                ui.add(egui::Label::new(RichText::new(*body).font(theme::body()).color(p.muted)).wrap());
                            });
                        });
                        ui.add_space(10.0);
                    }
                    ui.horizontal(|ui| {
                        ui.add_space(40.0);
                        ui.label(RichText::new("Want to look around first?").font(theme::body()).color(p.muted));
                        demo = theme::text_link(ui, "Try it with sample data", p).clicked();
                    });
                });
            });
        });
        ui.add_space(theme::GAP);
        preview(ui, "Your apps will appear here, each with a plain verdict.", p);
        if demo {
            let ctx = ui.ctx().clone();
            self.start(&ctx, SourceKind::Demo);
        }
    }

    pub(super) fn waiting_card(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(ui.ctx());
        theme::card(p).inner_margin(egui::Margin::symmetric(28, 28)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.add_space(24.0);
                let (r, _) = ui.allocate_exact_size(vec2(150.0, 110.0), Sense::hover());
                theme::paint_motif(ui.painter(), r.center() + vec2(0.0, 6.0), 1.25, p);
                ui.add_space(20.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new("Cipher Watch is ready").font(theme::title()).color(p.text));
                    ui.add(
                        egui::Label::new(
                            RichText::new(
                                "Open a website, check your email or start an app that goes online. Each one appears here with a verdict as soon as its first connection is seen.",
                            )
                            .font(theme::body())
                            .color(p.muted),
                        )
                        .wrap(),
                    );
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        let (r, _) = ui.allocate_exact_size(vec2(16.0, 18.0), Sense::hover());
                        theme::paint_icon(ui.painter(), r.center(), Icon::Info, p.muted);
                        ui.label(
                            RichText::new("Connections that were already open are rated when they reconnect.")
                                .font(theme::small())
                                .color(p.muted),
                        );
                    });
                });
            });
        });
        ui.add_space(theme::GAP);
        preview(ui, "Apps appear here as they connect.", p);
    }

    pub(super) fn toast_ui(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(ui.ctx());
        let Some(toast) = self.toast.clone() else { return };
        let (fill, mark) = match toast.kind {
            ToastKind::Alert(_) | ToastKind::Problem => (p.error_soft, p.error),
            ToastKind::Saved(_) => (p.success_soft, p.success),
        };
        let mut dismiss = false;
        let mut show: Option<RowKey> = None;
        let mut reveal = false;
        theme::banner(fill).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(vec2(18.0, 22.0), Sense::hover());
                match toast.kind {
                    ToastKind::Saved(_) => theme::paint_verdict_mark(
                        ui.painter(),
                        r.center(),
                        14.0,
                        cipher_watch_engine::model::Verdict::QuantumSafe,
                        mark,
                        fill,
                    ),
                    _ => theme::paint_verdict_mark(
                        ui.painter(),
                        r.center(),
                        14.0,
                        cipher_watch_engine::model::Verdict::Exposed,
                        mark,
                        fill,
                    ),
                }
                ui.label(RichText::new(&toast.text).font(theme::body()).color(p.text));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let close = theme::icon_button(ui, Icon::Close, p);
                    close.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, "Dismiss"));
                    theme::show_focus(ui, &close, 14, p);
                    dismiss = close.clicked();
                    match &toast.kind {
                        ToastKind::Alert(key) => {
                            if theme::text_link(ui, "Show me", p).clicked() {
                                show = Some(key.clone());
                            }
                        }
                        ToastKind::Saved(_) => reveal = theme::text_link(ui, "Show in folder", p).clicked(),
                        ToastKind::Problem => {}
                    }
                });
            });
        });
        let now = ui.input(|i| i.time);
        if let Some(key) = show {
            self.set_kind(ListKind::Apps, now);
            self.settings.exposed_only = false;
            self.query.clear();
            self.refilter();
            self.select(Some(key), now);
            dismiss = true;
        }
        if reveal && let ToastKind::Saved(path) = &toast.kind {
            crate::export::reveal(path);
        }
        if dismiss {
            self.toast = None;
        }
    }

    /// The Pro page: the calmest screen. What Pro adds, the licence's state
    /// and a place to paste a key; nothing urgent, no countdowns.
    pub(super) fn pro_page(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(ui.ctx());
        if theme::text_link(ui, "Back to your connections", p).clicked() {
            self.page = Page::Main;
            self.licence_error = None;
        }
        ui.add_space(12.0);
        egui::ScrollArea::vertical().id_salt("pro").auto_shrink([false, false]).show(ui, |ui| self.pro_body(ui, p));
    }

    fn pro_body(&mut self, ui: &mut egui::Ui, p: Palette) {
        let width = ui.available_width().min(600.0);
        let pad = ((ui.available_width() - width) / 2.0).max(0.0);
        ui.horizontal_top(|ui| {
            ui.add_space(pad);
            ui.vertical(|ui| {
                ui.set_width(width);
                ui.label(RichText::new("Cipher Watch Pro").font(theme::title()).color(p.text));
                let is_pro = self.licence.tier() == licence::Tier::Pro;
                let state = match &self.licence {
                    licence::State::Free => "You are using the free version. The live view stays free.".to_owned(),
                    licence::State::Pro { expires: None } => "Pro is unlocked on this PC.".to_owned(),
                    licence::State::Pro { expires: Some(d) } => format!("Pro is unlocked on this PC until {d}."),
                    licence::State::Expired { on } => format!("Your Pro key expired on {on}. The live view stays free."),
                    licence::State::Invalid => "The saved key is not valid any more. Paste it again below.".to_owned(),
                };
                ui.label(RichText::new(state).font(theme::body()).color(p.muted));
                ui.add_space(theme::GAP);
                theme::card(p).inner_margin(egui::Margin::symmetric(20, 16)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    theme::section_label(ui, "What Pro adds", p);
                    ui.add_space(2.0);
                    for (icon, text) in [
                        (Icon::History, "History that stays between sessions"),
                        (Icon::Bell, "An alert when an app makes a new exposed connection"),
                        (Icon::Download, "A report of every connection, as HTML and CSV"),
                        (Icon::Certificate, "Certificate details for each server"),
                        (Icon::Tray, "Watching from the notification area"),
                    ] {
                        ui.horizontal(|ui| {
                            let (r, _) = ui.allocate_exact_size(vec2(28.0, 26.0), Sense::hover());
                            ui.painter().circle_filled(r.center(), 13.0, p.accent_soft);
                            theme::paint_icon(ui.painter(), r.center(), icon, p.accent_text);
                            ui.add_space(4.0);
                            ui.label(RichText::new(text).font(theme::body()).color(p.text));
                            if is_pro {
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    let (r, _) = ui.allocate_exact_size(vec2(18.0, 18.0), Sense::hover());
                                    theme::paint_icon(ui.painter(), r.center(), Icon::Check, p.success);
                                });
                            }
                        });
                    }
                });
                ui.add_space(theme::GAP);
                theme::card(p).inner_margin(egui::Margin::symmetric(20, 16)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    if is_pro {
                        ui.horizontal(|ui| {
                            let (r, _) = ui.allocate_exact_size(vec2(18.0, 20.0), Sense::hover());
                            theme::paint_icon(ui.painter(), r.center(), Icon::Key, p.muted);
                            ui.label(RichText::new("Your key is saved on this PC.").font(theme::body()).color(p.text));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if theme::secondary(ui, "Remove key", p).clicked() {
                                    self.remove_key();
                                }
                            });
                        });
                        return;
                    }
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("No key yet?").font(theme::body()).color(p.text));
                        if theme::text_link(ui, "Buy Pro", p).on_hover_text(BUY_URL).clicked() {
                            ui.ctx().open_url(egui::OpenUrl::new_tab(BUY_URL));
                        }
                        ui.label(
                            RichText::new("Opens a secure Stripe checkout in your browser. The key appears after payment.")
                                .font(theme::small())
                                .color(p.muted),
                        );
                    });
                    ui.add_space(8.0);
                    theme::section_label(ui, "Licence key", p);
                    let edit = ui.add(
                        egui::TextEdit::multiline(&mut self.licence_text)
                            .desired_rows(3)
                            .desired_width(f32::INFINITY)
                            .font(theme::body())
                            .text_color(p.text)
                            .background_color(p.bg)
                            .margin(egui::Margin::symmetric(10, 8))
                            .hint_text(RichText::new("Paste the key from your email. It starts with CW1-").color(p.muted)),
                    );
                    if edit.changed() {
                        self.licence_error = None;
                    }
                    if let Some(error) = &self.licence_error {
                        ui.add(egui::Label::new(RichText::new(error).font(theme::body()).color(p.error)).wrap());
                    }
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        let ready = !self.licence_text.trim().is_empty();
                        if theme::primary_action(ui, Some(Icon::Key), "Unlock Pro", ready, p).clicked() {
                            self.unlock();
                        }
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new("Checked on this PC. Nothing is sent anywhere.").font(theme::small()).color(p.muted),
                        );
                    });
                });
            });
        });
    }

    pub(super) fn options(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(ui.ctx());
        let now = ui.input(|i| i.time);
        let mut open_pro = false;
        theme::card(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.columns(2, |cols| {
                let ui = &mut cols[0];
                theme::section_label(ui, "Watching", p);
                let label = RichText::new("Check certificate types").font(theme::body()).color(p.text);
                if theme::check(ui, &mut self.settings.probe_certificates, label, p)
                    .on_hover_text("Opens a second, short connection to a server your PC already uses, to read which kind of key it proves itself with.")
                    .changed()
                {
                    super::apply_probe_setting(self.settings.probe_certificates);
                    self.save();
                }
                let alerts_ok = self.allows(Feature::Alerts);
                let (pro, changed) = pro_check(ui, &mut self.settings.alerts, "Alert me about new exposed connections", alerts_ok, p);
                open_pro |= pro;
                let tray_ok = self.allows(Feature::BackgroundTray);
                let text = "Keep watching in the notification area when closed";
                let (pro, changed_tray) = pro_check(ui, &mut self.settings.run_in_tray, text, tray_ok, p);
                open_pro |= pro;
                let text = "Start with Windows, in the notification area";
                let (pro, changed_start) = pro_check(ui, &mut self.settings.start_with_windows, text, tray_ok, p);
                open_pro |= pro;
                // Starting with Windows means starting in the tray.
                if changed_tray && !self.settings.run_in_tray {
                    self.settings.start_with_windows = false;
                }
                if changed_start && self.settings.start_with_windows {
                    self.settings.run_in_tray = true;
                }
                if changed || changed_tray || changed_start {
                    self.save();
                }
                if changed_tray || changed_start {
                    let ctx = ui.ctx().clone();
                    self.sync_tray(&ctx);
                    if let Err(sentence) = self.sync_autostart() {
                        self.settings.start_with_windows = false;
                        self.save();
                        self.toast = Some(super::Toast { kind: super::ToastKind::Problem, text: sentence });
                    }
                }

                let ui = &mut cols[1];
                theme::section_label(ui, "History", p);
                if !self.allows(Feature::History) {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Only this session is kept.").font(theme::body()).color(p.muted));
                        open_pro |= theme::pro_tag(ui, p).interact(Sense::click()).clicked();
                    });
                } else if self.confirm_clear {
                    ui.label(RichText::new("Remove every saved connection from this PC?").font(theme::body()).color(p.text));
                    ui.horizontal(|ui| {
                        if theme::secondary(ui, "Remove history", p).clicked() {
                            self.clear_history(now);
                            self.confirm_clear = false;
                        }
                        if theme::text_link(ui, "Keep it", p).clicked() {
                            self.confirm_clear = false;
                        }
                    });
                } else {
                    ui.label(RichText::new("Saved on this PC only.").font(theme::body()).color(p.muted));
                    if theme::secondary(ui, "Clear history", p).clicked() {
                        self.confirm_clear = true;
                    }
                }
            });
        });
        ui.add_space(4.0);
        if open_pro {
            self.page = Page::Pro;
        }
    }

    pub(super) fn footer(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(ui.ctx());
        ui.horizontal(|ui| {
            let mut auto_update = self.settings.auto_update;
            let label = RichText::new("Automatically update").font(theme::small()).color(p.muted);
            if theme::check(ui, &mut auto_update, label, p)
                .on_hover_text("Checks for new versions about once a day and installs them in the background.")
                .changed()
            {
                self.settings.auto_update = auto_update;
                self.save();
            }
            ui.add_space(8.0);
            if self.page == Page::Main && theme::disclosure(ui, "More options", self.options_open, p).clicked() {
                self.options_open = !self.options_open;
                self.confirm_clear = false;
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(RichText::new(format!("v{}", self.version)).font(theme::small()).color(p.muted));
                ui.add_space(8.0);
                if self.licence.tier() == licence::Tier::Pro {
                    if theme::text_link(ui, "Pro", p).clicked() {
                        self.page = Page::Pro;
                    }
                } else if self.page == Page::Main && theme::text_link(ui, "Unlock Pro", p).clicked() {
                    self.page = Page::Pro;
                }
            });
        });
    }

    /// Keyboard shortcuts beyond Tab and the arrows: Ctrl+F searches,
    /// Escape steps back.
    pub(super) fn keys(&mut self, ctx: &egui::Context) {
        let (find, escape) = ctx.input_mut(|i| {
            (
                i.consume_key(egui::Modifiers::COMMAND, egui::Key::F),
                i.consume_key(egui::Modifiers::NONE, egui::Key::Escape),
            )
        });
        if find && self.page == Page::Main {
            self.focus_search = true;
        }
        if escape {
            let now = ctx.input(|i| i.time);
            if self.page == Page::Pro {
                self.page = Page::Main;
            } else if self.options_open {
                self.options_open = false;
            } else if self.selected.is_some() {
                self.select(None, now);
            }
        }
    }
}

/// The rest of an empty window: ghosted rows showing where results will
/// appear, fading out downwards.
fn preview(ui: &mut egui::Ui, caption: &str, p: Palette) {
    let h = ui.available_height();
    if h < 120.0 {
        return;
    }
    theme::card(p).inner_margin(egui::Margin { left: 10, right: 10, top: 12, bottom: 8 }).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.set_min_height(ui.available_height());
        ui.horizontal(|ui| {
            ui.add_space(8.0);
            theme::section_label(ui, caption, p);
        });
        let top = ui.cursor().top() + 4.0;
        let rect = ui.max_rect();
        let rows = ((rect.bottom() - top) / theme::ROW_HEIGHT).floor().max(0.0) as u32;
        let half = rect.width() / 2.0 - 6.0;
        for i in 0..rows {
            let alpha = 0.9 * (1.0 - i as f32 / rows.max(1) as f32);
            let y = top + i as f32 * theme::ROW_HEIGHT;
            for col in 0..2u32 {
                let left = rect.left() + col as f32 * (half + 12.0);
                let r = egui::Rect::from_min_size(egui::pos2(left, y), vec2(half, theme::ROW_HEIGHT));
                theme::paint_skeleton_row(ui.painter(), r, p, alpha, i * 2 + col + 1);
            }
        }
    });
}

/// A Pro option: a working checkbox when unlocked; otherwise the same label,
/// greyed, with a quiet Pro tag that opens the Pro page. Returns (open the
/// Pro page, value changed).
fn pro_check(ui: &mut egui::Ui, value: &mut bool, text: &str, allowed: bool, p: Palette) -> (bool, bool) {
    if allowed {
        let label = RichText::new(text).font(theme::body()).color(p.text);
        return (false, theme::check(ui, value, label, p).changed());
    }
    let mut clicked = false;
    ui.horizontal(|ui| {
        let mut off = false;
        ui.add_enabled_ui(false, |ui| {
            theme::checkbox(ui, &mut off, RichText::new(text).font(theme::body()).color(p.muted));
        });
        let tag = theme::pro_tag(ui, p).interact(Sense::click());
        clicked = tag.clicked();
    });
    (clicked, false)
}
