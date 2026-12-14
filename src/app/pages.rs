//! The rest of the window: the first-run story, waiting for the first
//! connection, alerts and confirmations, the Pro page, more options and the
//! required footer.

use eframe::egui::{self, RichText, Sense, vec2};

use super::{App, Page, ToastKind, Watch};
use crate::capture::SourceKind;
use crate::i18n::{Lang, fill, s};
use crate::licence::{self, Feature};
use crate::theme::{self, Icon, Palette};
use crate::view::{ListKind, RowKey};

/// Where "Buy Pro" goes: the licence server redirects to the Stripe Payment
/// Link, so the price or link can change without an app release.
const BUY_URL: &str = "https://cipherwatch.highbough.org/buy";

/// The three beats of the first run: what it looks for, why Windows asks,
/// then live results.
fn beats() -> [(&'static str, &'static str); 3] {
    let t = s();
    [(t.beat1_title, t.beat1_body), (t.beat2_title, t.beat2_body), (t.beat3_title, t.beat3_body)]
}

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
                    theme::section_label(ui, s().how_it_works, p);
                    ui.add_space(4.0);
                    // The second beat is where the user is: the next thing
                    // that happens is Windows' prompt.
                    let active = match self.watch {
                        Watch::NeedsAdmin(_) => 2,
                        _ => 1,
                    };
                    for (i, (title, body)) in beats().iter().enumerate() {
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
                        ui.label(RichText::new(s().look_around).font(theme::body()).color(p.muted));
                        demo = theme::text_link(ui, s().try_sample, p).clicked();
                    });
                });
            });
        });
        ui.add_space(theme::GAP);
        preview(ui, s().preview_first, p);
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
                    ui.label(RichText::new(s().waiting_title).font(theme::title()).color(p.text));
                    ui.add(egui::Label::new(RichText::new(s().waiting_body).font(theme::body()).color(p.muted)).wrap());
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        let (r, _) = ui.allocate_exact_size(vec2(16.0, 18.0), Sense::hover());
                        theme::paint_icon(ui.painter(), r.center(), Icon::Info, p.muted);
                        ui.label(RichText::new(s().waiting_note).font(theme::small()).color(p.muted));
                    });
                });
            });
        });
        ui.add_space(theme::GAP);
        preview(ui, s().preview_waiting, p);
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
                    close.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, s().dismiss));
                    theme::show_focus(ui, &close, 14, p);
                    dismiss = close.clicked();
                    match &toast.kind {
                        ToastKind::Alert(key) => {
                            if theme::text_link(ui, s().show_me, p).clicked() {
                                show = Some(key.clone());
                            }
                        }
                        ToastKind::Saved(_) => reveal = theme::text_link(ui, s().show_in_folder, p).clicked(),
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

    /// The share card preview: the card as it will be saved, a tick for app
    /// names and the one button that saves and copies it.
    pub(super) fn share_page(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(ui.ctx());
        let t = s();
        if theme::text_link(ui, t.back, p).clicked() {
            self.share = None;
            self.page = Page::Main;
            return;
        }
        ui.add_space(8.0);
        let Some(share) = self.share.as_mut() else {
            self.page = Page::Main;
            return;
        };
        // The card takes the largest 1200:630 area left above the controls,
        // on whole pixels so the cut-out is exact.
        let avail = ui.available_rect_before_wrap();
        let room = vec2(avail.width(), (avail.height() - 110.0).max(120.0));
        let mut size = room;
        if size.x / size.y > crate::share_card::ASPECT {
            size.x = size.y * crate::share_card::ASPECT;
        } else {
            size.y = size.x / crate::share_card::ASPECT;
        }
        let ppp = ui.ctx().pixels_per_point();
        let snap = |v: f32| (v * ppp).round() / ppp;
        let size = vec2(snap(size.x), snap(size.y));
        let card_rect = egui::Rect::from_min_size(egui::pos2(snap(avail.center().x - size.x / 2.0), snap(avail.top())), size);
        share.card.paint(&ui.painter_at(card_rect), card_rect, share.include_names, p);
        ui.advance_cursor_after_rect(card_rect);
        ui.add_space(12.0);
        let waiting = share.capture.is_some();
        ui.horizontal(|ui| {
            theme::checkbox(ui, &mut share.include_names, t.sc_include);
            ui.add_space(12.0);
            let note = if share.include_names { t.sc_note_on } else { t.sc_note_off };
            ui.label(RichText::new(note).font(theme::small()).color(p.muted));
        });
        ui.add_space(8.0);
        if ui.add_enabled(!waiting, theme::primary_button(p, t.sc_save, !waiting, 200.0)).clicked() {
            share.capture = Some(card_rect);
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::UserData::default()));
            ui.ctx().request_repaint();
        }
    }

    /// The Pro page: the calmest screen. What Pro adds, the licence's state
    /// and a place to paste a key; nothing urgent, no countdowns.
    pub(super) fn pro_page(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(ui.ctx());
        if theme::text_link(ui, s().back, p).clicked() {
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
                let t = s();
                let state = match &self.licence {
                    licence::State::Free => t.pro_free.to_owned(),
                    licence::State::Pro { expires: None } => t.pro_unlocked.to_owned(),
                    licence::State::Pro { expires: Some(d) } => fill(t.pro_unlocked_until, &[("date", &d.to_string())]),
                    licence::State::Expired { on } => fill(t.pro_expired, &[("date", &on.to_string())]),
                    licence::State::Invalid => t.pro_invalid.to_owned(),
                };
                ui.label(RichText::new(state).font(theme::body()).color(p.muted));
                ui.add_space(theme::GAP);
                theme::card(p).inner_margin(egui::Margin::symmetric(20, 16)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    if is_pro {
                        theme::section_label(ui, s().what_pro_adds, p);
                    } else {
                        // Why, before what: one outcome line above the list.
                        ui.add(egui::Label::new(RichText::new(s().pro_pitch).font(theme::strong()).color(p.text)).wrap());
                        ui.add_space(4.0);
                    }
                    ui.add_space(2.0);
                    for (icon, text) in [
                        (Icon::History, s().pro_history),
                        (Icon::Bell, s().pro_alerts),
                        (Icon::Download, s().pro_report),
                        (Icon::Shield, s().pro_readiness),
                        (Icon::Certificate, s().pro_certs),
                        (Icon::Tray, s().pro_tray),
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
                    if !is_pro {
                        ui.add_space(4.0);
                        ui.add(egui::Label::new(RichText::new(s().pro_org).font(theme::small()).color(p.muted)).wrap());
                    }
                });
                ui.add_space(theme::GAP);
                theme::card(p).inner_margin(egui::Margin::symmetric(20, 16)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    if is_pro {
                        ui.horizontal(|ui| {
                            let (r, _) = ui.allocate_exact_size(vec2(18.0, 20.0), Sense::hover());
                            theme::paint_icon(ui.painter(), r.center(), Icon::Key, p.muted);
                            ui.label(RichText::new(s().key_saved).font(theme::body()).color(p.text));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if theme::secondary(ui, s().remove_key, p).clicked() {
                                    self.remove_key();
                                }
                            });
                        });
                        return;
                    }
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(s().no_key_yet).font(theme::body()).color(p.text));
                        if theme::text_link(ui, s().buy_pro, p).on_hover_text(BUY_URL).clicked() {
                            ui.ctx().open_url(egui::OpenUrl::new_tab(BUY_URL));
                        }
                        ui.label(
                            RichText::new(s().buy_note).font(theme::small()).color(p.muted),
                        );
                    });
                    ui.add_space(8.0);
                    theme::section_label(ui, s().licence_key, p);
                    let edit = ui.add(
                        egui::TextEdit::multiline(&mut self.licence_text)
                            .desired_rows(3)
                            .desired_width(f32::INFINITY)
                            .font(theme::body())
                            .text_color(p.text)
                            .background_color(p.bg)
                            .margin(egui::Margin::symmetric(10, 8))
                            .hint_text(RichText::new(s().key_hint).color(p.muted)),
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
                        if theme::primary_action(ui, Some(Icon::Key), s().unlock_pro, ready, p).clicked() {
                            self.unlock();
                        }
                        ui.add_space(8.0);
                        ui.label(RichText::new(s().checked_locally).font(theme::small()).color(p.muted));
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
                let t = s();
                theme::section_label(ui, t.opt_watching, p);
                let label = RichText::new(t.opt_certs).font(theme::body()).color(p.text);
                if theme::check(ui, &mut self.settings.probe_certificates, label, p)
                    .on_hover_text(t.opt_certs_tip)
                    .changed()
                {
                    super::apply_probe_setting(self.settings.probe_certificates);
                    self.save();
                }
                let alerts_ok = self.allows(Feature::Alerts);
                let (pro, changed) = pro_check(ui, &mut self.settings.alerts, t.opt_alerts, alerts_ok, p);
                open_pro |= pro;
                let tray_ok = self.allows(Feature::BackgroundTray);
                let text = t.opt_tray;
                let (pro, changed_tray) = pro_check(ui, &mut self.settings.run_in_tray, text, tray_ok, p);
                open_pro |= pro;
                let text = t.opt_start;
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
                theme::section_label(ui, t.opt_history, p);
                if !self.allows(Feature::History) {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(t.opt_only_session).font(theme::body()).color(p.muted));
                        open_pro |= theme::pro_tag(ui, p).interact(Sense::click()).clicked();
                    });
                } else if self.confirm_clear {
                    ui.label(RichText::new(t.opt_remove_q).font(theme::body()).color(p.text));
                    ui.horizontal(|ui| {
                        if theme::secondary(ui, t.opt_remove, p).clicked() {
                            self.clear_history(now);
                            self.confirm_clear = false;
                        }
                        if theme::text_link(ui, t.opt_keep, p).clicked() {
                            self.confirm_clear = false;
                        }
                    });
                } else {
                    ui.label(RichText::new(t.opt_saved_here).font(theme::body()).color(p.muted));
                    if theme::secondary(ui, t.opt_clear, p).clicked() {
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
            let t = s();
            let label = RichText::new(t.auto_update).font(theme::small()).color(p.muted);
            if theme::check(ui, &mut auto_update, label, p)
                .on_hover_text(t.auto_update_tip)
                .changed()
            {
                self.settings.auto_update = auto_update;
                self.save();
            }
            ui.add_space(8.0);
            if self.page == Page::Main && theme::disclosure(ui, t.more_options, self.options_open, p).clicked() {
                self.options_open = !self.options_open;
                self.confirm_clear = false;
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                // The language picker sits at the far right; the version
                // and the Pro link follow it leftwards.
                let mut chosen = self.lang;
                egui::ComboBox::from_id_salt("language")
                    .selected_text(RichText::new(self.lang.name()).font(theme::small()))
                    .show_ui(ui, |ui| {
                        for lang in Lang::ALL {
                            ui.selectable_value(&mut chosen, lang, lang.name());
                        }
                    })
                    .response
                    .on_hover_text(t.language);
                if chosen != self.lang {
                    let ctx = ui.ctx().clone();
                    self.set_language(chosen, &ctx);
                }
                ui.add_space(8.0);
                ui.label(RichText::new(format!("v{}", self.version)).font(theme::small()).color(p.muted));
                ui.add_space(8.0);
                if self.licence.tier() == licence::Tier::Pro {
                    if theme::text_link(ui, "Pro", p).clicked() {
                        self.page = Page::Pro;
                    }
                } else if self.page == Page::Main && theme::text_link(ui, t.unlock_pro, p).clicked() {
                    self.page = Page::Pro;
                }
                ui.add_space(8.0);
                self.feedback.link(ui);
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
            if self.page == Page::Pro || self.page == Page::Share {
                self.share = None;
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

#[cfg(test)]
mod fit_tests {
    use super::*;

    /// At the 900 px minimum width the footer (left group, right group, the
    /// feedback link) and the rate row must fit in every language, with the
    /// longest strings. Fonts are Windows' own, as in the app.
    #[test]
    fn footer_and_rate_row_fit_at_900px_in_every_language() {
        let ctx = egui::Context::default();
        let mut worst = (0.0f32, 0.0f32);
        for lang in Lang::ALL {
            theme::install_fonts(&ctx, &[lang]);
            let t = lang.strings();
            let fb = lang.feedback_texts();
            let w = crate::rate::for_locale(lang.code());
            let (mut footer, mut rate) = (0.0f32, 0.0f32);
            let mut out = ctx.run_ui(Default::default(), |ui| {
                let p = ui.painter();
                let width = |text: &str| p.layout_no_wrap(text.to_owned(), theme::small(), egui::Color32::WHITE).size().x;
                // checkbox + label, disclosure, then right group (combo ~ name + 30 px arrow).
                footer = 24.0 + width(t.auto_update) + 8.0 + 20.0 + width(t.more_options)
                    + 30.0 + width(lang.name()) + 8.0 + width(&format!("v{}", env!("CARGO_PKG_VERSION"))) + 8.0
                    + width(t.unlock_pro) + 8.0 + width(fb.link) + 32.0 /* margins */;
                rate = 32.0 + width(w.question) + width(w.action) + width(w.dismiss) + 16.0;
            });
            out.textures_delta.clear();
            println!("{:?}: footer {footer:.0} px, rate row {rate:.0} px", lang.code());
            worst = (worst.0.max(footer), worst.1.max(rate));
            assert!(footer <= 900.0, "{}: footer {footer} px does not fit 900", lang.code());
            assert!(rate <= 900.0, "{}: rate row {rate} px does not fit 900", lang.code());
        }
        println!("worst: footer {:.0}, rate {:.0}", worst.0, worst.1);
    }
}
