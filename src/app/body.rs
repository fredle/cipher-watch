//! The main area under the header: the Apps | Sites switch with the Pro
//! controls, the virtualised list, and the detail of the selected row.

use cipher_watch_engine::model::Verdict;
use eframe::egui::{self, Rect, RichText, Sense, Stroke, pos2, vec2};

use super::{App, Page, Watch};
use crate::i18n::{self, fill, s};
use crate::licence::Feature;
use crate::theme::{self, Icon, Mark, Palette};
use crate::view::{self, Detail, ListKind, Row, RowKey};

/// Seconds a new row takes to ease in, and a verdict change to cross-fade.
const EASE_IN: f64 = 0.35;
const CROSS_FADE: f64 = 0.45;

impl App {
    pub(super) fn main_ui(&mut self, ui: &mut egui::Ui) {
        self.header(ui);
        ui.add_space(theme::GAP);
        if self.toast.is_some() {
            self.toast_ui(ui);
            ui.add_space(theme::GAP);
        }
        if self.snap.app_rows.is_empty() {
            match self.watch {
                Watch::Running(_) => self.waiting_card(ui),
                _ => self.first_run(ui),
            }
            return;
        }
        self.toolbar(ui);
        ui.add_space(8.0);
        let rect = ui.available_rect_before_wrap();
        let list_w = (rect.width() * 0.42).clamp(330.0, 440.0);
        let left = Rect::from_min_size(rect.min, vec2(list_w, rect.height()));
        let right = Rect::from_min_max(pos2(left.right() + theme::GAP, rect.top()), rect.max);
        ui.scope_builder(egui::UiBuilder::new().max_rect(left), |ui| self.list(ui));
        ui.scope_builder(egui::UiBuilder::new().max_rect(right), |ui| self.detail_pane(ui));
        ui.allocate_rect(rect, Sense::hover());
    }

    fn toolbar(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(ui.ctx());
        let now = ui.input(|i| i.time);
        let t = s();
        ui.horizontal(|ui| {
            let selected = usize::from(self.kind == ListKind::Endpoints);
            // The Pro controls on the right need about 480 px; the switch
            // gives way first on a narrow window.
            let w = (ui.available_width() - 640.0).clamp(180.0, 280.0);
            if let Some(i) = theme::segmented(ui, egui::Id::new("list-kind"), &[t.lbl_apps, t.lbl_sites_servers], selected, w, p) {
                self.set_kind(if i == 1 { ListKind::Endpoints } else { ListKind::Apps }, now);
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let export_ok = self.allows(Feature::Export);
                if theme::icon_text_button(ui, Icon::Download, t.export_report, !export_ok, p).clicked() {
                    if export_ok {
                        self.export();
                    } else {
                        self.page = Page::Pro;
                    }
                }
                ui.add_space(4.0);
                // Free for everyone: the card is the product's own advertisement.
                if theme::icon_text_button(ui, Icon::Globe, t.share_result, false, p).clicked() {
                    self.open_share();
                }
                ui.add_space(4.0);
                let history_ok = self.allows(Feature::History);
                if !history_ok {
                    theme::pro_tag(ui, p);
                }
                let on = usize::from(self.settings.show_history && history_ok);
                if let Some(i) = theme::segmented(ui, egui::Id::new("scope"), &[t.seg_session, t.seg_history], on, 230.0, p) {
                    if history_ok {
                        self.settings.show_history = i == 1;
                        self.save();
                        self.selected = None;
                        self.motion.clear();
                        self.rebuild(now, false);
                    } else {
                        self.page = Page::Pro;
                    }
                }
            });
        });
    }

    fn list(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(ui.ctx());
        let now = ui.input(|i| i.time);
        let mut clicked: Option<RowKey> = None;
        let mut filter_changed = false;
        theme::card(p).inner_margin(egui::Margin { left: 6, right: 6, top: 10, bottom: 6 }).show(ui, |ui| {
            ui.set_min_size(ui.available_size());
            ui.horizontal(|ui| {
                ui.add_space(6.0);
                let hint = match self.kind {
                    ListKind::Apps => s().search_apps,
                    ListKind::Endpoints => s().search_sites,
                };
                let w = ui.available_width() - 6.0;
                let search = theme::search_field(ui, &mut self.query, hint, w, p);
                if self.focus_search {
                    search.request_focus();
                    self.focus_search = false;
                }
                filter_changed |= search.changed();
            });
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                ui.add_space(10.0);
                let total = self.rows().len();
                let label = match self.kind {
                    ListKind::Apps => s().lbl_apps,
                    ListKind::Endpoints => s().lbl_sites_servers,
                };
                let value = if self.visible.len() == total {
                    total.to_string()
                } else {
                    fill(s().n_of, &[("a", &self.visible.len().to_string()), ("b", &total.to_string())])
                };
                let count = i18n::label_value(label, &value);
                theme::section_label(ui, &count, p);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add_space(6.0);
                    let label = RichText::new(s().exposed_only).font(theme::small()).color(p.text);
                    if theme::check(ui, &mut self.settings.exposed_only, label, p).changed() {
                        filter_changed = true;
                        self.save();
                    }
                });
            });
            if self.visible.is_empty() {
                ui.add_space(24.0);
                let text = if self.settings.exposed_only && self.query.trim().is_empty() {
                    s().nothing_exposed
                } else {
                    s().nothing_matches
                };
                ui.horizontal(|ui| {
                    ui.add_space(12.0);
                    ui.add(egui::Label::new(RichText::new(text).font(theme::body()).color(p.muted)).wrap());
                });
                return;
            }
            let mut animating = false;
            ui.spacing_mut().item_spacing.y = 2.0;
            let rows = match self.kind {
                ListKind::Apps => &self.snap.app_rows,
                ListKind::Endpoints => &self.snap.endpoint_rows,
            };
            let visible = &self.visible;
            let selected = self.selected.as_ref();
            let icons = &self.icons;
            // Screenshot mode keeps asking, as each scene starts unfocused.
            let focus = if self.shots.is_some() { self.focus_row.clone() } else { self.focus_row.take() };
            egui::ScrollArea::vertical()
                .id_salt(("list", self.kind == ListKind::Apps))
                .auto_shrink([false, false])
                .show_rows(ui, theme::ROW_HEIGHT, visible.len(), |ui, range| {
                    for i in range {
                        let row = &rows[visible[i]];
                        let icon = match &row.key {
                            RowKey::App(k) => icons.get(k),
                            RowKey::Endpoint(_) => None,
                        };
                        let (resp, moving) = paint_row(ui, row, selected == Some(&row.key), icon, now, p);
                        animating |= moving;
                        if focus.as_ref() == Some(&row.key) {
                            resp.request_focus();
                        }
                        if resp.clicked() || resp.gained_focus() {
                            clicked = Some(row.key.clone());
                        }
                        if resp.gained_focus() {
                            resp.scroll_to_me(None);
                        }
                    }
                });
            if animating {
                ui.ctx().request_repaint();
            }
        });
        if filter_changed {
            self.refilter();
        }
        if let Some(key) = clicked {
            self.select(Some(key), now);
        }
    }

    fn detail_pane(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(ui.ctx());
        let mut open_pro = false;
        let mut close = false;
        theme::card(p).inner_margin(egui::Margin { left: 20, right: 12, top: 16, bottom: 12 }).show(ui, |ui| {
            ui.set_min_size(ui.available_size());
            egui::ScrollArea::vertical().id_salt("detail").auto_shrink([false, false]).show(ui, |ui| {
                ui.set_width(ui.available_width() - 8.0);
                match &self.detail {
                    None => self.verdict_guide(ui, p),
                    Some(d) => {
                        let icon = match &d.key {
                            RowKey::App(k) => self.icons.get(k),
                            RowKey::Endpoint(_) => None,
                        };
                        let pro = self.allows(Feature::ProbeDetails);
                        let (o, c) = detail_ui(ui, d, icon, pro, p);
                        open_pro |= o;
                        close |= c;
                    }
                }
            });
        });
        if open_pro {
            self.page = Page::Pro;
        }
        if close {
            let now = ui.input(|i| i.time);
            self.select(None, now);
        }
    }

    /// Shown when no row is selected: what each verdict means, with counts.
    fn verdict_guide(&self, ui: &mut egui::Ui, p: Palette) {
        theme::section_label(ui, s().guide_title, p);
        ui.add_space(4.0);
        let o = &self.snap.overview;
        let mut guide: Vec<(Mark, u64)> = vec![
            (Verdict::QuantumSafe.into(), o.counts[0]),
            (Verdict::FineToday.into(), o.counts[1]),
            (Verdict::Exposed.into(), o.counts[2]),
            (Verdict::Unknown.into(), o.counts[3]),
        ];
        if o.already_open > 0 {
            guide.push((Mark::AlreadyOpen, o.already_open));
        }
        // "Unknown" only earns its place when something is unknown.
        guide.retain(|(m, n)| *m != Mark::Verdict(Verdict::Unknown) || *n > 0);
        for (v, n) in guide {
            ui.horizontal(|ui| {
                theme::verdict_pill(ui, v, p);
                ui.label(RichText::new(i18n::connections(n)).font(theme::small()).color(p.muted));
            });
            ui.add(egui::Label::new(RichText::new(view::so_what(v)).font(theme::body()).color(p.text)).wrap());
            ui.add_space(10.0);
        }
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(vec2(16.0, 18.0), Sense::hover());
            theme::paint_icon(ui.painter(), r.center(), Icon::Info, p.muted);
            let text = match self.kind {
                ListKind::Apps => s().select_app,
                ListKind::Endpoints => s().select_site,
            };
            ui.add(egui::Label::new(RichText::new(text).font(theme::small()).color(p.muted)).wrap());
        });
    }
}

/// Paints one list row; returns its response and whether it is still
/// easing in or cross-fading.
fn paint_row(
    ui: &mut egui::Ui,
    row: &Row,
    selected: bool,
    icon: Option<&egui::TextureHandle>,
    now: f64,
    p: Palette,
) -> (egui::Response, bool) {
    let w = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(vec2(w, theme::ROW_HEIGHT), Sense::hover());
    // Keyed by the row, so focus and selection survive rebuilds and filters.
    let resp = ui.interact(rect, egui::Id::new(&row.key), Sense::click());
    resp.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel, true, selected, &row.spoken));
    if !ui.is_rect_visible(rect) {
        return (resp, false);
    }
    let motion = theme::motion(ui.ctx());
    let t_in = if motion { ((now - row.appeared) / EASE_IN) as f32 } else { 1.0 };
    let t_fade = if motion { ((now - row.changed) / CROSS_FADE) as f32 } else { 1.0 };
    let moving = t_in < 1.0 || t_fade < 1.0;
    let a = theme::ease_out(t_in);
    let mut painter = ui.painter().with_clip_rect(ui.clip_rect());
    painter.multiply_opacity(a);
    let rect = rect.translate(vec2(0.0, (1.0 - a) * 8.0));

    if selected {
        painter.rect_filled(rect, theme::CONTROL_RADIUS, p.accent_soft);
        painter.rect_filled(
            Rect::from_min_size(pos2(rect.left(), rect.top() + 12.0), vec2(3.0, rect.height() - 24.0)),
            2,
            p.accent,
        );
    } else if resp.hovered() {
        painter.rect_filled(rect, theme::CONTROL_RADIUS, p.hover);
    }
    let icon_rect = Rect::from_center_size(pos2(rect.left() + 12.0 + 16.0, rect.center().y), vec2(32.0, 32.0));
    match (&row.key, icon) {
        (_, Some(texture)) => {
            painter.image(texture.id(), icon_rect, Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)), egui::Color32::WHITE);
        }
        (RowKey::App(_), None) => theme::app_tile(&painter, icon_rect, &row.initial, row.seed, p),
        (RowKey::Endpoint(_), None) => theme::site_tile(&painter, icon_rect, p),
    }

    // The verdict pill, cross-fading from the previous verdict.
    let right = pos2(rect.right() - 12.0, rect.center().y);
    let fade = theme::ease_out(t_fade);
    let pill = if fade < 1.0 {
        theme::paint_verdict_pill(&painter, right, row.previous, p, 1.0 - fade);
        theme::paint_verdict_pill(&painter, right, row.mark, p, fade)
    } else {
        theme::paint_verdict_pill(&painter, right, row.mark, p, 1.0)
    };

    let x = rect.left() + 56.0;
    let text_w = pill.left() - 12.0 - x;
    let title = theme::truncated(&painter, &row.title, theme::strong(), p.text, text_w);
    let sub = theme::truncated(&painter, &row.subtitle, theme::small(), p.muted, text_w);
    painter.galley(pos2(x, rect.center().y - 2.0 - title.size().y), title, p.text);
    painter.galley(pos2(x, rect.center().y + 2.0), sub, p.muted);
    if resp.has_focus() {
        theme::focus_ring(ui.painter(), rect.shrink(1.0), theme::CONTROL_RADIUS, p);
    }
    (resp.on_hover_cursor(egui::CursorIcon::PointingHand), moving)
}

/// The selected app or site: verdict, so what, what you can do, then each
/// connection. Returns (open the Pro page, close the detail).
fn detail_ui(ui: &mut egui::Ui, d: &Detail, icon: Option<&egui::TextureHandle>, pro: bool, p: Palette) -> (bool, bool) {
    let mut open_pro = false;
    let mut close = false;
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(vec2(44.0, 44.0), Sense::hover());
        match (&d.key, icon) {
            (_, Some(t)) => {
                ui.painter().image(t.id(), r, Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)), egui::Color32::WHITE);
            }
            (RowKey::App(_), None) => theme::app_tile(ui.painter(), r, &d.initial, d.seed, p),
            (RowKey::Endpoint(_), None) => theme::site_tile(ui.painter(), r, p),
        }
        ui.add_space(4.0);
        ui.vertical(|ui| {
            ui.set_width((ui.available_width() - 40.0).max(80.0));
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.add(egui::Label::new(RichText::new(&d.title).font(theme::title()).color(p.text)).truncate());
            if !d.subtitle.is_empty() {
                ui.add(egui::Label::new(RichText::new(&d.subtitle).font(theme::small()).color(p.muted)).truncate());
            }
            ui.add(egui::Label::new(RichText::new(&d.summary).font(theme::small()).color(p.muted)).truncate());
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
            let close_btn = theme::icon_button(ui, Icon::Close, p);
            close_btn.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, s().close_details));
            theme::show_focus(ui, &close_btn, 14, p);
            close = close_btn.clicked();
        });
    });
    ui.add_space(10.0);
    ui.horizontal_top(|ui| {
        theme::verdict_pill(ui, d.mark, p);
        ui.add_space(2.0);
        ui.add(egui::Label::new(RichText::new(d.so_what).font(theme::body()).color(p.text)).wrap());
    });
    ui.add_space(4.0);
    advice_box(ui, d.advice, d.worst, p);
    if d.windows_fix {
        ui.add_space(6.0);
        windows_fix(ui, p);
    }
    ui.add_space(14.0);
    theme::section_label(ui, s().lbl_connections, p);
    for (i, c) in d.conns.iter().enumerate() {
        if i > 0 {
            let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 9.0), Sense::hover());
            ui.painter()
                .line_segment([pos2(r.left(), r.center().y), pos2(r.right(), r.center().y)], Stroke::new(1.0, p.border));
        }
        ui.horizontal(|ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                theme::verdict_pill(ui, c.mark, p);
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    ui.add(egui::Label::new(RichText::new(&c.title).font(theme::strong()).color(p.text)).truncate());
                });
            });
        });
        ui.spacing_mut().item_spacing.y = 3.0;
        ui.add(egui::Label::new(RichText::new(&c.reason).font(theme::body()).color(p.text)).wrap());
        for more in &c.more {
            ui.add(egui::Label::new(RichText::new(more).font(theme::body()).color(p.text)).wrap());
        }
        if let Some(blame) = c.blame {
            ui.add(egui::Label::new(RichText::new(blame).font(theme::small_strong()).color(p.text)).wrap());
        }
        // A connection's own advice only where it adds to the headline's:
        // a different exposed cause.
        if c.advice != d.advice && c.verdict == Verdict::Exposed {
            ui.add(
                egui::Label::new(
                    RichText::new(fill(s().what_you_can_do_inline, &[("text", c.advice)])).font(theme::small()).color(p.text),
                )
                .wrap(),
            );
        }
        let times = i18n::connections(c.count);
        let last = fill(s().last_seen, &[("when", &c.when)]);
        ui.add(
            egui::Label::new(
                RichText::new(format!("{}  \u{b7}  {times}  \u{b7}  {last}", c.technical)).font(theme::small()).color(p.muted),
            )
            .wrap(),
        );
        if let Some((label, note)) = &c.cert {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(vec2(16.0, 18.0), Sense::hover());
                theme::paint_icon(ui.painter(), r.center(), Icon::Certificate, p.muted);
                if pro {
                    ui.add(
                        egui::Label::new(RichText::new(fill(s().server_key, &[("label", label), ("note", note)])).font(theme::small()).color(p.muted))
                            .wrap(),
                    );
                } else {
                    ui.label(RichText::new(s().cert_details).font(theme::small()).color(p.muted));
                    let tag = theme::pro_tag(ui, p).interact(Sense::click());
                    if tag.clicked() {
                        open_pro = true;
                    }
                }
            });
        }
        ui.spacing_mut().item_spacing.y = 8.0;
    }
    if d.hidden > 0 {
        ui.add_space(6.0);
        ui.label(
            RichText::new(fill(s().hidden_more, &[("n", &d.hidden.to_string())])).font(theme::small()).color(p.muted),
        );
    }
    (open_pro, close)
}

/// "What you can do", in a soft box tinted by the verdict.
fn advice_box(ui: &mut egui::Ui, advice: &str, v: Verdict, p: Palette) {
    let (fg, soft) = theme::verdict_colors(p, v);
    let fill = if v == Verdict::Exposed { soft } else { p.bg };
    theme::banner(fill).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(vec2(16.0, 18.0), Sense::hover());
            let icon = if advice == s().nothing_to_do { Icon::Check } else { Icon::Info };
            theme::paint_icon(ui.painter(), r.center(), icon, if v == Verdict::Exposed { fg } else { p.muted });
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.label(RichText::new(s().what_you_can_do).font(theme::small_strong()).color(p.text));
                ui.add(egui::Label::new(RichText::new(advice).font(theme::body()).color(p.text)).wrap());
            });
        });
    });
}

/// The Windows setting that turns on quantum-safe key exchange for apps
/// that use Windows' own encryption, with the command behind "Show me how".
fn windows_fix(ui: &mut egui::Ui, p: Palette) {
    let t = s();
    let id = ui.id().with("windows-fix");
    let (mut open, mut copied) = ui.data(|d| d.get_temp::<(bool, bool)>(id).unwrap_or_default());
    theme::banner(p.bg).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_top(|ui| {
            let (r, _) = ui.allocate_exact_size(vec2(16.0, 18.0), Sense::hover());
            theme::paint_icon(ui.painter(), r.center(), Icon::Sliders, p.muted);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.label(RichText::new(t.fix_windows_title).font(theme::small_strong()).color(p.text));
                ui.add(egui::Label::new(RichText::new(t.fix_windows).font(theme::body()).color(p.text)).wrap());
                if theme::disclosure(ui, t.fix_show_how, open, p).clicked() {
                    open = !open;
                    copied = false;
                }
                if open {
                    ui.add(egui::Label::new(RichText::new(t.fix_run_admin).font(theme::small()).color(p.muted)).wrap());
                    ui.add_space(2.0);
                    theme::code_block(ui, view::SCHANNEL_COMMAND, p);
                    ui.add_space(2.0);
                    ui.horizontal(|ui| {
                        let label = if copied { t.fix_copied } else { t.fix_copy };
                        if theme::text_link(ui, label, p).clicked() {
                            ui.ctx().copy_text(view::SCHANNEL_COMMAND.to_owned());
                            copied = true;
                        }
                        ui.add_space(8.0);
                        if theme::text_link(ui, t.fix_guide, p).on_hover_text(view::SCHANNEL_GUIDE).clicked() {
                            ui.ctx().open_url(egui::OpenUrl::new_tab(view::SCHANNEL_GUIDE));
                        }
                    });
                }
            });
        });
    });
    ui.data_mut(|d| d.insert_temp(id, (open, copied)));
}
