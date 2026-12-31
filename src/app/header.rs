//! The header card: where watching stands, the one-sentence answer, the
//! three-part bar and the screen's one filled button.

use cipher_watch_engine::model::Verdict;
use eframe::egui::{self, RichText};

use super::{App, Watch};
use crate::capture::CaptureState;
use crate::i18n::{fill, s};
use crate::theme::{self, Icon, Status};

/// What the header says in each state.
struct Copy {
    status: Status,
    status_text: &'static str,
    note: String,
    headline: String,
    /// The red second line under a data headline ("2 of them use
    /// encryption that is weak right now").
    weak: Option<String>,
    detail: String,
    button: (&'static str, Icon),
    /// A problem sentence shown in the error colour.
    problem: bool,
    enabled: bool,
}

impl App {
    fn header_copy(&self) -> Copy {
        let t = s();
        let o = &self.snap.overview;
        let has_data = o.connections > 0;
        let data_headline = o.headline.clone();
        let weak = o.weak_line.clone().filter(|_| has_data);
        let detail = match self.snap.since {
            Some(ms) if self.scope() == cipher_watch_engine::store::Scope::All => {
                format!("{} \u{b7} {}", o.detail, fill(t.since_date, &[("date", &crate::view::short_date(ms))]))
            }
            _ => o.detail.clone(),
        };
        let source = if self.is_demo() { t.note_sample } else { t.note_live };
        let mut copy = match &self.watch {
            Watch::Idle if !has_data => Copy {
                status: Status::Idle,
                status_text: t.st_not_watching_yet,
                note: String::new(),
                headline: t.h_which_apps.into(),
                weak: None,
                detail: t.d_idle.into(),
                button: (t.b_start, Icon::Play),
                problem: false,
                enabled: true,
            },
            Watch::Idle => Copy {
                status: Status::Idle,
                status_text: t.st_not_watching,
                note: t.note_saved.into(),
                headline: data_headline,
                weak: weak.clone(),
                detail: detail.clone(),
                button: (t.b_start, Icon::Play),
                problem: false,
                enabled: true,
            },
            Watch::Elevating => Copy {
                status: Status::Waiting,
                status_text: t.st_waiting_windows,
                note: String::new(),
                headline: t.h_choose_yes.into(),
                weak: None,
                detail: t.d_prompt_behind.into(),
                button: (t.b_start, Icon::Play),
                problem: false,
                enabled: false,
            },
            Watch::Running(CaptureState::Waiting) if !has_data => Copy {
                status: Status::Waiting,
                status_text: t.st_watching,
                note: source.into(),
                headline: t.h_waiting_first.into(),
                weak: None,
                detail: t.d_waiting.into(),
                button: (t.b_pause, Icon::Pause),
                problem: false,
                enabled: true,
            },
            Watch::Running(_) => Copy {
                status: Status::Live,
                status_text: t.st_watching,
                note: source.into(),
                headline: data_headline,
                weak: weak.clone(),
                detail: detail.clone(),
                button: (t.b_pause, Icon::Pause),
                problem: false,
                enabled: true,
            },
            Watch::Paused => Copy {
                status: Status::Paused,
                status_text: t.st_paused,
                note: t.note_kept.into(),
                headline: if has_data { data_headline } else { t.h_paused_before.into() },
                weak: weak.clone(),
                detail: detail.clone(),
                button: (t.b_resume, Icon::Play),
                problem: false,
                enabled: true,
            },
            Watch::NeedsAdmin(sentence) => Copy {
                status: Status::Problem,
                status_text: t.st_permission,
                note: String::new(),
                headline: if has_data { data_headline } else { t.h_not_allowed.into() },
                weak: weak.clone(),
                detail: fill(t.d_needs_admin, &[("sentence", sentence), ("button", t.b_start)]),
                button: (t.b_start, Icon::Play),
                problem: true,
                enabled: true,
            },
            Watch::Failed(sentence) => Copy {
                status: Status::Problem,
                status_text: t.st_stopped,
                note: if has_data { t.note_kept.into() } else { String::new() },
                headline: if has_data { data_headline } else { t.h_could_not_start.into() },
                weak: weak.clone(),
                detail: sentence.clone(),
                button: (t.b_try_again, Icon::Retry),
                problem: true,
                enabled: true,
            },
            Watch::Unsupported => Copy {
                status: Status::Problem,
                status_text: t.st_needs_windows,
                note: String::new(),
                headline: if has_data { data_headline } else { t.h_windows_only.into() },
                weak: weak.clone(),
                detail: t.d_sample.into(),
                button: (t.b_show_sample, Icon::Play),
                problem: false,
                enabled: true,
            },
        };
        if self.sample_showing() {
            copy.button = (t.b_start, Icon::Play);
        }
        copy
    }

    /// The label of the header's one button.
    #[cfg(test)]
    pub(super) fn header_button(&self) -> &'static str {
        self.header_copy().button.0
    }

    pub(super) fn header(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(ui.ctx());
        let copy = self.header_copy();
        let now = ui.input(|i| i.time);
        let mut pressed = false;
        theme::card(p).inner_margin(egui::Margin { left: 20, right: 20, top: 16, bottom: 16 }).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.set_width((ui.available_width() - 210.0).max(200.0));
                    // Status line: the live indicator, what is happening, and a note.
                    let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 18.0), egui::Sense::hover());
                    let ripple = (copy.status == Status::Live).then_some(now - self.last_event);
                    theme::status_dot(ui.painter(), egui::pos2(rect.left() + 6.0, rect.center().y), copy.status, ripple, p);
                    let status_color = match copy.status {
                        Status::Live => p.success,
                        Status::Waiting => p.accent_text,
                        Status::Paused => p.warn,
                        Status::Problem => p.error,
                        Status::Idle => p.muted,
                    };
                    let g = ui.painter().layout_no_wrap(copy.status_text.to_owned(), theme::small_strong(), status_color);
                    let x = rect.left() + 18.0;
                    let w = g.size().x;
                    ui.painter().galley(egui::pos2(x, rect.center().y - g.size().y / 2.0), g, status_color);
                    if !copy.note.is_empty() {
                        let note = format!("\u{b7}  {}", copy.note);
                        let g = ui.painter().layout_no_wrap(note, theme::small(), p.muted);
                        ui.painter().galley(egui::pos2(x + w + 8.0, rect.center().y - g.size().y / 2.0), g, p.muted);
                    }
                    ui.add_space(2.0);
                    ui.add(egui::Label::new(RichText::new(&copy.headline).font(theme::headline()).color(p.text)).wrap());
                    if let Some(weak) = &copy.weak {
                        ui.add(egui::Label::new(RichText::new(weak).font(theme::strong()).color(p.error)).wrap());
                    }
                    if !copy.detail.is_empty() {
                        let color = if copy.problem { p.error } else { p.muted };
                        ui.add(egui::Label::new(RichText::new(&copy.detail).font(theme::body()).color(color)).wrap());
                    }
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    pressed = theme::primary_action(ui, Some(copy.button.1), copy.button.0, copy.enabled, p).clicked();
                });
            });
            let o = &self.snap.overview;
            if o.connections > 0 {
                ui.add_space(6.0);
                let bar = theme::verdict_bar(ui, egui::Id::new("verdict-bar"), o.counts, p);
                let spoken = o.spoken_bar.clone();
                bar.widget_info(move || egui::WidgetInfo::labeled(egui::WidgetType::ProgressIndicator, true, &spoken));
                ui.add_space(2.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 20.0;
                    let t = s();
                    let items = [
                        (Verdict::QuantumSafe, o.counts[0], t.leg_quantum_safe),
                        (Verdict::FineToday, o.counts[1], t.leg_fine_today),
                        (Verdict::Exposed, o.counts[2], t.leg_exposed),
                        (Verdict::Unknown, o.counts[3], t.leg_not_rated),
                    ];
                    for (v, n, label) in items {
                        if v != Verdict::Unknown || n > 0 {
                            theme::legend_item(ui, v, &n.to_string(), label, p);
                        }
                    }
                    if o.already_open > 0 {
                        theme::legend_item(ui, theme::Mark::AlreadyOpen, &o.already_open.to_string(), t.leg_already_open, p)
                            .on_hover_text(t.leg_open_tip);
                    }
                    // The share that can be harvested, at the right when it fits.
                    if let Some(share) = &o.share_line {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let g = ui.painter().layout_no_wrap(share.clone(), theme::small_strong(), p.text);
                            if g.size().x <= ui.available_width() {
                                ui.label(RichText::new(share).font(theme::small_strong()).color(p.text));
                            }
                        });
                    }
                });
            }
        });
        if pressed {
            let ctx = ui.ctx().clone();
            self.primary_pressed(&ctx);
        }
    }
}
