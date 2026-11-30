//! The header card: where watching stands, the one-sentence answer, the
//! three-part bar and the screen's one filled button.

use cipher_watch_engine::model::Verdict;
use eframe::egui::{self, RichText};

use super::{App, Watch};
use crate::capture::CaptureState;
use crate::theme::{self, Icon, Status};

/// What the header says in each state.
struct Copy {
    status: Status,
    status_text: &'static str,
    note: String,
    headline: String,
    detail: String,
    button: (&'static str, Icon),
    /// A problem sentence shown in the error colour.
    problem: bool,
    enabled: bool,
}

impl App {
    fn header_copy(&self) -> Copy {
        let o = &self.snap.overview;
        let has_data = o.connections > 0;
        let data_headline = o.headline.clone();
        let detail = match self.snap.since {
            Some(ms) if self.scope() == cipher_watch_engine::store::Scope::All => {
                format!("{} since {}", o.detail, crate::view::short_date(ms))
            }
            _ => o.detail.clone(),
        };
        let source = if self.is_demo() { "Sample data" } else { "Live" };
        match &self.watch {
            Watch::Idle if !has_data => Copy {
                status: Status::Idle,
                status_text: "Not watching yet",
                note: String::new(),
                headline: "Which of your apps could be read later?".into(),
                detail: "Cipher Watch rates the encryption of every connection your apps make, as they make it.".into(),
                button: ("Start watching", Icon::Play),
                problem: false,
                enabled: true,
            },
            Watch::Idle => Copy {
                status: Status::Idle,
                status_text: "Not watching",
                note: "Showing saved history".into(),
                headline: data_headline,
                detail: detail.clone(),
                button: ("Start watching", Icon::Play),
                problem: false,
                enabled: true,
            },
            Watch::Elevating => Copy {
                status: Status::Waiting,
                status_text: "Waiting for Windows",
                note: String::new(),
                headline: "Choose Yes in the Windows prompt".into(),
                detail: "The prompt can open behind this window. Cipher Watch then reopens with permission to watch.".into(),
                button: ("Start watching", Icon::Play),
                problem: false,
                enabled: false,
            },
            Watch::Running(CaptureState::Waiting) if !has_data => Copy {
                status: Status::Waiting,
                status_text: "Watching",
                note: source.into(),
                headline: "Waiting for the first connection".into(),
                detail: "Results appear a few seconds after an app goes online. If this PC is offline, they start when it reconnects.".into(),
                button: ("Pause watching", Icon::Pause),
                problem: false,
                enabled: true,
            },
            Watch::Running(_) => Copy {
                status: Status::Live,
                status_text: "Watching",
                note: source.into(),
                headline: data_headline,
                detail: detail.clone(),
                button: ("Pause watching", Icon::Pause),
                problem: false,
                enabled: true,
            },
            Watch::Paused => Copy {
                status: Status::Paused,
                status_text: "Paused",
                note: "Results so far are kept".into(),
                headline: if has_data { data_headline } else { "Paused before any connection was seen".into() },
                detail: detail.clone(),
                button: ("Resume watching", Icon::Play),
                problem: false,
                enabled: true,
            },
            Watch::NeedsAdmin(sentence) => Copy {
                status: Status::Problem,
                status_text: "Permission needed",
                note: String::new(),
                headline: if has_data { data_headline } else { "Windows did not allow watching".into() },
                detail: format!("{sentence} Click Start watching and choose Yes when Windows asks."),
                button: ("Start watching", Icon::Play),
                problem: true,
                enabled: true,
            },
            Watch::Failed(sentence) => Copy {
                status: Status::Problem,
                status_text: "Watching stopped",
                note: if has_data { "Results so far are kept".into() } else { String::new() },
                headline: if has_data { data_headline } else { "Watching could not start".into() },
                detail: sentence.clone(),
                button: ("Try again", Icon::Retry),
                problem: true,
                enabled: true,
            },
            Watch::Unsupported => Copy {
                status: Status::Problem,
                status_text: "Live watching needs Windows",
                note: String::new(),
                headline: if has_data { data_headline } else { "Live watching works on Windows only".into() },
                detail: "You can still see how Cipher Watch works with sample data.".into(),
                button: ("Show sample data", Icon::Play),
                problem: false,
                enabled: true,
            },
        }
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
                    let items = [
                        (Verdict::QuantumSafe, o.counts[0], "quantum safe"),
                        (Verdict::FineToday, o.counts[1], "fine today"),
                        (Verdict::Exposed, o.counts[2], "exposed"),
                        (Verdict::Unknown, o.counts[3], "not rated yet"),
                    ];
                    for (v, n, label) in items {
                        if v != Verdict::Unknown || n > 0 {
                            theme::legend_item(ui, v, &n.to_string(), label, p);
                        }
                    }
                    if o.already_open > 0 {
                        theme::legend_item(ui, theme::Mark::AlreadyOpen, &o.already_open.to_string(), "already open", p)
                            .on_hover_text(
                                "Open before you started watching, so their setup wasn't seen. Not in the bar; rated when the app connects again.",
                            );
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
