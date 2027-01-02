//! The share card: a picture of how this PC's apps stand, for a post or a
//! message. "Share result" on the main screen opens a preview of it; saving
//! writes a PNG to Downloads and puts the same picture on the clipboard.
//!
//! What may be on the card is deliberately small:
//! - three counts of apps (quantum safe, harvestable, exposed), the date and
//!   the product line;
//! - app names only when the user ticks "Include app names" (just the
//!   process's friendly name, never a path);
//! - never a hostname, an address, a port or anything about a site. The card
//!   is built from `Card`, which holds no such field, so nothing can leak by
//!   accident later.
//!
//! The card is painted by egui at a fixed 1200 x 630 design size scaled to
//! fit the window, so every language's fonts apply, and then cut out of a
//! screenshot of the window (see `App::finish_share`). It is free for
//! everyone: it is the product's own advertisement.

use cipher_watch_engine::store::Record;
use eframe::egui::{self, Painter, Rect, pos2, vec2};

use crate::export::{self, Readiness};
use crate::i18n::{fill, s};
use crate::theme::{self, Palette};

/// Width over height of the picture (the usual link-preview shape).
pub const ASPECT: f32 = 1200.0 / 630.0;
/// The web address on the card.
pub const SITE: &str = "cipherwatch.highbough.org";
/// App names listed under each count when the user asks for them.
const SHOWN_NAMES: usize = 4;
/// Longest app name drawn, in characters.
const NAME_CHARS: usize = 28;
/// Tile height, first name and name spacing when names are listed, in design
/// units: the "+N more" line under the last name must end inside the tile.
const NAMED_TILE_H: f32 = 330.0;
const NAMES_Y: f32 = 160.0;
const NAME_PITCH: f32 = 30.0;
const NAME_SIZE: f32 = 25.0;

/// Everything the card says. Index 0 is quantum safe, 1 harvestable, 2
/// exposed (apps, by their worst rated connection).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Card {
    pub counts: [usize; 3],
    pub names: [Vec<String>; 3],
    /// "2026-12-14".
    pub date: String,
}

impl Card {
    pub fn from_records(records: &[&Record], now_ms: u64) -> Card {
        let mut counts = [0usize; 3];
        let mut names: [Vec<String>; 3] = Default::default();
        for app in export::by_app(records) {
            let slot = match app.status {
                Readiness::Ready => 0,
                Readiness::Move => 1,
                Readiness::FixNow => 2,
                Readiness::Unrated => continue,
            };
            counts[slot] += 1;
            names[slot].push(clean_name(&app.app.name));
        }
        for list in &mut names {
            list.sort_by_key(|n| n.to_lowercase());
        }
        Card { counts, names, date: export::date(now_ms) }
    }

    /// False when no app has been rated yet: there is nothing to share.
    pub fn has_result(&self) -> bool {
        self.counts.iter().sum::<usize>() > 0
    }

    /// Paints the card into `rect` (any size at the 1200:630 shape).
    pub fn paint(&self, painter: &Painter, rect: Rect, with_names: bool, p: Palette) {
        let t = s();
        let k = rect.width() / 1200.0;
        let u = |v: f32| v * k;
        let at = |x: f32, y: f32| rect.min + vec2(u(x), u(y));
        painter.rect_filled(rect, 0, p.surface);

        let brand = painter.layout_no_wrap(
            "Cipher Watch".to_owned(),
            egui::FontId::new(u(32.0), theme::semibold()),
            p.accent_text,
        );
        painter.galley(at(60.0, 40.0), brand, p.accent_text);
        let date = painter.layout_no_wrap(self.date.clone(), egui::FontId::new(u(28.0), theme::semibold()), p.muted);
        let date_w = date.size().x;
        painter.galley(pos2(rect.right() - u(60.0) - date_w, rect.top() + u(43.0)), date, p.muted);

        let (title_y, sub_y, top) = if with_names { (96.0, 182.0, 236.0) } else { (110.0, 200.0, 280.0) };
        let title = painter.layout_no_wrap(t.sc_title.to_owned(), egui::FontId::new(u(68.0), theme::semibold()), p.text);
        painter.galley(at(60.0, title_y), title, p.text);
        let sub = theme::truncated(painter, t.sc_sub, egui::FontId::new(u(30.0), egui::FontFamily::Proportional), p.muted, u(1080.0));
        painter.galley(at(60.0, sub_y), sub, p.muted);

        let tiles = [
            (t.leg_quantum_safe, p.success, p.success_soft),
            (t.leg_fine_today, p.fine, p.fine_soft),
            (t.leg_exposed, p.error, p.error_soft),
        ];
        let (tile_w, gap) = (344.0, 24.0);
        let tile_h = if with_names { NAMED_TILE_H } else { 240.0 };
        for (i, (label, strong, soft)) in tiles.into_iter().enumerate() {
            let x = 60.0 + i as f32 * (tile_w + gap);
            let tile = Rect::from_min_size(at(x, top), vec2(u(tile_w), u(tile_h)));
            painter.rect_filled(tile, u(16.0), soft);
            let (num_size, num_y, label_y) = if with_names { (84.0, 14.0, 112.0) } else { (116.0, 22.0, 164.0) };
            let number = painter.layout_no_wrap(
                self.counts[i].to_string(),
                egui::FontId::new(u(num_size), theme::semibold()),
                strong,
            );
            painter.galley(tile.min + vec2(u(28.0), u(num_y)), number, strong);
            let label = theme::truncated(painter, label, egui::FontId::new(u(30.0), theme::semibold()), p.text, u(tile_w - 56.0));
            painter.galley(tile.min + vec2(u(28.0), u(label_y)), label, p.text);
            if with_names {
                let shown = &self.names[i];
                for (row, name) in shown.iter().take(SHOWN_NAMES).enumerate() {
                    let g = theme::truncated(
                        painter,
                        name,
                        egui::FontId::new(u(NAME_SIZE), egui::FontFamily::Proportional),
                        p.text,
                        u(tile_w - 56.0),
                    );
                    painter.galley(tile.min + vec2(u(28.0), u(NAMES_Y + row as f32 * NAME_PITCH)), g, p.text);
                }
                if shown.len() > SHOWN_NAMES {
                    let more = fill(t.sc_more, &[("n", &(shown.len() - SHOWN_NAMES).to_string())]);
                    let g = painter.layout_no_wrap(more, egui::FontId::new(u(NAME_SIZE), egui::FontFamily::Proportional), p.muted);
                    painter.galley(tile.min + vec2(u(28.0), u(NAMES_Y + SHOWN_NAMES as f32 * NAME_PITCH)), g, p.muted);
                }
            }
        }

        let foot = format!("{} \u{b7} {SITE}", t.sc_checked);
        let foot = theme::truncated(painter, &foot, egui::FontId::new(u(28.0), theme::semibold()), p.text, u(1080.0));
        painter.galley(at(60.0, 580.0), foot, p.text);
    }
}

/// An app's friendly name for the card: control characters out, one line,
/// cut to a sensible length.
fn clean_name(name: &str) -> String {
    let one_line: String = name.chars().filter(|c| !c.is_control()).collect();
    let trimmed = one_line.trim();
    if trimmed.chars().count() > NAME_CHARS {
        let cut: String = trimmed.chars().take(NAME_CHARS - 1).collect();
        format!("{cut}\u{2026}")
    } else {
        trimmed.to_owned()
    }
}

/// The file name the card is saved under.
pub fn file_name(date: &str) -> String {
    format!("cipher-watch-result-{date}.png")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::view::tests::finding;
    use cipher_watch_engine::model::Verdict;
    use cipher_watch_engine::store::{AppId, Scope, Store};

    fn store() -> Store {
        let mut s = Store::new();
        let now = 1_765_000_000_000;
        for (app, host, verdict) in [
            ("Edge", "secret-intranet.example", Verdict::FineToday),
            ("Mail", "mail.private.example", Verdict::QuantumSafe),
            ("Old Tool", "192.168.1.47", Verdict::Exposed),
            ("Chat", "chat.example", Verdict::QuantumSafe),
        ] {
            s.record_finding(&AppId::new(app, None), None, &finding(host, verdict, now));
        }
        s
    }

    #[test]
    fn counts_apps_by_their_worst_connection() {
        let s = store();
        let records = s.records(Scope::All);
        let card = Card::from_records(&records, 1_765_000_000_000);
        assert_eq!(card.counts, [2, 1, 1]);
        assert!(card.has_result());
        assert_eq!(card.names[0], ["Chat", "Mail"]);
        assert_eq!(card.date, "2025-12-06");
    }

    #[test]
    fn the_card_holds_no_hostname_or_address() {
        let s = store();
        let records = s.records(Scope::All);
        let card = Card::from_records(&records, 0);
        let everything = format!("{card:?}");
        for secret in ["secret-intranet", "private.example", "192.168", "chat.example"] {
            assert!(!everything.contains(secret), "{secret} leaked into the card");
        }
    }

    #[test]
    fn nothing_rated_means_nothing_to_share() {
        assert!(!Card::from_records(&[], 0).has_result());
    }

    #[test]
    fn names_are_one_clean_short_line() {
        assert_eq!(clean_name("  Edge\r\n"), "Edge");
        let long = "x".repeat(60);
        assert_eq!(clean_name(&long).chars().count(), NAME_CHARS);
        assert!(clean_name(&long).ends_with('\u{2026}'));
    }

    #[test]
    fn the_more_line_ends_inside_its_tile_in_every_language() {
        for &lang in crate::i18n::Lang::ALL.iter() {
            let ctx = egui::Context::default();
            theme::install_fonts(&ctx, &[lang]);
            let mut height = 0.0;
            let mut out = ctx.run_ui(Default::default(), |ui| {
                let more = fill(lang.strings().sc_more, &[("n", "11")]);
                let font = egui::FontId::new(NAME_SIZE, egui::FontFamily::Proportional);
                height = ui.painter().layout_no_wrap(more, font, egui::Color32::BLACK).size().y;
            });
            out.textures_delta.clear();
            let bottom = NAMES_Y + SHOWN_NAMES as f32 * NAME_PITCH + height;
            assert!(height > 0.0 && bottom + 4.0 <= NAMED_TILE_H, "{}: {bottom}", lang.code());
        }
    }

    #[test]
    fn file_name_has_the_date() {
        assert_eq!(file_name("2026-12-14"), "cipher-watch-result-2026-12-14.png");
    }
}
