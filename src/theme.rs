//! The app's look: colours for light and dark, type, spacing, fonts and the
//! few painted pieces (cards, buttons, pills, icons, progress, the segmented
//! control). Everything visual that is not layout lives here, so the window
//! code in `app.rs` only says what goes where.
//!
//! The build stage owns this file: pick the app's own accent (the six
//! `accent*`/`on_accent` values in each palette), add the painted pieces the
//! app needs, and delete the ones it does not use. The contrast test at the
//! bottom must keep passing.

#![allow(dead_code)]

use std::path::PathBuf;
use std::sync::Arc;

use cipher_watch_engine::model::Verdict;

use crate::i18n::Lang;
use eframe::egui::{
    self, Color32, CornerRadius, FontFamily, FontId, Pos2, Rect, Sense, Shape, Stroke,
    StrokeKind, TextStyle, Theme, Vec2, pos2, vec2,
};

/// Corner radius of cards.
pub const CARD_RADIUS: u8 = 12;
/// Corner radius of buttons, inputs and the segmented control.
pub const CONTROL_RADIUS: u8 = 8;
/// Height of buttons and single-line controls.
pub const CONTROL_HEIGHT: f32 = 32.0;
/// Height of the main button.
pub const PRIMARY_HEIGHT: f32 = 44.0;
/// Text sizes.
pub const BODY_SIZE: f32 = 14.5;
pub const SMALL_SIZE: f32 = 12.5;
pub const TITLE_SIZE: f32 = 20.0;

/// Font family for headings and the main button. Always defined; it falls
/// back to the regular face when Segoe UI Semibold is missing.
pub fn semibold() -> FontFamily {
    FontFamily::Name("semibold".into())
}

pub fn body() -> FontId {
    FontId::new(BODY_SIZE, FontFamily::Proportional)
}

pub fn small() -> FontId {
    FontId::new(SMALL_SIZE, FontFamily::Proportional)
}

pub fn title() -> FontId {
    FontId::new(TITLE_SIZE, semibold())
}

#[derive(Clone, Copy, Debug)]
pub struct Palette {
    /// Window background.
    pub bg: Color32,
    /// Cards and inputs.
    pub surface: Color32,
    /// A row under the pointer.
    pub hover: Color32,
    pub border: Color32,
    pub text: Color32,
    pub muted: Color32,
    /// Fills: the main button, the selected segment, progress.
    pub accent: Color32,
    /// Accent-coloured text, dark enough to read on surfaces and on
    /// `accent_soft`.
    pub accent_text: Color32,
    /// Text on an accent fill.
    pub on_accent: Color32,
    /// Accent at low strength, for tiles, pills and highlights.
    pub accent_soft: Color32,
    /// Resting fill of secondary buttons.
    pub control: Color32,
    pub control_hover: Color32,
    /// Unchecked boxes, progress tracks and the segmented control's track.
    pub track: Color32,
    pub success: Color32,
    pub success_soft: Color32,
    pub warn: Color32,
    pub warn_soft: Color32,
    pub error: Color32,
    pub error_soft: Color32,
    /// The "harvestable" (fine today) verdict: orange, a warning between the
    /// green of quantum safe and the red of exposed, apart from the amber
    /// `warn` used for a paused watch.
    pub fine: Color32,
    pub fine_soft: Color32,
}

const fn hex(rgb: u32) -> Color32 {
    Color32::from_rgb((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8)
}

const LIGHT: Palette = Palette {
    bg: hex(0xF5F6F8),
    surface: hex(0xFFFFFF),
    hover: hex(0xF3F6FB),
    border: hex(0xE2E5EB),
    text: hex(0x1A1C22),
    muted: hex(0x5F6471),
    accent: hex(0x4A3BA6),
    accent_text: hex(0x40338F),
    on_accent: hex(0xFFFFFF),
    accent_soft: hex(0xECEAF7),
    control: hex(0xFFFFFF),
    control_hover: hex(0xEFF1F5),
    track: hex(0xE9EBF0),
    success: hex(0x17794A),
    success_soft: hex(0xE5F4EC),
    warn: hex(0x8F5600),
    warn_soft: hex(0xFBF0DC),
    error: hex(0xC0302E),
    error_soft: hex(0xFCEBEA),
    fine: hex(0xB54C00),
    fine_soft: hex(0xFDEDE2),
};

const DARK: Palette = Palette {
    bg: hex(0x121318),
    surface: hex(0x1B1D24),
    hover: hex(0x22252E),
    border: hex(0x2C2F3A),
    text: hex(0xEAECF1),
    muted: hex(0x989DAB),
    accent: hex(0x9F95EA),
    accent_text: hex(0xBFB7F5),
    on_accent: hex(0x15121F),
    accent_soft: hex(0x28253E),
    control: hex(0x23262F),
    control_hover: hex(0x2C303B),
    track: hex(0x2E313C),
    success: hex(0x5CCB8F),
    success_soft: hex(0x1B3328),
    warn: hex(0xE5AE55),
    warn_soft: hex(0x3A2E19),
    error: hex(0xFF8A85),
    error_soft: hex(0x3E2226),
    fine: hex(0xF59A5B),
    fine_soft: hex(0x3D2517),
};

pub fn palette(ctx: &egui::Context) -> Palette {
    match ctx.theme() {
        Theme::Dark => DARK,
        Theme::Light => LIGHT,
    }
}

fn visuals(p: Palette, mut v: egui::Visuals) -> egui::Visuals {
    let radius = CornerRadius::same(CONTROL_RADIUS);
    v.panel_fill = p.bg;
    v.window_fill = p.surface;
    v.window_stroke = Stroke::new(1.0, p.border);
    v.window_corner_radius = CornerRadius::same(CARD_RADIUS);
    v.menu_corner_radius = CornerRadius::same(CONTROL_RADIUS);
    v.extreme_bg_color = p.surface;
    v.faint_bg_color = p.bg;
    v.hyperlink_color = p.accent_text;
    v.warn_fg_color = p.warn;
    v.error_fg_color = p.error;
    v.selection.bg_fill = p.accent;
    v.selection.stroke = Stroke::new(1.0, p.on_accent);
    v.slider_trailing_fill = true;
    v.handle_shape = egui::style::HandleShape::Circle;

    let w = &mut v.widgets;
    w.noninteractive.bg_fill = p.surface;
    w.noninteractive.weak_bg_fill = p.surface;
    w.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    w.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    w.noninteractive.corner_radius = radius;

    w.inactive.bg_fill = p.track;
    w.inactive.weak_bg_fill = p.control;
    w.inactive.bg_stroke = Stroke::new(1.0, p.border);
    w.inactive.fg_stroke = Stroke::new(1.0, p.text);
    w.inactive.corner_radius = radius;

    w.hovered.bg_fill = p.control_hover;
    w.hovered.weak_bg_fill = p.control_hover;
    w.hovered.bg_stroke = Stroke::new(1.0, p.accent);
    w.hovered.fg_stroke = Stroke::new(1.5, p.text);
    w.hovered.corner_radius = radius;
    w.hovered.expansion = 0.0;

    w.active.bg_fill = p.accent_soft;
    w.active.weak_bg_fill = p.accent_soft;
    w.active.bg_stroke = Stroke::new(1.0, p.accent);
    w.active.fg_stroke = Stroke::new(1.5, p.text);
    w.active.corner_radius = radius;
    w.active.expansion = 0.0;

    w.open.bg_fill = p.control_hover;
    w.open.weak_bg_fill = p.control_hover;
    w.open.bg_stroke = Stroke::new(1.0, p.accent);
    w.open.fg_stroke = Stroke::new(1.0, p.text);
    w.open.corner_radius = radius;
    v
}

/// Colours, type sizes and spacing. Call once at start.
pub fn apply(ctx: &egui::Context) {
    ctx.set_visuals_of(Theme::Light, visuals(LIGHT, egui::Visuals::light()));
    ctx.set_visuals_of(Theme::Dark, visuals(DARK, egui::Visuals::dark()));
    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = Vec2::new(8.0, 8.0);
        style.spacing.button_padding = Vec2::new(12.0, 6.0);
        style.spacing.interact_size.y = CONTROL_HEIGHT;
        style.spacing.slider_width = 150.0;
        style.spacing.icon_width = 18.0;
        style.spacing.combo_width = 110.0;
        for (text_style, size) in [
            (TextStyle::Body, BODY_SIZE),
            (TextStyle::Button, BODY_SIZE),
            (TextStyle::Small, 12.0),
            (TextStyle::Heading, TITLE_SIZE),
        ] {
            style
                .text_styles
                .insert(text_style, FontId::new(size, FontFamily::Proportional));
        }
    });
}

/// Uses Windows' Segoe UI for the interface, so the app looks at home, with
/// Windows' East Asian fonts behind it so file names in any script show.
/// egui's built-in fonts stay as the last fallback.
pub fn install_fonts(ctx: &egui::Context, languages: &[Lang]) {
    let fonts_dir = PathBuf::from(std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into()))
        .join("Fonts");
    let mut fonts = egui::FontDefinitions::default();
    let add = |fonts: &mut egui::FontDefinitions, file: &str, shift: f32| -> bool {
        if fonts.font_data.contains_key(file) {
            return true;
        }
        let Ok(bytes) = std::fs::read(fonts_dir.join(file)) else {
            return false;
        };
        let data = egui::FontData::from_owned(bytes).tweak(egui::FontTweak {
            y_offset_factor: shift,
            ..Default::default()
        });
        fonts.font_data.insert(file.to_owned(), Arc::new(data));
        true
    };

    let mut regular = fonts
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    if add(&mut fonts, "segoeui.ttf", 0.0) {
        regular.insert(0, "segoeui.ttf".to_owned());
    }
    let mut strong = regular.clone();
    if add(&mut fonts, "seguisb.ttf", 0.0) {
        strong.insert(0, "seguisb.ttf".to_owned());
    }
    for lang in languages {
        // The shift puts mixed text ("3個", "chrome.exe") on one baseline:
        // some of these fonts sit higher on the line than the Latin font.
        let found = lang.system_fonts().iter().find(|(file, shift)| add(&mut fonts, file, *shift));
        if let Some((file, _)) = found {
            for list in [&mut regular, &mut strong] {
                if !list.iter().any(|name| name == file) {
                    list.push((*file).to_owned());
                }
            }
        }
    }
    // Then general East Asian coverage, so app names in any script show.
    for file in ["YuGothR.ttc", "msyh.ttc", "malgun.ttf"] {
        if add(&mut fonts, file, 0.0) && !regular.iter().any(|name| name == file) {
            regular.push(file.to_owned());
            strong.push(file.to_owned());
        }
    }
    fonts.families.insert(FontFamily::Proportional, regular);
    fonts.families.insert(semibold(), strong);
    ctx.set_fonts(fonts);
}

/// A rounded panel that groups related things.
pub fn card(p: Palette) -> egui::Frame {
    egui::Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CARD_RADIUS)
        .inner_margin(egui::Margin::symmetric(16, 12))
}

/// A small heading above a group of controls.
pub fn section_label(ui: &mut egui::Ui, text: &str, p: Palette) {
    ui.label(
        egui::RichText::new(text)
            .family(semibold())
            .size(SMALL_SIZE)
            .color(p.muted),
    );
}

/// The one filled button on the screen: the thing to press next.
pub fn primary_button<'a>(p: Palette, text: impl Into<String>, enabled: bool, width: f32) -> egui::Button<'a> {
    let label = egui::RichText::new(text)
        .family(semibold())
        .size(15.5)
        .color(if enabled { p.on_accent } else { p.muted });
    egui::Button::new(label)
        .fill(if enabled { p.accent } else { p.track })
        .stroke(Stroke::NONE)
        .corner_radius(10)
        .min_size(Vec2::new(width, PRIMARY_HEIGHT))
}

/// A quiet bordered button for everything that is not the next step.
pub fn secondary_button<'a>(p: Palette, text: impl Into<String>) -> egui::Button<'a> {
    egui::Button::new(egui::RichText::new(text).color(p.text))
        .fill(p.control)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CONTROL_RADIUS)
        .min_size(Vec2::new(0.0, CONTROL_HEIGHT))
}

/// A one-line text cut to `width` with an ellipsis.
pub fn truncated(
    painter: &egui::Painter,
    text: &str,
    font: FontId,
    color: Color32,
    width: f32,
) -> Arc<egui::Galley> {
    let mut job = egui::text::LayoutJob::simple_singleline(text.to_owned(), font, color);
    job.wrap = egui::text::TextWrapping::truncate_at_width(width.max(1.0));
    painter.layout_job(job)
}

/// A small rounded label such as a status, laid out like a widget.
pub fn pill(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) -> egui::Response {
    let max = ui.available_width().max(40.0);
    let galley = truncated(ui.painter(), text, FontId::new(12.0, semibold()), fg, max - 20.0);
    let (rect, response) = ui.allocate_exact_size(vec2(galley.size().x + 20.0, 24.0), Sense::hover());
    ui.painter().rect_filled(rect, 12, bg);
    ui.painter().galley(rect.center() - galley.size() / 2.0, galley, fg);
    response
}

/// Icons drawn with lines, so they never depend on a font having a glyph.
/// Never put emoji or symbol characters in labels: draw the icon here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Icon {
    Close,
    Play,
    Stop,
    Pause,
    Plus,
    Folder,
    Retry,
    Search,
    ChevronRight,
    ChevronDown,
    Back,
    Globe,
    Download,
    History,
    Bell,
    Tray,
    Key,
    Lock,
    Check,
    Info,
    Sliders,
    Shield,
    Certificate,
}

fn ellipse(c: Pos2, rx: f32, ry: f32, from: f32, to: f32, n: usize) -> Vec<Pos2> {
    (0..=n)
        .map(|i| {
            let a = from + (to - from) * i as f32 / n as f32;
            c + vec2(a.cos() * rx, a.sin() * ry)
        })
        .collect()
}

pub fn paint_icon(painter: &egui::Painter, centre: Pos2, icon: Icon, color: Color32) {
    use std::f32::consts::PI;
    let stroke = Stroke::new(1.6, color);
    let c = centre;
    let line = |pts: &[Vec2]| {
        painter.add(Shape::line(pts.iter().map(|v| c + *v).collect(), stroke));
    };
    match icon {
        Icon::Close => {
            let d = 4.5;
            painter.line_segment([c + vec2(-d, -d), c + vec2(d, d)], stroke);
            painter.line_segment([c + vec2(d, -d), c + vec2(-d, d)], stroke);
        }
        Icon::Play => {
            let points = vec![c + vec2(-3.5, -5.5), c + vec2(5.5, 0.0), c + vec2(-3.5, 5.5)];
            painter.add(Shape::convex_polygon(points, color, Stroke::NONE));
        }
        Icon::Stop => {
            painter.rect_filled(Rect::from_center_size(c, vec2(10.0, 10.0)), 2, color);
        }
        Icon::Pause => {
            painter.rect_filled(Rect::from_center_size(c + vec2(-2.75, 0.0), vec2(3.5, 11.0)), 1, color);
            painter.rect_filled(Rect::from_center_size(c + vec2(2.75, 0.0), vec2(3.5, 11.0)), 1, color);
        }
        Icon::Plus => {
            let d = 5.0;
            painter.line_segment([c + vec2(-d, 0.0), c + vec2(d, 0.0)], stroke);
            painter.line_segment([c + vec2(0.0, -d), c + vec2(0.0, d)], stroke);
        }
        Icon::Folder => {
            let body = Rect::from_center_size(c + vec2(0.0, 1.0), vec2(14.0, 10.0));
            painter.rect_stroke(body, 2, stroke, StrokeKind::Middle);
            let tab = [
                body.left_top(),
                body.left_top() + vec2(0.0, -2.5),
                body.left_top() + vec2(5.0, -2.5),
                body.left_top() + vec2(6.5, 0.0),
            ];
            painter.add(Shape::line(tab.to_vec(), stroke));
        }
        Icon::Retry => {
            // Three quarters of a circle with an arrow head at its end.
            let r = 5.5;
            let points = ellipse(c, r, r, -0.4, -0.4 + PI * 1.6, 18);
            let end = c + vec2((-0.4f32).cos() * r, (-0.4f32).sin() * r);
            painter.add(Shape::line(points, stroke));
            painter.line_segment([end, end + vec2(-0.5, -4.0)], stroke);
            painter.line_segment([end, end + vec2(-4.0, 0.5)], stroke);
        }
        Icon::Search => {
            painter.circle_stroke(c + vec2(-1.5, -1.5), 4.5, stroke);
            painter.line_segment([c + vec2(1.9, 1.9), c + vec2(5.5, 5.5)], Stroke::new(1.9, color));
        }
        Icon::ChevronRight => line(&[vec2(-2.0, -4.5), vec2(2.5, 0.0), vec2(-2.0, 4.5)]),
        Icon::ChevronDown => line(&[vec2(-4.5, -2.0), vec2(0.0, 2.5), vec2(4.5, -2.0)]),
        Icon::Back => {
            line(&[vec2(-5.5, 0.0), vec2(5.5, 0.0)]);
            line(&[vec2(-1.5, -4.0), vec2(-5.5, 0.0), vec2(-1.5, 4.0)]);
        }
        Icon::Globe => {
            painter.circle_stroke(c, 6.5, stroke);
            painter.add(Shape::closed_line(ellipse(c, 2.8, 6.5, 0.0, PI * 2.0, 24), Stroke::new(1.3, color)));
            painter.line_segment([c + vec2(-6.5, 0.0), c + vec2(6.5, 0.0)], Stroke::new(1.3, color));
        }
        Icon::Download => {
            line(&[vec2(0.0, -6.0), vec2(0.0, 2.5)]);
            line(&[vec2(-3.8, -1.2), vec2(0.0, 2.6), vec2(3.8, -1.2)]);
            line(&[vec2(-6.0, 3.5), vec2(-6.0, 6.0), vec2(6.0, 6.0), vec2(6.0, 3.5)]);
        }
        Icon::History => {
            painter.circle_stroke(c, 6.5, stroke);
            line(&[vec2(0.0, -3.8), vec2(0.0, 0.0), vec2(2.8, 1.8)]);
        }
        Icon::Bell => {
            let mut pts = vec![c + vec2(-4.5, 3.0)];
            pts.extend(ellipse(c + vec2(0.0, -1.0), 4.5, 4.5, PI, PI * 2.0, 12));
            pts.push(c + vec2(4.5, 3.0));
            painter.add(Shape::line(pts, stroke));
            line(&[vec2(-6.0, 3.0), vec2(6.0, 3.0)]);
            painter.circle_filled(c + vec2(0.0, 5.3), 1.5, color);
            painter.line_segment([c + vec2(0.0, -5.5), c + vec2(0.0, -6.8)], stroke);
        }
        Icon::Tray => {
            let r = Rect::from_center_size(c, vec2(14.0, 11.0));
            painter.rect_stroke(r, 2, stroke, StrokeKind::Middle);
            painter.line_segment([pos2(r.left(), r.bottom() - 3.5), pos2(r.right(), r.bottom() - 3.5)], stroke);
            painter.circle_filled(pos2(r.right() - 3.0, r.bottom() - 1.6), 1.1, color);
        }
        Icon::Key => {
            painter.circle_stroke(c + vec2(-3.5, 0.0), 3.0, stroke);
            line(&[vec2(-0.5, 0.0), vec2(6.5, 0.0)]);
            line(&[vec2(4.0, 0.0), vec2(4.0, 2.8)]);
            line(&[vec2(6.0, 0.0), vec2(6.0, 2.3)]);
        }
        Icon::Lock => {
            let body = Rect::from_center_size(c + vec2(0.0, 2.2), vec2(11.0, 8.0));
            painter.rect_filled(body, 2, color);
            let mut pts = vec![c + vec2(-3.2, -1.8)];
            pts.extend(ellipse(c + vec2(0.0, -2.8), 3.2, 3.2, PI, PI * 2.0, 10));
            pts.push(c + vec2(3.2, -1.8));
            painter.add(Shape::line(pts, stroke));
        }
        Icon::Check => line(&[vec2(-5.0, 0.2), vec2(-1.6, 3.6), vec2(5.0, -3.6)]),
        Icon::Info => {
            painter.circle_stroke(c, 6.5, stroke);
            line(&[vec2(0.0, -0.8), vec2(0.0, 3.6)]);
            painter.circle_filled(c + vec2(0.0, -3.4), 1.1, color);
        }
        Icon::Sliders => {
            line(&[vec2(-6.0, -3.0), vec2(6.0, -3.0)]);
            line(&[vec2(-6.0, 3.0), vec2(6.0, 3.0)]);
            painter.circle_filled(c + vec2(2.5, -3.0), 2.3, color);
            painter.circle_filled(c + vec2(-2.5, 3.0), 2.3, color);
        }
        Icon::Shield => {
            let mut pts = vec![c + vec2(0.0, -7.0), c + vec2(6.0, -4.6), c + vec2(6.0, 0.0)];
            pts.extend(ellipse(c + vec2(0.0, 0.0), 6.0, 7.0, 0.0, PI, 10));
            pts.push(c + vec2(-6.0, -4.6));
            painter.add(Shape::closed_line(pts, stroke));
        }
        Icon::Certificate => {
            let r = Rect::from_center_size(c + vec2(0.0, -1.5), vec2(14.0, 10.0));
            painter.rect_stroke(r, 2, stroke, StrokeKind::Middle);
            line(&[vec2(-4.5, -3.5), vec2(2.0, -3.5)]);
            line(&[vec2(-4.5, -0.5), vec2(-0.5, -0.5)]);
            painter.circle_filled(c + vec2(3.5, 2.5), 2.6, color);
            line(&[vec2(2.5, 4.5), vec2(2.0, 7.0)]);
            line(&[vec2(4.5, 4.5), vec2(5.0, 7.0)]);
        }
    }
}

/// A round, borderless icon button with a soft hover disc.
pub fn icon_button(ui: &mut egui::Ui, icon: Icon, p: Palette) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(vec2(28.0, 28.0), Sense::click());
    let hot = ui
        .ctx()
        .animate_bool_with_time(response.id, response.hovered(), 0.12);
    if hot > 0.0 {
        ui.painter()
            .circle_filled(rect.center(), rect.width() / 2.0, p.track.gamma_multiply(hot));
    }
    let color = if response.hovered() { p.text } else { p.muted };
    paint_icon(ui.painter(), rect.center(), icon, color);
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// A rounded progress track. `None` is an unknown amount: a short segment
/// sweeps along the track instead.
pub fn progress_track(painter: &egui::Painter, rect: Rect, fraction: Option<f32>, time: f64, p: Palette) {
    let radius = rect.height() / 2.0;
    painter.rect_filled(rect, radius, p.track);
    let fill = match fraction {
        Some(f) => Rect::from_min_size(rect.min, vec2(rect.width() * f.clamp(0.0, 1.0), rect.height())),
        None => {
            let span = rect.width() * 0.3;
            let t = (time * 0.8).fract() as f32;
            let left = rect.left() - span + (rect.width() + span) * t;
            Rect::from_x_y_ranges(left.max(rect.left())..=(left + span).min(rect.right()), rect.y_range())
        }
    };
    if fill.width() > 0.5 {
        painter.rect_filled(fill, radius, p.accent);
    }
}

/// Choices side by side on one track. The chosen one sits on a raised
/// surface-coloured knob with accent text, which slides when the choice
/// changes: calmer than an accent fill, so the primary button stays the only
/// filled control. Each choice is focusable. Returns the newly chosen index.
pub fn segmented(
    ui: &mut egui::Ui,
    id: egui::Id,
    labels: &[&str],
    selected: usize,
    width: f32,
    p: Palette,
) -> Option<usize> {
    let n = labels.len().max(1) as f32;
    // Equal cells, each wide enough for its longest label, so a long
    // translation widens the track instead of being cut short.
    let longest = labels
        .iter()
        .map(|l| {
            ui.painter()
                .layout_no_wrap(l.to_string(), FontId::new(13.5, semibold()), p.text)
                .size()
                .x
        })
        .fold(0.0, f32::max);
    let width = width.max(n * (longest + 16.0) + 6.0);
    let (rect, _) = ui.allocate_exact_size(vec2(width, CONTROL_HEIGHT), Sense::hover());
    ui.painter().rect_filled(rect, CONTROL_RADIUS, p.track);
    let inner = rect.shrink(3.0);
    let seg_w = inner.width() / n;
    let slide = ui.ctx().animate_value_with_time(id, selected as f32, anim(ui.ctx(), 0.18));
    let knob = Rect::from_min_size(pos2(inner.left() + seg_w * slide, inner.top()), vec2(seg_w, inner.height()));
    ui.painter().rect_filled(knob, CONTROL_RADIUS - 2, p.surface);
    ui.painter()
        .rect_stroke(knob, CONTROL_RADIUS - 2, Stroke::new(1.0, p.border), StrokeKind::Inside);
    let mut chosen = None;
    for (i, label) in labels.iter().enumerate() {
        let cell = Rect::from_min_size(pos2(inner.left() + seg_w * i as f32, inner.top()), vec2(seg_w, inner.height()));
        let response = ui.interact(cell, id.with(i), Sense::click());
        let on = i == selected;
        response.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::RadioButton, true, on, *label));
        if response.clicked() && !on {
            chosen = Some(i);
        }
        if response.hovered() && !on {
            ui.painter().rect_filled(cell, CONTROL_RADIUS - 2, p.surface.gamma_multiply(0.5));
        }
        if response.has_focus() {
            focus_ring(ui.painter(), cell.expand(1.0), CONTROL_RADIUS - 1, p);
        }
        let fg = if on { p.accent_text } else { p.muted };
        let galley = truncated(ui.painter(), label, FontId::new(13.5, semibold()), fg, cell.width() - 8.0);
        ui.painter().galley(cell.center() - galley.size() / 2.0, galley, fg);
        let _ = response.on_hover_cursor(egui::CursorIcon::PointingHand);
    }
    chosen
}

/// A checkbox with squarer corners than the buttons: at this size the
/// button radius would make it look like a radio button.
pub fn checkbox(ui: &mut egui::Ui, checked: &mut bool, text: impl Into<egui::WidgetText>) -> egui::Response {
    ui.scope(|ui| {
        let widgets = &mut ui.visuals_mut().widgets;
        for state in [&mut widgets.inactive, &mut widgets.hovered, &mut widgets.active] {
            state.corner_radius = CornerRadius::same(5);
        }
        ui.checkbox(checked, text)
    })
    .inner
}

// ------------------------------------------------------------- motion

fn motion_id() -> egui::Id {
    egui::Id::new("cipher-watch-motion")
}

/// Turns the app's own animations off (screenshot mode) or on.
pub fn set_motion(ctx: &egui::Context, on: bool) {
    ctx.data_mut(|d| d.insert_temp(motion_id(), on));
}

pub fn motion(ctx: &egui::Context) -> bool {
    ctx.data(|d| d.get_temp(motion_id())).unwrap_or(true)
}

/// An animation length, or zero when motion is off.
pub fn anim(ctx: &egui::Context, secs: f32) -> f32 {
    if motion(ctx) { secs } else { 0.0 }
}

/// Ease-out cubic: fast start, gentle landing. Nothing overshoots.
pub fn ease_out(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    1.0 - (1.0 - t).powi(3)
}

// ------------------------------------------------------------- verdicts

/// Text sizes for the overview.
pub const HEADLINE_SIZE: f32 = 24.0;
/// Height of one row in the app and site lists.
pub const ROW_HEIGHT: f32 = 54.0;
/// Space between cards, and the window margin.
pub const GAP: f32 = 12.0;
pub const MARGIN: f32 = 16.0;

pub fn headline() -> FontId {
    FontId::new(HEADLINE_SIZE, semibold())
}

pub fn strong() -> FontId {
    FontId::new(BODY_SIZE, semibold())
}

pub fn small_strong() -> FontId {
    FontId::new(SMALL_SIZE, semibold())
}

/// The colour of a verdict (text and marks) and its soft fill.
pub fn verdict_colors(p: Palette, v: Verdict) -> (Color32, Color32) {
    match v {
        Verdict::QuantumSafe => (p.success, p.success_soft),
        Verdict::FineToday => (p.fine, p.fine_soft),
        Verdict::Exposed => (p.error, p.error_soft),
        Verdict::Unknown => (p.muted, p.track),
    }
}

/// What a pill, legend entry or row shows: one of the four verdicts, or
/// "already open" (a connection open before watching started, which can't be
/// rated and is kept apart from the other unrated ones).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    Verdict(Verdict),
    AlreadyOpen,
}

impl From<Verdict> for Mark {
    fn from(v: Verdict) -> Self {
        Mark::Verdict(v)
    }
}

/// A verdict's pill text in the language in use.
pub fn verdict_label(v: Verdict) -> &'static str {
    let t = crate::i18n::s();
    match v {
        Verdict::QuantumSafe => t.v_quantum_safe,
        Verdict::FineToday => t.v_fine_today,
        Verdict::Exposed => t.v_exposed,
        Verdict::Unknown => t.v_unknown,
    }
}

impl Mark {
    pub fn label(self) -> &'static str {
        match self {
            Mark::Verdict(v) => verdict_label(v),
            Mark::AlreadyOpen => crate::i18n::s().v_already_open,
        }
    }

    pub fn colors(self, p: Palette) -> (Color32, Color32) {
        match self {
            Mark::Verdict(v) => verdict_colors(p, v),
            Mark::AlreadyOpen => (p.muted, p.track),
        }
    }
}

/// Each verdict has its own shape as well as its own colour, so it never
/// depends on colour alone: a filled disc with a tick (quantum safe), a
/// half-filled disc (harvestable), a triangle with a bar (exposed), an empty
/// ring with a dot (unknown), a ring left open at the top (already open).
/// `cut` is the colour behind the mark, used for the tick and the bar.
pub fn paint_verdict_mark(painter: &egui::Painter, c: Pos2, size: f32, mark: impl Into<Mark>, color: Color32, cut: Color32) {
    use std::f32::consts::PI;
    let r = size / 2.0;
    let v = match mark.into() {
        Mark::Verdict(v) => v,
        Mark::AlreadyOpen => {
            // An arc from just right of the top round to just left of it.
            let arc = ellipse(c, r - 0.8, r - 0.8, -PI * 0.5 + 0.7, PI * 1.5 - 0.7, 20);
            painter.add(Shape::line(arc, Stroke::new(1.5, color)));
            return;
        }
    };
    match v {
        Verdict::QuantumSafe => {
            painter.circle_filled(c, r, color);
            let k = r / 6.0;
            let pts = vec![c + vec2(-3.0 * k, 0.2 * k), c + vec2(-0.8 * k, 2.5 * k), c + vec2(3.2 * k, -2.3 * k)];
            painter.add(Shape::line(pts, Stroke::new((1.6 * k).max(1.2), cut)));
        }
        Verdict::FineToday => {
            painter.circle_stroke(c, r - 0.8, Stroke::new(1.6, color));
            let mut half = ellipse(c, r - 0.8, r - 0.8, PI * 0.5, PI * 1.5, 14);
            half.push(c + vec2(0.0, -(r - 0.8)));
            painter.add(Shape::convex_polygon(half, color, Stroke::NONE));
        }
        Verdict::Exposed => {
            let h = size * 0.95;
            let pts = vec![c + vec2(0.0, -h / 2.0 - 0.5), c + vec2(r + 0.6, h / 2.0), c + vec2(-r - 0.6, h / 2.0)];
            painter.add(Shape::convex_polygon(pts, color, Stroke::new(1.0, color)));
            let k = size / 12.0;
            painter.line_segment([c + vec2(0.0, -1.6 * k), c + vec2(0.0, 1.6 * k)], Stroke::new((1.5 * k).max(1.1), cut));
            painter.circle_filled(c + vec2(0.0, 3.6 * k), (0.85 * k).max(0.7), cut);
        }
        Verdict::Unknown => {
            painter.circle_stroke(c, r - 0.8, Stroke::new(1.5, color));
            painter.circle_filled(c, r * 0.28, color);
        }
    }
}

fn pill_font() -> FontId {
    FontId::new(12.0, semibold())
}

const PILL_HEIGHT: f32 = 24.0;

/// Paints a verdict pill whose right edge sits at `right` (vertically
/// centred on it) and returns its rect. `alpha` fades it, for cross-fades.
pub fn paint_verdict_pill(painter: &egui::Painter, right: Pos2, v: impl Into<Mark>, p: Palette, alpha: f32) -> Rect {
    let v: Mark = v.into();
    let (fg, soft) = v.colors(p);
    let galley = painter.layout_no_wrap(v.label().to_owned(), pill_font(), fg);
    let w = 8.0 + 12.0 + 6.0 + galley.size().x + 10.0;
    let rect = Rect::from_min_size(pos2(right.x - w, right.y - PILL_HEIGHT / 2.0), vec2(w, PILL_HEIGHT));
    if alpha <= 0.0 {
        return rect;
    }
    let mut painter = painter.clone();
    painter.multiply_opacity(alpha.min(1.0));
    painter.rect_filled(rect, PILL_HEIGHT / 2.0, soft);
    paint_verdict_mark(&painter, pos2(rect.left() + 8.0 + 6.0, rect.center().y), 12.0, v, fg, soft);
    painter.galley(pos2(rect.left() + 26.0, rect.center().y - galley.size().y / 2.0), galley, fg);
    rect
}

/// A verdict pill laid out like a widget.
pub fn verdict_pill(ui: &mut egui::Ui, v: impl Into<Mark>, p: Palette) -> egui::Response {
    let v: Mark = v.into();
    let galley = ui.painter().layout_no_wrap(v.label().to_owned(), pill_font(), p.text);
    let w = 8.0 + 12.0 + 6.0 + galley.size().x + 10.0;
    let (rect, response) = ui.allocate_exact_size(vec2(w, PILL_HEIGHT), Sense::hover());
    paint_verdict_pill(ui.painter(), rect.right_center(), v, p, 1.0);
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Label, true, v.label()));
    response
}

/// The headline bar: one track split into quantum safe, fine today and
/// exposed (plus a neutral tail for connections not understood), each part
/// as wide as its share. Parts slide to new widths when counts change.
/// `counts` is [quantum safe, fine today, exposed, unknown].
pub fn verdict_bar(ui: &mut egui::Ui, id: egui::Id, counts: [u64; 4], p: Palette) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), 12.0), Sense::hover());
    let painter = ui.painter();
    let radius = rect.height() / 2.0;
    painter.rect_filled(rect, radius, p.track);
    let total: u64 = counts.iter().sum();
    let order = [Verdict::QuantumSafe, Verdict::FineToday, Verdict::Exposed, Verdict::Unknown];
    let t = anim(ui.ctx(), 0.45);
    let mut fractions = [0.0f32; 4];
    for (i, f) in fractions.iter_mut().enumerate() {
        let target = if total == 0 { 0.0 } else { counts[i] as f32 / total as f32 };
        *f = ui.ctx().animate_value_with_time(id.with(i), target, t);
    }
    let sum: f32 = fractions.iter().sum();
    if sum > 0.001 {
        let gap = 2.0;
        let visible = fractions.iter().filter(|f| **f > 0.0005).count().max(1);
        let usable = rect.width() - gap * (visible as f32 - 1.0);
        let mut x = rect.left();
        let shown: Vec<usize> = (0..4).filter(|i| fractions[*i] > 0.0005).collect();
        for (n, &i) in shown.iter().enumerate() {
            // Every non-empty part keeps at least a sliver, so one exposed
            // connection among thousands still shows.
            let w = (usable * fractions[i] / sum).max(4.0);
            let last = n + 1 == shown.len();
            let right = if last { rect.right() } else { (x + w).min(rect.right()) };
            let part = Rect::from_x_y_ranges(x..=right, rect.y_range());
            let (fg, _) = verdict_colors(p, order[i]);
            let fill = if order[i] == Verdict::Unknown { p.border } else { fg };
            let cr = CornerRadius {
                nw: if n == 0 { radius as u8 } else { 2 },
                sw: if n == 0 { radius as u8 } else { 2 },
                ne: if last { radius as u8 } else { 2 },
                se: if last { radius as u8 } else { 2 },
            };
            painter.rect_filled(part, cr, fill);
            x = right + gap;
        }
    }
    response
}

/// One legend entry under the bar: mark, count, label.
pub fn legend_item(ui: &mut egui::Ui, v: impl Into<Mark>, count: &str, label: &str, p: Palette) -> egui::Response {
    let v: Mark = v.into();
    let (fg, _) = v.colors(p);
    let num = ui.painter().layout_no_wrap(count.to_owned(), small_strong(), p.text);
    let text = ui.painter().layout_no_wrap(label.to_owned(), small(), p.muted);
    let w = 12.0 + 6.0 + num.size().x + 4.0 + text.size().x;
    let (rect, response) = ui.allocate_exact_size(vec2(w, 18.0), Sense::hover());
    let painter = ui.painter();
    paint_verdict_mark(painter, pos2(rect.left() + 6.0, rect.center().y), 11.0, v, fg, p.surface);
    let x = rect.left() + 18.0;
    let nw = num.size().x;
    painter.galley(pos2(x, rect.center().y - num.size().y / 2.0), num, p.text);
    painter.galley(pos2(x + nw + 4.0, rect.center().y - text.size().y / 2.0), text, p.muted);
    response
}

// ------------------------------------------------------------- live state

/// What the status dot in the header shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Not watching: a hollow ring.
    Idle,
    /// Watching but nothing seen yet: a ring in the accent.
    Waiting,
    /// Watching: a solid dot; `ripple` is the time of the last new
    /// connection and sends out one soft ring.
    Live,
    Paused,
    Problem,
}

/// Seconds one ripple of the live indicator lasts.
pub const RIPPLE_SECS: f64 = 0.7;

/// The quiet live indicator: a dot that sends out a single ring when a
/// connection arrives. It never loops on its own.
pub fn status_dot(painter: &egui::Painter, c: Pos2, status: Status, ripple_age: Option<f64>, p: Palette) {
    match status {
        Status::Idle => {
            painter.circle_stroke(c, 4.5, Stroke::new(1.6, p.muted));
        }
        Status::Waiting => {
            painter.circle_stroke(c, 4.5, Stroke::new(1.6, p.accent));
            painter.circle_filled(c, 1.8, p.accent);
        }
        Status::Live => {
            if let Some(age) = ripple_age.filter(|a| *a < RIPPLE_SECS) {
                let t = (age / RIPPLE_SECS) as f32;
                let r = 4.5 + 7.5 * ease_out(t);
                painter.circle_stroke(c, r, Stroke::new(1.5, p.success.gamma_multiply(1.0 - t)));
            }
            painter.circle_filled(c, 4.5, p.success);
        }
        Status::Paused => {
            painter.rect_filled(Rect::from_center_size(c + vec2(-2.0, 0.0), vec2(2.6, 9.0)), 1, p.warn);
            painter.rect_filled(Rect::from_center_size(c + vec2(2.0, 0.0), vec2(2.6, 9.0)), 1, p.warn);
        }
        Status::Problem => paint_verdict_mark(painter, c, 11.0, Verdict::Exposed, p.error, p.surface),
    };
}

// ------------------------------------------------------------- glyphs

/// Soft tile colours for apps without an icon, picked by a hash of the name
/// so an app keeps its colour.
pub fn tile_colors(p: Palette, seed: u64) -> (Color32, Color32) {
    const LIGHT_TILES: [(u32, u32); 6] = [
        (0xE6E1FB, 0x3E2AA0),
        (0xDDEEF6, 0x1B5876),
        (0xE2F1E8, 0x1D6A43),
        (0xF8E8DA, 0x8A4512),
        (0xF6E1EA, 0x8C2850),
        (0xE5E8EE, 0x3A4252),
    ];
    const DARK_TILES: [(u32, u32); 6] = [
        (0x2C2650, 0xCFC6FF),
        (0x183444, 0xA7D8F0),
        (0x1B3528, 0xA6E2C1),
        (0x3B2A1B, 0xF2C79C),
        (0x3A2130, 0xF3B3CC),
        (0x272B35, 0xCBD0DC),
    ];
    let dark = p.bg == DARK.bg;
    let (bg, fg) = if dark { DARK_TILES } else { LIGHT_TILES }[(seed % 6) as usize];
    (hex(bg), hex(fg))
}

/// The stand-in for an app's icon: a tinted rounded tile with the first
/// letter of its name.
pub fn app_tile(painter: &egui::Painter, rect: Rect, initial: &str, seed: u64, p: Palette) {
    let (bg, fg) = tile_colors(p, seed);
    painter.rect_filled(rect, (rect.width() * 0.25) as u8, bg);
    let galley = painter.layout_no_wrap(initial.to_owned(), FontId::new(rect.height() * 0.5, semibold()), fg);
    painter.galley(rect.center() - galley.size() / 2.0, galley, fg);
}

/// A site or server: a globe on a neutral tile.
pub fn site_tile(painter: &egui::Painter, rect: Rect, p: Palette) {
    painter.rect_filled(rect, (rect.width() * 0.25) as u8, p.track);
    let scale = rect.width() / 32.0;
    let c = rect.center();
    let stroke = Stroke::new(1.5, p.muted);
    painter.circle_stroke(c, 8.0 * scale, stroke);
    painter.add(Shape::closed_line(
        ellipse(c, 3.6 * scale, 8.0 * scale, 0.0, std::f32::consts::PI * 2.0, 24),
        Stroke::new(1.2, p.muted),
    ));
    painter.line_segment([c + vec2(-8.0 * scale, 0.0), c + vec2(8.0 * scale, 0.0)], Stroke::new(1.2, p.muted));
}

/// The empty-state motif: a padlock between two sets of signal arcs - a
/// handshake being watched.
pub fn paint_motif(painter: &egui::Painter, c: Pos2, scale: f32, p: Palette) {
    use std::f32::consts::PI;
    let s = scale;
    // Arcs either side, fading outwards.
    for (i, r) in [22.0f32, 33.0, 44.0].iter().enumerate() {
        let alpha = 1.0 - i as f32 * 0.28;
        let stroke = Stroke::new(2.4 * s, p.accent.gamma_multiply(alpha));
        for side in [0.0, PI] {
            let pts = ellipse(c + vec2(0.0, 3.0 * s), r * s, r * s, side - 0.55, side + 0.55, 12);
            painter.add(Shape::line(pts, stroke));
        }
    }
    // The lock.
    let body = Rect::from_center_size(c + vec2(0.0, 7.0 * s), vec2(26.0 * s, 20.0 * s));
    let mut shackle = vec![c + vec2(-7.5 * s, -2.0 * s)];
    shackle.extend(ellipse(c + vec2(0.0, -5.0 * s), 7.5 * s, 7.5 * s, PI, PI * 2.0, 14));
    shackle.push(c + vec2(7.5 * s, -2.0 * s));
    painter.add(Shape::line(shackle, Stroke::new(3.2 * s, p.accent_text)));
    painter.rect_filled(body, (5.0 * s) as u8, p.accent);
    painter.circle_filled(body.center() + vec2(0.0, -2.0 * s), 3.0 * s, p.on_accent);
    painter.rect_filled(
        Rect::from_center_size(body.center() + vec2(0.0, 2.6 * s), vec2(2.4 * s, 6.0 * s)),
        1,
        p.on_accent,
    );
}

/// A ghosted list row for empty states: where an app will appear, with an
/// icon tile, name, detail and a verdict-pill shape, all in neutral tones.
pub fn paint_skeleton_row(painter: &egui::Painter, rect: Rect, p: Palette, alpha: f32, seed: u32) {
    let mut painter = painter.clone();
    painter.multiply_opacity(alpha);
    let fill = p.track;
    let c = rect.center().y;
    painter.rect_filled(Rect::from_center_size(pos2(rect.left() + 28.0, c), vec2(32.0, 32.0)), 8, fill);
    let w1 = 110.0 + (seed * 37 % 90) as f32;
    let w2 = 80.0 + (seed * 53 % 60) as f32;
    painter.rect_filled(Rect::from_min_size(pos2(rect.left() + 56.0, c - 12.0), vec2(w1, 10.0)), 5, fill);
    painter.rect_filled(Rect::from_min_size(pos2(rect.left() + 56.0, c + 5.0), vec2(w2, 8.0)), 4, fill);
    let pill = Rect::from_min_size(pos2(rect.right() - 12.0 - 92.0, c - 12.0), vec2(92.0, 24.0));
    painter.rect_filled(pill, 12, fill);
}

/// A numbered step badge for the first-run story.
pub fn step_badge(painter: &egui::Painter, c: Pos2, n: usize, active: bool, p: Palette) {
    let (fill, fg) = if active { (p.accent, p.on_accent) } else { (p.accent_soft, p.accent_text) };
    painter.circle_filled(c, 13.0, fill);
    let galley = painter.layout_no_wrap(n.to_string(), FontId::new(13.0, semibold()), fg);
    painter.galley(c - galley.size() / 2.0, galley, fg);
}

// ------------------------------------------------------------- controls

/// The keyboard focus ring: drawn wherever focus is, on every control.
pub fn focus_ring(painter: &egui::Painter, rect: Rect, radius: u8, p: Palette) {
    painter.rect_stroke(rect, radius, Stroke::new(2.0, p.accent), StrokeKind::Outside);
}

/// Draws the focus ring around `response` when it has keyboard focus.
pub fn show_focus(ui: &egui::Ui, response: &egui::Response, radius: u8, p: Palette) {
    if response.has_focus() {
        focus_ring(ui.painter(), response.rect, radius, p);
    }
}

/// A text link in the accent colour. Focusable; underlined on hover.
pub fn text_link(ui: &mut egui::Ui, text: &str, p: Palette) -> egui::Response {
    let galley = ui.painter().layout_no_wrap(text.to_owned(), body(), p.accent_text);
    let size = galley.size() + vec2(4.0, 6.0);
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Link, true, text));
    let pos = rect.center() - galley.size() / 2.0;
    let under = pos.y + galley.size().y - 1.0;
    let w = galley.size().x;
    ui.painter().galley(pos, galley, p.accent_text);
    if response.hovered() || response.has_focus() {
        ui.painter()
            .line_segment([pos2(pos.x, under), pos2(pos.x + w, under)], Stroke::new(1.0, p.accent_text));
    }
    show_focus(ui, &response, 4, p);
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// A quiet "Pro" tag beside a locked feature.
pub fn pro_tag(ui: &mut egui::Ui, p: Palette) -> egui::Response {
    let galley = ui.painter().layout_no_wrap("Pro".to_owned(), FontId::new(11.0, semibold()), p.accent_text);
    let (rect, response) = ui.allocate_exact_size(vec2(galley.size().x + 14.0, 18.0), Sense::hover());
    ui.painter().rect_filled(rect, 9, p.accent_soft);
    ui.painter().galley(rect.center() - galley.size() / 2.0, galley, p.accent_text);
    response
}

/// Paints a quiet "Pro" tag with its left edge at `left`, vertically
/// centred; returns its width.
pub fn paint_pro_tag(painter: &egui::Painter, left_center: Pos2, p: Palette) -> f32 {
    let galley = painter.layout_no_wrap("Pro".to_owned(), FontId::new(11.0, semibold()), p.accent_text);
    let rect = Rect::from_min_size(pos2(left_center.x, left_center.y - 9.0), vec2(galley.size().x + 14.0, 18.0));
    painter.rect_filled(rect, 9, p.accent_soft);
    painter.galley(rect.center() - galley.size() / 2.0, galley, p.accent_text);
    rect.width()
}

/// A quiet bordered button with a drawn icon before its text. With
/// `locked`, a "Pro" tag follows the text.
pub fn icon_text_button(ui: &mut egui::Ui, icon: Icon, text: &str, locked: bool, p: Palette) -> egui::Response {
    let galley = ui.painter().layout_no_wrap(text.to_owned(), body(), p.text);
    let tag = if locked { 8.0 + 34.0 } else { 0.0 };
    let w = 12.0 + 16.0 + 8.0 + galley.size().x + tag + 14.0;
    let (rect, response) = ui.allocate_exact_size(vec2(w, CONTROL_HEIGHT), Sense::click());
    response.widget_info(|| {
        let label = if locked { format!("{text} (Pro)") } else { text.to_owned() };
        egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label)
    });
    let painter = ui.painter();
    let fill = if response.hovered() { p.control_hover } else { p.control };
    painter.rect_filled(rect, CONTROL_RADIUS, fill);
    painter.rect_stroke(rect, CONTROL_RADIUS, Stroke::new(1.0, p.border), StrokeKind::Inside);
    let fg = if locked { p.muted } else { p.text };
    paint_icon(painter, pos2(rect.left() + 12.0 + 8.0, rect.center().y), icon, fg);
    let x = rect.left() + 36.0;
    let gw = galley.size().x;
    painter.galley(pos2(x, rect.center().y - galley.size().y / 2.0), galley, fg);
    if locked {
        paint_pro_tag(painter, pos2(x + gw + 8.0, rect.center().y), p);
    }
    show_focus(ui, &response, CONTROL_RADIUS, p);
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// A search box with a drawn magnifier inside it.
pub fn search_field(ui: &mut egui::Ui, text: &mut String, hint: &str, width: f32, p: Palette) -> egui::Response {
    let response = ui.add_sized(
        vec2(width, CONTROL_HEIGHT),
        egui::TextEdit::singleline(text)
            .hint_text(egui::RichText::new(hint).color(p.muted))
            .margin(egui::Margin { left: 32, right: 8, top: 7, bottom: 7 })
            .font(body())
            .text_color(p.text)
            .background_color(p.surface),
    );
    let c = pos2(response.rect.left() + 17.0, response.rect.center().y);
    paint_icon(ui.painter(), c, Icon::Search, p.muted);
    response
}

/// A "More options" style disclosure: chevron plus text, focusable.
pub fn disclosure(ui: &mut egui::Ui, text: &str, open: bool, p: Palette) -> egui::Response {
    let galley = ui.painter().layout_no_wrap(text.to_owned(), small(), p.muted);
    let (rect, response) = ui.allocate_exact_size(vec2(galley.size().x + 22.0, 24.0), Sense::click());
    response.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::CollapsingHeader, true, open, text));
    let fg = if response.hovered() { p.text } else { p.muted };
    paint_icon(
        ui.painter(),
        pos2(rect.left() + 7.0, rect.center().y),
        if open { Icon::ChevronDown } else { Icon::ChevronRight },
        fg,
    );
    ui.painter().galley(pos2(rect.left() + 18.0, rect.center().y - galley.size().y / 2.0), galley, fg);
    show_focus(ui, &response, 4, p);
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// The one filled button on a screen, with a drawn icon before its text.
pub fn primary_action(ui: &mut egui::Ui, icon: Option<Icon>, text: &str, enabled: bool, p: Palette) -> egui::Response {
    let font = FontId::new(15.0, semibold());
    let fg = if enabled { p.on_accent } else { p.muted };
    let galley = ui.painter().layout_no_wrap(text.to_owned(), font, fg);
    let icon_w = if icon.is_some() { 22.0 } else { 0.0 };
    let w = (18.0 + icon_w + galley.size().x + 20.0).max(150.0);
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, response) = ui.allocate_exact_size(vec2(w, 40.0), sense);
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, enabled, text));
    let hot = ui.ctx().animate_bool_with_time(response.id, response.hovered() && enabled, anim(ui.ctx(), 0.12));
    let fill = if enabled { lerp_color(p.accent, p.accent_text, hot * 0.6) } else { p.track };
    let painter = ui.painter();
    painter.rect_filled(rect, 10, fill);
    let content = icon_w + galley.size().x;
    let mut x = rect.center().x - content / 2.0;
    if let Some(icon) = icon {
        paint_icon(painter, pos2(x + 7.0, rect.center().y), icon, fg);
        x += icon_w;
    }
    painter.galley(pos2(x, rect.center().y - galley.size().y / 2.0), galley, fg);
    show_focus(ui, &response, 10, p);
    if enabled {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    }
}

/// A secondary button that shows keyboard focus.
pub fn secondary(ui: &mut egui::Ui, text: &str, p: Palette) -> egui::Response {
    let response = ui.add(secondary_button(p, text));
    show_focus(ui, &response, CONTROL_RADIUS, p);
    response
}

/// A checkbox that shows keyboard focus.
pub fn check(ui: &mut egui::Ui, checked: &mut bool, text: impl Into<egui::WidgetText>, p: Palette) -> egui::Response {
    let response = checkbox(ui, checked, text);
    show_focus(ui, &response, 6, p);
    response
}

pub fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgba_unmultiplied(mix(a.r(), b.r()), mix(a.g(), b.g()), mix(a.b(), b.b()), mix(a.a(), b.a()))
}

/// Fixed-width text, for commands the user copies.
pub fn mono() -> FontId {
    FontId::monospace(SMALL_SIZE)
}

/// A command shown in fixed-width text on the track colour, selectable.
pub fn code_block(ui: &mut egui::Ui, text: &str, p: Palette) -> egui::Response {
    egui::Frame::new()
        .fill(p.track)
        .corner_radius(CONTROL_RADIUS)
        .inner_margin(egui::Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add(egui::Label::new(egui::RichText::new(text).font(mono()).color(p.text)).wrap().selectable(true))
        })
        .inner
}

/// A soft banner frame for alerts and confirmations.
pub fn banner(fill: Color32) -> egui::Frame {
    egui::Frame::new()
        .fill(fill)
        .corner_radius(CONTROL_RADIUS + 2)
        .inner_margin(egui::Margin::symmetric(14, 10))
}

/// WCAG 2 contrast ratio between two colours (1 to 21).
#[cfg(test)]
fn contrast(a: Color32, b: Color32) -> f32 {
    fn channel(c: u8) -> f32 {
        let c = c as f32 / 255.0;
        if c <= 0.03928 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    }
    fn luminance(c: Color32) -> f32 {
        0.2126 * channel(c.r()) + 0.7152 * channel(c.g()) + 0.0722 * channel(c.b())
    }
    let (la, lb) = (luminance(a), luminance(b));
    (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contrast_of_known_pairs() {
        assert!((contrast(Color32::BLACK, Color32::WHITE) - 21.0).abs() < 0.01);
        assert!((contrast(Color32::WHITE, Color32::WHITE) - 1.0).abs() < 0.01);
    }

    /// Every text colour reaches WCAG AA (4.5:1) on what it is drawn on.
    #[test]
    fn text_is_readable_in_both_palettes() {
        for (name, p) in [("light", LIGHT), ("dark", DARK)] {
            let pairs = [
                ("text/bg", p.text, p.bg),
                ("text/surface", p.text, p.surface),
                ("text/hover", p.text, p.hover),
                ("text/track", p.text, p.track),
                ("muted/bg", p.muted, p.bg),
                ("muted/surface", p.muted, p.surface),
                ("muted/hover", p.muted, p.hover),
                ("muted/track", p.muted, p.track),
                ("on_accent/accent", p.on_accent, p.accent),
                ("accent_text/surface", p.accent_text, p.surface),
                ("accent_text/accent_soft", p.accent_text, p.accent_soft),
                ("success/surface", p.success, p.surface),
                ("warn/surface", p.warn, p.surface),
                ("error/surface", p.error, p.surface),
                ("success/success_soft", p.success, p.success_soft),
                ("warn/warn_soft", p.warn, p.warn_soft),
                ("error/error_soft", p.error, p.error_soft),
                ("text/control", p.text, p.control),
                ("fine/surface", p.fine, p.surface),
                ("fine/fine_soft", p.fine, p.fine_soft),
                ("accent_text/bg", p.accent_text, p.bg),
                ("muted/accent_soft", p.muted, p.accent_soft),
            ];
            for (pair, fg, bg) in pairs {
                let ratio = contrast(fg, bg);
                assert!(ratio >= 4.5, "{name} {pair}: {ratio:.2}");
            }
        }
    }
}
