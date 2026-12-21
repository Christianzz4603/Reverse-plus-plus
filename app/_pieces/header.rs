//! Reverse++ native app. The layout follows Ghidra's tool windows (symbol tree, listing,
//! decompiler, function graph) but rearranged for touch: on a narrow screen (phones) the windows
//! become pages behind a bottom navigation bar, on a wide screen they sit side by side.
//! All engine work runs on a dedicated thread; the UI talks to it over channels.
//!
//! The look is a dark "neon glass" theme: rounded cards, coloured outlines and soft glows, with one
//! accent colour per page. Nothing here is cached across frames except what is noted, because
//! egui redraws every visible widget on every repaint and phones have little spare CPU.

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};

use eframe::egui::{self, Align2, Color32, CornerRadius, FontId, Margin, RichText, Stroke, Vec2};
use ghidra_decompiler::Program;
use ghidra_decompiler::intelligence::{BinaryIntelligence, FlowKind};
use ghidra_decompiler::patch::PatchableImage;

/// The decompiler recurses deeply on large functions, so the engine thread gets a large stack.
const ENGINE_STACK_BYTES: usize = 256 * 1024 * 1024;
/// Below this width the layout switches to the phone layout.
const PHONE_WIDTH: f32 = 760.0;
/// Android has no clipboard backend in this build, so the copy buttons are desktop-only.
const HAS_CLIPBOARD: bool = !cfg!(target_os = "android");

// ---------------------------------------------------------------- theme

const BG: Color32 = Color32::from_rgb(0x07, 0x09, 0x0F);
const SURFACE: Color32 = Color32::from_rgb(0x0E, 0x12, 0x1C);
const CARD: Color32 = Color32::from_rgb(0x13, 0x18, 0x24);
const CARD_HOT: Color32 = Color32::from_rgb(0x1C, 0x23, 0x35);
const BORDER: Color32 = Color32::from_rgb(0x28, 0x31, 0x48);
const CODE_BG: Color32 = Color32::from_rgb(0x05, 0x07, 0x0B);
const ACCENT: Color32 = Color32::from_rgb(0x9D, 0x7C, 0xFF);
const ACCENT_2: Color32 = Color32::from_rgb(0x22, 0xE5, 0xC9);
const PINK: Color32 = Color32::from_rgb(0xFF, 0x5C, 0xAA);
const TEXT: Color32 = Color32::from_rgb(0xE8, 0xEB, 0xF4);
const DIM: Color32 = Color32::from_rgb(0x8A, 0x93, 0xA8);
const GOOD: Color32 = Color32::from_rgb(0x4A, 0xDE, 0x80);
const BAD: Color32 = Color32::from_rgb(0xFF, 0x6B, 0x6B);
const WARN: Color32 = Color32::from_rgb(0xFF, 0xB8, 0x3D);
const BLUE: Color32 = Color32::from_rgb(0x5C, 0xA8, 0xFF);
const MNEMONIC: Color32 = Color32::from_rgb(0xC4, 0xB5, 0xFD);

/// Applied once per layout change (phone or wide), not every frame.
fn apply_theme(ctx: &egui::Context, phone: bool) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG;
    visuals.window_fill = SURFACE;
    visuals.extreme_bg_color = CODE_BG;
    visuals.faint_bg_color = CARD;
    visuals.selection.bg_fill = ACCENT.gamma_multiply(0.35);
    visuals.selection.stroke = Stroke::new(1.5, ACCENT);
    visuals.hyperlink_color = ACCENT_2;
    visuals.window_corner_radius = CornerRadius::same(20);
    visuals.menu_corner_radius = CornerRadius::same(14);
    visuals.window_stroke = Stroke::new(1.0, BORDER);
    let radius = CornerRadius::same(14);
    for widget in [
        &mut visuals.widgets.noninteractive,
        &mut visuals.widgets.inactive,
        &mut visuals.widgets.hovered,
        &mut visuals.widgets.active,
        &mut visuals.widgets.open,
    ] {
        widget.corner_radius = radius;
        widget.fg_stroke.color = TEXT;
    }
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
    visuals.widgets.inactive.bg_fill = CARD;
    visuals.widgets.inactive.weak_bg_fill = CARD;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER);
    visuals.widgets.hovered.bg_fill = CARD_HOT;
    visuals.widgets.hovered.weak_bg_fill = CARD_HOT;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.5, ACCENT.gamma_multiply(0.8));
    visuals.widgets.active.bg_fill = ACCENT.gamma_multiply(0.45);
    visuals.widgets.active.weak_bg_fill = ACCENT.gamma_multiply(0.45);
    visuals.widgets.active.bg_stroke = Stroke::new(1.5, ACCENT_2);
    visuals.widgets.open.bg_fill = CARD_HOT;
    visuals.widgets.open.weak_bg_fill = CARD_HOT;
    ctx.set_visuals(visuals);
    ctx.style_mut(|style| {
        // Bigger touch targets on phones.
        style.spacing.interact_size.y = if phone { 42.0 } else { 30.0 };
        style.spacing.item_spacing = Vec2::new(10.0, if phone { 10.0 } else { 6.0 });
        style.spacing.button_padding = Vec2::new(14.0, 8.0);
        // Floating scroll bars do not take layout space and suit touch screens.
        style.spacing.scroll = egui::style::ScrollStyle::floating();
        style.text_styles.insert(
            egui::TextStyle::Monospace,
            FontId::monospace(if phone { 14.0 } else { 13.0 }),
        );
        style.text_styles.insert(
            egui::TextStyle::Body,
            FontId::proportional(if phone { 16.0 } else { 14.0 }),
        );
        style.text_styles.insert(
            egui::TextStyle::Button,
            FontId::proportional(if phone { 16.0 } else { 14.0 }),
        );
    });
}

/// A rounded card with a coloured outline and a soft glow in the same colour.
fn glow_card<R>(ui: &mut egui::Ui, accent: Color32, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::new()
        .fill(CARD)
        .corner_radius(CornerRadius::same(18))
        .stroke(Stroke::new(1.5, accent.gamma_multiply(0.9)))
        .shadow(egui::Shadow {
            offset: [0, 0],
            blur: 20,
            spread: 0,
            color: accent.gamma_multiply(0.2),
        })
        .inner_margin(Margin::same(16))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

/// A small pill label that takes its own space in the layout.
fn chip(ui: &mut egui::Ui, text: &str, color: Color32) {
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_owned(), FontId::proportional(12.0), color);
    let size = galley.size() + Vec2::new(16.0, 8.0);
    let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
    ui.painter().rect(
        rect,
        CornerRadius::same(255),
        color.gamma_multiply(0.14),
        Stroke::new(1.0, color.gamma_multiply(0.85)),
        egui::StrokeKind::Inside,
    );
    ui.painter().galley(rect.center() - galley.size() / 2.0, galley, color);
}

/// A pill painted at a fixed spot, right edge at `right_center` (used inside list rows).
fn paint_chip(painter: &egui::Painter, right_center: egui::Pos2, text: &str, color: Color32) {
    let galley = painter.layout_no_wrap(text.to_owned(), FontId::proportional(11.5), color);
    let size = galley.size() + Vec2::new(14.0, 6.0);
    let rect = egui::Rect::from_min_size(
        egui::pos2(right_center.x - size.x, right_center.y - size.y / 2.0),
        size,
    );
    painter.rect(
        rect,
        CornerRadius::same(255),
        color.gamma_multiply(0.14),
        Stroke::new(1.0, color.gamma_multiply(0.85)),
        egui::StrokeKind::Inside,
    );
    painter.galley(rect.center() - galley.size() / 2.0, galley, color);
}

/// A clickable pill that can be switched on (filters).
fn toggle_chip(ui: &mut egui::Ui, text: &str, selected: bool, color: Color32) -> bool {
    let text_color = if selected { color } else { DIM };
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_owned(), FontId::proportional(13.0), text_color);
    let size = galley.size() + Vec2::new(22.0, 12.0);
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::click());
    let (fill, stroke) = if selected {
        (color.gamma_multiply(0.2), Stroke::new(1.5, color))
    } else if response.hovered() {
        (CARD_HOT, Stroke::new(1.0, color.gamma_multiply(0.6)))
    } else {
        (CARD, Stroke::new(1.0, BORDER))
    };
    ui.painter()
        .rect(rect, CornerRadius::same(255), fill, stroke, egui::StrokeKind::Inside);
    ui.painter()
        .galley(rect.center() - galley.size() / 2.0, galley, text_color);
    response.clicked()
}

/// A full-width outlined action button.
fn big_button(ui: &mut egui::Ui, text: &str, color: Color32) -> bool {
    let height = if ui.spacing().interact_size.y > 36.0 { 50.0 } else { 38.0 };
    let size = Vec2::new(ui.available_width(), height);
    ui.add_sized(
        size,
        egui::Button::new(RichText::new(text).strong().size(15.0).color(color))
            .fill(color.gamma_multiply(0.12))
            .stroke(Stroke::new(1.5, color))
            .corner_radius(CornerRadius::same(14)),
    )
    .clicked()
}

fn primary_button(text: &str, color: Color32) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.to_string()).strong().color(BG))
        .fill(color)
        .corner_radius(CornerRadius::same(14))
}

/// One entry of the navigation bar (bottom bar on phones, tab strip on wide screens).
fn nav_item(ui: &mut egui::Ui, tab: Tab, current: Tab, label: &str, height: f32) -> bool {
    let size = Vec2::new(ui.available_width(), height);
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::click());
    let selected = tab == current;
    let color = tab.color();
    let painter = ui.painter();
    if selected {
        painter.rect(
            rect.shrink2(Vec2::new(2.0, 0.0)),
            CornerRadius::same(14),
            color.gamma_multiply(0.16),
            Stroke::new(1.5, color),
            egui::StrokeKind::Inside,
        );
    } else if response.hovered() {
        painter.rect_filled(rect.shrink2(Vec2::new(2.0, 0.0)), CornerRadius::same(14), CARD_HOT);
    }
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        FontId::proportional(13.0),
        if selected { color } else { DIM },
    );
    response.clicked()
}

fn logo(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(32.0), egui::Sense::hover());
    let painter = ui.painter();
    painter.rect(
        rect,
        CornerRadius::same(10),
        ACCENT.gamma_multiply(0.25),
        Stroke::new(1.5, ACCENT),
        egui::StrokeKind::Inside,
    );
    painter.rect(
        rect.shrink(6.0),
        CornerRadius::same(6),
        ACCENT_2.gamma_multiply(0.2),
        Stroke::new(1.0, ACCENT_2),
        egui::StrokeKind::Inside,
    );
    painter.text(rect.center(), Align2::CENTER_CENTER, "R", FontId::monospace(13.0), TEXT);
}

fn status_dot(ui: &mut egui::Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(12.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.0, color);
    ui.painter()
        .circle_stroke(rect.center(), 6.0, Stroke::new(1.0, color.gamma_multiply(0.4)));
}

fn empty_state(ui: &mut egui::Ui, text: &str) {
    ui.add_space(28.0);
    ui.vertical_centered(|ui| {
        ui.label(RichText::new(text).color(DIM));
    });
}

fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// ASCII case-insensitive substring test without allocating. `needle` must already be lowercase.
fn contains_ci(haystack: &str, needle: &str) -> bool {
    let (h, n) = (haystack.as_bytes(), needle.as_bytes());
    n.is_empty() || (h.len() >= n.len() && h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n)))
}

fn clip_text(value: String, max_chars: usize) -> String {
    match value.char_indices().nth(max_chars) {
        Some((end, _)) => {
            let mut cut = value[..end].to_string();
            cut.push('…');
            cut
        }
        None => value,
    }
}

fn file_name_of(path: &Path) -> String {
    path.file_name()
        .map_or_else(|| path.display().to_string(), |name| name.to_string_lossy().into_owned())
}

