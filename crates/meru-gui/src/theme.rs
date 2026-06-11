//! Visual theme for the desktop GUI.
//!
//! Centralises the look of the `eframe`/`egui` app: a refined dark palette,
//! rounded widgets, comfortable spacing and a single accent colour. Keeping it
//! here means [`crate::app`] stays focused on layout and behaviour while the
//! styling can be tuned in one place. Windows-only, like [`crate::app`],
//! because it depends on `egui`.

use eframe::egui;
use egui::{Color32, FontFamily, FontId, Rounding, Stroke, TextStyle};

/// Brand accent — a calm indigo used for primary actions and selection.
pub const ACCENT: Color32 = Color32::from_rgb(110, 168, 254);
/// Brighter accent for hover / emphasis.
pub const ACCENT_HOVER: Color32 = Color32::from_rgb(140, 188, 255);
/// "Live" / success green.
pub const LIVE: Color32 = Color32::from_rgb(86, 211, 146);
/// Warning amber.
pub const WARN: Color32 = Color32::from_rgb(240, 198, 116);
/// Error / danger red.
pub const DANGER: Color32 = Color32::from_rgb(240, 122, 122);
/// Muted foreground for secondary text.
pub const MUTED: Color32 = Color32::from_rgb(150, 160, 176);

// Surface palette (darkest → lightest).
const BG_WINDOW: Color32 = Color32::from_rgb(15, 17, 21);
const BG_PANEL: Color32 = Color32::from_rgb(21, 25, 31);
const BG_FAINT: Color32 = Color32::from_rgb(28, 33, 41);
const BG_INACTIVE: Color32 = Color32::from_rgb(33, 39, 48);
const BG_HOVER: Color32 = Color32::from_rgb(43, 51, 62);
const BG_ACTIVE: Color32 = Color32::from_rgb(53, 63, 77);
const BG_EXTREME: Color32 = Color32::from_rgb(12, 14, 18);
const STROKE_SUBTLE: Color32 = Color32::from_rgb(46, 54, 66);
const TEXT: Color32 = Color32::from_rgb(216, 222, 233);

/// Install the theme on an [`egui::Context`]. Call once at startup.
pub fn apply(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();

    // --- typography -------------------------------------------------------
    style.text_styles = [
        (
            TextStyle::Heading,
            FontId::new(20.0, FontFamily::Proportional),
        ),
        (TextStyle::Body, FontId::new(14.0, FontFamily::Proportional)),
        (
            TextStyle::Button,
            FontId::new(14.0, FontFamily::Proportional),
        ),
        (
            TextStyle::Monospace,
            FontId::new(13.0, FontFamily::Monospace),
        ),
        (
            TextStyle::Small,
            FontId::new(11.0, FontFamily::Proportional),
        ),
    ]
    .into();

    // --- spacing ----------------------------------------------------------
    let s = &mut style.spacing;
    s.item_spacing = egui::vec2(8.0, 6.0);
    s.button_padding = egui::vec2(10.0, 5.0);
    s.menu_margin = egui::Margin::same(6.0);
    s.indent = 18.0;
    s.interact_size.y = 26.0;
    s.scroll.bar_width = 10.0;

    // --- colours / widgets ------------------------------------------------
    let mut v = egui::Visuals::dark();
    v.dark_mode = true;
    v.override_text_color = Some(TEXT);
    v.panel_fill = BG_PANEL;
    v.window_fill = BG_WINDOW;
    v.extreme_bg_color = BG_EXTREME;
    v.faint_bg_color = BG_FAINT;
    v.code_bg_color = BG_EXTREME;
    v.warn_fg_color = WARN;
    v.error_fg_color = DANGER;
    v.hyperlink_color = ACCENT;

    let rounding = Rounding::same(6.0);
    v.window_rounding = Rounding::same(10.0);
    v.menu_rounding = Rounding::same(8.0);
    v.window_stroke = Stroke::new(1.0, STROKE_SUBTLE);
    v.window_shadow = egui::epaint::Shadow {
        offset: egui::vec2(0.0, 6.0),
        blur: 18.0,
        spread: 0.0,
        color: Color32::from_black_alpha(120),
    };
    v.popup_shadow = v.window_shadow;

    // Selection (highlighted rows, text selection).
    v.selection.bg_fill = ACCENT.linear_multiply(0.35);
    v.selection.stroke = Stroke::new(1.0, ACCENT);

    // Non-interactive surfaces (labels, frames, separators).
    v.widgets.noninteractive.bg_fill = BG_PANEL;
    v.widgets.noninteractive.weak_bg_fill = BG_PANEL;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, STROKE_SUBTLE);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);
    v.widgets.noninteractive.rounding = rounding;

    // Idle interactive widgets (buttons, text edits, checkboxes).
    v.widgets.inactive.bg_fill = BG_INACTIVE;
    v.widgets.inactive.weak_bg_fill = BG_INACTIVE;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, STROKE_SUBTLE);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT);
    v.widgets.inactive.rounding = rounding;

    // Hovered.
    v.widgets.hovered.bg_fill = BG_HOVER;
    v.widgets.hovered.weak_bg_fill = BG_HOVER;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, ACCENT);
    v.widgets.hovered.fg_stroke = Stroke::new(1.5, TEXT);
    v.widgets.hovered.rounding = rounding;

    // Pressed / active.
    v.widgets.active.bg_fill = BG_ACTIVE;
    v.widgets.active.weak_bg_fill = BG_ACTIVE;
    v.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT_HOVER);
    v.widgets.active.fg_stroke = Stroke::new(1.5, TEXT);
    v.widgets.active.rounding = rounding;

    // Open (combo boxes, menus).
    v.widgets.open.bg_fill = BG_HOVER;
    v.widgets.open.weak_bg_fill = BG_HOVER;
    v.widgets.open.bg_stroke = Stroke::new(1.0, STROKE_SUBTLE);
    v.widgets.open.fg_stroke = Stroke::new(1.0, TEXT);
    v.widgets.open.rounding = rounding;

    style.visuals = v;
    ctx.set_style(style);
}
