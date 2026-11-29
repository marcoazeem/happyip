//! HappyIP's look: the icon's yellow as the accent colour (a deeper gold in
//! light mode, so it still reads as text on white), roomier spacing and
//! rounded controls, in a light and a dark version that follow the system
//! theme. Plus the few custom widgets the window is built from.

use eframe::egui::{self, Color32, CornerRadius, FontId, Frame, Margin, RichText, Stroke, TextStyle, Theme, Ui, Visuals};

#[derive(Clone, Copy)]
pub struct Palette {
    pub accent: Color32,
    /// Text on an accent-filled button.
    pub on_accent: Color32,
    /// Header, toolbars, side panel and status bar.
    pub chrome: Color32,
    /// Behind the tables.
    pub canvas: Color32,
    /// Stat cards and the selected tab.
    pub card: Color32,
    /// Behind the tabs.
    pub well: Color32,
    pub border: Color32,
    pub good: Color32,
    pub warn: Color32,
    pub bad: Color32,
    // Widget colours.
    stripe: Color32,
    input: Color32,
    control: Color32,
    control_border: Color32,
    hover: Color32,
    pressed: Color32,
    selection: Color32,
    selection_text: Color32,
}

const fn hex(rgb: u32) -> Color32 {
    Color32::from_rgb((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8)
}

pub const DARK: Palette = Palette {
    accent: hex(0xF4D44D),
    on_accent: hex(0x1F1A05),
    chrome: hex(0x1B1E23),
    canvas: hex(0x141619),
    card: hex(0x23272E),
    well: hex(0x121417),
    border: hex(0x2B3038),
    good: hex(0x3DBE78),
    warn: hex(0xF0883E),
    bad: hex(0xE5604A),
    stripe: hex(0x191B1F),
    input: hex(0x101215),
    control: hex(0x272B33),
    control_border: hex(0x343A44),
    hover: hex(0x313741),
    pressed: hex(0x3A414D),
    selection: hex(0x4A3D10),
    selection_text: hex(0xFFF3C4),
};

pub const LIGHT: Palette = Palette {
    accent: hex(0x946A00),
    on_accent: hex(0xFFFFFF),
    chrome: hex(0xF3F5F8),
    canvas: hex(0xFFFFFF),
    card: hex(0xFFFFFF),
    well: hex(0xE6EAEF),
    border: hex(0xDDE2E8),
    good: hex(0x23964F),
    warn: hex(0xC05A12),
    bad: hex(0xCC3D2A),
    stripe: hex(0xF6F8FA),
    input: hex(0xFFFFFF),
    control: hex(0xFFFFFF),
    control_border: hex(0xD3D9E0),
    hover: hex(0xEDF1F5),
    pressed: hex(0xE1E7EE),
    selection: hex(0xFCEFB8),
    selection_text: hex(0x5C4300),
};

pub fn palette(ui: &Ui) -> Palette {
    if ui.visuals().dark_mode { DARK } else { LIGHT }
}

/// Set the light and dark styles; the system theme picks between them.
pub fn install(ctx: &egui::Context) {
    for (theme, p) in [(Theme::Dark, DARK), (Theme::Light, LIGHT)] {
        ctx.style_mut_of(theme, |style| {
            style.visuals = visuals(theme, &p);
            let s = &mut style.spacing;
            s.item_spacing = egui::vec2(8.0, 6.0);
            s.button_padding = egui::vec2(10.0, 4.0);
            s.interact_size.y = 24.0;
            s.menu_margin = Margin::same(8);
            s.combo_width = 120.0;
            // Scroll bars get their own strip instead of floating over the
            // last row or column of a table.
            // Always faintly visible, so it's clear a wide table scrolls sideways.
            s.scroll = egui::style::ScrollStyle {
                bar_width: 8.0,
                // Drawn in the text colour: the control colour barely shows on the canvas.
                foreground_color: true,
                dormant_background_opacity: 0.25,
                dormant_handle_opacity: 0.35,
                ..egui::style::ScrollStyle::solid()
            };
            use egui::FontFamily::{Monospace, Proportional};
            for (text, font) in [
                (TextStyle::Small, FontId::new(11.0, Proportional)),
                (TextStyle::Body, FontId::new(13.5, Proportional)),
                (TextStyle::Button, FontId::new(13.5, Proportional)),
                (TextStyle::Heading, FontId::new(19.0, Proportional)),
                (TextStyle::Monospace, FontId::new(12.5, Monospace)),
            ] {
                style.text_styles.insert(text, font);
            }
        });
    }
}

fn visuals(theme: Theme, p: &Palette) -> Visuals {
    let mut v = match theme {
        Theme::Dark => Visuals::dark(),
        Theme::Light => Visuals::light(),
    };
    let radius = CornerRadius::same(6);
    v.panel_fill = p.chrome;
    v.window_fill = p.card;
    v.window_stroke = Stroke::new(1.0, p.border);
    v.window_corner_radius = CornerRadius::same(10);
    v.menu_corner_radius = CornerRadius::same(8);
    v.extreme_bg_color = p.input;
    v.text_edit_bg_color = Some(p.input);
    v.faint_bg_color = p.stripe;
    v.hyperlink_color = p.accent;
    v.selection.bg_fill = p.selection;
    v.selection.stroke = Stroke::new(1.0, p.selection_text);
    v.striped = true;

    let w = &mut v.widgets;
    w.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    w.noninteractive.corner_radius = radius;
    for (state, fill, stroke) in [
        (&mut w.inactive, p.control, p.control_border),
        (&mut w.hovered, p.hover, p.accent.gamma_multiply(0.6)),
        (&mut w.active, p.pressed, p.accent),
        (&mut w.open, p.hover, p.control_border),
    ] {
        state.bg_fill = fill;
        state.weak_bg_fill = fill;
        state.bg_stroke = Stroke::new(1.0, stroke);
        state.corner_radius = radius;
        state.expansion = 0.0;
    }
    v
}

/// The main action of a toolbar, filled with the accent colour.
pub fn primary(ui: &Ui, text: &str) -> egui::Button<'static> {
    let p = palette(ui);
    egui::Button::new(RichText::new(text.to_string()).strong().color(p.on_accent)).fill(p.accent).stroke(Stroke::NONE)
}

/// A row of tabs in a rounded well; the chosen one is raised. Returns true
/// when another tab was picked.
pub fn tabs<T: Copy + PartialEq>(ui: &mut Ui, current: &mut T, items: &[(T, &str, &str)]) -> bool {
    let p = palette(ui);
    let mut changed = false;
    Frame::new().fill(p.well).corner_radius(CornerRadius::same(8)).inner_margin(Margin::same(3)).show(ui, |ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        for &(value, label, tip) in items {
            let on = *current == value;
            let text = RichText::new(label).strong();
            let button = egui::Button::new(if on { text } else { text.weak() })
                .fill(if on { p.card } else { Color32::TRANSPARENT })
                .stroke(if on { Stroke::new(1.0, p.border) } else { Stroke::NONE })
                .corner_radius(CornerRadius::same(6))
                .min_size(egui::vec2(0.0, 26.0));
            if ui.add(button).on_hover_text(tip).clicked() && !on {
                *current = value;
                changed = true;
            }
        }
    });
    changed
}

/// A small card with a caption above a value, for at-a-glance numbers.
pub fn stat(ui: &mut Ui, caption: &str, value: RichText, tip: Option<&str>) {
    let p = palette(ui);
    let resp = Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(12, 7))
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 1.0;
            ui.vertical(|ui| {
                ui.label(RichText::new(caption).small().weak());
                ui.label(value.size(15.0).strong());
            });
        })
        .response;
    if let Some(tip) = tip {
        resp.on_hover_text(tip);
    }
}

/// A frame for a panel: its background and padding.
pub fn panel_frame(fill: Color32, x: i8, y: i8) -> Frame {
    Frame::new().fill(fill).inner_margin(Margin::symmetric(x, y))
}

/// A thin signal-strength style bar: `fraction` of `width` filled.
pub fn meter(ui: &mut Ui, width: f32, fraction: f32, color: Color32) {
    let p = palette(ui);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, 6.0), egui::Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(3), p.well);
    let mut fill = rect;
    fill.set_width((rect.width() * fraction.clamp(0.0, 1.0)).max(6.0));
    painter.rect_filled(fill, CornerRadius::same(3), color);
}
