//! HappyIP's look: a few themes (like Fellowty's), each a palette with an
//! accent colour, clear text and secondary text, set in Inter. "System"
//! follows the computer's light or dark mode. Plus the few custom widgets
//! the window is built from.

use std::sync::atomic::{AtomicU8, Ordering};

use eframe::egui::{self, Color32, CornerRadius, FontId, Frame, Margin, RichText, Stroke, TextStyle, Theme, Ui, Visuals};

#[derive(Clone, Copy)]
pub struct Palette {
    pub dark: bool,
    pub accent: Color32,
    /// Text on an accent-filled button.
    pub on_accent: Color32,
    /// Main text.
    pub text: Color32,
    /// Secondary text: captions, hints, notes. Still easy to read.
    pub weak: Color32,
    /// Sidebar, toolbars and status bar.
    pub chrome: Color32,
    /// Behind the tables.
    pub canvas: Color32,
    /// Cards, popovers and the selected sidebar row.
    pub card: Color32,
    /// Tracks and wells.
    pub well: Color32,
    pub border: Color32,
    pub good: Color32,
    pub warn: Color32,
    pub bad: Color32,
    pub stripe: Color32,
    pub input: Color32,
    pub control: Color32,
    pub control_border: Color32,
    pub hover: Color32,
    pub pressed: Color32,
    pub selection: Color32,
    pub selection_text: Color32,
}

const fn hex(rgb: u32) -> Color32 {
    Color32::from_rgb((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8)
}

/// HappyIP's dark theme, on Fellowty's graphite surfaces, with the icon's yellow.
pub const GRAPHITE: Palette = Palette {
    dark: true,
    accent: hex(0xF4D44D),
    on_accent: hex(0x1F1A05),
    text: hex(0xE7E7EA),
    weak: hex(0x9A9CA5),
    chrome: hex(0x1C1D21),
    canvas: hex(0x141518),
    card: hex(0x18191C),
    well: hex(0x2A2B31),
    border: hex(0x2C2D33),
    good: hex(0x4CC38A),
    warn: hex(0xF39A55),
    bad: hex(0xF07360),
    stripe: hex(0x17181B),
    input: hex(0x202126),
    control: hex(0x2A2B31),
    control_border: hex(0x3A3B42),
    hover: hex(0x2F3037),
    pressed: hex(0x36373F),
    selection: hex(0x47401C),
    selection_text: hex(0xFFF3C4),
};

/// HappyIP's light theme, on Fellowty's light surfaces, with a deeper gold.
pub const PAPER: Palette = Palette {
    dark: false,
    accent: hex(0x8A6200),
    on_accent: hex(0xFFFFFF),
    text: hex(0x1D1D1F),
    weak: hex(0x6E6E76),
    chrome: hex(0xF0F0F3),
    canvas: hex(0xF8F8FA),
    card: hex(0xFFFFFF),
    well: hex(0xE9E9EE),
    border: hex(0xE2E2E7),
    good: hex(0x1E8A47),
    warn: hex(0xB4530F),
    bad: hex(0xC23726),
    stripe: hex(0xFCFCFD),
    input: hex(0xF1F1F4),
    control: hex(0xE9E9EE),
    control_border: hex(0xD6D6DC),
    hover: hex(0xEDEDF1),
    pressed: hex(0xDFDFE5),
    selection: hex(0xFCEFB8),
    selection_text: hex(0x4A3600),
};

/// Deep navy with a sky-blue accent.
pub const MIDNIGHT: Palette = Palette {
    dark: true,
    accent: hex(0x6CB6FF),
    on_accent: hex(0x06182B),
    text: hex(0xE8EEF7),
    weak: hex(0x9FAECA),
    chrome: hex(0x121A2B),
    canvas: hex(0x0D1422),
    card: hex(0x1B2539),
    well: hex(0x223048),
    border: hex(0x28354D),
    good: hex(0x56D08F),
    warn: hex(0xF5A55B),
    bad: hex(0xF4766A),
    stripe: hex(0x111A2A),
    input: hex(0x0A101C),
    control: hex(0x1D283D),
    control_border: hex(0x34445F),
    hover: hex(0x26344D),
    pressed: hex(0x2E3E5B),
    selection: hex(0x183C63),
    selection_text: hex(0xDDEEFF),
};

/// Dark green with a mint accent.
pub const FOREST: Palette = Palette {
    dark: true,
    accent: hex(0x7AD9A0),
    on_accent: hex(0x082014),
    text: hex(0xE7F0EA),
    weak: hex(0x9DB3A6),
    chrome: hex(0x15201B),
    canvas: hex(0x0F1814),
    card: hex(0x1D2B24),
    well: hex(0x23342B),
    border: hex(0x2A3D33),
    good: hex(0x7AD9A0),
    warn: hex(0xF0B060),
    bad: hex(0xF08070),
    stripe: hex(0x131D18),
    input: hex(0x0B130F),
    control: hex(0x1F2E27),
    control_border: hex(0x37503F),
    hover: hex(0x283B31),
    pressed: hex(0x30473B),
    selection: hex(0x1F4A33),
    selection_text: hex(0xDDF7E7),
};

/// Warm paper with a terracotta accent.
pub const SAND: Palette = Palette {
    dark: false,
    accent: hex(0xB4541F),
    on_accent: hex(0xFFFFFF),
    text: hex(0x2A231C),
    weak: hex(0x6A5E51),
    chrome: hex(0xF4EEE3),
    canvas: hex(0xFCF9F3),
    card: hex(0xFFFDF9),
    well: hex(0xE9E0D1),
    border: hex(0xE0D6C5),
    good: hex(0x2F8A4C),
    warn: hex(0xB4541F),
    bad: hex(0xB8352A),
    stripe: hex(0xF7F2E9),
    input: hex(0xFFFDF9),
    control: hex(0xFFFDF9),
    control_border: hex(0xD5C9B5),
    hover: hex(0xF0E8DA),
    pressed: hex(0xE8DDCB),
    selection: hex(0xF6DCC8),
    selection_text: hex(0x5A2A0E),
};

/// The themes to choose from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ThemeChoice {
    System,
    Graphite,
    Paper,
    Midnight,
    Forest,
    Sand,
}

impl ThemeChoice {
    pub const ALL: [ThemeChoice; 6] = [Self::System, Self::Graphite, Self::Paper, Self::Midnight, Self::Forest, Self::Sand];

    pub fn name(self) -> &'static str {
        match self {
            Self::System => "System",
            Self::Graphite => "Graphite",
            Self::Paper => "Paper",
            Self::Midnight => "Midnight",
            Self::Forest => "Forest",
            Self::Sand => "Sand",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.name().eq_ignore_ascii_case(name.trim()))
    }

    /// Its palette; System's depends on whether the computer is in dark mode.
    pub fn palette(self, system_dark: bool) -> Palette {
        match self {
            Self::System if system_dark => GRAPHITE,
            Self::System => PAPER,
            Self::Graphite => GRAPHITE,
            Self::Paper => PAPER,
            Self::Midnight => MIDNIGHT,
            Self::Forest => FOREST,
            Self::Sand => SAND,
        }
    }
}

static CHOICE: AtomicU8 = AtomicU8::new(0);

pub fn current() -> ThemeChoice {
    ThemeChoice::ALL[CHOICE.load(Ordering::Relaxed) as usize % ThemeChoice::ALL.len()]
}

pub fn palette(ui: &Ui) -> Palette {
    current().palette(ui.visuals().dark_mode)
}

/// The SemiBold weight of Inter, for headings and numbers.
pub fn bold() -> egui::FontFamily {
    egui::FontFamily::Name("semibold".into())
}

/// A heading in Inter SemiBold.
pub fn heading(text: &str, size: f32) -> RichText {
    RichText::new(text).size(size).family(bold())
}

/// Phosphor icons (the same font as Fellowty's), by codepoint.
pub mod icon {
    pub const DEVICES: &str = "\u{eba4}";
    pub const WIFI: &str = "\u{e4ea}";
    pub const GEAR: &str = "\u{e270}";
    pub const PALETTE: &str = "\u{e6c8}";
    pub const CHECK: &str = "\u{e182}";
    pub const GLOBE: &str = "\u{e28e}";
    pub const STAR: &str = "\u{e46a}";
    pub const EXPORT: &str = "\u{eaf0}";
    pub const SLIDERS: &str = "\u{e434}";
    pub const REFRESH: &str = "\u{e036}";
    pub const COPY: &str = "\u{e1ca}";
    pub const WARNING: &str = "\u{e4e0}";
    pub const SEARCH: &str = "\u{e30c}";
    pub const COLUMNS: &str = "\u{e546}";
    pub const PANEL: &str = "\u{ec24}";
    pub const CLOSE: &str = "\u{e4f6}";
    pub const EYE: &str = "\u{e220}";
    pub const INFO: &str = "\u{e2ce}";
    pub const CLOCK: &str = "\u{e19a}";
    pub const JOINED: &str = "\u{e3d6}";
    pub const LEFT: &str = "\u{e32c}";
    pub const BACK: &str = "\u{e428}";
    pub const SWAP: &str = "\u{e0a0}";
    pub const NETWORK: &str = "\u{edde}";
    pub const DESKTOP: &str = "\u{e560}";
    pub const HISTORY: &str = "\u{e1a0}";
    pub const OPEN: &str = "\u{e5de}";
}

/// The Phosphor icon font.
pub fn icons() -> egui::FontFamily {
    egui::FontFamily::Name("icons".into())
}

/// An icon as text, `size` points.
pub fn icon(glyph: &str, size: f32) -> RichText {
    RichText::new(glyph).family(icons()).size(size)
}

/// Inter for all text, with egui's own fonts behind it for symbols and emoji.
fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert("phosphor".into(), std::sync::Arc::new(egui::FontData::from_static(include_bytes!("../assets/fonts/Phosphor.ttf"))));
    fonts.families.insert(icons(), vec!["phosphor".into()]);
    for (name, bytes) in [
        ("inter", &include_bytes!("../assets/fonts/Inter-Regular.ttf")[..]),
        ("inter-semibold", &include_bytes!("../assets/fonts/Inter-SemiBold.ttf")[..]),
    ] {
        fonts.font_data.insert(name.into(), std::sync::Arc::new(egui::FontData::from_static(bytes)));
    }
    let fallback = fonts.families.get(&egui::FontFamily::Proportional).cloned().unwrap_or_default();
    fonts.families.entry(egui::FontFamily::Proportional).or_default().insert(0, "inter".into());
    let mut bold = vec!["inter-semibold".to_string()];
    bold.extend(fallback);
    fonts.families.insert(bold_family(), bold);
    ctx.set_fonts(fonts);
}

fn bold_family() -> egui::FontFamily {
    bold()
}

/// Set the chosen theme. System installs both of HappyIP's own palettes and
/// lets the computer's light or dark mode pick; any other theme is fixed.
pub fn install(ctx: &egui::Context, choice: ThemeChoice) {
    static FONTS: std::sync::Once = std::sync::Once::new();
    FONTS.call_once(|| install_fonts(ctx));
    let index = ThemeChoice::ALL.iter().position(|t| *t == choice).unwrap_or(0);
    CHOICE.store(index as u8, Ordering::Relaxed);
    let styles: Vec<(Theme, Palette)> = match choice {
        ThemeChoice::System => vec![(Theme::Dark, GRAPHITE), (Theme::Light, PAPER)],
        other => {
            let p = other.palette(true);
            let t = if p.dark { Theme::Dark } else { Theme::Light };
            vec![(t, p)]
        }
    };
    for (theme, p) in &styles {
        ctx.style_mut_of(*theme, |style| {
            style.visuals = visuals(*theme, p);
            let s = &mut style.spacing;
            s.item_spacing = egui::vec2(8.0, 6.0);
            s.button_padding = egui::vec2(12.0, 5.0);
            s.interact_size.y = 26.0;
            s.menu_margin = Margin::same(8);
            s.combo_width = 120.0;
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
                (TextStyle::Small, FontId::new(12.0, Proportional)),
                (TextStyle::Body, FontId::new(14.0, Proportional)),
                (TextStyle::Button, FontId::new(14.0, Proportional)),
                (TextStyle::Heading, FontId::new(20.0, bold_family())),
                (TextStyle::Monospace, FontId::new(13.0, Monospace)),
            ] {
                style.text_styles.insert(text, font);
            }
        });
    }
    ctx.set_theme(match choice {
        ThemeChoice::System => egui::ThemePreference::System,
        other if other.palette(true).dark => egui::ThemePreference::Dark,
        _ => egui::ThemePreference::Light,
    });
}

fn visuals(theme: Theme, p: &Palette) -> Visuals {
    let mut v = match theme {
        Theme::Dark => Visuals::dark(),
        Theme::Light => Visuals::light(),
    };
    let radius = CornerRadius::same(6);
    v.panel_fill = p.chrome;
    v.window_fill = p.card;
    v.window_stroke = Stroke::new(1.0, if p.dark { Color32::from_white_alpha(26) } else { Color32::from_black_alpha(18) });
    v.window_corner_radius = CornerRadius::same(14);
    v.menu_corner_radius = CornerRadius::same(12);
    let lift = egui::Shadow { offset: [0, 10], blur: 28, spread: 0, color: Color32::from_black_alpha(if p.dark { 120 } else { 40 }) };
    v.popup_shadow = lift;
    v.window_shadow = lift;
    v.extreme_bg_color = p.input;
    v.text_edit_bg_color = Some(p.input);
    v.faint_bg_color = p.stripe;
    v.hyperlink_color = p.accent;
    v.selection.bg_fill = p.selection;
    v.selection.stroke = Stroke::new(1.0, p.selection_text);
    v.striped = true;

    // Clear text: egui's defaults are a dim grey, and its weak text dimmer still.
    v.weak_text_color = Some(p.weak);
    v.override_text_color = None;
    let w = &mut v.widgets;
    w.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    w.inactive.fg_stroke = Stroke::new(1.0, p.text);
    w.hovered.fg_stroke = Stroke::new(1.5, p.text);
    w.active.fg_stroke = Stroke::new(2.0, p.text);
    w.open.fg_stroke = Stroke::new(1.0, p.text);
    w.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    w.noninteractive.corner_radius = radius;
    // Buttons sit on the raised widget colour without an outline, as in Fellowty.
    for (state, fill, stroke) in [
        (&mut w.inactive, p.control, Color32::TRANSPARENT),
        (&mut w.hovered, p.hover, p.control_border),
        (&mut w.active, p.pressed, p.accent),
        (&mut w.open, p.hover, Color32::TRANSPARENT),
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

/// A row in the sidebar: the chosen one sits on a card with an accent mark
/// at its left edge. `detail` is a quieter note on the right.
/// A selected item that slides between rows: draws the card and the accent
/// mark at `rect` (animated by the caller) into the reserved `slot`, below
/// the rows painted after it.
pub fn nav_highlight(ui: &Ui, slot: egui::layers::ShapeIdx, rect: egui::Rect) {
    let p = palette(ui);
    let card = egui::Shape::rect_filled(rect, CornerRadius::same(10), if p.dark { Color32::from_white_alpha(14) } else { Color32::from_rgba_unmultiplied(255, 255, 255, 230) });
    let mark = egui::Rect::from_min_size(egui::pos2(rect.left(), rect.top() + rect.height() * 0.28), egui::vec2(3.0, rect.height() * 0.44));
    let edge = egui::Shape::rect_stroke(rect, CornerRadius::same(10), Stroke::new(1.0, if p.dark { Color32::from_white_alpha(18) } else { Color32::from_black_alpha(10) }), egui::StrokeKind::Inside);
    ui.painter().set(slot, egui::Shape::Vec(vec![card, edge, egui::Shape::rect_filled(mark, CornerRadius::same(2), p.accent)]));
}

/// `nav_item`, optionally without its own selected background (when a
/// `nav_highlight` slides underneath instead).
#[allow(clippy::too_many_arguments)]
pub fn nav_item_styled(ui: &mut Ui, on: bool, background: bool, glyph: &str, label: &str, detail: &str, height: f32, size: f32) -> egui::Response {
    let p = palette(ui);
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), height), egui::Sense::click());
    let fill = if on && background {
        p.card
    } else if resp.hovered() && !on {
        p.hover.gamma_multiply(0.6)
    } else {
        Color32::TRANSPARENT
    };
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(8), fill);
    if on && background {
        let mark = egui::Rect::from_min_size(egui::pos2(rect.left(), rect.top() + height * 0.28), egui::vec2(3.0, height * 0.44));
        painter.rect_filled(mark, CornerRadius::same(2), p.accent);
    }
    let text = ui.visuals().text_color();
    let weak = ui.visuals().weak_text_color();
    let right = if detail.is_empty() {
        rect.right()
    } else {
        let g = painter.text(egui::pos2(rect.right() - 10.0, rect.center().y), egui::Align2::RIGHT_CENTER, detail, FontId::proportional(size - 2.0), weak);
        g.left() - 6.0
    };
    let mut x = rect.left() + 14.0;
    if !glyph.is_empty() {
        ui.painter().text(egui::pos2(x, rect.center().y), egui::Align2::LEFT_CENTER, glyph, FontId::new(size + 2.0, icons()), if on { p.accent } else { weak });
        x += size + 12.0;
    }
    let font = FontId::new(size, if on { bold() } else { egui::FontFamily::Proportional });
    let galley = ui.fonts_mut(|f| f.layout_no_wrap(label.to_string(), font, if on { text } else { text.gamma_multiply(0.85) }));
    let clip = egui::Rect::from_min_max(rect.min, egui::pos2(right, rect.max.y));
    ui.painter().with_clip_rect(clip).galley(egui::pos2(x, rect.center().y - galley.size().y / 2.0), galley, text);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// A two-line sidebar row: `title` (an address) over a quieter `subtitle`,
/// with an optional `badge` (a star, a count) on the right.
pub fn list_item(ui: &mut Ui, on: bool, glyph: &str, title: &str, subtitle: &str, badge: &str) -> egui::Response {
    list_item_colored(ui, on, glyph, None, title, subtitle, badge)
}

/// A `list_item` whose icon has its own colour.
pub fn list_item_colored(ui: &mut Ui, on: bool, glyph: &str, glyph_color: Option<Color32>, title: &str, subtitle: &str, badge: &str) -> egui::Response {
    let p = palette(ui);
    let height = if subtitle.is_empty() { 30.0 } else { 42.0 };
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), height), egui::Sense::click());
    let fill = if on {
        p.card
    } else if resp.hovered() {
        p.hover.gamma_multiply(0.6)
    } else {
        Color32::TRANSPARENT
    };
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(8), fill);
    if on {
        let mark = egui::Rect::from_min_size(egui::pos2(rect.left(), rect.top() + height * 0.25), egui::vec2(3.0, height * 0.5));
        painter.rect_filled(mark, CornerRadius::same(2), p.accent);
    }
    let text = ui.visuals().text_color();
    let weak = ui.visuals().weak_text_color();
    let mut right = rect.right() - 10.0;
    if !badge.is_empty() {
        let g = painter.text(egui::pos2(right, rect.center().y), egui::Align2::RIGHT_CENTER, badge, FontId::proportional(11.5), if on { p.accent } else { weak });
        right = g.left() - 6.0;
    }
    let clip = painter.with_clip_rect(egui::Rect::from_min_max(rect.min, egui::pos2(right, rect.max.y)));
    let mut x = rect.left() + 14.0;
    if !glyph.is_empty() {
        let y = if subtitle.is_empty() { rect.center().y } else { rect.top() + 15.0 };
        let color = glyph_color.unwrap_or(if on { p.accent } else { weak });
        clip.text(egui::pos2(x, y), egui::Align2::LEFT_CENTER, glyph, FontId::new(15.0, icons()), color);
        x += 24.0;
    }
    if subtitle.is_empty() {
        clip.text(egui::pos2(x, rect.center().y), egui::Align2::LEFT_CENTER, title, FontId::proportional(13.0), text);
    } else {
        clip.text(egui::pos2(x, rect.top() + 7.0), egui::Align2::LEFT_TOP, title, FontId::proportional(13.0), text);
        clip.text(egui::pos2(x, rect.bottom() - 7.0), egui::Align2::LEFT_BOTTOM, subtitle, FontId::proportional(11.0), weak);
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// A settings row: a title with a quieter line under it on the left, and
/// the control (`add`) on the right.
pub fn setting<R>(ui: &mut Ui, title: &str, desc: &str, add: impl FnOnce(&mut Ui) -> R) -> R {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 1.0;
            ui.label(RichText::new(title).size(13.5));
            if !desc.is_empty() {
                ui.label(RichText::new(desc).size(11.5).weak());
            }
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), add).inner
    })
    .inner
}

/// An on/off switch in the style of Apple's Liquid Glass toggles: a capsule
/// track (the accent colour when on) and a glass knob, a little wider than
/// tall, with a lit rim and a soft shadow. The knob slides on a spring and
/// stretches while it moves; pressed, it swells and turns more see-through,
/// like a lens.
pub fn switch(ui: &mut Ui, on: &mut bool) -> egui::Response {
    let p = palette(ui);
    let (rect, mut resp) = ui.allocate_exact_size(egui::vec2(44.0, 26.0), egui::Sense::click());
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    let enabled = ui.is_enabled();
    let pressed = enabled && resp.is_pointer_button_down_on();
    let dim = |c: Color32| if enabled { c } else { c.gamma_multiply(0.45) };

    // The knob's travel, on a spring; its speed stretches it.
    let (base_w, base_h, inset) = (28.0, 22.0, 2.0);
    let (x_off, x_on) = (rect.left() + inset + base_w / 2.0, rect.right() - inset - base_w / 2.0);
    let id = resp.id.with("knob");
    let x = spring(ui, id, if *on { x_on } else { x_off });
    let speed = ui.data(|d| d.get_temp::<(f32, f32)>(id)).map_or(0.0, |(_, v)| v.abs());
    let t = ((x - x_off) / (x_on - x_off)).clamp(0.0, 1.0);
    let grow = ui.ctx().animate_bool_with_time(id.with("press"), pressed, 0.12);

    // Track: blends from the quiet well to the accent as the knob crosses.
    let off_track = if p.dark { Color32::from_white_alpha(30) } else { Color32::from_black_alpha(26) };
    let track = lerp_color(off_track, p.accent, t);
    let hovered = resp.hovered() && enabled;
    let track = if hovered { lerp_color(track, if p.dark { Color32::WHITE } else { Color32::BLACK }, 0.06) } else { track };
    let painter = ui.painter();
    let radius = CornerRadius::same((rect.height() / 2.0) as u8);
    painter.rect_filled(rect, radius, dim(track));
    // A faint lit edge on the track, like glass set into the surface.
    let edge = if p.dark { Color32::from_white_alpha(22) } else { Color32::from_black_alpha(14) };
    painter.rect_stroke(rect, radius, Stroke::new(1.0, dim(edge)), egui::StrokeKind::Inside);

    // Knob: wider while moving and when pressed (it can spill over the track a little).
    let w = base_w + (speed * 0.025).min(8.0) + grow * 8.0;
    let h = base_h + grow * 4.0;
    let knob = egui::Rect::from_center_size(egui::pos2(x, rect.center().y), egui::vec2(w, h));
    let kr = CornerRadius::same((h / 2.0) as u8);
    let shadow = egui::Shadow { offset: [0, 2], blur: 7, spread: 0, color: Color32::from_black_alpha(if p.dark { 110 } else { 55 }) };
    painter.add(shadow.as_shape(knob, kr));
    // Glass face: near-white at rest, clearer when pressed so the track shows through.
    let face = Color32::from_white_alpha((250.0 - grow * 120.0) as u8);
    painter.rect_filled(knob, kr, dim(face));
    let rim = if p.dark { Color32::from_white_alpha(140) } else { Color32::from_black_alpha(20) };
    painter.rect_stroke(knob, kr, Stroke::new(1.0, dim(lerp_color(rim, Color32::from_white_alpha(230), grow))), egui::StrokeKind::Inside);
    // The bright rim along the top of the knob.
    sheen(ui, knob.shrink2(egui::vec2(0.0, 1.0)), h / 2.0);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// A colour `t` of the way from `a` to `b` (premultiplied, so alpha blends too).
fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgba_premultiplied(mix(a.r(), b.r()), mix(a.g(), b.g()), mix(a.b(), b.b()), mix(a.a(), b.a()))
}

/// A settings row with a switch on the right. Returns the switch's response.
pub fn switch_row(ui: &mut Ui, on: &mut bool, title: &str, desc: &str) -> egui::Response {
    setting(ui, title, desc, |ui| switch(ui, on))
}

/// A theme to pick: a small picture of the window in its colours, and its
/// name. The chosen one has an accent border.
pub fn theme_card(ui: &mut Ui, choice: ThemeChoice, on: bool) -> egui::Response {
    let p = palette(ui);
    let size = egui::vec2(168.0, 132.0);
    let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::click());
    let painter = ui.painter();
    let shot = egui::Rect::from_min_size(rect.min, egui::vec2(size.x, 100.0));
    // The picture: System shows its dark and light halves.
    let halves: Vec<(Palette, egui::Rect)> = if choice == ThemeChoice::System {
        vec![
            (GRAPHITE, egui::Rect::from_min_max(shot.min, egui::pos2(shot.center().x, shot.max.y))),
            (PAPER, egui::Rect::from_min_max(egui::pos2(shot.center().x, shot.min.y), shot.max)),
        ]
    } else {
        vec![(choice.palette(true), shot)]
    };
    for (t, clip) in halves {
        let pt = painter.with_clip_rect(clip);
        pt.rect_filled(shot, CornerRadius::same(10), t.canvas);
        let side = egui::Rect::from_min_size(shot.min, egui::vec2(44.0, shot.height()));
        pt.rect_filled(side, CornerRadius { nw: 10, sw: 10, ne: 0, se: 0 }, t.chrome);
        let bar = |x: f32, y: f32, w: f32, h: f32, c: Color32| {
            pt.rect_filled(egui::Rect::from_min_size(shot.min + egui::vec2(x, y), egui::vec2(w, h)), CornerRadius::same(3), c);
        };
        bar(8.0, 12.0, 28.0, 6.0, t.text);
        bar(8.0, 26.0, 22.0, 5.0, t.weak);
        bar(8.0, 36.0, 26.0, 5.0, t.weak);
        bar(56.0, 12.0, 60.0, 8.0, t.text);
        bar(56.0, 28.0, 70.0, 16.0, t.card);
        bar(130.0, 29.0, 28.0, 14.0, t.accent);
        bar(56.0, 54.0, 100.0, 5.0, t.weak);
        bar(56.0, 66.0, 86.0, 5.0, t.weak);
        bar(56.0, 78.0, 94.0, 5.0, t.weak);
    }
    let border = if on {
        Stroke::new(2.0, p.accent)
    } else if resp.hovered() {
        Stroke::new(1.0, p.control_border)
    } else {
        Stroke::new(1.0, p.border)
    };
    painter.rect_stroke(shot, CornerRadius::same(10), border, egui::StrokeKind::Outside);
    let mut x = rect.left() + 2.0;
    if on {
        let g = painter.text(egui::pos2(x, rect.bottom() - 10.0), egui::Align2::LEFT_CENTER, icon::CHECK, FontId::new(14.0, icons()), p.accent);
        x = g.right() + 6.0;
    }
    let label = choice.name();
    painter.text(
        egui::pos2(x, rect.bottom() - 10.0),
        egui::Align2::LEFT_CENTER,
        label,
        FontId::new(14.0, if on { bold() } else { egui::FontFamily::Proportional }),
        if on { p.text } else { p.weak },
    );
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// A search field, as in Fellowty: a rounded, filled box with a magnifier,
/// no outline, and a clear button once something is typed. Returns the
/// text box's response.
pub fn search_field(ui: &mut Ui, text: &mut String, hint: &str, width: f32) -> egui::Response {
    let p = palette(ui);
    let focused_id = ui.make_persistent_id(("search", hint));
    let focused = ui.ctx().memory(|m| m.has_focus(focused_id));
    let mut out = None;
    let mut frame = glass(ui, 11).inner_margin(Margin { left: 10, right: 6, top: 0, bottom: 0 }).shadow(egui::Shadow::NONE);
    if focused {
        frame = frame.stroke(Stroke::new(1.0, p.accent.gamma_multiply(0.6)));
    }
    glass_show(ui, frame, |ui| {
            ui.set_width(width);
            ui.horizontal(|ui| {
                ui.set_min_height(34.0);
                ui.label(icon(icon::SEARCH, 15.0).color(p.weak));
                let clear_w = if text.is_empty() { 0.0 } else { 26.0 };
                let edit = ui.add(
                    egui::TextEdit::singleline(text)
                        .id(focused_id)
                        .frame(Frame::NONE)
                        .desired_width(ui.available_width() - clear_w)
                        .hint_text(hint),
                );
                if !text.is_empty() {
                    let x = ui.add(egui::Button::new(icon(icon::CLOSE, 13.0).color(p.weak)).frame(false)).on_hover_text("Clear");
                    if x.clicked() {
                        text.clear();
                    }
                }
                out = Some(edit);
            });
        });
    out.expect("the text box was added")
}

/// A button that stays down while `on`: raised when off, lit in the accent
/// colour when on.
pub fn toggle_button(ui: &mut Ui, on: &mut bool, glyph: &str, label: &str) -> egui::Response {
    let p = palette(ui);
    let color = if *on { p.accent } else { p.text };
    let fill = if *on { p.accent.gamma_multiply(0.16) } else { p.control };
    // An empty label: just the icon, square (its tooltip says what it is).
    let button = if label.is_empty() {
        egui::Button::new(icon(glyph, 15.0).color(color)).min_size(egui::vec2(34.0, 34.0))
    } else {
        egui::Button::new((icon(glyph, 15.0).color(color), RichText::new(label).color(color))).min_size(egui::vec2(0.0, 34.0))
    };
    let resp = ui.add(button.fill(fill).stroke(Stroke::NONE));
    if resp.clicked() {
        *on = !*on;
    }
    resp
}

/// A switch with its label after it, on one line.
pub fn labeled_switch(ui: &mut Ui, on: &mut bool, label: &str) -> egui::Response {
    ui.horizontal(|ui| {
        let r = switch(ui, on);
        let l = ui.add(egui::Label::new(label).sense(egui::Sense::click()));
        if l.clicked() {
            *on = !*on;
        }
        r | l
    })
    .inner
}

/// Room at the top of the sidebar for the window's traffic lights (macOS,
/// where the content runs under a hidden title bar).
#[cfg(target_os = "macos")]
pub const TITLEBAR: f32 = 26.0;
#[cfg(not(target_os = "macos"))]
pub const TITLEBAR: f32 = 0.0;

/// Where a title bar would be: dragging the empty space moves the window,
/// double-clicking it zooms, as on a Mac. Widgets drawn on top keep their
/// own clicks. Does nothing where the window has its own title bar.
pub fn window_drag_area(ui: &mut Ui, rect: egui::Rect, id: &str) {
    if !cfg!(target_os = "macos") {
        return;
    }
    let resp = ui.interact(rect, ui.id().with(id), egui::Sense::click_and_drag());
    if resp.drag_started_by(egui::PointerButton::Primary) {
        ui.ctx().send_viewport_cmd(egui::ViewportCommand::StartDrag);
    }
    if resp.double_clicked() {
        let zoomed = ui.ctx().input(|i| i.viewport().maximized.unwrap_or(false));
        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Maximized(!zoomed));
    }
}

// ------------------------------------------------------------- glass

/// A glass surface, in the spirit of Apple's Liquid Glass but drawn by egui
/// alone (so it works without a GPU too): a lightly tinted, see-through face,
/// a hairline edge, a soft shadow under it, and a bright rim along its top
/// where light catches it (`sheen`, drawn after the contents).
pub fn glass(ui: &Ui, radius: u8) -> Frame {
    let p = palette(ui);
    let (fill, edge, shadow) = if p.dark {
        (Color32::from_white_alpha(10), Color32::from_white_alpha(22), Color32::from_black_alpha(80))
    } else {
        (Color32::from_rgba_unmultiplied(255, 255, 255, 215), Color32::from_black_alpha(16), Color32::from_black_alpha(22))
    };
    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, edge))
        .corner_radius(CornerRadius::same(radius))
        .shadow(egui::Shadow { offset: [0, 6], blur: 18, spread: 0, color: shadow })
}

/// The lit rim along the top of a glass surface: brightest in the middle,
/// fading out before the corners.
pub fn sheen(ui: &Ui, rect: egui::Rect, radius: f32) {
    let p = palette(ui);
    let color = if p.dark { Color32::from_white_alpha(70) } else { Color32::from_white_alpha(255) };
    let (x0, x1) = (rect.left() + radius * 0.6, rect.right() - radius * 0.6);
    if x1 <= x0 {
        return;
    }
    let y = rect.top() + 0.75;
    let mid = (x0 + x1) / 2.0;
    let mut mesh = egui::Mesh::default();
    let clear = Color32::TRANSPARENT;
    for (xa, xb, ca, cb) in [(x0, mid, clear, color), (mid, x1, color, clear)] {
        let i = mesh.vertices.len() as u32;
        mesh.colored_vertex(egui::pos2(xa, y - 0.5), ca);
        mesh.colored_vertex(egui::pos2(xb, y - 0.5), cb);
        mesh.colored_vertex(egui::pos2(xb, y + 0.5), cb);
        mesh.colored_vertex(egui::pos2(xa, y + 0.5), ca);
        mesh.add_triangle(i, i + 1, i + 2);
        mesh.add_triangle(i, i + 2, i + 3);
    }
    ui.painter().add(egui::Shape::mesh(mesh));
}

/// Show `add` on a glass surface, with its rim.
pub fn glass_show<R>(ui: &mut Ui, frame: Frame, add: impl FnOnce(&mut Ui) -> R) -> egui::InnerResponse<R> {
    let radius = frame.corner_radius.nw as f32;
    let resp = frame.show(ui, add);
    sheen(ui, resp.response.rect, radius);
    resp
}

/// The window's backdrop: its chrome colour with two faint glows (the
/// accent, top left; a cooler one, bottom right), so the glass in front has
/// something to show through.
pub fn backdrop(ui: &Ui, rect: egui::Rect) {
    let p = palette(ui);
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::ZERO, p.chrome);
    let strength = if p.dark { 0.11 } else { 0.22 };
    glow(painter, rect.left_top() + egui::vec2(rect.width() * 0.08, rect.height() * 0.02), rect.width().max(rect.height()) * 0.55, p.accent.gamma_multiply(strength));
    let cool = if p.dark { Color32::from_rgb(0x5A, 0x8C, 0xFF) } else { Color32::from_rgb(0x7A, 0xA6, 0xFF) };
    glow(painter, rect.right_bottom() - egui::vec2(rect.width() * 0.1, rect.height() * 0.05), rect.width().max(rect.height()) * 0.5, cool.gamma_multiply(strength * 0.6));
}

/// A round glow: `color` at the centre, fading to nothing at `radius`.
fn glow(painter: &egui::Painter, center: egui::Pos2, radius: f32, color: Color32) {
    const STEPS: u32 = 48;
    let mut mesh = egui::Mesh::default();
    mesh.colored_vertex(center, color);
    for i in 0..=STEPS {
        let a = i as f32 / STEPS as f32 * std::f32::consts::TAU;
        mesh.colored_vertex(center + egui::vec2(a.cos(), a.sin()) * radius, Color32::TRANSPARENT);
    }
    for i in 1..=STEPS {
        mesh.add_triangle(0, i, i + 1);
    }
    painter.add(egui::Shape::mesh(mesh));
}

/// A spring towards `target` (Apple's duration/bounce model, roughly: about
/// 0.35 s with a little overshoot). Keeps its own position and speed between
/// frames under `id`, and asks for frames only while it moves.
pub fn spring(ui: &Ui, id: egui::Id, target: f32) -> f32 {
    let dt = ui.input(|i| i.stable_dt).clamp(0.0, 1.0 / 20.0);
    let (mut x, mut v) = ui.data(|d| d.get_temp::<(f32, f32)>(id)).unwrap_or((target, 0.0));
    // Stiffness for a ~0.35 s response; damping a little under critical (bounce ~0.15).
    let (k, c) = (320.0f32, 2.0 * 320.0f32.sqrt() * 0.85);
    let mut left = dt;
    while left > 0.0 {
        let h = left.min(1.0 / 120.0);
        let a = -k * (x - target) - c * v;
        v += a * h;
        x += v * h;
        left -= h;
    }
    if (x - target).abs() < 0.05 && v.abs() < 0.5 {
        x = target;
        v = 0.0;
    } else {
        ui.ctx().request_repaint();
    }
    ui.data_mut(|d| d.insert_temp(id, (x, v)));
    x
}

/// A frameless square icon button (Fellowty's tool button): the icon in the
/// quiet colour, on the raised colour when hovered or `on`.
pub fn tool_button(ui: &mut Ui, glyph: &str, tip: &str, on: bool) -> egui::Response {
    let p = palette(ui);
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(30.0, 28.0), egui::Sense::click());
    let lit = on || resp.hovered();
    if lit {
        ui.painter().rect_filled(rect, CornerRadius::same(6), p.control);
    }
    let color = if on { p.accent } else if lit { p.text } else { p.weak };
    ui.painter().text(rect.center(), egui::Align2::CENTER_CENTER, glyph, FontId::new(17.0, icons()), color);
    resp.on_hover_text(tip).on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// The rows of an `inset` group.
pub struct Form<'a> {
    pub ui: &'a mut Ui,
    rows: usize,
}

impl Form<'_> {
    fn divider(&mut self) {
        if self.rows > 0 {
            let p = palette(self.ui);
            let w = self.ui.available_width();
            let (rect, _) = self.ui.allocate_exact_size(egui::vec2(w, 1.0), egui::Sense::hover());
            self.ui.painter().hline(rect.x_range(), rect.center().y, Stroke::new(1.0, p.border));
        }
        self.rows += 1;
    }

    /// Anything that isn't a label and a value, as a row of its own.
    pub fn block(&mut self, add: impl FnOnce(&mut Ui)) {
        self.divider();
        self.ui.add_space(14.0);
        add(self.ui);
        self.ui.add_space(14.0);
    }
}

/// A compact group for popovers: a small heading over an inset, rounded box
/// of rows with hairlines between them.
pub fn inset(ui: &mut Ui, title: &str, add: impl FnOnce(&mut Form)) {
    let p = palette(ui);
    section(ui, title);
    let fill = if p.dark { Color32::from_white_alpha(7) } else { Color32::from_black_alpha(6) };
    let edge = if p.dark { Color32::from_white_alpha(14) } else { Color32::from_black_alpha(10) };
    Frame::new().fill(fill).stroke(Stroke::new(1.0, edge)).corner_radius(CornerRadius::same(12)).inner_margin(Margin::symmetric(14, 2)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = 0.0;
        let mut form = Form { ui, rows: 0 };
        add(&mut form);
    });
}

impl Form<'_> {
    /// A row with a title and a quieter line under it, `add` on the right.
    pub fn setting<R>(&mut self, title: &str, desc: &str, add: impl FnOnce(&mut Ui) -> R) -> R {
        self.divider();
        self.ui.add_space(9.0);
        let r = setting(self.ui, title, desc, add);
        self.ui.add_space(9.0);
        r
    }

    /// A row with a switch on the right.
    pub fn switch(&mut self, on: &mut bool, title: &str, desc: &str) -> egui::Response {
        self.setting(title, desc, |ui| switch(ui, on))
    }
}

/// A segmented control: the options side by side in a rounded well, the
/// chosen one raised. Returns true when another one was picked.
pub fn segmented<T: Copy + PartialEq>(ui: &mut Ui, current: &mut T, items: &[(T, &str, &str)]) -> bool {
    let p = palette(ui);
    let mut changed = false;
    let well = if p.dark { Color32::from_white_alpha(8) } else { Color32::from_black_alpha(7) };
    Frame::new().fill(well).corner_radius(CornerRadius::same(10)).inner_margin(Margin::same(3)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.x = 3.0;
        let w = (ui.available_width() - 3.0 * (items.len() as f32 - 1.0)) / items.len() as f32;
        ui.horizontal(|ui| {
            for &(value, glyph, label) in items {
                let on = *current == value;
                let color = if on { p.text } else { p.weak };
                let face = if on { if p.dark { Color32::from_white_alpha(20) } else { Color32::WHITE } } else { Color32::TRANSPARENT };
                let button = egui::Button::new((icon(glyph, 14.0).color(if on { p.accent } else { p.weak }), RichText::new(label).color(color)))
                    .fill(face)
                    .stroke(Stroke::NONE)
                    .corner_radius(CornerRadius::same(8))
                    .min_size(egui::vec2(w, 30.0));
                if ui.add(button).clicked() && !on {
                    *current = value;
                    changed = true;
                }
            }
        });
    });
    changed
}

/// A small heading over a group of sidebar rows./// A small heading over a group of sidebar rows.
pub fn section(ui: &mut Ui, title: &str) {
    ui.add_space(14.0);
    ui.label(RichText::new(title.to_uppercase()).size(11.0).family(bold()).color(ui.visuals().weak_text_color()));
    ui.add_space(2.0);
}

/// A small card with a caption above a value, for at-a-glance numbers.
pub fn stat(ui: &mut Ui, caption: &str, value: RichText, tip: Option<&str>) {
    let p = palette(ui);
    let _ = p;
    let resp = glass_show(ui, glass(ui, 12).inner_margin(Margin { left: 14, right: 14, top: 9, bottom: 10 }), |ui| {
            ui.set_min_width(78.0);
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.vertical(|ui| {
                ui.label(RichText::new(caption).size(11.5).weak());
                ui.label(value.size(21.0).family(bold()));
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
