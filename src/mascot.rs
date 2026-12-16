//! The post-bot, HappyIP's mascot: the same little mailbox robot as on the
//! portfolio site. It waves from the About window and the empty table, and
//! as its fast form, the mail van, it drives along the progress bars.
//!
//! The wave is the 3D model's Wave clip, drawn in characters as Fellowty
//! draws its fellow, from a grid of rendered frames
//! (`assets/post-bot-wave.png`, made by `scripts/mascot/wave_sheet.py`). The
//! van is drawn here, after the site's SVG van, so it stays sharp at any size.

use eframe::egui::{self, pos2, vec2, Color32, CornerRadius, FontId, Id, Pos2, Rect, Sense, Shape, Stroke, TextureHandle, Ui};

use crate::theme;

// The post-bot's colours: warm-white shell, graphite, one mail-orange accent.
const SHELL: Color32 = Color32::from_rgb(0xef, 0xed, 0xe6);
const SHELL_D: Color32 = Color32::from_rgb(0xcf, 0xcc, 0xc2);
const GRAPH: Color32 = Color32::from_rgb(0x35, 0x3a, 0x42);
const GRAPH_D: Color32 = Color32::from_rgb(0x22, 0x26, 0x2c);
const POST: Color32 = Color32::from_rgb(0xff, 0x6a, 0x2b);
const DARK: Color32 = Color32::from_rgb(0x15, 0x18, 0x1d);
const GLASS: Color32 = Color32::from_rgb(0x9f, 0xd2, 0xff);
const LAMP: Color32 = Color32::from_rgb(0xff, 0xf3, 0xb8);

// ---------------------------------------------------------------- the wave

const WAVE_PNG: &[u8] = include_bytes!("../assets/post-bot-wave.png");
const WAVE_FRAMES: usize = 24;
/// Frames per row of the grid (a single strip would pass the 2048 px texture limit).
const WAVE_COLS: usize = 6;
const WAVE_ROWS: usize = WAVE_FRAMES.div_ceil(WAVE_COLS);
/// Seconds per frame (the clip is 48 frames at 25 fps; the strip keeps every other one).
const WAVE_FRAME_TIME: f64 = 0.08;
/// A rest between waves, so it doesn't wave non-stop.
const WAVE_REST: f64 = 2.2;

/// A PNG built into the app, decoded once and kept as a texture.
fn png_texture(ctx: &egui::Context, name: &'static str, png: &[u8]) -> Option<TextureHandle> {
    let id = Id::new(name);
    if let Some(tex) = ctx.data(|d| d.get_temp::<Option<TextureHandle>>(id)) {
        return tex;
    }
    let tex = image::load_from_memory_with_format(png, image::ImageFormat::Png).ok().map(|img| {
        let img = img.to_rgba8();
        let size = [img.width() as usize, img.height() as usize];
        let image = egui::ColorImage::from_rgba_unmultiplied(size, img.as_raw());
        ctx.load_texture(name, image, egui::TextureOptions::LINEAR)
    });
    ctx.data_mut(|d| d.insert_temp(id, tex.clone()));
    tex
}

/// Rows of characters the post-bot is drawn in.
const ASCII_ROWS: usize = 40;

/// What one character cell of a frame shows.
#[derive(Clone, Copy, PartialEq)]
enum Ink {
    Empty,
    /// The warm-white shell.
    Shell,
    /// Graphite: visor, arms, legs.
    Graphite,
    /// Mail orange: antenna tip, eyes, stripe, hands, feet.
    Orange,
    /// The near-black visor and mail slot: left open, like the fellow's eyes.
    Hole,
}

/// Every frame of the wave as a grid of cells.
struct Ascii {
    cols: usize,
    frames: Vec<Vec<Ink>>,
}

impl Ascii {
    fn ink(&self, frame: usize, col: isize, row: isize) -> Ink {
        if col < 0 || row < 0 || col as usize >= self.cols || row as usize >= ASCII_ROWS {
            return Ink::Empty;
        }
        self.frames[frame][row as usize * self.cols + col as usize]
    }
}

/// Samples each rendered frame into a grid: how covered each cell is and
/// whether it's mostly shell, graphite or orange.
fn build_ascii() -> Option<Ascii> {
    let img = image::load_from_memory_with_format(WAVE_PNG, image::ImageFormat::Png).ok()?.to_rgba8();
    let (fw, fh) = (img.width() as usize / WAVE_COLS, img.height() as usize / WAVE_ROWS);
    let cell = fh as f32 / ASCII_ROWS as f32;
    let cols = (fw as f32 / cell).round() as usize;
    let mut frames = Vec::with_capacity(WAVE_FRAMES);
    for f in 0..WAVE_FRAMES {
        let (ox, oy) = ((f % WAVE_COLS) * fw, (f / WAVE_COLS) * fh);
        let mut cells = Vec::with_capacity(cols * ASCII_ROWS);
        for row in 0..ASCII_ROWS {
            for col in 0..cols {
                let (x0, x1) = (ox + (col as f32 * cell) as usize, (ox + ((col + 1) as f32 * cell) as usize).min(ox + fw));
                let (y0, y1) = (oy + (row as f32 * cell) as usize, (oy + ((row + 1) as f32 * cell) as usize).min(oy + fh));
                // Each pixel gets a kind; the cell takes the most common one,
                // so edges between parts stay crisp. Orange wins at a third,
                // so the small eyes and antenna tip aren't lost.
                let mut count = [0u32; 5]; // empty, shell, graphite, orange, hole
                for y in y0..y1 {
                    for x in x0..x1 {
                        let p = img.get_pixel(x as u32, y as u32).0;
                        let (r, g, b) = (p[0] as f32 / 255.0, p[1] as f32 / 255.0, p[2] as f32 / 255.0);
                        let lum = 0.299 * r + 0.587 * g + 0.114 * b;
                        let kind = if p[3] < 128 {
                            0
                        } else if r > 0.7 && r - b > 0.35 && g < 0.65 {
                            3
                        } else if lum < 0.14 {
                            4
                        } else if lum < 0.45 {
                            2
                        } else {
                            1
                        };
                        count[kind] += 1;
                    }
                }
                let total: u32 = count.iter().sum();
                let ink = if total > 0 && count[3] * 3 >= total {
                    Ink::Orange
                } else {
                    match (0..5).max_by_key(|&k| count[k]).unwrap_or(0) {
                        1 => Ink::Shell,
                        2 => Ink::Graphite,
                        3 => Ink::Orange,
                        4 => Ink::Hole,
                        _ => Ink::Empty,
                    }
                };
                cells.push(ink);
            }
        }
        frames.push(cells);
    }
    Some(Ascii { cols, frames })
}

fn ascii(ctx: &egui::Context) -> Option<std::sync::Arc<Ascii>> {
    let id = Id::new("post-bot-ascii");
    if let Some(a) = ctx.data(|d| d.get_temp::<Option<std::sync::Arc<Ascii>>>(id)) {
        return a;
    }
    let a = build_ascii().map(std::sync::Arc::new);
    ctx.data_mut(|d| d.insert_temp(id, a.clone()));
    a
}

/// The post-bot waving, `height` points tall, drawn in characters like the
/// fellow in Fellowty: its shell in `#` (`×` at the edges) in the text
/// colour with a ripple running through it, graphite parts as quieter `=`,
/// orange parts in mail orange, and the visor left open.
pub fn wave(ui: &mut Ui, height: f32) -> egui::Response {
    let Some(art) = ascii(ui.ctx()) else { return ui.allocate_response(vec2(1.0, 1.0), Sense::hover()) };
    let cell = height / ASCII_ROWS as f32;
    let (rect, resp) = ui.allocate_exact_size(vec2(art.cols as f32 * cell, height), Sense::hover());
    if !ui.is_rect_visible(rect) {
        return resp;
    }
    let now = ui.input(|i| i.time);
    let cycle = WAVE_FRAMES as f64 * WAVE_FRAME_TIME + WAVE_REST;
    let frame = (((now % cycle) / WAVE_FRAME_TIME) as usize).min(WAVE_FRAMES - 1);
    ui.ctx().request_repaint_after(std::time::Duration::from_millis(60));

    let pal = theme::palette(ui);
    let font = FontId::monospace(cell * 1.3);
    let painter = ui.painter_at(rect.expand(cell));
    let t = now as f32;
    for row in 0..ASCII_ROWS as isize {
        for col in 0..art.cols as isize {
            let ink = art.ink(frame, col, row);
            if ink == Ink::Empty || ink == Ink::Hole {
                continue;
            }
            let wv = (col as f32 * 0.45 - t * 4.0 + row as f32 * 0.25).sin();
            let pos = rect.min + vec2((col as f32 + 0.5) * cell, (row as f32 + 0.5) * cell + wv * cell * 0.18);
            let edge = [(-1, 0), (1, 0), (0, -1), (0, 1)].iter().any(|(dx, dy)| art.ink(frame, col + dx, row + dy) == Ink::Empty);
            let (ch, color) = match ink {
                Ink::Orange => ("#", POST),
                Ink::Graphite => (if edge { "+" } else { "=" }, pal.weak),
                _ if edge => ("×", pal.text.gamma_multiply(0.75)),
                _ => ("#", pal.text.gamma_multiply(0.7 + 0.3 * (wv + 1.0) / 2.0)),
            };
            painter.text(pos, egui::Align2::CENTER_CENTER, ch, font.clone(), color);
        }
    }
    resp
}

/// HappyIP's icon, `size` points square, for the header.
pub fn icon(ui: &mut Ui, size: f32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(size, size), Sense::hover());
    if let Some(tex) = png_texture(ui.ctx(), "app-icon", include_bytes!("../assets/icon-rounded-128.png")) {
        ui.painter().image(tex.id(), rect, Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)), Color32::WHITE);
    }
    resp
}

// ----------------------------------------------------------------- the van

/// A progress bar the post-bot drives along as its mail van, as on the
/// website when it goes fast: the bar is the road, filled in the accent
/// colour behind the van. Its wheels turn with the distance it covers, so it
/// never skids, and it puffs a little exhaust while it runs.
///
/// `progress` None means "no real progress to show" (a download that doesn't
/// report one): the van then eases toward ~90% over 15 s and never claims to
/// be done. Repaints about 30 times a second, only while it's on screen.
pub fn van_bar(ui: &mut Ui, id_salt: impl std::hash::Hash, width: f32, progress: Option<f32>) -> egui::Response {
    let height = 30.0;
    let (rect, resp) = ui.allocate_exact_size(vec2(width.max(80.0), height), Sense::hover());
    if !ui.is_rect_visible(rect) {
        return resp;
    }
    let id = ui.id().with(("van-bar", id_salt));
    let now = ui.input(|i| i.time);
    // When this bar first appeared (again): the start of the eased run.
    let start = ui.ctx().data_mut(|d| {
        let (start, last) = d.get_temp::<(f64, f64)>(id).unwrap_or((now, now));
        let start = if now - last > 0.5 { now } else { start };
        d.insert_temp(id, (start, now));
        start
    });
    let target = progress.unwrap_or_else(|| eased((now - start) as f32)).clamp(0.0, 1.0);
    let p = ui.ctx().animate_value_with_time(id.with("p"), target, 0.35);
    ui.ctx().request_repaint_after(std::time::Duration::from_millis(33));

    let pal = theme::palette(ui);
    let painter = ui.painter_at(rect.expand(2.0));
    let s = (height - 3.0) / 34.0; // van units (34 tall, wheels to roof) → points
    let van_w = 54.0 * s;
    let road_y = rect.bottom() - 3.0;
    let thick = 4.0;

    // The road: the whole track, then the part covered in the accent colour.
    let track = Rect::from_min_max(pos2(rect.left(), road_y - thick / 2.0), pos2(rect.right(), road_y + thick / 2.0));
    painter.rect_filled(track, CornerRadius::same(2), pal.well);
    let front = rect.left() + van_w + (rect.width() - van_w) * p;
    let mut filled = track;
    filled.set_right(front - van_w * 0.5);
    if filled.width() > 0.0 {
        painter.rect_filled(filled, CornerRadius::same(2), pal.accent);
    }

    // The van: its front bumper (x 52) at `front`, its wheels (bottom y 60.5) on the road.
    let distance = front - rect.left();
    let bounce = ((now * 19.0).sin() * 0.35) as f32;
    // The tyres sink a little into the road so they visibly sit on it.
    let at = |x: f32, y: f32| pos2(front + (x - 52.0) * s, road_y - thick / 2.0 + 0.8 + (y - 60.5) * s);
    let body = |x: f32, y: f32| at(x, y + bounce);
    draw_exhaust(&painter, at, s, now, ui.visuals().weak_text_color());
    // On a dark window the dark tyres need a rim to show.
    let rim = if ui.visuals().dark_mode { Color32::from_gray(0x6a) } else { DARK };
    draw_van(&painter, body, at, s, distance / (5.0 * s), rim);
    resp
}

/// Easing for a bar with no real progress: quick at first, then slowing.
fn eased(t: f32) -> f32 {
    const KEYS: [(f32, f32); 6] = [(0.0, 0.0), (1.0, 0.25), (3.0, 0.5), (6.0, 0.68), (9.75, 0.8), (15.0, 0.9)];
    if t >= 15.0 {
        return 0.9;
    }
    for w in KEYS.windows(2) {
        let ((t0, v0), (t1, v1)) = (w[0], w[1]);
        if t <= t1 {
            let u = (t - t0) / (t1 - t0);
            return v0 + (v1 - v0) * (u * u * (3.0 - 2.0 * u));
        }
    }
    0.9
}

/// Three puffs leaving the exhaust pipe at the back, drifting off and fading.
fn draw_exhaust(painter: &egui::Painter, at: impl Fn(f32, f32) -> Pos2, s: f32, now: f64, color: Color32) {
    const PERIOD: f64 = 0.9;
    for i in 0..3 {
        let u = ((now / PERIOD + i as f64 / 3.0) % 1.0) as f32;
        let c = at(-3.0 - u * 14.0, 50.0 - u * 6.0);
        let alpha = (1.0 - u) * 0.55;
        painter.circle_filled(c, (1.2 + u * 3.2) * s, color.gamma_multiply(alpha));
    }
}

/// The mail van, facing right, in the site's units (x -2…52, y 26.5…60.5):
/// a rounded delivery van with an orange stripe and an envelope on its side.
/// `body` places the bouncing body, `wheel` the wheels; `turn` is their angle
/// and `rim` the outline of the tyres.
fn draw_van(painter: &egui::Painter, body: impl Fn(f32, f32) -> Pos2, wheel: impl Fn(f32, f32) -> Pos2, s: f32, turn: f32, rim: Color32) {
    let out = Stroke::new((0.8 * s).max(0.7), DARK);
    let rect = |x0: f32, y0: f32, x1: f32, y1: f32| Rect::from_min_max(body(x0, y0), body(x1, y1));
    let r = |u: f32| CornerRadius::same((u * s).round().clamp(0.0, 255.0) as u8);

    // Underbody and bumper.
    painter.rect_filled(rect(-1.0, 48.5, 50.0, 52.0), r(1.5), GRAPH_D);
    painter.rect(rect(46.5, 47.5, 52.0, 50.5), r(1.2), GRAPH, out, egui::StrokeKind::Middle);

    // The shell: a rounded roof sloping down to the bonnet (convex).
    let mut shell = vec![body(-2.0, 50.0), body(-2.0, 30.0)];
    quad(&mut shell, body(-2.0, 26.5), body(1.5, 26.5));
    shell.push(body(33.5, 26.5));
    quad(&mut shell, body(37.5, 26.5), body(40.5, 30.0));
    shell.push(body(48.5, 38.5));
    quad(&mut shell, body(51.0, 41.0), body(51.0, 44.0));
    shell.push(body(51.0, 50.0));
    painter.add(Shape::convex_polygon(shell, SHELL, out));
    painter.rect_filled(rect(-1.6, 41.0, 50.6, 44.0), CornerRadius::ZERO, POST);

    // Windscreen, side window, headlamp.
    let mut screen = vec![body(35.5, 29.5)];
    quad(&mut screen, body(37.8, 29.5), body(39.5, 31.4));
    screen.extend([body(45.8, 38.5), body(35.5, 38.5)]);
    painter.add(Shape::convex_polygon(screen, GLASS, out));
    painter.rect(rect(27.0, 29.5, 33.5, 37.0), r(1.2), GLASS, out, egui::StrokeKind::Middle);
    painter.circle(body(49.4, 45.6), 1.3 * s, LAMP, out);

    // The envelope on its side.
    let ink = Stroke::new((0.9 * s).max(0.7), GRAPH);
    painter.rect(rect(6.0, 30.0, 20.0, 39.0), r(1.0), Color32::WHITE, ink, egui::StrokeKind::Middle);
    painter.line(vec![body(6.4, 30.4), body(13.0, 35.2), body(19.6, 30.4)], ink);

    // Wheels: tyre, hub and a spoke that shows them turning.
    for cx in [7.0, 40.0] {
        let c = wheel(cx, 55.5);
        painter.circle(c, 5.0 * s, GRAPH_D, Stroke::new((0.8 * s).max(0.7), rim));
        painter.circle_filled(c, 2.5 * s, SHELL_D);
        let d = vec2(turn.cos(), turn.sin()) * 2.2 * s;
        painter.line_segment([c - d, c + d], Stroke::new((1.0 * s).max(0.8), GRAPH));
    }
}

/// Appends a quadratic Bézier from the last point through `ctrl` to `to`.
fn quad(points: &mut Vec<Pos2>, ctrl: Pos2, to: Pos2) {
    let from = *points.last().expect("a start point");
    for i in 1..=6 {
        let t = i as f32 / 6.0;
        let a = from.lerp(ctrl, t);
        let b = ctrl.lerp(to, t);
        points.push(a.lerp(b, t));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wave_strip_decodes_to_its_frames() {
        let img = image::load_from_memory_with_format(WAVE_PNG, image::ImageFormat::Png).expect("the wave strip is a PNG");
        assert_eq!((img.width(), img.height()), (194 * WAVE_COLS as u32, 240 * WAVE_ROWS as u32));
        // Within egui's texture limit.
        assert!(img.width() <= 2048 && img.height() <= 2048);
    }

    #[test]
    fn eased_progress_rises_and_never_finishes() {
        let mut last = -1.0;
        for i in 0..400 {
            let v = eased(i as f32 * 0.05);
            assert!(v >= last && v <= 0.9);
            last = v;
        }
        assert_eq!(eased(100.0), 0.9);
    }
}
