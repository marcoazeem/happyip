//! The "Wi-Fi networks" tab: nearby access points, scanned off the UI thread.

use std::cmp::Ordering;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use eframe::egui::{self, RichText};
use egui_extras::{Column, TableBuilder};

use crate::wifi::{self, AccessPoint, Band, WifiScan};
use crate::{ERROR_COLOR, demo, export, theme};

/// How long "Repeat" waits between scans.
const REPEAT_EVERY: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Col {
    Ssid,
    Bssid,
    Vendor,
    Signal,
    Channel,
    Band,
    Width,
    Security,
    Standard,
}

impl Col {
    const ALL: [Col; 9] = [Col::Ssid, Col::Signal, Col::Channel, Col::Band, Col::Width, Col::Security, Col::Standard, Col::Bssid, Col::Vendor];
    const LAST: Col = Col::Vendor;

    fn title(self) -> &'static str {
        match self {
            Col::Ssid => "Network",
            Col::Bssid => "BSSID",
            Col::Vendor => "Vendor",
            Col::Signal => "Signal",
            Col::Channel => "Channel",
            Col::Band => "Band",
            Col::Width => "Width",
            Col::Security => "Security",
            Col::Standard => "Standard",
        }
    }

    fn width(self) -> f32 {
        match self {
            Col::Ssid => 210.0,
            Col::Bssid => 140.0,
            Col::Vendor => 190.0,
            Col::Signal => 130.0,
            Col::Channel => 64.0,
            Col::Band => 64.0,
            Col::Width => 70.0,
            Col::Security => 150.0,
            Col::Standard => 140.0,
        }
    }

    /// Sorted strongest / widest / newest first when first clicked.
    fn descending_first(self) -> bool {
        matches!(self, Col::Signal | Col::Width | Col::Standard)
    }
}

pub struct WifiView {
    ctx: egui::Context,
    demo: bool,
    rx: Option<Receiver<Result<WifiScan, String>>>,
    started: Option<Instant>,
    scan: Option<WifiScan>,
    scanned_at: Option<chrono::DateTime<chrono::Local>>,
    error: Option<String>,
    /// Feedback from the last button pressed (export, location access).
    note: Option<String>,
    filter: String,
    focus_filter: bool,
    band: Option<Band>,
    /// Column and ascending.
    sort: (Col, bool),
    repeat: bool,
    next_scan: Option<Instant>,
    /// Selected row, by BSSID.
    selected: Option<String>,
    /// Location access was asked for: scan again as soon as it's given.
    awaiting_location: bool,
}

impl WifiView {
    pub fn new(ctx: egui::Context, demo: bool) -> Self {
        let mut view = WifiView {
            ctx,
            demo,
            rx: None,
            started: None,
            scan: None,
            scanned_at: None,
            error: None,
            note: None,
            filter: String::new(),
            focus_filter: false,
            band: None,
            sort: (Col::Signal, false),
            repeat: false,
            next_scan: None,
            selected: None,
            awaiting_location: false,
        };
        if demo {
            view.scan = Some(demo::wifi());
            view.scanned_at = Some(chrono::Local::now());
        }
        view
    }

    pub fn busy(&self) -> bool {
        self.rx.is_some()
    }

    /// The tab was opened: scan the first time.
    pub fn opened(&mut self) {
        if self.scan.is_none() && self.error.is_none() && !self.busy() {
            self.start();
        }
    }

    pub fn start(&mut self) {
        if self.busy() {
            return;
        }
        if self.demo {
            self.note = Some("Demo mode: scanning is disabled (restart without --demo)".into());
            return;
        }
        let (tx, rx) = mpsc::channel();
        let ctx = self.ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(wifi::scan());
            ctx.request_repaint();
        });
        self.rx = Some(rx);
        self.started = Some(Instant::now());
        self.note = None;
        self.next_scan = None;
    }

    /// Collect a finished scan and start the next repeat when it's due.
    /// Called every frame, on either tab.
    pub fn tick(&mut self) {
        if let Some(rx) = &self.rx {
            let result = match rx.try_recv() {
                Ok(result) => Some(result),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => Some(Err("the Wi-Fi scan stopped unexpectedly".into())),
            };
            if let Some(result) = result {
                self.rx = None;
                match result {
                    Ok(scan) => {
                        self.scan = Some(scan);
                        self.error = None;
                    }
                    Err(e) => {
                        crate::diag::log(format!("Wi-Fi scan: {e}"));
                        self.error = Some(e);
                    }
                }
                self.scanned_at = Some(chrono::Local::now());
                if self.repeat {
                    self.next_scan = Some(Instant::now() + REPEAT_EVERY);
                }
            } else {
                self.ctx.request_repaint_after(Duration::from_millis(250));
            }
        }
        if self.awaiting_location && !self.busy() {
            if wifi::location_allowed() == Some(true) {
                self.awaiting_location = false;
                self.start();
            } else {
                self.ctx.request_repaint_after(Duration::from_secs(1));
            }
        }
        if !self.repeat {
            self.next_scan = None;
        } else if !self.busy() {
            match self.next_scan {
                Some(at) if at <= Instant::now() => self.start(),
                Some(at) => self.ctx.request_repaint_after(at - Instant::now()),
                None => self.next_scan = Some(Instant::now()),
            }
        }
    }

    /// For the status bar; errors start with ⚠.
    pub fn status(&self) -> String {
        if let Some(started) = self.started.filter(|_| self.busy()) {
            return format!("Scanning for Wi-Fi networks…  {:.0}s", started.elapsed().as_secs_f32());
        }
        if let Some(note) = &self.note {
            return note.clone();
        }
        if let Some(e) = &self.error {
            return format!("⚠ {e}");
        }
        let Some(scan) = &self.scan else { return "Press Scan to list the Wi-Fi networks around you.".into() };
        let names: std::collections::HashSet<&str> = scan.networks.iter().filter_map(|n| n.ssid.as_deref()).collect();
        let mut text = format!("{} access points", scan.networks.len());
        if !names.is_empty() {
            text += &format!(", {} network names", names.len());
        }
        if let Some(iface) = &scan.interface {
            text += &format!("  •  {iface}");
        }
        if let Some(at) = self.scanned_at {
            text += &format!("  •  scanned at {}", at.format("%H:%M:%S"));
        }
        text
    }

    pub fn focus_filter(&mut self) {
        self.focus_filter = true;
    }

    pub fn copy_selected(&self) {
        if let Some(ap) = self.selected.as_ref().and_then(|b| self.networks().iter().find(|n| n.bssid.as_ref() == Some(b))) {
            self.ctx.copy_text(ap.row_text());
        }
    }

    fn networks(&self) -> &[AccessPoint] {
        self.scan.as_ref().map(|s| &s.networks[..]).unwrap_or_default()
    }

    /// Rows after the band filter, text filter and sort.
    fn visible(&self) -> Vec<&AccessPoint> {
        let needle = self.filter.trim().to_lowercase();
        let mut rows: Vec<&AccessPoint> = self
            .networks()
            .iter()
            .filter(|n| self.band.is_none() || n.band == self.band)
            .filter(|n| needle.is_empty() || n.row_text().to_lowercase().contains(&needle))
            .collect();
        let (col, ascending) = self.sort;
        rows.sort_by(|a, b| compare(col, ascending, a, b).then_with(|| wifi::by_signal(a, b)));
        rows
    }

    pub fn toolbar(&mut self, ui: &mut egui::Ui) {
        let has_rows = !self.networks().is_empty();
        let (mut scan, mut export) = (false, false);
        egui::Sides::new().shrink_left().show(
            ui,
            |ui| {
                if self.busy() {
                    ui.add_enabled(false, egui::Button::new(RichText::new("Scanning…").strong()));
                    crate::mascot::van_bar(ui, "wifi", 90.0, None);
                } else {
                    scan = ui.add(theme::primary(ui, "▶ Scan")).on_hover_text("F5, or Ctrl/⌘+Enter").clicked();
                }
                ui.checkbox(&mut self.repeat, "Repeat every 10 s")
                    .on_hover_text("Keep scanning, to watch signal strength change as you move around");
            },
            |ui| {
                export = ui
                    .add_enabled(has_rows, egui::Button::new("CSV / JSON…"))
                    .on_hover_text("Save the networks shown below as a spreadsheet (CSV), or as JSON by choosing a .json file name")
                    .clicked();
            },
        );
        if scan {
            self.start();
        }
        if export {
            self.export();
        }
    }

    /// At-a-glance numbers above the table.
    fn summary(&self, ui: &mut egui::Ui) {
        let Some(scan) = &self.scan else { return };
        if scan.networks.is_empty() {
            return;
        }
        let p = theme::palette(ui);
        ui.horizontal_wrapped(|ui| {
            match scan.networks.iter().find(|n| n.connected) {
                Some(ap) => {
                    let name = ap.ssid.clone().unwrap_or_else(|| "(name hidden)".into());
                    let tip = format!("{}  •  channel {}  •  {}", ap.signal_text(), ap.channel.map(|c| c.to_string()).unwrap_or_default(), ap.band_text());
                    theme::stat(ui, "Connected to", RichText::new(name).color(p.accent), Some(&tip));
                }
                None => theme::stat(ui, "Connected to", RichText::new("—").weak(), None),
            }
            let names: std::collections::HashSet<&str> = scan.networks.iter().filter_map(|n| n.ssid.as_deref()).collect();
            theme::stat(ui, "Access points", RichText::new(scan.networks.len().to_string()), None);
            if !names.is_empty() {
                theme::stat(ui, "Network names", RichText::new(names.len().to_string()), None);
            }
            for band in Band::ALL {
                let n = scan.networks.iter().filter(|a| a.band == Some(band)).count();
                if n > 0 {
                    theme::stat(ui, band.label(), RichText::new(n.to_string()), Some("Access points on this band"));
                }
            }
            let weak = scan.networks.iter().filter(|a| matches!(a.security.as_deref(), Some("Open" | "WEP"))).count();
            if weak > 0 {
                theme::stat(ui, "Open or WEP", RichText::new(weak.to_string()).color(p.warn), Some("Networks without encryption, or with WEP, which is easily broken"));
            }
        });
        ui.add_space(6.0);
    }

    /// Band and text filters, above the table.
    fn filter_bar(&mut self, ui: &mut egui::Ui) {
        let shown = self.visible().len();
        let total = self.networks().len();
        egui::Sides::new().shrink_left().show(
            ui,
            |ui| {
                ui.set_min_height(34.0);
                ui.spacing_mut().item_spacing.x = 10.0;
                let width = (ui.available_width() - 260.0).clamp(180.0, 400.0);
                let filter = theme::search_field(ui, &mut self.filter, "Filter networks", width)
                    .on_hover_text("Matches name, BSSID, maker, security (WPA3…) and more. Ctrl/⌘+F");
                if std::mem::take(&mut self.focus_filter) {
                    filter.request_focus();
                }
                egui::ComboBox::from_id_salt("wifi-band")
                    .height(240.0)
                    .selected_text(self.band.map(Band::label).unwrap_or("All bands"))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.band, None, "All bands");
                        for band in Band::ALL {
                            ui.selectable_value(&mut self.band, Some(band), band.label());
                        }
                    });
            },
            |ui| {
                if total > 0 && shown < total {
                    ui.label(RichText::new(format!("{shown} of {total} shown")).weak());
                }
            },
        );
        ui.add_space(8.0);
    }

    pub fn table(&mut self, ui: &mut egui::Ui) {
        if self.scan.as_ref().is_some_and(|s| s.location_blocked) {
            self.location_banner(ui);
        }
        self.summary(ui);
        if !self.networks().is_empty() {
            self.filter_bar(ui);
        }
        let rows = self.visible();
        if rows.is_empty() {
            let msg = if self.busy() {
                "Scanning… nearby networks will appear here."
            } else if let Some(e) = &self.error {
                e.as_str()
            } else if self.scan.as_ref().is_some_and(|s| s.location_blocked && s.networks.is_empty()) {
                "No networks listed: see above."
            } else if self.scan.is_none() {
                "Press Scan to list the Wi-Fi networks around you."
            } else if self.networks().is_empty() {
                "No Wi-Fi networks found."
            } else {
                "No networks match."
            };
            let color = if self.error.is_some() && !self.busy() { Some(ERROR_COLOR) } else { None };
            ui.centered_and_justified(|ui| {
                let text = RichText::new(msg);
                ui.label(if let Some(c) = color { text.color(c) } else { text.weak() });
            });
            return;
        }

        let mut new_sort = None;
        let mut clicked = None;
        let selected = self.selected.clone();
        let palette = theme::palette(ui);
        // Rows scroll within what's left after the header and the horizontal
        // scroll bar, so the bar stays visible below the last row.
        let body_height = (ui.available_height() - 26.0 - ui.spacing().scroll.allocated_width() - 6.0).max(48.0);
        egui::ScrollArea::horizontal().show(ui, |ui| {
            let mut table = TableBuilder::new(ui)
                .min_scrolled_height(0.0)
                .max_scroll_height(body_height)
                .id_salt("wifi-networks")
                .striped(true)
                .resizable(true)
                .sense(egui::Sense::click())
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(Column::exact(16.0));
            // The last column stretches, so the table always fills the window.
            for col in Col::ALL {
                let column = if col == Col::LAST { Column::remainder().at_least(col.width()) } else { Column::initial(col.width()).at_least(36.0) };
                table = table.column(column.clip(true));
            }
            table
                .header(26.0, |mut header| {
                    header.col(|_| {});
                    for col in Col::ALL {
                        header.col(|ui| {
                            let arrow = match self.sort {
                                (s, true) if s == col => " ^",
                                (s, false) if s == col => " v",
                                _ => "",
                            };
                            if ui.add(egui::Button::new(RichText::new(format!("{}{arrow}", col.title())).strong()).frame(false)).clicked() {
                                new_sort = Some(col);
                            }
                        });
                    }
                })
                .body(|body| {
                    body.rows(24.0, rows.len(), |mut row| {
                        let ap = rows[row.index()];
                        row.set_selected(ap.bssid.is_some() && ap.bssid == selected);
                        row.col(|ui| {
                            if ap.connected {
                                let (rect, resp) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
                                ui.painter().circle_filled(rect.center(), 4.5, palette.good);
                                resp.on_hover_text("This computer is connected to this access point");
                            }
                        });
                        for col in Col::ALL {
                            row.col(|ui| cell(ui, col, ap, &palette));
                        }
                        let resp = row.response();
                        if resp.clicked() || resp.secondary_clicked() {
                            clicked = Some(ap.bssid.clone());
                        }
                        resp.context_menu(|ui| row_menu(ui, ap));
                    });
                });
        });
        if let Some(col) = new_sort {
            self.sort = if self.sort.0 == col { (col, !self.sort.1) } else { (col, !col.descending_first()) };
        }
        if let Some(bssid) = clicked {
            self.selected = bssid;
        }
    }

    /// A notice when Location access hides network names: a title and the
    /// reason on the left, the button that fixes it on the right.
    fn location_banner(&mut self, ui: &mut egui::Ui) {
        let (text, button) = wifi::location_help();
        let p = theme::palette(ui);
        egui::Frame::new()
            .fill(p.warn.gamma_multiply(0.10))
            .stroke(egui::Stroke::new(1.0, p.warn.gamma_multiply(0.45)))
            .corner_radius(12)
            .inner_margin(egui::Margin::symmetric(16, 12))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.set_min_height(40.0);
                    ui.label(theme::icon(theme::icon::WARNING, 20.0).color(p.warn));
                    ui.add_space(6.0);
                    let button_w = ui.fonts_mut(|f| f.layout_no_wrap(button.to_string(), egui::FontId::proportional(14.0), egui::Color32::WHITE).size().x) + 40.0;
                    let text_w = (ui.available_width() - button_w - 16.0).max(160.0);
                    ui.vertical(|ui| {
                        ui.set_width(text_w);
                        ui.spacing_mut().item_spacing.y = 2.0;
                        ui.label(theme::heading("Network names are hidden", 14.5));
                        ui.add(egui::Label::new(RichText::new(text).weak()).wrap());
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add(egui::Button::new(button).min_size(egui::vec2(0.0, 32.0))).clicked() {
                            match wifi::fix_location() {
                                Ok(msg) => {
                                    self.note = Some(msg);
                                    self.awaiting_location = wifi::location_allowed().is_some();
                                }
                                Err(e) => self.note = Some(format!("⚠ {e}")),
                            }
                        }
                    });
                });
            });
        ui.add_space(8.0);
    }

    fn export(&mut self) {
        let stamp = chrono::Local::now();
        let Some(path) = rfd::FileDialog::new()
            .set_file_name(format!("wifi-networks-{}.csv", stamp.format("%Y-%m-%d")))
            .add_filter("CSV (spreadsheet)", &["csv"])
            .add_filter("JSON", &["json"])
            .save_file()
        else {
            return;
        };
        let rows = self.visible();
        let is_json = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("json"));
        let out = if is_json {
            let generated = self.scanned_at.unwrap_or(stamp).format("%Y-%m-%d %H:%M:%S").to_string();
            export::wifi_json(&generated, self.scan.as_ref().and_then(|s| s.interface.as_deref()), &rows)
        } else {
            export::wifi_csv(&rows)
        };
        let count = rows.len();
        self.note = Some(match std::fs::write(&path, out) {
            Ok(()) => format!("Exported {count} networks to {}", path.display()),
            Err(e) => format!("⚠ Export to {} failed: {e}", path.display()),
        });
    }
}

fn compare(col: Col, ascending: bool, a: &AccessPoint, b: &AccessPoint) -> Ordering {
    /// Known values in the chosen order, unknown ones always last.
    fn by<T: Ord>(a: Option<T>, b: Option<T>, ascending: bool) -> Ordering {
        match (a, b) {
            (Some(x), Some(y)) if ascending => x.cmp(&y),
            (Some(x), Some(y)) => y.cmp(&x),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        }
    }
    let text = |s: &Option<String>| s.as_ref().map(|s| s.to_lowercase());
    match col {
        Col::Ssid => by(text(&a.ssid), text(&b.ssid), ascending),
        Col::Bssid => by(a.bssid.as_ref(), b.bssid.as_ref(), ascending),
        Col::Vendor => by(text(&a.vendor), text(&b.vendor), ascending),
        Col::Signal => by(a.signal_quality(), b.signal_quality(), ascending).then_with(|| by(a.signal_dbm, b.signal_dbm, ascending)),
        Col::Channel => by(a.channel, b.channel, ascending),
        Col::Band => by(a.band, b.band, ascending).then_with(|| by(a.channel, b.channel, true)),
        Col::Width => by(a.width_mhz, b.width_mhz, ascending),
        Col::Security => by(a.security.as_ref(), b.security.as_ref(), ascending),
        Col::Standard => by(a.standard, b.standard, ascending),
    }
}

fn cell(ui: &mut egui::Ui, col: Col, ap: &AccessPoint, p: &theme::Palette) {
    match col {
        Col::Ssid => match &ap.ssid {
            Some(name) => {
                let text = RichText::new(name);
                ui.label(if ap.connected { text.strong() } else { text });
            }
            None => {
                ui.label(RichText::new("(hidden)").weak().italics())
                    .on_hover_text("The network doesn't broadcast its name, or the system didn't reveal it");
            }
        },
        Col::Bssid => {
            ui.label(RichText::new(ap.bssid.as_deref().unwrap_or("")).monospace());
        }
        Col::Vendor => {
            ui.label(ap.vendor.as_deref().unwrap_or(""));
        }
        Col::Signal => {
            let Some(quality) = ap.signal_quality() else { return };
            let color = match quality {
                60.. => p.good,
                35..60 => p.warn,
                _ => p.bad,
            };
            theme::meter(ui, 48.0, f32::from(quality) / 100.0, color);
            let mut tip = format!("Signal quality {quality}%");
            if let Some(noise) = ap.noise_dbm {
                tip += &format!("\nNoise {noise} dBm");
                if let Some(s) = ap.signal_dbm {
                    tip += &format!("\nSignal-to-noise {} dB", s - noise);
                }
            }
            ui.label(ap.signal_text()).on_hover_text(tip);
        }
        Col::Channel => {
            ui.label(ap.channel.map(|c| c.to_string()).unwrap_or_default());
        }
        Col::Band => {
            ui.label(ap.band_text());
        }
        Col::Width => {
            ui.label(ap.width_text());
        }
        Col::Security => {
            let security = ap.security.as_deref().unwrap_or("");
            let text = RichText::new(security);
            // Open and WEP networks don't protect what's sent over them.
            if matches!(security, "Open" | "WEP") {
                ui.label(text.color(p.warn)).on_hover_text(if security == "Open" {
                    "No encryption: anyone nearby can read unencrypted traffic"
                } else {
                    "WEP encryption can be broken in minutes"
                });
            } else {
                ui.label(text);
            }
        }
        Col::Standard => {
            ui.label(ap.standard_text());
        }
    }
}

fn row_menu(ui: &mut egui::Ui, ap: &AccessPoint) {
    let copy = |ui: &mut egui::Ui, label: &str, text: String| {
        if ui.add_enabled(!text.is_empty(), egui::Button::new(label)).clicked() {
            ui.ctx().copy_text(text);
            ui.close();
        }
    };
    copy(ui, "Copy network name", ap.ssid.clone().unwrap_or_default());
    copy(ui, "Copy BSSID", ap.bssid.clone().unwrap_or_default());
    copy(ui, "Copy row", ap.row_text());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorting_keeps_unknown_values_last() {
        let ap = |name: Option<&str>, dbm: Option<i32>| AccessPoint { ssid: name.map(str::to_string), signal_dbm: dbm, ..Default::default() };
        let (a, b, hidden) = (ap(Some("alpha"), Some(-70)), ap(Some("Beta"), Some(-40)), ap(None, None));
        for ascending in [true, false] {
            assert_eq!(compare(Col::Ssid, ascending, &a, &hidden), Ordering::Less);
            assert_eq!(compare(Col::Signal, ascending, &hidden, &b), Ordering::Greater);
        }
        assert_eq!(compare(Col::Ssid, true, &a, &b), Ordering::Less);
        assert_eq!(compare(Col::Signal, false, &a, &b), Ordering::Greater);
    }

    #[test]
    fn filters_by_band_and_text() {
        let ctx = egui::Context::default();
        let mut view = WifiView::new(ctx, true);
        let all = view.visible().len();
        assert!(all > 5);
        view.band = Some(Band::G2_4);
        assert!(view.visible().iter().all(|n| n.band == Some(Band::G2_4)));
        view.band = None;
        view.filter = "wpa3".into();
        let wpa3 = view.visible();
        assert!(!wpa3.is_empty() && wpa3.len() < all);
        assert!(wpa3.iter().all(|n| n.security.as_deref().unwrap_or("").contains("WPA3")));
    }
}
