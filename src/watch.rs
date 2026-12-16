//! Watching a range: every device ever seen there, with when it was first
//! and last seen, and a log of what happened (joined for the first time,
//! back online, went offline, another device on its address). Kept per range
//! next to its last scan, and updated after each complete scan.
//!
//! Devices are known by MAC address where there is one, else by IP address.
//! That's what lets an alert tell a device that has never been here before
//! from a phone that was asleep during the last scan.

use std::collections::HashMap;
use std::net::Ipv4Addr;

use crate::history::{self, Change};
use crate::scanner::HostResult;

/// Most events kept per range; older ones are dropped.
const MAX_EVENTS: usize = 500;

/// How often a watched range can be scanned, in minutes.
pub const INTERVALS: [u32; 5] = [1, 5, 15, 30, 60];

#[derive(Clone, Debug, PartialEq)]
pub struct Device {
    pub first_seen: String,
    pub last_seen: String,
    pub online: bool,
    pub ip: Ipv4Addr,
    pub mac: Option<String>,
    pub name: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    /// Seen for the first time.
    Joined,
    /// Seen before, offline last time, answering again.
    Back,
    /// Answered last time, not now.
    Left,
    /// Another network card answering on a known address.
    Replaced,
}

impl EventKind {
    fn code(self) -> &'static str {
        match self {
            EventKind::Joined => "joined",
            EventKind::Back => "back",
            EventKind::Left => "left",
            EventKind::Replaced => "replaced",
        }
    }

    fn from_code(code: &str) -> Option<Self> {
        Some(match code {
            "joined" => EventKind::Joined,
            "back" => EventKind::Back,
            "left" => EventKind::Left,
            "replaced" => EventKind::Replaced,
            _ => return None,
        })
    }

    /// How it reads in the timeline.
    pub fn title(self) -> &'static str {
        match self {
            EventKind::Joined => "New device",
            EventKind::Back => "Back online",
            EventKind::Left => "Went offline",
            EventKind::Replaced => "Different device",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    pub when: String,
    pub kind: EventKind,
    pub ip: Ipv4Addr,
    pub mac: Option<String>,
    /// The device's name, type or MAC: whatever says best what it is.
    pub label: String,
}

impl Event {
    /// Whether this event is worth a notification. New devices and new
    /// hardware on a known address always are; going offline only if asked,
    /// since phones and laptops sleep.
    pub fn alerts(&self, offline_too: bool) -> bool {
        match self.kind {
            EventKind::Joined | EventKind::Replaced => true,
            EventKind::Left => offline_too,
            EventKind::Back => false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Ledger {
    pub devices: HashMap<String, Device>,
    /// Oldest first.
    pub events: Vec<Event>,
}

/// The key a device is remembered by.
pub fn key(ip: Ipv4Addr, mac: Option<&str>) -> String {
    match mac {
        Some(mac) if !mac.is_empty() => mac.to_uppercase(),
        _ => format!("ip:{ip}"),
    }
}

pub fn label(r: &HostResult) -> String {
    r.display_name()
        .or_else(|| Some(r.device_text()).filter(|d| !d.is_empty()))
        .or_else(|| r.mac.clone())
        .unwrap_or_else(|| r.ip.to_string())
}

impl Ledger {
    /// Update from a complete scan whose results were already compared with
    /// the previous scan (`HostResult::change`). The first scan of a range
    /// only learns what's there; later ones log what happened. Returns this
    /// scan's events.
    pub fn record(&mut self, when: &str, results: &[HostResult]) -> Vec<Event> {
        let baseline = self.devices.is_empty();
        let mut events = Vec::new();
        for r in results {
            if r.alive.is_some() {
                let k = key(r.ip, r.mac.as_deref());
                let name = label(r);
                match self.devices.get_mut(&k) {
                    None => {
                        self.devices.insert(
                            k,
                            Device { first_seen: when.into(), last_seen: when.into(), online: true, ip: r.ip, mac: r.mac.clone(), name: name.clone() },
                        );
                        if !baseline {
                            events.push(Event { when: when.into(), kind: EventKind::Joined, ip: r.ip, mac: r.mac.clone(), label: name.clone() });
                        }
                    }
                    Some(d) => {
                        if !d.online {
                            events.push(Event { when: when.into(), kind: EventKind::Back, ip: r.ip, mac: r.mac.clone(), label: name.clone() });
                        }
                        d.online = true;
                        d.last_seen = when.into();
                        d.ip = r.ip;
                        d.name = name.clone();
                        if r.mac.is_some() {
                            d.mac = r.mac.clone();
                        }
                    }
                }
                // A device seen before on another address is still a change here.
                if let Some(Change::MacChanged { .. }) = r.change
                    && !events.iter().any(|e| e.ip == r.ip && e.kind == EventKind::Joined)
                {
                    events.push(Event { when: when.into(), kind: EventKind::Replaced, ip: r.ip, mac: r.mac.clone(), label: name });
                }
            } else if let Some(Change::Gone(seen)) = &r.change {
                let k = key(r.ip, seen.mac.as_deref());
                let name = seen.name.clone().filter(|n| !n.is_empty()).or_else(|| Some(seen.device.clone()).filter(|d| !d.is_empty()));
                let name = name.or_else(|| seen.mac.clone()).unwrap_or_else(|| r.ip.to_string());
                // Unless the device just answered from another address.
                if let Some(d) = self.devices.get_mut(&k).filter(|d| d.ip == r.ip) {
                    d.online = false;
                }
                events.push(Event { when: when.into(), kind: EventKind::Left, ip: r.ip, mac: seen.mac.clone(), label: name });
            }
        }
        self.events.extend(events.iter().cloned());
        let extra = self.events.len().saturating_sub(MAX_EVENTS);
        self.events.drain(..extra);
        events
    }

    /// What's remembered about the device in this row.
    pub fn device(&self, r: &HostResult) -> Option<&Device> {
        self.devices.get(&key(r.ip, r.mac.as_deref()))
    }

    pub fn load(range: &str) -> Ledger {
        let read = |kind| history::side_file(range, kind).and_then(|p| std::fs::read_to_string(p).ok()).unwrap_or_default();
        parse(&read("devices"), &read("events"))
    }

    pub fn save(&self, range: &str) -> Result<(), String> {
        let (devices, events) = serialize(self);
        for (kind, text) in [("devices", devices), ("events", events)] {
            let path = history::side_file(range, kind).ok_or("no settings folder on this system")?;
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            }
            std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
        }
        Ok(())
    }
}

/// The notification for a scan's events, if any of them is worth one:
/// a title and a line saying which devices.
pub fn alert(range: &str, events: &[Event], offline_too: bool) -> Option<(String, String)> {
    let shown: Vec<&Event> = events.iter().filter(|e| e.alerts(offline_too)).collect();
    if shown.is_empty() {
        return None;
    }
    let count = |k: EventKind| shown.iter().filter(|e| e.kind == k).count();
    let plural = |n: usize, one: &str, many: &str| if n == 1 { format!("1 {one}") } else { format!("{n} {many}") };
    let parts: Vec<String> = [
        (count(EventKind::Joined), "new device", "new devices"),
        (count(EventKind::Replaced), "different device", "different devices"),
        (count(EventKind::Left), "device offline", "devices offline"),
    ]
    .into_iter()
    .filter(|(n, ..)| *n > 0)
    .map(|(n, one, many)| plural(n, one, many))
    .collect();
    let title = format!("{} on {range}", parts.join(", "));
    let names: Vec<String> = shown.iter().take(3).map(|e| format!("{} ({})", e.label, e.ip)).collect();
    let more = shown.len().saturating_sub(3);
    let body = if more > 0 { format!("{} and {more} more", names.join(", ")) } else { names.join(", ") };
    Some((title, body))
}

fn field(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

const DEVICES_HEADER: &str = "#happyip-devices 1";
const EVENTS_HEADER: &str = "#happyip-events 1";

fn serialize(l: &Ledger) -> (String, String) {
    let mut devices: Vec<(&String, &Device)> = l.devices.iter().collect();
    devices.sort_by_key(|(_, d)| d.ip);
    let mut d = format!("{DEVICES_HEADER}\n");
    for (k, dev) in devices {
        d.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            field(k),
            field(&dev.first_seen),
            field(&dev.last_seen),
            if dev.online { 1 } else { 0 },
            dev.ip,
            field(dev.mac.as_deref().unwrap_or("")),
            field(&dev.name)
        ));
    }
    let mut e = format!("{EVENTS_HEADER}\n");
    for ev in &l.events {
        e.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\n",
            field(&ev.when),
            ev.kind.code(),
            ev.ip,
            field(ev.mac.as_deref().unwrap_or("")),
            field(&ev.label)
        ));
    }
    (d, e)
}

fn parse(devices: &str, events: &str) -> Ledger {
    let some = |s: &str| (!s.is_empty()).then(|| s.to_string());
    let mut l = Ledger::default();
    let mut lines = devices.lines();
    if lines.next() == Some(DEVICES_HEADER) {
        for line in lines {
            let f: Vec<&str> = line.split('\t').collect();
            let [k, first, last, online, ip, mac, name] = f[..] else { continue };
            let Ok(ip) = ip.parse() else { continue };
            l.devices.insert(
                k.to_string(),
                Device { first_seen: first.into(), last_seen: last.into(), online: online == "1", ip, mac: some(mac), name: name.into() },
            );
        }
    }
    let mut lines = events.lines();
    if lines.next() == Some(EVENTS_HEADER) {
        for line in lines {
            let f: Vec<&str> = line.split('\t').collect();
            let [when, kind, ip, mac, label] = f[..] else { continue };
            let (Some(kind), Ok(ip)) = (EventKind::from_code(kind), ip.parse()) else { continue };
            l.events.push(Event { when: when.into(), kind, ip, mac: some(mac), label: label.into() });
        }
    }
    l
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::AliveBy;

    fn host(last: u8, alive: bool, mac: Option<&str>) -> HostResult {
        let mut r = HostResult::new(Ipv4Addr::new(10, 0, 0, last));
        r.alive = alive.then_some(AliveBy::Ping);
        r.mac = mac.map(str::to_string);
        r.netbios_name = alive.then(|| format!("PC{last}"));
        r
    }

    /// One scan: compare with the previous one as the app does, then record.
    fn scan(ledger: &mut Ledger, previous: &mut Option<history::Snapshot>, when: &str, mut now: Vec<HostResult>) -> Vec<Event> {
        if let Some(p) = previous {
            history::compare(p, &mut now);
        }
        let events = ledger.record(when, &now);
        *previous = Some(history::snapshot(when, &now));
        events
    }

    #[test]
    fn tells_new_devices_from_ones_coming_back() {
        let (mut l, mut prev) = (Ledger::default(), None);
        let a = || host(1, true, Some("aa:00:00:00:00:01"));
        let phone = |alive| host(2, alive, Some("aa:00:00:00:00:02"));

        // The first scan only learns what's there.
        assert!(scan(&mut l, &mut prev, "09:00", vec![a(), phone(true)]).is_empty());
        assert_eq!(l.devices.len(), 2);

        // The phone sleeps: it went offline.
        let ev = scan(&mut l, &mut prev, "09:05", vec![a(), phone(false)]);
        assert_eq!(ev.iter().map(|e| e.kind).collect::<Vec<_>>(), [EventKind::Left]);
        assert_eq!(ev[0].label, "PC2");
        assert!(!l.devices["AA:00:00:00:00:02"].online);

        // It wakes up: back online, not new, and no alert for it.
        let ev = scan(&mut l, &mut prev, "09:10", vec![a(), phone(true)]);
        assert_eq!(ev.iter().map(|e| e.kind).collect::<Vec<_>>(), [EventKind::Back]);
        assert!(!ev[0].alerts(true));
        assert_eq!(l.devices["AA:00:00:00:00:02"].first_seen, "09:00");
        assert_eq!(l.devices["AA:00:00:00:00:02"].last_seen, "09:10");

        // A stranger: new, and worth an alert.
        let ev = scan(&mut l, &mut prev, "09:15", vec![a(), phone(true), host(3, true, Some("bb:00:00:00:00:03"))]);
        assert_eq!(ev.iter().map(|e| e.kind).collect::<Vec<_>>(), [EventKind::Joined]);
        assert!(ev[0].alerts(false));
        assert_eq!(l.events.len(), 3);
    }

    #[test]
    fn other_hardware_on_a_known_address_is_flagged_once() {
        let (mut l, mut prev) = (Ledger::default(), None);
        scan(&mut l, &mut prev, "09:00", vec![host(1, true, Some("aa:00:00:00:00:01"))]);
        let ev = scan(&mut l, &mut prev, "09:05", vec![host(1, true, Some("cc:00:00:00:00:09"))]);
        // Never seen before, on an address another card had: one event, as new.
        assert_eq!(ev.iter().map(|e| e.kind).collect::<Vec<_>>(), [EventKind::Joined]);

        // A known card swapping onto the address: replaced.
        let (mut l, mut prev) = (Ledger::default(), None);
        scan(&mut l, &mut prev, "09:00", vec![host(1, true, Some("aa:00:00:00:00:01")), host(2, true, Some("aa:00:00:00:00:02"))]);
        let ev = scan(&mut l, &mut prev, "09:05", vec![host(1, true, Some("aa:00:00:00:00:02")), host(2, false, None)]);
        assert!(ev.iter().any(|e| e.kind == EventKind::Replaced && e.ip == Ipv4Addr::new(10, 0, 0, 1)));
    }

    #[test]
    fn alert_text_says_what_and_where() {
        let ev = |kind, last: u8, label: &str| Event { when: "09:00".into(), kind, ip: Ipv4Addr::new(10, 0, 0, last), mac: None, label: label.into() };
        let events = [ev(EventKind::Joined, 52, "iphone"), ev(EventKind::Back, 7, "nas"), ev(EventKind::Left, 9, "tv")];
        let (title, body) = alert("10.0.0.0/24", &events, false).unwrap();
        assert_eq!(title, "1 new device on 10.0.0.0/24");
        assert_eq!(body, "iphone (10.0.0.52)");
        let (title, _) = alert("10.0.0.0/24", &events, true).unwrap();
        assert_eq!(title, "1 new device, 1 device offline on 10.0.0.0/24");
        assert_eq!(alert("10.0.0.0/24", &events[1..2], true), None);
        let many: Vec<Event> = (1..=5).map(|i| ev(EventKind::Joined, i, "pc")).collect();
        let (title, body) = alert("r", &many, false).unwrap();
        assert_eq!(title, "5 new devices on r");
        assert!(body.ends_with("and 2 more"), "{body}");
    }

    #[test]
    fn ledger_round_trips_and_ignores_damage() {
        let (mut l, mut prev) = (Ledger::default(), None);
        scan(&mut l, &mut prev, "09:00", vec![host(1, true, Some("aa:00:00:00:00:01")), host(2, true, None)]);
        scan(&mut l, &mut prev, "09:05", vec![host(1, true, Some("aa:00:00:00:00:01")), host(2, false, None), host(3, true, None)]);
        let (d, e) = serialize(&l);
        assert_eq!(parse(&d, &e), l);
        let damaged = format!("{d}junk\nx\ty\n");
        assert_eq!(parse(&damaged, &format!("{e}09:00\tnonsense\t10.0.0.1\t\tx\n")), l);
        assert_eq!(parse("", ""), Ledger::default());
    }
}
