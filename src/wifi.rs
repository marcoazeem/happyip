//! Nearby Wi-Fi networks: one row per access point (BSSID) with its network
//! name, signal, channel, band, channel width, security and Wi-Fi standard.
//!
//! - Windows: the Native Wifi API. `wlanapi.dll` is loaded at run time,
//!   because Windows Server only has it with the Wireless LAN Service
//!   installed and HappyIP must still start there.
//! - macOS: CoreWLAN. macOS only reveals network names and BSSIDs to apps
//!   allowed to use Location Services; without that, the other columns are
//!   still filled in.
//! - Linux: NetworkManager's `nmcli`.

use std::cmp::Ordering;

use crate::identify;

/// Frequency band of an access point.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Band {
    G2_4,
    G5,
    G6,
}

impl Band {
    pub const ALL: [Band; 3] = [Band::G2_4, Band::G5, Band::G6];

    pub fn label(self) -> &'static str {
        match self {
            Band::G2_4 => "2.4 GHz",
            Band::G5 => "5 GHz",
            Band::G6 => "6 GHz",
        }
    }
}

/// The newest 802.11 standard an access point supports.
#[cfg_attr(target_os = "linux", allow(dead_code))] // nmcli doesn't say
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Standard {
    B,
    A,
    G,
    N,
    Ac,
    Ax,
    Be,
}

impl Standard {
    pub fn label(self, band: Option<Band>) -> &'static str {
        match self {
            Standard::A => "802.11a",
            Standard::B => "802.11b",
            Standard::G => "802.11g",
            Standard::N => "Wi-Fi 4 (802.11n)",
            Standard::Ac => "Wi-Fi 5 (802.11ac)",
            Standard::Ax if band == Some(Band::G6) => "Wi-Fi 6E (802.11ax)",
            Standard::Ax => "Wi-Fi 6 (802.11ax)",
            Standard::Be => "Wi-Fi 7 (802.11be)",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct AccessPoint {
    /// None for a hidden network, or when the OS doesn't reveal the name
    /// (macOS without Location access).
    pub ssid: Option<String>,
    /// `AA:BB:CC:DD:EE:FF`.
    pub bssid: Option<String>,
    pub vendor: Option<String>,
    pub signal_dbm: Option<i32>,
    /// Signal quality 0-100, when the OS reports that instead of dBm (Linux).
    pub quality: Option<u8>,
    pub noise_dbm: Option<i32>,
    pub channel: Option<u32>,
    pub band: Option<Band>,
    pub width_mhz: Option<u32>,
    /// e.g. "WPA2/WPA3 Personal", "Open".
    pub security: Option<String>,
    pub standard: Option<Standard>,
    /// This computer is connected to this access point.
    pub connected: bool,
}

impl AccessPoint {
    /// Signal quality 0-100: as reported, or from dBm (-100 dBm = 0,
    /// -50 dBm or stronger = 100, the scale Windows uses).
    pub fn signal_quality(&self) -> Option<u8> {
        self.quality.or_else(|| self.signal_dbm.map(|d| ((d + 100) * 2).clamp(0, 100) as u8))
    }

    pub fn signal_text(&self) -> String {
        match (self.signal_dbm, self.quality) {
            (Some(d), _) => format!("{d} dBm"),
            (None, Some(q)) => format!("{q}%"),
            _ => String::new(),
        }
    }

    pub fn band_text(&self) -> &'static str {
        self.band.map(Band::label).unwrap_or("")
    }

    pub fn width_text(&self) -> String {
        self.width_mhz.map(|w| format!("{w} MHz")).unwrap_or_default()
    }

    pub fn standard_text(&self) -> &'static str {
        self.standard.map(|s| s.label(self.band)).unwrap_or("")
    }

    /// Every value, tab-separated, for copying and filtering.
    pub fn row_text(&self) -> String {
        [
            self.ssid.clone().unwrap_or_default(),
            self.bssid.clone().unwrap_or_default(),
            self.vendor.clone().unwrap_or_default(),
            self.signal_text(),
            self.channel.map(|c| c.to_string()).unwrap_or_default(),
            self.band_text().into(),
            self.width_text(),
            self.security.clone().unwrap_or_default(),
            self.standard_text().into(),
            if self.connected { "connected".into() } else { String::new() },
        ]
        .join("\t")
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct WifiScan {
    /// The Wi-Fi adapter(s) that scanned, e.g. "en0" or "Intel(R) Wi-Fi 6 AX201".
    pub interface: Option<String>,
    pub networks: Vec<AccessPoint>,
    /// The OS withheld network names (macOS) or the whole scan (Windows 11)
    /// because HappyIP isn't allowed to use the location.
    pub location_blocked: bool,
}

/// Scan for nearby access points. Blocks for a few seconds: run it off the
/// UI thread.
pub fn scan() -> Result<WifiScan, String> {
    #[cfg(windows)]
    let scan = win::scan();
    #[cfg(target_os = "macos")]
    let scan = mac::scan();
    #[cfg(target_os = "linux")]
    let scan = nm::scan();
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    let scan: Result<WifiScan, String> = Err("Wi-Fi scanning isn't supported on this system".into());

    scan.map(|mut s| {
        s.networks = finish(s.networks);
        s
    })
}

/// What to tell the user when the location permission blocks the scan, and
/// the label of the button that fixes it.
pub fn location_help() -> (&'static str, &'static str) {
    if cfg!(windows) {
        (
            "Windows only lets desktop apps scan for Wi-Fi networks when they may use your location. Turn on Location services and \"Let desktop apps access your location\", then scan again.",
            "Open Location settings",
        )
    } else {
        (
            "macOS shows Wi-Fi network names and BSSIDs only to apps allowed to use Location Services. Signal, channel and security are listed without it.",
            "Allow Location access…",
        )
    }
}

/// Whether HappyIP may use Location Services (macOS), or None where that
/// can't be told before scanning.
pub fn location_allowed() -> Option<bool> {
    #[cfg(target_os = "macos")]
    return Some(mac::location_allowed());
    #[cfg(not(target_os = "macos"))]
    None
}

/// Ask for Location access (macOS) or open the settings page where it is
/// given. Returns what happened, for the status bar.
pub fn fix_location() -> Result<String, String> {
    #[cfg(target_os = "macos")]
    return mac::request_location();
    #[cfg(windows)]
    return crate::probe::hidden_command("explorer", &["ms-settings:privacy-location"])
        .spawn()
        .map(|_| "Opened Location settings: allow desktop apps to access your location, then scan again".into())
        .map_err(|e| format!("could not open Location settings: {e}"));
    #[cfg(not(any(windows, target_os = "macos")))]
    Err("there is no location setting to change on this system".into())
}

/// Look up vendors, drop duplicate BSSIDs and sort by signal, strongest first.
fn finish(mut networks: Vec<AccessPoint>) -> Vec<AccessPoint> {
    for n in &mut networks {
        // A locally administered BSSID is a virtual access point (one radio
        // serving several networks) or a phone hotspot: no vendor prefix.
        n.vendor = n.bssid.as_deref().filter(|b| !identify::is_randomized_mac(b)).and_then(identify::vendor);
    }
    networks.sort_by(|a, b| by_signal(a, b).then_with(|| a.bssid.cmp(&b.bssid)));
    let mut seen = std::collections::HashSet::new();
    networks.retain(|n| n.bssid.as_ref().is_none_or(|b| seen.insert(b.clone())));
    networks
}

/// Strongest signal first; unknown signal last.
pub fn by_signal(a: &AccessPoint, b: &AccessPoint) -> Ordering {
    match (a.signal_quality(), b.signal_quality()) {
        (Some(x), Some(y)) => y.cmp(&x).then_with(|| b.signal_dbm.cmp(&a.signal_dbm)),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

/// Channel number and band of a centre frequency in MHz.
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub fn channel_for_mhz(mhz: u32) -> Option<(u32, Band)> {
    match mhz {
        2484 => Some((14, Band::G2_4)),
        2412..=2472 => Some(((mhz - 2407) / 5, Band::G2_4)),
        // 6 GHz channel 2 sits just below the rest of the band.
        5935 => Some((2, Band::G6)),
        5955..=7115 => Some(((mhz - 5950) / 5, Band::G6)),
        5150..=5925 => Some(((mhz - 5000) / 5, Band::G5)),
        _ => None,
    }
}

/// A network name from raw SSID bytes; None for a hidden network (empty or
/// all zero bytes).
#[cfg_attr(not(windows), allow(dead_code))]
fn ssid_text(bytes: &[u8]) -> Option<String> {
    if bytes.iter().all(|&b| b == 0) {
        return None;
    }
    Some(String::from_utf8_lossy(bytes).trim_end_matches('\0').to_string())
}

/// What an access point advertises about its security.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Security {
    /// The "privacy" capability bit: some encryption (WEP when nothing else).
    pub privacy: bool,
    /// WPA (version 1) information element.
    pub wpa1: bool,
    /// RSN (WPA2/WPA3) information element.
    pub rsn: bool,
    pub psk: bool,
    pub sae: bool,
    /// 802.1X (Enterprise).
    pub eap: bool,
    /// 802.1X with the 192-bit suite (WPA3 Enterprise 192-bit).
    pub eap_192: bool,
    /// Opportunistic Wireless Encryption (Enhanced Open).
    pub owe: bool,
}

impl Security {
    pub fn label(&self) -> &'static str {
        let (wpa1, rsn) = (self.wpa1, self.rsn);
        if self.eap_192 {
            "WPA3 Enterprise"
        } else if self.eap {
            match (wpa1, rsn) {
                (true, true) => "WPA/WPA2 Enterprise",
                (true, false) => "WPA Enterprise",
                _ => "WPA2 Enterprise",
            }
        } else if self.sae && self.psk {
            "WPA2/WPA3 Personal"
        } else if self.sae {
            "WPA3 Personal"
        } else if self.psk {
            match (wpa1, rsn) {
                (true, true) => "WPA/WPA2 Personal",
                (true, false) => "WPA Personal",
                _ => "WPA2 Personal",
            }
        } else if self.owe {
            "OWE (Enhanced Open)"
        } else if rsn {
            "WPA2"
        } else if wpa1 {
            "WPA"
        } else if self.privacy {
            "WEP"
        } else {
            "Open"
        }
    }
}

/// Security and channel width from an access point's beacon information
/// elements (as Windows hands them over).
#[cfg_attr(not(windows), allow(dead_code))]
pub fn parse_ies(ies: &[u8], privacy: bool) -> (Security, Option<u32>) {
    let mut sec = Security { privacy, ..Default::default() };
    let mut width: Option<u32> = None;
    let mut widen = |w: u32| width = Some(width.map_or(w, |old| old.max(w)));
    let mut rest = ies;
    while let [id, len, tail @ ..] = rest {
        let Some(data) = tail.get(..*len as usize) else { break };
        rest = &tail[*len as usize..];
        match *id {
            // RSN: version, group cipher, pairwise ciphers, then the AKM suites.
            48 => {
                sec.rsn = true;
                for (oui, kind) in akm_suites(data.get(6..).unwrap_or_default()) {
                    if oui != [0x00, 0x0F, 0xAC] {
                        continue;
                    }
                    match kind {
                        1 | 3 | 5 | 13 => sec.eap = true,
                        12 => sec.eap_192 = true,
                        2 | 4 | 6 => sec.psk = true,
                        8 | 9 | 24 | 25 => sec.sae = true,
                        18 => sec.owe = true,
                        _ => {}
                    }
                }
            }
            // Microsoft vendor element type 1: WPA (version 1).
            221 if data.starts_with(&[0x00, 0x50, 0xF2, 0x01]) => {
                sec.wpa1 = true;
                for (oui, kind) in akm_suites(data.get(10..).unwrap_or_default()) {
                    match (oui, kind) {
                        ([0x00, 0x50, 0xF2], 1) => sec.eap = true,
                        ([0x00, 0x50, 0xF2], 2) => sec.psk = true,
                        _ => {}
                    }
                }
            }
            // HT operation: 40 MHz when a secondary channel is in use.
            61 => {
                let info = data.get(1).copied().unwrap_or(0);
                widen(if info & 0x04 != 0 && info & 0x03 != 0 { 40 } else { 20 });
            }
            // VHT operation: channel width and centre frequency segments.
            192 => {
                if let [w, seg0, seg1, ..] = *data {
                    match w {
                        1 if seg1 != 0 && seg0.abs_diff(seg1) == 8 => widen(160),
                        1 => widen(80),
                        2 | 3 => widen(160),
                        _ => {}
                    }
                }
            }
            // Extensions: HE operation (36) and EHT operation (106).
            255 => match data.first() {
                Some(36) => {
                    if let Some(w) = he_6ghz_width(&data[1..]) {
                        widen(w);
                    }
                }
                Some(106) => {
                    // Parameters (1), basic EHT-MCS (4), then the operation info.
                    if data.get(1).is_some_and(|p| p & 0x01 != 0)
                        && let Some(control) = data.get(6)
                    {
                        widen([20, 40, 80, 160, 320].get(usize::from(control & 0x07)).copied().unwrap_or(20));
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
    (sec, width)
}

/// The AKM suites of an RSN or WPA element, starting at its pairwise cipher
/// count: skips the ciphers and returns (OUI, suite type) pairs.
#[cfg_attr(not(windows), allow(dead_code))]
fn akm_suites(data: &[u8]) -> Vec<([u8; 3], u8)> {
    let count = |d: &[u8]| d.get(..2).map(|c| usize::from(u16::from_le_bytes([c[0], c[1]])));
    let Some(pairwise) = count(data) else { return Vec::new() };
    let akm = data.get(2 + 4 * pairwise..).unwrap_or_default();
    let Some(n) = count(akm) else { return Vec::new() };
    akm[2..].chunks_exact(4).take(n).map(|s| ([s[0], s[1], s[2]], s[3])).collect()
}

/// Channel width from the 6 GHz part of an HE operation element.
#[cfg_attr(not(windows), allow(dead_code))]
fn he_6ghz_width(data: &[u8]) -> Option<u32> {
    // Parameters (3 bytes), BSS colour (1), basic HE-MCS (2), then the
    // optional VHT info (3), co-hosted BSSID indicator (1) and 6 GHz info.
    let params = u32::from_le_bytes([*data.first()?, *data.get(1)?, *data.get(2)?, 0]);
    let mut at = 6;
    if params & (1 << 14) != 0 {
        at += 3;
    }
    if params & (1 << 15) != 0 {
        at += 1;
    }
    if params & (1 << 17) == 0 {
        return None;
    }
    let control = data.get(at + 1)?;
    Some([20, 40, 80, 160][usize::from(control & 0x03)])
}

/// Splits a line of `nmcli -t -e yes` output: fields are separated by `:`,
/// and `:` or `\` inside a value are escaped with `\`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn split_terse(line: &str) -> Vec<String> {
    let mut fields = vec![String::new()];
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => fields.last_mut().unwrap().extend(chars.next()),
            ':' => fields.push(String::new()),
            c => fields.last_mut().unwrap().push(c),
        }
    }
    fields
}

/// The fields `nm::scan` asks nmcli for, in this order (BANDWIDTH last, as
/// nmcli before 1.46 doesn't know it).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const NMCLI_FIELDS: &str = "IN-USE,BSSID,SSID,CHAN,FREQ,SIGNAL,SECURITY,WPA-FLAGS,RSN-FLAGS,DEVICE";

/// Access points from `nmcli -t -e yes -f NMCLI_FIELDS[,BANDWIDTH] device wifi list`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_nmcli(text: &str) -> WifiScan {
    let mut devices: Vec<String> = Vec::new();
    let mut networks = Vec::new();
    let number = |s: &str| s.trim().split(' ').next().and_then(|n| n.parse::<u32>().ok());
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let f = split_terse(line);
        if f.len() < 10 {
            continue;
        }
        let value = |i: usize| f.get(i).map(|v| v.trim()).filter(|v| !v.is_empty() && *v != "--");
        let security = value(6).unwrap_or("");
        let flags = format!("{} {}", value(7).unwrap_or(""), value(8).unwrap_or(""));
        let has = |s: &str, word: &str| s.split_whitespace().any(|w| w.eq_ignore_ascii_case(word));
        let eap = has(security, "802.1X") || has(&flags, "802.1X");
        let wpa3 = has(security, "WPA3");
        let wpa2 = has(security, "WPA2");
        let mut sec = Security {
            privacy: has(security, "WEP"),
            wpa1: has(security, "WPA1"),
            rsn: wpa2 || wpa3,
            psk: has(&flags, "psk"),
            sae: has(&flags, "sae"),
            eap,
            eap_192: has(&flags, "suite-b-192"),
            owe: has(&flags, "owe") || has(security, "OWE"),
        };
        // Older nmcli lists no key management flags: go by the names.
        if !(sec.psk || sec.sae || sec.eap || sec.owe) {
            sec.sae = wpa3;
            sec.psk = wpa2 || sec.wpa1;
        }
        let freq = value(4).and_then(number);
        let found = freq.and_then(channel_for_mhz);
        if let Some(d) = value(9).filter(|d| !devices.iter().any(|x| x == d)) {
            devices.push(d.to_string());
        }
        networks.push(AccessPoint {
            ssid: value(2).map(str::to_string),
            bssid: value(1).and_then(crate::probe::normalize_mac),
            quality: value(5).and_then(number).map(|q| q.min(100) as u8),
            channel: value(3).and_then(number).or(found.map(|(c, _)| c)),
            band: found.map(|(_, b)| b),
            width_mhz: value(10).and_then(number),
            security: Some(sec.label().to_string()),
            connected: value(0) == Some("*"),
            ..Default::default()
        });
    }
    WifiScan { interface: (!devices.is_empty()).then(|| devices.join(", ")), networks, location_blocked: false }
}

#[cfg(target_os = "linux")]
mod nm {
    use super::*;
    use std::time::Duration;

    pub fn scan() -> Result<WifiScan, String> {
        let run = |fields: &str| {
            crate::probe::run_hidden_timeout(
                "nmcli",
                &["-t", "-e", "yes", "-f", fields, "device", "wifi", "list", "--rescan", "auto"],
                Duration::from_secs(30),
            )
        };
        let text = run(&format!("{NMCLI_FIELDS},BANDWIDTH")).or_else(|_| run(NMCLI_FIELDS)).map_err(|e| {
            if e.starts_with("could not start") {
                "Wi-Fi scanning needs NetworkManager (the nmcli command), which isn't installed".to_string()
            } else {
                format!("nmcli could not list Wi-Fi networks: {e}")
            }
        })?;
        Ok(parse_nmcli(&text))
    }
}

#[cfg(windows)]
mod win {
    //! The Native Wifi API (wlanapi.dll), Windows Vista and later.

    use super::*;
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use std::time::Duration;

    use crate::probe::format_mac;

    type Handle = *mut c_void;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    /// WLAN_INTERFACE_INFO
    #[repr(C)]
    struct InterfaceInfo {
        guid: Guid,
        description: [u16; 256],
        state: u32,
    }

    /// WLAN_INTERFACE_INFO_LIST (followed by `count` entries).
    #[repr(C)]
    struct InterfaceList {
        count: u32,
        index: u32,
        items: [InterfaceInfo; 1],
    }

    /// DOT11_SSID
    #[repr(C)]
    struct Ssid {
        len: u32,
        bytes: [u8; 32],
    }

    /// WLAN_RATE_SET
    #[repr(C)]
    struct RateSet {
        len: u32,
        rates: [u16; 126],
    }

    /// WLAN_BSS_ENTRY
    #[repr(C)]
    struct BssEntry {
        ssid: Ssid,
        phy_id: u32,
        bssid: [u8; 6],
        bss_type: u32,
        phy_type: u32,
        rssi: i32,
        link_quality: u32,
        in_reg_domain: u8,
        beacon_period: u16,
        timestamp: u64,
        host_timestamp: u64,
        capability: u16,
        center_freq_khz: u32,
        rates: RateSet,
        /// Where the beacon's information elements start, from the start of this entry.
        ie_offset: u32,
        ie_size: u32,
    }

    /// WLAN_BSS_LIST (followed by `count` entries).
    #[repr(C)]
    struct BssList {
        total_size: u32,
        count: u32,
        entries: [BssEntry; 1],
    }

    // The sizes Windows' headers give these structures.
    const _: () = assert!(size_of::<InterfaceInfo>() == 532);
    const _: () = assert!(size_of::<BssEntry>() == 360);
    const _: () = assert!(std::mem::offset_of!(BssList, entries) == 8);

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
        fn LoadLibraryW(name: *const u16) -> Handle;
        fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
        fn FreeLibrary(module: Handle) -> i32;
    }

    type OpenFn = unsafe extern "system" fn(u32, *const c_void, *mut u32, *mut Handle) -> u32;
    type CloseFn = unsafe extern "system" fn(Handle, *mut c_void) -> u32;
    type EnumFn = unsafe extern "system" fn(Handle, *mut c_void, *mut *mut InterfaceList) -> u32;
    type ScanFn = unsafe extern "system" fn(Handle, *const Guid, *const Ssid, *const c_void, *mut c_void) -> u32;
    type BssListFn = unsafe extern "system" fn(Handle, *const Guid, *const Ssid, u32, i32, *mut c_void, *mut *mut BssList) -> u32;
    type QueryFn = unsafe extern "system" fn(Handle, *const Guid, u32, *mut c_void, *mut u32, *mut *mut c_void, *mut u32) -> u32;
    type FreeFn = unsafe extern "system" fn(*mut c_void);

    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;
    const DOT11_BSS_TYPE_ANY: u32 = 3;
    const INTERFACE_CONNECTED: u32 = 1;
    const OPCODE_CURRENT_CONNECTION: u32 = 7;
    /// Where the connected BSSID sits in WLAN_CONNECTION_ATTRIBUTES: after
    /// the state and mode (4 + 4), the profile name (256 UTF-16 units), the
    /// SSID (36) and the BSS type (4).
    const CONNECTION_BSSID_AT: usize = 4 + 4 + 512 + 36 + 4;

    struct Api {
        lib: Handle,
        open: OpenFn,
        close: CloseFn,
        enum_interfaces: EnumFn,
        scan: ScanFn,
        bss_list: BssListFn,
        query: QueryFn,
        free: FreeFn,
    }

    impl Api {
        fn load() -> Result<Api, String> {
            const MISSING: &str = "This PC has no Wi-Fi support (wlanapi.dll is missing; on Windows Server, add the Wireless LAN Service feature)";
            // By full path, so a DLL planted next to HappyIP isn't loaded.
            let mut dir = [0u16; 260];
            let n = unsafe { GetSystemDirectoryW(dir.as_mut_ptr(), dir.len() as u32) } as usize;
            if n == 0 || n >= dir.len() {
                return Err(MISSING.into());
            }
            let path: Vec<u16> = dir[..n].iter().copied().chain("\\wlanapi.dll\0".encode_utf16()).collect();
            let lib = unsafe { LoadLibraryW(path.as_ptr()) };
            if lib.is_null() {
                return Err(MISSING.into());
            }
            let get = |name: &[u8]| {
                let f = unsafe { GetProcAddress(lib, name.as_ptr()) };
                if f.is_null() { Err(MISSING.to_string()) } else { Ok(f) }
            };
            let api = (|| {
                // SAFETY: each pointer is the export of that name, whose
                // signature is the one declared above.
                unsafe {
                    Ok::<_, String>(Api {
                        lib,
                        open: std::mem::transmute::<*mut c_void, OpenFn>(get(b"WlanOpenHandle\0")?),
                        close: std::mem::transmute::<*mut c_void, CloseFn>(get(b"WlanCloseHandle\0")?),
                        enum_interfaces: std::mem::transmute::<*mut c_void, EnumFn>(get(b"WlanEnumInterfaces\0")?),
                        scan: std::mem::transmute::<*mut c_void, ScanFn>(get(b"WlanScan\0")?),
                        bss_list: std::mem::transmute::<*mut c_void, BssListFn>(get(b"WlanGetNetworkBssList\0")?),
                        query: std::mem::transmute::<*mut c_void, QueryFn>(get(b"WlanQueryInterface\0")?),
                        free: std::mem::transmute::<*mut c_void, FreeFn>(get(b"WlanFreeMemory\0")?),
                    })
                }
            })();
            if api.is_err() {
                unsafe { FreeLibrary(lib) };
            }
            api
        }
    }

    impl Drop for Api {
        fn drop(&mut self) {
            unsafe { FreeLibrary(self.lib) };
        }
    }

    fn api_error(what: &str, code: u32) -> String {
        match code {
            ERROR_SERVICE_NOT_ACTIVE => "The WLAN AutoConfig service isn't running, so Windows can't scan for Wi-Fi networks".into(),
            _ => format!("Windows could not {what} (error {code})"),
        }
    }

    pub fn scan() -> Result<WifiScan, String> {
        let api = Api::load()?;
        let mut version = 0u32;
        let mut handle: Handle = null_mut();
        let rc = unsafe { (api.open)(2, null(), &mut version, &mut handle) };
        if rc != 0 {
            return Err(api_error("open the Wi-Fi service", rc));
        }
        let result = scan_with(&api, handle);
        unsafe { (api.close)(handle, null_mut()) };
        result
    }

    fn scan_with(api: &Api, handle: Handle) -> Result<WifiScan, String> {
        let mut list: *mut InterfaceList = null_mut();
        let rc = unsafe { (api.enum_interfaces)(handle, null_mut(), &mut list) };
        if rc != 0 {
            return Err(api_error("list the Wi-Fi adapters", rc));
        }
        // SAFETY: Windows returned a list with `count` entries, freed below.
        let interfaces: Vec<(Guid, String, u32)> = unsafe {
            let first = (&raw const (*list).items).cast::<InterfaceInfo>();
            let items = (0..(*list).count as usize).map(|i| {
                let info = &*first.add(i);
                let len = info.description.iter().position(|&c| c == 0).unwrap_or(info.description.len());
                (info.guid, String::from_utf16_lossy(&info.description[..len]), info.state)
            });
            let items = items.collect();
            (api.free)(list.cast());
            items
        };
        if interfaces.is_empty() {
            return Err("This PC has no Wi-Fi adapter, or it is turned off".into());
        }

        // Ask each adapter for a fresh scan; drivers have 4 seconds to finish.
        let scanning = interfaces.iter().fold(false, |any, (guid, ..)| any | (unsafe { (api.scan)(handle, guid, null(), null(), null_mut()) } == 0));
        if scanning {
            std::thread::sleep(Duration::from_secs(4));
        }

        let mut networks = Vec::new();
        let mut blocked = false;
        let mut failed = None;
        for (guid, _, state) in &interfaces {
            let connected = if *state == INTERFACE_CONNECTED { connected_bssid(api, handle, guid) } else { None };
            let mut bss: *mut BssList = null_mut();
            match unsafe { (api.bss_list)(handle, guid, null(), DOT11_BSS_TYPE_ANY, 0, null_mut(), &mut bss) } {
                0 => {}
                // Windows 11 24H2 and later: no location permission.
                ERROR_ACCESS_DENIED => {
                    blocked = true;
                    continue;
                }
                code => {
                    failed = Some(code);
                    continue;
                }
            }
            // SAFETY: a list with `count` entries, each `ie_size` bytes of
            // elements at `ie_offset` from its start; freed below.
            unsafe {
                let first = (&raw const (*bss).entries).cast::<BssEntry>();
                for i in 0..(*bss).count as usize {
                    networks.push(access_point(first.add(i), connected.as_deref()));
                }
                (api.free)(bss.cast());
            }
        }
        if networks.is_empty()
            && !blocked
            && let Some(code) = failed
        {
            return Err(api_error("list the Wi-Fi networks", code));
        }
        let names: Vec<String> = interfaces.into_iter().map(|(_, name, _)| name).filter(|n| !n.is_empty()).collect();
        Ok(WifiScan {
            interface: (!names.is_empty()).then(|| names.join(", ")),
            location_blocked: blocked && networks.is_empty(),
            networks,
        })
    }

    /// # Safety
    /// `entry` points to an entry of a list from WlanGetNetworkBssList.
    unsafe fn access_point(entry: *const BssEntry, connected: Option<&str>) -> AccessPoint {
        let e = unsafe { &*entry };
        let ies = if e.ie_size == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(entry.cast::<u8>().add(e.ie_offset as usize), e.ie_size as usize) }
        };
        let (security, width) = parse_ies(ies, e.capability & 0x0010 != 0);
        let found = channel_for_mhz(e.center_freq_khz / 1000);
        let bssid = format_mac(&e.bssid);
        AccessPoint {
            ssid: ssid_text(&e.ssid.bytes[..(e.ssid.len as usize).min(32)]),
            connected: connected == Some(bssid.as_str()),
            bssid: Some(bssid),
            signal_dbm: Some(e.rssi),
            channel: found.map(|(c, _)| c),
            band: found.map(|(_, b)| b),
            // Beacons without HT/VHT/HE elements are plain 20 MHz.
            width_mhz: width.or((!ies.is_empty()).then_some(20)),
            security: Some(security.label().into()),
            standard: match e.phy_type {
                4 => Some(Standard::A),
                5 => Some(Standard::B),
                6 => Some(Standard::G),
                7 => Some(Standard::N),
                8 => Some(Standard::Ac),
                10 => Some(Standard::Ax),
                11 => Some(Standard::Be),
                _ => None,
            },
            ..Default::default()
        }
    }

    fn connected_bssid(api: &Api, handle: Handle, guid: &Guid) -> Option<String> {
        let mut size = 0u32;
        let mut data: *mut c_void = null_mut();
        let rc = unsafe { (api.query)(handle, guid, OPCODE_CURRENT_CONNECTION, null_mut(), &mut size, &mut data, null_mut()) };
        if rc != 0 || data.is_null() {
            return None;
        }
        let bssid = (size as usize >= CONNECTION_BSSID_AT + 6).then(|| {
            let mut b = [0u8; 6];
            // SAFETY: `size` bytes were returned.
            unsafe { std::ptr::copy_nonoverlapping(data.cast::<u8>().add(CONNECTION_BSSID_AT), b.as_mut_ptr(), 6) };
            format_mac(&b)
        });
        unsafe { (api.free)(data) };
        bssid
    }
}

#[cfg(target_os = "macos")]
mod mac {
    //! CoreWLAN and CoreLocation, called through the Objective-C runtime.

    use super::*;
    use std::ffi::{CStr, c_char, c_void};
    use std::ptr::null_mut;
    use std::sync::atomic::{AtomicPtr, Ordering as AtomicOrdering};

    use crate::probe::normalize_mac;

    type Id = *mut c_void;
    type Sel = *const c_void;

    #[repr(C)]
    struct Class {
        _opaque: [u8; 0],
    }

    #[link(name = "objc")]
    unsafe extern "C" {
        fn sel_registerName(name: *const c_char) -> Sel;
        fn objc_msgSend();
        fn objc_autoreleasePoolPush() -> *mut c_void;
        fn objc_autoreleasePoolPop(pool: *mut c_void);
    }

    #[link(name = "Foundation", kind = "framework")]
    unsafe extern "C" {}

    #[link(name = "CoreWLAN", kind = "framework")]
    unsafe extern "C" {
        #[link_name = "OBJC_CLASS_$_CWWiFiClient"]
        static WIFI_CLIENT: Class;
    }

    #[link(name = "CoreLocation", kind = "framework")]
    unsafe extern "C" {
        #[link_name = "OBJC_CLASS_$_CLLocationManager"]
        static LOCATION_MANAGER: Class;
    }

    fn class(c: &'static Class) -> Id {
        (c as *const Class).cast_mut().cast()
    }

    fn sel(name: &CStr) -> Sel {
        unsafe { sel_registerName(name.as_ptr()) }
    }

    // Typed views of objc_msgSend, one per method signature used below.
    // Messages to nil return nil / 0, so a missing object needs no check.

    /// A method returning an object (or nothing).
    fn obj(receiver: Id, name: &CStr) -> Id {
        let f: unsafe extern "C" fn(Id, Sel) -> Id = unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
        unsafe { f(receiver, sel(name)) }
    }

    /// A method returning NSInteger / NSUInteger.
    fn int(receiver: Id, name: &CStr) -> isize {
        let f: unsafe extern "C" fn(Id, Sel) -> isize = unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
        unsafe { f(receiver, sel(name)) }
    }

    /// A method returning a C `int` (CLAuthorizationStatus).
    fn int32(receiver: Id, name: &CStr) -> i32 {
        let f: unsafe extern "C" fn(Id, Sel) -> i32 = unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
        unsafe { f(receiver, sel(name)) }
    }

    /// A method returning BOOL.
    fn boolean(receiver: Id, name: &CStr) -> bool {
        let f: unsafe extern "C" fn(Id, Sel) -> i8 = unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
        unsafe { f(receiver, sel(name)) != 0 }
    }

    /// A method taking an NSInteger and returning BOOL (`supportsSecurity:`).
    fn supports(receiver: Id, name: &CStr, value: isize) -> bool {
        let f: unsafe extern "C" fn(Id, Sel, isize) -> i8 = unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
        unsafe { f(receiver, sel(name), value) != 0 }
    }

    fn object_at(array: Id, index: usize) -> Id {
        let f: unsafe extern "C" fn(Id, Sel, usize) -> Id = unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
        unsafe { f(array, sel(c"objectAtIndex:"), index) }
    }

    /// `-[CWInterface scanForNetworksWithName:nil error:]`
    fn scan_networks(interface: Id, error: &mut Id) -> Id {
        let f: unsafe extern "C" fn(Id, Sel, Id, *mut Id) -> Id = unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
        unsafe { f(interface, sel(c"scanForNetworksWithName:error:"), null_mut(), error) }
    }

    /// An NSString's text.
    fn string(s: Id) -> Option<String> {
        let f: unsafe extern "C" fn(Id, Sel) -> *const c_char = unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
        let p = unsafe { f(s, sel(c"UTF8String")) };
        (!p.is_null()).then(|| unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()).filter(|s| !s.is_empty())
    }

    pub fn scan() -> Result<WifiScan, String> {
        let pool = unsafe { objc_autoreleasePoolPush() };
        let result = scan_in_pool();
        unsafe { objc_autoreleasePoolPop(pool) };
        result
    }

    /// Security from `-[CWNetwork supportsSecurity:]`. That answers "could
    /// this Mac join with this type", so every WPA2 network also "supports"
    /// WPA/WPA2 mixed, Personal and WPA3 transition (3, 5, 13); only the
    /// specific types tell networks apart.
    fn security(network: Id) -> Option<String> {
        let s = |v: isize| supports(network, c"supportsSecurity:", v);
        let sec = Security {
            privacy: s(1) || s(6),
            wpa1: s(2) || s(7),
            rsn: s(4) || s(9) || s(11) || s(12),
            psk: s(2) || s(4),
            sae: s(11),
            eap: s(7) || s(9),
            eap_192: s(12),
            owe: s(14),
        };
        (sec != Security::default() || s(0)).then(|| sec.label().to_string())
    }

    /// CWPHYMode values, newest first.
    const STANDARDS: [(isize, Standard); 7] =
        [(7, Standard::Be), (6, Standard::Ax), (5, Standard::Ac), (4, Standard::N), (3, Standard::G), (1, Standard::A), (2, Standard::B)];

    fn scan_in_pool() -> Result<WifiScan, String> {
        let client = obj(class(unsafe { &WIFI_CLIENT }), c"sharedWiFiClient");
        let interface = obj(client, c"interface");
        if interface.is_null() {
            return Err("This Mac has no Wi-Fi interface".into());
        }
        if !boolean(interface, c"powerOn") {
            return Err("Wi-Fi is turned off".into());
        }
        let name = string(obj(interface, c"interfaceName"));
        let current_bssid = string(obj(interface, c"bssid")).and_then(|b| normalize_mac(&b));

        let mut error: Id = null_mut();
        let set = scan_networks(interface, &mut error);
        if set.is_null() {
            let why = string(obj(error, c"localizedDescription")).unwrap_or_else(|| "unknown error".into());
            return Err(format!("The Wi-Fi scan failed: {why}"));
        }
        let all = obj(set, c"allObjects");
        let networks: Vec<AccessPoint> = (0..int(all, c"count").max(0) as usize)
            .map(|i| {
                let n = object_at(all, i);
                let channel = obj(n, c"wlanChannel");
                let band = match int(channel, c"channelBand") {
                    1 => Some(Band::G2_4),
                    2 => Some(Band::G5),
                    3 => Some(Band::G6),
                    _ => None,
                };
                let bssid = string(obj(n, c"bssid")).and_then(|b| normalize_mac(&b));
                let rssi = int(n, c"rssiValue");
                let noise = int(n, c"noiseMeasurement");
                AccessPoint {
                    ssid: string(obj(n, c"ssid")),
                    connected: bssid.is_some() && bssid == current_bssid,
                    bssid,
                    signal_dbm: (rssi < 0).then_some(rssi as i32),
                    noise_dbm: (noise < 0).then_some(noise as i32),
                    channel: u32::try_from(int(channel, c"channelNumber")).ok().filter(|&c| c > 0),
                    band,
                    width_mhz: match int(channel, c"channelWidth") {
                        1 => Some(20),
                        2 => Some(40),
                        3 => Some(80),
                        4 => Some(160),
                        5 => Some(320),
                        _ => None,
                    },
                    security: security(n),
                    standard: STANDARDS.iter().find(|(v, _)| supports(n, c"supportsPHYMode:", *v)).map(|(_, s)| *s),
                    ..Default::default()
                }
            })
            .collect();
        let names_hidden = !networks.is_empty() && networks.iter().all(|n| n.ssid.is_none() && n.bssid.is_none());
        Ok(WifiScan { interface: name, location_blocked: names_hidden && !location_allowed(), networks })
    }

    const NOT_DETERMINED: i32 = 0;
    const AUTHORIZED_ALWAYS: i32 = 3;
    const AUTHORIZED_WHEN_IN_USE: i32 = 4;

    fn location_status() -> i32 {
        int32(class(unsafe { &LOCATION_MANAGER }), c"authorizationStatus")
    }

    pub fn location_allowed() -> bool {
        matches!(location_status(), AUTHORIZED_ALWAYS | AUTHORIZED_WHEN_IN_USE)
    }

    /// Kept for the life of the app: the permission prompt goes away when
    /// the manager that asked is released.
    static MANAGER: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

    const LOCATION_SETTINGS: &str = "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices";

    /// Call on the main thread.
    pub fn request_location() -> Result<String, String> {
        let manager_class = class(unsafe { &LOCATION_MANAGER });
        if boolean(manager_class, c"locationServicesEnabled") && location_status() == NOT_DETERMINED {
            let mut manager = MANAGER.load(AtomicOrdering::Acquire);
            if manager.is_null() {
                manager = obj(obj(manager_class, c"alloc"), c"init");
                MANAGER.store(manager, AtomicOrdering::Release);
            }
            obj(manager, c"requestWhenInUseAuthorization");
            return Ok("macOS will ask whether HappyIP may use your location; the list refreshes once you allow it".into());
        }
        if location_allowed() {
            return Ok("HappyIP may use your location; scanning again".into());
        }
        std::process::Command::new("/usr/bin/open")
            .arg(LOCATION_SETTINGS)
            .spawn()
            .map(|_| "Opened Location Services settings: turn them on and allow HappyIP; the list refreshes once you do".into())
            .map_err(|e| format!("could not open System Settings: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channels_and_bands_from_frequency() {
        assert_eq!(channel_for_mhz(2412), Some((1, Band::G2_4)));
        assert_eq!(channel_for_mhz(2437), Some((6, Band::G2_4)));
        assert_eq!(channel_for_mhz(2484), Some((14, Band::G2_4)));
        assert_eq!(channel_for_mhz(5180), Some((36, Band::G5)));
        assert_eq!(channel_for_mhz(5825), Some((165, Band::G5)));
        assert_eq!(channel_for_mhz(5935), Some((2, Band::G6)));
        assert_eq!(channel_for_mhz(5955), Some((1, Band::G6)));
        assert_eq!(channel_for_mhz(6415), Some((93, Band::G6)));
        assert_eq!(channel_for_mhz(0), None);
        assert_eq!(channel_for_mhz(60_480), None);
    }

    /// An RSN element with CCMP and the given AKM suite types.
    fn rsn(akms: &[u8]) -> Vec<u8> {
        let mut data = vec![1, 0, 0x00, 0x0F, 0xAC, 4, 1, 0, 0x00, 0x0F, 0xAC, 4, akms.len() as u8, 0];
        for &a in akms {
            data.extend([0x00, 0x0F, 0xAC, a]);
        }
        data.extend([0x0C, 0x00]); // RSN capabilities
        let mut ie = vec![48, data.len() as u8];
        ie.extend(data);
        ie
    }

    fn wpa1(akm: u8) -> Vec<u8> {
        let data = [0x00, 0x50, 0xF2, 0x01, 1, 0, 0x00, 0x50, 0xF2, 2, 1, 0, 0x00, 0x50, 0xF2, 2, 1, 0, 0x00, 0x50, 0xF2, akm];
        let mut ie = vec![221, data.len() as u8];
        ie.extend(data);
        ie
    }

    #[test]
    fn security_from_information_elements() {
        let label = |ies: &[u8], privacy| parse_ies(ies, privacy).0.label();
        assert_eq!(label(&[], false), "Open");
        assert_eq!(label(&[], true), "WEP");
        assert_eq!(label(&rsn(&[2]), true), "WPA2 Personal");
        assert_eq!(label(&rsn(&[8]), true), "WPA3 Personal");
        assert_eq!(label(&rsn(&[2, 8]), true), "WPA2/WPA3 Personal");
        assert_eq!(label(&rsn(&[1]), true), "WPA2 Enterprise");
        assert_eq!(label(&rsn(&[12]), true), "WPA3 Enterprise");
        assert_eq!(label(&rsn(&[18]), true), "OWE (Enhanced Open)");
        assert_eq!(label(&wpa1(2), true), "WPA Personal");
        assert_eq!(label(&[wpa1(2), rsn(&[2])].concat(), true), "WPA/WPA2 Personal");
        assert_eq!(label(&[wpa1(1), rsn(&[1])].concat(), true), "WPA/WPA2 Enterprise");
    }

    #[test]
    fn channel_width_from_information_elements() {
        let width = |ies: &[u8]| parse_ies(ies, false).1;
        assert_eq!(width(&[]), None);
        // HT operation: primary 36, secondary above, 40 MHz allowed.
        assert_eq!(width(&[61, 22, 36, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), Some(40));
        assert_eq!(width(&[61, 22, 6, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), Some(20));
        // VHT operation: 80 MHz, 160 MHz (as 80 + 8 apart), and the old 160 code.
        let ht40 = [61, 22, 36, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(width(&[&ht40[..], &[192, 5, 1, 42, 0, 0, 0]].concat()), Some(80));
        assert_eq!(width(&[&ht40[..], &[192, 5, 1, 42, 50, 0, 0]].concat()), Some(160));
        assert_eq!(width(&[192, 5, 2, 50, 0, 0, 0]), Some(160));
        // HE operation with 6 GHz info (bit 17 set): primary, control = 160 MHz.
        assert_eq!(width(&[255, 12, 36, 0x00, 0x00, 0x02, 0x01, 0xFC, 0xFF, 37, 0x03, 39, 47, 0]), Some(160));
        // EHT operation with info present: 320 MHz.
        assert_eq!(width(&[255, 9, 106, 0x01, 0, 0, 0, 0, 0x04, 31, 63]), Some(320));
    }

    #[test]
    fn broken_elements_are_ignored() {
        // Length past the end, a truncated RSN, and an AKM count that lies.
        assert_eq!(parse_ies(&[48, 40, 1, 0], true).0.label(), "WEP");
        assert_eq!(parse_ies(&[48, 2, 1, 0], true).0.label(), "WPA2");
        assert_eq!(parse_ies(&[48, 10, 1, 0, 0, 0x0F, 0xAC, 4, 0, 0, 9, 0], true).0.label(), "WPA2");
        assert_eq!(parse_ies(&[61], false), (Security::default(), None));
    }

    #[test]
    fn hidden_and_odd_network_names() {
        assert_eq!(ssid_text(&[]), None);
        assert_eq!(ssid_text(&[0, 0, 0]), None);
        assert_eq!(ssid_text(b"Corp-Office").as_deref(), Some("Corp-Office"));
        assert_eq!(ssid_text("Café ☕".as_bytes()).as_deref(), Some("Café ☕"));
        assert_eq!(ssid_text(&[0x41, 0xFF]).as_deref(), Some("A\u{FFFD}"));
    }

    #[test]
    fn nmcli_terse_output() {
        assert_eq!(split_terse(r"a:b\:c:d\\e:"), ["a", "b:c", r"d\e", ""]);
        let text = concat!(
            r"*:AA\:BB\:CC\:00\:11\:22:Home\: 5G:36:5180 MHz:74:WPA2 WPA3:(none):pair_ccmp group_ccmp psk sae:wlp2s0:80 MHz",
            "\n",
            r" :00\:15\:6D\:01\:02\:03::6:2437 MHz:40:WPA1 WPA2 802.1X:pair_tkip group_tkip 802.1X:pair_ccmp group_ccmp 802.1X:wlp2s0:20 MHz",
            "\n",
            r" :00\:15\:6D\:01\:02\:04:Cafe:11:2462 MHz:12:::(none):wlp2s0:20 MHz",
            "\n",
            // Old nmcli: no BANDWIDTH column, no AKM flags.
            r" :00\:15\:6D\:01\:02\:05:Old:1:2412 MHz:55:WPA2:(none):(none):wlp2s0",
            "\n",
        );
        let scan = parse_nmcli(text);
        assert_eq!(scan.interface.as_deref(), Some("wlp2s0"));
        let [home, hidden, cafe, old] = &scan.networks[..] else { panic!("{:?}", scan.networks) };
        assert_eq!(home.ssid.as_deref(), Some("Home: 5G"));
        assert_eq!(home.bssid.as_deref(), Some("AA:BB:CC:00:11:22"));
        assert!(home.connected);
        assert_eq!((home.channel, home.band, home.width_mhz), (Some(36), Some(Band::G5), Some(80)));
        assert_eq!(home.security.as_deref(), Some("WPA2/WPA3 Personal"));
        assert_eq!((home.quality, home.signal_dbm), (Some(74), None));
        assert_eq!(home.signal_text(), "74%");
        assert_eq!(hidden.ssid, None);
        assert!(!hidden.connected);
        assert_eq!(hidden.security.as_deref(), Some("WPA/WPA2 Enterprise"));
        assert_eq!(cafe.security.as_deref(), Some("Open"));
        assert_eq!(old.security.as_deref(), Some("WPA2 Personal"));
        assert_eq!(old.width_mhz, None);
    }

    #[test]
    fn finishing_adds_vendors_dedups_and_sorts() {
        let ap = |bssid: &str, dbm: i32| AccessPoint { bssid: Some(bssid.into()), signal_dbm: Some(dbm), ..Default::default() };
        let out = finish(vec![ap("00:15:6D:00:00:01", -80), ap("02:15:6D:00:00:02", -40), ap("00:15:6D:00:00:01", -80), AccessPoint::default()]);
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].bssid.as_deref(), Some("02:15:6D:00:00:02"));
        // Virtual access points (locally administered BSSIDs) have no vendor.
        assert_eq!(out[0].vendor, None);
        assert_eq!(out[1].vendor.as_deref(), Some("Ubiquiti Inc"));
        assert_eq!(out[2].bssid, None);
    }

    #[test]
    fn signal_quality_scale() {
        let dbm = |d| AccessPoint { signal_dbm: Some(d), ..Default::default() }.signal_quality();
        assert_eq!(dbm(-40), Some(100));
        assert_eq!(dbm(-50), Some(100));
        assert_eq!(dbm(-75), Some(50));
        assert_eq!(dbm(-100), Some(0));
        assert_eq!(dbm(-110), Some(0));
        assert_eq!(AccessPoint::default().signal_quality(), None);
    }

    #[test]
    fn standards_name_6ghz_as_6e() {
        assert_eq!(Standard::Ax.label(Some(Band::G5)), "Wi-Fi 6 (802.11ax)");
        assert_eq!(Standard::Ax.label(Some(Band::G6)), "Wi-Fi 6E (802.11ax)");
        assert!(Standard::Be > Standard::Ax && Standard::N > Standard::G);
    }
}
