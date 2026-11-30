//! The information elements that access points send in their beacons and probe responses.
//!
//! Anybody nearby can send anything. An element that is malformed is the same as none, and the list ends
//! before the first that is cut off. The layouts are those of IEEE 802.11-2024, 9.4.2.

use wl_nl80211::{Ieee80211AkmSuite, Ieee80211ElementBuffer, Ieee80211ElementRsn};

use super::channel::Band;
use super::{Generation, Roaming};

const SSID: u16 = 0;
const COUNTRY: u16 = 7;
const BSS_LOAD: u16 = 11;
const HT_CAPABILITIES: u16 = 45;
const RSN: u16 = 48;
const MOBILITY_DOMAIN: u16 = 54;
const HT_OPERATION: u16 = 61;
const RM_ENABLED_CAPABILITIES: u16 = 70;
const EXTENDED_CAPABILITIES: u16 = 127;
const VHT_CAPABILITIES: u16 = 191;
const VHT_OPERATION: u16 = 192;
const VENDOR: u16 = 221;
const HE_CAPABILITIES: u16 = extended(35);
const HE_OPERATION: u16 = extended(36);
const EHT_OPERATION: u16 = extended(106);
const EHT_CAPABILITIES: u16 = extended(108);

/// Vendor elements of the WiFi Alliance (and Microsoft, for the first) that hold the same as [`RSN`]:
/// WPA, and what access points offer to clients that know WPA3 better than older ones do.
const WPA: [u8; 4] = [0x00, 0x50, 0xf2, 0x01];
const RSN_OVERRIDES: [[u8; 4]; 2] = [[0x50, 0x6f, 0x9a, 0x29], [0x50, 0x6f, 0x9a, 0x2a]];

/// The number that this module uses for an element with the ID 255 and another ID in its body.
const fn extended(id: u8) -> u16 {
    256 + id as u16
}

/// The information elements of an access point.
#[derive(Debug, Clone, Copy)]
pub(super) struct Elements<'a> {
    /// Those of the newest beacon or probe response.
    pub newer: &'a [u8],
    /// Those of the other one. They can have what `newer` does not.
    pub older: &'a [u8],
}

impl<'a> Elements<'a> {
    fn iter(self) -> impl Iterator<Item = (u16, &'a [u8])> {
        split(self.newer).chain(split(self.older))
    }

    fn bodies(self, id: u16) -> impl Iterator<Item = &'a [u8]> {
        self.iter()
            .filter_map(move |(other, body)| (other == id).then_some(body))
    }

    fn has(self, id: u16) -> bool {
        self.bodies(id).next().is_some()
    }

    fn vendor(self, kind: [u8; 4]) -> impl Iterator<Item = &'a [u8]> {
        self.bodies(VENDOR)
            .filter_map(move |body| body.strip_prefix(&kind))
    }

    /// The name of the network. `None` if it is hidden.
    pub(super) fn ssid(self) -> Option<String> {
        self.bodies(SSID).find_map(ssid_text)
    }

    /// The country that the access point says it is in.
    pub(super) fn country(self) -> Option<String> {
        self.bodies(COUNTRY).find_map(|body| {
            let code = body.get(..2)?;
            let text = std::str::from_utf8(code).ok()?;
            text.bytes()
                .all(|letter| letter.is_ascii_alphanumeric())
                .then(|| text.to_owned())
        })
    }

    /// The number of clients, and the percentage of time during which the channel is busy.
    pub(super) fn load(self) -> Option<(u16, f64)> {
        self.bodies(BSS_LOAD).find_map(|body| {
            let [low, high, busy, ..] = body else {
                return None;
            };
            let percent = f64::from(*busy) * 100.0 / 255.0;
            Some((
                u16::from_le_bytes([*low, *high]),
                (percent * 10.0).round() / 10.0,
            ))
        })
    }

    /// The newest generation of WiFi that the access point knows.
    pub(super) fn generation(self, band: Option<Band>) -> Option<Generation> {
        let newest = if self.has(EHT_CAPABILITIES) {
            Generation::Wifi7
        } else if self.has(HE_CAPABILITIES) && band == Some(Band::Ghz6) {
            Generation::Wifi6e
        } else if self.has(HE_CAPABILITIES) {
            Generation::Wifi6
        } else if self.has(VHT_CAPABILITIES) && band == Some(Band::Ghz5) {
            // At 2.4 GHz, these are an extension of some vendors.
            Generation::Wifi5
        } else if self.has(HT_CAPABILITIES) {
            Generation::Wifi4
        } else {
            self.iter().next()?;
            Generation::Legacy
        };
        Some(newest)
    }

    /// How wide the access point's channel is. 80 + 80 MHz count as 160 MHz.
    pub(super) fn width_mhz(self, band: Option<Band>) -> Option<u32> {
        let six = band == Some(Band::Ghz6);
        self.bodies(EHT_OPERATION)
            .find_map(eht_width_mhz)
            .or_else(|| {
                let mut operations = self.bodies(HE_OPERATION).filter(|_| six);
                operations.find_map(he_width_mhz)
            })
            .or_else(|| self.vht_width_mhz(band))
            .or_else(|| self.bodies(HT_OPERATION).find_map(ht_width_mhz))
            // Before WiFi 4, there were no other widths.
            .or_else(|| {
                let older = matches!(band, Some(Band::Ghz2 | Band::Ghz5));
                (older && self.iter().next().is_some()).then_some(20)
            })
    }

    /// `None` if the channel is narrower than 80 MHz.
    fn vht_width_mhz(self, band: Option<Band>) -> Option<u32> {
        // At 2.4 GHz, there is no place for such channels.
        if band == Some(Band::Ghz2) {
            return None;
        }
        let ht_center = self.bodies(HT_OPERATION).find_map(ht_second_center);
        self.bodies(VHT_OPERATION).find_map(|body| {
            let [width, first, second, ..] = body else {
                return None;
            };
            // Some access points give the center of the whole channel only in the older element.
            let second = match *second {
                0 => ht_center.unwrap_or(0),
                second => second,
            };
            match *width {
                1 if second != 0 && matches!(first.abs_diff(second), 8 | 17..) => Some(160),
                1 => Some(80),
                2 | 3 => Some(160),
                _ => None,
            }
        })
    }

    /// How clients can join, such as `WPA3-SAE`. Empty if that is not known.
    ///
    /// `private` tells whether the access point encrypts. With elements for neither WPA nor newer, that is
    /// WEP.
    pub(super) fn security(self, private: Option<bool>) -> Vec<String> {
        let rsn = self.bodies(RSN).chain(
            RSN_OVERRIDES
                .into_iter()
                .flat_map(move |kind| self.vendor(kind)),
        );
        let mut found = Vec::new();
        for name in rsn
            .flat_map(|body| akm_names(body, "RSN"))
            .chain(self.vendor(WPA).flat_map(|body| akm_names(body, "WPA")))
        {
            if !found.contains(&name) {
                found.push(name);
            }
        }
        if found.is_empty() {
            found.extend(private.map(|private| if private { "WEP" } else { "open" }.to_owned()));
        }
        found
    }

    /// What helps clients to change to another access point.
    pub(super) fn roaming(self) -> Roaming {
        let bit = |id, octet: usize, bit: u8| {
            self.bodies(id)
                .any(|body| body.get(octet).is_some_and(|byte| byte & (1 << bit) != 0))
        };
        Roaming {
            neighbor_reports: bit(RM_ENABLED_CAPABILITIES, 0, 1),
            bss_transition: bit(EXTENDED_CAPABILITIES, 2, 3),
            mobility_domain: self.bodies(MOBILITY_DOMAIN).find_map(|body| {
                let [low, high, ..] = body else { return None };
                Some(u16::from_le_bytes([*low, *high]))
            }),
        }
    }
}

/// The elements in some bytes, with their numbers.
fn split(mut bytes: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        loop {
            let (header, body) = Ieee80211ElementBuffer::split(bytes).ok()?;
            bytes = bytes.get(header.buffer_len()..)?;
            match (header.element_id, body) {
                (255, []) => {}
                (255, [id, body @ ..]) => return Some((extended(*id), body)),
                (id, body) => return Some((u16::from(id), body)),
            }
        }
    })
}

/// The name of a network, with replacement characters for what is not UTF-8. `None` if it is hidden, which
/// means that it is empty or all zero.
pub(super) fn ssid_text(bytes: &[u8]) -> Option<String> {
    bytes
        .iter()
        .any(|byte| *byte != 0)
        .then(|| String::from_utf8_lossy(bytes).into_owned())
}

fn eht_width_mhz(body: &[u8]) -> Option<u32> {
    let [parameters, _, _, _, _, control, ..] = body else {
        return None;
    };
    match (parameters & 1, control & 7) {
        (1, 0) => Some(20),
        (1, 1) => Some(40),
        (1, 2) => Some(80),
        (1, 3) => Some(160),
        (1, 4) => Some(320),
        _ => None,
    }
}

/// The width in the part for 6 GHz.
fn he_width_mhz(body: &[u8]) -> Option<u32> {
    let [first, second, third, _color, _, _, optional @ ..] = body else {
        return None;
    };
    let parameters = u32::from_le_bytes([*first, *second, *third, 0]);
    let has = |bit: u32| parameters & (1 << bit) != 0;
    // Optional parts for 5 GHz and for networks with several BSSIDs come before.
    let skipped = if has(14) { 3 } else { 0 } + usize::from(has(15));
    let [_primary, control, ..] = optional.get(skipped..).filter(|_| has(17))? else {
        return None;
    };
    match control & 3 {
        0 => Some(20),
        1 => Some(40),
        2 => Some(80),
        _ => Some(160),
    }
}

fn ht_width_mhz(body: &[u8]) -> Option<u32> {
    let [_primary, parameters, ..] = body else {
        return None;
    };
    // A second channel above or below, and the permission to use it.
    Some(match parameters & 7 {
        5 | 7 => 40,
        _ => 20,
    })
}

/// The center of the second half of a 160 MHz channel.
fn ht_second_center(body: &[u8]) -> Option<u8> {
    let [_primary, _, low, high, ..] = body else {
        return None;
    };
    Some((u16::from_le_bytes([*low, *high]) >> 5).to_le_bytes()[0])
}

/// The names of the ways to authenticate in an RSN element, or `unknown` if there are none.
fn akm_names(body: &[u8], unknown: &str) -> Vec<String> {
    let suites = Ieee80211ElementRsn::parse(body).map(|rsn| rsn.akm_suits);
    match suites.as_deref() {
        Ok([]) | Err(_) => vec![unknown.to_owned()],
        Ok(suites) => suites.iter().copied().map(akm_name).collect(),
    }
}

fn akm_name(suite: Ieee80211AkmSuite) -> String {
    use Ieee80211AkmSuite as Akm;
    let name = match suite {
        Akm::Ieee8021x => "WPA2-EAP",
        Akm::Psk => "WPA2-PSK",
        Akm::FtIeee8021x => "WPA2-FT-EAP",
        Akm::FtPsk => "WPA2-FT-PSK",
        Akm::Ieee8021xSha256 => "WPA2-EAP-SHA256",
        Akm::PskSha256 => "WPA2-PSK-SHA256",
        Akm::Sae => "WPA3-SAE",
        Akm::FtSae => "WPA3-FT-SAE",
        Akm::Ieee8021xSuiteB => "WPA3-EAP-SUITE-B",
        Akm::Ieee8021xCnsa => "WPA3-EAP-SUITE-B-192",
        Akm::FtIeee8021xSha384SuiteB => "WPA3-FT-EAP-SUITE-B-192",
        Akm::FilsSha256AesSiv256OrIeee8021x => "FILS-SHA256",
        Akm::FilsSha384AesSiv512OrIeee8021x => "FILS-SHA384",
        Akm::FtFilsSha256AesSiv256OrIeee8021x => "FT-FILS-SHA256",
        Akm::FtFilsSha384AesSiv512OrIeee8021x => "FT-FILS-SHA384",
        Akm::Owe => "OWE",
        Akm::FtPskSha384 => "WPA2-FT-PSK-SHA384",
        Akm::PskSha384 => "WPA2-PSK-SHA384",
        Akm::Pasn => "PASN",
        Akm::FtIeee8021xSha384 => "WPA3-FT-EAP-SHA384",
        Akm::Ieee8021xSha384 => "WPA3-EAP-SHA384",
        Akm::SaeGroupDependentHash => "WPA3-SAE-EXT-KEY",
        Akm::FtSaeGroupDependentHash => "WPA3-FT-SAE-EXT-KEY",
        other => return other_akm_name(u32::from(other).to_le_bytes()),
    };
    name.to_owned()
}

fn other_akm_name(suite: [u8; 4]) -> String {
    match suite {
        [0x00, 0x50, 0xf2, 1] => "WPA-EAP".to_owned(),
        [0x00, 0x50, 0xf2, 2] => "WPA-PSK".to_owned(),
        [0x50, 0x6f, 0x9a, 2] => "DPP".to_owned(),
        [a, b, c, number] => format!("{a:02x}-{b:02x}-{c:02x}:{number}"),
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// An element.
    pub(in crate::wifi) fn element(id: u16, body: &[u8]) -> Vec<u8> {
        let mut bytes = match u8::try_from(id) {
            Ok(id) => vec![id, u8::try_from(body.len()).unwrap()],
            Err(_) => vec![
                255,
                u8::try_from(body.len() + 1).unwrap(),
                u8::try_from(id - 256).unwrap(),
            ],
        };
        bytes.extend(body);
        bytes
    }

    fn elements(newer: &[u8]) -> Elements<'_> {
        Elements { newer, older: &[] }
    }

    /// The body of an RSN element with these ways to authenticate.
    fn rsn(suites: &[[u8; 4]]) -> Vec<u8> {
        let mut body = vec![1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4];
        body.extend(u16::try_from(suites.len()).unwrap().to_le_bytes());
        body.extend(suites.concat());
        body.extend([0xcc, 0x00]);
        body
    }

    const fn akm(number: u8) -> [u8; 4] {
        [0x00, 0x0f, 0xac, number]
    }

    /// Everything that this module reads, in one list.
    pub(in crate::wifi) fn everything() -> Vec<u8> {
        [
            element(SSID, b"example"),
            element(COUNTRY, b"US \x01\x0b\x1e"),
            element(BSS_LOAD, &[3, 1, 51, 0, 0]),
            element(HT_CAPABILITIES, &[0; 26]),
            element(RSN, &rsn(&[akm(2), akm(8)])),
            element(MOBILITY_DOMAIN, &[0x34, 0x12, 0]),
            element(HT_OPERATION, &[36, 5, 0, 0, 0, 0]),
            element(RM_ENABLED_CAPABILITIES, &[0x02, 0, 0, 0, 0]),
            element(EXTENDED_CAPABILITIES, &[4, 0, 8, 0, 0, 0, 0, 0x40]),
            element(VHT_CAPABILITIES, &[0; 12]),
            element(VHT_OPERATION, &[1, 42, 50, 0, 0]),
            element(VENDOR, &[&WPA[..], &rsn(&[[0x00, 0x50, 0xf2, 2]])].concat()),
            element(HE_CAPABILITIES, &[0; 20]),
            element(HE_OPERATION, &[0, 0, 0, 0, 0, 0]),
            element(EHT_OPERATION, &[1, 0, 0, 0, 0, 3, 42, 50]),
            element(EHT_CAPABILITIES, &[0; 15]),
        ]
        .concat()
    }

    /// Reads all there is to read.
    fn read(elements: Elements<'_>) {
        for band in [None, Some(Band::Ghz2), Some(Band::Ghz5), Some(Band::Ghz6)] {
            let _ = (elements.generation(band), elements.width_mhz(band));
        }
        let _ = (elements.ssid(), elements.country(), elements.load());
        let _ = (elements.security(Some(true)), elements.roaming());
    }

    #[test]
    fn everything_is_read() {
        let bytes = everything();
        let found = elements(&bytes);
        let five = Some(Band::Ghz5);
        assert_eq!(found.ssid().as_deref(), Some("example"));
        assert_eq!(found.country().as_deref(), Some("US"));
        assert_eq!(found.load(), Some((259, 20.0)));
        assert_eq!(found.generation(five), Some(Generation::Wifi7));
        assert_eq!(found.width_mhz(five), Some(160));
        assert_eq!(
            found.security(Some(true)),
            ["WPA2-PSK", "WPA3-SAE", "WPA-PSK"]
        );
        assert_eq!(
            found.roaming(),
            Roaming {
                neighbor_reports: true,
                bss_transition: true,
                mobility_domain: Some(0x1234),
            }
        );
    }

    #[test]
    fn lists_that_are_cut_off_anywhere_keep_what_is_before() {
        let bytes = everything();
        for length in 0..=bytes.len() {
            let found = elements(&bytes[..length]);
            read(found);
            let ssid = (length >= 9).then_some("example");
            assert_eq!(found.ssid().as_deref(), ssid, "{length}");
        }
    }

    #[test]
    fn elements_that_are_cut_off_anywhere_are_harmless() {
        for (id, body) in split(&everything()) {
            for length in 0..=body.len() {
                let bytes = [element(id, &body[..length]), element(SSID, b"after")].concat();
                read(elements(&bytes));
                let ssids: Vec<_> = elements(&bytes).bodies(SSID).collect();
                assert_eq!(ssids.last(), Some(&&b"after"[..]));
            }
        }
    }

    #[test]
    fn any_bytes_are_harmless() {
        let mut state = 1_u32;
        let mut random = || {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            state.to_be_bytes()[0]
        };
        for length in 0..500 {
            let bytes: Vec<u8> = (0..length).map(|_| random()).collect();
            read(elements(&bytes));
            // With IDs that this module knows.
            let mut known = everything();
            for byte in &bytes {
                let at = usize::from(random()) * 2 % known.len();
                known[at] = *byte;
            }
            read(elements(&known));
        }
    }

    #[test]
    fn zero_length_and_repeated_elements() {
        let bytes = [
            element(SSID, b""),
            element(RSN, b""),
            element(255, b""),
            element(BSS_LOAD, b"\x01"),
            element(BSS_LOAD, &[2, 0, 255, 0, 0]),
            element(BSS_LOAD, &[3, 0, 0, 0, 0]),
            element(SSID, b"first"),
            element(SSID, b"second"),
        ]
        .concat();
        let found = elements(&bytes);
        assert_eq!(found.ssid().as_deref(), Some("first"));
        assert_eq!(found.load(), Some((2, 100.0)));
        assert_eq!(found.security(Some(true)), ["RSN"]);
    }

    #[test]
    fn older_elements_complete_newer_ones() {
        let newer = [element(SSID, b"example"), element(BSS_LOAD, &[1, 0, 0])].concat();
        let older = [
            element(SSID, b"\0\0\0"),
            element(BSS_LOAD, &[2, 0, 0]),
            element(MOBILITY_DOMAIN, &[1, 0, 0]),
        ]
        .concat();
        let found = Elements {
            newer: &newer,
            older: &older,
        };
        assert_eq!(found.ssid().as_deref(), Some("example"));
        assert_eq!(found.load(), Some((1, 0.0)));
        assert_eq!(found.roaming().mobility_domain, Some(1));
    }

    #[test]
    fn hidden_and_strange_names() {
        assert_eq!(ssid_text(b""), None);
        assert_eq!(ssid_text(b"\0\0\0\0"), None);
        assert_eq!(ssid_text(b"caf\xe9").as_deref(), Some("caf\u{fffd}"));
        assert_eq!(ssid_text("cafe\u{301}".as_bytes()).unwrap(), "cafe\u{301}");
        assert_eq!(ssid_text(b"a\0b").as_deref(), Some("a\0b"));
    }

    #[test]
    fn widths_of_older_access_points() {
        let width = |bytes: &[&[u8]]| elements(&bytes.concat()).width_mhz(Some(Band::Ghz5));
        let ht = |parameters, center: u8| {
            let center = (u16::from(center) << 5).to_le_bytes();
            element(HT_OPERATION, &[36, parameters, center[0], center[1], 0, 0])
        };
        let vht =
            |width, first, second| element(VHT_OPERATION, &[width, first, second, 0xfc, 0xff]);
        assert_eq!(width(&[]), None);
        assert_eq!(width(&[&element(SSID, b"old")]), Some(20));
        assert_eq!(width(&[&ht(0, 0)]), Some(20));
        // The second channel may not be used.
        assert_eq!(width(&[&ht(1, 0)]), Some(20));
        assert_eq!(width(&[&ht(5, 0)]), Some(40));
        assert_eq!(width(&[&ht(7, 0), &vht(0, 0, 0)]), Some(40));
        assert_eq!(width(&[&ht(5, 0), &vht(1, 42, 0)]), Some(80));
        assert_eq!(width(&[&ht(5, 0), &vht(1, 42, 50)]), Some(160));
        assert_eq!(width(&[&ht(5, 50), &vht(1, 42, 0)]), Some(160));
        assert_eq!(width(&[&ht(5, 0), &vht(1, 42, 155)]), Some(160));
        assert_eq!(width(&[&ht(5, 0), &vht(2, 50, 0)]), Some(160));
        assert_eq!(width(&[&ht(5, 0), &vht(9, 0, 0)]), Some(40));
        let strange = [ht(5, 0), vht(1, 42, 0)].concat();
        assert_eq!(elements(&strange).width_mhz(Some(Band::Ghz2)), Some(40));
    }

    #[test]
    fn widths_of_newer_access_points() {
        let he = |parameters: [u8; 3], optional: &[u8]| {
            let [first, second, third] = parameters;
            let body = [&[first, second, third, 7, 0xfc, 0xff], optional].concat();
            element(HE_OPERATION, &body)
        };
        let eht = |present, control| element(EHT_OPERATION, &[present, 0, 0, 0, 0, control, 0, 0]);
        let width = |bytes: &[&[u8]]| elements(&bytes.concat()).width_mhz(Some(Band::Ghz6));
        let six = he([0x00, 0x00, 0x02], &[37, 3, 39, 47, 6]);
        assert_eq!(width(&[&six]), Some(160));
        assert_eq!(width(&[&six, &eht(1, 4)]), Some(320));
        assert_eq!(width(&[&six, &eht(0, 4)]), Some(160));
        assert_eq!(width(&[&six, &eht(1, 5)]), Some(160));
        let all_parts = he([0, 0xc0, 0x02], &[0, 0, 0, 9, 37, 2, 39, 0, 6]);
        assert_eq!(width(&[&all_parts]), Some(80));
        assert_eq!(width(&[&he([0, 0, 0], &[])]), None);
        // Only for 6 GHz.
        assert_eq!(elements(&six).width_mhz(Some(Band::Ghz5)), Some(20));
    }

    #[test]
    fn generations() {
        let of = |ids: &[u16], band| {
            let bytes: Vec<u8> = ids.iter().flat_map(|id| element(*id, &[0; 4])).collect();
            elements(&bytes).generation(Some(band))
        };
        assert_eq!(of(&[], Band::Ghz2), None);
        assert_eq!(of(&[SSID], Band::Ghz2), Some(Generation::Legacy));
        let mut ids = vec![HT_CAPABILITIES];
        assert_eq!(of(&ids, Band::Ghz5), Some(Generation::Wifi4));
        ids.push(VHT_CAPABILITIES);
        assert_eq!(of(&ids, Band::Ghz2), Some(Generation::Wifi4));
        assert_eq!(of(&ids, Band::Ghz5), Some(Generation::Wifi5));
        ids.push(HE_CAPABILITIES);
        assert_eq!(of(&ids, Band::Ghz2), Some(Generation::Wifi6));
        assert_eq!(of(&[HE_CAPABILITIES], Band::Ghz6), Some(Generation::Wifi6e));
        ids.push(EHT_CAPABILITIES);
        assert_eq!(of(&ids, Band::Ghz6), Some(Generation::Wifi7));
    }

    #[test]
    fn security_is_named() {
        let of = |bytes: &[u8], private| elements(bytes).security(private);
        assert_eq!(of(&[], Some(false)), ["open"]);
        assert_eq!(of(&[], Some(true)), ["WEP"]);
        assert!(of(&[], None).is_empty());
        let one = |suite| of(&element(RSN, &rsn(&[suite])), Some(true));
        assert_eq!(one(akm(1)), ["WPA2-EAP"]);
        assert_eq!(one(akm(9)), ["WPA3-FT-SAE"]);
        assert_eq!(one(akm(12)), ["WPA3-EAP-SUITE-B-192"]);
        assert_eq!(one(akm(18)), ["OWE"]);
        assert_eq!(one(akm(24)), ["WPA3-SAE-EXT-KEY"]);
        assert_eq!(one(akm(200)), ["00-0f-ac:200"]);
        assert_eq!(one([0x50, 0x6f, 0x9a, 2]), ["DPP"]);
        assert_eq!(one([0x02, 0, 0, 7]), ["02-00-00:7"]);
        // The element says that there are more.
        let cut = [&rsn(&[akm(2)])[..12], &[9, 0], &akm(2)[..]].concat();
        assert_eq!(of(&element(RSN, &cut), Some(true)), ["WPA2-PSK"]);
        let wpa = element(VENDOR, &[&WPA[..], &rsn(&[[0x00, 0x50, 0xf2, 1]])].concat());
        assert_eq!(of(&wpa, Some(true)), ["WPA-EAP"]);
        assert_eq!(of(&element(VENDOR, &WPA), Some(true)), ["WPA"]);
        let compatible = [
            element(RSN, &rsn(&[akm(2)])),
            element(
                VENDOR,
                &[&RSN_OVERRIDES[0][..], &rsn(&[akm(8), akm(2)])].concat(),
            ),
        ]
        .concat();
        assert_eq!(of(&compatible, Some(true)), ["WPA2-PSK", "WPA3-SAE"]);
    }

    #[test]
    fn countries_are_letters() {
        let of = |body: &[u8]| elements(&element(COUNTRY, body)).country();
        assert_eq!(of(b"DE \x01"), Some("DE".to_owned()));
        assert_eq!(of(b"D"), None);
        assert_eq!(of(b"\0\0 "), None);
        assert_eq!(of(b"\xff\xff "), None);
    }
}
