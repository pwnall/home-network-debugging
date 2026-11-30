//! What the messages of nl80211 mean.
//!
//! wl-nl80211 0.9 reads attributes where it does that right. It does not for these:
//!
//! * `NL80211_STA_INFO_CHAIN_SIGNAL` holds attributes, which wl-nl80211 takes for signals.
//! * `NL80211_SURVEY_INFO_TIME_RX` and `NL80211_SURVEY_INFO_TIME_TX` are swapped.
//! * `NL80211_ATTR_MLO_LINKS` loses the frequencies and statistics of links.
//! * `NL80211_RATE_INFO_UHR_MCS`, regulatory rules and power saving are unknown to it.

use std::collections::BTreeMap;

use wl_nl80211::{
    Ieee80211CapabilityInfo, Nl80211BssInfo, Nl80211ChannelWidth, Nl80211InterfaceType,
    Nl80211StationFlagUpdate, Nl80211StationFlags, Nl80211StationInfo,
};

use super::channel::{band_of, channel_of};
use super::elements::{Elements, ssid_text};
use super::netlink::{Attributes, IFINDEX};
use super::{
    AccessPoint, ChannelUse, DfsRegion, InterfaceKind, MloLink, PhyGeneration, Rate, Regulatory,
    RegulatoryRule, WifiInterface, WifiLink,
};
use crate::address::MacAddress;

const WIPHY: u16 = 1;
const IFNAME: u16 = 4;
const IFTYPE: u16 = 5;
const MAC: u16 = 6;
const STA_INFO: u16 = 21;
const REG_ALPHA2: u16 = 33;
const REG_RULES: u16 = 34;
const WIPHY_FREQ: u16 = 38;
const BSS: u16 = 47;
const SSID: u16 = 52;
const SURVEY_INFO: u16 = 84;
const PS_STATE: u16 = 93;
const WIPHY_TX_POWER_LEVEL: u16 = 98;
const DFS_REGION: u16 = 146;
const CHANNEL_WIDTH: u16 = 159;
const CENTER_FREQ1: u16 = 160;
const WIPHY_SELF_MANAGED_REG: u16 = 216;
const MLO_LINKS: u16 = 312;
const MLO_LINK_ID: u16 = 313;

/// Attributes in `STA_INFO`.
const TX_BITRATE: u16 = 8;
const RX_BITRATE: u16 = 14;
const CHAIN_SIGNAL: u16 = 25;

/// Attributes in a rate.
mod bitrate {
    use super::PhyGeneration;

    /// The speed in units of 0.1 Mbps, if it fits.
    pub(super) const SPEED_16: u16 = 1;
    pub(super) const SPEED_32: u16 = 5;
    /// The signal was only a part of the channel, for WiFi 6 and 7.
    pub(super) const PARTS: [u16; 2] = [17, 22];

    /// The attributes that stand for widths in MHz. Without any, it is 20.
    pub(super) const WIDTHS: [(u16, u32); 12] = [
        (3, 40),
        (8, 80),
        (9, 160),
        (10, 160),
        (11, 10),
        (12, 5),
        (18, 320),
        (25, 1),
        (26, 2),
        (27, 4),
        (28, 8),
        (29, 16),
    ];

    /// The attributes for the MCS, the streams and the guard interval. WiFi 8 shares some with WiFi 7.
    pub(super) const GENERATIONS: [(PhyGeneration, u16, u16, u16); 6] = [
        (PhyGeneration::Uhr, 30, 20, 21),
        (PhyGeneration::Eht, 19, 20, 21),
        (PhyGeneration::He, 13, 14, 15),
        (PhyGeneration::Vht, 6, 7, 4),
        (PhyGeneration::Ht, 2, 2, 4),
        (PhyGeneration::S1g, 23, 24, 4),
    ];
}

/// Attributes in `BSS`.
const BSS_BSSID: u16 = 1;
const BSS_STATUS: u16 = 9;
const BSS_MLO_LINK_ID: u16 = 21;

/// Values of `BSS_STATUS`.
const BSS_ASSOCIATED: u32 = 1;
const BSS_IBSS_JOINED: u32 = 2;

/// Attributes in `SURVEY_INFO`.
mod survey {
    pub(super) const FREQUENCY: u16 = 1;
    pub(super) const NOISE: u16 = 2;
    pub(super) const IN_USE: u16 = 3;
    pub(super) const TIME: u16 = 4;
    pub(super) const TIME_BUSY: u16 = 5;
    pub(super) const TIME_RX: u16 = 7;
    pub(super) const TIME_TX: u16 = 8;
}

/// Attributes in a regulatory rule.
mod rule {
    pub(super) const FLAGS: u16 = 1;
    pub(super) const START: u16 = 2;
    pub(super) const END: u16 = 3;
    pub(super) const MAX_WIDTH: u16 = 4;
    pub(super) const MAX_ANTENNA_GAIN: u16 = 5;
    pub(super) const MAX_EIRP: u16 = 6;
    pub(super) const DFS_CAC_TIME: u16 = 7;
}

/// The flags of a regulatory rule, with the names that `iw` uses.
const RULE_FLAGS: [(u32, &str); 25] = [
    (0, "NO-OFDM"),
    (1, "NO-CCK"),
    (2, "NO-INDOOR"),
    (3, "NO-OUTDOOR"),
    (4, "DFS"),
    (5, "PTP-ONLY"),
    (6, "PTMP-ONLY"),
    (7, "PASSIVE-SCAN"),
    (8, "NO-IBSS"),
    (11, "AUTO-BW"),
    (12, "IR-CONCURRENT"),
    (13, "NO-HT40MINUS"),
    (14, "NO-HT40PLUS"),
    (15, "NO-80MHZ"),
    (16, "NO-160MHZ"),
    (17, "NO-HE"),
    (18, "NO-320MHZ"),
    (19, "NO-EHT"),
    (20, "PSD"),
    (21, "DFS-CONCURRENT"),
    (22, "NO-6GHZ-VLP-CLIENT"),
    (23, "NO-6GHZ-AFC-CLIENT"),
    (24, "ALLOW-6GHZ-VLP-AP"),
    (25, "ALLOW-20MHZ-ACTIVITY"),
    (26, "NO-UHR"),
];

/// A channel that an interface or one of its links uses.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct Tuning {
    frequency_mhz: Option<u32>,
    width_mhz: Option<u32>,
    center_mhz: Option<u32>,
}

impl Tuning {
    fn new(attributes: Attributes<'_>) -> Self {
        Self {
            frequency_mhz: attributes.u32(WIPHY_FREQ),
            width_mhz: attributes.u32(CHANNEL_WIDTH).and_then(|width| {
                match Nl80211ChannelWidth::from(width) {
                    Nl80211ChannelWidth::NoHt20 => Some(20),
                    Nl80211ChannelWidth::Mhz(width) => Some(width),
                    Nl80211ChannelWidth::Mhz80Plus80 => Some(160),
                    Nl80211ChannelWidth::Other(_) => None,
                }
            }),
            center_mhz: attributes.u32(CENTER_FREQ1),
        }
    }
}

/// An interface, and what `WifiLink` needs of it.
#[derive(Debug)]
pub(super) struct Interface {
    pub interface: WifiInterface,
    links: Vec<(u8, Tuning)>,
}

impl Interface {
    /// Whether the connection has links with numbers (MLO).
    pub(super) const fn has_links(&self) -> bool {
        !self.links.is_empty()
    }
}

/// `None` if it is not a network adapter, like the part of the kernel that looks for WiFi Direct devices.
pub(super) fn interface(message: &[u8]) -> Option<Interface> {
    let attributes = Attributes(message);
    let links: Vec<_> = attributes
        .nested(MLO_LINKS)
        .iter()
        .filter_map(|(_, link)| {
            let link = Attributes(link);
            Some((link.u8(MLO_LINK_ID)?, Tuning::new(link)))
        })
        .collect();
    let mut tuning = Tuning::new(attributes);
    if let (None, Some((_, first))) = (tuning.frequency_mhz, links.first()) {
        tuning = *first;
    }
    let interface = WifiInterface {
        index: attributes.u32(IFINDEX)?,
        name: attributes.text(IFNAME).unwrap_or_default(),
        phy: attributes.u32(WIPHY),
        kind: interface_kind(attributes.u32(IFTYPE).unwrap_or_default()),
        mac: attributes.mac(MAC),
        ssid: attributes.get(SSID).and_then(ssid_text),
        frequency_mhz: tuning.frequency_mhz,
        channel: tuning.frequency_mhz.and_then(channel_of),
        band: tuning.frequency_mhz.and_then(band_of),
        width_mhz: tuning.width_mhz,
        center_mhz: tuning.center_mhz,
        tx_power_dbm: attributes.i32(WIPHY_TX_POWER_LEVEL).map(from_hundredths),
    };
    Some(Interface { interface, links })
}

fn interface_kind(kind: u32) -> InterfaceKind {
    match Nl80211InterfaceType::from(kind) {
        Nl80211InterfaceType::Adhoc => InterfaceKind::AdHoc,
        Nl80211InterfaceType::Station => InterfaceKind::Station,
        Nl80211InterfaceType::Ap => InterfaceKind::AccessPoint,
        Nl80211InterfaceType::ApVlan => InterfaceKind::AccessPointVlan,
        Nl80211InterfaceType::Wds => InterfaceKind::Wds,
        Nl80211InterfaceType::Monitor => InterfaceKind::Monitor,
        Nl80211InterfaceType::MeshPoint => InterfaceKind::MeshPoint,
        Nl80211InterfaceType::P2pClient => InterfaceKind::P2pClient,
        Nl80211InterfaceType::P2pGo => InterfaceKind::P2pGroupOwner,
        Nl80211InterfaceType::P2pDevice => InterfaceKind::P2pDevice,
        Nl80211InterfaceType::Ocb => InterfaceKind::Ocb,
        Nl80211InterfaceType::Nan => InterfaceKind::Nan,
        _ => InterfaceKind::Unknown(kind),
    }
}

/// The link to the access point, among those that the interface's `stations` messages describe.
///
/// The messages of `scan` tell the radio of each link. They only matter if there are links with numbers.
pub(super) fn link(
    interface: &Interface,
    stations: &[Vec<u8>],
    scan: &[Vec<u8>],
) -> Option<WifiLink> {
    let (attributes, mut link) = stations.iter().find_map(|message| {
        let attributes = Attributes(message);
        let station = Station::new(attributes)?;
        station
            .is_access_point
            .then_some((attributes, station.link))
    })?;
    link.ssid.clone_from(&interface.interface.ssid);
    link.frequency_mhz = interface.interface.frequency_mhz;
    link.channel = interface.interface.channel;
    link.band = interface.interface.band;
    link.width_mhz = interface.interface.width_mhz;
    let mut mlo_links: BTreeMap<_, _> = attributes
        .nested(MLO_LINKS)
        .iter()
        .filter_map(|(_, link)| mlo_link(Attributes(link)))
        .map(|link| (link.link_id, link))
        .collect();
    for (id, tuning) in &interface.links {
        let mlo_link = mlo_links.entry(*id).or_insert_with(|| MloLink::new(*id));
        mlo_link.frequency_mhz = tuning.frequency_mhz;
        mlo_link.channel = tuning.frequency_mhz.and_then(channel_of);
        mlo_link.band = tuning.frequency_mhz.and_then(band_of);
        mlo_link.width_mhz = tuning.width_mhz;
    }
    for (id, bssid) in scan.iter().filter_map(|message| link_bssid(message)) {
        if let Some(mlo_link) = mlo_links.get_mut(&id) {
            mlo_link.bssid.get_or_insert(bssid);
        }
    }
    link.mlo_links = mlo_links.into_values().collect();
    Some(link)
}

/// A device that this computer talks to.
#[derive(Debug)]
struct Station {
    link: WifiLink,
    /// Others are devices that talk to this computer directly, without the access point (TDLS).
    is_access_point: bool,
}

impl Station {
    fn new(attributes: Attributes<'_>) -> Option<Self> {
        let mut station = Self {
            link: WifiLink::new(attributes.mac(MAC)?),
            is_access_point: true,
        };
        let statistics = attributes.nested(STA_INFO);
        for info in statistics.parsed() {
            station.add(info);
        }
        station.link.tx = rate(statistics.nested(TX_BITRATE));
        station.link.rx = rate(statistics.nested(RX_BITRATE));
        station.link.chain_signals_dbm = statistics
            .nested(CHAIN_SIGNAL)
            .iter()
            .filter_map(|(_, signal)| signal.try_into().ok())
            .map(|signal| i8::from_ne_bytes(signal).into())
            .collect();
        Some(station)
    }

    fn add(&mut self, info: Nl80211StationInfo) {
        let link = &mut self.link;
        match info {
            Nl80211StationInfo::Signal(dbm) => link.signal_dbm = Some(dbm.into()),
            Nl80211StationInfo::SignalAvg(dbm) => link.signal_average_dbm = Some(dbm.into()),
            Nl80211StationInfo::BeaconSignalAvg(dbm) => {
                link.beacon_signal_average_dbm = Some(dbm.into());
            }
            Nl80211StationInfo::ConnectedTime(seconds) => {
                link.connected_for_seconds = Some(seconds.into());
            }
            Nl80211StationInfo::InactiveTime(ms) => link.inactive_ms = Some(ms.into()),
            Nl80211StationInfo::TxPackets(count) => link.tx_packets = Some(count.into()),
            Nl80211StationInfo::TxRetries(count) => link.tx_retries = Some(count.into()),
            Nl80211StationInfo::TxFailed(count) => link.tx_failed = Some(count.into()),
            Nl80211StationInfo::RxPackets(count) => link.rx_packets = Some(count.into()),
            Nl80211StationInfo::RxDropMisc(count) => link.rx_dropped = Some(count),
            Nl80211StationInfo::BeaconLoss(count) => link.beacon_loss = Some(count.into()),
            // The kernel gives the same number in 32 and in 64 bits.
            Nl80211StationInfo::TxBytes64(count) => link.tx_bytes = Some(count),
            Nl80211StationInfo::RxBytes64(count) => link.rx_bytes = Some(count),
            Nl80211StationInfo::TxBytes(count) => {
                link.tx_bytes.get_or_insert(count.into());
            }
            Nl80211StationInfo::RxBytes(count) => {
                link.rx_bytes.get_or_insert(count.into());
            }
            Nl80211StationInfo::ExpectedThroughput(kbps) => {
                link.expected_throughput_mbps = Some(f64::from(kbps) / 1000.0);
            }
            Nl80211StationInfo::StationFlags(flags) => {
                self.is_access_point = !is(&flags, Nl80211StationFlags::TdlsPeer).unwrap_or(false)
                    && is(&flags, Nl80211StationFlags::Associated).unwrap_or(true);
            }
            _ => {}
        }
    }
}

/// The value of a flag. `None` if the driver does not tell.
fn is(flags: &Nl80211StationFlagUpdate, flag: Nl80211StationFlags) -> Option<bool> {
    flags.mask.contains(flag).then(|| flags.set.contains(flag))
}

/// The statistics of one link to an access point with several.
fn mlo_link(attributes: Attributes<'_>) -> Option<MloLink> {
    let id = attributes.u8(MLO_LINK_ID)?;
    let Some(Station { link, .. }) = Station::new(attributes) else {
        return Some(MloLink::new(id));
    };
    Some(MloLink {
        bssid: Some(link.bssid),
        signal_dbm: link.signal_dbm,
        signal_average_dbm: link.signal_average_dbm,
        tx: link.tx,
        rx: link.rx,
        ..MloLink::new(id)
    })
}

/// The number of a link and the radio that it is to, if this message of a scan is about one.
fn link_bssid(message: &[u8]) -> Option<(u8, MacAddress)> {
    let bss = Attributes(message).nested(BSS);
    let in_use = bss.u32(BSS_STATUS)? == BSS_ASSOCIATED;
    in_use.then_some((bss.u8(BSS_MLO_LINK_ID)?, bss.mac(BSS_BSSID)?))
}

/// `None` if the kernel does not know the speed.
fn rate(info: Attributes<'_>) -> Option<Rate> {
    let speed = info
        .u32(bitrate::SPEED_32)
        .or_else(|| info.u16(bitrate::SPEED_16).map(u32::from))?;
    let has = |kind: u16| info.get(kind).is_some();
    let width_mhz = bitrate::WIDTHS
        .into_iter()
        .find_map(|(kind, mhz)| has(kind).then_some(mhz));
    let mut rate = Rate {
        mbps: f64::from(speed) / 10.0,
        width_mhz: width_mhz.or((!bitrate::PARTS.into_iter().any(has)).then_some(20)),
        mcs: None,
        streams: None,
        generation: PhyGeneration::Legacy,
        guard_interval_ns: None,
    };
    let mut generations = bitrate::GENERATIONS.into_iter();
    if let Some((generation, mcs, streams, interval)) = generations.find(|(_, mcs, _, _)| has(*mcs))
    {
        rate.generation = generation;
        rate.mcs = info.u8(mcs);
        rate.streams = info.u8(streams);
        rate.guard_interval_ns = match generation {
            PhyGeneration::Ht | PhyGeneration::Vht => Some(if has(interval) { 400 } else { 800 }),
            PhyGeneration::S1g => Some(if has(interval) { 4000 } else { 8000 }),
            _ => info.u8(interval).and_then(guard_interval_ns),
        };
        if generation == PhyGeneration::Ht {
            rate.streams = rate.mcs.map(|mcs| mcs / 8 + 1);
        }
    }
    Some(rate)
}

/// The guard interval since WiFi 6.
const fn guard_interval_ns(value: u8) -> Option<u32> {
    match value {
        0 => Some(800),
        1 => Some(1600),
        2 => Some(3200),
        _ => None,
    }
}

/// `None` if the message has no BSSID.
pub(super) fn access_point(message: &[u8]) -> Option<AccessPoint> {
    let (mut bssid, mut frequency_mhz, mut signal_dbm, mut seen_ms_ago) = (None, None, None, None);
    let (mut associated, mut beacon_interval_tu, mut private) = (false, None, None);
    let (mut preferred, mut preferred_time) = (Vec::new(), 0);
    let (mut beacon, mut beacon_time) = (Vec::new(), 0);
    for info in Attributes(message).nested(BSS).parsed() {
        match info {
            Nl80211BssInfo::Bssid(value) => bssid = Some(MacAddress(value)),
            Nl80211BssInfo::Frequency(value) => frequency_mhz = Some(value),
            Nl80211BssInfo::SignalMbm(value) => signal_dbm = Some(from_hundredths(value)),
            Nl80211BssInfo::SeenMsAgo(value) => seen_ms_ago = Some(u64::from(value)),
            Nl80211BssInfo::Status(value) => {
                associated = matches!(value, BSS_ASSOCIATED | BSS_IBSS_JOINED);
            }
            Nl80211BssInfo::BeaconInterval(value) => beacon_interval_tu = Some(value),
            Nl80211BssInfo::Capability(value) => {
                private = Some(value.contains(Ieee80211CapabilityInfo::Privacy));
            }
            Nl80211BssInfo::RawInformationElements(value) => preferred = value,
            Nl80211BssInfo::Tsf(value) => preferred_time = value,
            Nl80211BssInfo::RawBeaconInformationElements(value) => beacon = value,
            Nl80211BssInfo::BeaconTsf(value) => beacon_time = value,
            _ => {}
        }
    }
    // The kernel prefers a probe response, even if there were beacons since then. The times are of the access
    // point's clock.
    let elements = if beacon_time > preferred_time {
        Elements {
            newer: &beacon,
            older: &preferred,
        }
    } else {
        Elements {
            newer: &preferred,
            older: &beacon,
        }
    };
    let band = frequency_mhz.and_then(band_of);
    let (stations, channel_utilization_percent) = elements.load().unzip();
    Some(AccessPoint {
        bssid: bssid?,
        ssid: elements.ssid(),
        frequency_mhz,
        channel: frequency_mhz.and_then(channel_of),
        band,
        width_mhz: elements.width_mhz(band),
        signal_dbm,
        seen_ms_ago,
        associated,
        beacon_interval_tu,
        security: elements.security(private),
        stations,
        channel_utilization_percent,
        generation: elements.generation(band),
        country: elements.country(),
        roaming: elements.roaming(),
    })
}

pub(super) fn power_save(message: &[u8]) -> Option<bool> {
    match Attributes(message).u32(PS_STATE)? {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// `None` if the message is not about a channel.
pub(super) fn channel_use(message: &[u8]) -> Option<ChannelUse> {
    let info = Attributes(message).nested(SURVEY_INFO);
    let frequency_mhz = info.u32(survey::FREQUENCY)?;
    Some(ChannelUse {
        frequency_mhz,
        channel: channel_of(frequency_mhz),
        in_use: info.get(survey::IN_USE).is_some(),
        noise_dbm: info.u8(survey::NOISE).map(|dbm| dbm.cast_signed().into()),
        active_ms: info.u64(survey::TIME),
        busy_ms: info.u64(survey::TIME_BUSY),
        tx_ms: info.u64(survey::TIME_TX),
        rx_ms: info.u64(survey::TIME_RX),
    })
}

pub(super) fn regulatory(message: &[u8]) -> Regulatory {
    let attributes = Attributes(message);
    Regulatory {
        phy: attributes.u32(WIPHY),
        self_managed: attributes.get(WIPHY_SELF_MANAGED_REG).is_some(),
        country: attributes.text(REG_ALPHA2),
        dfs: attributes.u8(DFS_REGION).and_then(|region| match region {
            0 => None,
            1 => Some(DfsRegion::Fcc),
            2 => Some(DfsRegion::Etsi),
            3 => Some(DfsRegion::Japan),
            other => Some(DfsRegion::Unknown(other)),
        }),
        rules: attributes
            .nested(REG_RULES)
            .iter()
            .map(|(_, rule)| regulatory_rule(Attributes(rule)))
            .collect(),
    }
}

fn regulatory_rule(rule: Attributes<'_>) -> RegulatoryRule {
    let mhz = |kind| rule.u32(kind).map(|khz| f64::from(khz) / 1000.0);
    RegulatoryRule {
        start_mhz: mhz(rule::START),
        end_mhz: mhz(rule::END),
        max_width_mhz: mhz(rule::MAX_WIDTH),
        // The kernel has no other way to say that there is no limit.
        max_antenna_gain_dbi: rule
            .i32(rule::MAX_ANTENNA_GAIN)
            .filter(|gain| *gain != 0)
            .map(from_hundredths),
        max_eirp_dbm: rule.i32(rule::MAX_EIRP).map(from_hundredths),
        dfs_check_ms: rule.u32(rule::DFS_CAC_TIME),
        flags: rule_flags(rule.u32(rule::FLAGS).unwrap_or_default()),
    }
}

fn rule_flags(flags: u32) -> Vec<String> {
    (0..u32::BITS)
        .filter(|bit| flags & (1 << bit) != 0)
        .map(|bit| {
            let known = RULE_FLAGS.iter().find(|(other, _)| *other == bit);
            known.map_or_else(|| format!("FLAG-{bit}"), |(_, name)| (*name).to_owned())
        })
        .collect()
}

/// The kernel gives some decibels as hundredths.
fn from_hundredths(value: i32) -> f64 {
    f64::from(value) / 100.0
}

#[cfg(test)]
mod tests {
    use super::super::channel::Band;
    use super::super::elements::tests::{element, everything};
    use super::super::netlink::attribute_bytes as attribute;
    use super::*;

    const AP: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const OTHER: [u8; 6] = [2, 0, 0, 0, 0, 2];

    fn number(kind: u16, value: u32) -> Vec<u8> {
        attribute(kind, &value.to_ne_bytes())
    }

    fn nested(kind: u16, attributes: &[Vec<u8>]) -> Vec<u8> {
        attribute(kind, &attributes.concat())
    }

    fn tuning(mhz: u32, width: u32, center: u32) -> Vec<u8> {
        [
            number(WIPHY_FREQ, mhz),
            number(CHANNEL_WIDTH, width),
            number(CENTER_FREQ1, center),
        ]
        .concat()
    }

    fn interface_message() -> Vec<u8> {
        [
            number(IFINDEX, 3),
            attribute(IFNAME, b"wlan0\0"),
            number(WIPHY, 0),
            number(IFTYPE, 2),
            attribute(153, &1_u64.to_ne_bytes()),
            attribute(MAC, &OTHER),
            number(WIPHY_TX_POWER_LEVEL, 2250),
            attribute(SSID, b"example"),
        ]
        .concat()
    }

    /// Flags, as a mask and values.
    fn flags(mask: u32, set: u32) -> Vec<u8> {
        attribute(17, &[mask.to_ne_bytes(), set.to_ne_bytes()].concat())
    }

    fn he_rate(kind: u16) -> Vec<u8> {
        nested(
            kind,
            &[
                number(5, 21613),
                attribute(1, &21613_u16.to_ne_bytes()),
                attribute(10, &[]),
                attribute(13, &[10]),
                attribute(14, &[2]),
                attribute(15, &[0]),
                attribute(16, &[0]),
            ],
        )
    }

    fn station_message(info: &[Vec<u8>]) -> Vec<u8> {
        [
            number(IFINDEX, 3),
            attribute(MAC, &AP),
            nested(STA_INFO, info),
        ]
        .concat()
    }

    fn connected(info: &[Vec<u8>]) -> Option<WifiLink> {
        let message = [interface_message(), tuning(5180, 5, 5250)].concat();
        link(&interface(&message).unwrap(), &[station_message(info)], &[])
    }

    fn rate_of(attributes: &[Vec<u8>]) -> Option<Rate> {
        connected(&[nested(8, attributes)]).unwrap().tx
    }

    #[test]
    fn interfaces_are_read() {
        let message = [interface_message(), tuning(6135, 5, 6185)].concat();
        let found = interface(&message).unwrap().interface;
        assert_eq!(
            found,
            WifiInterface {
                index: 3,
                name: "wlan0".to_owned(),
                phy: Some(0),
                kind: InterfaceKind::Station,
                mac: Some(MacAddress(OTHER)),
                ssid: Some("example".to_owned()),
                frequency_mhz: Some(6135),
                channel: Some(37),
                band: Some(Band::Ghz6),
                width_mhz: Some(160),
                center_mhz: Some(6185),
                tx_power_dbm: Some(22.5),
            }
        );
    }

    #[test]
    fn interfaces_that_are_not_connected_have_less() {
        let found = interface(&[number(IFINDEX, 3), number(IFTYPE, 99)].concat());
        let found = found.unwrap().interface;
        assert_eq!(found.kind, InterfaceKind::Unknown(99));
        assert_eq!((found.mac, found.ssid), (None, None));
        assert_eq!((found.frequency_mhz, found.band), (None, None));
        // Those without a network adapter.
        assert!(interface(&number(IFTYPE, 10)).is_none());
        assert!(interface(&[]).is_none());
    }

    #[test]
    fn negative_power_is_possible() {
        let power = attribute(WIPHY_TX_POWER_LEVEL, &(-150_i32).to_ne_bytes());
        let found = interface(&[number(IFINDEX, 3), power].concat()).unwrap();
        assert_eq!(found.interface.tx_power_dbm, Some(-1.5));
    }

    #[test]
    fn links_are_read() {
        let chains = [attribute(0, &[0xd3]), attribute(1, &[0xd0])];
        let found = connected(&[
            number(16, 3600),
            number(1, 5),
            number(2, 705_032_704),
            number(3, 100),
            attribute(23, &5_000_000_001_u64.to_ne_bytes()),
            attribute(24, &5_000_000_000_u64.to_ne_bytes()),
            attribute(7, &[0xd3]),
            attribute(13, &[0xd1]),
            nested(CHAIN_SIGNAL, &chains),
            he_rate(8),
            he_rate(14),
            number(9, 11),
            number(10, 12),
            number(11, 13),
            number(12, 14),
            number(27, 433_300),
            number(18, 15),
            attribute(28, &16_u64.to_ne_bytes()),
            attribute(30, &[0xca]),
            flags(0xfe, 0xba),
        ])
        .unwrap();
        let rate = Rate {
            mbps: 2161.3,
            width_mhz: Some(160),
            mcs: Some(10),
            streams: Some(2),
            generation: PhyGeneration::He,
            guard_interval_ns: Some(800),
        };
        assert_eq!(
            found,
            WifiLink {
                ssid: Some("example".to_owned()),
                frequency_mhz: Some(5180),
                channel: Some(36),
                band: Some(Band::Ghz5),
                width_mhz: Some(160),
                signal_dbm: Some(-45),
                signal_average_dbm: Some(-47),
                beacon_signal_average_dbm: Some(-54),
                chain_signals_dbm: vec![-45, -48],
                tx: Some(rate.clone()),
                rx: Some(rate),
                connected_for_seconds: Some(3600),
                inactive_ms: Some(5),
                rx_packets: Some(11),
                tx_packets: Some(12),
                tx_retries: Some(13),
                tx_failed: Some(14),
                beacon_loss: Some(15),
                rx_dropped: Some(16),
                rx_bytes: Some(5_000_000_001),
                tx_bytes: Some(5_000_000_000),
                expected_throughput_mbps: Some(433.3),
                ..WifiLink::new(MacAddress(AP))
            }
        );
    }

    #[test]
    fn attributes_that_are_missing_or_malformed_are_none() {
        let empty = connected(&[]).unwrap();
        assert_eq!((empty.signal_dbm, empty.tx_retries), (None, None));
        assert_eq!((empty.tx, empty.chain_signals_dbm), (None, vec![]));
        let found = connected(&[
            attribute(7, &[0xd3, 0]),
            attribute(8, &[1, 2, 3]),
            attribute(CHAIN_SIGNAL, &[9, 9, 9, 9, 9]),
            attribute(17, &[1]),
            attribute(250, &[1]),
            number(3, 100),
            number(11, 13),
        ])
        .unwrap();
        assert_eq!((found.signal_dbm, found.tx), (None, None));
        assert_eq!((found.tx_retries, found.tx_bytes), (Some(13), Some(100)));
    }

    #[test]
    fn only_the_access_point_counts() {
        let interface = interface(&interface_message()).unwrap();
        assert!(link(&interface, &[], &[]).is_none());
        // TDLS, and an access point that has not answered yet.
        assert!(connected(&[flags(1 << 6, 1 << 6)]).is_none());
        assert!(connected(&[flags(1 << 7, 0)]).is_none());
        assert!(connected(&[flags(1 << 7, 1 << 7)]).is_some());
        assert!(connected(&[flags(0, 0)]).is_some());
        let tdls = [
            attribute(MAC, &OTHER),
            nested(STA_INFO, &[flags(1 << 6, 1 << 6)]),
        ];
        let stations = [tdls.concat(), station_message(&[])];
        let found = link(&interface, &stations, &[]).unwrap();
        assert_eq!(found.bssid, MacAddress(AP));
    }

    #[test]
    fn several_links_are_read() {
        let bssid = [2, 0, 0, 0, 1, 1];
        let message = [
            interface_message(),
            nested(
                MLO_LINKS,
                &[
                    nested(
                        1,
                        &[
                            attribute(MLO_LINK_ID, &[0]),
                            attribute(MAC, &OTHER),
                            tuning(5180, 3, 5210),
                        ],
                    ),
                    nested(3, &[attribute(MLO_LINK_ID, &[2]), tuning(6135, 13, 6105)]),
                ],
            ),
        ]
        .concat();
        let station = [
            attribute(MAC, &AP),
            nested(
                MLO_LINKS,
                &[
                    nested(
                        3,
                        &[
                            attribute(MLO_LINK_ID, &[2]),
                            attribute(MAC, &bssid),
                            nested(STA_INFO, &[attribute(7, &[0xd3]), he_rate(8)]),
                        ],
                    ),
                    nested(5, &[attribute(MLO_LINK_ID, &[4])]),
                ],
            ),
        ]
        .concat();
        let scanned = |status, id, bssid: &[u8]| {
            let attributes = [
                attribute(BSS_BSSID, bssid),
                number(BSS_STATUS, status),
                attribute(BSS_MLO_LINK_ID, &[id]),
            ];
            nested(BSS, &attributes)
        };
        let scan = [
            scanned(0, 0, &OTHER),
            scanned(BSS_ASSOCIATED, 0, &AP),
            scanned(BSS_ASSOCIATED, 2, &OTHER),
            scanned(BSS_ASSOCIATED, 9, &AP),
            scanned(BSS_ASSOCIATED, 4, &[2, 0]),
            nested(BSS, &[attribute(BSS_BSSID, &OTHER)]),
        ];
        let interface = interface(&message).unwrap();
        assert!(interface.has_links());
        let found = link(&interface, &[station], &scan).unwrap();
        assert_eq!((found.channel, found.width_mhz), (Some(36), Some(80)));
        let links: Vec<_> = found
            .mlo_links
            .iter()
            .map(|link| (link.link_id, link.bssid, link.channel, link.signal_dbm))
            .collect();
        assert_eq!(
            links,
            [
                (0, Some(MacAddress(AP)), Some(36), None),
                (2, Some(MacAddress(bssid)), Some(37), Some(-45)),
                (4, None, None, None),
            ]
        );
        assert_eq!(found.mlo_links[1].width_mhz, Some(320));
        assert_eq!(found.mlo_links[1].tx.as_ref().unwrap().mbps, 2161.3);
    }

    #[test]
    fn rates_of_each_generation() {
        let of = |attributes: &[Vec<u8>]| {
            let rate = rate_of(&[&[number(5, 100)], attributes].concat()).unwrap();
            (rate.generation, rate.mcs, rate.streams, rate.width_mhz)
        };
        use PhyGeneration::{Eht, He, Ht, Legacy, S1g, Uhr, Vht};
        assert_eq!(of(&[]), (Legacy, None, None, Some(20)));
        assert_eq!(
            of(&[attribute(2, &[15]), attribute(3, &[])]),
            (Ht, Some(15), Some(2), Some(40))
        );
        let vht = [
            attribute(6, &[9]),
            attribute(7, &[2]),
            attribute(9, &[]),
            attribute(4, &[]),
        ];
        assert_eq!(of(&vht), (Vht, Some(9), Some(2), Some(160)));
        let s1g = [attribute(23, &[3]), attribute(24, &[1]), attribute(26, &[])];
        assert_eq!(of(&s1g), (S1g, Some(3), Some(1), Some(2)));
        let part = [
            attribute(13, &[5]),
            attribute(14, &[1]),
            attribute(17, &[3]),
        ];
        assert_eq!(of(&part), (He, Some(5), Some(1), None));
        let eht = [
            attribute(18, &[]),
            attribute(19, &[13]),
            attribute(20, &[2]),
        ];
        assert_eq!(of(&eht), (Eht, Some(13), Some(2), Some(320)));
        let uhr = [
            attribute(18, &[]),
            attribute(30, &[17]),
            attribute(20, &[2]),
        ];
        assert_eq!(of(&uhr), (Uhr, Some(17), Some(2), Some(320)));
    }

    #[test]
    fn speeds_fit_in_16_bits_or_not() {
        let small = attribute(1, &60_u16.to_ne_bytes());
        assert_eq!(rate_of(std::slice::from_ref(&small)).unwrap().mbps, 6.0);
        assert_eq!(rate_of(&[number(5, 115_294), small]).unwrap().mbps, 11529.4);
        assert_eq!(rate_of(&[attribute(13, &[5])]), None);
    }

    #[test]
    fn guard_intervals() {
        let of = |attributes: &[Vec<u8>]| {
            let rate = rate_of(&[&[number(5, 100)], attributes].concat()).unwrap();
            rate.guard_interval_ns
        };
        assert_eq!(of(&[]), None);
        assert_eq!(of(&[attribute(2, &[7])]), Some(800));
        assert_eq!(of(&[attribute(2, &[7]), attribute(4, &[])]), Some(400));
        assert_eq!(of(&[attribute(13, &[7]), attribute(15, &[2])]), Some(3200));
        assert_eq!(of(&[attribute(19, &[7]), attribute(21, &[1])]), Some(1600));
        assert_eq!(of(&[attribute(19, &[7]), attribute(21, &[9])]), None);
        assert_eq!(of(&[attribute(23, &[7])]), Some(8000));
        assert_eq!(of(&[attribute(23, &[7]), attribute(4, &[])]), Some(4000));
    }

    #[test]
    fn access_points_are_read() {
        let message = nested(
            BSS,
            &[
                attribute(1, &AP),
                attribute(3, &7_u64.to_ne_bytes()),
                attribute(6, &everything()),
                attribute(11, &[0, 1]),
                attribute(4, &100_u16.to_ne_bytes()),
                attribute(5, &0x1111_u16.to_ne_bytes()),
                number(2, 5180),
                number(20, 0),
                number(10, 2500),
                attribute(7, &(-5450_i32).to_ne_bytes()),
                number(9, 1),
                number(23, 3),
            ],
        );
        let found = access_point(&message).unwrap();
        assert_eq!(found.bssid, MacAddress(AP));
        assert_eq!(found.ssid.as_deref(), Some("example"));
        assert_eq!((found.channel, found.band), (Some(36), Some(Band::Ghz5)));
        assert_eq!(
            (found.frequency_mhz, found.width_mhz),
            (Some(5180), Some(160))
        );
        assert_eq!(found.signal_dbm, Some(-54.5));
        assert_eq!(found.seen_ms_ago, Some(2500));
        assert!(found.associated);
        assert_eq!(found.beacon_interval_tu, Some(100));
        assert_eq!(found.security, ["WPA2-PSK", "WPA3-SAE", "WPA-PSK"]);
        assert_eq!(found.stations, Some(259));
        assert_eq!(found.channel_utilization_percent, Some(20.0));
        assert_eq!(found.country.as_deref(), Some("US"));
    }

    #[test]
    fn newer_beacons_count_more_than_probe_responses() {
        let load = |count| element(11, &[count, 0, 0]);
        let of = |probe_time: u64, beacon_time: u64| {
            let name = element(0, b"example");
            let probe = [name, load(1)].concat();
            let attributes = [
                attribute(1, &AP),
                attribute(3, &probe_time.to_ne_bytes()),
                attribute(6, &probe),
                attribute(13, &beacon_time.to_ne_bytes()),
                attribute(11, &[element(0, b""), load(2)].concat()),
            ];
            let found = access_point(&nested(BSS, &attributes)).unwrap();
            assert_eq!(found.ssid.as_deref(), Some("example"));
            found.stations
        };
        assert_eq!(of(100, 200), Some(2));
        assert_eq!(of(200, 100), Some(1));
        assert_eq!(of(0, 0), Some(1));
    }

    #[test]
    fn access_points_without_elements_have_less() {
        let found = access_point(&nested(BSS, &[attribute(1, &AP), number(9, 0)])).unwrap();
        assert_eq!((found.ssid, found.associated), (None, false));
        assert_eq!((found.generation, found.width_mhz), (None, None));
        assert!(found.security.is_empty());
        assert!(access_point(&nested(BSS, &[number(2, 5180)])).is_none());
        assert!(access_point(&[]).is_none());
    }

    #[test]
    fn power_saving_is_on_or_off() {
        assert_eq!(power_save(&number(PS_STATE, 0)), Some(false));
        assert_eq!(power_save(&number(PS_STATE, 1)), Some(true));
        assert_eq!(power_save(&number(PS_STATE, 2)), None);
        assert_eq!(power_save(&[]), None);
    }

    #[test]
    fn the_use_of_channels_is_read() {
        let time = |kind, ms: u64| attribute(kind, &ms.to_ne_bytes());
        let message = nested(
            SURVEY_INFO,
            &[
                number(1, 2437),
                attribute(2, &[0xa1]),
                attribute(3, &[]),
                time(4, 1000),
                time(5, 400),
                time(6, 1),
                time(7, 300),
                time(8, 50),
            ],
        );
        assert_eq!(
            channel_use(&message),
            Some(ChannelUse {
                frequency_mhz: 2437,
                channel: Some(6),
                in_use: true,
                noise_dbm: Some(-95),
                active_ms: Some(1000),
                busy_ms: Some(400),
                rx_ms: Some(300),
                tx_ms: Some(50),
            })
        );
        let little = channel_use(&nested(SURVEY_INFO, &[number(1, 2412)])).unwrap();
        assert_eq!((little.in_use, little.noise_dbm), (false, None));
        assert!(channel_use(&nested(SURVEY_INFO, &[time(4, 1)])).is_none());
    }

    #[test]
    fn regulatory_rules_are_read() {
        let weather = [
            number(rule::FLAGS, 1 << 4 | 1 << 11 | 1 << 31),
            number(rule::START, 5_250_000),
            number(rule::END, 5_330_500),
            number(rule::MAX_WIDTH, 80_000),
            number(rule::MAX_ANTENNA_GAIN, 600),
            number(rule::MAX_EIRP, 2450),
            number(rule::DFS_CAC_TIME, 60_000),
        ];
        let message = [
            attribute(REG_ALPHA2, b"DE\0"),
            attribute(DFS_REGION, &[2]),
            nested(
                REG_RULES,
                &[
                    nested(0, &weather),
                    nested(1, &[number(rule::MAX_ANTENNA_GAIN, 0)]),
                ],
            ),
            number(WIPHY, 0),
            attribute(WIPHY_SELF_MANAGED_REG, &[]),
        ]
        .concat();
        let found = regulatory(&message);
        assert_eq!((found.phy, found.self_managed), (Some(0), true));
        assert_eq!(found.country.as_deref(), Some("DE"));
        assert_eq!(found.dfs, Some(DfsRegion::Etsi));
        assert_eq!(
            found.rules,
            [
                RegulatoryRule {
                    start_mhz: Some(5250.0),
                    end_mhz: Some(5330.5),
                    max_width_mhz: Some(80.0),
                    max_antenna_gain_dbi: Some(6.0),
                    max_eirp_dbm: Some(24.5),
                    dfs_check_ms: Some(60_000),
                    flags: ["DFS", "AUTO-BW", "FLAG-31"].map(str::to_owned).to_vec(),
                },
                RegulatoryRule {
                    start_mhz: None,
                    end_mhz: None,
                    max_width_mhz: None,
                    max_antenna_gain_dbi: None,
                    max_eirp_dbm: None,
                    dfs_check_ms: None,
                    flags: vec![],
                },
            ]
        );
        let empty = regulatory(&[]);
        assert_eq!((empty.country, empty.dfs), (None, None));
        let other = regulatory(&attribute(DFS_REGION, &[9]));
        assert_eq!(other.dfs, Some(DfsRegion::Unknown(9)));
    }

    #[test]
    fn messages_that_are_broken_are_harmless() {
        let links = [nested(
            1,
            &[attribute(MLO_LINK_ID, &[0]), tuning(5180, 3, 5210)],
        )];
        let interfaces = [
            interface_message(),
            tuning(5180, 5, 5250),
            nested(MLO_LINKS, &links),
        ]
        .concat();
        let chains = nested(CHAIN_SIGNAL, &[attribute(0, &[1])]);
        let station = station_message(&[he_rate(8), chains, flags(1, 1)]);
        let station = [station, interfaces.clone()].concat();
        let scan = nested(BSS, &[attribute(1, &AP), attribute(6, &everything())]);
        let rules = nested(REG_RULES, &[nested(0, &[number(rule::START, 1)])]);
        for message in [interfaces, station, scan, rules] {
            for length in 0..=message.len() {
                read(&message[..length]);
            }
            for position in 0..message.len() {
                for value in [0, 1, 4, 0x7f, 0xff] {
                    let mut message = message.clone();
                    message[position] = value;
                    read(&message);
                }
            }
        }
    }

    /// Reads everything that there is to read.
    fn read(message: &[u8]) {
        let _ = (access_point(message), channel_use(message));
        let _ = (regulatory(message), power_save(message));
        if let Some(interface) = interface(message) {
            let messages = [message.to_vec()];
            let _ = link(&interface, &messages, &messages);
        }
    }
}
