//! The state of WiFi adapters, as the kernel's nl80211 tells it.
//!
//! This only reads, which every user may do:
//!
//! * [`Wifi::scan_results`] are what the kernel still knows from earlier scans. Nothing here starts a scan.
//! * Drivers differ in what they tell. What they do not is `None`, or an empty list.
//! * On a computer without WiFi, the first question makes the kernel load its module for WiFi, if there is one.
//! * Names of networks and the rest of an [`AccessPoint`] come over the air from anybody. Use
//!   [`printable_ssid`] to show a name.
//! * Counters of packets have 32 bits in the kernel. They start over when they are full, and with each new
//!   connection.

mod channel;
mod decode;
mod elements;
mod netlink;

use std::fmt;

use nix::errno::Errno;
use serde::Serialize;
use wl_nl80211::Nl80211Command;

use crate::address::MacAddress;
use crate::error::{Error, Result};
use netlink::Failure;

pub use channel::{Band, band_of, channel_of};

/// A WiFi network interface.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct WifiInterface {
    /// The index of the network adapter.
    pub index: u32,
    /// The name of the network adapter.
    pub name: String,
    /// The number of the radio, as in `phy0`. Several interfaces can share a radio.
    pub phy: Option<u32>,
    /// What the interface does.
    pub kind: InterfaceKind,
    /// The hardware address in use.
    pub mac: Option<MacAddress>,
    /// The network. Not escaped.
    pub ssid: Option<String>,
    /// The center of the primary channel, which is 20 MHz wide. With several links (MLO), this and the next
    /// fields are about the first.
    pub frequency_mhz: Option<u32>,
    /// The primary channel.
    pub channel: Option<u32>,
    /// The band of the channel.
    pub band: Option<Band>,
    /// How wide the whole channel is. 80 + 80 MHz count as 160 MHz.
    pub width_mhz: Option<u32>,
    /// The center of the whole channel, or of its first half for 80 + 80 MHz.
    pub center_mhz: Option<u32>,
    /// The limit of the transmitter's power.
    pub tx_power_dbm: Option<f64>,
}

/// What a WiFi interface does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum InterfaceKind {
    /// Uses access points.
    Station,
    /// Is an access point.
    AccessPoint,
    /// Is a VLAN of an access point.
    AccessPointVlan,
    /// Is part of a network without access points.
    AdHoc,
    /// Is a bridge between access points, in an old way.
    Wds,
    /// Listens to everything.
    Monitor,
    /// Is part of a mesh.
    MeshPoint,
    /// Uses another device through WiFi Direct.
    P2pClient,
    /// Is used by other devices through WiFi Direct.
    P2pGroupOwner,
    /// Looks for devices with WiFi Direct.
    P2pDevice,
    /// Talks without any network, as vehicles do.
    Ocb,
    /// Looks for nearby devices (NAN).
    Nan,
    /// Another number of the kernel. 0 is a driver's own choice.
    Unknown(u32),
}

/// The connection to an access point.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct WifiLink {
    /// The radio of the access point. With several links (MLO), the access point as a whole.
    pub bssid: MacAddress,
    /// The network. Not escaped.
    pub ssid: Option<String>,
    /// The center of the primary channel, which is 20 MHz wide. With several links (MLO), this and the next
    /// fields are about the first.
    pub frequency_mhz: Option<u32>,
    /// The primary channel.
    pub channel: Option<u32>,
    /// The band of the channel.
    pub band: Option<Band>,
    /// How wide the whole channel is. 80 + 80 MHz count as 160 MHz.
    pub width_mhz: Option<u32>,
    /// The strength of the last packet from the access point.
    pub signal_dbm: Option<i32>,
    /// The average strength of packets from the access point.
    pub signal_average_dbm: Option<i32>,
    /// The average strength of the access point's beacons.
    pub beacon_signal_average_dbm: Option<i32>,
    /// The strength of the last packet at each antenna.
    pub chain_signals_dbm: Vec<i32>,
    /// The speed of the last packets to the access point.
    pub tx: Option<Rate>,
    /// The speed of the last packets from the access point.
    pub rx: Option<Rate>,
    /// The time since this computer joined the access point.
    pub connected_for_seconds: Option<u64>,
    /// The time since the last packet.
    pub inactive_ms: Option<u64>,
    /// Packets to the access point.
    pub tx_packets: Option<u64>,
    /// Packets that were sent again.
    pub tx_retries: Option<u64>,
    /// Packets that were given up.
    pub tx_failed: Option<u64>,
    /// Packets from the access point.
    pub rx_packets: Option<u64>,
    /// Packets from the access point that were dropped, for any reason. Duplicates count too.
    pub rx_dropped: Option<u64>,
    /// How often the access point's beacons stopped.
    pub beacon_loss: Option<u64>,
    /// Bytes to the access point. Starts over at 4 GiB with some drivers.
    pub tx_bytes: Option<u64>,
    /// Bytes from the access point. Starts over at 4 GiB with some drivers.
    pub rx_bytes: Option<u64>,
    /// The driver's estimate of the speed that programs can get.
    pub expected_throughput_mbps: Option<f64>,
    /// The links to the access point if there are several (MLO), by number.
    pub mlo_links: Vec<MloLink>,
}

impl WifiLink {
    const fn new(bssid: MacAddress) -> Self {
        Self {
            bssid,
            ssid: None,
            frequency_mhz: None,
            channel: None,
            band: None,
            width_mhz: None,
            signal_dbm: None,
            signal_average_dbm: None,
            beacon_signal_average_dbm: None,
            chain_signals_dbm: Vec::new(),
            tx: None,
            rx: None,
            connected_for_seconds: None,
            inactive_ms: None,
            tx_packets: None,
            tx_retries: None,
            tx_failed: None,
            rx_packets: None,
            rx_dropped: None,
            beacon_loss: None,
            tx_bytes: None,
            rx_bytes: None,
            expected_throughput_mbps: None,
            mlo_links: Vec::new(),
        }
    }
}

/// One of several links to the same access point (MLO, since WiFi 7).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MloLink {
    /// The number of the link.
    pub link_id: u8,
    /// The radio of the access point. The kernel forgets it if it did not hear it for long.
    pub bssid: Option<MacAddress>,
    /// The center of the primary channel, which is 20 MHz wide.
    pub frequency_mhz: Option<u32>,
    /// The primary channel.
    pub channel: Option<u32>,
    /// The band of the channel.
    pub band: Option<Band>,
    /// How wide the whole channel is.
    pub width_mhz: Option<u32>,
    /// The strength of the last packet from the access point. Kernels until at least 7.0 tell this and the
    /// rest only for the connection as a whole.
    pub signal_dbm: Option<i32>,
    /// The average strength of packets from the access point.
    pub signal_average_dbm: Option<i32>,
    /// The speed of the last packets to the access point.
    pub tx: Option<Rate>,
    /// The speed of the last packets from the access point.
    pub rx: Option<Rate>,
}

impl MloLink {
    const fn new(link_id: u8) -> Self {
        Self {
            link_id,
            bssid: None,
            frequency_mhz: None,
            channel: None,
            band: None,
            width_mhz: None,
            signal_dbm: None,
            signal_average_dbm: None,
            tx: None,
            rx: None,
        }
    }
}

/// How packets are sent.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Rate {
    /// The speed on the air. Programs get less.
    pub mbps: f64,
    /// How wide the signal is. `None` if it only was a part of the channel (OFDMA).
    pub width_mhz: Option<u32>,
    /// The number of the modulation and coding scheme (MCS), as `generation` counts them. For
    /// [`PhyGeneration::Ht`], it includes the streams. [`PhyGeneration::Legacy`] has none.
    pub mcs: Option<u8>,
    /// How many signals are sent at once.
    pub streams: Option<u8>,
    /// The way to send.
    pub generation: PhyGeneration,
    /// The pause between symbols.
    pub guard_interval_ns: Option<u32>,
}

/// The way in which packets are sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PhyGeneration {
    /// Older than WiFi 4.
    Legacy,
    /// WiFi 4.
    Ht,
    /// WiFi 5.
    Vht,
    /// WiFi 6 and 6E.
    He,
    /// WiFi 7.
    Eht,
    /// WiFi 8.
    Uhr,
    /// Below 1 GHz (HaLow).
    S1g,
}

impl fmt::Display for PhyGeneration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Legacy => "legacy",
            Self::Ht => "HT",
            Self::Vht => "VHT",
            Self::He => "HE",
            Self::Eht => "EHT",
            Self::Uhr => "UHR",
            Self::S1g => "S1G",
        })
    }
}

/// An access point that an adapter received.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AccessPoint {
    /// The radio of the access point.
    pub bssid: MacAddress,
    /// The network. `None` if it is hidden. Not escaped.
    pub ssid: Option<String>,
    /// The center of the primary channel, which is 20 MHz wide.
    pub frequency_mhz: Option<u32>,
    /// The primary channel.
    pub channel: Option<u32>,
    /// The band of the channel.
    pub band: Option<Band>,
    /// How wide the whole channel is. 80 + 80 MHz count as 160 MHz.
    pub width_mhz: Option<u32>,
    /// The strength of the last beacon or answer.
    pub signal_dbm: Option<f64>,
    /// How old this is. Can be minutes for the access point in use, as its beacons may not count.
    pub seen_ms_ago: Option<u64>,
    /// Whether the adapter is connected to it.
    pub associated: bool,
    /// The time between beacons, in units of 1.024 ms.
    pub beacon_interval_tu: Option<u16>,
    /// How to join, such as `WPA2-PSK`, `WPA3-SAE`, `OWE`, `WEP` or `open`. Others have the numbers that
    /// they have on the air, such as `00-0f-ac:99`. `RSN` (WPA2 or newer) or `WPA` if the access point does
    /// not tell more. Empty if this is not known.
    pub security: Vec<String>,
    /// How many clients the access point has.
    pub stations: Option<u16>,
    /// For how much of the time the access point finds its channel busy.
    pub channel_utilization_percent: Option<f64>,
    /// The newest generation of WiFi that the access point knows.
    pub generation: Option<Generation>,
    /// The country that the access point says it is in.
    pub country: Option<String>,
    /// What helps clients to change to another access point.
    pub roaming: Roaming,
}

/// A generation of WiFi.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Generation {
    /// Older than WiFi 4.
    Legacy,
    /// WiFi 4, 802.11n.
    Wifi4,
    /// WiFi 5, 802.11ac.
    Wifi5,
    /// WiFi 6, 802.11ax.
    Wifi6,
    /// WiFi 6E, which is 802.11ax at 6 GHz.
    Wifi6e,
    /// WiFi 7, 802.11be.
    Wifi7,
}

impl fmt::Display for Generation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Legacy => "legacy",
            Self::Wifi4 => "WiFi 4",
            Self::Wifi5 => "WiFi 5",
            Self::Wifi6 => "WiFi 6",
            Self::Wifi6e => "WiFi 6E",
            Self::Wifi7 => "WiFi 7",
        })
    }
}

/// What helps clients to change to another access point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Roaming {
    /// Tells clients about the network's other access points (802.11k).
    pub neighbor_reports: bool,
    /// Asks clients to change to a better access point (802.11v).
    pub bss_transition: bool,
    /// Clients can change quickly between access points with the same number (802.11r).
    pub mobility_domain: Option<u16>,
}

/// What the law, as the kernel knows it, allows.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Regulatory {
    /// The radio that the rules are for, as in `phy0`. `None` for the rules of the kernel.
    pub phy: Option<u32>,
    /// Whether the radio's firmware made the rules, so that those of the kernel do not matter.
    pub self_managed: bool,
    /// Two letters, or a number: `00` for rules that are good anywhere, `98` for what several countries have
    /// in common, and `99` for a driver's own rules.
    pub country: Option<String>,
    /// How radars must be avoided. `None` if that is not known.
    pub dfs: Option<DfsRegion>,
    /// What is allowed. Everything else is not.
    pub rules: Vec<RegulatoryRule>,
}

/// How radars must be avoided (DFS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DfsRegion {
    /// As in the United States.
    Fcc,
    /// As in Europe.
    Etsi,
    /// As in Japan.
    Japan,
    /// Another number of the kernel.
    Unknown(u8),
}

/// What is allowed in a range of frequencies.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RegulatoryRule {
    /// Where the range starts.
    pub start_mhz: Option<f64>,
    /// Where the range ends.
    pub end_mhz: Option<f64>,
    /// How wide channels can be, unless `AUTO-BW` combines this range with its neighbors.
    pub max_width_mhz: Option<f64>,
    /// The limit of the antenna's gain. `None` if there is none.
    pub max_antenna_gain_dbi: Option<f64>,
    /// The limit of the power that leaves the antenna.
    pub max_eirp_dbm: Option<f64>,
    /// How long to listen for radars first. 0 stands for the usual time, if there is the flag `DFS`.
    pub dfs_check_ms: Option<u32>,
    /// Limits, such as `DFS`, `NO-OUTDOOR` or `PASSIVE-SCAN`. They have the names that `iw` uses.
    pub flags: Vec<String>,
}

/// How much a channel is used.
///
/// The times are sums since some moment in the past, which is up to the driver.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ChannelUse {
    /// The center of the channel.
    pub frequency_mhz: u32,
    /// The channel.
    pub channel: Option<u32>,
    /// Whether the adapter uses this channel now.
    pub in_use: bool,
    /// The strength of the noise.
    pub noise_dbm: Option<i32>,
    /// How long the adapter was on this channel.
    pub active_ms: Option<u64>,
    /// How much of that time the channel was busy.
    pub busy_ms: Option<u64>,
    /// How much of that time the adapter sent.
    pub tx_ms: Option<u64>,
    /// How much of that time the adapter received.
    pub rx_ms: Option<u64>,
}

/// Asks the kernel's nl80211.
///
/// Several questions can be asked at once. Most take milliseconds. The kernel lets the thread wait while it
/// talks to an adapter, which can take seconds if the firmware hangs.
#[derive(Debug, Clone)]
pub struct Wifi(());

impl Wifi {
    /// Checks that the kernel can be asked. Needs a tokio runtime with I/O and time, as everything else here.
    ///
    /// This works without WiFi too.
    ///
    /// # Errors
    ///
    /// When there is no runtime, or no socket.
    pub fn open() -> Result<Self> {
        netlink::check()
            .map(Self)
            .map_err(|error| Error::io("open a netlink socket", error))
    }

    /// The WiFi network interfaces. Empty if the computer has no WiFi.
    ///
    /// # Errors
    ///
    /// When the kernel does not answer.
    pub async fn interfaces(&self) -> Result<Vec<WifiInterface>> {
        match netlink::list(Nl80211Command::GetInterface, None).await {
            Err(Failure::NoWifi) => Ok(Vec::new()),
            Err(failure) => Err(failed("list WiFi interfaces", failure)),
            Ok(messages) => Ok(messages
                .iter()
                .filter_map(|message| Some(decode::interface(message)?.interface))
                .collect()),
        }
    }

    /// The connection of an interface to its access point. `None` if it is not connected.
    ///
    /// The channel and the rest are read one after the other. If the adapter changes to another access point
    /// at that moment, they can be of different ones.
    ///
    /// # Errors
    ///
    /// When this is not a WiFi interface, or the kernel does not answer.
    pub async fn link(&self, index: u32) -> Result<Option<WifiLink>> {
        let failed = |failure| failed("read the connection to the access point", failure);
        let interface = netlink::get(Nl80211Command::GetInterface, index)
            .await
            .map_err(failed)?;
        let interface = decode::interface(&interface)
            .ok_or_else(|| Error::unexpected("a WiFi interface", "it has no network adapter"))?;
        let kind = interface.interface.kind;
        if !matches!(kind, InterfaceKind::Station | InterfaceKind::P2pClient) {
            return Ok(None);
        }
        let stations = netlink::list(Nl80211Command::GetStation, Some(index))
            .await
            .map_err(failed)?;
        let scan = if interface.has_links() {
            netlink::list(Nl80211Command::GetScan, Some(index))
                .await
                .map_err(failed)?
        } else {
            Vec::new()
        };
        Ok(decode::link(&interface, &stations, &scan))
    }

    /// The access points that the kernel knows from earlier scans. It forgets them after 30 seconds, except
    /// the one in use.
    ///
    /// While a scan runs, some can be missing or doubled.
    ///
    /// # Errors
    ///
    /// When this is not a WiFi interface, or the kernel does not answer.
    pub async fn scan_results(&self, index: u32) -> Result<Vec<AccessPoint>> {
        let messages = netlink::list(Nl80211Command::GetScan, Some(index))
            .await
            .map_err(|failure| failed("list access points", failure))?;
        Ok(messages
            .iter()
            .filter_map(|message| decode::access_point(message))
            .collect())
    }

    /// Whether an interface sleeps between packets. `None` if its driver cannot.
    ///
    /// # Errors
    ///
    /// When this is not a WiFi interface, or the kernel does not answer.
    pub async fn power_save(&self, index: u32) -> Result<Option<bool>> {
        match netlink::get(Nl80211Command::GetPowerSave, index).await {
            Err(failure) if failure.is(libc::EOPNOTSUPP) => Ok(None),
            Err(failure) => Err(failed("read the power saving mode", failure)),
            Ok(message) => Ok(decode::power_save(&message)),
        }
    }

    /// The rules that matter: those of a radio with rules of its own if there is one, or else the kernel's.
    /// `None` if the kernel has no WiFi.
    ///
    /// # Errors
    ///
    /// When the kernel does not answer.
    pub async fn regulatory(&self) -> Result<Option<Regulatory>> {
        let mut domains = self.regulatory_domains().await?;
        let self_managed = domains.iter().position(|domain| domain.self_managed);
        let kernel = domains.iter().position(|domain| domain.phy.is_none());
        Ok(self_managed
            .or(kernel)
            .map(|position| domains.swap_remove(position)))
    }

    /// The rules of the kernel and of each radio that has others. Empty if the kernel has no WiFi.
    ///
    /// # Errors
    ///
    /// When the kernel does not answer.
    pub async fn regulatory_domains(&self) -> Result<Vec<Regulatory>> {
        match netlink::list(Nl80211Command::GetReg, None).await {
            Err(Failure::NoWifi) => Ok(Vec::new()),
            Err(failure) => Err(failed("read the regulatory rules", failure)),
            Ok(messages) => Ok(messages
                .iter()
                .map(|message| decode::regulatory(message))
                .collect()),
        }
    }

    /// How much each channel is used. Empty if the driver does not tell.
    ///
    /// # Errors
    ///
    /// When this is not a WiFi interface, or the kernel does not answer.
    pub async fn survey(&self, index: u32) -> Result<Vec<ChannelUse>> {
        match netlink::list(Nl80211Command::GetSurvey, Some(index)).await {
            Err(failure) if failure.is(libc::EOPNOTSUPP) => Ok(Vec::new()),
            Err(failure) => Err(failed("read the use of channels", failure)),
            Ok(messages) => Ok(messages
                .iter()
                .filter_map(|message| decode::channel_use(message))
                .collect()),
        }
    }
}

fn failed(what: &str, failure: Failure) -> Error {
    match failure {
        Failure::NoWifi => Error::Unsupported("this computer's kernel has no WiFi".to_owned()),
        failure if failure.is(libc::ENODEV) => {
            Error::Unsupported("this network adapter is not a WiFi adapter".to_owned())
        }
        Failure::Io(error) => Error::kernel(what, error),
    }
}

/// The same as [`Wifi::link`], for programs without async code.
///
/// # Errors
///
/// When there is no such adapter, it is not a WiFi interface, or the kernel does not answer.
pub fn read_link_blocking(interface: &str) -> Result<Option<WifiLink>> {
    blocking(interface, async |wifi, index| wifi.link(index).await)
}

/// The same as [`Wifi::power_save`], for programs without async code.
///
/// # Errors
///
/// When there is no such adapter, it is not a WiFi interface, or the kernel does not answer.
pub fn power_save_blocking(interface: &str) -> Result<Option<bool>> {
    blocking(interface, async |wifi, index| wifi.power_save(index).await)
}

fn blocking<T: Send>(
    interface: &str,
    read: impl AsyncFnOnce(Wifi, u32) -> Result<T> + Send,
) -> Result<T> {
    let index = nix::net::if_::if_nametoindex(interface).map_err(|error| match error {
        Errno::ENODEV | Errno::ENXIO | Errno::EINVAL | Errno::ENAMETOOLONG => {
            Error::NoSuchAdapter(interface.to_owned())
        }
        error => Error::io("look for the network adapter", error.into()),
    })?;
    let run = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| Error::io("start a runtime", error))?
            .block_on(async { read(Wifi::open()?, index).await })
    };
    // A thread that already has a runtime cannot start another.
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .spawn_scoped(scope, run)
            .map_err(|error| Error::io("start a thread", error))?
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

/// The name of a network in a form that is safe to show: characters that cannot be seen, or that change how
/// others are shown, are escaped as in Rust, such as `\n` or `\u{202e}`. So are backslashes, and accents that
/// are characters of their own.
#[must_use]
pub fn printable_ssid(ssid: &str) -> String {
    let mut text = String::with_capacity(ssid.len());
    for character in ssid.chars() {
        match character {
            '\'' | '"' => text.push(character),
            _ => text.extend(character.escape_debug()),
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOOPBACK: u32 = 1;

    #[test]
    fn names_are_safe_to_show() {
        for (ssid, shown) in [
            ("Bob's \"net\"", "Bob's \"net\""),
            ("café 日本 😀", "café 日本 😀"),
            ("a\\b", "a\\\\b"),
            ("a\x1b[2Jb\r\n\0", "a\\u{1b}[2Jb\\r\\n\\0"),
            ("a\u{202e}b\u{200b}", "a\\u{202e}b\\u{200b}"),
            ("\u{301}a", "\\u{301}a"),
            ("cafe\u{301}", "cafe\\u{301}"),
            ("\\'\\\"\\n", "\\\\'\\\\\"\\\\n"),
            ("\u{fffd}", "\u{fffd}"),
        ] {
            assert_eq!(printable_ssid(ssid), shown);
        }
    }

    #[test]
    fn values_are_serialized_by_name() {
        let json = |value| serde_json::to_string(&value).unwrap();
        assert_eq!(json(InterfaceKind::P2pGroupOwner), "\"p2p_group_owner\"");
        assert_eq!(json(InterfaceKind::Unknown(99)), "{\"unknown\":99}");
        assert_eq!(
            serde_json::to_string(&Generation::Wifi6e).unwrap(),
            "\"wifi6e\""
        );
        assert_eq!(serde_json::to_string(&PhyGeneration::He).unwrap(), "\"he\"");
    }

    #[test]
    fn generations_have_an_order() {
        assert!(Generation::Wifi6e > Generation::Wifi6);
        assert_eq!(Generation::Wifi6e.to_string(), "WiFi 6E");
        assert_eq!(PhyGeneration::Eht.to_string(), "EHT");
    }

    #[tokio::test]
    async fn the_loopback_adapter_is_not_wifi() {
        let Ok(wifi) = Wifi::open() else { return };
        let interfaces = wifi.interfaces().await.unwrap();
        assert!(interfaces.iter().all(|found| found.index != LOOPBACK));
        for error in [
            wifi.link(LOOPBACK).await.unwrap_err(),
            wifi.scan_results(LOOPBACK).await.unwrap_err(),
            wifi.power_save(LOOPBACK).await.unwrap_err(),
            wifi.survey(LOOPBACK).await.unwrap_err(),
        ] {
            assert!(matches!(error, Error::Unsupported(_)), "{}", error.chain());
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn many_questions_can_be_asked_at_once() {
        let Ok(wifi) = Wifi::open() else { return };
        if wifi.regulatory().await.unwrap().is_none() {
            return;
        }
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let wifi = wifi.clone();
                tokio::spawn(async move {
                    for _ in 0..10 {
                        wifi.regulatory_domains().await.unwrap();
                        wifi.interfaces().await.unwrap();
                    }
                })
            })
            .collect();
        for task in tasks {
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn questions_that_are_given_up_do_not_disturb_others() {
        let Ok(wifi) = Wifi::open() else { return };
        if wifi.regulatory().await.unwrap().is_none() {
            return;
        }
        for delay in 0..20 {
            let delay = std::time::Duration::from_micros(delay * 50);
            let _ = tokio::time::timeout(delay, wifi.regulatory_domains()).await;
            wifi.regulatory_domains().await.unwrap();
        }
    }

    #[tokio::test]
    async fn the_kernel_has_rules_if_there_is_wifi() {
        let Ok(wifi) = Wifi::open() else { return };
        let Some(rules) = wifi.regulatory().await.unwrap() else {
            return;
        };
        assert!(rules.country.is_some());
        assert!(!rules.rules.is_empty());
    }

    #[tokio::test]
    async fn tasks_can_use_it() {
        fn check<T: Send>(_: T) {}
        let Ok(wifi) = Wifi::open() else { return };
        check(wifi.interfaces());
        check(wifi.link(LOOPBACK));
        check(&wifi);
    }

    #[test]
    fn sockets_need_a_runtime() {
        assert!(matches!(Wifi::open(), Err(Error::Io { .. })));
    }

    #[test]
    fn blocking_calls_refuse_other_adapters() {
        let link = read_link_blocking("no-such-adapter");
        assert!(matches!(link, Err(Error::NoSuchAdapter(_))));
        assert!(matches!(
            power_save_blocking("\0"),
            Err(Error::NoSuchAdapter(_))
        ));
        assert!(read_link_blocking("lo").is_err());
        assert!(power_save_blocking("lo").is_err());
    }

    #[tokio::test]
    async fn blocking_calls_work_in_async_code() {
        assert!(read_link_blocking("lo").is_err());
    }
}
