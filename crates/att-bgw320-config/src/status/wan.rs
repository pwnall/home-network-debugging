//! The gateway itself, and its Internet connection.

use std::time::Duration;

use serde::Serialize;

use super::{number, on_off, text, uptime};
use crate::document::Document;

/// The System Information page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SystemInfo {
    /// The manufacturer of this unit.
    pub manufacturer: Option<String>,
    /// The model, such as `BGW320-500`.
    pub model: String,
    /// The serial number.
    pub serial: Option<String>,
    /// The software version.
    pub software: Option<String>,
    /// The MAC address of the WAN side.
    pub mac: Option<String>,
    /// When the unit first connected.
    pub first_use: Option<String>,
    /// Time since the last restart.
    #[serde(rename = "uptime_seconds", serialize_with = "as_seconds")]
    pub uptime: Option<Duration>,
    /// The gateway's clock. Empty while the Internet connection is down.
    pub time: Option<String>,
    /// The board and system identifiers.
    pub hardware: Option<String>,
}

pub(super) fn as_seconds<S: serde::Serializer>(
    duration: &Option<Duration>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    duration
        .map(|duration| duration.as_secs())
        .serialize(serializer)
}

impl SystemInfo {
    /// Reads the System Information page.
    #[must_use]
    pub fn parse(doc: &Document) -> Option<Self> {
        let value = |label| {
            doc.value(label)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
        };
        Some(Self {
            manufacturer: value("Manufacturer"),
            model: value("Model Number")?,
            serial: value("Serial Number"),
            software: value("Software Version"),
            mac: value("MAC Address"),
            first_use: value("First Use Date"),
            uptime: doc.value("Time Since Last Reboot").and_then(uptime),
            time: value("Current Date/Time"),
            hardware: value("Hardware Version"),
        })
    }
}

/// The Broadband Status page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Broadband {
    /// `FIBER` or `ETHERNET`.
    pub source: Option<String>,
    /// Whether the Internet connection is up.
    pub up: bool,
    /// The kind of AT&T network.
    pub network_type: Option<String>,
    /// The public IPv4 address.
    pub ipv4: Option<String>,
    /// AT&T's IPv4 router.
    pub ipv4_gateway: Option<String>,
    /// The MAC address of the WAN side.
    pub mac: Option<String>,
    /// AT&T's DNS servers.
    pub dns: Vec<String>,
    /// The largest IPv4 packet.
    pub mtu: Option<u32>,
    /// Whether the link to the optical module is up.
    pub line_up: Option<bool>,
    /// The speed of the link to the optical module.
    pub line_mbps: Option<u32>,
    /// The duplex mode of the link to the optical module.
    pub line_duplex: Option<String>,
    /// Whether IPv6 works.
    pub ipv6_up: Option<bool>,
    /// The way in which IPv6 is provided.
    pub ipv6_service: Option<String>,
    /// The public IPv6 address of the WAN side.
    pub ipv6: Option<String>,
    /// AT&T's IPv6 router.
    pub ipv6_gateway: Option<String>,
    /// The largest IPv6 packet.
    pub ipv6_mtu: Option<u32>,
    /// The state of the optical link, such as `OPERATION (O5)`.
    pub pon_state: Option<String>,
    /// Whether the optical module's Ethernet side is up.
    pub uni_up: Option<bool>,
    /// Counters since the last restart.
    pub counters: WanCounters,
}

/// Counters of the WAN interface since the last restart, or since they were cleared. Despite the page's
/// heading, they include IPv6.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[allow(missing_docs)]
pub struct WanCounters {
    pub rx_packets: Option<u64>,
    pub tx_packets: Option<u64>,
    /// 64 bits, unlike the LAN ports' counters.
    pub rx_bytes: Option<u64>,
    /// 64 bits, unlike the LAN ports' counters.
    pub tx_bytes: Option<u64>,
    pub rx_drops: Option<u64>,
    pub tx_drops: Option<u64>,
    pub rx_errors: Option<u64>,
    pub tx_errors: Option<u64>,
    pub collisions: Option<u64>,
}

impl WanCounters {
    /// All counters.
    pub(crate) fn values(&self) -> impl Iterator<Item = Option<u64>> {
        [
            self.rx_packets,
            self.tx_packets,
            self.rx_bytes,
            self.tx_bytes,
            self.rx_drops,
            self.tx_drops,
            self.rx_errors,
            self.tx_errors,
            self.collisions,
        ]
        .into_iter()
    }
}

impl Broadband {
    /// Reads the Broadband Status page.
    #[must_use]
    pub fn parse(doc: &Document) -> Option<Self> {
        let primary = doc.section("Primary Broadband");
        let line = doc.section("Ethernet Status");
        let ipv6 = doc.section("IPv6");
        let counters = doc.section("IPv4 Statistics");
        let pon = doc.section("GPON Status");
        let on = |value: Option<String>| value.as_deref().and_then(on_off);
        Some(Self {
            source: text(primary, "Broadband Connection Source"),
            up: on(text(primary, "Broadband Connection"))?,
            network_type: text(primary, "Broadband Network Type"),
            ipv4: text(primary, "Broadband IPv4 Address"),
            ipv4_gateway: text(primary, "Gateway IPv4 Address"),
            mac: text(primary, "MAC Address"),
            dns: ["Primary DNS", "Secondary DNS"]
                .into_iter()
                .filter_map(|label| text(primary, label))
                .collect(),
            mtu: number(primary, "MTU"),
            line_up: on(text(line, "Line State")),
            line_mbps: number(line, "Current Speed (Mbps)"),
            line_duplex: text(line, "Current Duplex"),
            ipv6_up: on(text(ipv6, "Status")),
            ipv6_service: text(ipv6, "Service Type"),
            ipv6: text(ipv6, "Global Unicast IPv6 Address"),
            ipv6_gateway: text(ipv6, "Default IPv6 Gateway Address"),
            ipv6_mtu: number(ipv6, "MTU"),
            pon_state: text(pon, "PON Link Status"),
            uni_up: on(text(pon, "UNI Status")),
            counters: WanCounters {
                rx_packets: number(counters, "Receive Packets"),
                tx_packets: number(counters, "Transmit Packets"),
                rx_bytes: number(counters, "Receive Bytes"),
                tx_bytes: number(counters, "Transmit Bytes"),
                rx_drops: number(counters, "Receive Drops"),
                tx_drops: number(counters, "Transmit Drops"),
                rx_errors: number(counters, "Receive Errors"),
                tx_errors: number(counters, "Transmit Errors"),
                collisions: number(counters, "Collisions"),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broadband_status_is_parsed() {
        let doc = Document::parse(
            "<h1>Broadband Status</h1><h2>Primary Broadband</h2><table>
             <tr><th>Broadband Connection Source</th><td> FIBER </td></tr>
             <tr><th>Broadband Connection</th><td>Up</td></tr>
             <tr><th>Broadband IPv4 Address</th><td>192.0.2.7</td></tr>
             <tr><th>Primary DNS</th><td>198.51.100.1</td></tr>
             <tr><th>Secondary DNS</th><td></td></tr>
             <tr><th>MTU</th><td>1500</td></tr></table>
             <h2>Ethernet Status</h2><table><tr><th>Current Speed (Mbps)</th><td>10000</td></tr></table>
             <h2>IPv6</h2><table><tr><th>Status</th><td>Available</td></tr>
             <tr><th>MTU</th><td>1400</td></tr></table>
             <h2>IPv4 Statistics</h2><table><tr><th>Receive Bytes</th><td>192562876823</td></tr>
             <tr><th>Receive Drops</th><td>11</td></tr></table>
             <h2>GPON Status</h2><table><tr><th>PON Link Status</th><td>OPERATION (O5)</td></tr></table>",
        );
        let wan = Broadband::parse(&doc).unwrap();
        assert!(wan.up);
        assert_eq!(wan.ipv4.as_deref(), Some("192.0.2.7"));
        assert_eq!(wan.dns, ["198.51.100.1"]);
        assert_eq!((wan.mtu, wan.ipv6_mtu), (Some(1500), Some(1400)));
        assert_eq!(wan.line_mbps, Some(10000));
        assert_eq!(wan.counters.rx_bytes, Some(192_562_876_823));
        assert_eq!(wan.counters.rx_drops, Some(11));
        assert_eq!(wan.counters.tx_drops, None);
        assert_eq!(wan.pon_state.as_deref(), Some("OPERATION (O5)"));
    }

    #[test]
    fn other_pages_are_not_broadband_status() {
        assert_eq!(Broadband::parse(&Document::parse("<h1>Login</h1>")), None);
        assert_eq!(SystemInfo::parse(&Document::parse("<h1>Login</h1>")), None);
    }
}
