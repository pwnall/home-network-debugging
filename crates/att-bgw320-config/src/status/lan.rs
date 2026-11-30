//! The home side of the gateway.

use serde::Serialize;

use super::{number, on_off, text};
use crate::document::{Document, Section};

/// The Home Network Status page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Lan {
    /// The gateway's address.
    pub ipv4: Option<String>,
    /// Whether the gateway hands out addresses.
    pub dhcp: Option<bool>,
    /// The first address that it hands out.
    pub dhcp_start: Option<String>,
    /// The last address that it hands out.
    pub dhcp_end: Option<String>,
    /// Addresses that are in use.
    pub dhcp_leases: Option<u32>,
    /// Whether one device gets the public address.
    pub ip_passthrough: Option<bool>,
    /// The public address that it gets.
    pub ip_passthrough_address: Option<String>,
    /// The network interfaces.
    pub interfaces: Vec<Interface>,
    /// The gateway's IPv6 network.
    pub ipv6_subnet: Option<String>,
    /// The IPv6 network that is delegated to a router behind the gateway.
    pub ipv6_delegated: Option<String>,
    /// Counters of IPv6 packets that could not be sent to the home.
    pub ipv6_tx_discards: Option<u64>,
    /// The Ethernet ports.
    pub ports: Vec<Port>,
}

/// A kind of network interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Interface {
    /// The interface, such as `5G Ethernet`.
    pub name: String,
    /// Whether it is turned on.
    pub enabled: Option<bool>,
    /// Devices that are there now.
    pub active: Option<u32>,
    /// Devices that were there before.
    pub inactive: Option<u32>,
}

/// An Ethernet port.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Port {
    /// The number printed on the gateway.
    pub number: usize,
    /// Whether something is connected.
    pub up: Option<bool>,
    /// The link speed. Port 1 does up to 5 Gbps, and the others 1 Gbps.
    pub mbps: Option<u64>,
    /// Packets towards the home.
    pub tx: PortCounters,
    /// Packets from the home.
    pub rx: PortCounters,
}

/// Counters of one direction of an Ethernet port, since the last restart.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[allow(missing_docs)]
pub struct PortCounters {
    pub packets: Option<u64>,
    /// Only 32 bits, so it wraps around every 34 seconds at 1 Gbps.
    pub bytes: Option<u64>,
    pub unicast: Option<u64>,
    pub multicast: Option<u64>,
    pub dropped: Option<u64>,
    pub errors: Option<u64>,
}

impl Lan {
    /// Reads the Home Network Status page.
    #[must_use]
    pub fn parse(doc: &Document) -> Option<Self> {
        let main = doc.section("Home Network Status");
        let ipv6 = doc.section("IPv6");
        let ports = parse_ports(doc.section("LAN Ethernet Statistics")?);
        if ports.is_empty() {
            return None;
        }
        let interfaces = doc
            .section("Interfaces")
            .and_then(|section| section.tables.first())
            .map(|table| {
                table
                    .records("Interface")
                    .map(|record| Interface {
                        name: record["Interface"].to_owned(),
                        enabled: record.get("Status").copied().and_then(on_off),
                        active: record.get("Active Devices").and_then(|n| n.parse().ok()),
                        inactive: record.get("Inactive Devices").and_then(|n| n.parse().ok()),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let on = |label| text(main, label).as_deref().and_then(on_off);
        Some(Self {
            ipv4: text(main, "Device IPv4 Address"),
            dhcp: on("DHCP Server"),
            dhcp_start: text(main, "DHCPv4 Start Address"),
            dhcp_end: text(main, "DHCPv4 End Address"),
            dhcp_leases: number(main, "DHCP Leases Allocated"),
            ip_passthrough: on("IP Passthrough Status"),
            ip_passthrough_address: text(main, "IP Passthrough Address"),
            interfaces,
            ipv6_subnet: text(ipv6, "IPv6 Addressing Subnet (including length)"),
            ipv6_delegated: text(ipv6, "IPv6 Delegated Prefix Subnet (including length)"),
            ipv6_tx_discards: number(doc.section("IPv6 Statistics"), "Transmit Discards"),
            ports,
        })
    }
}

/// One column per port, and one row per value.
fn parse_ports(section: &Section) -> Vec<Port> {
    let Some(table) = section.tables.first() else {
        return Vec::new();
    };
    let Some(header) = table
        .rows
        .iter()
        .find(|row| row.iter().any(|cell| cell.starts_with("Port ")))
    else {
        return Vec::new();
    };
    header
        .iter()
        .enumerate()
        .filter_map(|(column, cell)| {
            let number = cell.strip_prefix("Port ")?.parse().ok()?;
            let cell = |label: &str| Some(section.row(label)?.get(column)?.as_str());
            let count = |label: &str| cell(label)?.parse::<u64>().ok();
            let counters = |direction: &str| PortCounters {
                packets: count(&format!("{direction} Packets")),
                bytes: count(&format!("{direction} Bytes")),
                unicast: count(&format!("{direction} Unicast")),
                multicast: count(&format!("{direction} Multicast")),
                dropped: count(&format!("{direction} Dropped")),
                errors: count(&format!("{direction} Errors")),
            };
            Some(Port {
                number,
                up: cell("State").and_then(on_off),
                mbps: count("Transmit Speed").map(|bps| bps / 1_000_000),
                tx: counters("Transmit"),
                rx: counters("Receive"),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_are_columns() {
        let doc = Document::parse(
            "<h1>Home Network Status</h1><table>
             <tr><th>DHCP Server</th><td>On</td></tr>
             <tr><th>IP Passthrough Status</th><td> On (public IP address) </td></tr></table>
             <h2>Interfaces</h2><table><thead><tr><th>Interface</th><th>Status</th>
             <th>Active Devices</th><th>Inactive Devices</th></tr></thead>
             <tr><td>5G Ethernet</td><td>Enabled</td><td>1</td><td>2</td></tr></table>
             <h2>LAN Ethernet Statistics</h2><table>
             <tr><th>&nbsp;</th><th>Port 1</th><th>Port 2</th></tr>
             <tr><th>State</th><td>up</td><td>down</td></tr>
             <tr><th>Transmit Speed</th><td>2500000000</td><td>0</td></tr>
             <tr><th>Transmit Dropped</th><td>21365</td><td>0</td></tr>
             <tr><th>Receive Errors</th><td>1</td><td>0</td></tr></table>",
        );
        let lan = Lan::parse(&doc).unwrap();
        assert_eq!(lan.dhcp, Some(true));
        assert_eq!(lan.ip_passthrough, Some(true));
        assert_eq!(lan.interfaces[0].inactive, Some(2));
        assert_eq!(lan.ports.len(), 2);
        assert_eq!(lan.ports[0].number, 1);
        assert_eq!(lan.ports[0].mbps, Some(2500));
        assert_eq!(lan.ports[0].tx.dropped, Some(21365));
        assert_eq!(lan.ports[0].rx.errors, Some(1));
        assert_eq!(lan.ports[0].rx.packets, None);
        assert_eq!(lan.ports[1].up, Some(false));
    }

    #[test]
    fn other_pages_have_no_ports() {
        assert_eq!(Lan::parse(&Document::parse("<h1>Login</h1>")), None);
    }
}
