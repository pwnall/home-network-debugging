//! Pages that are mostly one long table.

use std::collections::HashMap;

use serde::Serialize;

use crate::document::Document;

/// A device that the gateway has seen on the home network.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Device {
    /// The MAC address.
    pub mac: String,
    /// The name that the gateway found or made up. It can be wrong: it guesses from the MAC address.
    pub name: Option<String>,
    /// The IPv4 address.
    pub ipv4: Option<String>,
    /// When the device was last active. Empty while the Internet connection is down.
    pub last_activity: Option<String>,
    /// Whether the device is there now.
    pub on: Option<bool>,
    /// `static` or `dhcp`.
    pub allocation: Option<String>,
    /// The port or radio that the device is behind.
    pub connection: Option<String>,
    /// The speed and duplex mode of the connection.
    pub speed: Option<String>,
    /// IPv6 addresses.
    pub ipv6: Vec<DeviceAddress>,
}

/// An IPv6 address of a device.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DeviceAddress {
    /// The address.
    pub address: String,
    /// `slaac` or `dhcp`.
    pub kind: Option<String>,
}

/// Reads the Device List page. One table has the rows of all devices, one after the other.
#[must_use]
pub fn parse_devices(doc: &Document) -> Vec<Device> {
    let mut devices: Vec<Device> = Vec::new();
    let rows = doc.sections.iter().flat_map(|section| section.rows());
    for row in rows {
        let [label, value] = row else {
            continue;
        };
        if label == "MAC Address" {
            devices.push(Device {
                mac: value.clone(),
                ..Device::default()
            });
            continue;
        }
        let Some(device) = devices.last_mut() else {
            continue;
        };
        let some = Some(value.clone()).filter(|value| !value.is_empty());
        match label.as_str() {
            "Name" => device.name = some,
            "IPv4 Address" => device.ipv4 = some,
            "IPv4 Address / Name" => {
                let (ipv4, name) = value.split_once(" / ").unwrap_or((value, ""));
                device.ipv4 = Some(ipv4.trim().to_owned()).filter(|ipv4| !ipv4.is_empty());
                device.name = Some(name.trim().to_owned()).filter(|name| !name.is_empty());
            }
            "Last Activity" => device.last_activity = some,
            "Status" => device.on = super::on_off(value),
            "Allocation" => device.allocation = some,
            "Connection Type" => device.connection = some,
            "Connection Speed" => device.speed = some,
            "IPv6 Address" => device.ipv6.push(DeviceAddress {
                address: value.clone(),
                kind: None,
            }),
            "Type" => {
                if let Some(address) = device.ipv6.last_mut() {
                    address.kind = some;
                }
            }
            _ => {}
        }
    }
    devices
}

/// Whether an active device has the public address, as IP Passthrough is meant to bring about. `None` if
/// that cannot be told.
///
/// The status pages say that passthrough is on, and show the public address, even while the device in
/// question has a private one.
#[must_use]
pub fn public_address_is_used(devices: &[Device], public: Option<&str>) -> Option<bool> {
    let public = public.filter(|address| !address.is_empty())?;
    Some(
        devices
            .iter()
            .any(|device| device.on == Some(true) && device.ipv4.as_deref() == Some(public)),
    )
}

/// The NAT Table page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NatTable {
    /// How many sessions fit.
    pub available: u32,
    /// How many sessions there are, as counted by the gateway.
    pub in_use: u32,
    /// The sessions. They include connections that are only routed, as with IP Passthrough and IPv6.
    pub sessions: Vec<NatSession>,
}

/// A connection that the gateway tracks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[allow(missing_docs)]
pub struct NatSession {
    /// `ipv4` or `ipv6`.
    pub family: String,
    /// `tcp`, `udp`, and so on.
    pub protocol: String,
    /// Seconds until the gateway forgets the connection.
    pub lifetime: Option<u64>,
    pub tcp_state: Option<String>,
    pub source: String,
    pub source_port: Option<u16>,
    pub destination: String,
    pub destination_port: Option<u16>,
    /// The source address on the Internet.
    pub nat_source: Option<String>,
    /// Whether packets were seen in both directions.
    pub bidirectional: bool,
}

impl NatTable {
    /// Reads the NAT Table page.
    #[must_use]
    pub fn parse(doc: &Document) -> Option<Self> {
        let sessions = doc
            .sections
            .iter()
            .flat_map(|section| &section.tables)
            .flat_map(|table| table.records("IP Family"))
            .map(|record| {
                let get = |name: &str| text(&record, name);
                NatSession {
                    family: get("IP Family").unwrap_or_default(),
                    protocol: get("Protocol").unwrap_or_default(),
                    lifetime: get("Lifetime").and_then(|n| n.parse().ok()),
                    tcp_state: get("TCP State"),
                    source: get("Source Address").unwrap_or_default(),
                    source_port: get("Source Port").and_then(|n| n.parse().ok()),
                    destination: get("Destination Address").unwrap_or_default(),
                    destination_port: get("Destination Port").and_then(|n| n.parse().ok()),
                    nat_source: get("NAT Source Address"),
                    bidirectional: get("Bidirectional").is_some(),
                }
            })
            .collect();
        Some(Self {
            available: doc.value("Total sessions available")?.parse().ok()?,
            in_use: doc.value("Total sessions in use")?.parse().ok()?,
            sessions,
        })
    }
}

/// An entry of the firewall log.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LogEntry {
    /// When it happened, by the gateway's clock.
    pub time: String,
    /// The source address.
    pub source: String,
    /// The destination address.
    pub destination: String,
    /// The protocol.
    pub protocol: String,
    /// Why the packet was dropped.
    pub reason: String,
}

/// Reads the Logs page.
#[must_use]
pub fn parse_logs(doc: &Document) -> Vec<LogEntry> {
    doc.sections
        .iter()
        .flat_map(|section| &section.tables)
        .flat_map(|table| table.records("No."))
        .map(|record| {
            let get = |name: &str| text(&record, name).unwrap_or_default();
            LogEntry {
                time: get("Date/Time"),
                source: get("SourceIP"),
                destination: get("DestinationIP"),
                protocol: get("Proto"),
                reason: get("Reason"),
            }
        })
        .collect()
}

/// The result of a speed test between the gateway and AT&T.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct SpeedResult {
    /// When the test ended, by the gateway's clock.
    pub time: String,
    /// `upstream` or `downstream`.
    pub direction: String,
    /// The throughput, with protocol overhead.
    pub mbps: Option<f64>,
    /// The average round trip while testing.
    pub latency_ms: Option<f64>,
    /// `Success`, or what went wrong.
    pub status: String,
}

impl SpeedResult {
    /// Reads the results on the Speed Test page, latest first.
    #[must_use]
    pub fn parse_all(doc: &Document) -> Vec<Self> {
        doc.sections
            .iter()
            .flat_map(|section| &section.tables)
            .flat_map(|table| table.records("Test Completion Time"))
            .map(|record| Self {
                time: text(&record, "Test Completion Time").unwrap_or_default(),
                direction: text(&record, "Direction").unwrap_or_default(),
                mbps: text(&record, "Throughput(Mbps)").and_then(|n| n.parse().ok()),
                latency_ms: text(&record, "Average Latency(ms)").and_then(|n| n.parse().ok()),
                status: text(&record, "Status").unwrap_or_default(),
            })
            .collect()
    }
}

fn text(record: &HashMap<&str, &str>, name: &str) -> Option<String> {
    record
        .get(name)
        .filter(|value| !value.is_empty())
        .map(|value| (*value).to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn devices_are_told_apart() {
        let doc = Document::parse(
            r#"<h2>Home Network Devices</h2><table>
            <tr><th>MAC Address</th><td>02:00:00:00:00:01</td></tr>
            <tr><th>Name</th><td>One</td></tr><tr><th>Status</th><td>off</td></tr>
            <tr><td colspan="2"><hr></td></tr>
            <tr><th>MAC Address</th><td>02:00:00:00:00:02</td></tr>
            <tr><th>IPv4 Address / Name</th><td>192.0.2.2
             / Two Words</td></tr><tr><th>Status</th><td>on</td></tr>
            <tr><th>Connection Type</th><td><pre>Ethernet LAN-1
            </pre></td></tr>
            <tr><th>IPv6 Address</th><td>2001:db8::1</td></tr><tr><th>Type</th><td>slaac</td></tr>
            <tr><th>Valid Lifetime</th><td>3600s</td></tr>
            <tr><th>IPv6 Address</th><td>fe80::1</td></tr><tr><th>Type</th><td>dhcp</td></tr>
            </table>"#,
        );
        let devices = parse_devices(&doc);
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0].on, Some(false));
        assert_eq!(devices[0].ipv4, None);
        assert_eq!(devices[1].ipv4.as_deref(), Some("192.0.2.2"));
        assert_eq!(devices[1].name.as_deref(), Some("Two Words"));
        assert_eq!(devices[1].connection.as_deref(), Some("Ethernet LAN-1"));
        let kinds: Vec<_> = devices[1].ipv6.iter().map(|a| a.kind.as_deref()).collect();
        assert_eq!(kinds, [Some("slaac"), Some("dhcp")]);
    }

    #[test]
    fn nat_sessions_are_parsed() {
        let columns = [
            "IP Family",
            "Protocol",
            "Protocol Number",
            "Lifetime",
            "TCP State",
            "Source Address",
            "Source Port",
            "Destination Address",
            "Destination Port",
            "Bidirectional",
        ];
        let header: String = columns.iter().map(|c| format!("<th>{c}</th>")).collect();
        let row = |cells: &[&str]| -> String {
            let cells: String = cells.iter().map(|c| format!("<td>{c}</td>")).collect();
            format!("<tr>{cells}</tr>")
        };
        let doc = Document::parse(&format!(
            "<table><tr><th>Total sessions available</th><td>32767
             </td></tr><tr><th>Total sessions in use</th><td>2</td></tr></table>
             <table><thead><tr>{header}</tr></thead>{}{}</table>",
            row(&[
                "ipv4",
                "tcp",
                "6",
                "9",
                "TIME_WAIT",
                "192.0.2.1",
                "1",
                "192.0.2.2",
                "443",
                "*"
            ]),
            row(&[
                "ipv6",
                "udp",
                "17",
                "28",
                "",
                "2001:db8::1",
                "1",
                "2001:db8::2",
                "53",
                ""
            ]),
        ));
        let nat = NatTable::parse(&doc).unwrap();
        assert_eq!((nat.available, nat.in_use), (32767, 2));
        assert_eq!(nat.sessions[0].tcp_state.as_deref(), Some("TIME_WAIT"));
        assert!(nat.sessions[0].bidirectional);
        assert_eq!(nat.sessions[1].destination_port, Some(53));
        assert_eq!(nat.sessions[1].tcp_state, None);
        assert!(!nat.sessions[1].bidirectional);
    }

    #[test]
    fn logs_and_speed_tests_are_parsed() {
        let doc = Document::parse(
            "<table><thead><tr><th>No.</th><th>Date/Time</th><th>SourceIP</th><th>DestinationIP</th>
             <th>Proto</th><th>Reason</th></tr></thead><tr><td>1</td><td>2026-01-02T03:04:05.6</td>
             <td>192.0.2.1</td><td>192.0.2.2</td><td>UDP</td><td>Policy</td></tr></table>",
        );
        assert_eq!(parse_logs(&doc)[0].reason, "Policy");
        assert!(parse_logs(&Document::parse("<p>empty</p>")).is_empty());

        let doc = Document::parse(
            "<table><thead><th>Test Completion Time</th><th>Direction</th><th>Throughput(Mbps)</th>
             <th>Overhead</th><th>Average Latency(ms)</th><th>Status</th></thead><tbody>
             <tr><td> 01/02/2026 03:04:05</td><td>upstream</td><td> 1279.210000</td><td> 28</td>
             <td> 14.000000</td><td> Success</td></tr></tbody></table>",
        );
        let results = SpeedResult::parse_all(&doc);
        assert_eq!(results[0].mbps, Some(1279.21));
        assert_eq!(results[0].latency_ms, Some(14.0));
        assert_eq!(results[0].status, "Success");
    }
}
