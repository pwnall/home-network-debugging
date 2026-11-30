//! Addresses seen on the ports.

use serde::Serialize;
use serde_json::Value;

use crate::json::Lenient;
use crate::mac::Mac;
use crate::port::PortId;

/// An address that the switch saw on a port.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct MacEntry {
    /// The port.
    pub port: Option<PortId>,
    /// The address.
    pub mac: Option<Mac>,
    /// The VLAN.
    pub vlan: Option<u64>,
    /// Whether somebody set the entry, as opposed to the switch having seen the address.
    pub fixed: Option<bool>,
}

impl MacEntry {
    /// Reads the `mac` area.
    #[must_use]
    pub fn parse_all(value: &Value) -> Vec<Self> {
        let mut entries: Vec<_> = value
            .list("macAddrTable")
            .iter()
            .map(|entry| Self {
                port: entry.get("portID").and_then(PortId::from_json),
                mac: entry.mac("macAddr"),
                vlan: entry.number("vlanID"),
                fixed: entry
                    .text("mode")
                    .map(|mode| !mode.eq_ignore_ascii_case("dynamic")),
            })
            .collect();
        entries.sort();
        entries
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn addresses_are_read_in_the_order_of_the_ports() {
        let entries = MacEntry::parse_all(&json!({"agingTime": 300, "macAddrTable": [
            {"vlanID": 1, "macAddr": "02:00:00:00:00:03", "portID": "t1", "mode": "Dynamic"},
            {"vlanID": 1, "macAddr": "02:00:00:00:00:02", "portID": "10", "mode": "Static"},
            {"vlanID": 1, "macAddr": "02:00:00:00:00:01", "portID": "2", "mode": "Dynamic"},
            {"macAddr": "junk"},
        ]}));
        let ports: Vec<_> = entries
            .iter()
            .map(|entry| entry.port.map(|port| port.to_string()))
            .collect();
        assert_eq!(
            ports,
            [None, Some("2".into()), Some("10".into()), Some("t1".into())]
        );
        assert_eq!(entries[2].fixed, Some(true));
        assert!(MacEntry::parse_all(&json!([])).is_empty());
    }
}
