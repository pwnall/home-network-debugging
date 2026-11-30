//! Multicast groups, and neighbors that use LLDP.

use serde::Serialize;
use serde_json::Value;

use crate::json::Lenient;
use crate::port::PortId;

/// IGMP snooping.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Igmp {
    /// Whether it is on. There are no groups otherwise.
    pub enabled: Option<bool>,
    /// The VLANs.
    pub vlans: Vec<IgmpVlan>,
}

/// IGMP snooping in a VLAN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IgmpVlan {
    /// The VLAN.
    pub vlan: Option<u64>,
    /// Whether it is on.
    pub enabled: Option<bool>,
    /// Whether the switch is the one that asks who listens.
    pub querier: Option<String>,
    /// The address of the one that asks.
    pub querier_ip: Option<String>,
    /// Ports with routers.
    pub router_ports: Option<String>,
    /// The groups.
    pub groups: Vec<Group>,
}

/// A multicast group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Group {
    /// The group's address.
    pub address: Option<String>,
    /// The ports of its members.
    pub ports: Option<String>,
}

impl Igmp {
    /// Reads the `igmp` area.
    #[must_use]
    pub fn parse(value: &Value) -> Self {
        let group = |entry: &Value| Group {
            address: entry
                .text("groupIpAddr")
                .or_else(|| entry.text("groupIPAddr")),
            ports: entry.text("groupMember"),
        };
        let vlan = |entry: &Value| IgmpVlan {
            vlan: entry.number("vlanID"),
            enabled: entry.flag("enable"),
            querier: entry.text("querierStatus"),
            querier_ip: entry.text("querierIP").filter(|ip| ip != "0"),
            router_ports: entry.text("routerDynamicList"),
            groups: entry.list("groupList").iter().map(group).collect(),
        };
        Self {
            enabled: value.flag("enable"),
            vlans: value.list("vlan").iter().map(vlan).collect(),
        }
    }
}

/// A device that tells about itself with LLDP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Neighbor {
    /// The port that it is at.
    pub port: PortId,
    /// The device, often as its Ethernet address.
    pub chassis: Option<String>,
    /// The device's name.
    pub name: Option<String>,
    /// What the device says it is.
    pub description: Option<String>,
    /// The device's port.
    pub remote_port: Option<String>,
    /// The kind of link, as seen from there.
    pub link: Option<String>,
    /// The device's largest frame, in bytes.
    pub max_frame: Option<u64>,
}

impl Neighbor {
    /// Reads an entry of the `lldp-neighbors` area.
    #[must_use]
    pub fn parse(value: &Value) -> Option<Self> {
        Some(Self {
            port: PortId::from_json(value.get("portNo")?)?,
            chassis: value.text("chassisID"),
            name: value.text("sysName"),
            // Yes, misspelled.
            description: value.text("sysDescption"),
            remote_port: value.text("remoteID"),
            link: value.text("operMAUType"),
            max_frame: value.number("maxFrameSize"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn groups_are_read() {
        let igmp = Igmp::parse(&json!({"enable": true, "vlan": [{
            "vlanID": 1, "enable": true, "querierStatus": "Non-Querier", "querierIP": "0",
            "routerDynamicList": "1,3", "groupList": [
                {"groupIpAddr": "224.0.0.251", "groupMember": "1,3"}, {"groupIPAddr": "ff02::fb"},
            ],
        }]}));
        assert_eq!(igmp.vlans[0].querier_ip, None);
        assert_eq!(igmp.vlans[0].groups.len(), 2);
        assert_eq!(igmp.vlans[0].groups[1].address.as_deref(), Some("ff02::fb"));
        assert_eq!(Igmp::parse(&json!(1)), Igmp::default());
    }

    #[test]
    fn neighbors_are_read() {
        let neighbor = Neighbor::parse(&json!({
            "portNo": 9, "chassisID": "02:00:00:00:00:01", "sysName": "other", "remoteID": "9",
            "operMAUType": "10G", "maxFrameSize": 1522,
        }))
        .unwrap();
        assert_eq!(neighbor.port, PortId::Physical(9));
        assert_eq!(neighbor.max_frame, Some(1522));
        assert_eq!(Neighbor::parse(&json!({})), None);
    }
}
