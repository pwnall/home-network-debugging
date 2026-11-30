//! Spanning tree.

use serde::Serialize;
use serde_json::Value;

use crate::json::Lenient;
use crate::mac::Mac;
use crate::port::PortId;

/// The bridge that all paths lead to.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RootBridge {
    /// Its address.
    pub mac: Option<Mac>,
    /// Its priority.
    pub priority: Option<u64>,
    /// The cost of the path to it. 0 at the root itself.
    pub cost: Option<u64>,
    /// The port that leads to it, as the switch names it.
    pub port: Option<String>,
}

/// Spanning tree messages of a port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Bpdus {
    /// The port.
    pub port: PortId,
    /// Received.
    pub rx: Option<u64>,
    /// Sent.
    pub tx: Option<u64>,
    /// Received, and not understood.
    pub invalid: Option<u64>,
}

/// The state of spanning tree.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SpanningTree {
    /// Whether it is on.
    pub enabled: Option<bool>,
    /// `rstp` or `mstp`.
    pub protocol: Option<String>,
    /// The switch's own priority. The bridge with the lowest one is the root.
    pub priority: Option<u64>,
    /// The root.
    pub root: RootBridge,
    /// Messages per port.
    pub bpdus: Vec<Bpdus>,
}

impl SpanningTree {
    /// Reads the `stp` area.
    #[must_use]
    pub fn parse(value: &Value) -> Self {
        let none = Value::Null;
        let root = value.get("rootBridge").unwrap_or(&none);
        let globals = value.get("globalStpSettings").unwrap_or(&none);
        let bpdus = |entry: &Value| {
            Some(Bpdus {
                port: PortId::from_json(entry.get("portID")?)?,
                rx: entry.number("rxBPDU"),
                tx: entry.number("txBPDU"),
                invalid: entry.number("invalidBPDU"),
            })
        };
        Self {
            enabled: value.flag("enable"),
            protocol: value.text("protocol"),
            priority: globals.number("priority"),
            root: RootBridge {
                mac: root.mac("rootAddr"),
                priority: root.number("priority"),
                cost: root.number("cost"),
                port: root.text("portNo"),
            },
            bpdus: value
                .list("stpPortCounter")
                .iter()
                .filter_map(bpdus)
                .collect(),
        }
    }
}

/// The spanning tree state of a port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StpPort {
    /// The port.
    pub port: PortId,
    /// Whether the port takes part in spanning tree.
    pub enabled: Option<bool>,
    /// `Designated`, `Root`, `Alternate`, `Backup` or `Disabled`.
    pub role: Option<String>,
    /// `Forwarding`, `Learning`, `Discarding` or the like.
    pub state: Option<String>,
    /// The cost that is set.
    pub cost_configured: Option<u64>,
    /// The cost in effect.
    pub cost: Option<u64>,
    /// Whether the port is set to forward at once.
    pub edge_configured: Option<bool>,
    /// Whether it does.
    pub edge: Option<bool>,
    /// The root, as seen at this port.
    pub root: Option<Mac>,
    /// The bridge that forwards at this port.
    pub designated: Option<Mac>,
}

impl StpPort {
    /// Reads an entry of the `rstp` or `cist` area.
    #[must_use]
    pub fn parse(value: &Value) -> Option<Self> {
        Some(Self {
            port: PortId::from_json(value.get("portID")?)?,
            enabled: value.flag("enable"),
            role: value.text("portRole"),
            state: value.text("portState"),
            cost_configured: value.number("pathCost"),
            cost: value.number("pathCostOper"),
            edge_configured: value.flag("edgePortConf"),
            edge: value.flag("edgePortOper"),
            root: value.mac("designatedRootBridgeMac"),
            designated: value.mac("designatedBridgeMac"),
        })
    }

    fn role_is(&self, role: &str) -> bool {
        self.role
            .as_deref()
            .is_some_and(|found| found.eq_ignore_ascii_case(role))
    }

    /// Whether this port leads to the root.
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.role_is("Root")
    }

    /// Whether this port has the best path to the root for what is behind it.
    #[must_use]
    pub fn is_designated(&self) -> bool {
        self.role_is("Designated")
    }

    /// Whether this port is not used because there is a better path.
    #[must_use]
    pub fn is_blocked(&self) -> bool {
        self.role_is("Alternate") || self.role_is("Backup")
    }

    /// Whether the port forwards. `None` if the switch does not tell.
    #[must_use]
    pub fn is_forwarding(&self) -> Option<bool> {
        let state = self.state.as_ref()?;
        Some(state.eq_ignore_ascii_case("forwarding"))
    }
}

/// Whether the switch is the root, and the port that leads to it otherwise.
///
/// The address of the root is not compared with the switch's own, because it is not known whether the switch
/// uses its own address for spanning tree.
#[must_use]
pub fn root_of(ports: &[StpPort]) -> Option<Option<PortId>> {
    if let Some(port) = ports.iter().find(|port| port.is_root()) {
        return Some(Some(port.port));
    }
    // A switch without a path to the root, where somebody listens, is the root.
    ports.iter().any(StpPort::is_designated).then_some(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn spanning_tree_is_read() {
        let tree = SpanningTree::parse(&json!({
            "enable": true, "protocol": "rstp",
            "rootBridge": {"cost": 0, "portNo": "0", "priority": 4096, "rootAddr": "02:00:00:00:00:01"},
            "globalStpSettings": {"priority": 4096},
            "stpPortCounter": [{"portID": "1", "rxBPDU": 157, "txBPDU": 3, "invalidBPDU": 1}, {}],
        }));
        assert_eq!(tree.enabled, Some(true));
        assert_eq!(tree.root.port.as_deref(), Some("0"));
        assert_eq!(tree.bpdus.len(), 1);
        assert_eq!(tree.bpdus[0].invalid, Some(1));
        // The web page has a number there.
        let tree = SpanningTree::parse(&json!({"rootBridge": {"portNo": 1}}));
        assert_eq!(tree.root.port.as_deref(), Some("1"));
        assert_eq!(SpanningTree::parse(&json!(null)), SpanningTree::default());
    }

    fn port(number: u8, role: &str, state: &str) -> StpPort {
        StpPort::parse(&json!({
            "portID": number.to_string(), "portRole": role, "portState": state, "pathCost": 1,
            "pathCostOper": 1, "edgePortConf": "Yes", "edgePortOper": "No",
        }))
        .unwrap()
    }

    #[test]
    fn ports_are_read() {
        let one = port(1, "Designated", "Forwarding");
        assert!(one.is_designated() && !one.is_blocked() && !one.is_root());
        assert_eq!((one.edge_configured, one.edge), (Some(true), Some(false)));
        assert_eq!(one.is_forwarding(), Some(true));
        assert!(port(1, "alternate", "Discarding").is_blocked());
        assert_eq!(
            StpPort::parse(&json!({"portID": "1"}))
                .unwrap()
                .is_forwarding(),
            None
        );
    }

    #[test]
    fn the_root_is_found() {
        let designated = port(1, "Designated", "Forwarding");
        let off = port(2, "Disabled", "Discarding");
        let root = port(9, "Root", "Forwarding");
        assert_eq!(
            root_of(&[designated.clone(), off.clone(), root]),
            Some(Some(PortId::Physical(9)))
        );
        assert_eq!(root_of(&[designated, off.clone()]), Some(None));
        assert_eq!(root_of(&[off]), None);
    }
}
