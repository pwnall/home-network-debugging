//! Ports and their counters.

use serde::Serialize;
use serde_json::Value;

use crate::json::Lenient;
use crate::port::PortId;

/// The state of a port.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PortStatus {
    /// The port.
    pub port: PortId,
    /// Whether somebody turned it on or off.
    pub enabled: Option<bool>,
    /// What somebody called it.
    pub description: Option<String>,
    /// Whether it has a link.
    pub up: Option<bool>,
    /// The speed of the link.
    pub mbps: Option<u64>,
    /// Whether the link can send and receive at the same time.
    pub full_duplex: Option<bool>,
    /// The speed that is set. `Auto`, unless somebody forced one.
    pub configured_speed: Option<String>,
    /// Whether the port asks the other side to pause.
    pub flow_control: Option<bool>,
    /// Whether the port is kept from other isolated ports.
    pub isolated: Option<bool>,
    /// The VLAN of frames that do not name one.
    pub vlan: Option<u64>,
    /// The largest frame, in bytes.
    pub mtu: Option<u64>,
}

impl PortStatus {
    /// Reads an entry of the `ports` area.
    #[must_use]
    pub fn parse(value: &Value) -> Option<Self> {
        let speed = value.text("linkSpeed");
        let link = speed.as_deref().map(link);
        Some(Self {
            port: PortId::from_json(value.get("portID")?)?,
            enabled: value.flag("enable"),
            description: value.text("description"),
            up: link.map(|link| link.up),
            mbps: link.and_then(|link| link.mbps),
            full_duplex: link.and_then(|link| link.full_duplex),
            configured_speed: value.text("linkSpeedConf"),
            flow_control: value.flag("flowControl"),
            isolated: value.flag("isolation"),
            vlan: value.number("pvid"),
            mtu: value.number("mtu"),
        })
    }

    /// The link as a person would say it, such as `2500 Mbps`.
    #[must_use]
    pub fn link_text(&self) -> String {
        let half = if self.full_duplex == Some(false) {
            " half duplex"
        } else {
            ""
        };
        match (self.up, self.mbps) {
            (Some(true), Some(mbps)) => format!("{mbps} Mbps{half}"),
            (Some(true), None) => "up".to_owned(),
            (Some(false), _) => "down".to_owned(),
            (None, _) => "unknown".to_owned(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Link {
    up: bool,
    mbps: Option<u64>,
    full_duplex: Option<bool>,
}

/// Understands a link speed. `Disabled` means that there is no link, also on a port that is turned on.
fn link(speed: &str) -> Link {
    if speed.eq_ignore_ascii_case("disabled") {
        return Link {
            up: false,
            mbps: None,
            full_duplex: None,
        };
    }
    let (speed, full_duplex) = match speed.rsplit_once('_') {
        Some((speed, "H")) => (speed, Some(false)),
        Some((speed, "F")) => (speed, Some(true)),
        // The slower speeds say which they are.
        _ => (speed, Some(true)),
    };
    let (digits, unit) = match (speed.strip_suffix('G'), speed.strip_suffix('M')) {
        (Some(digits), _) => (digits, 1000.0),
        (_, Some(digits)) => (digits, 1.0),
        _ => ("", 0.0),
    };
    let number = digits.replace('_', ".").parse::<f64>().ok();
    let mbps = number
        .map(|number| number * unit)
        .filter(|mbps| (1.0..=1e6).contains(mbps))
        // In range, and whole for all speeds that exist.
        .map(|mbps| mbps.round() as u64);
    Link {
        up: true,
        mbps,
        full_duplex: mbps.and(full_duplex),
    }
}

/// What went through a port in one direction. Counts frames, and starts at the last restart, or when somebody
/// cleared it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Direction {
    /// Bytes.
    pub octets: Option<u64>,
    /// Whether `octets` is from a counter that is known to have 64 bits.
    pub octets_64: bool,
    /// Frames to one device.
    pub unicast: Option<u64>,
    /// Frames to groups.
    pub multicast: Option<u64>,
    /// Frames to all.
    pub broadcast: Option<u64>,
    /// Frames that were thrown away, although nothing was wrong with them.
    pub discards: Option<u64>,
    /// Frames with errors.
    pub errors: Option<u64>,
}

impl Direction {
    fn parse(value: &Value, prefix: &str) -> Self {
        let number = |name: &str| value.number(&format!("{prefix}_{name}"));
        // The name reads like one of a counter of frames of 64 bytes. The lower half has the other counter's value.
        let low = number("octets");
        let wide = number("64_octets").filter(|wide| low.is_none_or(|low| *wide >= low));
        Self {
            octets: wide.or(low),
            octets_64: wide.is_some(),
            unicast: number("unicast_frames"),
            multicast: number("multicast_frames"),
            broadcast: number("broadcast_frames"),
            discards: number("discard_frames"),
            errors: number("error_frames"),
        }
    }

    /// The counters in a fixed order, bytes first.
    #[must_use]
    pub fn values(&self) -> [Option<u64>; 6] {
        [
            self.octets,
            self.unicast,
            self.multicast,
            self.broadcast,
            self.discards,
            self.errors,
        ]
    }
}

/// Which counters are known to have more than 32 bits. The others may have them as well.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Wide {
    /// Those of bytes.
    pub octets: bool,
    /// Those of frames.
    pub frames: bool,
}

impl Wide {
    /// What is known from either.
    #[must_use]
    pub const fn or(self, other: Self) -> Self {
        Self {
            octets: self.octets || other.octets,
            frames: self.frames || other.frames,
        }
    }
}

/// The counters of a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Counters {
    /// The port.
    pub port: PortId,
    /// What the port received.
    pub rx: Direction,
    /// What the port sent.
    pub tx: Direction,
}

impl Counters {
    /// Reads an entry of the `counters` area.
    #[must_use]
    pub fn parse(value: &Value) -> Option<Self> {
        Some(Self {
            port: PortId::from_json(value.get("portNo")?)?,
            rx: Direction::parse(value, "rx"),
            tx: Direction::parse(value, "tx"),
        })
    }

    /// All counters in a fixed order.
    #[must_use]
    pub fn values(&self) -> [Option<u64>; 12] {
        let [a, b, c, d, e, f] = self.rx.values();
        let [g, h, i, j, k, l] = self.tx.values();
        [a, b, c, d, e, f, g, h, i, j, k, l]
    }

    /// Which counters are known to have more than 32 bits.
    #[must_use]
    pub fn wide(&self) -> Wide {
        let large = |value: &u64| *value > u64::from(u32::MAX);
        let directions = [&self.rx, &self.tx];
        Wide {
            octets: directions.iter().any(|direction| {
                direction.octets_64 || direction.octets.as_ref().is_some_and(large)
            }),
            frames: directions
                .iter()
                .any(|direction| direction.values()[1..].iter().flatten().any(large)),
        }
    }

    /// Frames with errors, in both directions. `None` if the switch tells neither.
    #[must_use]
    pub fn errors(&self) -> Option<u64> {
        match (self.rx.errors, self.tx.errors) {
            (None, None) => None,
            (rx, tx) => Some(
                rx.unwrap_or_default()
                    .saturating_add(tx.unwrap_or_default()),
            ),
        }
    }
}

/// What loopback detection says about a port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LoopState {
    /// The port.
    pub port: PortId,
    /// `Normal`, unless there is a loop. The other values are not known.
    pub state: Option<String>,
}

impl LoopState {
    /// Reads the `loops` area.
    #[must_use]
    pub fn parse_all(value: &Value) -> Vec<Self> {
        let parse = |entry: &Value| {
            Some(Self {
                port: PortId::from_json(entry.get("portNo")?)?,
                state: entry.text("portStatus"),
            })
        };
        value.list("status").iter().filter_map(parse).collect()
    }

    /// Whether there is nothing wrong. `None` if the switch does not tell.
    #[must_use]
    pub fn is_normal(&self) -> Option<bool> {
        let state = self.state.as_ref()?;
        Some(state.eq_ignore_ascii_case("normal"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn links_are_understood() {
        for (text, up, mbps, full) in [
            ("Disabled", false, None, None),
            ("10G", true, Some(10_000), Some(true)),
            ("5G", true, Some(5000), Some(true)),
            ("2_5G", true, Some(2500), Some(true)),
            ("1G", true, Some(1000), Some(true)),
            ("100M_F", true, Some(100), Some(true)),
            ("100M_H", true, Some(100), Some(false)),
            ("10M_H", true, Some(10), Some(false)),
            ("ExtSpeed", true, None, None),
            ("G", true, None, None),
            ("-1G", true, None, None),
            ("infG", true, None, None),
            ("\u{e9}G", true, None, None),
        ] {
            let link = link(text);
            assert_eq!(
                (link.up, link.mbps, link.full_duplex),
                (up, mbps, full),
                "{text}"
            );
        }
    }

    #[test]
    fn ports_are_read() {
        let port = PortStatus::parse(&json!({
            "portID": "1", "enable": true, "description": "Test", "linkSpeedConf": "Auto",
            "linkSpeed": "100M_H", "flowControl": true, "isolation": false, "pvid": 1, "802_1p": 0,
            "mtu": 1522, "portSecMaxCount": 0, "eapPassthrough": true,
        }))
        .unwrap();
        assert_eq!(port.link_text(), "100 Mbps half duplex");
        // Trunks were suspected of leaving things out.
        let trunk = PortStatus::parse(&json!({"portID": "t1", "linkSpeed": "Disabled"})).unwrap();
        assert_eq!(
            (trunk.up, trunk.link_text().as_str()),
            (Some(false), "down")
        );
        let bare = PortStatus::parse(&json!({"portID": 3})).unwrap();
        assert_eq!((bare.up, bare.link_text().as_str()), (None, "unknown"));
        for value in [json!({}), json!({"portID": "x"}), json!(null), json!([])] {
            assert_eq!(PortStatus::parse(&value), None);
        }
    }

    #[test]
    fn counters_are_read() {
        let counters = Counters::parse(&json!({
            "portNo": 53, "rx_octets": "18446744073709551615", "rx_unicast_frames": "8",
            "tx_error_frames": "3", "rx_error_frames": 2, "tx_octets": "junk",
        }))
        .unwrap();
        assert_eq!(counters.port, PortId::Trunk(1));
        assert_eq!(counters.rx.octets, Some(u64::MAX));
        assert_eq!(counters.tx.octets, None);
        assert_eq!(counters.errors(), Some(5));
        let silent = Counters::parse(&json!({"portNo": 1})).unwrap();
        assert_eq!(silent.errors(), None);
        let wide = |octets, frames| Wide { octets, frames };
        assert_eq!(counters.wide(), wide(true, false));
        assert_eq!(silent.wide(), wide(false, false));
        // As the real switch tells it.
        let real = Counters::parse(&json!({
            "portNo": 1, "rx_octets": "250857320", "rx_64_octets": "5553643571048", "rx_unicast_frames": "5000000000",
            "tx_octets": "7", "tx_64_octets": "0",
        }))
        .unwrap();
        assert_eq!(real.rx.octets, Some(5_553_643_571_048));
        assert_eq!((real.rx.octets_64, real.tx.octets_64), (true, false));
        assert_eq!(real.tx.octets, Some(7));
        assert_eq!(real.wide(), wide(true, true));
        assert_eq!(Counters::parse(&json!({"portNo": 99})), None);
    }

    #[test]
    fn loops_are_read() {
        let loops = LoopState::parse_all(&json!({"enable": true, "status": [
            {"portNo": 1, "portStatus": "Normal"}, {"portNo": 2, "portStatus": "Loop"}, {"portNo": 3}, 4,
        ]}));
        let normal: Vec<_> = loops.iter().map(LoopState::is_normal).collect();
        assert_eq!(normal, [Some(true), Some(false), None]);
        assert!(LoopState::parse_all(&json!(null)).is_empty());
    }
}
