//! Spanning Tree Protocol: what bridges tell each other.

use std::fmt;
use std::time::Duration;

use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};

use crate::bytes::Reader;
use crate::frame::Malformed;
use crate::mac::Mac;

/// The priority that this project gives to its switch, so that it wins against all Nest units.
pub const SWITCH_PRIORITY: u16 = 4096;

/// The length of an MST BPDU without MST instances.
const MST_LENGTH: usize = 102;

/// Where the sender of an MST BPDU is.
const MST_SENDER: usize = 93;

/// The name of a bridge. Bridges with smaller ones win the election of the root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct BridgeId {
    /// All 16 bits of the priority, which is what the election compares.
    pub priority: u16,
    /// The bridge's address.
    pub mac: Mac,
}

impl BridgeId {
    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        Some(Self {
            priority: reader.u16()?,
            mac: Mac(reader.array()?),
        })
    }

    /// The part of the priority that can be set on bridges that follow IEEE 802.1t, such as the switches. It
    /// is a multiple of 4096.
    #[must_use]
    pub const fn base_priority(self) -> u16 {
        self.priority & 0xf000
    }

    /// The part of the priority that is the system ID for bridges that follow IEEE 802.1t. Nest units use all
    /// 16 bits as the priority.
    #[must_use]
    pub const fn system_id(self) -> u16 {
        self.priority & 0x0fff
    }
}

impl fmt::Display for BridgeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.priority)?;
        if self.system_id() != 0 {
            write!(f, " ({} + {})", self.base_priority(), self.system_id())?;
        }
        write!(f, " {}", self.mac)
    }
}

impl Serialize for BridgeId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut out = serializer.serialize_struct("BridgeId", 4)?;
        out.serialize_field("priority", &self.priority)?;
        out.serialize_field("base_priority", &self.base_priority())?;
        out.serialize_field("system_id", &self.system_id())?;
        out.serialize_field("mac", &self.mac)?;
        out.end()
    }
}

/// The version of the protocol that a bridge speaks on a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum StpVersion {
    /// Version 0, of IEEE 802.1D-1998. Nest units send it.
    Stp,
    /// Version 2, rapid spanning tree.
    Rstp,
    /// Version 3, multiple spanning trees.
    Mstp,
    /// Another version.
    Other(u8),
}

impl From<u8> for StpVersion {
    fn from(version: u8) -> Self {
        match version {
            0 => Self::Stp,
            2 => Self::Rstp,
            3 => Self::Mstp,
            other => Self::Other(other),
        }
    }
}

impl fmt::Display for StpVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stp => f.write_str("STP"),
            Self::Rstp => f.write_str("RSTP"),
            Self::Mstp => f.write_str("MSTP"),
            Self::Other(version) => write!(f, "STP version {version}"),
        }
    }
}

impl Serialize for StpVersion {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// What the port is for that a BPDU came out of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PortRole {
    /// The bridge does not say. MSTP uses the same number for a master port.
    UnknownOrMaster,
    /// A spare path, which is blocked.
    AlternateOrBackup,
    /// The way to the root bridge.
    Root,
    /// The way of the segment to the root bridge. BPDUs normally come out of these.
    Designated,
}

impl fmt::Display for PortRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownOrMaster => "unknown or master",
            Self::AlternateOrBackup => "alternate or backup",
            Self::Root => "root",
            Self::Designated => "designated",
        })
    }
}

/// A message between bridges.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Bpdu {
    /// Which bridge is the root, and how far away it is.
    Config(ConfigBpdu),
    /// A bridge tells the one that is closer to the root that the topology changed. Has no other content.
    TopologyChange,
}

/// What a bridge says about the spanning tree.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConfigBpdu {
    /// The protocol's version.
    pub version: StpVersion,
    /// Whether bridges should forget soon behind which ports they saw devices.
    pub topology_change: bool,
    /// The port's role. Version 0 does not say.
    pub role: Option<PortRole>,
    /// Whether the port forwards. Version 0 does not say.
    pub forwarding: Option<bool>,
    /// The root bridge.
    pub root: BridgeId,
    /// The bridge's distance to the root. 0 at the root itself. For MSTP, the part outside of the region.
    pub root_path_cost: u32,
    /// The bridge that sent this. `None` if an MST BPDU does not have it where it should.
    pub bridge: Option<BridgeId>,
    /// The port that this came out of, with its priority in the upper 4 bits (6 on Linux).
    pub port: u16,
    /// How old the root's information is.
    pub message_age: Duration,
    /// When the root's information is too old.
    pub max_age: Duration,
    /// The time between the root's BPDUs.
    pub hello: Duration,
    /// How long a port listens, and how long it learns, before it forwards.
    pub forward_delay: Duration,
}

impl Bpdu {
    /// Parses what follows the LLC header. The padding of short frames has to be cut off.
    ///
    /// # Errors
    ///
    /// When this is not a BPDU, or is cut off.
    pub fn parse(payload: &[u8]) -> Result<Self, Malformed> {
        let mut reader = Reader::new(payload);
        let too_short = Malformed::new("STP", "it is too short");
        if reader.u16().ok_or(too_short)? != 0 {
            return Err(Malformed::new("STP", "the protocol identifier is not 0"));
        }
        let version = reader.u8().ok_or(too_short)?;
        let kind = reader.u8().ok_or(too_short)?;
        match kind {
            0x00 | 0x02 => ConfigBpdu::read(version, kind, payload, reader)
                .map(Self::Config)
                .ok_or(too_short),
            0x80 => Ok(Self::TopologyChange),
            _ => Err(Malformed::new("STP", "the type is not known")),
        }
    }
}

impl ConfigBpdu {
    fn read(version: u8, kind: u8, payload: &[u8], mut reader: Reader<'_>) -> Option<Self> {
        let flags = reader.u8()?;
        let root = BridgeId::read(&mut reader)?;
        let root_path_cost = reader.u32()?;
        let bridge = BridgeId::read(&mut reader)?;
        let port = reader.u16()?;
        let message_age = time(reader.u16()?);
        let max_age = time(reader.u16()?);
        let hello = time(reader.u16()?);
        let forward_delay = time(reader.u16()?);
        let rapid = kind == 0x02;
        Some(Self {
            version: version.into(),
            topology_change: flags & 0x01 != 0,
            role: rapid.then_some(match flags & 0x0c {
                0x00 => PortRole::UnknownOrMaster,
                0x04 => PortRole::AlternateOrBackup,
                0x08 => PortRole::Root,
                _ => PortRole::Designated,
            }),
            forwarding: rapid.then_some(flags & 0x20 != 0),
            root,
            root_path_cost,
            bridge: if rapid && version >= 3 {
                // The usual place has the root of the sender's region.
                mst_sender(payload)
            } else {
                Some(bridge)
            },
            port,
            message_age,
            max_age,
            hello,
            forward_delay,
        })
    }
}

/// The bridge that sent an MST BPDU.
fn mst_sender(payload: &[u8]) -> Option<BridgeId> {
    if payload.len() < MST_LENGTH {
        return None;
    }
    BridgeId::read(&mut Reader::new(payload.get(MST_SENDER..)?))
}

/// Times are in units of 1/256 of a second.
fn time(value: u16) -> Duration {
    Duration::from_nanos(u64::from(value) * 1_000_000_000 / 256)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a leaf of a Nest WiFi Pro network sent, with made-up addresses.
    const LEAF: [u8; 35] = [
        0x00, 0x00, 0x00, 0x00, 0x00, // STP, no flags
        0x79, 0x00, 0xb8, 0x7b, 0xd4, 0x00, 0x00, 0x01, // root
        0x00, 0x00, 0x00, 0x64, // cost
        0x7a, 0x00, 0xb8, 0x7b, 0xd4, 0x00, 0x00, 0x03, // bridge
        0x80, 0x03, // port
        0x00, 0x02, 0x06, 0x00, 0x02, 0x00, 0x03, 0x00, // times
    ];

    const ROOT: BridgeId = BridgeId {
        priority: 0x7900,
        mac: Mac([0xb8, 0x7b, 0xd4, 0, 0, 1]),
    };

    fn config(payload: &[u8]) -> ConfigBpdu {
        match Bpdu::parse(payload).unwrap() {
            Bpdu::Config(config) => config,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_bpdu_of_a_leaf_is_read_in_full() {
        assert_eq!(
            config(&LEAF),
            ConfigBpdu {
                version: StpVersion::Stp,
                topology_change: false,
                role: None,
                forwarding: None,
                root: ROOT,
                root_path_cost: 100,
                bridge: Some(BridgeId {
                    priority: 0x7a00,
                    mac: Mac([0xb8, 0x7b, 0xd4, 0, 0, 3]),
                }),
                port: 0x8003,
                message_age: Duration::from_nanos(7_812_500),
                max_age: Duration::from_secs(6),
                hello: Duration::from_secs(2),
                forward_delay: Duration::from_secs(3),
            }
        );
    }

    #[test]
    fn priorities_are_split_the_way_switches_do() {
        assert_eq!((ROOT.base_priority(), ROOT.system_id()), (28672, 2304));
        assert_eq!(ROOT.to_string(), "30976 (28672 + 2304) b8:7b:d4:00:00:01");
        let switch = BridgeId {
            priority: SWITCH_PRIORITY,
            mac: Mac([2, 0, 0, 0, 0, 1]),
        };
        assert_eq!(switch.to_string(), "4096 02:00:00:00:00:01");
        assert!(switch < ROOT);
        assert_eq!(
            serde_json::to_value(ROOT).unwrap(),
            serde_json::json!({
                "priority": 30976,
                "base_priority": 28672,
                "system_id": 2304,
                "mac": "b8:7b:d4:00:00:01",
            })
        );
    }

    #[test]
    fn the_version_is_not_the_type() {
        let mut rapid = LEAF.to_vec();
        rapid[2] = 2;
        rapid[3] = 2;
        rapid[4] = 0x2d;
        rapid.push(0);
        let parsed = config(&rapid);
        assert_eq!(parsed.version, StpVersion::Rstp);
        assert_eq!(parsed.role, Some(PortRole::Designated));
        assert_eq!(parsed.forwarding, Some(true));
        assert!(parsed.topology_change);
        // A bridge that speaks to an old one.
        let mut old = LEAF;
        old[2] = 2;
        let parsed = config(&old);
        assert_eq!((parsed.version, parsed.role), (StpVersion::Rstp, None));
    }

    #[test]
    fn the_sender_of_an_mst_bpdu_is_not_the_regional_root() {
        let mut mst = LEAF.to_vec();
        mst[2] = 3;
        mst[3] = 2;
        mst.resize(MST_SENDER, 0);
        mst.extend([0x80, 0x00, 0x02, 0, 0, 0, 0, 9]);
        assert_eq!(config(&mst).bridge, None);
        // The remaining hops.
        mst.push(20);
        let parsed = config(&mst);
        assert_eq!(parsed.version, StpVersion::Mstp);
        assert_eq!(parsed.root, ROOT);
        assert_eq!(
            parsed.bridge,
            Some(BridgeId {
                priority: 0x8000,
                mac: Mac([2, 0, 0, 0, 0, 9]),
            })
        );
    }

    #[test]
    fn topology_change_notices_have_no_content() {
        assert_eq!(Bpdu::parse(&[0, 0, 0, 0x80]).unwrap(), Bpdu::TopologyChange);
        // Nothing is read from what could be padding.
        let mut padded = vec![0, 0, 0, 0x80];
        padded.resize(43, 0);
        assert_eq!(Bpdu::parse(&padded).unwrap(), Bpdu::TopologyChange);
    }

    #[test]
    fn other_payloads_are_refused() {
        for length in 0..LEAF.len() {
            assert_eq!(
                Bpdu::parse(&LEAF[..length]).unwrap_err().why,
                "it is too short"
            );
        }
        let with = |offset: usize, value| {
            let mut changed = LEAF;
            changed[offset] = value;
            Bpdu::parse(&changed).unwrap_err().why
        };
        assert!(with(0, 1).contains("identifier"));
        assert!(with(3, 1).contains("type"));
    }
}
