//! What can be read from the switch, and which of its settings can be changed.
//!
//! The switch's API has some 260 operations for a whole family of products. This is the list of those that only
//! read, work on this model, and are worth reading. Operations that act although they are `GET`s are not in
//! it: the cable test, the configuration backup, and the ones whose effect is not known.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Serialize, Serializer};
use serde_json::Value;

use crate::json::Lenient;
use crate::port::PortId;
use crate::settings::Key;

/// How much this library does with an area.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Use {
    /// Its settings can be changed. They are part of snapshots.
    Set,
    /// Its settings are part of snapshots.
    Keep,
    /// It can be shown.
    Show,
}

macro_rules! areas {
    ($($variant:ident $name:literal $path:literal $key:literal $use:ident $about:literal;)*) => {
        /// Something that the switch tells about itself.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        pub enum Area {
            $(#[doc = $about] $variant,)*
        }

        impl Area {
            /// All areas.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)*];

            /// The name on the command line.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self { $(Self::$variant => $name,)* }
            }

            /// What it is.
            #[must_use]
            pub const fn about(self) -> &'static str {
                match self { $(Self::$variant => $about,)* }
            }

            /// What this library does with it.
            #[must_use]
            pub const fn usage(self) -> Use {
                match self { $(Self::$variant => Use::$use,)* }
            }

            /// The path to read it.
            pub(crate) const fn path(self) -> &'static str {
                match self { $(Self::$variant => $path,)* }
            }

            /// The name of the value in the switch's answer. From the web page's code, and not all of them were
            /// seen in answers of the real switch.
            #[must_use]
            pub const fn key(self) -> &'static str {
                match self { $(Self::$variant => $key,)* }
            }
        }
    };
}

areas! {
    System "system" "/system/settings" "systemConfs" Set "Name, location and contact";
    Ports "ports" "/ports" "portConfs" Set "Ports: on or off, description, speed, flow control, VLANs";
    Eee "eee" "/ports/eee" "portEeeConfs" Set "Energy Efficient Ethernet. Caused packet loss, keep it off";
    Stp "stp" "/stp" "stpConfs" Set "Spanning tree of the whole switch";
    Rstp "rstp" "/stp/rstp" "rstpPortConfs" Set "Spanning tree of the ports, in RSTP mode";
    Loops "loops" "/lbd" "lbdConfs" Set "Loopback detection";
    Igmp "igmp" "/igmp" "igmpConfs" Set "IGMP snooping, which limits IPv4 multicast to ports that want it";
    MulticastFilter "multicast-filter" "/multicastfilter" "mcastFilterConfs" Set
        "Filter of multicast that nobody asked for";
    Storm "storm" "/ports/stormcontrol" "stormCtrlConfs" Set "Limits of broadcasts and unknown addresses";
    Dos "dos" "/system/settings/dos" "dosConfs" Set "Protection from attacks";
    Lldp "lldp" "/lldp" "lldpGlobalConfs" Set "LLDP, which tells neighbors about the switch";
    Cli "cli" "/system/settings/session/cli" "webConfs" Set "SSH and Telnet";
    Jumbo "jumbo" "/system/settings/jumboframe" "jumboFrameConfs" Set "Largest frame";
    Mac "mac" "/macaddr" "macaddrConfs" Set "Addresses seen on the ports, and how long they are remembered";
    Qos "qos" "/system/settings/qos" "qosConfs" Set "Quality of service";
    DhcpSnooping "dhcp-snooping" "/system/settings/dhcpsnp" "dhcpsnpConfs" Set "DHCP snooping";

    Management "management" "/system/settings/mgmtinterface" "mgmtInterface" Keep "The switch's own address";
    Web "web" "/system/settings/session/web" "webConfs" Keep "The web server, which the API belongs to";
    Time "time" "/system/settings/time" "timeConfs" Keep "Clock";
    Log "log" "/system/settings/log" "LogSettings" Keep "What is logged, and where";
    Snmp "snmp" "/system/settings/snmp" "snmpGlobalConfs" Keep "SNMP";
    Cist "cist" "/stp/cist" "cistPortConfs" Keep "Spanning tree of the ports, in MSTP mode";
    TcProtect "tc-protect" "/stp/tc_protect" "stpTcProtectConfs" Keep
        "Protection from too many topology changes";
    Mld "mld" "/mld" "mldConfs" Keep "MLD snooping, which limits IPv6 multicast to ports that want it";
    DhcpTrust "dhcp-trust" "/system/settings/dhcpsnp/trustports" "portStatus" Keep
        "Ports that DHCP snooping trusts";
    DhcpRelay "dhcp-relay" "/system/settings/dhcprly" "dhcprlyConfs" Keep "DHCP relay";
    RateLimit "rate-limit" "/ports/ratelimit" "portRateLimitConfs" Keep "Speed limits of ports";
    Vlans "vlans" "/customize_vlan" "vlanConfs" Keep "VLANs and their ports";
    Lag "lag" "/lag" "lagConfs" Keep "Trunks, which are ports that are used as one";
    Mirroring "mirroring" "/mirroring" "mirrorConfs" Keep "Copies of a port's traffic";
    QosPorts "qos-ports" "/system/settings/qos/ports" "qosPortConfs" Keep "Quality of service of the ports";
    QosCos "qos-cos" "/system/settings/qos/cos" "qosCoSConfs" Keep "Queues by class of service";
    QosDscp "qos-dscp" "/system/settings/qos/dscp" "qosDSCPConfs" Keep "Queues by DSCP";
    Gvrp "gvrp" "/gvrp" "gvrpConfs" Keep "GVRP, which sets up VLANs by itself";
    Routes "routes" "/system/settings/route" "routeConfs" Keep "IPv4 routes of the switch itself";
    Mst "mst" "/stp/mst" "mstpConfs" Keep "Spanning tree instances, in MSTP mode";

    Status "status" "/system/status" "systemInfo" Show "Model, firmware and uptime";
    Load "load" "/system/utilization" "systemUtilization" Show "CPU and memory";
    Board "board" "/system/boardinfo" "boardInfo" Show "Hardware";
    Firmware "firmware" "/system/firmware" "fwConfs" Show "Firmware partitions";
    PortProfile "port-profile" "/ports/portprofile" "portProfile" Show "What the ports are capable of";
    // Yes, with a slash at the end.
    Counters "counters" "/ports/statistics/" "portStats" Show "Frames and bytes per port";
    LldpLocal "lldp-local" "/lldp/local" "lldpLocalInfo" Show "What LLDP tells the neighbors";
    LldpNeighbors "lldp-neighbors" "/lldp/remote" "lldpRemoteInfo" Show "What the neighbors tell with LLDP";
    VlanMembers "vlan-members" "/vlans/advanced" "vlanAdvancedConfs" Show "VLANs, also ones that were learned";
    DhcpBindings "dhcp-bindings" "/system/settings/dhcpsnp/bindingList" "dhcpsnpBindingList" Show
        "Leases that DHCP snooping saw";
    DhcpStatistics "dhcp-statistics" "/system/settings/dhcpsnp/statistics/all" "dhcpsnpVlanStats" Show
        "Counters of DHCP snooping";
    Arp "arp" "/system/settings/arp" "arpConfs" Show "ARP of the switch itself, and its counters";
    ArpTable "arp-table" "/system/settings/arp/table" "arpTableConfs" Show "ARP table of the switch itself";
    Neighbors "neighbors" "/system/settings/neighbors" "ipv6NeighborInfo" Show
        "IPv6 neighbors of the switch itself";
    Network "network" "/system/settings/network" "networkConfs" Show "IPv4 interfaces";
    NetworkIpv6 "network-ipv6" "/system/settings/network/ipv6" "networkIntfIPv6" Show "IPv6 interfaces";
    ManagementIpv6 "management-ipv6" "/system/settings/mgmtinterface/ipv6/advanced" "mgmtIntfIPv6" Show
        "The switch's own IPv6 addresses";
    RoutesIpv6 "routes-ipv6" "/system/settings/route/ipv6" "ipv6RouteConfs" Show
        "IPv6 routes of the switch itself";
    Accounts "accounts" "/system/settings/account" "accountConfs" Show "Users, without passwords";
    VoiceVlan "voice-vlan" "/voicevlan" "voiceVlanConfs" Show "VLAN for telephones";
    Pnac "pnac" "/pnac/advanced" "pnacConfs" Show "Logins of devices at the ports (802.1X)";
    QosClasses "qos-classes" "/system/settings/qos/advanced" "qosAdvancedConfs" Show
        "Quality of service of chosen traffic";
    AclMac "acl-mac" "/acl/mac/entries" "macAclEntryConfs" Show "Packet filters by Ethernet address";
    AclIpv4 "acl-ipv4" "/acl/ipv4/entries" "ipv4EntryProfileConfs" Show "Packet filters by IPv4 address";
    AclIpv6 "acl-ipv6" "/acl/ipv6/entries" "ipv6EntryProfileConfs" Show "Packet filters by IPv6 address";
    AclPorts "acl-ports" "/acl/ports" "aclPortConfs" Show "Packet filters of the ports";
    RmonStats "rmon-stats" "/system/settings/rmon/stats" "rmonStatConfs" Show "RMON counters that are set up";
    RmonCounters "rmon-counters" "/system/settings/rmon/counters" "rmonCountConfs" Show
        "RMON counters, with CRC errors and fragments. Empty unless set up";
    LogRam "log-ram" "/system/settings/log/advanced/RAM" "syslogMsg" Show "Log since the last restart";
    LogFlash "log-flash" "/system/settings/log/advanced/Flash" "syslogMsg" Show "Log that survives a restart";
}

impl fmt::Display for Area {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A text that does not name an area.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is not an area. `areas` lists them")]
pub struct NotAnArea(String);

impl FromStr for Area {
    type Err = NotAnArea;

    fn from_str(text: &str) -> Result<Self, NotAnArea> {
        Self::ALL
            .iter()
            .copied()
            .find(|area| area.name() == text)
            .ok_or_else(|| NotAnArea(text.to_owned()))
    }
}

impl Serialize for Area {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

/// What a change can do to the network, from harmless to dangerous.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Risk {
    /// Nothing.
    Inert,
    /// Discards data, such as counters.
    Discards,
    /// Resets the link of a port. What is behind it loses packets for up to 40 seconds.
    LinkReset,
    /// Changes the paths through the network.
    Topology,
    /// Can keep devices from reaching each other.
    Reachability,
    /// Can bring the network down in a way that this tool cannot undo.
    Dangerous,
}

impl Risk {
    /// What it means, as part of a sentence.
    #[must_use]
    pub const fn describe(self) -> &'static str {
        match self {
            Self::Inert => "does nothing to the network",
            Self::Discards => "discards data",
            Self::LinkReset => "resets links, which loses packets for up to 40 seconds each",
            Self::Topology => "changes the paths through the network",
            Self::Reachability => "can keep devices from reaching each other",
            Self::Dangerous => "can bring the network down in a way that this tool cannot undo",
        }
    }
}

/// The values that a setting can have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Kind {
    /// On or off.
    OnOff,
    /// Off. Turning it on is not possible with this tool.
    OnlyOff,
    /// A whole number.
    Number {
        /// The smallest.
        min: u64,
        /// The largest.
        max: u64,
        /// What it has to be a multiple of.
        step: u64,
    },
    /// One of some texts.
    Choice(&'static [&'static str]),
    /// A text.
    Text {
        /// The smallest number of characters.
        min: usize,
        /// The largest number of characters.
        max: usize,
        /// The characters besides letters and digits.
        special: &'static str,
    },
}

impl Kind {
    /// Turns what a person typed into what the switch expects.
    ///
    /// # Errors
    ///
    /// The reason why the text is not a value.
    pub fn parse(&self, text: &str) -> Result<Value, String> {
        let on_off = |text: &str| match text.to_ascii_lowercase().as_str() {
            "on" | "true" | "yes" | "enable" | "enabled" => Ok(true),
            "off" | "false" | "no" | "disable" | "disabled" => Ok(false),
            _ => Err(self.to_string()),
        };
        match *self {
            Self::OnOff => on_off(text).map(Value::Bool),
            Self::OnlyOff => match on_off(text) {
                Ok(false) => Ok(Value::Bool(false)),
                _ => Err(self.to_string()),
            },
            Self::Number { min, max, step } => {
                let digits = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
                let number = text.parse::<u64>().ok().filter(|_| digits);
                number
                    .filter(|number| (min..=max).contains(number) && number % step == 0)
                    .map(Value::from)
                    .ok_or_else(|| self.to_string())
            }
            Self::Choice(choices) => {
                let same = |choice: &&&str| choice.eq_ignore_ascii_case(text);
                // Some settings say Yes where others say true.
                let yes_no = on_off(text).map(|on| if on { "Yes" } else { "No" });
                let choice = choices
                    .iter()
                    .find(same)
                    .or_else(|| choices.iter().find(|choice| yes_no.as_ref() == Ok(*choice)));
                choice
                    .map(|choice| Value::from(*choice))
                    .ok_or_else(|| self.to_string())
            }
            Self::Text { min, max, special } => {
                let good = |c: char| c.is_ascii_alphanumeric() || special.contains(c);
                if (min..=max).contains(&text.len()) && text.chars().all(good) {
                    Ok(Value::from(text))
                } else {
                    Err(self.to_string())
                }
            }
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OnOff => f.write_str("on or off"),
            Self::OnlyOff => f.write_str("off. Turning it on is only possible on the web page"),
            Self::Number { min, max, step: 1 } => write!(f, "a number from {min} to {max}"),
            Self::Number { min, max, step } => {
                write!(f, "a multiple of {step} from {min} to {max}")
            }
            Self::Choice(choices) => write!(f, "one of {}", choices.join(", ")),
            Self::Text { min, max, special } => {
                write!(f, "{min} to {max} letters, digits or one of {special:?}")
            }
        }
    }
}

/// A setting that can be changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field {
    /// Its name in the API.
    pub name: &'static str,
    /// Its values.
    pub kind: Kind,
    /// What changing it can do.
    pub risk: Risk,
    /// What it is.
    pub about: &'static str,
}

const fn field(name: &'static str, kind: Kind, risk: Risk, about: &'static str) -> Field {
    Field {
        name,
        kind,
        risk,
        about,
    }
}

const fn number(min: u64, max: u64) -> Kind {
    Kind::Number { min, max, step: 1 }
}

const LABEL: &str = " _-";

const SYSTEM: &[Field] = &[
    field(
        "deviceName",
        Kind::Text {
            min: 1,
            max: 255,
            special: "-",
        },
        Risk::Inert,
        "name",
    ),
    field(
        "systemLocation",
        Kind::Text {
            min: 0,
            max: 255,
            special: LABEL,
        },
        Risk::Inert,
        "where the switch is",
    ),
    field(
        "systemContact",
        Kind::Text {
            min: 0,
            max: 255,
            special: LABEL,
        },
        Risk::Inert,
        "who is responsible",
    ),
];

const PORTS: &[Field] = &[
    field(
        "enable",
        Kind::OnOff,
        Risk::Reachability,
        "whether the port is used",
    ),
    field(
        "description",
        Kind::Text {
            min: 0,
            max: 127,
            special: LABEL,
        },
        Risk::Inert,
        "a name for people",
    ),
    field(
        "linkSpeedConf",
        Kind::Choice(&[
            "Auto", "10G", "5G", "2_5G", "1G", "100M_F", "100M_H", "10M_F", "10M_H",
        ]),
        Risk::LinkReset,
        "speed. F is full duplex, and H half",
    ),
    field(
        "flowControl",
        Kind::OnOff,
        Risk::LinkReset,
        "whether the port asks the other side to pause",
    ),
];

const EEE: &[Field] = &[field(
    "enable",
    Kind::OnOff,
    Risk::LinkReset,
    "whether the port saves energy. It loses packets",
)];

const STP: &[Field] = &[
    field(
        "enable",
        Kind::OnOff,
        Risk::Topology,
        "spanning tree. Without it, the mesh's loop stops the network",
    ),
    field(
        "protocol",
        Kind::Choice(&["rstp", "mstp"]),
        Risk::Topology,
        "version",
    ),
    field(
        "priority",
        Kind::Number {
            min: 0,
            max: 61440,
            step: 4096,
        },
        Risk::Topology,
        "the bridge with the lowest one is the root",
    ),
    field(
        "forwardDelay",
        number(4, 30),
        Risk::Topology,
        "seconds until a port forwards",
    ),
    field(
        "maximumAge",
        number(6, 40),
        Risk::Topology,
        "seconds until the root counts as lost",
    ),
    field(
        "txHoldCount",
        number(1, 10),
        Risk::Topology,
        "largest number of messages in a second",
    ),
    field(
        "helloTime",
        number(1, 2),
        Risk::Topology,
        "seconds between messages",
    ),
];

const RSTP: &[Field] = &[
    field(
        "priority",
        Kind::Number {
            min: 0,
            max: 240,
            step: 16,
        },
        Risk::Topology,
        "the port with the lowest one is preferred",
    ),
    field(
        "pathCost",
        number(0, 200_000_000),
        Risk::Topology,
        "cost of the path through the port. The web page says that 0 is automatic",
    ),
    field(
        "edgePortConf",
        Kind::Choice(&["Yes", "No"]),
        Risk::Topology,
        "whether the port forwards at once",
    ),
    field(
        "p2PMacConf",
        Kind::Choice(&["Auto", "Yes", "No"]),
        Risk::Topology,
        "whether there is one device at the port",
    ),
];

const LOOPS: &[Field] = &[field(
    "enable",
    Kind::OnOff,
    Risk::Reachability,
    "loopback detection. It can turn off ports of the mesh",
)];

const IGMP: &[Field] = &[
    field("enable", Kind::OnOff, Risk::Reachability, "IGMP snooping"),
    field(
        "reportSuppression",
        number(0, 25),
        Risk::Reachability,
        "seconds in which reports are combined",
    ),
];

const MULTICAST_FILTER: &[Field] = &[field(
    "enable",
    Kind::OnOff,
    Risk::Reachability,
    "multicast filter",
)];

const LIMIT: Kind = Kind::Number {
    min: 0,
    max: 10_000_000,
    step: 16,
};

const STORM: &[Field] = &[
    field(
        "broadcast",
        LIMIT,
        Risk::Reachability,
        "kbps of broadcasts, 0 for no limit",
    ),
    field(
        "unknownMulticast",
        LIMIT,
        Risk::Reachability,
        "kbps of multicast to unknown groups, 0 for no limit",
    ),
    field(
        "unknownUnicast",
        LIMIT,
        Risk::Reachability,
        "kbps to unknown addresses, 0 for no limit",
    ),
];

const DOS: &[Field] = &[field(
    "enable",
    Kind::OnOff,
    Risk::Reachability,
    "protection from attacks",
)];

const LLDP: &[Field] = &[
    field("enable", Kind::OnOff, Risk::Inert, "LLDP"),
    field(
        "transmitInterval",
        number(5, 32767),
        Risk::Inert,
        "seconds between messages",
    ),
    field(
        "holdtime",
        number(2, 10),
        Risk::Inert,
        "number of intervals that messages are valid for",
    ),
    field(
        "reinitDelay",
        number(1, 10),
        Risk::Inert,
        "seconds until a port starts again",
    ),
    field(
        "transmitDelay",
        number(1, 8191),
        Risk::Inert,
        "seconds between messages after a change",
    ),
];

const CLI: &[Field] = &[
    field(
        "timeout",
        number(0, 10_000),
        Risk::Inert,
        "minutes until an idle session ends",
    ),
    field("telnetEnable", Kind::OnOff, Risk::Inert, "Telnet"),
    field("sshEnable", Kind::OnOff, Risk::Inert, "SSH"),
];

// Both switches had 10240, which the web page allows. The manual's chapter about the command line says 9216.
const JUMBO: &[Field] = &[field(
    "frameSize",
    number(1522, 10240),
    Risk::Reachability,
    "bytes of the largest frame",
)];

const MAC: &[Field] = &[field(
    "agingTime",
    number(10, 630),
    Risk::Inert,
    "seconds that an address is remembered",
)];

const QOS: &[Field] = &[field(
    "enable",
    Kind::OnOff,
    Risk::Reachability,
    "quality of service",
)];

const DHCP_SNOOPING: &[Field] = &[field(
    "enable",
    Kind::OnlyOff,
    Risk::Reachability,
    "DHCP snooping. Turning it on can stop DHCP for the whole home",
)];

/// Names of values that show a state, and are not settings.
const fn states(area: Area) -> &'static [&'static str] {
    match area {
        Area::Ports => &["linkSpeed"],
        Area::Stp => &["rootBridge", "stpPortCounter"],
        Area::Rstp | Area::Cist => &[
            "pathCostOper",
            "designatedRootBridgePriority",
            "designatedRootBridgeInstance",
            "designatedRootBridgeMac",
            "designatedBridgePriority",
            "designatedBridgeInstance",
            "designatedBridgeMac",
            "designatedPortPriority",
            "designatedPort",
            "regionalRootBridgePriority",
            "regionalRootBridgeInstance",
            "regionalRootBridgeMac",
            "externalRootCost",
            "regionalRootCost",
            "edgePortOper",
            "p2PMacOper",
            "portRole",
            "portState",
        ],
        Area::Mst => &[
            "regionalRootBridge",
            "internalRootCost",
            "interRootCost",
            "interPathCostOper",
            "designatedBridge",
            "rootPort",
            "portRole",
            "portState",
        ],
        Area::Loops => &["status"],
        Area::Igmp | Area::Mld => &[
            "querierVer",
            "querierStatus",
            "querierIP",
            "routerDynamicList",
            "groupList",
        ],
        Area::Lag => &["activePorts"],
        Area::Time => &["manualTime"],
        Area::DhcpTrust => &["Action"],
        _ => &[],
    }
}

/// Names of the values that tell the entries of an area's lists apart. An entry is named after all that it has of
/// these.
const fn ids(area: Area) -> &'static [&'static str] {
    match area {
        Area::QosCos => &["cosID"],
        Area::QosDscp => &["dscpID"],
        Area::Qos => &["queueID"],
        Area::Routes => &["dstIP", "submask"],
        Area::Log => &["serverIP"],
        Area::Mst => &["mstID", "portID"],
        _ => &["portID", "portNo", "vlanID", "lagID", "id", "index"],
    }
}

impl Area {
    /// Finds the areas that are part of snapshots.
    pub fn settings() -> impl Iterator<Item = Self> {
        Self::ALL
            .iter()
            .copied()
            .filter(|area| area.usage() != Use::Show)
    }

    /// The settings that can be changed.
    #[must_use]
    pub const fn fields(self) -> &'static [Field] {
        match self {
            Self::System => SYSTEM,
            Self::Ports => PORTS,
            Self::Eee => EEE,
            Self::Stp => STP,
            Self::Rstp => RSTP,
            Self::Loops => LOOPS,
            Self::Igmp => IGMP,
            Self::MulticastFilter => MULTICAST_FILTER,
            Self::Storm => STORM,
            Self::Dos => DOS,
            Self::Lldp => LLDP,
            Self::Cli => CLI,
            Self::Jumbo => JUMBO,
            Self::Mac => MAC,
            Self::Qos => QOS,
            Self::DhcpSnooping => DHCP_SNOOPING,
            _ => &[],
        }
    }

    /// A setting that can be changed.
    #[must_use]
    pub fn field(self, name: &str) -> Option<&'static Field> {
        self.fields().iter().find(|field| field.name == name)
    }

    /// Whether each port has settings of its own.
    #[must_use]
    pub const fn has_ports(self) -> bool {
        matches!(
            self,
            Self::Ports
                | Self::Eee
                | Self::Rstp
                | Self::Cist
                | Self::Storm
                | Self::DhcpTrust
                | Self::RateLimit
                | Self::QosPorts
        )
    }

    /// What to do instead of changing it with this library.
    #[must_use]
    pub const fn instead(self) -> &'static str {
        match self {
            Self::Management => "`address set` changes the switch's address",
            Self::Web => {
                "Turning HTTP off, or HTTPS on, would lock this tool out. Use the switch's web page"
            }
            Self::Accounts => "`password change` changes the password",
            Self::Time => {
                "`clock set` sets the clock, in UTC. For the rest, use the switch's web page. Mind that it saves \
                 everything to flash, also what others changed"
            }
            Self::Status | Self::Load | Self::Counters | Self::LogRam | Self::LogFlash => {
                "It is not a setting"
            }
            _ => {
                "Use the switch's web page. Mind that it saves everything to flash, also what others changed"
            }
        }
    }

    /// What changing a setting to a value can do.
    #[must_use]
    pub fn risk(self, field: &Field, value: &Value) -> Risk {
        match (self, field.name) {
            // The mesh is a physical loop, which only spanning tree keeps from being one for packets.
            (Self::Stp, "enable") if *value == Value::Bool(false) => Risk::Dangerous,
            _ => field.risk,
        }
    }

    /// Whether changing a setting resets the port's link.
    #[must_use]
    pub fn resets_link(self, name: &str) -> bool {
        matches!(
            (self, name),
            (Self::Eee, _) | (Self::Ports, "linkSpeedConf" | "flowControl" | "enable")
        )
    }

    /// Whether two values of a setting mean the same. The switch gives some numbers as texts. Texts that only have
    /// digits are still texts.
    #[must_use]
    pub fn same(self, name: &str, a: &Value, b: &Value) -> bool {
        if a == b {
            return true;
        }
        let number = |value: &Value| match value {
            Value::String(text) => text.trim().parse::<u64>().ok(),
            other => other.as_u64(),
        };
        let flag = |value: &Value| match value {
            Value::String(text) if text.eq_ignore_ascii_case("true") => Some(true),
            Value::String(text) if text.eq_ignore_ascii_case("false") => Some(false),
            other => other.as_bool(),
        };
        let text = |value: &Value| match value {
            Value::String(text) => Some(text.clone()),
            Value::Number(number) => Some(number.to_string()),
            _ => None,
        };
        match self.field(name).map(|field| field.kind) {
            Some(Kind::Number { .. }) => number(a).is_some() && number(a) == number(b),
            Some(Kind::OnOff | Kind::OnlyOff) => flag(a).is_some() && flag(a) == flag(b),
            Some(Kind::Text { .. }) => text(a).is_some() && text(a) == text(b),
            Some(Kind::Choice(_)) | None => false,
        }
    }

    /// Takes the settings out of what the switch tells about the area. Leaves out what is not a setting.
    #[must_use]
    pub fn extract(self, value: &Value) -> BTreeMap<Key, Value> {
        let mut out = BTreeMap::new();
        if self.has_ports() {
            for entry in value.as_array().map_or(&[][..], Vec::as_slice) {
                let id = entry.get("portID").or_else(|| entry.get("portNo"));
                let Some(port) = id.and_then(PortId::from_json) else {
                    continue;
                };
                let mut values = entry.clone();
                if let Some(object) = values.as_object_mut() {
                    object.retain(|name, _| name != "portID" && name != "portNo");
                }
                flatten(self, Some(port), "", &values, &mut out);
            }
        } else if self == Self::Mac {
            if let Some(aging) = value.get("agingTime") {
                out.insert(Key::new(None, "agingTime"), aging.clone());
            }
            for entry in value.list("macAddrTable") {
                let mode = entry.text("mode").unwrap_or_default();
                if let (Some(mac), Some(port)) = (entry.mac("macAddr"), entry.get("portID"))
                    && !mode.eq_ignore_ascii_case("dynamic")
                {
                    let vlan = entry.number("vlanID").unwrap_or_default();
                    out.insert(Key::new(None, format!("static.{vlan}.{mac}")), port.clone());
                }
            }
        } else {
            flatten(self, None, "", value, &mut out);
        }
        out.into_iter()
            .map(|(mut key, value)| {
                // The switch has these in an object of their own.
                if let Some(name) = key.name.strip_prefix("globalStpSettings.") {
                    key.name = name.to_owned();
                }
                let value = if is_secret(&key.name) {
                    hidden(&value)
                } else {
                    value
                };
                (key, value)
            })
            .collect()
    }
}

/// Turns nested values into ones with names such as `vlan.1.enable`. Leaves out states.
fn flatten(
    area: Area,
    port: Option<PortId>,
    name: &str,
    value: &Value,
    out: &mut BTreeMap<Key, Value>,
) {
    let join = |part: &str| {
        if name.is_empty() {
            part.to_owned()
        } else {
            format!("{name}.{part}")
        }
    };
    match value {
        Value::Object(object) => {
            for (part, value) in object {
                if !states(area).contains(&part.as_str()) {
                    flatten(area, port, &join(part), value, out);
                }
            }
        }
        Value::Array(entries) => {
            let mut seen: BTreeMap<String, usize> = BTreeMap::new();
            for (index, entry) in entries.iter().enumerate() {
                let found: Vec<_> = ids(area).iter().filter_map(|id| entry.text(id)).collect();
                let mut part = if found.is_empty() {
                    format!("#{index}")
                } else {
                    found.join("/")
                };
                // Nothing may be lost, also if the switch has two entries of one name.
                let times = seen.entry(part.clone()).or_default();
                *times += 1;
                if *times > 1 {
                    part += &format!("#{times}");
                }
                let part = join(&part);
                let Value::Object(object) = entry else {
                    flatten(area, port, &part, entry, out);
                    continue;
                };
                let rest: serde_json::Map<_, _> = object
                    .iter()
                    .filter(|(name, _)| !ids(area).contains(&name.as_str()))
                    .map(|(name, value)| (name.clone(), value.clone()))
                    .collect();
                if rest.is_empty() {
                    // The entry is all that there is to tell.
                    out.insert(Key::new(port, part), Value::Bool(true));
                } else {
                    flatten(area, port, &part, &Value::Object(rest), out);
                }
            }
        }
        scalar => {
            out.insert(Key::new(port, name), scalar.clone());
        }
    }
}

/// The text that stands for a secret value.
pub const HIDDEN: &str = "(hidden)";

/// Whether a value must not be shown or stored. Also serial numbers, which identify the owner to the vendor.
#[must_use]
pub fn is_secret(name: &str) -> bool {
    let last = name.rsplit('.').next().unwrap_or(name).to_ascii_lowercase();
    let exact = [
        "checkcode",
        "serialno",
        "serialnum",
        "comname",
        "securityname",
        "snmpcommunity",
        "authkey",
        "encryptkey",
        "key",
        "token",
    ];
    let parts = ["password", "passwd", "pwd", "secret", "community"];
    exact.contains(&last.as_str()) || parts.iter().any(|part| last.contains(part))
}

fn hidden(value: &Value) -> Value {
    match value {
        Value::Null => Value::Null,
        Value::String(text) if text.is_empty() => Value::String(String::new()),
        _ => Value::from(HIDDEN),
    }
}

/// Replaces secret values everywhere.
pub fn hide_secrets(value: &mut Value) {
    match value {
        Value::Object(object) => {
            for (name, value) in object.iter_mut() {
                if is_secret(name) && !value.is_object() && !value.is_array() {
                    *value = hidden(value);
                } else {
                    hide_secrets(value);
                }
            }
        }
        Value::Array(entries) => entries.iter_mut().for_each(hide_secrets),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeSet;

    #[test]
    fn names_are_unique_and_parse() {
        let names: BTreeSet<_> = Area::ALL.iter().map(|area| area.name()).collect();
        assert_eq!(names.len(), Area::ALL.len());
        for &area in Area::ALL {
            assert_eq!(area.name().parse(), Ok(area));
            assert_eq!(area.fields().is_empty(), area.usage() != Use::Set, "{area}");
            let fields: BTreeSet<_> = area.fields().iter().map(|field| field.name).collect();
            assert_eq!(fields.len(), area.fields().len(), "{area}");
        }
        assert!("nothing".parse::<Area>().is_err());
    }

    /// A `GET` of one of these does something, or nobody knows what it does.
    #[test]
    fn nothing_that_acts_can_be_read() {
        for area in Area::ALL {
            for word in [
                "cablediag",
                "connection_diag",
                "immortal",
                "backup",
                "restore",
                "reboot",
                "save",
                "delete",
                "clear",
                "upgrade",
                "_extended",
                "autosave",
                "cloud",
            ] {
                assert!(!area.path().contains(word), "{area}: {}", area.path());
            }
            assert!(area.path().starts_with('/') && !area.path().contains(".."));
        }
    }

    #[test]
    fn values_are_checked() {
        let kind = |area: Area, name: &str| area.field(name).unwrap().kind;
        for (kind, good, value) in [
            (Kind::OnOff, "On", json!(true)),
            (Kind::OnOff, "false", json!(false)),
            (Kind::OnlyOff, "off", json!(false)),
            (kind(Area::Stp, "priority"), "4096", json!(4096)),
            (kind(Area::Stp, "priority"), "0", json!(0)),
            (kind(Area::Ports, "linkSpeedConf"), "2_5g", json!("2_5G")),
            (kind(Area::Rstp, "edgePortConf"), "on", json!("Yes")),
            (kind(Area::Rstp, "edgePortConf"), "No", json!("No")),
            (kind(Area::Ports, "description"), "", json!("")),
            (kind(Area::System, "deviceName"), "a-1", json!("a-1")),
        ] {
            assert_eq!(kind.parse(good), Ok(value), "{good}");
        }
        for (kind, bad) in [
            (Kind::OnOff, "maybe"),
            (Kind::OnlyOff, "on"),
            (kind(Area::Stp, "priority"), "4097"),
            (kind(Area::Stp, "priority"), "65536"),
            (kind(Area::Stp, "priority"), "+0"),
            (kind(Area::Stp, "priority"), ""),
            (kind(Area::Stp, "protocol"), "stp"),
            (kind(Area::Ports, "linkSpeedConf"), "yes"),
            (kind(Area::Ports, "description"), "quote\""),
            (kind(Area::Ports, "description"), "\u{e9}"),
            (kind(Area::System, "deviceName"), ""),
            (kind(Area::System, "deviceName"), "two words"),
            (kind(Area::Storm, "broadcast"), "17"),
            (kind(Area::Jumbo, "frameSize"), "10241"),
        ] {
            assert!(kind.parse(bad).is_err(), "{bad}");
        }
        let long = "x".repeat(128);
        assert!(kind(Area::Ports, "description").parse(&long).is_err());
    }

    #[test]
    fn turning_spanning_tree_off_is_dangerous() {
        let risk = |area: Area, name: &str, value: Value| {
            let field = area.field(name).unwrap();
            area.risk(field, &value)
        };
        assert_eq!(risk(Area::Stp, "enable", json!(false)), Risk::Dangerous);
        assert_eq!(risk(Area::Stp, "enable", json!(true)), Risk::Topology);
        assert_eq!(risk(Area::Eee, "enable", json!(false)), Risk::LinkReset);
        assert_eq!(risk(Area::System, "systemContact", json!("")), Risk::Inert);
    }

    #[test]
    fn settings_are_told_apart_from_states() {
        let keys = |area: Area, value: Value| -> Vec<String> {
            area.extract(&value)
                .iter()
                .map(|(key, value)| format!("{key}={value}"))
                .collect()
        };
        assert_eq!(
            keys(
                Area::Ports,
                json!([
                    {"portID": "10", "enable": true, "linkSpeed": "1G"},
                    {"portID": "t1", "enable": true},
                    {"portID": "2", "enable": false, "802_1p": 0},
                    {"portID": "port", "enable": false},
                    "nonsense",
                ])
            ),
            [
                "2.802_1p=0",
                "2.enable=false",
                "10.enable=true",
                "t1.enable=true"
            ]
        );
        assert_eq!(
            keys(
                Area::Stp,
                json!({"enable": true, "protocol": "rstp", "rootBridge": {"cost": 0},
                    "globalStpSettings": {"priority": 4096}, "stpPortCounter": [{"portID": "1", "rxBPDU": 1}]})
            ),
            ["enable=true", "priority=4096", "protocol=\"rstp\""]
        );
        assert_eq!(
            keys(
                Area::Igmp,
                json!({"enable": false, "vlan": [{"vlanID": 1, "enable": false, "querierStatus": "x",
                    "groupList": [{"groupIpAddr": "x"}]}], "port": [{"portID": 1, "fastLeave": false}]})
            ),
            [
                "enable=false",
                "port.1.fastLeave=false",
                "vlan.1.enable=false"
            ]
        );
        assert_eq!(
            keys(
                Area::Mac,
                json!({"agingTime": 300, "macAddrTable": [
                    {"vlanID": 1, "macAddr": "02:00:00:00:00:01", "portID": "1", "mode": "Dynamic"},
                    {"vlanID": 1, "macAddr": "02:00:00:00:00:02", "portID": "2", "mode": "Static"},
                ]})
            ),
            ["agingTime=300", "static.1.02:00:00:00:00:02=\"2\""]
        );
        // What names an entry in one list is a value in another.
        assert_eq!(
            keys(
                Area::QosCos,
                json!([{"cosID": 0, "queueID": 1}, {"cosID": 1, "queueID": 2}])
            ),
            ["0.queueID=1", "1.queueID=2"]
        );
        assert_eq!(
            keys(Area::QosDscp, json!([{"dscpID": 63, "queueID": 8}])),
            ["63.queueID=8"]
        );
        assert_eq!(
            keys(
                Area::Routes,
                json!([
                    {"dstIP": "0.0.0.0", "submask": "0.0.0.0", "gatewayIP": "192.0.2.1", "vlanID": 1},
                    {"dstIP": "198.51.100.0", "submask": "255.255.255.0", "gatewayIP": "192.0.2.2", "vlanID": 1},
                ])
            ),
            [
                "0.0.0.0/0.0.0.0.gatewayIP=\"192.0.2.1\"",
                "0.0.0.0/0.0.0.0.vlanID=1",
                "198.51.100.0/255.255.255.0.gatewayIP=\"192.0.2.2\"",
                "198.51.100.0/255.255.255.0.vlanID=1",
            ]
        );
        assert_eq!(
            keys(
                Area::Mst,
                json!({"mstInstance": [{"mstID": 1, "priority": 4096, "rootPort": 0}],
                    "mstPort": [{"mstID": 1, "portID": "2", "priority": 128, "portRole": "Master"}]})
            ),
            ["mstInstance.1.priority=4096", "mstPort.1/2.priority=128"]
        );
        // Entries that cannot be told apart, or that have nothing but a name.
        assert_eq!(
            keys(
                Area::Vlans,
                json!([{"vlanID": 1, "vlanName": "a"}, {"vlanID": 1, "vlanName": "b"}, {"vlanID": 2}])
            ),
            ["1#2.vlanName=\"b\"", "1.vlanName=\"a\"", "2=true"]
        );
        assert_eq!(keys(Area::Dos, json!(null)), ["=null"]);
        assert!(keys(Area::Eee, json!({"not": "a list"})).is_empty());
    }

    #[test]
    fn values_are_compared_by_their_kind() {
        let same = |area: Area, name: &str, a: Value, b: Value| area.same(name, &a, &b);
        assert!(same(Area::Lldp, "transmitInterval", json!("30"), json!(30)));
        assert!(!same(
            Area::Lldp,
            "transmitInterval",
            json!("30"),
            json!(31)
        ));
        assert!(same(Area::Lldp, "enable", json!("true"), json!(true)));
        assert!(!same(Area::Lldp, "enable", json!(null), json!(false)));
        // Texts are not numbers, even if they look like it.
        assert!(!same(
            Area::System,
            "systemContact",
            json!("0201"),
            json!(201)
        ));
        assert!(!same(Area::Ports, "description", json!("01"), json!("1")));
        assert!(same(Area::Ports, "description", json!("1"), json!(1)));
        assert!(!same(Area::Vlans, "1.vlanName", json!("01"), json!("1")));
        assert!(!same(Area::Stp, "protocol", json!(null), json!("")));
    }

    #[test]
    fn secrets_are_hidden() {
        let mut value = json!({"systemInfo": {"checkCode": "abc", "serialNo": "123", "macAddr": "x"},
            "list": [{"comName": "public", "port": 161, "sharedSecret": "", "password": 5}]});
        hide_secrets(&mut value);
        assert_eq!(
            value,
            json!({"systemInfo": {"checkCode": HIDDEN, "serialNo": HIDDEN, "macAddr": "x"},
                "list": [{"comName": HIDDEN, "port": 161, "sharedSecret": "", "password": HIDDEN}]})
        );
        let snmp = Area::Snmp.extract(&json!({"enable": true, "community": "public"}));
        assert!(!format!("{snmp:?}").contains("public"));
    }
}
