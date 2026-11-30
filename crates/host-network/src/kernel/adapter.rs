//! Adapters, their addresses and their counters.

use std::fmt;
use std::net::IpAddr;

use rtnetlink::packet_route::address::{AddressAttribute, AddressFlags, AddressMessage};
use rtnetlink::packet_route::link::{
    LinkAttribute, LinkFlags, LinkInfo, LinkLayerType, LinkMessage, Prop, Stats64,
};
use serde::Serialize;

use super::device::{Device, Hardware};
use super::names::named_numbers;
use crate::address::{Cidr, MacAddress};

/// The lifetime of an address that stays forever.
const FOREVER: u32 = u32::MAX;

/// A network adapter.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Adapter {
    /// The kernel's number for it. It stays the same until the adapter is removed.
    pub index: u32,
    /// The name, such as `eth0`.
    pub name: String,
    /// Other names that can be used for it.
    pub alternative_names: Vec<String>,
    /// What it is.
    pub kind: AdapterKind,
    /// The hardware address in use. It can differ from the permanent one, as WiFi adapters often use
    /// random addresses.
    pub mac: Option<MacAddress>,
    /// The hardware address that was assigned by the manufacturer.
    pub permanent_mac: Option<MacAddress>,
    /// The size of the largest packet that can be sent, in bytes.
    pub mtu: Option<u32>,
    /// Whether it is switched on by software.
    pub up: bool,
    /// Whether it is switched on and has a link: a cable to something that is on, or a WiFi association.
    pub carrier: bool,
    /// Whether it can be used: `up`, `down`, `dormant` (it has a link, but for example WiFi's keys are not
    /// set), `lowerlayerdown`, `notpresent`, `testing`, or `unknown` (the driver does not say; usual for the
    /// loopback adapter).
    pub state: String,
    /// How often the link came or went since the adapter was added.
    pub carrier_changes: Option<u32>,
    /// How packets queue up before they are sent, such as `fq_codel`.
    pub qdisc: Option<String>,
    /// The hardware. Virtual adapters have none.
    pub device: Option<Device>,
    /// The IP addresses.
    pub addresses: Vec<Address>,
    /// What was sent and received.
    pub counters: Option<Counters>,
}

/// What an adapter is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AdapterKind {
    /// Connects the computer to itself.
    Loopback,
    /// Ethernet hardware.
    Ethernet,
    /// WiFi hardware.
    Wifi,
    /// No hardware, but software such as `bridge`, `veth`, `vlan` or `wireguard`.
    Virtual(String),
    /// Other hardware, such as `infiniband`.
    Other(String),
}

impl fmt::Display for AdapterKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Self::Loopback => "loopback",
            Self::Ethernet => "ethernet",
            Self::Wifi => "wifi",
            Self::Virtual(kind) | Self::Other(kind) => kind,
        })
    }
}

named_numbers! {
    /// How far an address or a route reaches.
    pub enum Scope: u8 {
        /// Everywhere.
        Global = 0, "global";
        /// Within a site. Not used any more.
        Site = 200, "site";
        /// On the network that the adapter is connected to.
        Link = 253, "link";
        /// Within this computer.
        Host = 254, "host";
        /// Nowhere.
        Nowhere = 255, "nowhere";
    }
}

/// An IP address of an adapter.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Address {
    /// The address, and how long its network's prefix is.
    pub cidr: Cidr,
    /// The address at the other end, if the adapter is connected to a single device. The prefix belongs to
    /// this address then.
    pub peer: Option<IpAddr>,
    /// The label. It is usually the adapter's name, and only IPv4 has it.
    pub label: Option<String>,
    /// How far the address reaches.
    pub scope: Scope,
    /// Whether it goes away if it is not renewed, like addresses from DHCP or router advertisements.
    pub dynamic: bool,
    /// Whether it is an IPv6 address that is replaced from time to time, for privacy.
    pub temporary: bool,
    /// Whether new connections should use another address.
    pub deprecated: bool,
    /// Whether the kernel still checks that no other device has this address. It cannot be used until then.
    pub tentative: bool,
    /// Whether another device has the same address, so that it cannot be used.
    pub duplicate: bool,
    /// When it goes away. `None` if it stays forever.
    pub valid_for_seconds: Option<u32>,
    /// When it becomes deprecated. `None` if that does not happen.
    pub preferred_for_seconds: Option<u32>,
}

impl Address {
    /// Reads an address, and the index of its adapter. `None` if it is not an IP address.
    pub(super) fn read(message: &AddressMessage) -> Option<(u32, Self)> {
        let header = &message.header;
        // The flags in the header are the lowest bits of the ones in the attribute.
        let mut flags = AddressFlags::from_bits_retain(header.flags.bits().into());
        let (mut near, mut far) = (None, None);
        let (mut valid, mut preferred) = (FOREVER, FOREVER);
        let mut label = None;
        for attribute in &message.attributes {
            match attribute {
                AddressAttribute::Local(address) => near = Some(*address),
                AddressAttribute::Address(address) => far = Some(*address),
                AddressAttribute::Label(text) => label = Some(text.clone()),
                AddressAttribute::Flags(all) => flags = *all,
                AddressAttribute::CacheInfo(info) => {
                    (valid, preferred) = (info.ifa_valid, info.ifa_preferred);
                }
                _ => {}
            }
        }
        // Without a peer, IPv4 has its address in both places, and IPv6 only as if it were a peer.
        let address = near.or(far)?;
        let is_temporary = flags.contains(AddressFlags::Secondary) && address.is_ipv6();
        let address = Self {
            cidr: Cidr::new(address, header.prefix_len)?,
            peer: far.filter(|far| *far != address),
            label,
            scope: Scope::from(u8::from(header.scope)),
            dynamic: !flags.contains(AddressFlags::Permanent),
            temporary: is_temporary,
            deprecated: flags.contains(AddressFlags::Deprecated),
            tentative: flags.contains(AddressFlags::Tentative),
            duplicate: flags.contains(AddressFlags::Dadfailed),
            valid_for_seconds: lifetime(valid),
            preferred_for_seconds: lifetime(preferred),
        };
        Some((header.index, address))
    }

    /// The address without what changes all the time.
    pub(super) fn without_lifetimes(&self) -> Self {
        Self {
            valid_for_seconds: None,
            preferred_for_seconds: None,
            ..self.clone()
        }
    }
}

fn lifetime(seconds: u32) -> Option<u32> {
    (seconds != FOREVER).then_some(seconds)
}

/// Defines [`Counters`] from the kernel's counters.
macro_rules! counters {
    ($($(#[$doc:meta])* $name:ident = $field:ident,)+) => {
        /// What an adapter sent and received since it was added.
        ///
        /// Drivers count differently. Many leave the detailed counters of errors at zero.
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
        pub struct Counters {
            $($(#[$doc])* pub $name: u64,)+
        }

        impl Counters {
            /// What was counted since `earlier`. Zero for counters that were reset in the meantime.
            #[must_use]
            pub const fn since(&self, earlier: &Self) -> Self {
                Self {
                    $($name: self.$name.saturating_sub(earlier.$name),)+
                }
            }
        }

        impl From<&Stats64> for Counters {
            fn from(stats: &Stats64) -> Self {
                Self {
                    $($name: stats.$field,)+
                }
            }
        }
    };
}

counters! {
    /// Bytes that were received.
    rx_bytes = rx_bytes,
    /// Bytes that were sent.
    tx_bytes = tx_bytes,
    /// Packets that were received.
    rx_packets = rx_packets,
    /// Packets that were sent.
    tx_packets = tx_packets,
    /// Broken packets that were received.
    rx_errors = rx_errors,
    /// Packets that could not be sent.
    tx_errors = tx_errors,
    /// Good packets that were not processed, as there was no room or no use for them.
    rx_dropped = rx_dropped,
    /// Packets that were dropped before they were sent.
    tx_dropped = tx_dropped,
    /// Multicast packets that were received.
    rx_multicast = multicast,
    /// Collisions on a shared cable.
    collisions = collisions,
    /// Packets with a wrong length.
    rx_length_errors = rx_length_errors,
    /// Packets that did not fit the adapter's buffers.
    rx_over_errors = rx_over_errors,
    /// Packets with a wrong checksum. A sign of a bad cable or port.
    rx_crc_errors = rx_crc_errors,
    /// Packets that did not end at a whole byte.
    rx_frame_errors = rx_frame_errors,
    /// Packets that came faster than the adapter could take them.
    rx_fifo_errors = rx_fifo_errors,
    /// Packets that the adapter dropped, as the computer did not fetch them in time.
    rx_missed = rx_missed_errors,
    /// Packets whose sending was given up.
    tx_aborted_errors = tx_aborted_errors,
    /// Packets that could not be sent as the link was lost. A sign of a bad cable or port.
    tx_carrier_errors = tx_carrier_errors,
    /// Packets that the computer did not provide fast enough.
    tx_fifo_errors = tx_fifo_errors,
    /// Failed self-tests of old adapters.
    tx_heartbeat_errors = tx_heartbeat_errors,
    /// Packets that collided too late.
    tx_window_errors = tx_window_errors,
    /// Compressed packets that were received.
    rx_compressed = rx_compressed,
    /// Compressed packets that were sent.
    tx_compressed = tx_compressed,
    /// Packets that nothing in the kernel wanted, for example as an adapter was not in use.
    rx_no_handler = rx_nohandler,
    /// Packets for another computer's hardware address.
    rx_other_host_dropped = rx_otherhost_dropped,
}

/// What changes at run time about an adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinkState {
    /// The name.
    pub name: String,
    /// Whether it is switched on by software.
    pub up: bool,
    /// Whether it is switched on and has a link.
    pub carrier: bool,
    /// Whether it can be used. See [`Adapter::state`].
    pub state: Option<String>,
    /// How often the link came or went since the adapter was added.
    pub carrier_changes: Option<u32>,
    /// The size of the largest packet that can be sent, in bytes.
    pub mtu: Option<u32>,
    /// The hardware address in use.
    pub mac: Option<MacAddress>,
}

impl LinkState {
    pub(super) fn read(message: &LinkMessage) -> Self {
        let flags = message.header.flags;
        let mut link = Self {
            name: unnamed(message.header.index),
            up: flags.contains(LinkFlags::Up),
            // Unlike the attribute, the flag is only set while the adapter is switched on.
            carrier: flags.contains(LinkFlags::LowerUp),
            state: None,
            carrier_changes: None,
            mtu: None,
            mac: None,
        };
        for attribute in &message.attributes {
            match attribute {
                LinkAttribute::IfName(name) => link.name.clone_from(name),
                LinkAttribute::OperState(state) => {
                    link.state = Some(state.to_string().to_lowercase());
                }
                LinkAttribute::CarrierChanges(count) => link.carrier_changes = Some(*count),
                LinkAttribute::Mtu(mtu) => link.mtu = Some(*mtu),
                LinkAttribute::Address(bytes) => link.mac = MacAddress::from_bytes(bytes),
                _ => {}
            }
        }
        link
    }
}

impl Adapter {
    pub(super) fn read(message: &LinkMessage, hardware: Hardware, addresses: Vec<Address>) -> Self {
        let kind = kind(message, &hardware);
        let link = LinkState::read(message);
        let mut adapter = Self {
            index: message.header.index,
            name: link.name,
            alternative_names: alternative_names(message),
            kind,
            mac: link.mac,
            permanent_mac: None,
            mtu: link.mtu,
            up: link.up,
            carrier: link.carrier,
            state: link.state.unwrap_or_else(|| "unknown".to_owned()),
            carrier_changes: link.carrier_changes,
            qdisc: None,
            device: hardware.device,
            addresses,
            counters: None,
        };
        for attribute in &message.attributes {
            match attribute {
                LinkAttribute::PermAddress(bytes) => {
                    adapter.permanent_mac = MacAddress::from_bytes(bytes);
                }
                LinkAttribute::Qdisc(name) => adapter.qdisc = Some(name.clone()),
                LinkAttribute::Stats64(stats) => adapter.counters = Some(stats.into()),
                _ => {}
            }
        }
        adapter
    }

    /// Whether this is one of the adapter's names.
    #[must_use]
    pub fn is_named(&self, name: &str) -> bool {
        self.name == name || self.alternative_names.iter().any(|other| other == name)
    }
}

/// How an adapter is called if its name is not known. The `ip` command does the same.
pub(super) fn unnamed(index: u32) -> String {
    format!("if{index}")
}

/// Whether this is one of an adapter's names.
pub(super) fn is_named(message: &LinkMessage, name: &str) -> bool {
    LinkState::read(message).name == name
        || alternative_names(message).iter().any(|other| other == name)
}

fn alternative_names(message: &LinkMessage) -> Vec<String> {
    let mut names = Vec::new();
    for attribute in &message.attributes {
        let LinkAttribute::PropList(properties) = attribute else {
            continue;
        };
        names.extend(properties.iter().filter_map(|property| match property {
            Prop::AltIfName(name) => Some(name.clone()),
            _ => None,
        }));
    }
    names
}

fn kind(message: &LinkMessage, hardware: &Hardware) -> AdapterKind {
    let layer = message.header.link_layer_type;
    if message.header.flags.contains(LinkFlags::Loopback) {
        return AdapterKind::Loopback;
    }
    if hardware.is_wifi {
        return AdapterKind::Wifi;
    }
    if let Some(kind) = virtual_kind(message) {
        return AdapterKind::Virtual(kind);
    }
    match hardware.device {
        Some(_) if layer == LinkLayerType::Ether => AdapterKind::Ethernet,
        Some(_) => AdapterKind::Other(layer.to_string().to_lowercase()),
        None => AdapterKind::Virtual(layer.to_string().to_lowercase()),
    }
}

/// The kind of software behind an adapter.
fn virtual_kind(message: &LinkMessage) -> Option<String> {
    message.attributes.iter().find_map(|attribute| {
        let LinkAttribute::LinkInfo(facts) = attribute else {
            return None;
        };
        facts.iter().find_map(|fact| match fact {
            LinkInfo::Kind(kind) => Some(kind.to_string()),
            _ => None,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::message::Body;
    use crate::kernel::message::tests::{attribute, read};
    use rtnetlink::packet_route::RouteNetlinkMessage;

    fn link(flags: u32, layer: u16, attributes: &[Vec<u8>]) -> LinkMessage {
        let mut fixed = vec![0, 0];
        fixed.extend(layer.to_ne_bytes());
        fixed.extend(7_u32.to_ne_bytes());
        fixed.extend(flags.to_ne_bytes());
        fixed.extend([0; 4]);
        let body = read(libc::RTM_NEWLINK, &[&fixed, &attributes.concat()]);
        let Body::Known(RouteNetlinkMessage::NewLink(message)) = body else {
            panic!("{body:?}");
        };
        message
    }

    fn address(family: i32, flags: u8, attributes: &[Vec<u8>]) -> Option<(u32, Address)> {
        let mut fixed = vec![u8::try_from(family).unwrap(), 24, flags, 253];
        fixed.extend(7_u32.to_ne_bytes());
        let body = read(libc::RTM_NEWADDR, &[&fixed, &attributes.concat()]);
        let Body::Known(RouteNetlinkMessage::NewAddress(message)) = body else {
            panic!("{body:?}");
        };
        Address::read(&message)
    }

    fn hardware(is_wifi: bool, device: bool) -> Hardware {
        Hardware {
            is_wifi,
            device: device.then(Device::default),
        }
    }

    #[test]
    fn adapters_are_read() {
        let stats: Vec<u8> = (1_u64..=25).flat_map(u64::to_ne_bytes).collect();
        let message = link(
            0x1 | 0x1_0000,
            1,
            &[
                attribute(libc::IFLA_IFNAME, b"lan0\0"),
                attribute(libc::IFLA_ADDRESS, &[2, 0, 0, 0, 0, 1]),
                attribute(libc::IFLA_PERM_ADDRESS, &[2, 0, 0, 0, 0, 2]),
                attribute(libc::IFLA_MTU, &9000_u32.to_ne_bytes()),
                attribute(libc::IFLA_OPERSTATE, &[6]),
                attribute(libc::IFLA_CARRIER_CHANGES, &4_u32.to_ne_bytes()),
                attribute(libc::IFLA_QDISC, b"fq_codel\0"),
                attribute(libc::IFLA_STATS64, &stats),
                attribute(
                    libc::IFLA_PROP_LIST,
                    &attribute(libc::IFLA_ALT_IFNAME, b"desk\0"),
                ),
            ],
        );
        let adapter = Adapter::read(&message, hardware(false, true), Vec::new());
        assert_eq!(adapter.index, 7);
        assert!(adapter.is_named("lan0") && adapter.is_named("desk") && !adapter.is_named("lan"));
        assert!(is_named(&message, "desk") && !is_named(&message, "lan"));
        assert_eq!(adapter.kind, AdapterKind::Ethernet);
        assert_eq!(adapter.mac.unwrap().to_string(), "02:00:00:00:00:01");
        assert_eq!(
            adapter.permanent_mac.unwrap().to_string(),
            "02:00:00:00:00:02"
        );
        assert_eq!(adapter.mtu, Some(9000));
        assert!(adapter.up && adapter.carrier);
        assert_eq!(adapter.state, "up");
        assert_eq!(adapter.carrier_changes, Some(4));
        assert_eq!(adapter.qdisc.as_deref(), Some("fq_codel"));
        let counters = adapter.counters.unwrap();
        assert_eq!((counters.rx_packets, counters.tx_packets), (1, 2));
        assert_eq!((counters.rx_bytes, counters.tx_bytes), (3, 4));
        assert_eq!((counters.rx_errors, counters.tx_dropped), (5, 8));
        assert_eq!((counters.rx_crc_errors, counters.rx_missed), (13, 16));
        assert_eq!(
            (counters.rx_no_handler, counters.rx_other_host_dropped),
            (24, 25)
        );
    }

    #[test]
    fn what_is_missing_is_not_made_up() {
        let message = link(0, 1, &[attribute(libc::IFLA_OPERSTATE, &[99])]);
        let adapter = Adapter::read(&message, Hardware::default(), Vec::new());
        assert_eq!(adapter.name, "if7");
        assert_eq!(adapter.state, "99");
        assert!(!adapter.up && !adapter.carrier);
        assert_eq!((adapter.mac, adapter.mtu), (None, None));
        assert_eq!(adapter.counters, None);
    }

    #[test]
    fn short_and_long_counters_are_read() {
        for count in [10_u64, 40] {
            let stats: Vec<u8> = (1..=count).flat_map(u64::to_ne_bytes).collect();
            let message = link(0, 1, &[attribute(libc::IFLA_STATS64, &stats)]);
            let adapter = Adapter::read(&message, Hardware::default(), Vec::new());
            assert_eq!(adapter.counters.unwrap().collisions, 10);
        }
    }

    #[test]
    fn kinds_of_adapters_are_told_apart() {
        let info = |kind: &[u8]| attribute(libc::IFLA_LINKINFO, &attribute(1, kind));
        for (flags, layer, attributes, hardware, expected) in [
            (0x8, 772, vec![], hardware(false, false), "loopback"),
            (0, 1, vec![], hardware(false, true), "ethernet"),
            (0, 1, vec![], hardware(true, true), "wifi"),
            (
                0,
                1,
                vec![info(b"bridge\0")],
                hardware(false, false),
                "bridge",
            ),
            (
                0,
                1,
                vec![info(b"new-kind\0")],
                hardware(false, false),
                "new-kind",
            ),
            (0, 1, vec![], hardware(false, false), "ether"),
            (0, 32, vec![], hardware(false, true), "infiniband"),
        ] {
            let message = link(flags, layer, &attributes);
            let kind = kind(&message, &hardware);
            assert_eq!(kind.to_string(), expected);
            let is_virtual = matches!(kind, AdapterKind::Virtual(_));
            let has_hardware = hardware.is_wifi || hardware.device.is_some();
            assert_eq!(is_virtual, !has_hardware && expected != "loopback");
        }
    }

    #[test]
    fn ipv4_addresses_are_read() {
        let ours = [192, 0, 2, 7];
        let (index, plain) = address(
            libc::AF_INET,
            0x81,
            &[
                attribute(libc::IFA_ADDRESS, &ours),
                attribute(libc::IFA_LOCAL, &ours),
                attribute(libc::IFA_LABEL, b"lan0:1\0"),
            ],
        )
        .unwrap();
        assert_eq!(index, 7);
        assert_eq!(plain.cidr.to_string(), "192.0.2.7/24");
        assert_eq!((plain.peer, plain.dynamic), (None, false));
        assert_eq!(plain.label.as_deref(), Some("lan0:1"));
        assert_eq!(plain.scope, Scope::Link);
        // The same bit means "secondary" for IPv4.
        assert!(!plain.temporary);
        assert_eq!(plain.valid_for_seconds, None);

        let (_, tunnel) = address(
            libc::AF_INET,
            0,
            &[
                attribute(libc::IFA_ADDRESS, &[198, 51, 100, 1]),
                attribute(libc::IFA_LOCAL, &ours),
            ],
        )
        .unwrap();
        assert_eq!(tunnel.cidr.to_string(), "192.0.2.7/24");
        assert_eq!(tunnel.peer, Some("198.51.100.1".parse().unwrap()));
        assert!(tunnel.dynamic);
    }

    #[test]
    fn ipv6_addresses_are_read() {
        let ours: std::net::Ipv6Addr = "2001:db8::7".parse().unwrap();
        let info: Vec<u8> = [100_u32, 200, 0, 0]
            .into_iter()
            .flat_map(u32::to_ne_bytes)
            .collect();
        let (_, found) = address(
            libc::AF_INET6,
            0,
            &[
                attribute(libc::IFA_ADDRESS, &ours.octets()),
                attribute(libc::IFA_FLAGS, &0x169_u32.to_ne_bytes()),
                attribute(libc::IFA_CACHEINFO, &info),
            ],
        )
        .unwrap();
        assert_eq!(found.cidr.to_string(), "2001:db8::7/24");
        assert!(found.temporary && found.deprecated && found.tentative && found.duplicate);
        assert!(found.dynamic);
        assert_eq!(found.preferred_for_seconds, Some(100));
        assert_eq!(found.valid_for_seconds, Some(200));
        assert_eq!(found.without_lifetimes().valid_for_seconds, None);
    }

    #[test]
    fn strange_addresses_are_left_out() {
        assert_eq!(address(libc::AF_INET, 0, &[]), None);
        let short = [attribute(libc::IFA_LOCAL, &[192, 0, 2])];
        assert_eq!(address(libc::AF_INET, 0, &short), None);
    }

    #[test]
    fn counters_that_were_reset_do_not_wrap_around() {
        let earlier = Counters {
            rx_bytes: 100,
            tx_bytes: 100,
            ..Counters::default()
        };
        let later = Counters {
            rx_bytes: 150,
            tx_bytes: 10,
            rx_crc_errors: 1,
            ..Counters::default()
        };
        assert_eq!(
            later.since(&earlier),
            Counters {
                rx_bytes: 50,
                rx_crc_errors: 1,
                ..Counters::default()
            }
        );
    }
}
