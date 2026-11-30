//! Routes, and lookups of the route to an address.

use std::fmt;
use std::io;
use std::mem;
use std::net::IpAddr;

use rtnetlink::packet_route::AddressFamily;
use rtnetlink::packet_route::route::{
    RouteAddress, RouteAttribute, RouteFlags, RouteHeader, RouteMessage, RouteMetric, RouteNextHop,
    RouteNextHopFlags, RouteVia,
};
use serde::Serialize;

use super::adapter::Scope;
use super::names::named_numbers;
use crate::address::Cidr;

/// The table that routes are usually in.
pub const MAIN_TABLE: u32 = 254;

/// How many of the kernel's units for the lifetime of a route make a second. The same on all processors but
/// Alpha.
const USER_HZ: i32 = 100;

/// A version of the Internet Protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    /// IPv4.
    Ipv4,
    /// IPv6.
    Ipv6,
}

impl fmt::Display for Family {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Self::Ipv4 => "IPv4",
            Self::Ipv6 => "IPv6",
        })
    }
}

impl Family {
    pub(super) fn read(family: AddressFamily) -> Option<Self> {
        match family {
            AddressFamily::Inet => Some(Self::Ipv4),
            AddressFamily::Inet6 => Some(Self::Ipv6),
            _ => None,
        }
    }

    /// The network, given its address if it is not zero. `None` if it contains all addresses.
    pub(super) fn network(self, address: Option<IpAddr>, prefix: u8) -> Option<Cidr> {
        if prefix == 0 {
            return None;
        }
        let (zero, longest) = match self {
            Self::Ipv4 => (IpAddr::from([0; 4]), 32),
            Self::Ipv6 => (IpAddr::from([0; 16]), 128),
        };
        Cidr::new(address.unwrap_or(zero), prefix.min(longest))
    }
}

named_numbers! {
    /// What happens to packets that a route is for.
    pub enum RouteKind: u8 {
        /// They are sent on.
        Unicast = 1, "unicast";
        /// They are for this computer.
        Local = 2, "local";
        /// They are for all devices on a network.
        Broadcast = 3, "broadcast";
        /// They are for the closest of several devices.
        Anycast = 4, "anycast";
        /// They are for a group of devices.
        Multicast = 5, "multicast";
        /// They vanish.
        Blackhole = 6, "blackhole";
        /// They are refused, as the destination cannot be reached.
        Unreachable = 7, "unreachable";
        /// They are refused, as they are not allowed.
        Prohibit = 8, "prohibit";
        /// The next table is used.
        Throw = 9, "throw";
    }
}

named_numbers! {
    /// Who added a route.
    pub enum RouteProtocol: u8 {
        /// Not known.
        Unspecified = 0, "unspec";
        /// The kernel, when a router told to use another one.
        Redirect = 1, "redirect";
        /// The kernel, when an address was added.
        Kernel = 2, "kernel";
        /// A command that did not say who it was.
        Boot = 3, "boot";
        /// An administrator.
        Static = 4, "static";
        /// A router advertisement.
        Ra = 9, "ra";
        /// FRRouting or another routing daemon.
        Zebra = 11, "zebra";
        /// The BIRD routing daemon.
        Bird = 12, "bird";
        /// DHCP.
        Dhcp = 16, "dhcp";
        /// Keepalived.
        Keepalived = 18, "keepalived";
        /// The Babel routing protocol.
        Babel = 42, "babel";
        /// The BGP routing protocol.
        Bgp = 186, "bgp";
        /// The IS-IS routing protocol.
        Isis = 187, "isis";
        /// The OSPF routing protocol.
        Ospf = 188, "ospf";
        /// The RIP routing protocol.
        Rip = 189, "rip";
        /// The EIGRP routing protocol.
        Eigrp = 192, "eigrp";
    }
}

named_numbers! {
    /// How much a router wants to be preferred, according to its advertisements.
    pub enum RoutePreference: u8 {
        /// As usual.
        Medium = 0, "medium";
        /// Over others.
        High = 1, "high";
        /// Not valid.
        Invalid = 2, "invalid";
        /// Only if there are no others.
        Low = 3, "low";
    }
}

/// A route.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Route {
    /// The version of IP.
    pub family: Family,
    /// Which destinations it is for. `None` for all of them.
    pub to: Option<Cidr>,
    /// Which sources it is for. `None` for all of them.
    pub from: Option<Cidr>,
    /// The table that it is in. See [`MAIN_TABLE`].
    pub table: u32,
    /// What happens to the packets.
    pub kind: RouteKind,
    /// Who added it.
    pub protocol: RouteProtocol,
    /// How far away the destinations are.
    pub scope: Scope,
    /// The router to use. `None` if the destinations can be reached directly.
    pub gateway: Option<IpAddr>,
    /// The adapter to use.
    pub interface: Option<String>,
    /// The address that this computer uses as the source.
    pub source: Option<IpAddr>,
    /// Routes with smaller numbers are used first. `None` is like zero.
    pub metric: Option<u32>,
    /// The router's preference. Only for IPv6.
    pub preference: Option<RoutePreference>,
    /// The size of the largest packet, in bytes, if it is not the adapter's.
    pub mtu: Option<u32>,
    /// When it goes away. `None` if it stays forever.
    pub expires_in_seconds: Option<u32>,
    /// Whether the gateway counts as directly reachable, even if no address of the adapter says so.
    pub on_link: bool,
    /// Whether it is not used, as the adapter is off.
    pub dead: bool,
    /// Whether the adapter has no link. The route is still used, unless the kernel is configured otherwise.
    pub link_down: bool,
    /// The ways to choose from, if there are several. For IPv6, these are routes for the same destinations with
    /// the same metric. The source, the preference, the MTU and the lifetime here are those of the first one.
    pub next_hops: Vec<NextHop>,
}

/// One of several ways that a route can take.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct NextHop {
    /// The router to use.
    pub gateway: Option<IpAddr>,
    /// The adapter to use.
    pub interface: Option<String>,
    /// How often it is chosen, compared to the others.
    pub weight: u32,
    /// Whether it is not used, as the adapter is off.
    pub dead: bool,
    /// Whether the adapter has no link.
    pub link_down: bool,
}

impl Route {
    /// Reads a route. `None` if it is not for IP, or if it is a route's copy for a single destination, which
    /// the kernel lists too once it has learned something about that destination.
    pub(super) fn read(message: &RouteMessage, name: impl Fn(u32) -> String) -> Option<Self> {
        let header = &message.header;
        if header.flags.contains(RouteFlags::Cloned) {
            return None;
        }
        let family = Family::read(header.address_family)?;
        let facts = Facts::read(message);
        Some(Self {
            family,
            to: family.network(facts.to, header.destination_prefix_length),
            from: family.network(facts.from, header.source_prefix_length),
            table: facts.table,
            kind: u8::from(header.kind).into(),
            protocol: u8::from(header.protocol).into(),
            scope: u8::from(header.scope).into(),
            gateway: facts.gateway,
            interface: facts.interface.map(&name),
            source: facts.source,
            metric: facts.metric,
            preference: facts.preference,
            mtu: facts.mtu,
            expires_in_seconds: facts.expires_in_seconds,
            on_link: header.flags.contains(RouteFlags::Onlink),
            dead: header.flags.contains(RouteFlags::Dead),
            link_down: header.flags.contains(RouteFlags::Linkdown),
            next_hops: facts
                .next_hops
                .iter()
                .map(|hop| NextHop::read(hop, &name))
                .collect(),
        })
    }

    /// Splits a route with several next hops.
    pub(super) fn per_next_hop(mut self) -> Vec<Self> {
        let hops = mem::take(&mut self.next_hops);
        if hops.is_empty() {
            return vec![self];
        }
        if self.family == Family::Ipv6 {
            // These are only known for the first one.
            self.source = None;
            self.preference = None;
            self.mtu = None;
            self.expires_in_seconds = None;
        }
        let with = |hop: NextHop| Self {
            gateway: hop.gateway,
            interface: hop.interface,
            dead: hop.dead,
            link_down: hop.link_down,
            ..self.clone()
        };
        hops.into_iter().map(with).collect()
    }

    /// Whether a route without several next hops is for the same packets as another one, and takes them the
    /// same way.
    pub(super) fn is_same(&self, other: &Self) -> bool {
        self.key() == other.key()
    }

    /// Two IPv4 routes can differ only in their source. For IPv6, it is not always known.
    fn key(&self) -> impl PartialEq {
        let source = self.source.filter(|_| self.family == Family::Ipv4);
        let packets = (self.family, self.to, self.from, self.table, self.kind);
        let way = (&self.interface, self.gateway, source, self.metric);
        (packets, way)
    }
}

impl NextHop {
    fn read(hop: &RouteNextHop, name: impl Fn(u32) -> String) -> Self {
        Self {
            gateway: hop.attributes.iter().find_map(gateway),
            interface: Some(hop.interface_index)
                .filter(|index| *index != 0)
                .map(name),
            weight: u32::from(hop.hops) + 1,
            dead: hop.flags.contains(RouteNextHopFlags::Dead),
            link_down: hop.flags.contains(RouteNextHopFlags::Linkdown),
        }
    }
}

/// The attributes of a route.
#[derive(Default)]
struct Facts<'a> {
    to: Option<IpAddr>,
    from: Option<IpAddr>,
    table: u32,
    gateway: Option<IpAddr>,
    interface: Option<u32>,
    source: Option<IpAddr>,
    metric: Option<u32>,
    preference: Option<RoutePreference>,
    mtu: Option<u32>,
    expires_in_seconds: Option<u32>,
    next_hops: &'a [RouteNextHop],
}

impl<'a> Facts<'a> {
    fn read(message: &'a RouteMessage) -> Self {
        let mut facts = Self {
            // Tables with larger numbers than fit here are in an attribute.
            table: message.header.table.into(),
            gateway: message.attributes.iter().find_map(gateway),
            ..Self::default()
        };
        for attribute in &message.attributes {
            match attribute {
                RouteAttribute::Destination(address) => facts.to = ip(address),
                RouteAttribute::Source(address) => facts.from = ip(address),
                RouteAttribute::Table(table) => facts.table = *table,
                RouteAttribute::Oif(index) => facts.interface = Some(*index),
                RouteAttribute::PrefSource(address) => facts.source = ip(address),
                RouteAttribute::Priority(metric) => facts.metric = Some(*metric),
                RouteAttribute::Preference(preference) => {
                    facts.preference = Some(u8::from(*preference).into());
                }
                RouteAttribute::Metrics(metrics) => {
                    facts.mtu = metrics.iter().find_map(|metric| match metric {
                        RouteMetric::Mtu(mtu) => Some(*mtu),
                        _ => None,
                    });
                }
                RouteAttribute::CacheInfo(info) => {
                    facts.expires_in_seconds = expiry(info.expires);
                }
                RouteAttribute::MultiPath(hops) => facts.next_hops = hops,
                _ => {}
            }
        }
        facts
    }
}

/// How long a route stays. The kernel's number is zero if it stays forever, and negative if its time is over
/// but it was not removed yet.
fn expiry(clock_ticks: u32) -> Option<u32> {
    if clock_ticks == 0 {
        return None;
    }
    let seconds = clock_ticks.cast_signed() / USER_HZ;
    Some(u32::try_from(seconds).unwrap_or(0))
}

fn ip(address: &RouteAddress) -> Option<IpAddr> {
    match address {
        RouteAddress::Inet(address) => Some((*address).into()),
        RouteAddress::Inet6(address) => Some((*address).into()),
        _ => None,
    }
}

/// The router, if the attribute is about that. IPv4 routes can lead to a router with an IPv6 address, which
/// has an attribute of its own.
fn gateway(attribute: &RouteAttribute) -> Option<IpAddr> {
    match attribute {
        RouteAttribute::Gateway(address) => ip(address),
        RouteAttribute::Via(RouteVia::Inet(address)) => Some((*address).into()),
        RouteAttribute::Via(RouteVia::Inet6(address)) => Some((*address).into()),
        _ => None,
    }
}

/// How packets to an address leave this computer.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Path {
    /// The address.
    pub to: IpAddr,
    /// What happens to the packets.
    pub kind: RouteKind,
    /// The adapter. For addresses of this computer, the loopback adapter.
    pub interface: Option<String>,
    /// The first router. `None` if the address can be reached directly.
    pub gateway: Option<IpAddr>,
    /// The address that this computer uses as the source.
    pub source: Option<IpAddr>,
    /// The table with the route. `None` if there is no route. See [`Path::is_guess`].
    pub table: Option<u32>,
    /// The size of the largest packet, in bytes, if it is not the adapter's. The kernel learns it from
    /// routers on the way.
    pub mtu: Option<u32>,
}

/// The result of looking up how to reach an address.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PathLookup {
    /// There is a way.
    Reachable(Path),
    /// There is none.
    Unreachable(Unreachable),
}

impl PathLookup {
    /// The way, if there is one.
    #[must_use]
    pub const fn path(&self) -> Option<&Path> {
        match self {
            Self::Reachable(path) => Some(path),
            Self::Unreachable(_) => None,
        }
    }
}

/// Why the kernel knows no way to an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Unreachable {
    /// No route is for this address, the adapter is off, a rule says so, or the kernel does not have this version
    /// of IP.
    NoRoute,
    /// A route says that it cannot be reached.
    Unreachable,
    /// A route or a rule says that it is not allowed.
    Prohibited,
    /// A route or a rule lets packets vanish.
    Blackhole,
}

impl fmt::Display for Unreachable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Self::NoRoute => "no route",
            Self::Unreachable => "unreachable according to a route",
            Self::Prohibited => "prohibited by a route or a rule",
            Self::Blackhole => "dropped by a route or a rule",
        })
    }
}

impl Unreachable {
    /// The reason for an error of the lookup. `None` for errors of other kinds.
    pub(super) fn read(error: &io::Error) -> Option<Self> {
        match error.raw_os_error()? {
            // The second one is for versions of IP that the kernel does not have.
            libc::ENETUNREACH | libc::EOPNOTSUPP => Some(Self::NoRoute),
            libc::EHOSTUNREACH => Some(Self::Unreachable),
            libc::EACCES => Some(Self::Prohibited),
            libc::EINVAL => Some(Self::Blackhole),
            _ => None,
        }
    }
}

impl Path {
    /// Whether there is no route. The kernel then assumes that IPv4 addresses are on the network of the adapter
    /// that was asked for, which is usually wrong. For IPv6, such addresses are unreachable.
    #[must_use]
    pub fn is_guess(&self) -> bool {
        self.to.is_ipv4() && self.table.is_none() && self.kind == RouteKind::Unicast
    }

    /// The number of the adapter in an answer.
    pub(super) fn adapter(message: &RouteMessage) -> Option<u32> {
        Facts::read(message).interface
    }

    /// The request for the lookup.
    pub(super) fn request(
        to: IpAddr,
        interface: Option<u32>,
        from: Option<IpAddr>,
    ) -> RouteMessage {
        let (family, longest) = match to {
            IpAddr::V4(_) => (AddressFamily::Inet, 32),
            IpAddr::V6(_) => (AddressFamily::Inet6, 128),
        };
        let mut message = RouteMessage::default();
        message.header = RouteHeader {
            address_family: family,
            destination_prefix_length: longest,
            source_prefix_length: if from.is_some() { longest } else { 0 },
            // Otherwise, the answer always names the main table.
            flags: RouteFlags::LookupTable,
            ..RouteHeader::default()
        };
        let attributes = [
            Some(RouteAttribute::Destination(to.into())),
            from.map(|from| RouteAttribute::Source(from.into())),
            interface.map(RouteAttribute::Oif),
        ];
        message.attributes = attributes.into_iter().flatten().collect();
        message
    }

    /// Reads the answer.
    pub(super) fn read(
        to: IpAddr,
        from: Option<IpAddr>,
        message: &RouteMessage,
        name: impl Fn(u32) -> String,
    ) -> Self {
        let facts = Facts::read(message);
        Self {
            to,
            kind: u8::from(message.header.kind).into(),
            interface: facts.interface.map(name),
            gateway: facts.gateway,
            // If a program chose the source, the answer has another one or none.
            source: from.or(facts.source),
            table: Some(facts.table).filter(|table| *table != 0),
            mtu: facts.mtu,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::message::Body;
    use crate::kernel::message::tests::{attribute, read};
    use rtnetlink::packet_route::RouteNetlinkMessage;

    const V6: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

    /// The fixed part of a message about a route.
    fn fixed(family: i32, prefix: u8, table: u8, kind: u8, flags: u32) -> Vec<u8> {
        let mut bytes = vec![u8::try_from(family).unwrap(), prefix, 0, 0];
        bytes.extend([table, 16, 253, kind]);
        bytes.extend(flags.to_ne_bytes());
        bytes
    }

    fn message(fixed: &[u8], attributes: &[Vec<u8>]) -> RouteMessage {
        let body = read(libc::RTM_NEWROUTE, &[fixed, &attributes.concat()]);
        let Body::Known(RouteNetlinkMessage::NewRoute(message)) = body else {
            panic!("{body:?}");
        };
        message
    }

    fn name(index: u32) -> String {
        format!("lan{index}")
    }

    #[test]
    fn default_routes_are_read() {
        let message = message(
            &fixed(libc::AF_INET, 0, 254, 1, 0x10),
            &[
                attribute(libc::RTA_TABLE, &254_u32.to_ne_bytes()),
                attribute(libc::RTA_GATEWAY, &[192, 0, 2, 1]),
                attribute(libc::RTA_PREFSRC, &[192, 0, 2, 7]),
                attribute(libc::RTA_PRIORITY, &100_u32.to_ne_bytes()),
                attribute(libc::RTA_OIF, &3_u32.to_ne_bytes()),
                attribute(libc::RTA_METRICS, &attribute(2, &1400_u32.to_ne_bytes())),
            ],
        );
        let route = Route::read(&message, name).unwrap();
        assert_eq!(
            (route.family, route.to, route.from),
            (Family::Ipv4, None, None)
        );
        assert_eq!(route.table, MAIN_TABLE);
        assert_eq!(route.kind, RouteKind::Unicast);
        assert_eq!(route.protocol, RouteProtocol::Dhcp);
        assert_eq!(route.scope, Scope::Link);
        assert_eq!(route.gateway, Some("192.0.2.1".parse().unwrap()));
        assert_eq!(route.source, Some("192.0.2.7".parse().unwrap()));
        assert_eq!(route.interface.as_deref(), Some("lan3"));
        assert_eq!((route.metric, route.mtu), (Some(100), Some(1400)));
        assert!(route.link_down && !route.dead && !route.on_link);
        assert!(route.is_same(&Route {
            link_down: false,
            ..route.clone()
        }));
    }

    #[test]
    fn ipv6_routes_are_read() {
        let mut info = [0; 32];
        info[8..12].copy_from_slice(&12_345_u32.to_ne_bytes());
        let message = message(
            &fixed(libc::AF_INET6, 64, 0, 1, 0),
            &[
                attribute(libc::RTA_DST, &V6),
                attribute(libc::RTA_TABLE, &70_000_u32.to_ne_bytes()),
                attribute(libc::RTA_PREF, &[3]),
                attribute(libc::RTA_CACHEINFO, &info),
            ],
        );
        let route = Route::read(&message, name).unwrap();
        assert_eq!(route.to.unwrap().to_string(), "2001:db8::1/64");
        assert_eq!(route.table, 70_000);
        assert_eq!(route.preference, Some(RoutePreference::Low));
        assert_eq!(route.expires_in_seconds, Some(123));
        assert!(route.is_same(&Route {
            source: Some("2001:db8::7".parse().unwrap()),
            expires_in_seconds: None,
            preference: None,
            ..route.clone()
        }));
        assert!(!route.is_same(&Route {
            metric: Some(1),
            ..route.clone()
        }));
        assert_eq!((route.gateway, route.interface), (None, None));
    }

    #[test]
    fn ipv4_routes_can_have_ipv6_gateways() {
        let family = u16::try_from(libc::AF_INET6).unwrap().to_ne_bytes();
        let message = message(
            &fixed(libc::AF_INET, 0, 254, 1, 4),
            &[attribute(libc::RTA_VIA, &[&family[..], &V6].concat())],
        );
        let route = Route::read(&message, name).unwrap();
        assert_eq!(route.gateway, Some("2001:db8::1".parse().unwrap()));
        assert!(route.on_link);
    }

    #[test]
    fn several_next_hops_are_read() {
        let hop = |flags: u8, weight: u8, index: u32, gateway: &[u8]| {
            let gateway = attribute(libc::RTA_GATEWAY, gateway);
            let length = u16::try_from(8 + gateway.len()).unwrap();
            let mut bytes = length.to_ne_bytes().to_vec();
            bytes.extend([flags, weight]);
            bytes.extend(index.to_ne_bytes());
            bytes.extend(gateway);
            bytes
        };
        let hops = [
            hop(0, 0, 1, &[192, 0, 2, 1]),
            hop(0x11, 255, 2, &[198, 51, 100, 1]),
        ];
        let message = message(
            &fixed(libc::AF_INET, 24, 254, 1, 0),
            &[
                attribute(libc::RTA_DST, &[203, 0, 113, 0]),
                attribute(libc::RTA_MULTIPATH, &hops.concat()),
            ],
        );
        let route = Route::read(&message, name).unwrap();
        let [first, second] = &route.next_hops[..] else {
            panic!("{route:?}");
        };
        assert_eq!(first.gateway, Some("192.0.2.1".parse().unwrap()));
        assert_eq!((first.weight, first.dead), (1, false));
        assert_eq!(second.interface.as_deref(), Some("lan2"));
        assert_eq!(second.weight, 256);
        assert!(second.dead && second.link_down);
        let [one, other] = &route.clone().per_next_hop()[..] else {
            panic!("{route:?}");
        };
        assert_eq!((one.to, other.to), (route.to, route.to));
        assert_eq!(other.gateway, second.gateway);
        assert_eq!(other.interface, second.interface);
        assert!(other.dead && other.next_hops.is_empty() && !one.is_same(other));
    }

    #[test]
    fn copies_for_single_destinations_are_left_out() {
        let copy = message(&fixed(libc::AF_INET6, 128, 254, 1, 0x200), &[]);
        assert_eq!(Route::read(&copy, name), None);
        let other = message(&fixed(libc::AF_MPLS, 20, 254, 1, 0), &[]);
        assert_eq!(Route::read(&other, name), None);
    }

    #[test]
    fn unknown_numbers_are_kept() {
        let message = message(
            &fixed(libc::AF_INET, 99, 254, 77, 0),
            &[attribute(libc::RTA_PREF, &[9])],
        );
        let route = Route::read(&message, name).unwrap();
        assert_eq!(route.kind, RouteKind::Other(77));
        assert_eq!(route.to.unwrap().to_string(), "0.0.0.0/32");
        let json = serde_json::to_value(&route).unwrap();
        assert_eq!(json["kind"], "77");
        assert_eq!(json["preference"], "9");
        assert_eq!(json["protocol"], "dhcp");
        assert_eq!(json["family"], "ipv4");
    }

    #[test]
    fn lifetimes_are_in_seconds() {
        assert_eq!(expiry(0), None);
        assert_eq!(expiry(99), Some(0));
        assert_eq!(expiry(180_000), Some(1800));
        assert_eq!(expiry((-500_i32).cast_unsigned()), Some(0));
    }

    #[test]
    fn lookups_are_requested() {
        let to = "192.0.2.9".parse().unwrap();
        let from = "192.0.2.7".parse().unwrap();
        let plain = Path::request(to, None, None);
        assert_eq!(plain.header.destination_prefix_length, 32);
        assert_eq!(plain.header.source_prefix_length, 0);
        assert_eq!(plain.attributes.len(), 1);
        let full = Path::request(to, Some(3), Some(from));
        assert_eq!(full.header.source_prefix_length, 32);
        assert_eq!(full.attributes.len(), 3);
    }

    #[test]
    fn lookups_without_a_route_have_no_table() {
        let to = "198.51.100.1".parse().unwrap();
        let from = "192.0.2.7".parse().unwrap();
        let answer = |table: u32| {
            message(
                &fixed(libc::AF_INET, 32, 0, 1, 0x200),
                &[
                    attribute(libc::RTA_TABLE, &table.to_ne_bytes()),
                    attribute(libc::RTA_OIF, &3_u32.to_ne_bytes()),
                    attribute(libc::RTA_PREFSRC, &[192, 0, 2, 8]),
                ],
            )
        };
        let guess = Path::read(to, Some(from), &answer(0), name);
        assert_eq!((guess.table, guess.gateway), (None, None));
        assert!(guess.is_guess());
        assert_eq!(guess.source, Some(from));
        assert_eq!(guess.interface.as_deref(), Some("lan3"));
        let known = Path::read(to, None, &answer(254), name);
        assert_eq!(known.table, Some(MAIN_TABLE));
        assert!(!known.is_guess());
        assert_eq!(known.source, Some("192.0.2.8".parse().unwrap()));
    }

    #[test]
    fn failed_lookups_have_reasons() {
        let reason = |code| Unreachable::read(&io::Error::from_raw_os_error(code));
        assert_eq!(reason(libc::ENETUNREACH), Some(Unreachable::NoRoute));
        assert_eq!(reason(libc::EHOSTUNREACH), Some(Unreachable::Unreachable));
        assert_eq!(reason(libc::EACCES), Some(Unreachable::Prohibited));
        assert_eq!(reason(libc::EINVAL), Some(Unreachable::Blackhole));
        assert_eq!(reason(libc::EOPNOTSUPP), Some(Unreachable::NoRoute));
        assert_eq!(reason(libc::EAGAIN), None);
        assert_eq!(reason(libc::ENODEV), None);
        assert_eq!(Unreachable::read(&io::Error::other("no number")), None);
    }
}
