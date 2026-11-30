//! Other devices on the networks that this computer is connected to.

use std::net::IpAddr;

use rtnetlink::packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourFlags, NeighbourMessage,
};
use serde::Serialize;

use super::names::named_numbers;
use crate::address::MacAddress;

named_numbers! {
    /// Whether the kernel knows how to reach a neighbor.
    pub enum NeighborState: u16 {
        /// Not looked up yet.
        None = 0, "none";
        /// Its hardware address is being looked up.
        Incomplete = 0x01, "incomplete";
        /// It answered a short time ago.
        Reachable = 0x02, "reachable";
        /// It answered, but some time ago. The usual state of neighbors that nothing is sent to.
        Stale = 0x04, "stale";
        /// Something was sent to it, and the kernel waits for a sign of life.
        Delay = 0x08, "delay";
        /// The kernel checks whether it still answers.
        Probe = 0x10, "probe";
        /// It does not answer.
        Failed = 0x20, "failed";
        /// It needs no lookup, for example as it is a group of devices.
        NoArp = 0x40, "noarp";
        /// It was configured.
        Permanent = 0x80, "permanent";
    }
}

/// Another device on a network that this computer is connected to.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Neighbor {
    /// Its address.
    pub address: IpAddr,
    /// Its hardware address, if it is known.
    pub mac: Option<MacAddress>,
    /// The adapter that it was seen on.
    pub interface: String,
    /// Whether it can be reached.
    pub state: NeighborState,
    /// Whether it says that it is a router. Only IPv6 devices do.
    pub router: bool,
}

impl Neighbor {
    /// Reads a neighbor. `None` if it is something else: a group of devices, an address that this computer
    /// answers for, or a device that a bridge knows.
    pub(super) fn read(message: &NeighbourMessage, name: impl Fn(u32) -> String) -> Option<Self> {
        let header = &message.header;
        let state = NeighborState::from(u16::from(header.state));
        if state == NeighborState::NoArp || header.flags.contains(NeighbourFlags::Proxy) {
            return None;
        }
        let mut mac = None;
        let mut address = None;
        for attribute in &message.attributes {
            match attribute {
                NeighbourAttribute::Destination(NeighbourAddress::Inet(found)) => {
                    address = Some(IpAddr::from(*found));
                }
                NeighbourAttribute::Destination(NeighbourAddress::Inet6(found)) => {
                    address = Some(IpAddr::from(*found));
                }
                NeighbourAttribute::LinkLayerAddress(bytes) => mac = MacAddress::from_bytes(bytes),
                _ => {}
            }
        }
        Some(Self {
            address: address?,
            mac,
            interface: name(header.ifindex),
            state,
            router: header.flags.contains(NeighbourFlags::Router),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::message::Body;
    use crate::kernel::message::tests::{attribute, read};
    use rtnetlink::packet_route::RouteNetlinkMessage;

    fn neighbor(family: i32, state: u16, flags: u8, attributes: &[Vec<u8>]) -> Option<Neighbor> {
        let mut fixed = vec![u8::try_from(family).unwrap(), 0, 0, 0];
        fixed.extend(3_u32.to_ne_bytes());
        fixed.extend(state.to_ne_bytes());
        fixed.extend([flags, 0]);
        let body = read(libc::RTM_NEWNEIGH, &[&fixed, &attributes.concat()]);
        let Body::Known(RouteNetlinkMessage::NewNeighbour(message)) = body else {
            panic!("{body:?}");
        };
        Neighbor::read(&message, |index| format!("lan{index}"))
    }

    #[test]
    fn neighbors_are_read() {
        let address = attribute(libc::NDA_DST, &[192, 0, 2, 1]);
        let mac = attribute(libc::NDA_LLADDR, &[2, 0, 0, 0, 0, 1]);
        let known = neighbor(libc::AF_INET, 2, 0, &[address.clone(), mac]).unwrap();
        assert_eq!(known.address, "192.0.2.1".parse::<IpAddr>().unwrap());
        assert_eq!(known.mac.unwrap().to_string(), "02:00:00:00:00:01");
        assert_eq!(known.interface, "lan3");
        assert_eq!(
            (known.state, known.router),
            (NeighborState::Reachable, false)
        );

        let router: std::net::Ipv6Addr = "fe80::1".parse().unwrap();
        let router = attribute(libc::NDA_DST, &router.octets());
        let router = neighbor(libc::AF_INET6, 0x20, 0x80, &[router]).unwrap();
        assert_eq!((router.state, router.mac), (NeighborState::Failed, None));
        assert!(router.router);

        let strange = neighbor(libc::AF_INET, 0x300, 0, &[address]).unwrap();
        assert_eq!(strange.state, NeighborState::Other(0x300));
        assert_eq!(strange.state.to_string(), "768");
    }

    #[test]
    fn other_entries_are_left_out() {
        let address = [attribute(libc::NDA_DST, &[224, 0, 0, 22])];
        assert_eq!(neighbor(libc::AF_INET, 0x40, 0, &address), None);
        assert_eq!(neighbor(libc::AF_INET, 0x80, 0x08, &address), None);
        assert_eq!(neighbor(libc::AF_BRIDGE, 0x80, 0, &address), None);
        assert_eq!(neighbor(libc::AF_INET, 2, 0, &[]), None);
    }
}
