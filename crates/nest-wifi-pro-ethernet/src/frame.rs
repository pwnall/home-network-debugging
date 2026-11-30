//! Ethernet frames, and which of the interesting messages they have.

use std::borrow::Cow;
use std::net::IpAddr;
use std::time::SystemTime;

use etherparse::{IpNumber, LaxIpSlice};

use crate::arp::Arp;
use crate::bpdu::Bpdu;
use crate::bytes::Reader;
use crate::dhcp::Dhcp;
use crate::dns::DnsMessage;
use crate::mac::Mac;
use crate::router_ad::{self, RouterAd};
use crate::ssdp::Ssdp;

/// The numbers up to this one after the addresses are lengths, and not ether types.
const LONGEST_802_3: u16 = 1500;

const ETHER_TYPE_IPV4: u16 = 0x0800;
const ETHER_TYPE_ARP: u16 = 0x0806;
const ETHER_TYPE_IPV6: u16 = 0x86dd;

/// The ether types of VLAN tags.
const VLAN_TAGS: [u16; 3] = [0x8100, 0x88a8, 0x9100];

/// More tags than this are not sent by anybody.
const MOST_TAGS: usize = 4;

/// The LLC header of BPDUs.
const LLC_STP: [u8; 3] = [0x42, 0x42, 0x03];

/// The hop limit of neighbor discovery. Routers would have decreased it.
const OWN_LINK_HOP_LIMIT: u8 = 255;

/// Protocols that are only counted, by their ether type.
const ETHER_TYPES: [(u16, &str); 2] = [(0x88cc, "LLDP"), (0x893a, "IEEE 1905.1")];

/// Broadcasts of applications that are only counted, by their UDP port.
const BROADCAST_PORTS: [(u16, &str); 3] = [
    (9999, "smart plug discovery"),
    (9478, "Cast audio sync"),
    (9487, "Cast audio sync"),
];

/// Messages of ICMPv6 that are only counted, by their type.
const ICMPV6_TYPES: [(u8, &str); 8] = [
    (130, "MLD"),
    (131, "MLD"),
    (132, "MLD"),
    (143, "MLD"),
    (133, "IPv6 router solicitation"),
    (135, "IPv6 neighbor discovery"),
    (136, "IPv6 neighbor discovery"),
    (137, "IPv6 redirect"),
];

/// A frame as it was on the wire, without the checksum at its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    /// When the frame was seen.
    pub time: SystemTime,
    /// The frame. VLAN tags are included.
    pub data: &'a [u8],
    /// The length of the frame on the wire. More than `data` has if the capture cut the frame short.
    pub original_len: usize,
}

/// Something that does not look the way its protocol says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("wrong {protocol}: {why}")]
pub struct Malformed {
    /// The protocol.
    pub protocol: &'static str,
    /// What is wrong.
    pub why: &'static str,
}

impl Malformed {
    pub(crate) const fn new(protocol: &'static str, why: &'static str) -> Self {
        Self { protocol, why }
    }
}

/// What is in a frame.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Decoded {
    /// The sender.
    pub source: Mac,
    /// The receiver.
    pub destination: Mac,
    /// The VLAN of the outermost tag.
    pub vlan: Option<u16>,
    /// The sender's IP address, if the frame has an IP packet.
    pub source_ip: Option<IpAddr>,
    /// The content.
    pub message: Message,
}

/// The content of a frame.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Message {
    /// A message between bridges.
    Bpdu(Bpdu),
    /// A question or an answer about who has an IPv4 address.
    Arp(Arp),
    /// DHCP for IPv4.
    Dhcp(Dhcp),
    /// Multicast DNS.
    Mdns(DnsMessage),
    /// The discovery of UPnP.
    Ssdp(Ssdp),
    /// An IPv6 router advertisement.
    RouterAd(RouterAd),
    /// Something that is only counted, by its name.
    Named(&'static str),
    /// Something else, by its ether type.
    Other(u16),
    /// Something that does not look the way its protocol says.
    Malformed(Malformed),
}

impl Message {
    /// The name of the protocol.
    #[must_use]
    pub fn protocol(&self) -> Cow<'static, str> {
        Cow::Borrowed(match self {
            Self::Bpdu(_) => "STP",
            Self::Arp(_) => "ARP",
            Self::Dhcp(_) => "DHCP",
            Self::Mdns(_) => "mDNS",
            Self::Ssdp(_) => "SSDP",
            Self::RouterAd(_) => "IPv6 router advertisement",
            Self::Named(name) => name,
            Self::Other(ether_type) => return format!("ether type {ether_type:#06x}").into(),
            Self::Malformed(malformed) => return format!("wrong {}", malformed.protocol).into(),
        })
    }
}

impl From<Result<Self, Malformed>> for Message {
    fn from(result: Result<Self, Malformed>) -> Self {
        result.unwrap_or_else(Self::Malformed)
    }
}

impl Frame<'_> {
    /// Whether the capture left out the end of the frame.
    #[must_use]
    pub const fn is_cut_short(&self) -> bool {
        self.original_len > self.data.len()
    }

    /// Finds out what is in the frame. Checksums are not checked.
    ///
    /// # Errors
    ///
    /// When the frame is too short to have a sender. Other mistakes are a [`Message::Malformed`].
    pub fn decode(&self) -> Result<Decoded, Malformed> {
        let mut reader = Reader::new(self.data);
        let mut addresses = || Some((Mac(reader.array()?), Mac(reader.array()?)));
        let (destination, source) = addresses().ok_or(Malformed::new(
            "Ethernet",
            "it is shorter than its addresses",
        ))?;
        let mut decoded = Decoded {
            source,
            destination,
            vlan: None,
            source_ip: None,
            message: Message::Malformed(Malformed::new("Ethernet", "it has no ether type")),
        };
        let Some(mut kind) = reader.u16() else {
            return Ok(decoded);
        };
        for _ in 0..MOST_TAGS {
            if !VLAN_TAGS.contains(&kind) {
                break;
            }
            let (Some(tag), Some(next)) = (reader.u16(), reader.u16()) else {
                decoded.message = Message::Malformed(Malformed::new("VLAN", "a tag is cut off"));
                return Ok(decoded);
            };
            decoded.vlan.get_or_insert(tag & 0x0fff);
            kind = next;
        }
        let payload = reader.rest();
        decoded.message = match kind {
            ..=LONGEST_802_3 => {
                // What comes after the length is padding.
                let length = usize::from(kind).min(payload.len());
                link_control(destination, payload.get(..length).unwrap_or_default())
            }
            ETHER_TYPE_ARP => Arp::parse(payload).map(Message::Arp).into(),
            ETHER_TYPE_IPV4 | ETHER_TYPE_IPV6 => {
                let (source_ip, message) = internet(destination, payload);
                decoded.source_ip = source_ip;
                message
            }
            _ => ETHER_TYPES
                .iter()
                .find(|(ether_type, _)| *ether_type == kind)
                .map_or(Message::Other(kind), |(_, name)| Message::Named(name)),
        };
        Ok(decoded)
    }
}

/// A frame with a length in place of an ether type.
fn link_control(destination: Mac, payload: &[u8]) -> Message {
    match payload.strip_prefix(&LLC_STP) {
        Some(bpdu) if destination == Mac::BRIDGE_GROUP => {
            Bpdu::parse(bpdu).map(Message::Bpdu).into()
        }
        Some(_) => Message::Named("STP to an unusual address"),
        None => Message::Named("other LLC"),
    }
}

/// An IP packet. Returns its sender, too.
fn internet(destination: Mac, packet: &[u8]) -> (Option<IpAddr>, Message) {
    let Ok((ip, _)) = LaxIpSlice::from_slice(packet) else {
        let malformed = Malformed::new("IP", "the header is wrong or cut off");
        return (None, Message::Malformed(malformed));
    };
    let hop_limit = match &ip {
        LaxIpSlice::Ipv4(ip) => ip.header().ttl(),
        LaxIpSlice::Ipv6(ip) => ip.header().hop_limit(),
    };
    let is_ipv4 = matches!(ip, LaxIpSlice::Ipv4(_));
    let payload = ip.payload();
    let message = match payload.ip_number {
        _ if payload.fragmented => Message::Named("IP fragment"),
        IpNumber::UDP => udp(destination, is_ipv4, payload.payload),
        IpNumber::IPV6_ICMP if !is_ipv4 => icmpv6(hop_limit, payload.payload),
        IpNumber::IGMP if is_ipv4 => Message::Named("IGMP"),
        _ => Message::Named(if is_ipv4 { "other IPv4" } else { "other IPv6" }),
    };
    (Some(ip.source_addr()), message)
}

fn udp(destination: Mac, is_ipv4: bool, packet: &[u8]) -> Message {
    let mut reader = Reader::new(packet);
    let mut header = || Some((reader.u16()?, reader.u16()?, reader.u16()?, reader.u16()?));
    let Some((from, to, length, _checksum)) = header() else {
        return Message::Malformed(Malformed::new("UDP", "the header is cut off"));
    };
    let Some(length) = usize::from(length).checked_sub(8) else {
        return Message::Malformed(Malformed::new("UDP", "the length is wrong"));
    };
    let payload = reader.rest();
    let payload = payload.get(..length).unwrap_or(payload);
    match (from, to) {
        (67 | 68, 67 | 68) if is_ipv4 => Dhcp::parse(payload).map(Message::Dhcp).into(),
        (_, 5353) => DnsMessage::parse(payload).map(Message::Mdns).into(),
        (1900, _) | (_, 1900) => Ssdp::parse(payload).map(Message::Ssdp).into(),
        _ => {
            let name = BROADCAST_PORTS
                .iter()
                .find(|(port, _)| *port == to && destination.is_group())
                .map(|(_, name)| *name);
            Message::Named(name.unwrap_or(if is_ipv4 { "other IPv4" } else { "other IPv6" }))
        }
    }
}

fn icmpv6(hop_limit: u8, message: &[u8]) -> Message {
    match message.first() {
        None => Message::Malformed(Malformed::new("ICMPv6", "it is empty")),
        Some(&router_ad::ICMP_TYPE) => {
            if hop_limit != OWN_LINK_HOP_LIMIT {
                return Message::Malformed(Malformed::new(
                    "router advertisement",
                    "it was sent from elsewhere",
                ));
            }
            RouterAd::parse(message).map(Message::RouterAd).into()
        }
        Some(kind) => ICMPV6_TYPES
            .iter()
            .find(|(other, _)| other == kind)
            .map_or(Message::Named("other IPv6"), |(_, name)| {
                Message::Named(name)
            }),
    }
}
