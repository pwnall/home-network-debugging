//! A made-up network, as frames on a wire.
//!
//! All addresses are made up. Vendors only show where they matter. What the devices do follows what was
//! captured from real ones, see `docs/nest-wifi-analysis.md`.

// Each test only uses a part.
#![allow(dead_code)]

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use etherparse::{IpNumber, PacketBuilder, VlanId};
use nest_wifi_pro_ethernet::dhcp::PROBE_NAME;
use nest_wifi_pro_ethernet::survey::{End, EndReason, Medium};
use nest_wifi_pro_ethernet::{Frame, Mac, Report, Survey};

/// The Nest router, which uses one address for everything.
pub const ROUTER: Mac = Mac([0xb8, 0x7b, 0xd4, 0, 0, 1]);
/// The address that a leaf sends BPDUs from.
pub const LEAF_PORT: Mac = Mac([0xb8, 0x7b, 0xd4, 0, 0, 2]);
/// The address of the leaf's bridge, which it sends everything else from.
pub const LEAF: Mac = Mac([0xb8, 0x7b, 0xd4, 0, 0, 3]);
/// Another leaf, or another router.
pub const OTHER_LEAF: Mac = Mac([0xb8, 0x7b, 0xd4, 0, 0, 5]);
/// The first switch.
pub const SWITCH: Mac = Mac([0x78, 0x2d, 0x7e, 0, 0, 1]);
/// The second switch.
pub const SWITCH2: Mac = Mac([0x78, 0x2d, 0x7e, 0, 0, 2]);
/// A phone or a speaker of Google's.
pub const PHONE: Mac = Mac([0xf0, 0xef, 0x86, 0, 0, 1]);
/// Something else.
pub const OTHER: Mac = Mac([0x02, 0, 0, 0, 0, 9]);

pub const ROUTER_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
pub const LEAF_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 47);
pub const OTHER_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 99);

/// The priorities that were seen: of the router, of a leaf, and of the router at another time.
pub const ROUTER_PRIORITY: u16 = 30976;
pub const LEAF_PRIORITY: u16 = 31232;
pub const OTHER_ROUTER_PRIORITY: u16 = 31488;

const BROADCAST: Mac = Mac([0xff; 6]);
const MDNS: Mac = Mac([0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb]);
const SSDP: Mac = Mac([0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa]);
const ALL_NODES: Mac = Mac([0x33, 0x33, 0, 0, 0, 1]);

/// When captures start, in seconds since 1970.
pub const START: u64 = 1_700_000_000;

pub fn time(seconds: f64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(START) + Duration::from_secs_f64(seconds)
}

pub fn frame(seconds: f64, data: &[u8]) -> Frame<'_> {
    Frame {
        time: time(seconds),
        data,
        original_len: data.len(),
    }
}

/// Frames with their times.
#[derive(Default)]
pub struct Wire {
    pub frames: Vec<(f64, Vec<u8>)>,
}

impl Wire {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn at(mut self, seconds: f64, data: Vec<u8>) -> Self {
        self.frames.push((seconds, data));
        self
    }

    /// A frame again and again, up to a time.
    pub fn every(mut self, interval: f64, until: f64, data: impl Fn(u32) -> Vec<u8>) -> Self {
        for number in 0.. {
            let seconds = interval * f64::from(number);
            if seconds > until {
                break;
            }
            self.frames.push((seconds, data(number)));
        }
        self
    }

    pub fn sorted(mut self) -> Self {
        self.frames.sort_by(|a, b| a.0.total_cmp(&b.0));
        self
    }

    /// What a capture of all frames says.
    pub fn report(self, medium: Medium) -> Report {
        let wire = self.sorted();
        let mut survey = Survey::new(medium);
        for (seconds, data) in &wire.frames {
            survey.add(&frame(*seconds, data));
        }
        survey.finish(End {
            reason: EndReason::Done,
            seconds: Some(65.0),
            dropped: Some(0),
            link_changes: Some(0),
        })
    }

    pub fn wired(self) -> Report {
        self.report(Medium::Wired)
    }
}

/// What a bridge says.
#[derive(Clone, Copy)]
pub struct Bpdu {
    pub source: Mac,
    pub version: u8,
    pub flags: u8,
    pub root: (u16, Mac),
    pub cost: u32,
    pub bridge: (u16, Mac),
}

impl Bpdu {
    /// The first switch, which is the root. This is how it should be.
    pub const GOOD: Self = Self {
        source: SWITCH,
        version: 2,
        flags: 0x3c,
        root: (4096, SWITCH),
        cost: 0,
        bridge: (4096, SWITCH),
    };

    /// The switch, after it lost the election against the router.
    pub const LOST: Self = Self {
        root: (ROUTER_PRIORITY, ROUTER),
        cost: 20000,
        bridge: (61440, SWITCH),
        ..Self::GOOD
    };

    /// The second switch.
    pub const SECOND: Self = Self {
        source: SWITCH2,
        cost: 2000,
        bridge: (32768, SWITCH2),
        ..Self::GOOD
    };

    /// A leaf on a direct cable.
    pub const LEAF: Self = Self {
        source: LEAF_PORT,
        version: 0,
        flags: 0,
        root: (ROUTER_PRIORITY, ROUTER),
        cost: 100,
        bridge: (LEAF_PRIORITY, LEAF),
    };

    /// The router on a direct cable.
    pub const ROUTER: Self = Self {
        source: ROUTER,
        version: 0,
        flags: 0,
        root: (ROUTER_PRIORITY, ROUTER),
        cost: 0,
        bridge: (ROUTER_PRIORITY, ROUTER),
    };

    pub fn frame(&self) -> Vec<u8> {
        let mut bpdu = vec![0, 0, self.version];
        bpdu.push(if self.version >= 2 { 2 } else { 0 });
        bpdu.push(self.flags);
        bpdu.extend(self.root.0.to_be_bytes());
        bpdu.extend(self.root.1.0);
        bpdu.extend(self.cost.to_be_bytes());
        bpdu.extend(self.bridge.0.to_be_bytes());
        bpdu.extend(self.bridge.1.0);
        bpdu.extend([0x80, 0x03]);
        bpdu.extend(if self.version >= 2 {
            [0, 0, 20, 0, 2, 0, 15, 0]
        } else {
            [0, 2, 6, 0, 2, 0, 3, 0]
        });
        if self.version >= 2 {
            bpdu.push(0);
        }
        llc(self.source, &bpdu)
    }

    /// The same bridge with MSTP, in a region with another root.
    pub fn mst_frame(&self) -> Vec<u8> {
        let mut bpdu = vec![0, 0, 3, 2, self.flags];
        bpdu.extend(self.root.0.to_be_bytes());
        bpdu.extend(self.root.1.0);
        bpdu.extend(self.cost.to_be_bytes());
        bpdu.extend(0x8000_u16.to_be_bytes());
        bpdu.extend(OTHER.0);
        bpdu.extend([0x80, 0x03, 0, 0, 20, 0, 2, 0, 15, 0, 0]);
        bpdu.resize(93, 0);
        bpdu.extend(self.bridge.0.to_be_bytes());
        bpdu.extend(self.bridge.1.0);
        bpdu.push(20);
        llc(self.source, &bpdu)
    }
}

/// A notice that the topology changed. The padding is not empty, as on some devices.
pub fn topology_change_notice(source: Mac) -> Vec<u8> {
    let mut frame = llc(source, &[0, 0, 0, 0x80]);
    for byte in frame.iter_mut().skip(21) {
        *byte = 0xa5;
    }
    frame
}

/// An STP frame, with its length and padding.
fn llc(source: Mac, bpdu: &[u8]) -> Vec<u8> {
    let mut frame = Mac::BRIDGE_GROUP.0.to_vec();
    frame.extend(source.0);
    frame.extend(u16::try_from(bpdu.len() + 3).unwrap().to_be_bytes());
    frame.extend([0x42, 0x42, 0x03]);
    frame.extend(bpdu);
    padded(frame)
}

fn padded(mut frame: Vec<u8>) -> Vec<u8> {
    if frame.len() < 60 {
        frame.resize(60, 0);
    }
    frame
}

fn ethernet(source: Mac, destination: Mac, ether_type: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = destination.0.to_vec();
    frame.extend(source.0);
    frame.extend(ether_type.to_be_bytes());
    frame.extend(payload);
    padded(frame)
}

/// The frame with a VLAN tag.
pub fn tagged(frame: &[u8], vlan: u16) -> Vec<u8> {
    let mut tagged = frame[..12].to_vec();
    tagged.extend([0x81, 0x00]);
    tagged.extend((0x2000 | vlan).to_be_bytes());
    tagged.extend(&frame[12..]);
    tagged
}

pub fn arp(source: Mac, operation: u16, sender: Ipv4Addr, target: Ipv4Addr) -> Vec<u8> {
    let mut arp = vec![0, 1, 8, 0, 6, 4];
    arp.extend(operation.to_be_bytes());
    arp.extend(source.0);
    arp.extend(sender.octets());
    arp.extend([0; 6]);
    arp.extend(target.octets());
    ethernet(source, BROADCAST, 0x0806, &arp)
}

pub fn udp4(
    source: (Mac, Ipv4Addr, u16),
    destination: (Mac, Ipv4Addr, u16),
    ttl: u8,
    payload: &[u8],
) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(source.0.0, destination.0.0)
        .ipv4(source.1.octets(), destination.1.octets(), ttl)
        .udp(source.2, destination.2);
    let mut frame = Vec::new();
    builder.write(&mut frame, payload).unwrap();
    padded(frame)
}

fn dhcp(
    operation: u8,
    transaction: u32,
    client: Mac,
    server_name: &[u8],
    options: &[u8],
) -> Vec<u8> {
    let mut dhcp = vec![operation, 1, 6, 0];
    dhcp.extend(transaction.to_be_bytes());
    dhcp.extend([0, 1, 0x80, 0]);
    dhcp.extend([0; 16]);
    dhcp.extend(client.0);
    dhcp.extend([0; 10]);
    dhcp.extend(server_name);
    dhcp.resize(236, 0);
    dhcp.extend([0x63, 0x82, 0x53, 0x63]);
    dhcp.extend(options);
    dhcp
}

/// The probe for other DHCP servers. `clock` is the unit's clock, in seconds since 1970.
pub fn dhcp_probe(source: Mac, clock: u64) -> Vec<u8> {
    let transaction = u32::try_from(clock).unwrap();
    let payload = dhcp(1, transaction, source, PROBE_NAME, &[53, 1, 1, 255]);
    assert_eq!(payload.len(), 244);
    udp4(
        (source, Ipv4Addr::UNSPECIFIED, 68),
        (BROADCAST, Ipv4Addr::BROADCAST, 67),
        2,
        &payload,
    )
}

/// The answer of a DHCP server.
pub fn dhcp_offer(source: Mac, server: Ipv4Addr) -> Vec<u8> {
    let mut options = vec![53, 1, 2, 54, 4];
    options.extend(server.octets());
    options.push(255);
    let payload = dhcp(2, 7, PHONE, b"", &options);
    udp4(
        (source, server, 67),
        (BROADCAST, Ipv4Addr::BROADCAST, 68),
        64,
        &payload,
    )
}

fn mdns(source: Mac, address: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let group = (MDNS, Ipv4Addr::new(224, 0, 0, 251), 5353);
    udp4((source, address, 5353), group, 255, payload)
}

/// The name of a service, in a message.
fn service(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in [name, "_tcp", "local"] {
        out.push(u8::try_from(label.len()).unwrap());
        out.extend(label.as_bytes());
    }
    out.push(0);
    out
}

/// An answer that offers a service on a port.
pub fn mdns_answer(source: Mac, address: Ipv4Addr, name: &str, port: u16, ttl: u32) -> Vec<u8> {
    let mut payload = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    payload.extend(b"\x08instance");
    payload.extend(service(name));
    payload.extend([0, 33, 0x80, 1]);
    payload.extend(ttl.to_be_bytes());
    payload.extend([0, 12, 0, 0, 0, 0]);
    payload.extend(port.to_be_bytes());
    payload.extend(b"\x04host\x00");
    mdns(source, address, &payload)
}

/// A question for a service.
pub fn mdns_question(source: Mac, address: Ipv4Addr, name: &str) -> Vec<u8> {
    let mut payload = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    payload.extend(service(name));
    payload.extend([0, 12, 0, 1]);
    mdns(source, address, &payload)
}

/// The router's announcement that it forwards ports.
pub fn ssdp_notify(source: Mac, address: Ipv4Addr, target: &str) -> Vec<u8> {
    let payload = format!(
        "NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nCACHE-CONTROL: max-age=120\r\n\
         LOCATION: http://{address}:5000/rootDesc.xml\r\n\
         SERVER: Debian/rodete UPnP/1.1 MiniUPnPd/1.9\r\nNT: {target}\r\n\
         USN: uuid:00000000-0000-4000-8000-000000000001::{target}\r\nNTS: ssdp:alive\r\n\r\n"
    );
    ssdp(source, address, &payload)
}

pub fn ssdp_search(source: Mac, address: Ipv4Addr) -> Vec<u8> {
    let payload = "M-SEARCH * HTTP/1.1\r\nMAN: \"ssdp:discover\"\r\nMX: 3\r\nST: ssdp:all\r\n\r\n";
    ssdp(source, address, payload)
}

pub fn ssdp(source: Mac, address: Ipv4Addr, payload: &str) -> Vec<u8> {
    let group = (SSDP, Ipv4Addr::new(239, 255, 255, 250), 1900);
    udp4((source, address, 46_000), group, 2, payload.as_bytes())
}

/// A router advertisement like the one of the Nest router.
pub fn router_ad(source: Mac, lifetime: u16) -> Vec<u8> {
    router_ad_from(source, lifetime, 255)
}

pub fn router_ad_from(source: Mac, lifetime: u16, hop_limit: u8) -> Vec<u8> {
    let mut rest = vec![64, 0x42];
    rest.extend(lifetime.to_be_bytes());
    // A route to a network of its own.
    let payload = [
        0, 0, 0, 0, 0, 0, 0, 1, 24, 2, 64, 0x18, 0, 0, 0x07, 0x08, 0xfd, 0, 0, 0, 0, 1, 0, 1,
    ];
    icmpv6(source, hop_limit, 134, rest.try_into().unwrap(), &payload)
}

pub fn icmpv6(source: Mac, hop_limit: u8, kind: u8, rest: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let [.., last] = source.0;
    let from = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, u16::from(last));
    let all = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
    let builder = PacketBuilder::ethernet2(source.0, ALL_NODES.0)
        .ipv6(from.octets(), all.octets(), hop_limit)
        .icmpv6_raw(kind, 0, rest);
    let mut frame = Vec::new();
    builder.write(&mut frame, payload).unwrap();
    frame
}

/// An MLD report, which has an extension header.
pub fn mld(source: Mac) -> Vec<u8> {
    let from = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let all = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x16);
    let mut payload = vec![58, 0, 5, 2, 0, 0, 1, 0];
    payload.extend([143, 0, 0, 0, 0, 0, 0, 0]);
    let mut frame = Vec::new();
    PacketBuilder::ethernet2(source.0, ALL_NODES.0)
        .ipv6(from.octets(), all.octets(), 1)
        .write(&mut frame, IpNumber::IPV6_NO_NEXT_HEADER, &payload)
        .unwrap();
    // The builder does not write extension headers that it does not know the content of.
    frame[20] = IpNumber::IPV6_HEADER_HOP_BY_HOP.0;
    frame
}

pub fn igmp(source: Mac) -> Vec<u8> {
    let mut frame = Vec::new();
    PacketBuilder::ethernet2(source.0, MDNS.0)
        .ipv4(ROUTER_IP.octets(), [224, 0, 0, 251], 1)
        .write(&mut frame, IpNumber::IGMP, &[0x16, 0, 0, 0, 224, 0, 0, 251])
        .unwrap();
    padded(frame)
}

pub fn lldp(source: Mac) -> Vec<u8> {
    let nearest = Mac([0x01, 0x80, 0xc2, 0, 0, 0x0e]);
    ethernet(source, nearest, 0x88cc, &[2, 7, 4])
}

pub fn ieee_1905(source: Mac) -> Vec<u8> {
    let group = Mac([0x01, 0x80, 0xc2, 0, 0, 0x13]);
    ethernet(source, group, 0x893a, &[0, 0, 0, 0])
}

/// Audio of a video call, which says nothing about its sender.
pub fn call(source: Mac) -> Vec<u8> {
    let far = Ipv4Addr::new(198, 51, 100, 7);
    udp4((source, OTHER_IP, 40_000), (OTHER, far, 443), 64, &[7; 100])
}

pub fn cast_audio_sync(source: Mac) -> Vec<u8> {
    let all = (BROADCAST, Ipv4Addr::BROADCAST, 9478);
    udp4((source, OTHER_IP, 40_000), all, 64, b"GoogleNPE_00")
}

/// A double-tagged frame.
pub fn double_tagged(source: Mac) -> Vec<u8> {
    let tag = |id| VlanId::try_new(id).unwrap();
    let mut frame = Vec::new();
    PacketBuilder::ethernet2(source.0, BROADCAST.0)
        .double_vlan(tag(5), tag(6))
        .ipv4(OTHER_IP.octets(), [255; 4], 64)
        .udp(9999, 9999)
        .write(&mut frame, b"{}")
        .unwrap();
    frame
}

/// One frame of each kind.
pub fn one_of_each() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("RSTP", Bpdu::GOOD.frame()),
        ("STP", Bpdu::LEAF.frame()),
        ("MSTP", Bpdu::GOOD.mst_frame()),
        ("STP notice", topology_change_notice(SWITCH)),
        ("tagged STP", tagged(&Bpdu::GOOD.frame(), 7)),
        ("ARP", arp(ROUTER, 1, ROUTER_IP, LEAF_IP)),
        ("tagged ARP", tagged(&arp(LEAF, 2, LEAF_IP, ROUTER_IP), 7)),
        ("DHCP probe", dhcp_probe(ROUTER, START)),
        ("DHCP offer", dhcp_offer(ROUTER, ROUTER_IP)),
        (
            "mDNS answer",
            mdns_answer(ROUTER, ROUTER_IP, "_matter", 5540, 120),
        ),
        ("mDNS question", mdns_question(PHONE, OTHER_IP, "_ipps")),
        (
            "SSDP announcement",
            ssdp_notify(ROUTER, ROUTER_IP, "upnp:rootdevice"),
        ),
        ("SSDP search", ssdp_search(PHONE, OTHER_IP)),
        ("router advertisement", router_ad(ROUTER, 3600)),
        ("MLD", mld(ROUTER)),
        ("IGMP", igmp(ROUTER)),
        ("LLDP", lldp(SWITCH)),
        ("IEEE 1905.1", ieee_1905(OTHER)),
        ("call", call(PHONE)),
        ("Cast audio sync", cast_audio_sync(PHONE)),
        ("double tagged", double_tagged(OTHER)),
        ("other", ethernet(OTHER, BROADCAST, 0x88b5, &[1, 2, 3])),
    ]
}
