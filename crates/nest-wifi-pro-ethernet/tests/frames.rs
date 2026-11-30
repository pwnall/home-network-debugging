//! Decoding frames, whole and broken ones.

mod support;

use std::net::IpAddr;

use nest_wifi_pro_ethernet::bpdu::{Bpdu as ParsedBpdu, BridgeId, StpVersion};
use nest_wifi_pro_ethernet::frame::{Decoded, Malformed};
use nest_wifi_pro_ethernet::survey::{End, EndReason, Medium};
use nest_wifi_pro_ethernet::{Frame, Mac, Message, Survey};
use support::{
    Bpdu, LEAF, LEAF_IP, OTHER, PHONE, ROUTER, ROUTER_IP, START, SWITCH, arp, dhcp_probe,
    double_tagged, frame, mdns_answer, one_of_each, router_ad, router_ad_from, tagged, time,
    topology_change_notice, udp4,
};

fn decode(data: &[u8]) -> Decoded {
    frame(0.0, data).decode().unwrap()
}

fn protocol(data: &[u8]) -> String {
    decode(data).message.protocol().into_owned()
}

#[test]
fn each_kind_of_frame_is_recognized() {
    let found: Vec<_> = one_of_each()
        .iter()
        .map(|(name, data)| (*name, protocol(data)))
        .collect();
    let expected = [
        ("RSTP", "STP"),
        ("STP", "STP"),
        ("MSTP", "STP"),
        ("STP notice", "STP"),
        ("tagged STP", "STP"),
        ("ARP", "ARP"),
        ("tagged ARP", "ARP"),
        ("DHCP probe", "DHCP"),
        ("DHCP offer", "DHCP"),
        ("mDNS answer", "mDNS"),
        ("mDNS question", "mDNS"),
        ("SSDP announcement", "SSDP"),
        ("SSDP search", "SSDP"),
        ("router advertisement", "IPv6 router advertisement"),
        ("MLD", "MLD"),
        ("IGMP", "IGMP"),
        ("LLDP", "LLDP"),
        ("IEEE 1905.1", "IEEE 1905.1"),
        ("call", "other IPv4"),
        ("Cast audio sync", "Cast audio sync"),
        ("double tagged", "smart plug discovery"),
        ("other", "ether type 0x88b5"),
    ];
    let expected: Vec<_> = expected
        .iter()
        .map(|(name, protocol)| (*name, (*protocol).to_owned()))
        .collect();
    assert_eq!(found, expected);
}

#[test]
fn broken_frames_do_no_harm() {
    let mut survey = Survey::new(Medium::Wired);
    for (name, data) in one_of_each() {
        for length in 0..data.len() {
            let cut = &data[..length];
            // Short on the wire, and cut short by the capture.
            for original_len in [length, data.len()] {
                let frame = Frame {
                    time: time(0.0),
                    data: cut,
                    original_len,
                };
                assert_eq!(frame.decode().is_ok(), length >= 12, "{name} {length}");
                survey.add(&frame);
            }
        }
        for offset in 0..data.len().min(160) {
            let mut changed = data.clone();
            let old = changed[offset];
            for new in [
                0,
                1,
                0x3f,
                0x7f,
                0x80,
                0xc0,
                0xff,
                old ^ 1,
                old ^ 0x80,
                old.wrapping_add(1),
            ] {
                changed[offset] = new;
                survey.add(&frame(1.0, &changed));
            }
        }
    }
    let report = survey.finish(End::of_file(EndReason::Done, None));
    assert!(report.frames > 20_000);
    assert!(serde_json::to_string(&report).is_ok());
}

#[test]
fn random_frames_do_no_harm() {
    // The same numbers each time.
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut random = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let kinds = one_of_each();
    let mut survey = Survey::new(Medium::Wired);
    for _ in 0..20_000 {
        // The start of a good frame, followed by anything.
        let (_, good) = &kinds[random() as usize % kinds.len()];
        let mut data = good[..random() as usize % good.len()].to_vec();
        for _ in 0..random() % 100 {
            data.push(random() as u8);
        }
        // And some changes.
        for _ in 0..random() % 4 {
            let offset = random() as usize % data.len().max(1);
            if let Some(byte) = data.get_mut(offset) {
                *byte = random() as u8;
            }
        }
        survey.add(&frame(0.0, &data));
    }
    let report = survey.finish(End::of_file(EndReason::Done, None));
    assert_eq!(report.frames, 20_000);
}

#[test]
fn a_frame_without_a_sender_is_not_decoded() {
    for length in 0..12 {
        let data = &Bpdu::GOOD.frame()[..length];
        let error = frame(0.0, data).decode().unwrap_err();
        assert_eq!(error.protocol, "Ethernet");
    }
    let only_addresses = decode(&Bpdu::GOOD.frame()[..12]);
    assert_eq!(only_addresses.source, SWITCH);
    assert!(matches!(only_addresses.message, Message::Malformed(_)));
}

#[test]
fn mistakes_are_errors_like_others() {
    let decode =
        || -> Result<Decoded, Box<dyn std::error::Error>> { Ok(frame(0.0, &[0; 11]).decode()?) };
    assert_eq!(
        decode().unwrap_err().to_string(),
        "wrong Ethernet: it is shorter than its addresses"
    );
}

#[test]
fn the_padding_of_a_notice_is_not_read() {
    let decoded = decode(&topology_change_notice(SWITCH));
    assert_eq!(decoded.message, Message::Bpdu(ParsedBpdu::TopologyChange));
    // The length says how much of a frame is a BPDU, even if there is more.
    let mut short = Bpdu::GOOD.frame();
    short[13] = 20;
    assert!(matches!(
        decode(&short).message,
        Message::Malformed(Malformed {
            protocol: "STP",
            ..
        })
    ));
    let mut long = Bpdu::GOOD.frame();
    long[13] = 200;
    assert!(matches!(decode(&long).message, Message::Bpdu(_)));
}

#[test]
fn only_stp_to_bridges_is_stp() {
    let with = |offset: usize, value| {
        let mut changed = Bpdu::GOOD.frame();
        changed[offset] = value;
        protocol(&changed)
    };
    assert_eq!(with(5, 8), "STP to an unusual address");
    // The service access points and the control field.
    for offset in 14..17 {
        assert_eq!(with(offset, 0xaa), "other LLC");
    }
}

#[test]
fn versions_and_bridges_are_kept_apart() {
    let config = |data: &[u8]| match decode(data).message {
        Message::Bpdu(ParsedBpdu::Config(config)) => config,
        other => panic!("{other:?}"),
    };
    let switch = BridgeId {
        priority: 4096,
        mac: SWITCH,
    };
    let rstp = config(&Bpdu::GOOD.frame());
    assert_eq!(
        (rstp.version, rstp.bridge),
        (StpVersion::Rstp, Some(switch))
    );
    let mstp = config(&Bpdu::GOOD.mst_frame());
    assert_eq!(
        (mstp.version, mstp.bridge),
        (StpVersion::Mstp, Some(switch))
    );
    let stp = config(&Bpdu::LEAF.frame());
    assert_eq!(stp.version, StpVersion::Stp);
    assert_eq!(stp.root.mac, ROUTER);
    assert_eq!(stp.bridge.unwrap().mac, LEAF);
}

#[test]
fn vlan_tags_are_followed() {
    let plain = arp(LEAF, 1, LEAF_IP, ROUTER_IP);
    assert_eq!(decode(&plain).vlan, None);
    let tag = decode(&tagged(&plain, 7));
    assert_eq!(tag.vlan, Some(7));
    assert!(matches!(tag.message, Message::Arp(_)));
    assert_eq!(decode(&double_tagged(OTHER)).vlan, Some(5));
    // Cut off within a tag.
    for length in 14..18 {
        let cut = decode(&tagged(&plain, 7)[..length]);
        assert!(matches!(cut.message, Message::Malformed(_)), "{length}");
        assert_eq!(cut.source, LEAF);
    }
    // More tags than anybody sends.
    let mut many = plain;
    for _ in 0..10 {
        many = tagged(&many, 7);
    }
    assert!(matches!(decode(&many).message, Message::Other(0x8100)));
}

#[test]
fn senders_of_packets_are_known_even_if_the_rest_is_cut_off() {
    let answer = mdns_answer(ROUTER, ROUTER_IP, "_matter", 5540, 120);
    let decoded = decode(&answer);
    assert_eq!(decoded.source_ip, Some(IpAddr::V4(ROUTER_IP)));
    // Within the UDP header.
    let cut = decode(&answer[..40]);
    assert_eq!(cut.source, ROUTER);
    assert_eq!(cut.source_ip, Some(IpAddr::V4(ROUTER_IP)));
    assert!(matches!(
        cut.message,
        Message::Malformed(Malformed {
            protocol: "UDP",
            ..
        })
    ));
    // Within the IP header.
    let cut = decode(&answer[..30]);
    assert_eq!((cut.source, cut.source_ip), (ROUTER, None));
}

#[test]
fn router_advertisements_come_from_the_same_link() {
    assert!(matches!(
        decode(&router_ad(ROUTER, 3600)).message,
        Message::RouterAd(_)
    ));
    let far = decode(&router_ad_from(ROUTER, 3600, 254));
    assert!(matches!(far.message, Message::Malformed(_)));
}

#[test]
fn ports_decide_what_udp_is() {
    let to = |destination: Mac, port: u16, payload: &[u8]| {
        let far = (destination, ROUTER_IP, port);
        protocol(&udp4((PHONE, LEAF_IP, 40_000), far, 64, payload))
    };
    assert_eq!(to(ROUTER, 9999, b"{}"), "other IPv4");
    assert_eq!(to(Mac([0xff; 6]), 9999, b"{}"), "smart plug discovery");
    assert_eq!(to(ROUTER, 67, b"x"), "other IPv4");
    assert_eq!(to(ROUTER, 1900, b"x"), "wrong SSDP");
    assert_eq!(to(ROUTER, 5353, b"x"), "wrong mDNS");
    let mut probe = dhcp_probe(ROUTER, START);
    // Not a server's port any more.
    probe[37] = 69;
    assert_eq!(protocol(&probe), "other IPv4");
}

#[test]
fn fragments_are_not_taken_for_messages() {
    let mut fragment = mdns_answer(ROUTER, ROUTER_IP, "_matter", 5540, 120);
    // The flag that there is more.
    fragment[20] |= 0x20;
    assert_eq!(protocol(&fragment), "IP fragment");
}
