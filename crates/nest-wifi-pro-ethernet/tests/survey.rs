//! What captures of a made-up network say, and how they are judged.

mod support;

use std::collections::BTreeSet;
use std::net::IpAddr;

use nest_wifi_pro_ethernet::findings::{Finding, Network, Severity, judge_report};
use nest_wifi_pro_ethernet::survey::{End, EndReason, EventKind, Medium};
use nest_wifi_pro_ethernet::{Frame, Mac, Report, Survey};
use support::{
    Bpdu, LEAF, LEAF_IP, LEAF_PORT, OTHER, OTHER_IP, OTHER_LEAF, OTHER_ROUTER_PRIORITY, PHONE,
    ROUTER, ROUTER_IP, START, SWITCH, SWITCH2, Wire, arp, call, dhcp_offer, dhcp_probe, frame,
    ieee_1905, lldp, mdns_answer, mdns_question, router_ad, ssdp, ssdp_notify, ssdp_search, tagged,
    time, topology_change_notice,
};

/// The home network, as far as it is known without its configuration.
const HOME: Network = Network::Home { router: None };

fn judge(report: &Report) -> Vec<Finding> {
    judge_report(report, HOME)
}

/// The findings that are not good.
fn complaints(report: &Report) -> Vec<String> {
    judge(report)
        .into_iter()
        .filter(|finding| finding.severity > Severity::Good)
        .map(|finding| finding.text)
        .collect()
}

#[track_caller]
fn assert_finding(report: &Report, severity: Severity, text: &str) {
    let findings = judge(report);
    assert!(
        findings
            .iter()
            .any(|finding| finding.severity == severity && finding.text.contains(text)),
        "{text:?} is not in {findings:#?}"
    );
}

fn close_to(value: Option<f64>, expected: f64) -> bool {
    value.is_some_and(|value| (value - expected).abs() < 1e-3)
}

/// The network as it should be: the switch is the root.
fn good() -> Wire {
    Wire::new().every(2.0, 64.0, |_| Bpdu::GOOD.frame())
}

#[test]
fn the_good_state_is_seen() {
    let report = good().wired();
    let [bridge] = &report.bridges[..] else {
        panic!("{:?}", report.bridges);
    };
    assert_eq!(bridge.bridge.unwrap().mac, SWITCH);
    assert_eq!(bridge.bpdus.count, 33);
    assert!(close_to(bridge.bpdus.typical_seconds, 2.0));
    assert!(close_to(bridge.bpdus.shortest_seconds, 2.0));
    assert!(close_to(bridge.bpdus.longest_seconds, 2.0));
    let [period] = &bridge.roots[..] else {
        panic!("{:?}", bridge.roots);
    };
    assert_eq!((period.root.mac, period.cost), (SWITCH, 0));
    assert_eq!(period.bpdus, 33);
    assert_finding(
        &report,
        Severity::Good,
        "It is at the other end of the cable",
    );
    assert_eq!(complaints(&report), [""; 0]);
    // The switch is not a WiFi unit.
    assert!(report.units.is_empty());
}

#[test]
fn a_nest_unit_as_the_root_is_a_problem() {
    let report = Wire::new().at(0.0, Bpdu::LOST.frame()).wired();
    assert_finding(&report, Severity::Problem, "a Nest unit is the root");
    assert_eq!(complaints(&report).len(), 1);
    // What the switch says is not about a unit.
    assert!(report.units.is_empty());
    assert_eq!(report.bridges[0].bridge.unwrap().mac, SWITCH);
    assert_eq!(report.bridges[0].root().unwrap().root.mac, ROUTER);
}

#[test]
fn other_google_addresses_count_as_well() {
    let root = (4096, PHONE);
    let report = Wire::new()
        .at(0.0, Bpdu { root, ..Bpdu::LOST }.frame())
        .wired();
    assert_finding(&report, Severity::Problem, "a Nest unit is the root");
}

#[test]
fn only_the_first_switch_s_priority_is_good() {
    let root = (0, OTHER);
    let report = Wire::new()
        .at(0.0, Bpdu { root, ..Bpdu::LOST }.frame())
        .wired();
    assert_finding(&report, Severity::Notice, "The first switch should be it");
}

#[test]
fn the_second_switch_is_not_the_root() {
    let report = Wire::new().at(0.0, Bpdu::SECOND.frame()).wired();
    assert_finding(&report, Severity::Good, "at cost 2000");
    assert_eq!(complaints(&report), [""; 0]);
    // With MSTP, the distance within the region of the root is not told.
    let second = Bpdu {
        cost: 0,
        ..Bpdu::SECOND
    };
    let report = Wire::new().at(0.0, second.mst_frame()).wired();
    assert_eq!(report.bridges[0].is_root(), Some(false));
    assert_finding(&report, Severity::Good, "in the same MSTP region as");
    assert_eq!(complaints(&report), [""; 0]);
    let text = &judge(&report)[0].text;
    assert!(text.contains(&format!("bridge {SWITCH2}")), "{text}");
}

#[test]
fn a_root_that_changes_is_seen() {
    let report = Wire::new()
        .every(2.0, 20.0, |number| {
            let priority = match number {
                3..6 => OTHER_ROUTER_PRIORITY,
                _ => Bpdu::LOST.root.0,
            };
            let root = (priority, ROUTER);
            Bpdu { root, ..Bpdu::LOST }.frame()
        })
        .wired();
    let bridge = &report.bridges[0];
    assert_eq!(bridge.root_changes, 2);
    let periods: Vec<_> = bridge
        .roots
        .iter()
        .map(|period| (period.root.priority, period.bpdus))
        .collect();
    assert_eq!(periods, [(30976, 3), (31488, 3), (30976, 5)]);
    let text = format!("bridge {SWITCH}: changes of the root bridge: 2");
    assert_finding(&report, Severity::Notice, &text);
    let changes: Vec<_> = report
        .events
        .iter()
        .filter(|event| matches!(event.kind, EventKind::RootChanged { .. }))
        .map(|event| event.seconds)
        .collect();
    assert_eq!(changes, [6.0, 12.0]);
}

#[test]
fn another_distance_is_not_another_root() {
    let report = Wire::new()
        .at(0.0, Bpdu::SECOND.frame())
        .at(
            2.0,
            Bpdu {
                cost: 1,
                ..Bpdu::SECOND
            }
            .frame(),
        )
        .wired();
    assert_eq!(report.bridges[0].root_changes, 0);
    assert_eq!(report.bridges[0].roots.len(), 2);
    let text = report.events[1].to_string();
    assert!(text.contains("is at cost 1"), "{text}");
}

#[test]
fn a_notice_does_not_erase_the_root() {
    let report = Wire::new()
        .at(0.0, Bpdu::LOST.frame())
        .at(1.0, topology_change_notice(SWITCH))
        .wired();
    assert_eq!(report.bridges.len(), 1);
    assert_eq!(report.bridges[0].root().unwrap().root.mac, ROUTER);
    assert_eq!(report.topology_change_notices, 1);
    assert_finding(
        &report,
        Severity::Notice,
        "notices of a changed topology: 1",
    );
}

#[test]
fn changes_of_the_topology_are_counted_once_each() {
    let report = Wire::new()
        .every(2.0, 20.0, |number| {
            let flags = Bpdu::GOOD.flags | u8::from(matches!(number, 2..4 | 7..10));
            Bpdu {
                flags,
                ..Bpdu::GOOD
            }
            .frame()
        })
        .wired();
    assert_eq!(report.bridges[0].topology_changes, 2);
    assert_eq!(report.bridges[0].topology_change_bpdus, 5);
    let text = format!("bridge {SWITCH}: changes of the topology: 2, announced with 5");
    assert_finding(&report, Severity::Notice, &text);
}

#[test]
fn a_direct_cable_shows_one_unit_with_two_addresses() {
    let report = Wire::new()
        .every(2.0, 20.0, |_| Bpdu::LEAF.frame())
        .at(1.0, mdns_answer(LEAF, LEAF_IP, "_matter", 5540, 120))
        .wired();
    let [unit] = &report.units[..] else {
        panic!("{:?}", report.units);
    };
    assert_eq!(unit.mac, LEAF);
    let senders: Vec<_> = unit.senders.iter().map(|sender| sender.mac).collect();
    assert_eq!(senders, [LEAF_PORT, LEAF]);
    assert_eq!(unit.evidence.to_string(), "BPDUs");
    assert!(unit.senders[1].addresses.contains(&IpAddr::V4(LEAF_IP)));
    assert_finding(&report, Severity::Notice, "directly from a Nest unit");
    assert_finding(
        &report,
        Severity::Notice,
        "as it should be without a switch",
    );
    // A unit is the root, and there is no switch that should be.
    assert!(
        judge(&report)
            .iter()
            .all(|finding| finding.severity < Severity::Problem)
    );
}

#[test]
fn the_router_is_one_unit_with_one_address() {
    let report = Wire::new()
        .every(2.0, 64.0, |_| Bpdu::ROUTER.frame())
        .every(30.0, 64.0, |number| {
            dhcp_probe(ROUTER, START + 30 * u64::from(number))
        })
        .every(60.0, 64.0, |_| {
            ssdp_notify(ROUTER, ROUTER_IP, "upnp:rootdevice")
        })
        .wired();
    let [unit] = &report.units[..] else {
        panic!("{:?}", report.units);
    };
    assert_eq!(unit.senders.len(), 1);
    assert_eq!(
        unit.evidence.to_string(),
        "BPDUs, DHCP probes, gateway announcements"
    );
    let sender = &unit.senders[0];
    assert!(close_to(sender.signals["DHCP probe"].typical_seconds, 30.0));
    assert!(close_to(
        sender.signals["SSDP announcement: upnp:rootdevice"].typical_seconds,
        60.0
    ));
    // The clock of the last probe.
    assert!(close_to(sender.probe_clock_offset_seconds, 0.0));
}

#[test]
fn the_clock_of_a_unit_is_compared_with_the_capture() {
    let report = Wire::new().at(5.0, dhcp_probe(ROUTER, START + 12)).wired();
    let sender = &report.units[0].senders[0];
    assert!(close_to(sender.probe_clock_offset_seconds, 7.0));
}

#[test]
fn several_bridges_are_noticed() {
    let report = good().at(1.0, Bpdu::SECOND.frame()).wired();
    assert_eq!(report.bridges.len(), 2);
    assert_finding(&report, Severity::Notice, "2 bridges send BPDUs here");
}

#[test]
fn a_switch_that_floods_bpdus_is_a_problem() {
    let other_leaf = Bpdu {
        source: OTHER_LEAF,
        bridge: (Bpdu::LEAF.bridge.0, OTHER_LEAF),
        ..Bpdu::LEAF
    };
    let units = Wire::new()
        .every(2.0, 64.0, |_| Bpdu::ROUTER.frame())
        .every(2.0, 64.0, |_| Bpdu::LEAF.frame())
        .every(2.0, 64.0, |_| other_leaf.frame())
        .wired();
    let with_switch = good().at(1.0, Bpdu::LEAF.frame()).wired();
    for (report, count) in [(units, 3), (with_switch, 2)] {
        let text = format!("those of {count} bridges arrive here, also from Nest units");
        assert_finding(&report, Severity::Problem, &text);
        for finding in judge(&report) {
            assert!(
                !finding.text.contains("as it should be") && !finding.text.contains("plugged into"),
                "{finding:?}"
            );
        }
        // Each is about one bridge.
        let texts: BTreeSet<_> = judge(&report)
            .into_iter()
            .map(|finding| finding.text)
            .collect();
        assert_eq!(texts.len(), judge(&report).len());
    }
}

#[test]
fn mstp_bridges_are_known_by_their_own_name() {
    let report = Wire::new().at(0.0, Bpdu::GOOD.mst_frame()).wired();
    let bridge = &report.bridges[0];
    assert_eq!(bridge.bridge.unwrap().mac, SWITCH);
    assert_eq!(bridge.version.to_string(), "MSTP");
}

#[test]
fn phones_are_not_units() {
    let report = Wire::new()
        .at(0.0, call(PHONE))
        .at(1.0, mdns_question(PHONE, OTHER_IP, "_googlecast"))
        .at(2.0, ssdp_search(PHONE, OTHER_IP))
        .at(3.0, router_ad(PHONE, 0))
        .wired();
    assert!(report.units.is_empty());
    let [phone] = &report.senders[..] else {
        panic!("{:?}", report.senders);
    };
    assert!(phone.vendor.is_some_and(|vendor| vendor.contains("Google")));
    assert!(!phone.evidence.is_any());
}

#[test]
fn a_gateway_of_another_vendor_is_not_a_unit() {
    let announcement = ssdp_notify(OTHER, OTHER_IP, "upnp:rootdevice");
    let report = Wire::new().at(0.0, announcement).wired();
    assert!(report.units.is_empty());
}

#[test]
fn questions_are_not_offers() {
    let report = Wire::new()
        .at(0.0, mdns_question(PHONE, OTHER_IP, "_ipps"))
        .at(1.0, mdns_answer(PHONE, OTHER_IP, "_GoogleCast", 8009, 120))
        .at(2.0, mdns_answer(PHONE, OTHER_IP, "_matter", 5540, 0))
        .wired();
    let phone = &report.senders[0];
    let offers: Vec<_> = phone.offers.iter().collect();
    assert_eq!(offers, [(&"_googlecast._tcp".to_owned(), &[8009].into())]);
    assert_eq!(phone.asks_for, ["_ipps._tcp".to_owned()].into());
    assert_eq!(phone.signals["mDNS answer"].count, 2);
    assert_eq!(phone.signals["mDNS question"].count, 1);
}

#[test]
fn a_search_does_not_erase_the_server() {
    let report = Wire::new()
        .at(0.0, ssdp_notify(ROUTER, ROUTER_IP, "upnp:rootdevice"))
        .at(1.0, ssdp_search(ROUTER, ROUTER_IP))
        .wired();
    let servers = &report.senders[0].servers;
    assert_eq!(servers.len(), 1);
    assert!(servers.first().unwrap().contains("MiniUPnPd"));
}

#[test]
fn a_burst_of_announcements_has_the_interval_of_each() {
    let mut wire = Wire::new();
    for burst in [0.0, 60.0, 120.0] {
        for (number, target) in [
            (0.0, "upnp:rootdevice"),
            (1.0, "uuid:00000000-0000-4000-8000-000000000001"),
            (2.0, "urn:schemas-upnp-org:device:InternetGatewayDevice:1"),
        ] {
            let data = ssdp_notify(ROUTER, ROUTER_IP, target);
            wire = wire.at(burst + number / 1000.0, data);
        }
    }
    let report = wire.wired();
    let signals = &report.senders[0].signals;
    assert_eq!(signals.len(), 3);
    for (name, cadence) in signals {
        assert!(close_to(cadence.typical_seconds, 60.0), "{name}");
        assert!(!name.contains("0000"), "{name}");
    }
}

#[test]
fn addresses_add_up() {
    let nobody = "0.0.0.0".parse().unwrap();
    let report = Wire::new()
        .at(0.0, arp(LEAF, 1, LEAF_IP, ROUTER_IP))
        .at(1.0, arp(LEAF, 1, nobody, ROUTER_IP))
        .at(2.0, arp(LEAF, 2, OTHER_IP, ROUTER_IP))
        .wired();
    let sender = &report.senders[0];
    let expected = [LEAF_IP, OTHER_IP].map(IpAddr::V4);
    assert_eq!(sender.addresses, expected.into());
    for signal in ["ARP request", "ARP probe", "ARP reply"] {
        assert_eq!(sender.signals[signal].count, 1, "{signal}");
    }
}

#[test]
fn addresses_of_others_are_not_taken_for_the_sender_s() {
    // Somebody answers for another device, and a router forwards a packet.
    let mut proxy = arp(LEAF, 2, LEAF_IP, ROUTER_IP);
    proxy[22..28].copy_from_slice(&OTHER.0);
    let report = Wire::new().at(0.0, proxy).at(1.0, call(LEAF)).wired();
    assert!(report.senders[0].addresses.is_empty());
}

/// What is found about DHCP, with the router's address.
fn about_dhcp(report: &Report, network: Network) -> Vec<(Severity, String)> {
    judge_report(report, network)
        .into_iter()
        .filter(|finding| finding.area == "DHCP")
        .map(|finding| (finding.severity, finding.text))
        .collect()
}

#[test]
fn another_dhcp_server_is_a_problem() {
    let router = Network::Home {
        router: Some(IpAddr::V4(ROUTER_IP)),
    };
    let answers = || Wire::new().at(0.0, dhcp_offer(ROUTER, ROUTER_IP));
    let fine = answers().wired();
    assert_eq!(fine.dhcp_servers.len(), 1);
    assert_eq!(about_dhcp(&fine, router), []);

    let both = answers().at(1.0, dhcp_offer(OTHER, OTHER_IP)).wired();
    let known = about_dhcp(&both, router);
    let [(Severity::Problem, text)] = &known[..] else {
        panic!("{known:?}");
    };
    assert!(text.contains("192.0.2.99") && !text.contains("192.0.2.1 "));
    let unknown = about_dhcp(&both, HOME);
    let [(Severity::Problem, text)] = &unknown[..] else {
        panic!("{unknown:?}");
    };
    assert!(text.contains("192.0.2.1, 192.0.2.99"), "{text}");

    // Only one, and it is the wrong one.
    let wrong = Wire::new().at(0.0, dhcp_offer(OTHER, OTHER_IP)).wired();
    assert_eq!(about_dhcp(&wrong, router).len(), 1);
    // Nobody knows that, and it is said.
    let ipv6 = Network::Home {
        router: Some("2001:db8::1".parse().unwrap()),
    };
    for network in [HOME, ipv6] {
        let unknown = about_dhcp(&wrong, network);
        let [(Severity::Notice, text)] = &unknown[..] else {
            panic!("{unknown:?}");
        };
        assert!(text.contains("was not checked"), "{text}");
    }
    // Questions are not answers.
    let question = Wire::new().at(0.0, dhcp_probe(ROUTER, START)).wired();
    assert!(question.dhcp_servers.is_empty());
    assert_eq!(about_dhcp(&question, HOME), []);
}

#[test]
fn another_dhcp_server_can_have_the_address_of_the_router() {
    let router = Network::Home {
        router: Some(IpAddr::V4(ROUTER_IP)),
    };
    let both = Wire::new()
        .at(0.0, dhcp_offer(ROUTER, ROUTER_IP))
        .at(1.0, dhcp_offer(OTHER_LEAF, ROUTER_IP))
        .wired();
    assert_eq!(both.dhcp_servers.len(), 1);
    for network in [router, HOME] {
        let found = about_dhcp(&both, network);
        let (Severity::Problem, text) = &found[0] else {
            panic!("{found:?}");
        };
        assert!(text.contains(&format!("{ROUTER}, {OTHER_LEAF}")), "{text}");
    }
    // Only the other one was seen, and it is not a Nest unit.
    let other = Wire::new().at(0.0, dhcp_offer(OTHER, ROUTER_IP)).wired();
    let found = about_dhcp(&other, router);
    let [(Severity::Notice, text)] = &found[..] else {
        panic!("{found:?}");
    };
    assert!(text.contains("not from an Ethernet address"), "{text}");
}

#[test]
fn other_rules_hold_in_the_network_of_the_gateway() {
    let gateway = Network::Gateway {
        gateway: Some(IpAddr::V4(OTHER_IP)),
    };
    let report = Wire::new()
        .at(0.0, dhcp_offer(OTHER, OTHER_IP))
        .at(1.0, router_ad(OTHER, 1800))
        .wired();
    // It would be wrong in the home network.
    assert_finding(&report, Severity::Notice, "offers itself as the default");
    assert_eq!(judge_report(&report, gateway), []);
    let report = Wire::new().at(0.0, dhcp_offer(ROUTER, ROUTER_IP)).wired();
    let found = about_dhcp(&report, gateway);
    let [(Severity::Problem, text)] = &found[..] else {
        panic!("{found:?}");
    };
    assert!(text.contains("is not the gateway"), "{text}");
    let unknown = about_dhcp(&report, Network::Gateway { gateway: None });
    assert!(unknown[0].1.contains("gateway.ip"), "{unknown:?}");
}

#[test]
fn routers_besides_the_nest_units_are_noticed() {
    let report = good().at(0.0, router_ad(OTHER, 1800)).wired();
    assert_finding(&report, Severity::Notice, "offers itself as the default");
    for (router, lifetime) in [(OTHER, 0), (ROUTER, 3600)] {
        let report = good().at(0.0, router_ad(router, lifetime)).wired();
        assert_eq!(report.routers.len(), 1);
        assert_eq!(complaints(&report), [""; 0]);
    }
    // It takes the offer back, but it was made.
    let report = good()
        .at(0.0, router_ad(OTHER, 1800))
        .at(1.0, router_ad(OTHER, 0))
        .wired();
    assert_eq!(report.routers[0].last.lifetime_seconds, 0);
    assert_eq!(report.routers[0].advertisements.count, 2);
    assert_finding(&report, Severity::Notice, "offers itself as the default");
}

#[test]
fn tagged_frames_count_like_others() {
    let report = Wire::new()
        .at(0.0, tagged(&Bpdu::GOOD.frame(), 7))
        .at(1.0, tagged(&arp(LEAF, 1, LEAF_IP, ROUTER_IP), 7))
        .wired();
    assert_eq!(report.vlans, [(7, 2)].into());
    assert_eq!(report.bridges.len(), 1);
    assert!(
        report
            .senders
            .iter()
            .any(|sender| sender.mac == LEAF && sender.addresses.contains(&IpAddr::V4(LEAF_IP)))
    );
}

#[test]
fn protocols_that_units_do_not_use_would_be_seen() {
    let report = Wire::new()
        .at(0.0, lldp(ROUTER))
        .at(1.0, ieee_1905(LEAF))
        .wired();
    assert_eq!(report.protocols["LLDP"], 1);
    assert_eq!(report.protocols["IEEE 1905.1"], 1);
    for sender in &report.senders {
        assert_eq!(sender.signals.len(), 1);
    }
}

#[test]
fn missing_bpdus_mean_different_things() {
    let wire = || Wire::new().at(0.0, call(PHONE));
    assert_finding(&wire().wired(), Severity::Notice, "Try --promiscuous");
    assert_finding(
        &wire().report(Medium::Wifi),
        Severity::Notice,
        "access points do not pass",
    );
    assert_finding(
        &wire().report(Medium::File),
        Severity::Notice,
        "there is no BPDU",
    );
    let mut survey = Survey::new(Medium::Wired);
    survey.add(&frame(0.0, &call(PHONE)));
    let short = survey.finish(End {
        reason: EndReason::Stopped,
        seconds: Some(3.0),
        dropped: Some(0),
        link_changes: None,
    });
    assert_finding(&short, Severity::Notice, "the capture is short");
}

#[test]
fn incomplete_captures_are_problems() {
    let end = |reason, dropped, link_changes| {
        let mut survey = Survey::new(Medium::Wired);
        survey.add(&frame(0.0, &Bpdu::GOOD.frame()));
        survey.finish(End {
            reason,
            seconds: Some(65.0),
            dropped,
            link_changes,
        })
    };
    let done = end(EndReason::Done, Some(0), Some(0));
    assert_eq!(complaints(&done), [""; 0]);
    let unknown = end(EndReason::Stopped, None, None);
    assert_finding(&unknown, Severity::Notice, "whether frames were lost");
    assert_finding(&unknown, Severity::Notice, "whether the link went down");
    let file = good().report(Medium::File);
    assert_eq!(complaints(&file), [""; 0]);
    let failed = end(EndReason::Failed("eth9 went away".into()), None, None);
    assert_finding(&failed, Severity::Problem, "eth9 went away");
    let dropped = end(EndReason::Done, Some(3), Some(0));
    assert_finding(&dropped, Severity::Problem, "too slow: 3");
    let unplugged = end(EndReason::Done, Some(0), Some(2));
    assert_finding(&unplugged, Severity::Problem, "Changes: 2");
    let nothing = Survey::new(Medium::Wired).finish(End::of_file(EndReason::Done, None));
    assert_finding(&nothing, Severity::Problem, "no frames at all");
}

#[test]
fn wrong_frames_are_counted_but_not_those_that_the_capture_cut() {
    let mut wrong = Bpdu::GOOD.frame();
    wrong[17] = 1;
    let whole = Bpdu::GOOD.frame();
    let mut survey = Survey::new(Medium::Wired);
    survey.add(&frame(0.0, &wrong));
    survey.add(&frame(0.0, &whole[..10]));
    survey.add(&Frame {
        time: time(1.0),
        data: &whole[..30],
        original_len: whole.len(),
    });
    let report = survey.finish(End::of_file(EndReason::Done, None));
    assert_eq!((report.frames, report.cut_short), (3, 1));
    let malformed: Vec<_> = report.malformed.keys().collect();
    assert_eq!(
        malformed,
        [
            "Ethernet: it is shorter than its addresses",
            "STP: the protocol identifier is not 0",
        ]
    );
    assert_finding(&report, Severity::Notice, "the capture cut short: 1");
    assert_finding(&report, Severity::Notice, "STP: the protocol identifier");
}

#[test]
fn floods_have_limits() {
    let mut survey = Survey::new(Medium::Wired);
    for number in 0..6000_u32 {
        let [_, b, c, d] = number.to_be_bytes();
        let source = Mac([2, 1, 1, b, c, d]);
        let bridge = (1, source);
        let bpdu = Bpdu {
            source,
            bridge,
            ..Bpdu::GOOD
        };
        survey.add(&frame(0.0, &bpdu.frame()));
        // Names that nobody has.
        let target = format!("NOTIFY * HTTP/1.1\r\nNT: {number}\r\nSERVER: {number}\r\n\r\n");
        survey.add(&frame(0.0, &ssdp(OTHER, OTHER_IP, &target)));
        let service = format!("_{number}");
        survey.add(&frame(0.0, &mdns_answer(OTHER, OTHER_IP, &service, 1, 120)));
        let mut other = call(OTHER);
        other[12..14].copy_from_slice(&(0x9000 + number as u16).to_be_bytes());
        survey.add(&frame(0.0, &other));
        let advertisement = router_ad(source, 1);
        survey.add(&frame(0.0, &advertisement));
    }
    let report = survey.finish(End::of_file(EndReason::Done, None));
    assert!(report.senders.len() <= 4096);
    assert!(report.bridges.len() <= 256 && report.routers.len() <= 256);
    assert!(report.protocols.len() <= 257);
    assert!(report.events.len() <= 10_000);
    let other = report
        .senders
        .iter()
        .find(|sender| sender.mac == OTHER)
        .unwrap();
    assert!(other.signals.len() <= 64 && other.servers.len() <= 64);
    assert!(other.offers.len() <= 64);
    // Nothing is missing without being told.
    let left_out = report.left_out;
    assert!(left_out.frames_of_senders > 0);
    assert_eq!(left_out.bpdus_of_bridges, 6000 - 256);
    assert_eq!(left_out.advertisements_of_routers, 6000 - 256);
    assert!(left_out.sender_details > 0);
    assert_eq!(left_out.events, 0);
    for (count, what) in [
        (left_out.frames_of_senders, "frames of further senders"),
        (left_out.bpdus_of_bridges, "BPDUs of further bridges"),
        (
            left_out.advertisements_of_routers,
            "advertisements of further IPv6 routers",
        ),
    ] {
        let text = format!("Left out: {count} {what}");
        assert_finding(&report, Severity::Problem, &text);
    }
    assert_finding(&report, Severity::Notice, "services of senders");
}

#[test]
fn a_flood_that_hides_the_switch_is_a_problem() {
    let mut survey = Survey::new(Medium::Wired);
    for number in 0..300_u16 {
        let [high, low] = number.to_be_bytes();
        let source = Mac([2, 1, 1, 0, high, low]);
        let made_up = Bpdu {
            source,
            bridge: (1, source),
            ..Bpdu::GOOD
        };
        survey.add(&frame(0.0, &made_up.frame()));
        let server = [198, 51, 100 + high, low].into();
        survey.add(&frame(0.0, &dhcp_offer(source, server)));
    }
    survey.add(&frame(1.0, &Bpdu::LOST.frame()));
    let report = survey.finish(End::of_file(EndReason::Done, None));
    assert!(
        report
            .bridges
            .iter()
            .all(|it| !it.sources.contains(&SWITCH))
    );
    assert_finding(&report, Severity::Problem, "Left out: 45 BPDUs");
    assert_finding(
        &report,
        Severity::Problem,
        "Left out: 44 answers of further DHCP servers",
    );
}

#[test]
fn changes_are_counted_even_if_they_are_not_listed() {
    let mut survey = Survey::new(Medium::Wired);
    let roots = [Bpdu::GOOD.root, Bpdu::LOST.root];
    for number in 0..12_000_u16 {
        let root = roots[usize::from(number % 2)];
        let port = Mac([2, 1, 1, 0, 0, (number % 100) as u8]);
        let bpdu = Bpdu {
            root,
            source: port,
            ..Bpdu::GOOD
        };
        let seconds = f64::from(number) / 100.0;
        survey.add(&frame(seconds, &bpdu.frame()));
    }
    let report = survey.finish(End::of_file(EndReason::Done, None));
    let bridge = &report.bridges[0];
    assert_eq!(bridge.root_changes, 11_999);
    assert_eq!(bridge.roots.len(), 1024);
    assert_eq!(bridge.root().unwrap().root.mac, roots[1].1);
    assert_eq!(report.left_out.root_periods, 12_000 - 1024);
    // One that the bridge was seen.
    assert_eq!(report.left_out.events, 12_000 - 10_000);
    assert_eq!(bridge.sources.len(), 64);
    assert_eq!(report.left_out.device_details, 36 * 120);
    for text in ["changes of the root, or", "events", "addresses, ports"] {
        assert_finding(&report, Severity::Notice, text);
    }
}

#[test]
fn clocks_can_be_set_back() {
    let mut survey = Survey::new(Medium::Wired);
    for seconds in [10.0, 12.0, 3.0, 5.0] {
        survey.add(&frame(seconds, &Bpdu::GOOD.frame()));
    }
    let report = survey.finish(End::of_file(EndReason::Done, None));
    assert_eq!(report.bridges[0].bpdus.count, 4);
    assert!(close_to(report.bridges[0].bpdus.longest_seconds, 2.0));
    // From the earliest to the latest one.
    assert!(close_to(Some(report.seconds), 9.0));
    assert!(close_to(report.start_unix_time, START as f64 + 3.0));
    // Merged files are often out of order. That is not a short capture.
    let mut survey = Survey::new(Medium::File);
    for seconds in [65.0, 1.0] {
        survey.add(&frame(seconds, &call(PHONE)));
    }
    let report = survey.finish(End::of_file(EndReason::Done, None));
    assert!(close_to(Some(report.seconds), 64.0));
    assert_finding(&report, Severity::Notice, "there is no BPDU");
}

#[test]
fn reports_are_the_same_each_time() {
    let wire = || {
        good()
            .at(1.0, mdns_answer(ROUTER, ROUTER_IP, "_matter", 5540, 120))
            .at(1.5, mdns_answer(ROUTER, ROUTER_IP, "_ipp", 631, 120))
            .at(2.0, router_ad(ROUTER, 3600))
            .at(3.0, dhcp_probe(ROUTER, START))
    };
    let json = |wire: Wire| serde_json::to_value(wire.wired()).unwrap();
    let report = json(wire());
    assert_eq!(report, json(wire()));
    assert_eq!(report["bridges"][0]["roots"][0]["root"]["priority"], 4096);
    assert_eq!(report["end"]["reason"], "done");
    assert_eq!(
        report["routers"][0]["last"]["routes"][0]["prefix"],
        "fd00:0:1:1::/64"
    );
    assert_eq!(report["events"][0]["event"], "bridge_seen");
}
