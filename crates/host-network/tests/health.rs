//! The judgement, rule by rule. What NetworkManager says comes from a fake, as plans depend on it. The rest is
//! made up here.

mod support;

use std::collections::BTreeMap;
use std::net::IpAddr;

use host_network::ethernet::{Duplex, Eee, EthernetLink};
use host_network::facts::{Answer, Facts, INTERNET, WifiFacts};
use host_network::health::{Severity, judge};
use host_network::kernel::{
    Adapter, AdapterKind, Address, Counters, Device as Hardware, Family, MAIN_TABLE, NextHop, Path,
    PathLookup, Route, RouteKind, RouteProtocol, Rule, RuleAction, Scope, Unreachable,
};
use host_network::manager::Overview;
use host_network::resolver::{DnsServer, DnsState, DnsStatistics, GlobalDns, LinkDns};
use host_network::wifi::{AccessPoint, Band, InterfaceKind, Roaming, WifiInterface, WifiLink};
use host_network::{Layout, MacAddress, Settings};
use support::{Fake, cidr};

const LAYOUT: &str = r#"{
    "primary": {
        "eth-gateway": { "interface": "eth3", "ip": "198.51.100.2" },
        "eth-main": { "interface": "eth1", "ip": "192.0.2.2" },
        "eth-switch2": { "interface": "eth2", "ip": "192.0.2.3" }
    },
    "gateway": { "ip": "198.51.100.1" },
    "switch": { "ip": "192.0.2.1" },
    "switch2": { "ip": "192.0.2.10" },
    "router": { "ip": "203.0.113.1" },
    "wifi": { "ap-name": "network", "password": "the password" },
    "backup-wifi": { "ap-name": "other network", "password": "the other password" }
}"#;

const PORTS: [(&str, &str, &str); 3] = [
    ("eth1", "192.0.2.2/24", "192.0.2.1"),
    ("eth2", "192.0.2.3/24", "192.0.2.10"),
    ("eth3", "198.51.100.2/24", "198.51.100.1"),
];

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn mac(last: u8) -> MacAddress {
    MacAddress([2, 0, 0, 0, 0, last])
}

fn address(text: &str) -> Address {
    let cidr = cidr(text);
    let link_local = matches!(cidr.address, IpAddr::V6(v6) if v6.is_unicast_link_local());
    Address {
        cidr,
        peer: None,
        label: None,
        scope: if link_local {
            Scope::Link
        } else {
            Scope::Global
        },
        dynamic: false,
        temporary: false,
        deprecated: false,
        tentative: false,
        duplicate: false,
        valid_for_seconds: None,
        preferred_for_seconds: None,
    }
}

fn adapter(name: &str, kind: AdapterKind, addresses: &[&str]) -> Adapter {
    Adapter {
        index: 1,
        name: name.to_owned(),
        alternative_names: Vec::new(),
        kind,
        mac: None,
        permanent_mac: None,
        mtu: Some(1500),
        up: true,
        carrier: true,
        state: "up".to_owned(),
        carrier_changes: None,
        qdisc: None,
        device: Some(Hardware {
            usb_speed_mbps: Some(5000),
            ..Hardware::default()
        }),
        addresses: addresses.iter().map(|text| address(text)).collect(),
        counters: Some(Counters {
            rx_packets: 1_000_000,
            tx_packets: 1_000_000,
            ..Counters::default()
        }),
    }
}

/// A route in the main table.
fn route(to: Option<&str>, family: Family, interface: &str) -> Route {
    Route {
        family,
        to: to.map(cidr),
        from: None,
        table: MAIN_TABLE,
        kind: RouteKind::Unicast,
        protocol: RouteProtocol::Kernel,
        scope: Scope::Global,
        gateway: None,
        interface: Some(interface.to_owned()),
        source: None,
        metric: None,
        preference: None,
        mtu: None,
        expires_in_seconds: None,
        on_link: false,
        dead: false,
        link_down: false,
        next_hops: Vec::new(),
    }
}

/// A way to an address.
fn way(to: IpAddr, interface: &str, gateway: Option<&str>) -> PathLookup {
    PathLookup::Reachable(Path {
        to,
        kind: RouteKind::Unicast,
        interface: Some(interface.to_owned()),
        gateway: gateway.map(ip),
        source: None,
        table: Some(MAIN_TABLE),
        mtu: None,
    })
}

fn rule(family: Family, priority: u32, table: u32) -> Rule {
    Rule {
        family,
        priority,
        inverted: false,
        from: None,
        to: None,
        incoming_interface: None,
        outgoing_interface: None,
        mark: None,
        mark_mask: None,
        other: Vec::new(),
        action: RuleAction::Lookup,
        table: Some(table),
        goto: None,
        suppress_prefix_length: None,
        protocol: None,
    }
}

fn cable() -> EthernetLink {
    let modes = ["1000baseT/Full".to_owned(), "2500baseT/Full".to_owned()];
    EthernetLink {
        link: Some(true),
        speed_mbps: Some(2500),
        duplex: Some(Duplex::Full),
        advertised: modes.to_vec(),
        partner: modes.to_vec(),
        eee: Some(Eee {
            enabled: false,
            active: false,
            tx_lpi: false,
            tx_lpi_timer_us: None,
            supported: Vec::new(),
            advertised: Vec::new(),
            partner: Vec::new(),
        }),
        ..EthernetLink::default()
    }
}

fn link(ssid: &str) -> WifiLink {
    WifiLink {
        bssid: mac(1),
        ssid: Some(ssid.to_owned()),
        frequency_mhz: Some(5955),
        channel: Some(1),
        band: Some(Band::Ghz6),
        width_mhz: Some(160),
        signal_dbm: Some(-50),
        signal_average_dbm: Some(-50),
        beacon_signal_average_dbm: None,
        chain_signals_dbm: Vec::new(),
        tx: None,
        rx: None,
        connected_for_seconds: None,
        inactive_ms: None,
        tx_packets: Some(1000),
        tx_retries: None,
        tx_failed: Some(0),
        rx_packets: None,
        rx_dropped: None,
        beacon_loss: None,
        tx_bytes: None,
        rx_bytes: None,
        expected_throughput_mbps: None,
        mlo_links: Vec::new(),
    }
}

fn wifi(name: &str, kind: InterfaceKind, link: Option<WifiLink>) -> (String, WifiFacts) {
    let interface = WifiInterface {
        index: 9,
        name: name.to_owned(),
        phy: Some(0),
        kind,
        mac: None,
        ssid: None,
        frequency_mhz: None,
        channel: None,
        band: None,
        width_mhz: None,
        center_mhz: None,
        tx_power_dbm: None,
    };
    let facts = WifiFacts {
        interface,
        link: Some(link),
        power_save: Some(false),
        access_points: Some(Vec::new()),
    };
    (name.to_owned(), facts)
}

fn access_point(last: u8, signal_dbm: f64) -> AccessPoint {
    AccessPoint {
        bssid: mac(last),
        ssid: Some("network".to_owned()),
        frequency_mhz: None,
        channel: None,
        band: Some(Band::Ghz6),
        width_mhz: None,
        signal_dbm: Some(signal_dbm),
        seen_ms_ago: Some(1000),
        associated: false,
        beacon_interval_tu: None,
        security: Vec::new(),
        stations: None,
        channel_utilization_percent: None,
        generation: None,
        country: None,
        roaming: Roaming {
            neighbor_reports: false,
            bss_transition: false,
            mobility_domain: None,
        },
    }
}

fn server(text: &str) -> DnsServer {
    DnsServer {
        address: ip(text),
        port: None,
        name: None,
    }
}

fn link_dns(interface: &str, servers: &[&str]) -> LinkDns {
    LinkDns {
        index: 1,
        interface: Some(interface.to_owned()),
        servers: servers.iter().map(|text| server(text)).collect(),
        current_server: None,
        domains: Vec::new(),
        default_route: Some(!servers.is_empty()),
        scopes: Vec::new(),
        mdns: None,
        llmnr: None,
        dnssec: None,
        dnssec_supported: None,
        dns_over_tls: None,
    }
}

fn dns() -> DnsState {
    DnsState {
        mode: None,
        global: GlobalDns {
            servers: Vec::new(),
            fallback_servers: Vec::new(),
            current_server: None,
            domains: Vec::new(),
            llmnr: None,
            mdns: None,
            dnssec: None,
            dnssec_supported: None,
            dns_over_tls: None,
            stub_listener: None,
            hostname: None,
        },
        links: vec![
            link_dns("eth1", &[]),
            link_dns("eth2", &[]),
            link_dns("wlan0", &["203.0.113.1"]),
        ],
        statistics: DnsStatistics::default(),
        unread: Vec::new(),
    }
}

fn overview() -> Overview {
    let permissions = ["network-control", "settings.modify.system"];
    Overview {
        version: "1.54.0".to_owned(),
        state: "connected",
        connectivity: "full",
        networking_enabled: true,
        wifi_enabled: true,
        wifi_hardware_enabled: true,
        permissions: permissions
            .map(|name| (name.to_owned(), "yes".to_owned()))
            .into(),
    }
}

/// A NetworkManager whose adapters are as they should be.
fn right() -> Fake {
    let fake = Fake::new();
    fake.state().add_device("eth3", 1);
    for (interface, address, _) in PORTS {
        let id = format!("profile of {interface}");
        let mut settings = Settings::ethernet(&id, interface).unwrap();
        settings.isolate(interface, cidr(address)).unwrap();
        fake.store(settings);
        fake.activate(&id, interface);
    }
    fake
}

/// Replaces what is known about NetworkManager.
async fn read_manager(facts: &mut Facts, fake: &Fake) {
    let manager = fake.manager().await;
    let devices = manager.devices().await.unwrap();
    facts.applied.clear();
    for device in devices.iter().filter(|device| device.active.is_some()) {
        let interface = device.interface.clone();
        let (settings, _) = manager.applied(&interface).await.unwrap();
        facts.applied.insert(interface, settings);
    }
    facts.devices = Some(devices);
    facts.profiles = Some(manager.profiles().await.unwrap());
}

/// Everything is as it should be.
async fn good() -> Facts {
    let mut facts = Facts {
        layout: Layout::parse(LAYOUT).unwrap(),
        overview: Some(overview()),
        dns: Some(dns()),
        ..Facts::default()
    };
    let mut adapters = vec![
        adapter("lo", AdapterKind::Loopback, &["127.0.0.1/8"]),
        adapter(
            "wlan0",
            AdapterKind::Wifi,
            &["203.0.113.2/24", "2001:db8::2/64"],
        ),
    ];
    let mut routes = vec![
        route(None, Family::Ipv4, "wlan0"),
        route(None, Family::Ipv6, "wlan0"),
        route(Some("203.0.113.0/24"), Family::Ipv4, "wlan0"),
        Route {
            protocol: RouteProtocol::Ra,
            ..route(Some("2001:db8::/64"), Family::Ipv6, "wlan0")
        },
    ];
    for (interface, address, device) in PORTS {
        adapters.push(adapter(
            interface,
            AdapterKind::Ethernet,
            &[address, "fe80::2/64"],
        ));
        let network = cidr(address).network().to_string();
        routes.push(route(Some(&network), Family::Ipv4, interface));
        routes.push(route(Some("fe80::/64"), Family::Ipv6, interface));
        routes.push(Route {
            table: 255,
            ..route(Some("ff00::/8"), Family::Ipv6, interface)
        });
        let device = ip(device);
        facts.paths.insert(device, way(device, interface, None));
        facts.answers.push(Answer {
            device,
            interface: Some(interface.to_owned()),
            answered: true,
        });
        facts.cables.insert(interface.to_owned(), cable());
    }
    // Both switches are in the same network.
    facts
        .paths
        .insert(ip("192.0.2.10"), way(ip("192.0.2.10"), "eth1", None));
    let router = ip("203.0.113.1");
    facts.paths.insert(router, way(router, "wlan0", None));
    facts.answers.push(Answer {
        device: router,
        interface: None,
        answered: true,
    });
    let [v4, v6] = INTERNET;
    facts
        .paths
        .insert(v4, way(v4, "wlan0", Some("203.0.113.1")));
    facts.paths.insert(v6, way(v6, "wlan0", Some("fe80::1")));
    facts.adapters = Some(adapters);
    facts.routes = Some(routes);
    facts.rules = Some(vec![
        rule(Family::Ipv4, 0, 255),
        rule(Family::Ipv4, 32_766, 254),
        rule(Family::Ipv4, 32_767, 253),
        rule(Family::Ipv6, 0, 255),
        rule(Family::Ipv6, 32_766, 254),
    ]);
    let station = wifi("wlan0", InterfaceKind::Station, Some(link("network")));
    facts.wifi = Some(BTreeMap::from([station]));
    read_manager(&mut facts, &right()).await;
    facts
}

fn texts(facts: &Facts, severities: &[Severity]) -> Vec<String> {
    judge(facts)
        .into_iter()
        .filter(|finding| severities.contains(&finding.severity))
        .map(|finding| match finding.severity {
            Severity::Good => format!("{}: {}", finding.area, finding.text),
            Severity::Notice => format!("NOTICE {}: {}", finding.area, finding.text),
            Severity::Problem => format!("PROBLEM {}: {}", finding.area, finding.text),
        })
        .collect()
}

/// What is not good, the most important first.
fn bad(facts: &Facts) -> Vec<String> {
    texts(facts, &[Severity::Problem, Severity::Notice])
}

fn all_good(facts: &Facts) -> Vec<String> {
    texts(facts, &[Severity::Good])
}

fn adapter_of<'a>(facts: &'a mut Facts, name: &str) -> &'a mut Adapter {
    let mut adapters = facts.adapters.as_mut().unwrap().iter_mut();
    adapters.find(|adapter| adapter.name == name).unwrap()
}

fn cable_of<'a>(facts: &'a mut Facts, name: &str) -> &'a mut EthernetLink {
    facts.cables.get_mut(name).unwrap()
}

fn wifi_of<'a>(facts: &'a mut Facts, name: &str) -> &'a mut WifiFacts {
    facts.wifi.as_mut().unwrap().get_mut(name).unwrap()
}

fn link_of<'a>(facts: &'a mut Facts, name: &str) -> &'a mut WifiLink {
    let link = wifi_of(facts, name).link.as_mut().unwrap();
    link.as_mut().unwrap()
}

fn add_adapter(facts: &mut Facts, adapter: Adapter) {
    facts.adapters.as_mut().unwrap().push(adapter);
}

fn add_route(facts: &mut Facts, route: Route) {
    facts.routes.as_mut().unwrap().push(route);
}

fn answer(facts: &mut Facts, device: &str, interface: Option<&str>, answered: bool) {
    let device = ip(device);
    let same = |one: &Answer| one.device == device && one.interface.as_deref() == interface;
    facts.answers.retain(|one| !same(one));
    facts.answers.push(Answer {
        device,
        interface: interface.map(str::to_owned),
        answered,
    });
}

fn unplug(facts: &mut Facts, interface: &str) {
    let adapter = adapter_of(facts, interface);
    adapter.carrier = false;
    adapter.addresses.clear();
    facts
        .routes
        .as_mut()
        .unwrap()
        .retain(|route| route.interface.as_deref() != Some(interface));
}

/// Without an adapter, its routes and DNS servers are gone too.
fn remove_wifi(facts: &mut Facts) {
    facts.wifi = Some(BTreeMap::new());
    let adapters = facts.adapters.as_mut().unwrap();
    adapters.retain(|adapter| adapter.name != "wlan0");
    let routes = facts.routes.as_mut().unwrap();
    routes.retain(|route| route.interface.as_deref() != Some("wlan0"));
    let dns = facts.dns.as_mut().unwrap();
    dns.links
        .retain(|link| link.interface.as_deref() != Some("wlan0"));
    dns.global.servers = vec![server("203.0.113.53")];
}

type Change = fn(&mut Facts);
/// A change to what is good, and everything that is not good then.
type Case = (&'static str, Change, &'static [&'static str]);

async fn check(cases: &[Case]) {
    let good = good().await;
    assert_eq!(bad(&good), [""; 0]);
    for (name, change, wanted) in cases {
        let mut facts = good.clone();
        change(&mut facts);
        assert_eq!(bad(&facts), *wanted, "{name}");
    }
}

#[tokio::test]
async fn what_is_good_is_named() {
    assert_eq!(
        all_good(&good().await),
        [
            "Internet: NetworkManager reached it when it last tried",
            "rights: network-control is yes",
            "rights: settings.modify.system is yes",
            "eth-gateway: has a link",
            "eth-gateway: 0 of 1000000 received packets were broken",
            "eth-gateway: 0 of 1000000 sent packets were broken",
            "eth-gateway: the link has 2500 Mbps",
            "eth-gateway: USB has 5000 Mbps",
            "eth-gateway: Energy Efficient Ethernet is not active",
            "eth-gateway: has the address 198.51.100.2/24",
            "eth-gateway: no routes in the main table attract other traffic to it",
            "eth-gateway: has no DNS servers",
            "eth-gateway: the stored profile is right",
            "eth-gateway: the gateway answers through it",
            "eth-gateway: packets to the gateway leave through it",
            "eth-main: has a link",
            "eth-main: 0 of 1000000 received packets were broken",
            "eth-main: 0 of 1000000 sent packets were broken",
            "eth-main: the link has 2500 Mbps",
            "eth-main: USB has 5000 Mbps",
            "eth-main: Energy Efficient Ethernet is not active",
            "eth-main: has the address 192.0.2.2/24",
            "eth-main: no routes in the main table attract other traffic to it",
            "eth-main: has no DNS servers",
            "eth-main: the stored profile is right",
            "eth-main: the switch answers through it. Cables that are swapped with eth-switch2 would not show, \
             as both are in one network",
            "eth-main: packets to the switch leave through it",
            "eth-switch2: has a link",
            "eth-switch2: 0 of 1000000 received packets were broken",
            "eth-switch2: 0 of 1000000 sent packets were broken",
            "eth-switch2: the link has 2500 Mbps",
            "eth-switch2: USB has 5000 Mbps",
            "eth-switch2: Energy Efficient Ethernet is not active",
            "eth-switch2: has the address 192.0.2.3/24",
            "eth-switch2: no routes in the main table attract other traffic to it",
            "eth-switch2: has no DNS servers",
            "eth-switch2: the stored profile is right",
            "eth-switch2: the switch2 answers through it. Cables that are swapped with eth-main would not show, \
             as both are in one network",
            "eth-switch2: packets to the switch2 leave through eth-main, in the same network, unless a \
             program chooses",
            "wlan0: connected to network",
            "wlan0: the signal is -50 dBm",
            "wlan0: power saving is off",
            "wlan0: 0 of 1000 packets could not be delivered",
            "Internet: IPv4 packets to it leave through wlan0",
            "Internet: IPv6 packets to it leave through wlan0",
            "Internet: the router is 203.0.113.1",
            "Internet: packets to the router leave through wlan0",
            "Internet: the router answers",
            "routes: no adapter that is not in the configuration file has a route to the Internet in the main \
             table",
            "routes: no rules lead around the main table",
            "DNS: there are DNS servers",
        ]
    );
}

/// What could not be read is neither good nor bad. All else stays as it is.
#[tokio::test]
async fn unread_parts_are_not_judged() {
    let good = good().await;
    // The good texts that are lost.
    let cases: [Case; 16] = [
        (
            "overview",
            |facts| facts.overview = None,
            &["Internet: NetworkManager", "rights:"],
        ),
        (
            "devices",
            |facts| facts.devices = None,
            &["the stored profile"],
        ),
        (
            "profiles",
            |facts| facts.profiles = None,
            &["the stored profile"],
        ),
        (
            "applied",
            |facts| facts.applied.clear(),
            &["the stored profile"],
        ),
        (
            "adapters",
            |facts| facts.adapters = None,
            &[
                "has a link",
                "packets were broken",
                " Mbps",
                "Energy",
                "has the address",
                "the stored profile",
            ],
        ),
        (
            "routes",
            |facts| facts.routes = None,
            &["no routes in", "the stored profile", "no adapter that"],
        ),
        ("rules", |facts| facts.rules = None, &["no rules"]),
        ("cables", |facts| facts.cables.clear(), &[" Mbps", "Energy"]),
        (
            "parts of cables",
            |facts| {
                for cable in facts.cables.values_mut() {
                    (cable.speed_mbps, cable.eee) = (None, None);
                }
            },
            &[" Mbps", "Energy"],
        ),
        (
            "counters",
            |facts| adapter_of(facts, "eth1").counters = None,
            &["eth-main: 0 of 1000000"],
        ),
        ("wifi", |facts| facts.wifi = None, &["wlan0: "]),
        (
            "the connection",
            |facts| wifi_of(facts, "wlan0").link = None,
            &["wlan0: "],
        ),
        (
            "power saving and access points",
            |facts| {
                let wifi = wifi_of(facts, "wlan0");
                (wifi.power_save, wifi.access_points) = (None, None);
            },
            &["wlan0: power saving"],
        ),
        ("dns", |facts| facts.dns = None, &["DNS"]),
        (
            "paths",
            |facts| facts.paths.clear(),
            &["leave through", "the router"],
        ),
        ("answers", |facts| facts.answers.clear(), &["answer"]),
    ];
    for (name, change, lost) in cases {
        let mut facts = good.clone();
        change(&mut facts);
        assert_eq!(bad(&facts), [""; 0], "{name}");
        let mut left = all_good(&good);
        left.retain(|text| !lost.iter().any(|part| text.contains(part)));
        assert_eq!(all_good(&facts), left, "{name}");
        // But it is said that it was not read.
        facts.unread.push("the reason".to_owned());
        assert_eq!(bad(&facts), ["PROBLEM tool: not read: the reason"]);
    }
    // Without these, nothing that could be missing is known.
    let mut facts = good.clone();
    (facts.adapters, facts.wifi) = (None, None);
    assert_eq!(bad(&facts), [""; 0]);
    let left = all_good(&facts);
    let doubtful = ["leave through wlan0", "no adapter that"];
    let doubtful = |text: &String| doubtful.iter().any(|part| text.contains(part));
    assert!(!left.iter().any(doubtful), "{left:?}");
    let mut facts = Facts {
        layout: good.layout.clone(),
        ..Facts::default()
    };
    assert_eq!(judge(&facts), []);
    facts.layout = Layout::default();
    assert_eq!(judge(&facts), []);
}

#[tokio::test]
async fn unread_dns_is_not_judged() {
    let mut facts = good().await;
    let dns = facts.dns.as_mut().unwrap();
    dns.unread.push("wlan0: it failed".to_owned());
    dns.links.clear();
    assert_eq!(bad(&facts), [""; 0]);
    assert!(all_good(&facts).iter().all(|text| !text.contains("DNS")));
}

#[tokio::test]
async fn networkmanager_is_judged() {
    check(&[
        (
            "no Internet",
            |facts| facts.overview.as_mut().unwrap().connectivity = "limited",
            &["PROBLEM Internet: NetworkManager did not reach it when it last tried (connectivity is limited)"],
        ),
        (
            "unknown",
            |facts| facts.overview.as_mut().unwrap().connectivity = "unknown",
            &["NOTICE Internet: NetworkManager does not know whether it can be reached"],
        ),
        (
            "rights",
            |facts| {
                let overview = facts.overview.as_mut().unwrap();
                overview.permissions.remove("settings.modify.system");
                let auth = "auth".to_owned();
                overview.permissions.insert("network-control".to_owned(), auth);
            },
            &[
                "NOTICE rights: network-control is auth. This user cannot change connections without a \
                 password. Log in at the computer itself",
                "NOTICE rights: settings.modify.system is no. This user cannot change connections without a \
                 password. Log in at the computer itself",
            ],
        ),
        (
            "profiles of others",
            |facts| facts.unreadable_profiles = 2,
            &["NOTICE tool: this user may not read 2 of the profiles, so they are not judged"],
        ),
    ])
    .await;
}

#[tokio::test]
async fn cables_are_judged() {
    check(&[
        (
            "no adapter",
            |facts| {
                let adapters = facts.adapters.as_mut().unwrap();
                adapters.retain(|adapter| adapter.name != "eth1");
            },
            &["PROBLEM eth-main: there is no adapter eth1. Is it plugged in?"],
        ),
        (
            // All else follows from that.
            "no link",
            |facts| {
                unplug(facts, "eth1");
                answer(facts, "192.0.2.1", Some("eth1"), false);
                let path = way(ip("192.0.2.1"), "eth2", None);
                facts.paths.insert(ip("192.0.2.1"), path);
            },
            &["PROBLEM eth-main: has no link. Check the cable to the switch, and whether that has power"],
        ),
        (
            "no link, but an address",
            |facts| {
                adapter_of(facts, "eth1").carrier = false;
                answer(facts, "192.0.2.1", Some("eth1"), false);
            },
            &[
                "PROBLEM eth-main: has no link. Check the cable to the switch, and whether that has power",
            ],
        ),
        (
            "off",
            |facts| {
                unplug(facts, "eth1");
                adapter_of(facts, "eth1").up = false;
            },
            &["PROBLEM eth-main: the adapter is off, and not because of its cable. `ip link set eth1 up` \
               turns it on"],
        ),
        (
            "slow",
            |facts| cable_of(facts, "eth1").speed_mbps = Some(1000),
            &["PROBLEM eth-main: the link has 1000 Mbps. Both ends can do 2500 Mbps, so check the cable"],
        ),
        (
            "half duplex",
            |facts| cable_of(facts, "eth1").duplex = Some(Duplex::Half),
            &["PROBLEM eth-main: the link is half duplex. Check that both ends negotiate"],
        ),
        (
            "slow USB",
            |facts| {
                let hardware = adapter_of(facts, "eth1").device.as_mut().unwrap();
                hardware.usb_speed_mbps = Some(480);
            },
            &["PROBLEM eth-main: USB has 480 Mbps. That is less than the cable. Use a faster USB port"],
        ),
        (
            "a part",
            |facts| cable_of(facts, "eth1").unread.push("no pause".to_owned()),
            &["NOTICE eth-main: no pause"],
        ),
        (
            "errors",
            |facts| {
                let counters = adapter_of(facts, "eth1").counters.as_mut().unwrap();
                (counters.rx_errors, counters.tx_errors) = (10, 11);
            },
            &[
                "PROBLEM eth-main: 10 of 1000000 received packets were broken. Check the cable",
                "PROBLEM eth-main: 11 of 1000000 sent packets were broken. Check the cable",
            ],
        ),
        (
            "few errors",
            |facts| {
                let counters = adapter_of(facts, "eth1").counters.as_mut().unwrap();
                (counters.rx_errors, counters.tx_errors) = (9, 10);
                (counters.rx_packets, counters.tx_packets) = (100, 10_000_000);
            },
            &[],
        ),
    ])
    .await;
}

fn activate_eee(facts: &mut Facts, interface: &str) {
    let eee = cable_of(facts, interface).eee.as_mut();
    eee.unwrap().active = true;
}

#[tokio::test]
async fn energy_efficient_ethernet_is_judged_by_where_it_is() {
    check(&[
        (
            "switches",
            |facts| {
                activate_eee(facts, "eth1");
                activate_eee(facts, "eth2");
            },
            &[
                "PROBLEM eth-main: Energy Efficient Ethernet is active. The switches lose packets with it. \
                 Turn it off at one of the ends",
                "PROBLEM eth-switch2: Energy Efficient Ethernet is active. The switches lose packets with it. \
                 Turn it off at one of the ends",
            ],
        ),
        (
            "another device",
            |facts| activate_eee(facts, "eth3"),
            &[],
        ),
        (
            "another device, with errors",
            |facts| {
                activate_eee(facts, "eth3");
                let counters = adapter_of(facts, "eth3").counters.as_mut();
                counters.unwrap().tx_errors = 100;
            },
            &[
                "PROBLEM eth-gateway: 100 of 1000000 sent packets were broken. Check the cable",
                "NOTICE eth-gateway: Energy Efficient Ethernet is active, and packets are broken. Turn it off \
                 at one of the ends, to see if that is why",
            ],
        ),
        (
            // It may be a switch, whatever the file calls it.
            "a device that is not in the file",
            |facts| {
                activate_eee(facts, "eth3");
                let mut ports = facts.layout.ports.iter_mut();
                let port = ports.find(|port| port.role == "eth-gateway").unwrap();
                (port.leads_to, port.device) = (None, None);
            },
            &[
                "NOTICE eth-gateway: Energy Efficient Ethernet is active. Some devices lose packets with it, and \
                 the configuration file does not say which one this is",
            ],
        ),
        (
            "a switch that is not in the file",
            |facts| {
                activate_eee(facts, "eth1");
                let mut ports = facts.layout.ports.iter_mut();
                let port = ports.find(|port| port.role == "eth-main").unwrap();
                (port.leads_to, port.device) = (None, None);
            },
            &[
                "PROBLEM eth-main: Energy Efficient Ethernet is active. The switches lose packets with it. Turn \
                 it off at one of the ends",
            ],
        ),
        (
            "another device, without counters",
            |facts| {
                activate_eee(facts, "eth3");
                adapter_of(facts, "eth3").counters = None;
            },
            &["NOTICE eth-gateway: Energy Efficient Ethernet is active. Errors are not counted"],
        ),
    ])
    .await;
    let mut facts = good().await;
    activate_eee(&mut facts, "eth3");
    let wanted = "eth-gateway: Energy Efficient Ethernet is active, and packets are not broken";
    assert!(all_good(&facts).contains(&wanted.to_owned()));
}

#[tokio::test]
async fn addresses_are_judged() {
    check(&[
        (
            "missing",
            |facts| adapter_of(facts, "eth1").addresses.clear(),
            &["PROBLEM eth-main: does not have the address 192.0.2.2/24. `apply eth-main` sets it up"],
        ),
        (
            "another prefix",
            |facts| adapter_of(facts, "eth1").addresses = vec![address("192.0.2.2/25")],
            &[
                "PROBLEM eth-main: does not have the address 192.0.2.2/24. `apply eth-main` sets it up",
                "PROBLEM eth-main: there is another address, 192.0.2.2/25, that attracts traffic. `apply \
                 eth-main` removes it",
                "PROBLEM networks: eth1 and eth2 are both in 192.0.2.0/24. Traffic uses only one of them",
            ],
        ),
        (
            "duplicate",
            |facts| adapter_of(facts, "eth1").addresses[0].duplicate = true,
            &["PROBLEM eth-main: another device uses the address 192.0.2.2/24. Find it, or use another \
               address"],
        ),
        (
            "tentative",
            |facts| adapter_of(facts, "eth1").addresses[0].tentative = true,
            &["NOTICE eth-main: the kernel still checks whether another device has the address 192.0.2.2/24"],
        ),
        (
            "others",
            |facts| {
                let addresses = &mut adapter_of(facts, "eth1").addresses;
                addresses.push(address("2001:db8:1::2/64"));
                addresses.push(address("2001:db8:2::2/64"));
            },
            &[
                "PROBLEM eth-main: there is another address, 2001:db8:1::2/64, that attracts traffic. `apply \
                 eth-main` removes it",
                "PROBLEM eth-main: there is another address, 2001:db8:2::2/64, that attracts traffic. `apply \
                 eth-main` removes it",
            ],
        ),
    ])
    .await;
}

#[tokio::test]
async fn attraction_is_judged() {
    check(&[
        (
            "default routes",
            |facts| {
                let hop = |interface: &str, dead| NextHop {
                    gateway: None,
                    interface: Some(interface.to_owned()),
                    weight: 1,
                    dead,
                    link_down: false,
                };
                add_route(facts, route(None, Family::Ipv4, "eth1"));
                add_route(
                    facts,
                    Route {
                        interface: None,
                        next_hops: vec![hop("wlan0", false), hop("eth2", false), hop("eth3", true)],
                        ..route(None, Family::Ipv6, "")
                    },
                );
            },
            &[
                "PROBLEM eth-main: there is a default route (IPv4). Traffic to the Internet can bypass WiFi. \
                 `apply eth-main` removes it",
                "PROBLEM eth-switch2: there is a default route (IPv6). Traffic to the Internet can bypass WiFi. \
                 `apply eth-switch2` removes it",
            ],
        ),
        (
            "networks",
            |facts| {
                add_route(facts, route(Some("2001:db8::/48"), Family::Ipv6, "eth3"));
                add_route(facts, route(Some("192.0.0.0/16"), Family::Ipv4, "eth1"));
            },
            &[
                "PROBLEM eth-gateway: there is a route to 2001:db8::/48. `apply eth-gateway` removes it",
                "PROBLEM eth-main: there is a route to 192.0.0.0/16. `apply eth-main` removes it",
            ],
        ),
        (
            "what does not attract anything",
            |facts| {
                let default = || route(None, Family::Ipv4, "eth1");
                add_route(facts, route(Some("192.0.2.128/25"), Family::Ipv4, "eth1"));
                add_route(facts, route(Some("169.254.0.0/16"), Family::Ipv4, "eth1"));
                add_route(facts, Route { dead: true, ..default() });
                add_route(facts, Route { table: 100, ..default() });
                add_route(
                    facts,
                    Route {
                        kind: RouteKind::Unreachable,
                        ..default()
                    },
                );
            },
            &[],
        ),
    ])
    .await;
}

#[tokio::test]
async fn dns_is_judged() {
    fn links(facts: &mut Facts) -> &mut Vec<LinkDns> {
        &mut facts.dns.as_mut().unwrap().links
    }
    fn global(facts: &mut Facts) -> &mut GlobalDns {
        &mut facts.dns.as_mut().unwrap().global
    }
    check(&[
        (
            // The profile is right, so `apply` does nothing about it.
            "ports",
            |facts| links(facts)[0].servers = vec![server("192.0.2.1")],
            &["PROBLEM eth-main: has DNS servers: 192.0.2.1. They are not from its profile. `resolvectl revert \
               eth1` removes them"],
        ),
        (
            "other adapters",
            |facts| links(facts).push(link_dns("eth9", &["192.0.2.53", "192.0.2.54"])),
            &["NOTICE DNS: eth9, which is not in the configuration file, has DNS servers: 192.0.2.53 \
               192.0.2.54. They can be used instead of WiFi's"],
        ),
        (
            "none",
            |facts| links(facts)[2].servers.clear(),
            &["PROBLEM DNS: there are no DNS servers. Names cannot be looked up"],
        ),
        (
            "only those of a port",
            |facts| {
                links(facts)[2].servers.clear();
                links(facts)[0].servers = vec![server("192.0.2.1")];
            },
            &[
                "PROBLEM eth-main: has DNS servers: 192.0.2.1. They are not from its profile. `resolvectl \
                 revert eth1` removes them",
                "PROBLEM DNS: there are no DNS servers. Names cannot be looked up",
            ],
        ),
        (
            "global",
            |facts| {
                links(facts)[2].servers.clear();
                global(facts).servers = vec![server("203.0.113.53")];
            },
            &[],
        ),
        (
            "fallback",
            |facts| {
                links(facts)[2].servers.clear();
                global(facts).fallback_servers = vec![server("203.0.113.53")];
            },
            &["NOTICE DNS: there are only the DNS servers for when there are no others: 203.0.113.53"],
        ),
    ])
    .await;
    let mut facts = good().await;
    links(&mut facts).clear();
    global(&mut facts).servers = vec![server("203.0.113.53")];
    assert!(all_good(&facts).contains(&"DNS: there are DNS servers".to_owned()));
}

#[tokio::test]
async fn profiles_are_judged() {
    type Change = fn(&Fake);
    let cases: [(&str, Change, &[&str]); 9] = [
        (
            // That is not the same as none.
            "not readable",
            |fake| {
                fake.state().named("profile of eth1").unreadable = true;
                fake.store(support::automatic("another", "eth1"));
            },
            &[
                "NOTICE eth-main: its profile \"profile of eth1\" cannot be read, so it is not judged",
            ],
        ),
        (
            "not known",
            |fake| {
                fake.state()
                    .devices
                    .retain(|device| device.interface != "eth1")
            },
            &["PROBLEM eth-main: NetworkManager does not know the adapter"],
        ),
        (
            "not managed",
            |fake| fake.state().device("eth1").managed = false,
            &[
                "PROBLEM eth-main: NetworkManager does not manage the adapter. `nmcli device set eth1 managed yes` \
               changes that",
            ],
        ),
        (
            "in memory",
            |fake| fake.make_generated("profile of eth1"),
            &[
                "NOTICE eth-main: the profile \"profile of eth1\" is lost at a restart. `apply eth-main` stores \
               it",
            ],
        ),
        (
            "wrong",
            |fake| {
                let mut state = fake.state();
                let settings = &mut state.named("profile of eth1").settings;
                settings.set("ipv6.method", "auto").unwrap();
            },
            &[
                "NOTICE eth-main: the profile \"profile of eth1\" should change: ipv6.method. `apply eth-main` \
               does that",
            ],
        ),
        (
            "not applied",
            |fake| {
                let mut state = fake.state();
                let applied = &mut state.device("eth1").applied;
                applied.set("ipv6.method", "auto").unwrap();
            },
            &[
                "NOTICE eth-main: the adapter differs from its profile \"profile of eth1\": ipv6.method. `apply \
               eth-main` brings it back",
            ],
        ),
        (
            "not in use",
            |fake| fake.state().device("eth1").active = None,
            &[
                "PROBLEM eth-main: the profile \"profile of eth1\" is not in use. `apply eth-main` changes that",
            ],
        ),
        (
            "none",
            |fake| {
                let mut state = fake.state();
                state.device("eth1").active = None;
                let for_it = |settings: &Settings| settings.interface() == Some("eth1");
                state.profiles.retain(|profile| !for_it(&profile.settings));
            },
            &["PROBLEM eth-main: there is no profile. `apply eth-main` makes one"],
        ),
        (
            "rival",
            |fake| {
                let mut rival = support::automatic("rival", "eth1");
                rival.set("connection.autoconnect-priority", "5").unwrap();
                fake.store(rival);
            },
            &[
                "NOTICE eth-main: the profile \"rival\" has a higher priority than the one in use, so it is used \
               after a restart",
            ],
        ),
    ];
    for (name, change, wanted) in cases {
        let fake = right();
        change(&fake);
        let mut facts = good().await;
        read_manager(&mut facts, &fake).await;
        assert_eq!(bad(&facts), wanted, "{name}");
    }
}

/// NetworkManager does not use profiles without a link, so there is nothing else to report.
#[tokio::test]
async fn profiles_wait_for_a_link() {
    let fake = right();
    {
        let mut state = fake.state();
        let device = state.device("eth1");
        (device.active, device.carrier) = (None, false);
    }
    let mut facts = good().await;
    read_manager(&mut facts, &fake).await;
    unplug(&mut facts, "eth1");
    let link =
        "PROBLEM eth-main: has no link. Check the cable to the switch, and whether that has power";
    assert_eq!(bad(&facts), [link]);
    let profile = "eth-main: the stored profile is right, for when there is a link";
    assert!(all_good(&facts).contains(&profile.to_owned()));
}

/// What `apply` is said to do, it does.
#[tokio::test]
async fn advice_to_apply_depends_on_the_profile() {
    let fake = right();
    {
        let mut state = fake.state();
        let applied = &mut state.device("eth1").applied;
        applied.set("ipv4.dns", "192.0.2.1").unwrap();
    }
    let mut facts = good().await;
    read_manager(&mut facts, &fake).await;
    facts.dns.as_mut().unwrap().links[0].servers = vec![server("192.0.2.1")];
    assert_eq!(
        bad(&facts),
        [
            "PROBLEM eth-main: has DNS servers: 192.0.2.1. `apply eth-main` removes them",
            "NOTICE eth-main: the adapter differs from its profile \"profile of eth1\": ipv4.dns. `apply \
             eth-main` brings it back",
        ]
    );
    facts.profiles = None;
    assert_eq!(
        bad(&facts),
        [
            "PROBLEM eth-main: has DNS servers: 192.0.2.1. `apply eth-main` removes them if they are from its \
             profile, and `resolvectl revert eth1` if not"
        ]
    );
    facts.profiles = Some(Vec::new());
    let wanted = "PROBLEM eth-main: has DNS servers: 192.0.2.1. They can be from its profile \"profile of \
                  eth1\", which cannot be read";
    assert!(bad(&facts).contains(&wanted.to_owned()));
    // The profile is right, also if the adapter is not.
    let mut facts = good().await;
    adapter_of(&mut facts, "eth1").addresses.clear();
    let wanted = "eth-main: the stored profile is right";
    assert!(all_good(&facts).contains(&wanted.to_owned()));
}

#[tokio::test]
async fn devices_are_judged_by_their_answers() {
    check(&[
        (
            "silent",
            |facts| answer(facts, "198.51.100.1", Some("eth3"), false),
            &["PROBLEM eth-gateway: the gateway does not answer through it. Check that the cable leads to it, \
               and that its address is 198.51.100.1"],
        ),
        (
            "swapped",
            |facts| {
                answer(facts, "192.0.2.1", Some("eth1"), false);
                answer(facts, "192.0.2.1", Some("eth2"), true);
                answer(facts, "192.0.2.10", Some("eth2"), false);
                answer(facts, "192.0.2.10", Some("eth1"), true);
            },
            &[
                "PROBLEM eth-main: the switch does not answer through it. It answers through eth-switch2, so \
                 the cables may be swapped",
                "PROBLEM eth-switch2: the switch2 does not answer through it. It answers through eth-main, so \
                 the cables may be swapped",
            ],
        ),
        (
            "silent everywhere",
            |facts| {
                answer(facts, "192.0.2.1", Some("eth1"), false);
                answer(facts, "192.0.2.1", Some("eth2"), false);
            },
            &["PROBLEM eth-main: the switch does not answer through it. Check that the cable leads to it, and \
               that its address is 192.0.2.1"],
        ),
        (
            "another way",
            |facts| {
                let path = way(ip("198.51.100.1"), "wlan0", Some("203.0.113.1"));
                facts.paths.insert(ip("198.51.100.1"), path);
            },
            &["PROBLEM eth-gateway: packets to the gateway leave through wlan0 instead. `apply eth-gateway` may \
               help"],
        ),
        (
            "no way",
            |facts| {
                let nowhere = PathLookup::Unreachable(Unreachable::NoRoute);
                facts.paths.insert(ip("198.51.100.1"), nowhere);
            },
            &["PROBLEM eth-gateway: there is no way to the gateway. `apply eth-gateway` may help"],
        ),
    ])
    .await;
    // A port that is unplugged leads nowhere, also if another one is in the same network.
    let mut facts = good().await;
    unplug(&mut facts, "eth2");
    let good = all_good(&facts);
    assert!(
        !good.iter().any(|text| text.contains("the switch2")),
        "{good:?}"
    );
}

#[tokio::test]
async fn wifi_is_judged() {
    check(&[
        (
            "backup",
            |facts| link_of(facts, "wlan0").ssid = Some("other network".to_owned()),
            &["NOTICE wlan0: connected to the backup network other network. `wifi use wifi` goes back"],
        ),
        (
            // It has another router.
            "backup, with its own router",
            |facts| {
                link_of(facts, "wlan0").ssid = Some("other network".to_owned());
                let [v4, _] = INTERNET;
                facts.paths.insert(v4, way(v4, "wlan0", Some("203.0.113.9")));
                answer(facts, "203.0.113.1", None, false);
            },
            &["NOTICE wlan0: connected to the backup network other network. `wifi use wifi` goes back"],
        ),
        (
            "another network",
            |facts| link_of(facts, "wlan0").ssid = Some("nonsense".to_owned()),
            &["PROBLEM wlan0: connected to another network, nonsense. `wifi use wifi` goes back"],
        ),
        (
            "another network, with another name",
            |facts| {
                facts.layout.networks.remove(0);
            },
            &["PROBLEM wlan0: connected to another network, network. `wifi use backup-wifi` goes back"],
        ),
        (
            "any network",
            |facts| facts.layout.networks.clear(),
            &[],
        ),
        (
            "weak",
            |facts| link_of(facts, "wlan0").signal_average_dbm = Some(-70),
            &["NOTICE wlan0: the signal is -70 dBm. It should be -67 dBm or more"],
        ),
        (
            "too weak",
            |facts| link_of(facts, "wlan0").signal_average_dbm = Some(-80),
            &["PROBLEM wlan0: the signal is -80 dBm. It should be -67 dBm or more"],
        ),
        (
            "slow",
            |facts| link_of(facts, "wlan0").band = Some(Band::Ghz2),
            &["NOTICE wlan0: uses the slow 2.4 GHz band"],
        ),
        (
            "asleep",
            |facts| wifi_of(facts, "wlan0").power_save = Some(true),
            &["NOTICE wlan0: power saving is on. It can delay packets, so compare `ping` without it. `set` with \
               wifi.powersave=disable turns it off"],
        ),
        (
            "losses",
            |facts| link_of(facts, "wlan0").tx_failed = Some(10),
            &["NOTICE wlan0: 10 of 1000 packets could not be delivered. The connection is bad, or was bad for a \
               while"],
        ),
        (
            "better access point",
            |facts| {
                let points = [(1, -10.0), (2, -41.0), (3, -40.0)];
                let points = points.map(|(last, signal)| access_point(last, signal));
                wifi_of(facts, "wlan0").access_points = Some(points.to_vec());
            },
            &["NOTICE wlan0: 02:00:00:00:00:03 has a better signal, with -40 dBm"],
        ),
        (
            "access points that do not count",
            |facts| {
                let old = AccessPoint {
                    seen_ms_ago: Some(100_000),
                    ..access_point(2, -10.0)
                };
                let slow = AccessPoint {
                    band: Some(Band::Ghz5),
                    ..access_point(3, -10.0)
                };
                let other = AccessPoint {
                    ssid: None,
                    ..access_point(4, -10.0)
                };
                let same = access_point(5, -41.0);
                wifi_of(facts, "wlan0").access_points = Some(vec![old, slow, other, same]);
            },
            &[],
        ),
        (
            "pinned",
            |facts| {
                let settings = facts.applied.get_mut("wlan0").unwrap();
                settings.set("wifi.channel", "36").unwrap();
            },
            &["NOTICE wlan0: wifi.channel is 36, so it does not use other access points"],
        ),
    ])
    .await;
}

/// Without WiFi, packets leave through no adapter.
fn without_internet(facts: &mut Facts) {
    for path in facts.paths.values_mut() {
        if path
            .path()
            .is_some_and(|path| path.interface.as_deref() == Some("wlan0"))
        {
            *path = PathLookup::Unreachable(Unreachable::NoRoute);
        }
    }
    answer(facts, "203.0.113.1", None, false);
}

#[tokio::test]
async fn missing_wifi_is_reported_once() {
    const NO_INTERNET: [&str; 2] = [
        "PROBLEM Internet: there is no way to it with IPv4",
        "NOTICE Internet: there is no way to it with IPv6",
    ];
    let cases: [(&str, Change, &str); 5] = [
        (
            "not connected",
            |_| {},
            "PROBLEM WiFi: wlan0 is not connected. `wifi list` shows what is there, and `wifi use` joins a \
             network",
        ),
        (
            "off",
            |facts| facts.overview.as_mut().unwrap().wifi_enabled = false,
            "PROBLEM WiFi: it is turned off. `wifi on` turns it on",
        ),
        (
            "off by a switch",
            |facts| {
                let overview = facts.overview.as_mut().unwrap();
                (overview.wifi_enabled, overview.wifi_hardware_enabled) = (false, false);
            },
            "PROBLEM WiFi: it is turned off by a switch or key of this computer, or by `rfkill`",
        ),
        (
            "no adapter",
            remove_wifi,
            "PROBLEM WiFi: there is no WiFi adapter. Check that it is plugged in, and its driver",
        ),
        (
            "two adapters",
            |facts| {
                let second = wifi("wlan1", InterfaceKind::Station, None);
                facts.wifi.as_mut().unwrap().extend([second]);
            },
            "PROBLEM WiFi: wlan0, wlan1 are not connected. `wifi list` shows what is there, and `wifi use` joins \
             a network",
        ),
    ];
    for (name, change, wanted) in cases {
        let mut facts = good().await;
        wifi_of(&mut facts, "wlan0").link = Some(None);
        without_internet(&mut facts);
        change(&mut facts);
        assert_eq!(
            bad(&facts),
            [wanted, NO_INTERNET[0], NO_INTERNET[1]],
            "{name}"
        );
        // It is not a problem if WiFi is not wanted.
        facts.layout.networks.clear();
        let problem = format!("NOTICE {}", wanted.trim_start_matches("PROBLEM "));
        match name {
            "off" | "off by a switch" => assert_eq!(bad(&facts)[1], problem),
            "no adapter" => assert_eq!(bad(&facts), NO_INTERNET),
            _ => assert_eq!(bad(&facts)[0], wanted),
        }
    }
}

#[tokio::test]
async fn only_stations_are_judged() {
    check(&[
        (
            "monitor and access point",
            |facts| {
                let wifi = [
                    wifi("mon0", InterfaceKind::Monitor, None),
                    wifi("ap0", InterfaceKind::AccessPoint, None),
                ];
                facts.wifi.as_mut().unwrap().extend(wifi);
            },
            &[],
        ),
        (
            "an idle one",
            |facts| {
                let idle = wifi("wlan1", InterfaceKind::Station, None);
                facts.wifi.as_mut().unwrap().extend([idle]);
            },
            &[],
        ),
        (
            "one that is not known",
            |facts| {
                let (name, mut unknown) = wifi("wlan1", InterfaceKind::Station, None);
                unknown.link = None;
                wifi_of(facts, "wlan0").link = Some(None);
                facts.wifi.as_mut().unwrap().insert(name, unknown);
            },
            &[],
        ),
        (
            "only a monitor",
            |facts| {
                remove_wifi(facts);
                let monitor = wifi("mon0", InterfaceKind::Monitor, None);
                facts.wifi = Some(BTreeMap::from([monitor]));
                without_internet(facts);
            },
            &[
                "PROBLEM WiFi: there is no WiFi adapter. Check that it is plugged in, and its driver",
                "PROBLEM Internet: there is no way to it with IPv4",
                "NOTICE Internet: there is no way to it with IPv6",
            ],
        ),
    ])
    .await;
}

fn internet_through(facts: &mut Facts, interface: &str, table: u32) {
    for address in INTERNET {
        let PathLookup::Reachable(mut path) = way(address, interface, None) else {
            panic!("there is a way");
        };
        path.table = Some(table);
        facts.paths.insert(address, PathLookup::Reachable(path));
    }
}

#[tokio::test]
async fn the_way_to_the_internet_is_judged() {
    check(&[
        (
            // Routes are not all that decides.
            "a VPN",
            |facts| {
                add_adapter(
                    facts,
                    adapter("wg0", AdapterKind::Virtual("wireguard".to_owned()), &[]),
                );
                internet_through(facts, "wg0", 51_820);
            },
            &[
                "PROBLEM Internet: IPv4 packets to it leave through wg0, as table 51820 says, and not the main \
                 one. They should use WiFi, so that measurements are about WiFi",
                "PROBLEM Internet: IPv6 packets to it leave through wg0, as table 51820 says, and not the main \
                 one. They should use WiFi, so that measurements are about WiFi",
            ],
        ),
        (
            "a cable",
            |facts| {
                let [v4, _] = INTERNET;
                facts.paths.insert(v4, way(v4, "eth9", Some("203.0.113.1")));
                let router = ip("203.0.113.1");
                facts.paths.insert(router, way(router, "eth9", None));
            },
            &[
                "PROBLEM Internet: IPv4 packets to it leave through eth9. They should use WiFi, so that \
                 measurements are about WiFi",
                "PROBLEM Internet: packets to the router leave through eth9. They should use WiFi, so that \
                 measurements are about WiFi",
            ],
        ),
        (
            "a monitor",
            |facts| {
                let monitor = wifi("mon0", InterfaceKind::Monitor, None);
                facts.wifi.as_mut().unwrap().extend([monitor]);
                let [_, v6] = INTERNET;
                facts.paths.insert(v6, way(v6, "mon0", None));
            },
            &["PROBLEM Internet: IPv6 packets to it leave through mon0. They should use WiFi, so that \
               measurements are about WiFi"],
        ),
        (
            "a cable, without any WiFi adapter",
            |facts| {
                remove_wifi(facts);
                internet_through(facts, "eth9", MAIN_TABLE);
                let router = ip("203.0.113.1");
                facts.paths.insert(router, way(router, "eth9", None));
            },
            &[
                "PROBLEM WiFi: there is no WiFi adapter. Check that it is plugged in, and its driver",
                "PROBLEM Internet: IPv4 packets to it leave through eth9. They should use WiFi, so that \
                 measurements are about WiFi",
                "PROBLEM Internet: IPv6 packets to it leave through eth9. They should use WiFi, so that \
                 measurements are about WiFi",
                "PROBLEM Internet: packets to the router leave through eth9. They should use WiFi, so that \
                 measurements are about WiFi",
            ],
        ),
        (
            "another router",
            |facts| {
                let [v4, _] = INTERNET;
                facts.paths.insert(v4, way(v4, "wlan0", Some("203.0.113.9")));
                // Nothing else is to be expected then.
                answer(facts, "203.0.113.1", None, false);
            },
            &["PROBLEM Internet: the router is 203.0.113.9. It should be 203.0.113.1"],
        ),
        (
            "a silent router",
            |facts| answer(facts, "203.0.113.1", None, false),
            &["PROBLEM Internet: the router, 203.0.113.1, does not answer. Check the address, and WiFi"],
        ),
    ])
    .await;
    // Nothing else that is said must contradict it.
    for (interface, not_good) in [
        ("wg0", "routes: no adapter that is not in"),
        ("eth1", "eth-main: no routes in"),
    ] {
        let mut facts = good().await;
        internet_through(&mut facts, interface, 100);
        assert_eq!(bad(&facts).len(), 2);
        let said = all_good(&facts);
        let contradicts = |text: &String| text.starts_with(not_good);
        assert!(!said.iter().any(contradicts), "{said:?}");
        let others = said
            .iter()
            .filter(|text| text.contains("in the main table"));
        assert_eq!(others.count(), 3, "{said:?}");
    }
    // Without nl80211, the kernel still says which adapters are for WiFi.
    let mut facts = good().await;
    facts.wifi = None;
    internet_through(&mut facts, "eth9", MAIN_TABLE);
    assert_eq!(bad(&facts).len(), 2);
    // A computer without WiFi, whose layout has none either.
    facts.layout.networks.clear();
    remove_wifi(&mut facts);
    assert_eq!(bad(&facts), [""; 0]);
    let wanted = "Internet: IPv4 packets to it leave through eth9";
    assert!(all_good(&facts).contains(&wanted.to_owned()));
}

#[tokio::test]
async fn other_adapters_are_judged() {
    check(&[
        (
            "default routes",
            |facts| {
                add_route(
                    facts,
                    Route {
                        metric: Some(700),
                        ..route(None, Family::Ipv4, "eth9")
                    },
                );
                add_route(facts, route(None, Family::Ipv6, "eth9"));
            },
            &[
                "NOTICE routes: there is a default route (IPv4) through eth9, which is not in the configuration \
                 file. Traffic can use it instead of WiFi",
                "NOTICE routes: there is a default route (IPv6) through eth9, which is not in the configuration \
                 file. Traffic can use it instead of WiFi",
            ],
        ),
        (
            "halves of the Internet",
            |facts| {
                add_route(facts, route(Some("0.0.0.0/1"), Family::Ipv4, "tun0"));
                add_route(facts, route(Some("2000::/3"), Family::Ipv6, "tun0"));
            },
            &[
                "NOTICE routes: there is a route to 0.0.0.0/1 through tun0, which is not in the configuration \
                 file. Traffic can use it instead of WiFi",
                "NOTICE routes: there is a route to 2000::/3 through tun0, which is not in the configuration \
                 file. Traffic can use it instead of WiFi",
            ],
        ),
        (
            "announced networks",
            |facts| {
                add_route(
                    facts,
                    Route {
                        protocol: RouteProtocol::Ra,
                        ..route(Some("2001:db8::/48"), Family::Ipv6, "eth9")
                    },
                );
            },
            &["NOTICE routes: there is a route to 2001:db8::/48, which its network announced, through eth9, which \
               is not in the configuration file. Traffic can use it instead of WiFi"],
        ),
        (
            "what is no way to the Internet",
            |facts| {
                let default = || route(None, Family::Ipv4, "eth9");
                // Virtual machines have networks of their own.
                add_route(facts, route(Some("198.51.100.128/25"), Family::Ipv4, "virbr0"));
                add_route(facts, Route { dead: true, ..default() });
                add_route(facts, Route { table: 100, ..default() });
                add_route(
                    facts,
                    Route {
                        kind: RouteKind::Unreachable,
                        ..default()
                    },
                );
                add_route(
                    facts,
                    Route {
                        protocol: RouteProtocol::Ra,
                        ..route(Some("fe80::/64"), Family::Ipv6, "eth9")
                    },
                );
            },
            &[],
        ),
    ])
    .await;
}

#[tokio::test]
async fn rules_are_judged() {
    check(&[(
        "a VPN",
        |facts| {
            let vpn = Rule {
                inverted: true,
                mark: Some(0xca6c),
                ..rule(Family::Ipv4, 5209, 51_820)
            };
            facts.rules.as_mut().unwrap().push(vpn);
        },
        &["NOTICE routes: rule 5209 can send traffic another way: all IPv4 packets but those with the mark \
           0xca6c: table 51820"],
    )])
    .await;
}

#[tokio::test]
async fn overlaps_are_reported_once() {
    check(&[
        (
            "stable and temporary addresses",
            |facts| {
                let addresses = ["2001:db8::9/64", "2001:db8::a/64"];
                adapter_of(facts, "wlan0")
                    .addresses
                    .push(address("2001:db8::3/64"));
                add_adapter(facts, adapter("eth9", AdapterKind::Ethernet, &addresses));
            },
            &["PROBLEM networks: wlan0 and eth9 are both in 2001:db8::/64. Traffic uses only one of them"],
        ),
        (
            "single addresses",
            |facts| {
                let addresses = ["192.0.2.9/32", "2001:db8::9/128"];
                let kind = AdapterKind::Virtual("tun".to_owned());
                add_adapter(facts, adapter("tun0", kind, &addresses));
            },
            &[],
        ),
        (
            "one adapter twice",
            |facts| {
                let addresses = ["2001:db8:5::1/64", "2001:db8:5::2/64"];
                add_adapter(facts, adapter("eth9", AdapterKind::Ethernet, &addresses));
            },
            &[],
        ),
    ])
    .await;
}
