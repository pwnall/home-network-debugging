//! What commands print.

use std::collections::BTreeMap;

use anyhow::Result;
use host_network::ethernet::{DriverInfo, EthernetLink};
use host_network::facts::{Facts, INTERNET, WifiFacts};
use host_network::health::{Finding, Severity};
use host_network::kernel::{
    Adapter, Address, MAIN_TABLE, Neighbor, NextHop, PathLookup, Route, RouteKind, RoutePreference,
    Rule,
};
use host_network::manager::{Applied, Device, Profile};
use host_network::profile::{PROPERTIES, Property, PropertyDiff};
use host_network::resolver::{
    DnsServer, DnsState, GlobalDns, LinkDns, Lookup, MdnsBrowse, MdnsService, SearchDomain,
};
use host_network::snapshot::SnapshotDiff;
use host_network::trace::Hop;
use host_network::wifi::{AccessPoint, Rate, WifiLink, printable_ssid};
use serde::Serialize;
use serde_json::json;

use super::output::{clean, json, list, note, out, pairs, table, tell, text, unit, yes};
use super::session::Outcome;

/// The name of a variant without a name for people.
fn word(value: &impl Serialize) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(name)) => name.replace('_', " "),
        _ => "unknown".to_owned(),
    }
}

fn mbps(value: f64) -> String {
    format!("{value:.0} Mbps")
}

/// Says what is not known.
fn not_read(errors: &[String]) {
    for error in errors {
        note!("Not read: {error}.");
    }
}

pub fn properties(as_json: bool) -> Result<()> {
    if as_json {
        let list = PROPERTIES.iter().map(|property| {
            json!({ "name": property.name, "about": property.about, "values": property.values() })
        });
        return json(&list.collect::<Vec<_>>());
    }
    let row = |property: &Property| {
        vec![
            property.name.to_owned(),
            property.about.to_owned(),
            property.values(),
        ]
    };
    table(&["name", "about", "values"], PROPERTIES.iter().map(row))
}

fn addresses(adapter: &Adapter) -> String {
    let shown = |address: &&Address| !address.temporary && !address.deprecated;
    let shown = adapter.addresses.iter().filter(shown);
    list(shown.map(|address| address.cidr), " ")
}

fn speed(facts: &Facts, interface: &str) -> String {
    if let Some(wifi) = facts.wifi.as_ref().and_then(|wifi| wifi.get(interface)) {
        let rate = wifi.connection().and_then(|link| link.tx.as_ref());
        return text(rate.map(|rate| mbps(rate.mbps)));
    }
    let cable = facts.cables.get(interface);
    unit(cable.and_then(|cable| cable.speed_mbps), "Mbps")
}

fn link_state(adapter: &Adapter) -> &'static str {
    match (adapter.up, adapter.carrier) {
        (false, _) => "off",
        (_, false) => "down",
        (_, true) => "up",
    }
}

pub fn status(facts: &Facts, as_json: bool) -> Result<()> {
    if as_json {
        return json(&json!({
            "overview": facts.overview,
            "adapters": facts.adapters,
            "devices": facts.devices,
            "cables": facts.cables,
            "wifi": wifi_json(facts),
            "dns": facts.dns,
            "default_routes": facts.routes.as_ref().map(|routes| default_routes(routes)),
            "rules": facts.rules,
            "paths": facts.paths,
            "unreadable_profiles": facts.unreadable_profiles,
            "unread": facts.unread,
        }));
    }
    if let Some(adapters) = &facts.adapters {
        status_table(facts, adapters)?;
        out!("");
    }
    if let Some(overview) = &facts.overview {
        out!("Internet: {} ({})", overview.connectivity, overview.state);
    }
    for (address, family) in INTERNET.iter().zip(["IPv4", "IPv6"]) {
        if let Some(lookup) = facts.paths.get(address) {
            out!("{family} to the Internet: {}", path_line(lookup));
        }
    }
    for route in default_routes(facts.routes.as_deref().unwrap_or_default()) {
        out!("route: {}", route_line(route));
    }
    for rule in facts.rules.iter().flatten() {
        if !rule.is_usual() {
            out!("rule {}: {rule}", rule.priority);
        }
    }
    for (name, wifi) in facts.wifi.iter().flatten() {
        if let Some(link) = wifi.connection() {
            out!("{name}: {}", wifi_line(link));
        }
    }
    if facts.unreadable_profiles > 0 {
        let count = facts.unreadable_profiles;
        note!("Not read: {count} profiles, as this user may not read them.");
    }
    not_read(&facts.unread);
    Ok(())
}

fn status_table(facts: &Facts, adapters: &[Adapter]) -> Result<()> {
    let is_shown = |adapter: &&Adapter| {
        let known = facts.device(&adapter.name);
        known.is_none_or(|device| !matches!(device.kind.as_str(), "loopback" | "wifi-p2p"))
    };
    let row = |adapter: &Adapter| {
        let device = facts.device(&adapter.name);
        let role = facts.layout.port(&adapter.name);
        let profile = device.and_then(|device| device.active.as_ref());
        vec![
            adapter.name.clone(),
            adapter.kind.to_string(),
            text(role.map(|port| &port.role)),
            link_state(adapter).to_owned(),
            speed(facts, &adapter.name),
            text(profile.map(|profile| clean(&profile.id))),
            addresses(adapter),
        ]
    };
    let header = [
        "adapter",
        "kind",
        "role",
        "link",
        "speed",
        "profile",
        "addresses",
    ];
    table(&header, adapters.iter().filter(is_shown).map(row))
}

/// The default routes in the main table that can be used.
fn default_routes(routes: &[Route]) -> Vec<&Route> {
    let is_default = |route: &&Route| {
        route.to.is_none()
            && route.table == MAIN_TABLE
            && route.kind == RouteKind::Unicast
            && !route.dead
    };
    routes.iter().filter(is_default).collect()
}

fn wifi_json(facts: &Facts) -> serde_json::Value {
    let Some(wifi) = &facts.wifi else {
        return serde_json::Value::Null;
    };
    let list = wifi.iter().map(|(name, wifi)| {
        let value = json!({
            "interface": wifi.interface,
            "connected": wifi.link.as_ref().map(Option::is_some),
            "link": wifi.connection(),
            "power_save": wifi.power_save,
            "access_points": wifi.access_points,
        });
        (name.clone(), value)
    });
    serde_json::Value::Object(list.collect())
}

fn wifi_line(link: &WifiLink) -> String {
    let parts = [
        printable_ssid(link.ssid.as_deref().unwrap_or_default()),
        link.bssid.to_string(),
        text(link.channel.map(|channel| format!("channel {channel}"))),
        unit(link.frequency_mhz, "MHz"),
        text(link.width_mhz.map(|width| format!("{width} MHz wide"))),
        unit(link.signal_average_dbm.or(link.signal_dbm), "dBm"),
    ];
    list(parts.iter().filter(|part| !part.is_empty()), ", ")
}

pub fn findings(findings: &[Finding], all: bool, as_json: bool) -> Result<()> {
    let shown: Vec<_> = findings
        .iter()
        .filter(|finding| all || as_json || finding.severity > Severity::Good)
        .collect();
    if as_json {
        return json(&shown);
    }
    let width = shown
        .iter()
        .map(|finding| finding.area.chars().count())
        .max();
    let width = width.unwrap_or_default();
    for finding in &shown {
        let severity = match finding.severity {
            Severity::Good => "good",
            Severity::Notice => "NOTICE",
            Severity::Problem => "PROBLEM",
        };
        out!("{severity:<7}  {:<width$}  {}", finding.area, finding.text);
    }
    let good = findings.len() - shown.len();
    if good > 0 {
        out!("{good} checks are good. --all lists them.");
    }
    Ok(())
}

/// Everything about an adapter. `facts` say what could not be read.
pub fn adapter(
    facts: &Facts,
    interface: &str,
    driver: Option<&DriverInfo>,
    as_json: bool,
) -> Result<()> {
    let adapter = facts.adapter(interface);
    let device = facts.device(interface);
    let cable = facts.cables.get(interface);
    let wifi = facts.wifi.as_ref().and_then(|wifi| wifi.get(interface));
    let dns = facts.dns.as_ref().and_then(|dns| {
        let mut links = dns.links.iter();
        links.find(|link| link.interface.as_deref() == Some(interface))
    });
    let routes = facts.routes.as_ref().map(|routes| {
        let is_it = |name: &Option<String>| name.as_deref() == Some(interface);
        let uses = |route: &&Route| {
            let mut hops = route.next_hops.iter();
            is_it(&route.interface) || hops.any(|hop| is_it(&hop.interface))
        };
        let main = routes.iter().filter(|route| route.table == MAIN_TABLE);
        main.filter(uses).collect::<Vec<_>>()
    });
    if as_json {
        return json(&json!({
            "adapter": adapter,
            "device": device,
            "cable": cable,
            "driver": driver,
            "wifi": wifi.and_then(WifiFacts::connection),
            "power_save": wifi.and_then(|wifi| wifi.power_save),
            "dns": dns,
            "routes": routes,
            "settings": facts.applied.get(interface).map(host_network::Settings::list),
            "unread": facts.unread,
        }));
    }
    if let Some(adapter) = adapter {
        show_adapter(adapter)?;
    }
    if let Some(device) = device {
        show_device(device)?;
    }
    if let Some(driver) = driver {
        pairs(&[
            ("driver", text(driver.driver.as_ref())),
            ("driver version", text(driver.version.as_ref())),
            ("firmware", text(driver.firmware.as_ref())),
        ])?;
    }
    if let Some(cable) = cable {
        show_cable(cable)?;
    }
    if let Some(wifi) = wifi {
        show_wifi(wifi)?;
    }
    if let Some(dns) = dns {
        out!("DNS: {}", link_dns(dns));
    }
    for route in routes.into_iter().flatten() {
        out!("route: {}", route_line(route));
    }
    if let Some(settings) = facts.applied.get(interface) {
        out!("");
        out!("Settings:");
        for (name, value) in settings.list() {
            out!("  {name} = {}", clean(&value));
        }
    }
    not_read(&facts.unread);
    Ok(())
}

fn show_adapter(adapter: &Adapter) -> Result<()> {
    let hardware = adapter.device.as_ref();
    let permanent = adapter.permanent_mac;
    pairs(&[
        ("adapter", adapter.name.clone()),
        ("other names", adapter.alternative_names.join(" ")),
        ("kind", adapter.kind.to_string()),
        ("MAC", text(adapter.mac)),
        (
            "permanent MAC",
            text(permanent.filter(|mac| Some(*mac) != adapter.mac)),
        ),
        (
            "product",
            clean(&text(hardware.and_then(|device| device.product.as_ref()))),
        ),
        ("bus", text(hardware.and_then(|device| device.bus.as_ref()))),
        (
            "USB",
            unit(hardware.and_then(|device| device.usb_speed_mbps), "Mbps"),
        ),
        ("MTU", text(adapter.mtu)),
        ("state", adapter.state.clone()),
        ("link", link_state(adapter).to_owned()),
        ("link changes", text(adapter.carrier_changes)),
    ])?;
    for address in &adapter.addresses {
        out!("address: {}", address_line(address));
    }
    if let Some(counters) = &adapter.counters {
        out!(
            "received: {} packets, {} bytes, {} broken, {} dropped, {} missed",
            counters.rx_packets,
            counters.rx_bytes,
            counters.rx_errors,
            counters.rx_dropped,
            counters.rx_missed
        );
        out!(
            "sent: {} packets, {} bytes, {} failed, {} dropped",
            counters.tx_packets,
            counters.tx_bytes,
            counters.tx_errors,
            counters.tx_dropped
        );
    }
    Ok(())
}

fn address_line(address: &Address) -> String {
    let mut parts = vec![address.cidr.to_string()];
    let notes = [
        (address.dynamic, "dynamic"),
        (address.temporary, "temporary"),
        (address.deprecated, "deprecated"),
        (address.tentative, "tentative"),
        (address.duplicate, "DUPLICATE"),
    ];
    let notes = notes.iter().filter(|(is, _)| *is);
    parts.extend(notes.map(|(_, note)| (*note).to_owned()));
    let valid = address.valid_for_seconds;
    parts.extend(valid.map(|seconds| format!("valid for {seconds} s")));
    parts.join(", ")
}

fn show_device(device: &Device) -> Result<()> {
    let mut state = device.state.name().to_owned();
    if !device.reason.is_empty() {
        state = format!("{state}: {}", device.reason);
    }
    let profile = device.active.as_ref();
    pairs(&[
        ("NetworkManager", state),
        ("profile", text(profile.map(|active| clean(&active.id)))),
        ("managed", yes(device.managed).to_owned()),
        ("Internet IPv4", device.connectivity4.to_owned()),
        ("Internet IPv6", device.connectivity6.to_owned()),
    ])?;
    for (name, value) in &device.dhcp4 {
        out!("DHCP {name}: {}", clean(value));
    }
    Ok(())
}

fn show_cable(cable: &EthernetLink) -> Result<()> {
    let eee = cable.eee.as_ref().map(|eee| {
        let enabled = if eee.enabled { "enabled" } else { "disabled" };
        let active = if eee.active { "active" } else { "not active" };
        format!("{enabled}, {active}")
    });
    let pause = cable.pause;
    let pause = pause.map(|pause| format!("receive {}, send {}", yes(pause.rx), yes(pause.tx)));
    pairs(&[
        ("speed", unit(cable.speed_mbps, "Mbps")),
        ("duplex", text(cable.duplex)),
        ("negotiated", text(cable.autonegotiation.map(yes))),
        ("port", text(cable.port.as_ref())),
        ("offered", cable.advertised.join(" ")),
        ("offered by the other end", cable.partner.join(" ")),
        ("Energy Efficient Ethernet", text(eee)),
        ("flow control", text(pause)),
    ])?;
    not_read(&cable.unread);
    Ok(())
}

fn rate(rate: &Rate) -> String {
    let parts = [
        Some(mbps(rate.mbps)),
        Some(rate.generation.to_string()),
        rate.mcs.map(|mcs| format!("MCS {mcs}")),
        rate.streams.map(|streams| format!("{streams} streams")),
        rate.width_mhz.map(|width| format!("{width} MHz")),
    ];
    list(parts.into_iter().flatten(), ", ")
}

fn show_wifi(wifi: &WifiFacts) -> Result<()> {
    match &wifi.link {
        Some(Some(link)) => show_link(link, wifi.power_save),
        Some(None) => {
            out!("{} is not connected.", wifi.interface.name);
            Ok(())
        }
        None => {
            out!(
                "It is not known whether {} is connected.",
                wifi.interface.name
            );
            Ok(())
        }
    }
}

fn show_link(link: &WifiLink, power_save: Option<bool>) -> Result<()> {
    pairs(&[
        (
            "network",
            printable_ssid(link.ssid.as_deref().unwrap_or_default()),
        ),
        ("access point", link.bssid.to_string()),
        ("frequency", unit(link.frequency_mhz, "MHz")),
        ("channel", text(link.channel)),
        ("width", unit(link.width_mhz, "MHz")),
        ("signal", unit(link.signal_dbm, "dBm")),
        ("average signal", unit(link.signal_average_dbm, "dBm")),
        ("beacon signal", unit(link.beacon_signal_average_dbm, "dBm")),
        ("sends at", text(link.tx.as_ref().map(rate))),
        ("receives at", text(link.rx.as_ref().map(rate))),
        ("connected for", unit(link.connected_for_seconds, "s")),
        ("sent", text(link.tx_packets)),
        ("sent again", text(link.tx_retries)),
        ("not delivered", text(link.tx_failed)),
        ("received", text(link.rx_packets)),
        ("dropped", text(link.rx_dropped)),
        ("beacons lost", text(link.beacon_loss)),
        ("power saving", text(power_save.map(yes))),
    ])
}

/// The WiFi connections. Returns whether they are known.
pub fn wifi_status(facts: &Facts, as_json: bool) -> Result<bool> {
    let known = wifi_is_known(facts);
    if as_json {
        json(&json!({ "adapters": wifi_json(facts), "unread": facts.unread }))?;
        return Ok(known);
    }
    match &facts.wifi {
        None => out!("It is not known whether this computer has WiFi."),
        Some(wifi) if wifi.is_empty() => out!("This computer has no WiFi."),
        Some(_) => {}
    }
    for wifi in facts.wifi.iter().flat_map(|wifi| wifi.values()) {
        show_wifi(wifi)?;
    }
    not_read(&facts.unread);
    Ok(known)
}

fn wifi_is_known(facts: &Facts) -> bool {
    let wifi = facts.wifi.as_ref();
    wifi.is_some_and(|wifi| wifi.values().all(|one| one.link.is_some()))
}

pub fn access_points(points: &[AccessPoint], as_json: bool) -> Result<()> {
    if as_json {
        return json(&points);
    }
    let mut points: Vec<_> = points.iter().collect();
    points.sort_by(|a, b| {
        let signal = |point: &AccessPoint| point.signal_dbm.unwrap_or(f64::MIN);
        signal(b).total_cmp(&signal(a))
    });
    let row = |point: &AccessPoint| {
        let network = point.ssid.as_deref();
        let load = point.channel_utilization_percent;
        vec![
            if point.associated { "*" } else { "" }.to_owned(),
            point.bssid.to_string(),
            network.map_or_else(|| "(hidden)".to_owned(), printable_ssid),
            text(point.band),
            text(point.channel),
            text(point.width_mhz),
            text(point.signal_dbm.map(|dbm| format!("{dbm:.0}"))),
            text(load.map(|percent| format!("{percent:.0}%"))),
            text(point.stations),
            text(point.generation),
            point.security.join(" "),
            unit(point.seen_ms_ago.map(|ms| ms / 1000), "s"),
        ]
    };
    table(
        &[
            "",
            "access point",
            "network",
            "band",
            "channel",
            "MHz",
            "dBm",
            "busy",
            "clients",
            "generation",
            "security",
            "age",
        ],
        points.into_iter().map(row),
    )
}

pub fn counters(
    counters: &BTreeMap<String, u64>,
    unread: Option<&str>,
    as_json: bool,
) -> Result<()> {
    if as_json {
        json(counters)?;
    } else {
        let width = counters.keys().map(String::len).max().unwrap_or_default();
        for (name, value) in counters.iter().filter(|(_, value)| **value > 0) {
            out!("{name:<width$}  {value}");
        }
        let zero = counters.values().filter(|value| **value == 0).count();
        out!("{zero} others are zero.");
    }
    if let Some(error) = unread {
        note!("Not read: {error}.");
    }
    Ok(())
}

/// A route, with all that decides whether it is used.
pub fn route_line(route: &Route) -> String {
    let to = match route.to {
        Some(to) => to.to_string(),
        None => format!("default ({})", route.family),
    };
    let from = route.from.map(|from| format!(" from {from}"));
    let hops = route
        .next_hops
        .iter()
        .map(|hop| format!(" [{}]", hop_line(hop)));
    let way = format!(
        "{to}{}{}{}",
        text(from),
        way(route.gateway.as_ref(), route.interface.as_deref()),
        list(hops, "")
    );
    let preference = route
        .preference
        .filter(|preference| *preference != RoutePreference::Medium);
    let parts = [
        Some(way),
        route.source.map(|source| format!("source {source}")),
        route.metric.map(|metric| format!("metric {metric}")),
        preference.map(|preference| format!("preference {preference}")),
        route.mtu.map(|mtu| format!("MTU {mtu}")),
        Some(route.protocol.to_string()),
        (route.kind != RouteKind::Unicast).then(|| route.kind.to_string()),
        route.dead.then(|| "DEAD".to_owned()),
        (route.link_down && !route.dead).then(|| "NO LINK".to_owned()),
    ];
    list(parts.into_iter().flatten(), ", ")
}

fn way(gateway: Option<&std::net::IpAddr>, interface: Option<&str>) -> String {
    let gateway = gateway.map(|gateway| format!(" via {gateway}"));
    let interface = interface.map(|interface| format!(" through {interface}"));
    format!("{}{}", text(gateway), text(interface))
}

fn hop_line(hop: &NextHop) -> String {
    let way = way(hop.gateway.as_ref(), hop.interface.as_deref());
    let parts = [
        Some(way.trim_start().to_owned()),
        (hop.weight != 1).then(|| format!("weight {}", hop.weight)),
        hop.dead.then(|| "DEAD".to_owned()),
        (hop.link_down && !hop.dead).then(|| "NO LINK".to_owned()),
    ];
    list(parts.into_iter().flatten(), ", ")
}

pub fn routes(routes: &[Route], rules: &[Rule], all: bool, as_json: bool) -> Result<()> {
    let shown: Vec<_> = routes
        .iter()
        .filter(|route| all || route.table == MAIN_TABLE)
        .collect();
    if as_json {
        return json(&json!({ "routes": shown, "rules": rules }));
    }
    for route in shown {
        if all {
            out!("table {}: {}", route.table, route_line(route));
        } else {
            out!("{}", route_line(route));
        }
    }
    // Others can be used instead of the main table.
    for rule in rules.iter().filter(|rule| all || !rule.is_usual()) {
        out!("rule {}: {rule}", rule.priority);
    }
    Ok(())
}

fn path_line(lookup: &PathLookup) -> String {
    let Some(path) = lookup.path() else {
        return match lookup {
            PathLookup::Unreachable(why) => format!("no way, {why}"),
            _ => "no way".to_owned(),
        };
    };
    let parts = [
        path.interface
            .as_ref()
            .map(|name| format!("through {name}")),
        path.gateway.map(|gateway| format!("router {gateway}")),
        path.source.map(|source| format!("source {source}")),
        path.table
            .filter(|table| *table != MAIN_TABLE)
            .map(|table| format!("table {table}")),
    ];
    list(parts.into_iter().flatten(), ", ")
}

pub fn path(lookup: &PathLookup, as_json: bool) -> Result<()> {
    if as_json {
        return json(lookup);
    }
    match lookup {
        PathLookup::Reachable(path) => {
            pairs(&[
                ("adapter", text(path.interface.as_ref())),
                ("router", text(path.gateway)),
                ("source", text(path.source)),
                ("table", text(path.table)),
                ("MTU", text(path.mtu)),
            ])?;
            if path.is_guess() {
                out!("There is no route. The kernel guesses that the address is on this network.");
            }
        }
        PathLookup::Unreachable(why) => out!("There is no way: {why}."),
        _ => out!("There is no way."),
    }
    Ok(())
}

pub fn neighbors(neighbors: &[Neighbor], as_json: bool) -> Result<()> {
    if as_json {
        return json(&neighbors);
    }
    let row = |neighbor: &Neighbor| {
        vec![
            neighbor.address.to_string(),
            text(neighbor.mac),
            neighbor.interface.clone(),
            neighbor.state.to_string(),
            if neighbor.router { "router" } else { "" }.to_owned(),
        ]
    };
    let header = ["address", "MAC", "adapter", "state", ""];
    table(&header, neighbors.iter().map(row))
}

pub fn dns(state: &DnsState, as_json: bool) -> Result<()> {
    if as_json {
        return json(state);
    }
    if let Some(mode) = &state.mode {
        out!("/etc/resolv.conf: {mode}");
    }
    for line in global_dns(&state.global) {
        out!("{line}");
    }
    for link in &state.links {
        let name = link.interface.as_deref().unwrap_or("?");
        out!("{name}: {}", link_dns(link));
    }
    not_read(&state.unread);
    Ok(())
}

/// The servers that are not those of one adapter.
fn global_dns(global: &GlobalDns) -> Vec<String> {
    let mut lines = Vec::new();
    // The current server can be of either kind.
    let used = |servers: &[DnsServer]| {
        let current = global.current_server.as_ref();
        current.filter(|server| servers.contains(server)).cloned()
    };
    if !global.servers.is_empty() {
        let servers = servers(&global.servers, used(&global.servers).as_ref());
        lines.push(format!(
            "all adapters: {servers}{}",
            domains(&global.domains)
        ));
    }
    if !global.fallback_servers.is_empty() {
        let fallback = &global.fallback_servers;
        let servers = servers(fallback, used(fallback).as_ref());
        lines.push(format!("if there are no others: {servers}"));
    }
    lines
}

fn link_dns(link: &LinkDns) -> String {
    let all = if link.default_route == Some(true) {
        ", for all names"
    } else {
        ""
    };
    let servers = servers(&link.servers, link.current_server.as_ref());
    format!("{servers}{}{all}", domains(&link.domains))
}

/// The servers, and which one is in use if there are several.
fn servers(servers: &[DnsServer], current: Option<&DnsServer>) -> String {
    match (servers, current) {
        ([], _) => "no servers".to_owned(),
        ([_, _, ..], Some(current)) => {
            format!("{}, {current} is in use", list(servers, " "))
        }
        _ => list(servers, " "),
    }
}

fn domains(domains: &[SearchDomain]) -> String {
    if domains.is_empty() {
        return String::new();
    }
    let domains = domains.iter().map(|domain| clean(&domain.name));
    format!(", for {}", list(domains, " "))
}

pub fn lookup(found: &Lookup, as_json: bool) -> Result<()> {
    if as_json {
        return json(found);
    }
    for address in &found.addresses {
        out!("{}", address.address);
    }
    out!(
        "{} by {} ({}) in {} ms",
        clean(&found.name),
        list(found.how.protocols.iter().map(word), " "),
        list(found.how.sources.iter().map(word), " "),
        found.took_ms
    );
    not_read(&found.unread);
    Ok(())
}

pub fn services(found: &MdnsBrowse, as_json: bool) -> Result<()> {
    if as_json {
        return json(found);
    }
    let row = |service: &MdnsService| {
        vec![
            clean(&service.service_type),
            clean(&service.name),
            text(service.interface.as_ref()),
            clean(&text(service.host.as_ref())),
            text(service.address),
            text(service.port),
        ]
    };
    let header = ["service", "name", "adapter", "host", "address", "port"];
    table(&header, found.services.iter().map(row))?;
    not_read(&found.unread);
    Ok(())
}

pub fn trace(hops: &[Hop], as_json: bool) -> Result<()> {
    if as_json {
        return json(&hops);
    }
    for hop in hops {
        let responders = hop.responders.iter().map(|responder| {
            let times = responder.rtts_ms.iter().map(|ms| format!("{ms:.1}"));
            let error = responder.error.as_ref();
            let error = error.map(|error| format!(" ({error})"));
            let times = list(times, " ");
            format!("{} {times} ms{}", responder.address, text(error))
        });
        let lost = (hop.lost > 0).then(|| format!("  {} lost", hop.lost));
        out!("{:>2}  {}{}", hop.ttl, list(responders, "  "), text(lost));
    }
    Ok(())
}

pub fn profiles(profiles: &[Profile], devices: &[Device], as_json: bool) -> Result<()> {
    if as_json {
        let list = profiles.iter().map(profile_json);
        return json(&list.collect::<Vec<_>>());
    }
    let row = |profile: &Profile| {
        let settings = &profile.settings;
        let user = devices.iter().find(|device| {
            let active = device.active.as_ref();
            active.is_some_and(|active| active.uuid == profile.uuid)
        });
        let method = |name| text(settings.get(name).ok().flatten());
        let kind = settings.kind().unwrap_or_default();
        vec![
            clean(&profile.id),
            kind.trim_start_matches("802-3-").to_owned(),
            text(user.map(|device| &device.interface)),
            text(settings.interface()),
            yes(settings.autoconnect()).to_owned(),
            method("ipv4.method"),
            method("ipv6.method"),
            if profile.in_memory { "memory" } else { "disk" }.to_owned(),
        ]
    };
    table(
        &[
            "profile",
            "kind",
            "used by",
            "only for",
            "automatic",
            "IPv4",
            "IPv6",
            "stored",
        ],
        profiles.iter().map(row),
    )
}

fn profile_json(profile: &Profile) -> serde_json::Value {
    json!({
        "id": profile.id,
        "uuid": profile.uuid,
        "file": profile.file,
        "in_memory": profile.in_memory,
        "generated": profile.generated,
        "volatile": profile.volatile,
        "external": profile.external,
        "settings": profile.settings.list(),
    })
}

pub fn profile(profile: &Profile, as_json: bool) -> Result<()> {
    if as_json {
        return json(&profile_json(profile));
    }
    for (name, value) in profile.settings.list() {
        out!("{name} = {}", clean(&value));
    }
    Ok(())
}

fn diff_line(diff: &PropertyDiff) -> String {
    let value = |value: &Option<String>| {
        value
            .as_deref()
            .map_or_else(|| "(not set)".to_owned(), clean)
    };
    format!(
        "{}: {} -> {}",
        diff.name,
        value(&diff.before),
        value(&diff.after)
    )
}

/// The result of a command that has no other.
pub fn done(as_json: bool, text: &str) -> Result<()> {
    if as_json {
        return document(&json!({ "result": text }));
    }
    tell!("{text}");
    Ok(())
}

/// Says what is going to happen.
pub fn plan(what: &str, diffs: &[PropertyDiff], dry_run: bool) {
    tell!("{}{what}", if dry_run { "Would " } else { "Going to " });
    for diff in diffs {
        tell!("  {}", diff_line(diff));
    }
}

/// Says what became of a change, unless it failed.
pub fn outcome(outcome: &Outcome) {
    match outcome {
        Outcome::Planned | Outcome::Failed { .. } => {}
        Outcome::Made { applied } => tell!("Done{}.", applied.map(how).unwrap_or_default()),
        Outcome::Kept { applied, report } => {
            tell!("Done{}.", how(*applied));
            tell!(
                "The connection survived it ({}; {} of {} checks failed).",
                report.watched.join(", "),
                report.failed_rounds,
                report.rounds
            );
        }
        Outcome::Undone {
            reason,
            problem,
            notes,
            ..
        } => {
            tell!("Undone: {reason}.");
            match problem {
                None if notes.is_empty() => tell!("Everything is as it was."),
                None => tell!("Everything that can be compared is as it was."),
                Some(problem) => tell!("NOT everything is as it was: {problem}."),
            }
            for note in notes {
                tell!("This can be different from before: {note}.");
            }
        }
    }
}

fn how(applied: Applied) -> &'static str {
    match applied {
        Applied::Reapplied => ", without taking the adapter down",
        Applied::Reactivated => ", by taking the adapter down and up again",
        Applied::NotActive => ". No adapter uses it",
        Applied::ByItself => ". NetworkManager uses it by itself now",
        Applied::LeftAlone => ". The adapter that uses it was left alone",
        Applied::Disconnected => ". The adapter is down",
    }
}

/// One line of text.
pub fn line(text: &str) {
    tell!("{text}");
}

/// The result of a command that changes something.
pub fn document(value: &impl Serialize) -> Result<()> {
    tell!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

pub fn snapshot_diffs(diffs: &[SnapshotDiff], as_json: bool) -> Result<()> {
    if as_json {
        return json(&diffs);
    }
    if diffs.is_empty() {
        out!("No differences.");
    }
    for diff in diffs {
        for line in snapshot_diff(diff) {
            out!("{line}");
        }
    }
    Ok(())
}

/// A difference in one or more lines.
pub fn snapshot_diff(diff: &SnapshotDiff) -> Vec<String> {
    let line = match diff {
        SnapshotDiff::Added { profile } => format!("{}: added", clean(profile)),
        SnapshotDiff::Removed { profile } => format!("{}: removed", clean(profile)),
        SnapshotDiff::Changed { profile, diffs } => {
            let changes = diffs.iter().map(|diff| format!("  {}", diff_line(diff)));
            return [format!("{}:", clean(profile))]
                .into_iter()
                .chain(changes)
                .collect();
        }
        SnapshotDiff::Stored { profile, in_memory } => {
            let now = match in_memory {
                true => "is only in memory, and was on disk",
                false => "is on disk, and was only in memory",
            };
            format!("{}: {now}", clean(profile))
        }
        SnapshotDiff::Usable { interface, usable } => {
            let now = match usable {
                true => "may be used by itself, and could not",
                false => "is not used by itself any more",
            };
            format!("{interface}: {now}")
        }
        SnapshotDiff::TakenOver { interface } => {
            format!("{interface}: is not configured by something else than NetworkManager any more")
        }
        SnapshotDiff::Moved {
            interface,
            before,
            after,
        } => {
            let name =
                |name: &Option<String>| name.as_deref().map_or_else(|| "nothing".to_owned(), clean);
            format!(
                "{interface}: uses {} instead of {}",
                name(after),
                name(before)
            )
        }
        other => format!("{other:?}"),
    };
    vec![line]
}

#[cfg(test)]
mod tests {
    use super::*;
    use host_network::kernel::{Family, Path, RouteProtocol, Scope, Unreachable};
    use host_network::wifi::{InterfaceKind, WifiInterface};

    fn route(to: Option<&str>) -> Route {
        Route {
            family: Family::Ipv4,
            to: to.map(|to| to.parse().unwrap()),
            from: None,
            table: MAIN_TABLE,
            kind: RouteKind::Unicast,
            protocol: RouteProtocol::Dhcp,
            scope: Scope::Global,
            gateway: Some("192.0.2.1".parse().unwrap()),
            interface: Some("eth1".to_owned()),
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

    #[test]
    fn differences_of_snapshots_are_texts() {
        let eth1 = || "eth1".to_owned();
        let moved = SnapshotDiff::Moved {
            interface: eth1(),
            before: None,
            after: Some("a profile".to_owned()),
        };
        let usable = SnapshotDiff::Usable {
            interface: eth1(),
            usable: true,
        };
        let taken = SnapshotDiff::TakenOver { interface: eth1() };
        let changed = SnapshotDiff::Changed {
            profile: "a profile".to_owned(),
            diffs: vec![PropertyDiff {
                name: "ethernet.mtu".to_owned(),
                before: None,
                after: Some("1400".to_owned()),
            }],
        };
        for (diff, lines) in [
            (moved, &["eth1: uses a profile instead of nothing"][..]),
            (usable, &["eth1: may be used by itself, and could not"]),
            (
                taken,
                &["eth1: is not configured by something else than NetworkManager any more"],
            ),
            (
                changed,
                &["a profile:", "  ethernet.mtu: (not set) -> 1400"],
            ),
        ] {
            assert_eq!(snapshot_diff(&diff), lines);
        }
    }

    #[test]
    fn wifi_that_could_not_be_read_is_not_missing() {
        let mut facts = Facts::default();
        assert!(!wifi_is_known(&facts) && wifi_json(&facts).is_null());
        facts.wifi = Some(BTreeMap::new());
        assert!(wifi_is_known(&facts) && wifi_json(&facts).is_object());
        let interface = WifiInterface {
            index: 1,
            name: "wlan0".to_owned(),
            phy: None,
            kind: InterfaceKind::Station,
            mac: None,
            ssid: None,
            frequency_mhz: None,
            channel: None,
            band: None,
            width_mhz: None,
            center_mhz: None,
            tx_power_dbm: None,
        };
        for (link, known) in [(None, false), (Some(None), true)] {
            let wifi = WifiFacts {
                interface: interface.clone(),
                link,
                power_save: None,
                access_points: None,
            };
            facts.wifi = Some(BTreeMap::from([("wlan0".to_owned(), wifi)]));
            assert_eq!(wifi_is_known(&facts), known);
            let connected = wifi_json(&facts)["wlan0"]["connected"].clone();
            assert_eq!(connected.is_null(), !known, "{connected}");
        }
    }

    #[test]
    fn routes_are_shown_with_what_decides() {
        let hop = |gateway: Option<&str>, weight, dead, link_down| NextHop {
            gateway: gateway.map(|gateway| gateway.parse().unwrap()),
            interface: Some("eth2".to_owned()),
            weight,
            dead,
            link_down,
        };
        for (route, line) in [
            (
                route(None),
                "default (IPv4) via 192.0.2.1 through eth1, dhcp",
            ),
            (
                Route {
                    from: Some("203.0.113.0/24".parse().unwrap()),
                    source: Some("192.0.2.2".parse().unwrap()),
                    metric: Some(600),
                    preference: Some(RoutePreference::High),
                    mtu: Some(1400),
                    dead: true,
                    link_down: true,
                    ..route(Some("198.51.100.0/24"))
                },
                "198.51.100.0/24 from 203.0.113.0/24 via 192.0.2.1 through eth1, source 192.0.2.2, metric 600, \
                 preference high, MTU 1400, dhcp, DEAD",
            ),
            (
                Route {
                    preference: Some(RoutePreference::Medium),
                    link_down: true,
                    ..route(None)
                },
                "default (IPv4) via 192.0.2.1 through eth1, dhcp, NO LINK",
            ),
            (
                Route {
                    kind: RouteKind::Blackhole,
                    gateway: None,
                    interface: None,
                    ..route(Some("198.51.100.0/24"))
                },
                "198.51.100.0/24, dhcp, blackhole",
            ),
            (
                Route {
                    gateway: None,
                    interface: None,
                    next_hops: vec![
                        hop(None, 1, false, false),
                        hop(Some("192.0.2.9"), 5, true, true),
                        hop(Some("192.0.2.8"), 1, false, true),
                    ],
                    ..route(None)
                },
                "default (IPv4) [through eth2] [via 192.0.2.9 through eth2, weight 5, DEAD] [via 192.0.2.8 \
                 through eth2, NO LINK], dhcp",
            ),
        ] {
            assert_eq!(route_line(&route), line);
        }
    }

    #[test]
    fn default_routes_are_those_that_can_be_used() {
        let usable = Route {
            link_down: true,
            ..route(None)
        };
        let routes = [
            usable.clone(),
            route(Some("198.51.100.0/24")),
            Route {
                dead: true,
                ..route(None)
            },
            Route {
                table: 100,
                ..route(None)
            },
            Route {
                kind: RouteKind::Unreachable,
                ..route(None)
            },
        ];
        assert_eq!(default_routes(&routes), [&usable]);
    }

    #[test]
    fn paths_are_shown_in_one_line() {
        let path = |table| {
            PathLookup::Reachable(Path {
                to: "203.0.113.1".parse().unwrap(),
                kind: RouteKind::Unicast,
                interface: Some("wg0".to_owned()),
                gateway: Some("192.0.2.1".parse().unwrap()),
                source: Some("192.0.2.2".parse().unwrap()),
                table,
                mtu: None,
            })
        };
        let usual = "through wg0, router 192.0.2.1, source 192.0.2.2";
        assert_eq!(path_line(&path(Some(MAIN_TABLE))), usual);
        assert_eq!(path_line(&path(None)), usual);
        let other = format!("{usual}, table 51820");
        assert_eq!(path_line(&path(Some(51_820))), other);
        let none = path_line(&PathLookup::Unreachable(Unreachable::NoRoute));
        assert!(none.starts_with("no way, "), "{none}");
    }

    fn server(address: &str) -> DnsServer {
        DnsServer {
            address: address.parse().unwrap(),
            port: None,
            name: None,
        }
    }

    #[test]
    fn dns_servers_are_shown_with_the_one_in_use() {
        let (one, two) = (server("192.0.2.1"), server("192.0.2.2"));
        let both = [one.clone(), two.clone()];
        assert_eq!(servers(&[], None), "no servers");
        assert_eq!(servers(&both[..1], Some(&one)), "192.0.2.1");
        assert_eq!(servers(&both, None), "192.0.2.1 192.0.2.2");
        assert_eq!(
            servers(&both, Some(&two)),
            "192.0.2.1 192.0.2.2, 192.0.2.2 is in use"
        );
        let mut global = GlobalDns {
            servers: Vec::new(),
            fallback_servers: Vec::new(),
            current_server: None,
            domains: vec![SearchDomain {
                name: "example.com\u{1b}".to_owned(),
                route_only: false,
            }],
            llmnr: None,
            mdns: None,
            dnssec: None,
            dnssec_supported: None,
            dns_over_tls: None,
            stub_listener: None,
            hostname: None,
        };
        assert_eq!(global_dns(&global), [""; 0]);
        global.servers = vec![server("198.51.100.1")];
        global.fallback_servers = both.to_vec();
        global.current_server = Some(one);
        assert_eq!(
            global_dns(&global),
            [
                "all adapters: 198.51.100.1, for example.com\u{fffd}",
                "if there are no others: 192.0.2.1 192.0.2.2, 192.0.2.1 is in use",
            ]
        );
    }

    #[test]
    fn dns_of_adapters_is_shown_with_what_it_is_for() {
        let link = |default_route| LinkDns {
            index: 1,
            interface: None,
            servers: vec![server("192.0.2.1")],
            current_server: None,
            domains: Vec::new(),
            default_route,
            scopes: Vec::new(),
            mdns: None,
            llmnr: None,
            dnssec: None,
            dnssec_supported: None,
            dns_over_tls: None,
        };
        assert_eq!(link_dns(&link(Some(true))), "192.0.2.1, for all names");
        assert_eq!(link_dns(&link(Some(false))), "192.0.2.1");
    }
}
