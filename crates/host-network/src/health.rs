//! Judging how this computer is connected.
//!
//! The rules are for this project's computer: WiFi leads to the Internet, and every other adapter to one
//! device only. Measurements of WiFi mean nothing if packets take another way, and NetworkManager's defaults
//! make every new cable another way.

use std::net::IpAddr;

use serde::Serialize;

use crate::ethernet::{Duplex, EthernetLink};
use crate::facts::{Facts, WifiFacts};
use crate::kernel::{Adapter, Family, MAIN_TABLE, PathLookup, Route, RouteKind, Scope};
use crate::layout::{Plan, Port};
use crate::wifi::{Band, printable_ssid};

/// A share of broken packets that is worth a look.
const NOTABLE_ERRORS: f64 = 1e-5;
/// Signals below these are weak, and too weak for calls.
const WEAK_DBM: i32 = -67;
const TOO_WEAK_DBM: i32 = -75;
/// How much stronger another access point has to be to be worth mentioning.
const BETTER_DB: f64 = 10.0;
/// How old a reading of another access point can be.
const FRESH_MS: u64 = 60_000;
/// Permissions that this library needs.
const PERMISSIONS: [&str; 2] = ["network-control", "settings.modify.system"];

/// How important a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// As it should be.
    Good,
    /// Worth knowing. Not necessarily wrong.
    Notice,
    /// Likely hurts the network, or what is measured.
    Problem,
}

/// Something that the facts show.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// How important it is.
    pub severity: Severity,
    /// What it is about: a port's role, an adapter, or a part of the system.
    pub area: String,
    /// What was found, and what could be done.
    pub text: String,
}

#[derive(Debug, Default)]
struct Report(Vec<Finding>);

impl Report {
    fn add(&mut self, severity: Severity, area: &str, text: impl Into<String>) {
        self.0.push(Finding {
            severity,
            area: area.to_owned(),
            text: text.into(),
        });
    }

    /// Adds a good finding, or a bad one with advice.
    fn check(&mut self, good: bool, bad: Severity, area: &str, what: &str, advice: &str) {
        if good {
            self.add(Severity::Good, area, what);
        } else {
            self.add(bad, area, format!("{what}. {advice}"));
        }
    }
}

/// Judges facts. The most important findings come first.
#[must_use]
pub fn judge(facts: &Facts) -> Vec<Finding> {
    let mut report = Report::default();
    for error in &facts.unread {
        report.add(Severity::Problem, "tool", error.clone());
    }
    judge_manager(facts, &mut report);
    for port in &facts.layout.ports {
        judge_port(facts, port, &mut report);
    }
    for (name, wifi) in &facts.wifi {
        judge_wifi(facts, name, wifi, &mut report);
    }
    judge_internet(facts, &mut report);
    judge_overlaps(facts, &mut report);
    let mut findings = report.0;
    findings.sort_by_key(|finding| std::cmp::Reverse(finding.severity));
    findings
}

fn judge_manager(facts: &Facts, report: &mut Report) {
    let Some(overview) = &facts.overview else {
        return;
    };
    report.check(
        overview.connectivity == "full",
        Severity::Problem,
        "Internet",
        &format!("connectivity is {}", overview.connectivity),
        "NetworkManager did not reach the Internet when it last tried",
    );
    for name in PERMISSIONS {
        let value = overview.permissions.get(name).map_or("no", String::as_str);
        report.check(
            value == "yes",
            Severity::Notice,
            "rights",
            &format!("{name} is {value}"),
            "This user cannot change connections without a password. Log in at the computer itself",
        );
    }
    if overview.wifi_hardware_enabled && !overview.wifi_enabled {
        report.add(
            Severity::Notice,
            "WiFi",
            "it is turned off. `wifi on` turns it on",
        );
    }
}

fn judge_port(facts: &Facts, port: &Port, report: &mut Report) {
    let area = port.role.as_str();
    let what = port.leads_to.as_deref().unwrap_or("other device");
    let Some(adapter) = facts.adapter(&port.interface) else {
        report.add(
            Severity::Problem,
            area,
            format!("there is no adapter {}. Is it plugged in?", port.interface),
        );
        return;
    };
    report.check(
        adapter.carrier,
        Severity::Problem,
        area,
        if adapter.carrier {
            "has a link"
        } else {
            "has no link"
        },
        &format!("Check the cable to the {what}, and whether that has power"),
    );
    if let Some(cable) = facts.cables.get(&port.interface)
        && adapter.carrier
    {
        judge_cable(area, adapter, cable, port, report);
    }
    judge_errors(area, adapter, report);
    judge_addresses(area, adapter, port, report);
    judge_attraction(facts, port, report);
    judge_profile(facts, port, report);
    if let Some(device) = port.device {
        judge_path(facts, port, device, report);
    }
}

fn judge_cable(
    area: &str,
    adapter: &Adapter,
    cable: &EthernetLink,
    port: &Port,
    report: &mut Report,
) {
    for error in &cable.unread {
        report.add(Severity::Notice, area, error.clone());
    }
    if let (Some(speed), Some(best)) = (cable.speed_mbps, cable.best_common_mbps()) {
        report.check(
            speed >= best,
            Severity::Problem,
            area,
            &format!("the link has {speed} Mbps"),
            &format!("Both ends can do {best} Mbps, so check the cable"),
        );
    }
    if cable.duplex == Some(Duplex::Half) {
        report.add(
            Severity::Problem,
            area,
            "the link is half duplex. Check that both ends negotiate",
        );
    }
    if let (Some(speed), Some(usb)) = (
        cable.speed_mbps,
        adapter
            .device
            .as_ref()
            .and_then(|device| device.usb_speed_mbps),
    ) {
        report.check(
            usb > speed,
            Severity::Problem,
            area,
            &format!("USB has {usb} Mbps"),
            "That is less than the cable. Use a faster USB port",
        );
    }
    if let Some(eee) = &cable.eee {
        // The switches lose packets with it. See docs/switch-analysis.md.
        let severity = match port.leads_to.as_deref() {
            Some(device) if device.starts_with("switch") => Severity::Problem,
            _ => Severity::Notice,
        };
        report.check(
            !eee.active,
            severity,
            area,
            if eee.active {
                "Energy Efficient Ethernet is active"
            } else {
                "Energy Efficient Ethernet is not active"
            },
            "It causes packet loss with some devices. Turn it off at one of the ends",
        );
    }
}

fn judge_errors(area: &str, adapter: &Adapter, report: &mut Report) {
    let Some(counters) = &adapter.counters else {
        return;
    };
    for (what, errors, packets) in [
        ("received", counters.rx_errors, counters.rx_packets),
        ("sent", counters.tx_errors, counters.tx_packets),
    ] {
        #[expect(clippy::cast_precision_loss, reason = "only the size matters")]
        let share = errors as f64 / (packets.max(1)) as f64;
        report.check(
            share < NOTABLE_ERRORS || errors < 10,
            Severity::Problem,
            area,
            &format!("{errors} of {packets} {what} packets were broken"),
            "Check the cable",
        );
    }
}

fn judge_addresses(area: &str, adapter: &Adapter, port: &Port, report: &mut Report) {
    report.check(
        adapter.addresses.iter().any(|address| {
            address.cidr == port.address && !address.duplicate && !address.tentative
        }),
        Severity::Problem,
        area,
        &format!("the address should be {}", port.address),
        &format!("`apply {area}` sets it up"),
    );
    for address in &adapter.addresses {
        if address.duplicate {
            report.add(
                Severity::Problem,
                area,
                format!("another device uses the address {}", address.cidr),
            );
        } else if address.cidr != port.address && address.scope != Scope::Link {
            report.add(
                Severity::Problem,
                area,
                format!(
                    "there is another address, {}, that attracts traffic. `apply {area}` removes it",
                    address.cidr
                ),
            );
        }
    }
}

/// Whether traffic to other networks would use the port.
fn judge_attraction(facts: &Facts, port: &Port, report: &mut Report) {
    let area = port.role.as_str();
    let attracting: Vec<_> = facts
        .routes
        .iter()
        .filter(|route| route.table == MAIN_TABLE && uses(route, &port.interface))
        .filter(|route| matches!(route.kind, RouteKind::Unicast))
        .filter(|route| match route.to {
            None => true,
            Some(to) => to.network() != port.address.network() && !is_local(to.address),
        })
        .collect();
    for route in &attracting {
        report.add(
            Severity::Problem,
            area,
            match route.to {
                None => format!(
                    "there is a default route ({}). Traffic to the Internet can bypass WiFi. \
                     `apply {area}` removes it",
                    family(route.family)
                ),
                Some(to) => format!("there is a route to {to}. `apply {area}` removes it"),
            },
        );
    }
    if attracting.is_empty() {
        report.add(Severity::Good, area, "attracts no other traffic");
    }
    let Some(dns) = &facts.dns else {
        return;
    };
    let link = dns
        .links
        .iter()
        .find(|link| link.interface.as_deref() == Some(&port.interface));
    let used =
        link.is_some_and(|link| !link.servers.is_empty() || link.default_route == Some(true));
    report.check(
        !used,
        Severity::Problem,
        area,
        if used {
            "its DNS servers are used"
        } else {
            "has no DNS servers"
        },
        &format!("`apply {area}` removes them"),
    );
}

fn uses(route: &Route, interface: &str) -> bool {
    route.interface.as_deref() == Some(interface)
        || route
            .next_hops
            .iter()
            .any(|hop| hop.interface.as_deref() == Some(interface))
}

/// Link-local and multicast addresses are the same on every adapter.
const fn is_local(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => address.is_link_local() || address.is_multicast(),
        IpAddr::V6(address) => address.is_unicast_link_local() || address.is_multicast(),
    }
}

const fn family(family: Family) -> &'static str {
    match family {
        Family::Ipv4 => "IPv4",
        Family::Ipv6 => "IPv6",
    }
}

fn judge_profile(facts: &Facts, port: &Port, report: &mut Report) {
    let area = port.role.as_str();
    let applied = facts.applied.get(&port.interface);
    let advice = format!("`apply {area}` does that");
    let list = |diffs: &[crate::profile::PropertyDiff]| {
        let names: Vec<_> = diffs.iter().map(|diff| diff.name.as_str()).collect();
        names.join(", ")
    };
    match port.plan(facts.device(&port.interface), &facts.profiles, applied) {
        Err(error) => report.add(Severity::Problem, area, error.chain()),
        Ok(Plan::Nothing) => report.add(Severity::Good, area, "the stored profile is right"),
        Ok(Plan::NoAdapter) => report.add(
            Severity::Problem,
            area,
            "NetworkManager does not manage the adapter",
        ),
        Ok(Plan::Update { profile, diffs, .. }) if diffs.is_empty() => report.add(
            Severity::Notice,
            area,
            format!(
                "the profile {:?} is lost at a restart. {advice}",
                profile.id
            ),
        ),
        Ok(Plan::Update { profile, diffs, .. }) => report.add(
            Severity::Notice,
            area,
            format!(
                "the profile {:?} should change: {}. {advice}",
                profile.id,
                list(&diffs)
            ),
        ),
        Ok(Plan::Apply { profile, diffs }) if diffs.is_empty() => report.add(
            Severity::Problem,
            area,
            format!("the profile {:?} is not in use. {advice}", profile.id),
        ),
        Ok(Plan::Apply { profile, diffs }) => report.add(
            Severity::Notice,
            area,
            format!(
                "the adapter differs from its profile {:?} until it is used again: {}. {advice}",
                profile.id,
                list(&diffs)
            ),
        ),
        Ok(Plan::Add(_)) => report.add(
            Severity::Problem,
            area,
            format!("there is no profile. {advice}"),
        ),
    }
}

fn judge_path(facts: &Facts, port: &Port, device: IpAddr, report: &mut Report) {
    let area = port.role.as_str();
    let Some(lookup) = facts.paths.get(&device) else {
        return;
    };
    let what = port.leads_to.as_deref().unwrap_or("device");
    let used = lookup.path().and_then(|path| path.interface.as_deref());
    let shared = facts.layout.ports.iter().find(|other| {
        other.interface != port.interface
            && other.address.overlaps(&port.address)
            && used == Some(other.interface.as_str())
    });
    match (lookup, shared) {
        _ if used == Some(port.interface.as_str()) => {
            report.add(Severity::Good, area, format!("leads to the {what}"));
        }
        (_, Some(other)) => report.add(
            Severity::Good,
            area,
            format!(
                "leads to the {what} for programs that choose it. Others use {}, in the same network",
                other.role
            ),
        ),
        (PathLookup::Reachable(_), None) => report.add(
            Severity::Problem,
            area,
            format!(
                "the {what} is reached through {} instead. `apply {area}` may help",
                used.unwrap_or("another adapter")
            ),
        ),
        (_, None) => report.add(
            Severity::Problem,
            area,
            format!("there is no way to the {what}. `apply {area}` may help"),
        ),
    }
}

fn judge_wifi(facts: &Facts, name: &str, wifi: &WifiFacts, report: &mut Report) {
    let Some(link) = &wifi.link else {
        report.add(
            Severity::Problem,
            name,
            "WiFi is not connected. `wifi list` shows what is there, and `wifi use` joins a network",
        );
        return;
    };
    let ssid = link.ssid.as_deref().unwrap_or_default();
    let shown = printable_ssid(ssid);
    match facts
        .layout
        .networks
        .iter()
        .position(|known| known.ssid == ssid)
    {
        Some(0) => report.add(Severity::Good, name, format!("connected to {shown}")),
        Some(_) => report.add(
            Severity::Notice,
            name,
            format!("connected to the backup network {shown}. `wifi use wifi` goes back"),
        ),
        None if facts.layout.networks.is_empty() => {}
        None => report.add(
            Severity::Problem,
            name,
            format!("connected to another network, {shown}. `wifi use wifi` goes back"),
        ),
    }
    if let Some(signal) = link.signal_average_dbm.or(link.signal_dbm) {
        let severity = if signal < TOO_WEAK_DBM {
            Severity::Problem
        } else {
            Severity::Notice
        };
        report.check(
            signal >= WEAK_DBM,
            severity,
            name,
            &format!("the signal is {signal} dBm"),
            &format!("It should be {WEAK_DBM} dBm or more"),
        );
    }
    if link.band == Some(Band::Ghz2) {
        report.add(Severity::Notice, name, "uses the slow 2.4 GHz band");
    }
    if let Some(on) = wifi.power_save {
        report.check(
            !on,
            Severity::Notice,
            name,
            if on {
                "power saving is on"
            } else {
                "power saving is off"
            },
            "It delays packets. `set` with wifi.powersave=disable turns it off",
        );
    }
    if let (Some(failed), Some(sent)) = (link.tx_failed, link.tx_packets) {
        #[expect(clippy::cast_precision_loss, reason = "only the size matters")]
        let share = failed as f64 / sent.max(1) as f64;
        report.check(
            share < 0.01,
            Severity::Notice,
            name,
            &format!("{failed} of {sent} packets could not be delivered"),
            "The connection is bad, or was bad for a while",
        );
    }
    let own = link.signal_average_dbm.or(link.signal_dbm);
    let better = wifi
        .access_points
        .iter()
        .filter(|point| point.ssid.as_deref() == Some(ssid) && point.bssid != link.bssid)
        .filter(|point| point.seen_ms_ago.is_some_and(|age| age < FRESH_MS))
        .filter(|point| point.band >= link.band)
        .filter_map(|point| Some((point.signal_dbm?, point)))
        .max_by(|a, b| a.0.total_cmp(&b.0));
    if let (Some(own), Some((signal, point))) = (own, better)
        && signal >= f64::from(own) + BETTER_DB
    {
        report.add(
            Severity::Notice,
            name,
            format!("{} has a better signal, with {signal:.0} dBm", point.bssid),
        );
    }
    judge_pinning(facts, name, report);
}

/// Settings that keep an adapter from choosing the best access point.
fn judge_pinning(facts: &Facts, name: &str, report: &mut Report) {
    let Some(settings) = facts.applied.get(name) else {
        return;
    };
    for property in ["wifi.bssid", "wifi.band", "wifi.channel"] {
        if let Ok(Some(value)) = settings.get(property) {
            report.add(
                Severity::Notice,
                name,
                format!("{property} is {value}, so it does not use other access points"),
            );
        }
    }
}

/// Whether the Internet is reached through WiFi.
fn judge_internet(facts: &Facts, report: &mut Report) {
    let area = "Internet";
    for wanted in [Family::Ipv4, Family::Ipv6] {
        let best = facts
            .routes
            .iter()
            .filter(|route| route.table == MAIN_TABLE && route.to.is_none())
            .filter(|route| route.family == wanted && route.kind == RouteKind::Unicast)
            .filter(|route| !route.dead)
            .min_by_key(|route| route.metric.unwrap_or(0));
        let Some(best) = best else {
            let severity = match wanted {
                Family::Ipv4 => Severity::Problem,
                Family::Ipv6 => Severity::Notice,
            };
            report.add(
                severity,
                area,
                format!("there is no {} default route", family(wanted)),
            );
            continue;
        };
        let interface = best.interface.as_deref().unwrap_or("several adapters");
        let wifi = facts.wifi.contains_key(interface);
        report.check(
            wifi || facts.wifi.is_empty(),
            Severity::Problem,
            area,
            &format!("{} uses {interface}", family(wanted)),
            "It should use WiFi, so that measurements are about WiFi",
        );
        if wanted == Family::Ipv4
            && let (Some(router), Some(gateway)) = (facts.layout.router, best.gateway)
        {
            report.check(
                router == gateway,
                Severity::Problem,
                area,
                &format!("the router is {gateway}"),
                &format!("It should be {router}"),
            );
        }
    }
    if let Some(dns) = &facts.dns {
        let servers = dns.links.iter().any(|link| !link.servers.is_empty());
        report.check(
            servers || !dns.global.servers.is_empty(),
            Severity::Problem,
            area,
            if servers {
                "there are DNS servers"
            } else {
                "there are no DNS servers"
            },
            "Names cannot be looked up",
        );
    }
}

/// Networks that two adapters have are only reached through one of them.
fn judge_overlaps(facts: &Facts, report: &mut Report) {
    let addresses: Vec<_> = facts
        .adapters
        .iter()
        .flat_map(|adapter| {
            adapter
                .addresses
                .iter()
                .map(move |address| (adapter, address))
        })
        .filter(|(_, address)| address.scope == Scope::Global)
        .filter(|(_, address)| !address.cidr.address.is_ipv6() || address.cidr.prefix < 128)
        .collect();
    for (at, (adapter, address)) in addresses.iter().enumerate() {
        for (other, theirs) in &addresses[..at] {
            let planned = |name: &str, cidr| {
                let port = facts
                    .layout
                    .ports
                    .iter()
                    .find(|port| port.interface == name);
                port.is_some_and(|port| port.address == cidr)
            };
            if adapter.name == other.name
                || !address.cidr.overlaps(&theirs.cidr)
                || (planned(&adapter.name, address.cidr) && planned(&other.name, theirs.cidr))
            {
                continue;
            }
            report.add(
                Severity::Problem,
                "networks",
                format!(
                    "{} and {} are both in {}. Traffic uses only one of them",
                    other.name,
                    adapter.name,
                    address.cidr.network()
                ),
            );
        }
    }
}
