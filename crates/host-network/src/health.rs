//! Judging how this computer is connected.
//!
//! The rules are for this project's computer: WiFi leads to the Internet, and every other adapter to one
//! device only. Measurements of WiFi mean nothing if packets take another way, and NetworkManager's defaults
//! make every new cable another way.
//!
//! What could not be read is neither good nor bad. Texts say what was looked at, and the bad ones what can be
//! done about it.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde::Serialize;

use crate::effect::{Expectation, Radio};
use crate::error::Result;
use crate::ethernet::{Duplex, EthernetLink};
use crate::facts::{Facts, INTERNET, WifiFacts};
use crate::kernel::{
    Adapter, AdapterKind, Family, MAIN_TABLE, Path, PathLookup, Route, RouteKind, RouteProtocol,
    Scope,
};
use crate::layout::{Plan, Port};
use crate::manager::{Device, Overview, Profile};
use crate::profile::PropertyDiff;
use crate::resolver::{DnsServer, DnsState};
use crate::wifi::{Band, InterfaceKind, WifiLink, printable_ssid};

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
/// Routes with prefixes that are not longer are for a large part of all addresses. VPNs have two or more of
/// them instead of a default route.
const WIDE_PREFIX: u8 = 3;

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

    fn good(&mut self, area: &str, text: impl Into<String>) {
        self.add(Severity::Good, area, text);
    }

    fn notice(&mut self, area: &str, text: impl Into<String>) {
        self.add(Severity::Notice, area, text);
    }

    fn problem(&mut self, area: &str, text: impl Into<String>) {
        self.add(Severity::Problem, area, text);
    }

    /// Adds a good finding, or a bad one with advice.
    fn check(&mut self, good: bool, bad: Severity, area: &str, what: &str, advice: &str) {
        if good {
            self.good(area, what);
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
        report.problem("tool", format!("not read: {error}"));
    }
    match facts.unreadable_profiles {
        0 => {}
        count => report.notice(
            "tool",
            format!("this user may not read {count} of the profiles, so they are not judged"),
        ),
    }
    if let Some(overview) = &facts.overview {
        judge_manager(overview, &mut report);
    }
    for port in &facts.layout.ports {
        judge_port(facts, port, &mut report);
    }
    judge_wifi(facts, &mut report);
    judge_internet(facts, &mut report);
    judge_other_routes(facts, &mut report);
    judge_rules(facts, &mut report);
    if let Some(dns) = &facts.dns {
        judge_dns(facts, dns, &mut report);
    }
    judge_overlaps(facts, &mut report);
    let mut findings = report.0;
    findings.sort_by_key(|finding| std::cmp::Reverse(finding.severity));
    findings
}

fn judge_manager(overview: &Overview, report: &mut Report) {
    let area = "Internet";
    match overview.connectivity {
        "full" => report.good(area, "NetworkManager reached it when it last tried"),
        "unknown" => report.notice(
            area,
            "NetworkManager does not know whether it can be reached",
        ),
        other => report.problem(
            area,
            format!("NetworkManager did not reach it when it last tried (connectivity is {other})"),
        ),
    }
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
}

fn judge_port(facts: &Facts, port: &Port, report: &mut Report) {
    let area = port.role.as_str();
    let plan = plan(facts, port);
    if facts.adapters.is_some() {
        let Some(adapter) = facts.adapter(&port.interface) else {
            report.problem(
                area,
                format!("there is no adapter {}. Is it plugged in?", port.interface),
            );
            return;
        };
        judge_adapter(facts, port, adapter, report);
    }
    judge_attraction(facts, port, report);
    if let Some(dns) = &facts.dns {
        judge_port_dns(dns, port, plan.as_ref(), report);
    }
    judge_profile(facts, port, plan, report);
    if let Some(device) = port.device {
        judge_device(facts, port, device, report);
    }
}

fn judge_adapter(facts: &Facts, port: &Port, adapter: &Adapter, report: &mut Report) {
    let area = port.role.as_str();
    if !adapter.up {
        let name = &adapter.name;
        report.problem(
            area,
            format!("the adapter is off, and not because of its cable. `ip link set {name} up` turns it on"),
        );
    } else if adapter.carrier {
        report.good(area, "has a link");
    } else {
        report.problem(
            area,
            format!(
                "has no link. Check the cable to the {}, and whether that has power",
                leads_to(port)
            ),
        );
    }
    let broken = judge_errors(area, adapter, report);
    if adapter.carrier {
        if let Some(cable) = facts.cables.get(&port.interface) {
            judge_cable(adapter, cable, port, broken, report);
        }
        judge_address(adapter, port, report);
    }
    judge_other_addresses(adapter, port, report);
}

fn leads_to(port: &Port) -> &str {
    port.leads_to.as_deref().unwrap_or("other device")
}

fn judge_cable(
    adapter: &Adapter,
    cable: &EthernetLink,
    port: &Port,
    broken: Option<bool>,
    report: &mut Report,
) {
    let area = port.role.as_str();
    for error in &cable.unread {
        report.notice(area, error.clone());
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
        report.problem(
            area,
            "the link is half duplex. Check that both ends negotiate",
        );
    }
    let usb = adapter.device.as_ref();
    let usb = usb.and_then(|device| device.usb_speed_mbps);
    if let (Some(speed), Some(usb)) = (cable.speed_mbps, usb) {
        report.check(
            usb > speed,
            Severity::Problem,
            area,
            &format!("USB has {usb} Mbps"),
            "That is less than the cable. Use a faster USB port",
        );
    }
    if let Some(eee) = &cable.eee {
        judge_eee(port, eee.active, broken, report);
    }
}

/// The switches lose packets with Energy Efficient Ethernet, without counting errors. See
/// docs/switch-analysis.md. But it is no problem by itself: on the gateway's cable, it was active and none of
/// 1500 pings were lost.
fn judge_eee(port: &Port, active: bool, broken: Option<bool>, report: &mut Report) {
    let area = port.role.as_str();
    let name = "Energy Efficient Ethernet is";
    match (active, broken) {
        (false, _) => report.good(area, format!("{name} not active")),
        (true, _) if port.is_for_switch() => report.problem(
            area,
            format!("{name} active. The switches lose packets with it. Turn it off at one of the ends"),
        ),
        // It may be a switch.
        (true, Some(false)) if port.leads_to.is_none() => report.notice(
            area,
            format!(
                "{name} active. Some devices lose packets with it, and the configuration file does not say \
                 which one this is"
            ),
        ),
        (true, Some(false)) => report.good(area, format!("{name} active, and packets are not broken")),
        (true, Some(true)) => report.notice(
            area,
            format!(
                "{name} active, and packets are broken. Turn it off at one of the ends, to see if that \
                 is why"
            ),
        ),
        (true, None) => report.notice(area, format!("{name} active. Errors are not counted")),
    }
}

/// Returns whether a notable number of packets was broken, if that is known.
fn judge_errors(area: &str, adapter: &Adapter, report: &mut Report) -> Option<bool> {
    let counters = adapter.counters.as_ref()?;
    let mut any = false;
    for (what, errors, packets) in [
        ("received", counters.rx_errors, counters.rx_packets),
        ("sent", counters.tx_errors, counters.tx_packets),
    ] {
        let broken = errors >= 10 && share(errors, packets) >= NOTABLE_ERRORS;
        report.check(
            !broken,
            Severity::Problem,
            area,
            &format!("{errors} of {packets} {what} packets were broken"),
            "Check the cable",
        );
        any |= broken;
    }
    Some(any)
}

#[expect(clippy::cast_precision_loss, reason = "only the size matters")]
fn share(part: u64, all: u64) -> f64 {
    part as f64 / all.max(1) as f64
}

/// Without a link, NetworkManager removes the address.
fn judge_address(adapter: &Adapter, port: &Port, report: &mut Report) {
    let (area, wanted) = (port.role.as_str(), port.address);
    let mut addresses = adapter.addresses.iter();
    match addresses.find(|address| address.cidr == wanted) {
        None => report.problem(
            area,
            format!("does not have the address {wanted}. `apply {area}` sets it up"),
        ),
        // Reported below.
        Some(address) if address.duplicate => {}
        Some(address) if address.tentative => report.notice(
            area,
            format!("the kernel still checks whether another device has the address {wanted}"),
        ),
        Some(_) => report.good(area, format!("has the address {wanted}")),
    }
}

fn judge_other_addresses(adapter: &Adapter, port: &Port, report: &mut Report) {
    let area = port.role.as_str();
    for address in &adapter.addresses {
        if address.duplicate {
            report.problem(
                area,
                format!(
                    "another device uses the address {}. Find it, or use another address",
                    address.cidr
                ),
            );
        } else if address.cidr != port.address && address.scope != Scope::Link {
            report.problem(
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
    let Some(routes) = &facts.routes else {
        return;
    };
    let area = port.role.as_str();
    let mut attracting = routes
        .iter()
        .filter(|route| is_in_use(route) && interfaces(route).any(|name| name == port.interface))
        .filter(|route| match route.to {
            None => true,
            Some(to) => !is_inside(to, port.address) && !is_local(to.address),
        })
        .peekable();
    if attracting.peek().is_none() && !leads_to_internet(facts, |name| name == port.interface) {
        report.good(
            area,
            "no routes in the main table attract other traffic to it",
        );
    }
    for route in attracting {
        report.problem(
            area,
            match route.to {
                None => format!(
                    "there is a default route ({}). Traffic to the Internet can bypass WiFi. \
                     `apply {area}` removes it",
                    route.family
                ),
                Some(to) => format!("there is a route to {to}. `apply {area}` removes it"),
            },
        );
    }
}

/// Whether packets to the Internet leave through some adapters, whatever the reason.
fn leads_to_internet(facts: &Facts, is_one: impl Fn(&str) -> bool) -> bool {
    let paths = INTERNET.iter().filter_map(|to| facts.paths.get(to)?.path());
    let mut names = paths.filter_map(|path| path.interface.as_deref());
    names.any(is_one)
}

/// Whether packets can use a route, unless rules say something else.
fn is_in_use(route: &Route) -> bool {
    route.table == MAIN_TABLE && route.kind == RouteKind::Unicast && !route.dead
}

/// The adapters that a route leads to.
fn interfaces(route: &Route) -> impl Iterator<Item = &str> {
    let hops = route.next_hops.iter().filter(|hop| !hop.dead);
    let hops = hops.filter_map(|hop| hop.interface.as_deref());
    route.interface.as_deref().into_iter().chain(hops)
}

/// Whether all addresses of a network are also in another one.
fn is_inside(network: crate::Cidr, other: crate::Cidr) -> bool {
    network.prefix >= other.prefix && other.contains(network.address)
}

/// Link-local and multicast addresses are the same on every adapter.
const fn is_local(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => address.is_link_local() || address.is_multicast(),
        IpAddr::V6(address) => address.is_unicast_link_local() || address.is_multicast(),
    }
}

fn judge_port_dns(dns: &DnsState, port: &Port, plan: Option<&Result<Plan>>, report: &mut Report) {
    let (area, interface) = (port.role.as_str(), port.interface.as_str());
    let mut links = dns.links.iter();
    let link = links.find(|link| link.interface.as_deref() == Some(interface));
    let Some(link) = link.filter(|link| !link.servers.is_empty()) else {
        if dns.unread.is_empty() {
            report.good(area, "has no DNS servers");
        }
        return;
    };
    let revert = format!("`resolvectl revert {interface}`");
    let advice = match plan {
        Some(Ok(Plan::Add(_))) => format!("`apply {area}` removes them"),
        Some(Ok(Plan::Update { diffs, .. } | Plan::Apply { diffs, .. })) if !diffs.is_empty() => {
            format!("`apply {area}` removes them")
        }
        Some(Ok(Plan::Unreadable { profile })) => {
            format!("They can be from its profile {profile:?}, which cannot be read")
        }
        // NetworkManager does not notice if somebody else sets DNS servers, so it does not put that right.
        Some(Ok(_)) => format!("They are not from its profile. {revert} removes them"),
        Some(Err(_)) | None => {
            format!("`apply {area}` removes them if they are from its profile, and {revert} if not")
        }
    };
    let servers = list(&link.servers);
    report.problem(area, format!("has DNS servers: {servers}. {advice}"));
}

/// What has to be done for a port. `None` if something is not known that this depends on.
fn plan(facts: &Facts, port: &Port) -> Option<Result<Plan>> {
    let (profiles, routes) = (facts.profiles.as_ref()?, facts.routes.as_ref()?);
    facts.devices.as_ref()?;
    facts.adapters.as_ref()?;
    let device = facts.device(&port.interface);
    let applied = facts.applied.get(&port.interface);
    if device.is_some_and(|device| device.active.is_some()) && applied.is_none() {
        return None;
    }
    let plan = Expectation::port(port).and_then(|expectation| {
        let missing = match facts.adapter(&port.interface) {
            Some(adapter) => expectation.missing(Some(adapter), routes, &Radio::default()),
            None => Vec::new(),
        };
        port.plan(device, profiles, applied, &missing)
    });
    Some(plan)
}

fn judge_profile(facts: &Facts, port: &Port, plan: Option<Result<Plan>>, report: &mut Report) {
    let area = port.role.as_str();
    if let Some(rival) = rival(facts, port) {
        report.notice(
            area,
            format!(
                "the profile {:?} has a higher priority than the one in use, so it is used after a restart",
                rival.id
            ),
        );
    }
    let advice = format!("`apply {area}` does that");
    match plan {
        None => {}
        Some(Err(error)) => report.problem(area, error.chain()),
        Some(Ok(Plan::Nothing)) => report.good(area, "the stored profile is right"),
        Some(Ok(Plan::NoAdapter)) => {
            report.problem(area, "NetworkManager does not know the adapter");
        }
        Some(Ok(Plan::Unmanaged)) => report.problem(
            area,
            format!(
                "NetworkManager does not manage the adapter. `nmcli device set {} managed yes` changes that",
                port.interface
            ),
        ),
        Some(Ok(Plan::Unreadable { profile })) => report.notice(
            area,
            format!("its profile {profile:?} cannot be read, so it is not judged"),
        ),
        Some(Ok(Plan::Update { profile, diffs, .. })) if diffs.is_empty() => report.notice(
            area,
            format!(
                "the profile {:?} is lost at a restart. `apply {area}` stores it",
                profile.id
            ),
        ),
        Some(Ok(Plan::Update { profile, diffs, .. })) => report.notice(
            area,
            format!(
                "the profile {:?} should change: {}. {advice}",
                profile.id,
                names(&diffs)
            ),
        ),
        // Other rules say what is wrong with the adapter.
        Some(Ok(Plan::Apply { diffs, reasons, .. }))
            if diffs.is_empty() && !reasons.is_empty() =>
        {
            report.good(area, "the stored profile is right");
        }
        Some(Ok(Plan::Apply { diffs, .. })) if diffs.is_empty() && !has_link(facts, port) => {
            report.good(area, "the stored profile is right, for when there is a link");
        }
        Some(Ok(Plan::Apply { profile, diffs, .. })) if diffs.is_empty() => report.problem(
            area,
            format!(
                "the profile {:?} is not in use. `apply {area}` changes that",
                profile.id
            ),
        ),
        Some(Ok(Plan::Apply { profile, diffs, .. })) => report.notice(
            area,
            format!(
                "the adapter differs from its profile {:?}: {}. `apply {area}` brings it back",
                profile.id,
                names(&diffs)
            ),
        ),
        Some(Ok(Plan::Add(_))) => report.problem(
            area,
            format!("there is no profile. `apply {area}` makes one"),
        ),
    }
}

/// Without one, NetworkManager does not use a profile.
fn has_link(facts: &Facts, port: &Port) -> bool {
    let adapter = facts.adapter(&port.interface);
    adapter.is_some_and(|adapter| adapter.carrier)
}

fn names(diffs: &[PropertyDiff]) -> String {
    let names: Vec<_> = diffs.iter().map(|diff| diff.name.as_str()).collect();
    names.join(", ")
}

/// A profile that NetworkManager prefers to the one that a port uses.
fn rival<'a>(facts: &'a Facts, port: &Port) -> Option<&'a Profile> {
    let device: &Device = facts.device(&port.interface)?;
    let active = device.active.as_ref()?;
    let profiles = facts.profiles.as_ref()?;
    let right = profiles
        .iter()
        .find(|profile| profile.uuid == active.uuid)?;
    port.rival(device, right, profiles)
}

/// Whether a port leads to its device.
fn judge_device(facts: &Facts, port: &Port, device: IpAddr, report: &mut Report) {
    let area = port.role.as_str();
    let what = leads_to(port);
    if let Some(adapter) = facts.adapter(&port.interface) {
        // Without a link or an address, there is nothing else to expect.
        let mut addresses = adapter.addresses.iter();
        if !adapter.carrier || !addresses.any(|address| address.cidr == port.address) {
            return;
        }
    }
    match facts.answered(device, Some(&port.interface)) {
        None => {}
        Some(true) => report.good(
            area,
            match sharing_port(facts, port) {
                None => format!("the {what} answers through it"),
                // Their devices are probably connected to each other.
                Some(other) => format!(
                    "the {what} answers through it. Cables that are swapped with {} would not show, as both \
                     are in one network",
                    other.role
                ),
            },
        ),
        Some(false) => {
            let advice = match answering_port(facts, port, device) {
                Some(other) => format!(
                    "It answers through {}, so the cables may be swapped",
                    other.role
                ),
                None => {
                    format!("Check that the cable leads to it, and that its address is {device}")
                }
            };
            report.problem(
                area,
                format!("the {what} does not answer through it. {advice}"),
            );
        }
    }
    if let Some(lookup) = facts.paths.get(&device) {
        judge_path(facts, port, lookup, report);
    }
}

/// Another port in the same network.
fn sharing_port<'a>(facts: &'a Facts, port: &Port) -> Option<&'a Port> {
    let mut others = facts.layout.ports.iter();
    others.find(|other| port.shares_network(other))
}

/// Another port through which a device answered.
fn answering_port<'a>(facts: &'a Facts, port: &Port, device: IpAddr) -> Option<&'a Port> {
    let mut others = facts.layout.ports.iter();
    others.find(|other| {
        other.interface != port.interface
            && facts.answered(device, Some(&other.interface)) == Some(true)
    })
}

/// Which way packets to a port's device take if programs choose no adapter.
fn judge_path(facts: &Facts, port: &Port, lookup: &PathLookup, report: &mut Report) {
    let area = port.role.as_str();
    let what = leads_to(port);
    let used = lookup.path().and_then(|path| path.interface.as_deref());
    let shared = facts
        .layout
        .ports
        .iter()
        .find(|other| port.shares_network(other) && used == Some(other.interface.as_str()));
    match (used, shared) {
        (Some(used), _) if used == port.interface => {
            report.good(area, format!("packets to the {what} leave through it"));
        }
        (_, Some(other)) => report.good(
            area,
            format!(
                "packets to the {what} leave through {}, in the same network, unless a program chooses",
                other.role
            ),
        ),
        (Some(used), None) => report.problem(
            area,
            format!("packets to the {what} leave through {used} instead. `apply {area}` may help"),
        ),
        (None, None) => report.problem(
            area,
            format!("there is no way to the {what}. `apply {area}` may help"),
        ),
    }
}

/// The WiFi adapters that use access points. Others are for something else, and not judged.
fn stations(facts: &Facts) -> Option<Vec<(&str, &WifiFacts)>> {
    let all = facts.wifi.as_ref()?.iter();
    let stations = all.filter(|(_, wifi)| wifi.interface.kind == InterfaceKind::Station);
    Some(stations.map(|(name, wifi)| (name.as_str(), wifi)).collect())
}

/// Whether an adapter is a WiFi adapter that uses access points, if that is known.
fn is_wifi(facts: &Facts, interface: &str) -> Option<bool> {
    if let Some(stations) = stations(facts) {
        return Some(stations.iter().any(|(name, _)| *name == interface));
    }
    facts.adapters.as_ref()?;
    let adapter = facts.adapter(interface);
    Some(adapter.is_some_and(|adapter| adapter.kind == AdapterKind::Wifi))
}

/// Whether the Internet has to be reached through WiFi, if that is known.
fn needs_wifi(facts: &Facts) -> Option<bool> {
    if !facts.layout.networks.is_empty() {
        return Some(true);
    }
    stations(facts).map(|stations| !stations.is_empty())
}

/// Why WiFi cannot be used, if it is off.
fn wifi_is_off(facts: &Facts) -> Option<&'static str> {
    let overview = facts.overview.as_ref()?;
    if !overview.wifi_hardware_enabled {
        return Some("it is turned off by a switch or key of this computer, or by `rfkill`");
    }
    (!overview.wifi_enabled).then_some("it is turned off. `wifi on` turns it on")
}

fn judge_wifi(facts: &Facts, report: &mut Report) {
    let Some(stations) = stations(facts) else {
        return;
    };
    let (area, wanted) = ("WiFi", !facts.layout.networks.is_empty());
    for (name, wifi) in &stations {
        if let Some(link) = wifi.connection() {
            judge_connection(facts, name, wifi, link, report);
        }
    }
    if let Some(why) = wifi_is_off(facts)
        && (wanted || !stations.is_empty())
    {
        let severity = match wanted {
            true => Severity::Problem,
            false => Severity::Notice,
        };
        report.add(severity, area, why);
    } else if stations.is_empty() {
        if wanted {
            report.problem(
                area,
                "there is no WiFi adapter. Check that it is plugged in, and its driver",
            );
        }
    } else if stations.iter().all(|(_, wifi)| wifi.link == Some(None)) {
        let names: Vec<_> = stations.iter().map(|(name, _)| *name).collect();
        let names = match &names[..] {
            [name] => format!("{name} is"),
            names => format!("{} are", names.join(", ")),
        };
        report.problem(
            area,
            format!(
                "{names} not connected. `wifi list` shows what is there, and `wifi use` joins a network"
            ),
        );
    }
}

fn judge_connection(
    facts: &Facts,
    name: &str,
    wifi: &WifiFacts,
    link: &WifiLink,
    report: &mut Report,
) {
    judge_network(facts, name, link, report);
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
        report.notice(name, "uses the slow 2.4 GHz band");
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
            "It can delay packets, so compare `ping` without it. `set` with wifi.powersave=disable turns it off",
        );
    }
    if let (Some(failed), Some(sent)) = (link.tx_failed, link.tx_packets) {
        report.check(
            share(failed, sent) < 0.01,
            Severity::Notice,
            name,
            &format!("{failed} of {sent} packets could not be delivered"),
            "The connection is bad, or was bad for a while",
        );
    }
    judge_access_points(name, wifi, link, report);
    judge_pinning(facts, name, report);
}

fn judge_network(facts: &Facts, name: &str, link: &WifiLink, report: &mut Report) {
    let networks = &facts.layout.networks;
    let Some(preferred) = networks.first() else {
        return;
    };
    let ssid = link.ssid.as_deref().unwrap_or_default();
    let shown = printable_ssid(ssid);
    let back = format!("`wifi use {}` goes back", preferred.role);
    if ssid == preferred.ssid {
        report.good(name, format!("connected to {shown}"));
    } else if networks.iter().any(|known| known.ssid == ssid) {
        report.notice(
            name,
            format!("connected to the backup network {shown}. {back}"),
        );
    } else {
        report.problem(
            name,
            format!("connected to another network, {shown}. {back}"),
        );
    }
}

/// Whether another access point of the network would be better.
fn judge_access_points(name: &str, wifi: &WifiFacts, link: &WifiLink, report: &mut Report) {
    let own = link.signal_average_dbm.or(link.signal_dbm);
    let others = wifi.access_points.iter().flatten();
    let better = others
        .filter(|point| point.ssid.is_some() && point.ssid == link.ssid)
        .filter(|point| point.bssid != link.bssid && point.band >= link.band)
        .filter(|point| point.seen_ms_ago.is_some_and(|age| age < FRESH_MS))
        .filter_map(|point| Some((point.signal_dbm?, point)))
        .max_by(|a, b| a.0.total_cmp(&b.0));
    if let (Some(own), Some((signal, point))) = (own, better)
        && signal >= f64::from(own) + BETTER_DB
    {
        report.notice(
            name,
            format!("{} has a better signal, with {signal:.0} dBm", point.bssid),
        );
    }
}

/// Settings that keep an adapter from choosing the best access point.
fn judge_pinning(facts: &Facts, name: &str, report: &mut Report) {
    let Some(settings) = facts.applied.get(name) else {
        return;
    };
    for property in ["wifi.bssid", "wifi.band", "wifi.channel"] {
        if let Ok(Some(value)) = settings.get(property) {
            report.notice(
                name,
                format!("{property} is {value}, so it does not use other access points"),
            );
        }
    }
}

/// Whether the Internet is reached through WiFi.
fn judge_internet(facts: &Facts, report: &mut Report) {
    for address in INTERNET {
        let (family, severity) = match address {
            IpAddr::V4(_) => (Family::Ipv4, Severity::Problem),
            IpAddr::V6(_) => (Family::Ipv6, Severity::Notice),
        };
        match facts.paths.get(&address).map(PathLookup::path) {
            None => {}
            Some(Some(path)) => {
                judge_way(facts, &format!("{family} packets to it"), path, report);
            }
            Some(None) => report.add(
                severity,
                "Internet",
                format!("there is no way to it with {family}"),
            ),
        }
    }
    if let Some(router) = facts.layout.router.filter(|_| !uses_backup(facts)) {
        judge_router(facts, router, report);
    }
}

/// Whether this computer is in a network of the layout that is not the one whose router the layout has.
fn uses_backup(facts: &Facts) -> bool {
    let joined = |ssid: &str| {
        let mut stations = facts.wifi.iter().flat_map(BTreeMap::values);
        stations.any(|wifi| {
            let link = wifi.connection();
            link.is_some_and(|link| link.ssid.as_deref() == Some(ssid))
        })
    };
    match &facts.layout.networks[..] {
        [preferred, others @ ..] => {
            !joined(&preferred.ssid) && others.iter().any(|other| joined(&other.ssid))
        }
        [] => false,
    }
}

fn judge_router(facts: &Facts, router: IpAddr, report: &mut Report) {
    let area = "Internet";
    let path = |address| facts.paths.get(address).and_then(PathLookup::path);
    // With IPv6, routers have other addresses for this.
    let gateway = path(&INTERNET[0])
        .filter(|path| router.is_ipv4() && leaves_as_it_should(facts, path) == Some(true))
        .and_then(|path| path.gateway);
    if let Some(gateway) = gateway {
        report.check(
            router == gateway,
            Severity::Problem,
            area,
            &format!("the router is {gateway}"),
            &format!("It should be {router}"),
        );
    }
    let Some(way) = path(&router) else {
        // There is no way to the Internet either.
        return;
    };
    judge_way(facts, "packets to the router", way, report);
    match facts.answered(router, None) {
        Some(true) => report.good(area, "the router answers"),
        // In another network, nothing else is to be expected.
        Some(false) if gateway.is_none_or(|gateway| gateway == router) => report.problem(
            area,
            format!("the router, {router}, does not answer. Check the address, and WiFi"),
        ),
        _ => {}
    }
}

/// Whether packets leave through WiFi if they have to. `None` if that is not known.
fn leaves_as_it_should(facts: &Facts, path: &Path) -> Option<bool> {
    let interface = path.interface.as_deref()?;
    Some(!needs_wifi(facts)? || is_wifi(facts, interface)?)
}

fn judge_way(facts: &Facts, packets: &str, path: &Path, report: &mut Report) {
    let Some(good) = leaves_as_it_should(facts, path) else {
        return;
    };
    let interface = path.interface.as_deref().unwrap_or_default();
    let by = match path.table {
        Some(table) if table != MAIN_TABLE && !good => {
            format!(", as table {table} says, and not the main one")
        }
        _ => String::new(),
    };
    report.check(
        good,
        Severity::Problem,
        "Internet",
        &format!("{packets} leave through {interface}{by}"),
        "They should use WiFi, so that measurements are about WiFi",
    );
}

/// Whether an adapter is neither a port nor a WiFi adapter, if that is known.
fn is_other(facts: &Facts, interface: &str) -> Option<bool> {
    let mut ports = facts.layout.ports.iter();
    if ports.any(|port| port.interface == interface) {
        return Some(false);
    }
    is_wifi(facts, interface).map(|is_wifi| !is_wifi)
}

/// Routes through other adapters that may be used instead of WiFi now, or later. Ports have rules of their own.
fn judge_other_routes(facts: &Facts, report: &mut Report) {
    let area = "routes";
    let Some(routes) = &facts.routes else {
        return;
    };
    if facts.wifi.is_none() && facts.adapters.is_none() {
        return;
    }
    let mut any = false;
    for route in routes.iter().filter(|route| is_in_use(route)) {
        let to = match route.to {
            None => format!("default route ({})", route.family),
            Some(to) if to.prefix <= WIDE_PREFIX => format!("route to {to}"),
            Some(to) if was_announced(route) && !is_local(to.address) => {
                format!("route to {to}, which its network announced,")
            }
            Some(_) => continue,
        };
        for name in interfaces(route).filter(|name| is_other(facts, name) == Some(true)) {
            any = true;
            report.notice(
                area,
                format!(
                    "there is a {to} through {name}, which is not in the configuration file. Traffic can use \
                     it instead of WiFi"
                ),
            );
        }
    }
    if !any && !leads_to_internet(facts, |name| is_other(facts, name) == Some(true)) {
        report.good(
            area,
            "no adapter that is not in the configuration file has a route to the Internet in the main table",
        );
    }
}

fn was_announced(route: &Route) -> bool {
    matches!(
        route.protocol,
        RouteProtocol::Ra | RouteProtocol::Dhcp | RouteProtocol::Redirect
    )
}

fn judge_rules(facts: &Facts, report: &mut Report) {
    let Some(rules) = &facts.rules else {
        return;
    };
    let mut unusual = rules.iter().filter(|rule| !rule.is_usual()).peekable();
    if unusual.peek().is_none() {
        report.good("routes", "no rules lead around the main table");
    }
    for rule in unusual {
        report.notice(
            "routes",
            format!(
                "rule {} can send traffic another way: {rule}",
                rule.priority
            ),
        );
    }
}

fn judge_dns(facts: &Facts, dns: &DnsState, report: &mut Report) {
    let area = "DNS";
    let mut any = !dns.global.servers.is_empty();
    for link in dns.links.iter().filter(|link| !link.servers.is_empty()) {
        // systemd-resolved does not have names for all adapters.
        let name = link.interface.as_deref().unwrap_or("an unknown adapter");
        any |= facts.layout.ports.iter().all(|port| port.interface != name);
        if is_other(facts, name) == Some(true) {
            report.notice(
                area,
                format!(
                    "{name}, which is not in the configuration file, has DNS servers: {}. They can be used \
                     instead of WiFi's",
                    list(&link.servers)
                ),
            );
        }
    }
    if any {
        report.good(area, "there are DNS servers");
    } else if !dns.unread.is_empty() {
        // It is not known.
    } else if dns.global.fallback_servers.is_empty() {
        report.problem(area, "there are no DNS servers. Names cannot be looked up");
    } else {
        report.notice(
            area,
            format!(
                "there are only the DNS servers for when there are no others: {}",
                list(&dns.global.fallback_servers)
            ),
        );
    }
}

fn list(servers: &[DnsServer]) -> String {
    let servers: Vec<_> = servers.iter().map(ToString::to_string).collect();
    servers.join(" ")
}

/// Networks that two adapters have are only reached through one of them.
fn judge_overlaps(facts: &Facts, report: &mut Report) {
    let adapters = facts.adapters.iter().flatten();
    let addresses: Vec<_> = adapters
        .flat_map(|adapter| {
            let addresses = adapter.addresses.iter();
            addresses.map(move |address| (adapter.name.as_str(), address))
        })
        .filter(|(_, address)| address.scope == Scope::Global)
        // These have no network.
        .filter(|(_, address)| !address.cidr.is_host())
        .map(|(name, address)| (name, address.cidr))
        .collect();
    let is_planned = |name: &str, cidr| {
        let mut ports = facts.layout.ports.iter();
        ports.any(|port| port.interface == name && port.address == cidr)
    };
    let mut found = BTreeSet::new();
    for (at, (name, cidr)) in addresses.iter().enumerate() {
        for (other, theirs) in &addresses[..at] {
            let planned = is_planned(name, *cidr) && is_planned(other, *theirs);
            if name != other && cidr.overlaps(theirs) && !planned {
                found.insert((*other, *name, cidr.network()));
            }
        }
    }
    for (one, other, network) in found {
        report.problem(
            "networks",
            format!("{one} and {other} are both in {network}. Traffic uses only one of them"),
        );
    }
}
