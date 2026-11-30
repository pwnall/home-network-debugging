//! Judges what was captured, and what the units say about themselves.
//!
//! The rules are for this project's network: the first switch is meant to be the root of the spanning tree,
//! and a Nest unit is the router. They depend on the [`Network`]. See `prompt/live-setup.md`.

use std::collections::BTreeSet;
use std::fmt::Display;
use std::net::{IpAddr, Ipv4Addr};

use serde::Serialize;

use crate::bpdu::{SWITCH_PRIORITY, StpVersion};
use crate::survey::{BridgeView, End, EndReason, LeftOut, Medium, Report, RootPeriod};
use crate::unit::{Role, UnitStatus, WanKind};

/// The software version of the units whose status `docs/nest-wifi-analysis.md` describes.
pub const DESCRIBED_SOFTWARE: &str = "3.78.518349";

/// Bridges send BPDUs every 2 seconds, so that a shorter capture can miss them.
const LONG_ENOUGH_SECONDS: f64 = 10.0;

/// Units that started more recently are worth a look.
const LONG_UPTIME_SECONDS: u64 = 24 * 3600;

/// How important a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// As it should be.
    Good,
    /// Worth knowing. Not necessarily wrong.
    Notice,
    /// Likely hurts the network, or makes the report unreliable.
    Problem,
}

/// Something that was found out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// How important it is.
    pub severity: Severity,
    /// What it is about.
    pub area: &'static str,
    /// What was found, and what could be done.
    pub text: String,
}

#[derive(Default)]
struct Findings(Vec<Finding>);

impl Findings {
    fn add(&mut self, severity: Severity, area: &'static str, text: impl Into<String>) {
        self.0.push(Finding {
            severity,
            area,
            text: text.into(),
        });
    }

    /// The most important ones first.
    fn sorted(mut self) -> Vec<Finding> {
        self.0
            .sort_by_key(|finding| std::cmp::Reverse(finding.severity));
        self.0
    }
}

/// Which network a capture is from. That decides what is right there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Network {
    /// The home network, with a port of a switch or a Nest unit at the other end of the cable.
    Home {
        /// The address of the Nest router, if it is known.
        router: Option<IpAddr>,
    },
    /// The network between the Internet gateway and the Nest router.
    Gateway {
        /// The address of the gateway, if it is known.
        gateway: Option<IpAddr>,
    },
}

impl Network {
    /// The device that should answer as a DHCP server, and the name of its address in the configuration file.
    const fn dhcp_server(self) -> (Option<IpAddr>, &'static str, &'static str) {
        match self {
            Self::Home { router } => (router, "the router", "router.ip"),
            Self::Gateway { gateway } => (gateway, "the gateway", "gateway.ip"),
        }
    }
}

/// Judges a capture.
#[must_use]
pub fn judge_report(report: &Report, network: Network) -> Vec<Finding> {
    let mut findings = Findings::default();
    judge_end(report, &mut findings);
    judge_frames(report, &mut findings);
    judge_dhcp(report, network, &mut findings);
    // It is not known what the gateway and its side of the Nest router send.
    if matches!(network, Network::Home { .. }) {
        judge_spanning_tree(report, &mut findings);
        judge_routers(report, &mut findings);
    }
    findings.sorted()
}

fn judge_end(report: &Report, findings: &mut Findings) {
    let End {
        reason,
        dropped,
        link_changes,
        ..
    } = &report.end;
    let area = "capture";
    if let EndReason::Failed(error) = reason {
        findings.add(
            Severity::Problem,
            area,
            format!(
                "the capture ended early: {error}. What is missing here may just not have been seen"
            ),
        );
    }
    // Files usually do not say.
    let is_live = report.medium != Medium::File;
    match dropped {
        Some(0) => {}
        Some(dropped) => findings.add(
            Severity::Problem,
            area,
            format!(
                "frames that were lost because the computer was too slow: {dropped}. What is missing here \
                 may just not have been seen"
            ),
        ),
        None if is_live => findings.add(
            Severity::Notice,
            area,
            "it is not known whether frames were lost",
        ),
        None => {}
    }
    match link_changes {
        Some(0) => {}
        Some(changes) => findings.add(
            Severity::Problem,
            area,
            format!("the link went down or came back during the capture. Changes: {changes}"),
        ),
        None if is_live => findings.add(
            Severity::Notice,
            area,
            "it is not known whether the link went down during the capture",
        ),
        None => {}
    }
}

fn judge_frames(report: &Report, findings: &mut Findings) {
    if report.frames == 0 {
        findings.add(Severity::Problem, "capture", "there are no frames at all");
    }
    if report.cut_short > 0 {
        let text = format!("frames that the capture cut short: {}", report.cut_short);
        findings.add(Severity::Notice, "capture", text);
    }
    judge_left_out(&report.left_out, findings);
    for (what, count) in &report.malformed {
        findings.add(
            Severity::Notice,
            "frames",
            format!("wrong frames: {count}. {what}"),
        );
    }
}

fn judge_left_out(left_out: &LeftOut, findings: &mut Findings) {
    for (count, what) in [
        (left_out.frames_of_senders, "frames of further senders"),
        (left_out.bpdus_of_bridges, "BPDUs of further bridges"),
        (
            left_out.advertisements_of_routers,
            "advertisements of further IPv6 routers",
        ),
        (
            left_out.answers_of_dhcp_servers,
            "answers of further DHCP servers",
        ),
    ] {
        if count > 0 {
            findings.add(
                Severity::Problem,
                "capture",
                format!(
                    "there was too much to keep track of, so something that matters can be missing here. \
                     Left out: {count} {what}"
                ),
            );
        }
    }
    for (count, what) in [
        (left_out.device_details, "addresses, ports and priorities"),
        (
            left_out.sender_details,
            "messages, addresses and services of senders",
        ),
        (
            left_out.root_periods,
            "changes of the root, or of its distance",
        ),
        (left_out.events, "events"),
    ] {
        if count > 0 {
            let text = format!("there was too much to list. Left out: {count} {what}");
            findings.add(Severity::Notice, "capture", text);
        }
    }
}

fn judge_spanning_tree(report: &Report, findings: &mut Findings) {
    let area = "STP";
    if report.bridges.is_empty() {
        let text = match report.medium {
            Medium::Wifi => {
                "access points do not pass BPDUs on, so that a WiFi interface cannot show them. Use a \
                 wired one"
            }
            _ if report.seconds < LONG_ENOUGH_SECONDS => {
                "no BPDU was seen, but the capture is short. Bridges send one every 2 seconds"
            }
            Medium::Wired => {
                "no BPDU was seen. STP is off on the switch, the switch keeps BPDUs from this port, or \
                 the network adapter drops them. Try --promiscuous to rule out the last one"
            }
            Medium::File => "there is no BPDU",
        };
        findings.add(Severity::Notice, area, text);
        return;
    }
    judge_flooding(&report.bridges, findings);
    for bridge in &report.bridges {
        judge_bridge(bridge, report.bridges.len() == 1, findings);
    }
    if report.topology_change_notices > 0 {
        findings.add(
            Severity::Notice,
            area,
            format!(
                "notices of a changed topology: {}",
                report.topology_change_notices
            ),
        );
    }
}

/// The name of a bridge in a text.
fn name(bridge: &BridgeView) -> String {
    match bridge.bridge {
        Some(bridge) => format!("bridge {}", bridge.mac),
        None => format!("the bridge of {}", join(&bridge.sources)),
    }
}

/// Each port gets the BPDUs of one bridge, unless something passes BPDUs on that should take them in.
fn judge_flooding(bridges: &[BridgeView], findings: &mut Findings) {
    let nest: Vec<_> = bridges
        .iter()
        .filter(|bridge| bridge.is_google())
        .map(name)
        .collect();
    let nest_names = nest.join(", ");
    match (bridges.len(), nest.len()) {
        (1, 0) => {}
        (1, _) => findings.add(
            Severity::Notice,
            "STP",
            format!(
                "BPDUs come directly from a Nest unit ({nest_names}). Either this computer is plugged into \
                 it, or the switch floods BPDUs, because STP is off"
            ),
        ),
        (count, 0) => findings.add(
            Severity::Notice,
            "STP",
            format!(
                "{count} bridges send BPDUs here. Behind a switch that takes part in STP, only that switch \
                 does"
            ),
        ),
        (count, _) => findings.add(
            Severity::Problem,
            "STP",
            format!(
                "a switch on the way floods BPDUs: those of {count} bridges arrive here, also from Nest units \
                 ({nest_names}). STP is off on it, or it has none. It then does not break the loop \
                 of the units' cables and the mesh, so that only the units can. Turn STP on, and give the \
                 first switch the priority {SWITCH_PRIORITY}"
            ),
        ),
    }
}

/// `alone` says whether there is no other bridge.
fn judge_bridge(bridge: &BridgeView, alone: bool, findings: &mut Findings) {
    let area = "STP";
    if let Some(period) = bridge.root() {
        judge_root(bridge, period, alone, findings);
    }
    if bridge.root_changes > 0 {
        findings.add(
            Severity::Notice,
            area,
            format!(
                "{}: changes of the root bridge: {}. --events shows when",
                name(bridge),
                bridge.root_changes
            ),
        );
    }
    if bridge.topology_changes > 0 {
        findings.add(
            Severity::Notice,
            area,
            format!(
                "{}: changes of the topology: {}, announced with {} BPDUs. Each makes the switches forget \
                 where devices are, which can delay traffic. The switches tell the roles of their ports, \
                 see `trendnet-teg3102ws-config`",
                name(bridge),
                bridge.topology_changes,
                bridge.topology_change_bpdus
            ),
        );
    }
}

fn judge_root(bridge: &BridgeView, period: &RootPeriod, alone: bool, findings: &mut Findings) {
    let RootPeriod { root, cost, .. } = period;
    let name = name(bridge);
    let (severity, text) = if root.mac.is_google() && bridge.is_google() {
        let why = if alone {
            ", as it should be without a switch"
        } else {
            ""
        };
        (
            Severity::Notice,
            format!("{name}: a Nest unit is the root bridge ({root}){why}"),
        )
    } else if root.mac.is_google() {
        (
            Severity::Problem,
            format!(
                "{name}: a Nest unit is the root bridge ({root}), so the switch lost the election. Give the \
                 first switch the priority {SWITCH_PRIORITY}, for which there is \
                 `trendnet-teg3102ws-config`"
            ),
        )
    } else if root.base_priority() == SWITCH_PRIORITY {
        let distance = match bridge.is_root() {
            Some(true) => "It is at the other end of the cable".to_owned(),
            // The distance is only told within a region.
            _ if *cost == 0 && bridge.version == StpVersion::Mstp => {
                "It is in the same MSTP region as the bridge at the other end of the cable"
                    .to_owned()
            }
            _ => format!(
                "It is behind the bridge at the other end of the cable, at cost {cost}. That is right for \
                 the second switch"
            ),
        };
        (
            Severity::Good,
            format!(
                "{name}: the root bridge is {root}, with the priority of the first switch. {distance}"
            ),
        )
    } else {
        (
            Severity::Notice,
            format!(
                "{name}: the root bridge is {root}. The first switch should be it, with the priority \
                 {SWITCH_PRIORITY}"
            ),
        )
    };
    findings.add(severity, "STP", text);
}

fn judge_dhcp(report: &Report, network: Network, findings: &mut Findings) {
    let area = "DHCP";
    let servers = &report.dhcp_servers;
    let (expected, name, key) = network.dhcp_server();
    let expected = match expected {
        Some(IpAddr::V4(address)) => Some(address),
        // The servers give IPv4 addresses.
        _ => None,
    };
    for server in servers {
        let address = server.address;
        let senders = join(&server.senders);
        if expected.is_some_and(|expected| expected != address) {
            findings.add(
                Severity::Problem,
                area,
                format!(
                    "{address} answers as a DHCP server, and is not {name}. Answers: {}, from {senders}",
                    server.answers
                ),
            );
        }
        if server.senders.len() > 1 {
            findings.add(
                Severity::Problem,
                area,
                format!(
                    "several devices answer as the DHCP server {address}: {senders}. One of them may be a \
                     second router, such as one that was reset"
                ),
            );
        } else if matches!(network, Network::Home { .. })
            && expected == Some(address)
            && !server.senders.iter().any(|sender| sender.is_google())
        {
            findings.add(
                Severity::Notice,
                area,
                format!(
                    "{senders} answers as a DHCP server with the router's address {address}, but not from \
                     an Ethernet address of a Nest unit"
                ),
            );
        }
    }
    if expected.is_some() {
        return;
    }
    let addresses: BTreeSet<Ipv4Addr> = servers.iter().map(|server| server.address).collect();
    match servers.len() {
        0 => {}
        1 => findings.add(
            Severity::Notice,
            area,
            format!(
                "{} answers as a DHCP server. Whether that is {name} was not checked, as that one's \
                 IPv4 address is not known. `{key}` in the configuration file can have it",
                join(&addresses)
            ),
        ),
        _ => findings.add(
            Severity::Problem,
            area,
            format!("there are several DHCP servers: {}", join(&addresses)),
        ),
    }
}

fn judge_routers(report: &Report, findings: &mut Findings) {
    for router in &report.routers {
        if router.mac.is_google() || router.longest_lifetime_seconds == 0 {
            continue;
        }
        let vendor = router.vendor.unwrap_or("unknown vendor");
        let address = router
            .address
            .map_or_else(String::new, |address| format!(" {address}"));
        findings.add(
            Severity::Notice,
            "IPv6",
            format!(
                "{}{address} ({vendor}) offers itself as the default router, and is not a Nest unit. \
                 Devices that take the offer bypass the Nest units",
                router.mac
            ),
        );
    }
}

/// Judges what units say about themselves. `statuses` has their addresses, too.
///
/// What the units say about their Ethernet links is left out. It does not show whether they are wired, see
/// `docs/nest-wifi-analysis.md`.
#[must_use]
pub fn judge_units(statuses: &[(String, UnitStatus)]) -> Vec<Finding> {
    let mut findings = Findings::default();
    for (host, status) in statuses {
        judge_wan(host, status, &mut findings);
        if let Some(uptime) = status.uptime_seconds
            && uptime < LONG_UPTIME_SECONDS
        {
            findings.add(
                Severity::Notice,
                "uptime",
                format!("{host} restarted {} min ago", uptime / 60),
            );
        }
    }
    judge_roles(statuses, &mut findings);
    judge_software(statuses, &mut findings);
    let channels = different(statuses, |status| status.mesh.channel);
    if channels.len() > 1 {
        findings.add(
            Severity::Notice,
            "mesh",
            format!(
                "the units name different mesh channels: {}",
                join(&channels)
            ),
        );
    }
    findings.sorted()
}

/// Only the root's WAN address means something. It is not known what the one of a leaf is.
fn judge_wan(host: &str, status: &UnitStatus, findings: &mut Findings) {
    match &status.role {
        Some(Role::Root) => {}
        Some(Role::Leaf) => return,
        other => {
            let role = match other {
                Some(role) => format!("its role is {role}"),
                None => "it does not say which role it has".to_owned(),
            };
            let kind = match status.wan_kind() {
                Some(WanKind::Private) => {
                    "private. If it is the router, addresses are translated twice".to_owned()
                }
                Some(kind) => kind.to_string(),
                None => "unknown".to_owned(),
            };
            findings.add(
                Severity::Notice,
                "WAN",
                format!(
                    "it is not known whether {host} is the router, as {role}. The kind of its WAN address: \
                     {kind}"
                ),
            );
            return;
        }
    }
    let (severity, text) = match status.wan_kind() {
        Some(WanKind::Public) => (
            Severity::Good,
            format!("the router {host} has a public address"),
        ),
        Some(WanKind::Private) => (
            Severity::Problem,
            format!(
                "the router {host} has a private WAN address, so addresses are translated twice. See IP \
                 Passthrough in docs/gateway-analysis.md"
            ),
        ),
        Some(WanKind::CarrierNat) => (
            Severity::Notice,
            format!("the router {host} is behind the Internet provider's address translation"),
        ),
        Some(WanKind::None) => (
            Severity::Problem,
            format!("the router {host} has no WAN address"),
        ),
        None => (
            Severity::Notice,
            format!("the router {host} does not say which WAN address it has"),
        ),
    };
    findings.add(severity, "WAN", text);
}

fn judge_roles(statuses: &[(String, UnitStatus)], findings: &mut Findings) {
    let roots = statuses
        .iter()
        .filter(|(_, status)| status.role == Some(Role::Root))
        .count();
    if roots != 1 && statuses.len() > 1 {
        findings.add(
            Severity::Notice,
            "roles",
            format!(
                "{roots} of {} units say that they are the root",
                statuses.len()
            ),
        );
    }
}

fn judge_software(statuses: &[(String, UnitStatus)], findings: &mut Findings) {
    let versions = different(statuses, |status| status.software.clone());
    if versions.len() > 1 {
        findings.add(
            Severity::Notice,
            "software",
            format!("the units run different versions: {}", join(&versions)),
        );
    }
    for version in versions {
        if version == DESCRIBED_SOFTWARE {
            findings.add(
                Severity::Good,
                "software",
                format!("version {version}, which docs/nest-wifi-analysis.md describes"),
            );
        } else {
            findings.add(
                Severity::Notice,
                "software",
                format!(
                    "version {version}. docs/nest-wifi-analysis.md describes {DESCRIBED_SOFTWARE}, so values \
                     can be missing, or mean something else"
                ),
            );
        }
    }
}

fn different<T: Ord>(
    statuses: &[(String, UnitStatus)],
    value: impl Fn(&UnitStatus) -> Option<T>,
) -> BTreeSet<T> {
    statuses
        .iter()
        .filter_map(|(_, status)| value(status))
        .collect()
}

fn join<T: Display>(values: &BTreeSet<T>) -> String {
    let values: Vec<_> = values.iter().map(ToString::to_string).collect();
    values.join(", ")
}
