//! Judging what the status and settings pages show.
//!
//! The rules are for this project's network: the gateway is in IP Passthrough mode, with a router behind
//! it that does Wi-Fi, NAT and firewalling. See `docs/gateway-basics.md`.

use serde::Serialize;

use crate::client::Gateway;
use crate::error::Result;
use crate::page::Page;
use crate::settings::PageSettings;
use crate::status::{
    Broadband, Device, Fiber, Firewall, Lan, NatTable, SpeedResult, SystemInfo,
    public_address_is_used,
};

/// The software version that this library was tested with.
pub const TESTED_SOFTWARE: &str = "6.40.4";

/// A share of dropped packets that is worth a look. Short bursts always drop a few, as the Internet
/// connection is faster than the gateway's usual 1 Gbps ports.
const NOTABLE_DROPS: f64 = 1e-4;

/// The smallest distance to an optical warning threshold, in dB, that is comfortable.
const OPTICAL_MARGIN_DB: f64 = 2.0;

/// The longest lease, in seconds, after which a router that got a private address asks again soon enough.
const LONGEST_GOOD_LEASE: u64 = 3600;

/// How important a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// As it should be.
    Good,
    /// Worth knowing. Not necessarily wrong.
    Notice,
    /// Likely hurts the network.
    Problem,
}

/// Something that the gateway's pages show.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// How important it is.
    pub severity: Severity,
    /// What it is about.
    pub area: &'static str,
    /// What was found, and what could be done.
    pub text: String,
}

/// What findings are based on. Parts that could not be read are `None`.
#[derive(Debug, Clone, Default)]
#[allow(missing_docs)]
pub struct Facts {
    pub system: Option<SystemInfo>,
    pub wan: Option<Broadband>,
    pub fiber: Option<Fiber>,
    pub lan: Option<Lan>,
    pub firewall: Option<Firewall>,
    pub devices: Option<Vec<Device>>,
    pub nat: Option<NatTable>,
    pub speed: Option<Vec<SpeedResult>>,
    pub passthrough: Option<PageSettings>,
    pub dhcp: Option<PageSettings>,
    pub firewall_advanced: Option<PageSettings>,
    pub wifi: Option<PageSettings>,
    /// Pages that could not be read, and why.
    pub unread: Vec<String>,
}

impl Gateway {
    /// Reads everything that findings are based on.
    ///
    /// # Errors
    ///
    /// When the gateway cannot be reached at all. Single pages that fail are left out.
    pub async fn facts(&mut self) -> Result<Facts> {
        let mut facts = Facts {
            system: Some(self.system_info().await?),
            ..Facts::default()
        };
        let mut unread = Vec::new();
        facts.wan = keep(self.broadband().await, &mut unread);
        facts.fiber = keep(self.fiber().await, &mut unread);
        facts.lan = keep(self.lan().await, &mut unread);
        facts.firewall = keep(self.firewall().await, &mut unread);
        facts.devices = keep(self.devices().await, &mut unread);
        if self.can_read(Page::NatTable) {
            facts.nat = keep(self.nat_table().await, &mut unread);
            facts.speed = keep(self.speed_history().await, &mut unread);
            facts.passthrough = keep(self.settings(Page::IpPassthrough).await, &mut unread);
            facts.dhcp = keep(self.settings(Page::Dhcp).await, &mut unread);
            facts.firewall_advanced =
                keep(self.settings(Page::FirewallAdvanced).await, &mut unread);
            facts.wifi = keep(self.settings(Page::WifiAdvanced).await, &mut unread);
        }
        facts.unread = unread;
        Ok(facts)
    }
}

fn keep<T>(result: Result<T>, unread: &mut Vec<String>) -> Option<T> {
    result.map_err(|error| unread.push(error.to_string())).ok()
}

/// Judges facts. The most important findings come first.
#[must_use]
pub fn judge(facts: &Facts) -> Vec<Finding> {
    let mut report = Report::default();
    for error in &facts.unread {
        report.add(Severity::Problem, "tool", error.clone());
    }
    if let Some(system) = &facts.system {
        judge_system(system, &mut report);
    }
    if let Some(wan) = &facts.wan {
        judge_wan(wan, &mut report);
    }
    if let Some(fiber) = &facts.fiber {
        judge_fiber(fiber, &mut report);
    }
    if let Some(lan) = &facts.lan {
        judge_lan(lan, &mut report);
    }
    if let Some(nat) = &facts.nat {
        let share = f64::from(nat.in_use) / f64::from(nat.available.max(1));
        report.check(
            share < 0.7,
            Severity::Problem,
            "NAT",
            format!("{} of {} sessions are in use", nat.in_use, nat.available),
        );
    }
    if let Some(speed) = &facts.speed {
        judge_speed(speed, &mut report);
    }
    judge_firewall(facts, &mut report);
    if let Some(wifi) = &facts.wifi {
        for (name, band) in [("wl80211on", "2.4 GHz"), ("wl80211on_5", "5 GHz")] {
            if let Some(setting) = wifi.fields.get(name) {
                report.check(
                    setting.value == "off",
                    Severity::Notice,
                    "Wi-Fi",
                    format!(
                        "the gateway's {band} radio is {}. The router behind it does Wi-Fi",
                        setting.value
                    ),
                );
            }
        }
    }
    let mut findings = report.findings;
    findings.sort_by_key(|finding| std::cmp::Reverse(finding.severity));
    findings
}

#[derive(Default)]
struct Report {
    findings: Vec<Finding>,
}

impl Report {
    fn add(&mut self, severity: Severity, area: &'static str, text: String) {
        self.findings.push(Finding {
            severity,
            area,
            text,
        });
    }

    /// Adds a finding that is good if `good`, and `otherwise` if not.
    fn check(&mut self, good: bool, otherwise: Severity, area: &'static str, text: String) {
        self.add(if good { Severity::Good } else { otherwise }, area, text);
    }
}

fn judge_system(system: &SystemInfo, report: &mut Report) {
    let software = system.software.as_deref().unwrap_or("unknown");
    report.check(
        software == TESTED_SOFTWARE,
        Severity::Notice,
        "software",
        format!("version {software}. This tool was tested with {TESTED_SOFTWARE}"),
    );
    if let Some(uptime) = system.uptime {
        let hours = uptime.as_secs() / 3600;
        report.check(
            hours >= 24,
            Severity::Notice,
            "uptime",
            format!(
                "the last restart was {} days and {} hours ago",
                hours / 24,
                hours % 24
            ),
        );
    }
}

fn judge_wan(wan: &Broadband, report: &mut Report) {
    report.check(
        wan.up,
        Severity::Problem,
        "Internet",
        format!("the connection is {}", if wan.up { "up" } else { "down" }),
    );
    if let Some(state) = &wan.pon_state {
        report.check(
            state.contains("O5"),
            Severity::Problem,
            "fiber",
            format!("the optical link is in state {state}. O5 is normal"),
        );
    }
    if let Some(up) = wan.ipv6_up {
        report.check(
            up,
            Severity::Problem,
            "IPv6",
            format!("IPv6 is {}", if up { "available" } else { "not available" }),
        );
    }
    if let (Some(mbps), Some(duplex)) = (wan.line_mbps, &wan.line_duplex) {
        report.check(
            mbps >= 10_000 && duplex == "full",
            Severity::Problem,
            "fiber",
            format!("the link to the optical module runs at {mbps} Mbps, {duplex} duplex"),
        );
    }
    for (name, mtu) in [("IPv4", wan.mtu), ("IPv6", wan.ipv6_mtu)] {
        if let Some(mtu) = mtu {
            report.check(
                mtu >= 1500,
                Severity::Notice,
                "Internet",
                format!("the {name} MTU is {mtu}"),
            );
        }
    }
    let counters = &wan.counters;
    let errors = [counters.rx_errors, counters.tx_errors, counters.collisions];
    if errors.iter().any(Option::is_some) {
        let errors: u64 = errors.iter().flatten().sum();
        report.check(
            errors == 0,
            Severity::Problem,
            "Internet",
            format!("{errors} errors since the last restart"),
        );
    }
    for (direction, drops, packets) in [
        ("from", counters.rx_drops, counters.rx_packets),
        ("to", counters.tx_drops, counters.tx_packets),
    ] {
        judge_drops(&format!("{direction} the Internet"), drops, packets, report);
    }
}

fn judge_drops(what: &str, drops: Option<u64>, packets: Option<u64>, report: &mut Report) {
    let (Some(drops), Some(packets)) = (drops, packets) else {
        return;
    };
    let share = drops as f64 / packets.max(1) as f64;
    report.check(
        share < NOTABLE_DROPS,
        Severity::Notice,
        "drops",
        format!(
            "{drops} of {packets} packets {what} were dropped ({:.4}%)",
            share * 100.0
        ),
    );
}

fn judge_fiber(fiber: &Fiber, report: &mut Report) {
    if fiber.up == Some(false) {
        report.add(
            Severity::Problem,
            "fiber",
            "the optical link is down".to_owned(),
        );
    }
    if fiber.tx_fault == Some(true) || fiber.rx_lost == Some(true) {
        report.add(
            Severity::Problem,
            "fiber",
            "the optical module reports a fault or no light".to_owned(),
        );
    }
    for (name, unit, reading, comfortable) in [
        ("received power", "dBm", fiber.rx_power, OPTICAL_MARGIN_DB),
        ("transmitted power", "dBm", fiber.tx_power, 0.0),
        ("temperature", "°C", fiber.temperature, 5.0),
    ] {
        let Some(reading) = reading else {
            continue;
        };
        let margin = reading.margin();
        let severity = if reading.is_flagged() || margin.is_some_and(|margin| margin < 0.0) {
            Severity::Problem
        } else if margin.is_some_and(|margin| margin < comfortable) {
            Severity::Notice
        } else {
            Severity::Good
        };
        let mut text = format!("{name} {:.1} {unit}", reading.value);
        if let Some(margin) = margin {
            text += &format!(", {margin:.1} from its warning threshold");
        }
        if reading.is_flagged() {
            text += ", and the module reports a warning";
        }
        report.add(severity, "fiber", text);
    }
    // The laser of an old module needs more and more current.
    if let Some(bias) = fiber.tx_bias {
        let bad = bias.is_flagged() || bias.margin().is_some_and(|margin| margin < 0.0);
        report.check(
            !bad,
            Severity::Problem,
            "fiber",
            format!(
                "the laser's current is {}. High currents mean an old module",
                if bad { "out of its range" } else { "normal" }
            ),
        );
    }
    // Its value is cut off, so that only the module's own judgement means something.
    if fiber.vcc.is_some_and(|vcc| vcc.is_flagged()) {
        report.add(
            Severity::Problem,
            "fiber",
            "the module reports a warning about its supply voltage".to_owned(),
        );
    }
}

fn judge_lan(lan: &Lan, report: &mut Report) {
    for port in lan.ports.iter().filter(|port| port.up == Some(true)) {
        let mbps = port.mbps.unwrap_or_default();
        report.check(
            mbps >= 1000,
            Severity::Problem,
            "Ethernet",
            format!("port {} runs at {mbps} Mbps", port.number),
        );
        let errors = [port.tx.errors, port.rx.errors]
            .iter()
            .flatten()
            .sum::<u64>();
        report.check(
            errors == 0,
            Severity::Problem,
            "Ethernet",
            format!("{errors} errors on port {}", port.number),
        );
        let what = format!("to port {}", port.number);
        judge_drops(&what, port.tx.dropped, port.tx.packets, report);
        let what = format!("from port {}", port.number);
        judge_drops(&what, port.rx.dropped, port.rx.packets, report);
    }
    if lan.ports.iter().all(|port| port.up != Some(true)) {
        report.add(
            Severity::Problem,
            "Ethernet",
            "nothing is connected to the Ethernet ports".to_owned(),
        );
    }
}

fn judge_speed(results: &[SpeedResult], report: &mut Report) {
    for direction in ["downstream", "upstream"] {
        let speeds: Vec<f64> = results
            .iter()
            .filter(|result| result.direction == direction)
            .filter_map(|result| result.mbps)
            .collect();
        let (Some(&last), Some(best)) = (
            speeds.first(),
            speeds.iter().copied().max_by(f64::total_cmp),
        ) else {
            continue;
        };
        report.check(
            last >= best * 0.8,
            Severity::Notice,
            "speed",
            format!(
                "the last {direction} speed test gave {last:.0} Mbps. The best of {} gave {best:.0}",
                speeds.len()
            ),
        );
    }
    for result in results.iter().filter(|result| result.status != "Success") {
        report.add(
            Severity::Notice,
            "speed",
            format!(
                "the {} test at {} ended with {}",
                result.direction, result.time, result.status
            ),
        );
    }
}

fn judge_firewall(facts: &Facts, report: &mut Report) {
    if let Some(firewall) = &facts.firewall {
        if let Some(on) = firewall.ip_passthrough {
            report.check(
                on,
                Severity::Problem,
                "passthrough",
                if on {
                    "IP Passthrough is on".to_owned()
                } else {
                    "IP Passthrough is off, so addresses are translated twice".to_owned()
                },
            );
        }
        let used = facts.devices.as_ref().and_then(|devices| {
            let public = facts.wan.as_ref().and_then(|wan| wan.ipv4.as_deref());
            public_address_is_used(devices, public)
        });
        if let (Some(true), Some(used)) = (firewall.ip_passthrough, used) {
            report.check(
                used,
                Severity::Problem,
                "passthrough",
                if used {
                    "a device has the public address".to_owned()
                } else {
                    "IP Passthrough is on, but no device has the public address, so addresses are \
                     translated twice. The router keeps a private address until its lease ends. \
                     Restarting the router makes it ask again"
                        .to_owned()
                },
            );
        }
        if firewall.packet_filter == Some(true) {
            report.add(
                Severity::Notice,
                "firewall",
                "packet filters are on, in addition to the router's firewall".to_owned(),
            );
        }
    }
    if let Some(mode) = facts
        .passthrough
        .as_ref()
        .and_then(|settings| settings.fields.get("passmode"))
        .filter(|mode| mode.editable)
    {
        report.check(
            mode.value == "dhcps-fixed",
            Severity::Notice,
            "passthrough",
            match mode.value.as_str() {
                "dhcps-fixed" => "only the chosen device can get the public address".to_owned(),
                "dhcps-fcfs" => {
                    "the first device to ask gets the public address. Another device on \
                                 the gateway's ports could take it from the router. `passmode` \
                                 dhcps-fixed with the router's MAC address prevents that"
                        .to_owned()
                }
                other => format!("the mode is {other}"),
            },
        );
    }
    if let Some(seconds) = facts.dhcp.as_ref().and_then(lease_seconds) {
        report.check(
            seconds <= LONGEST_GOOD_LEASE,
            Severity::Notice,
            "passthrough",
            format!(
                "the lease of ordinary addresses is {} minutes. A router that asks for an address while \
                 the gateway is starting keeps a private one for about half of that",
                seconds / 60
            ),
        );
    }
    let Some(advanced) = &facts.firewall_advanced else {
        return;
    };
    for (name, what) in [
        ("algsip", "rewrites the packets of calls that use SIP"),
        ("algesp", "interferes with VPNs that use IPsec"),
        (
            "reflexive",
            "blocks IPv6 connections from the Internet that the router may allow",
        ),
    ] {
        if let Some(setting) = advanced.fields.get(name) {
            report.check(
                setting.value == "off",
                Severity::Notice,
                "firewall",
                format!("{name} is {}. When on, it {what}", setting.value),
            );
        }
    }
}

/// The lease of the addresses that the gateway hands out.
fn lease_seconds(dhcp: &PageSettings) -> Option<u64> {
    let value = |name: &str| dhcp.fields.get(name)?.value.parse::<u64>().ok();
    let (days, hours) = (value("dhcpday")?, value("dhcphour")?);
    let (minutes, seconds) = (value("dhcpmin")?, value("dhcpsec")?);
    Some(((days * 24 + hours) * 60 + minutes) * 60 + seconds)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::document::Document;
    use crate::status::{Port, PortCounters, Reading, Thresholds};

    fn worst(facts: &Facts) -> Option<Finding> {
        judge(facts).into_iter().next()
    }

    fn port(mbps: u64, dropped: u64) -> Port {
        Port {
            number: 1,
            up: Some(true),
            mbps: Some(mbps),
            tx: PortCounters {
                packets: Some(1_000_000),
                dropped: Some(dropped),
                errors: Some(0),
                ..PortCounters::default()
            },
            ..Port::default()
        }
    }

    fn lan(port: Port) -> Facts {
        Facts {
            lan: Some(Lan {
                ipv4: None,
                dhcp: None,
                dhcp_start: None,
                dhcp_end: None,
                dhcp_leases: None,
                ip_passthrough: None,
                ip_passthrough_address: None,
                interfaces: Vec::new(),
                ipv6_subnet: None,
                ipv6_delegated: None,
                ipv6_tx_discards: None,
                ports: vec![port],
            }),
            ..Facts::default()
        }
    }

    #[test]
    fn slow_ports_are_problems_and_drops_are_notices() {
        assert_eq!(worst(&lan(port(1000, 0))).unwrap().severity, Severity::Good);
        assert_eq!(
            worst(&lan(port(1000, 99))).unwrap().severity,
            Severity::Good
        );
        assert_eq!(
            worst(&lan(port(1000, 500))).unwrap().severity,
            Severity::Notice
        );
        let slow = worst(&lan(port(100, 500))).unwrap();
        assert_eq!(slow.severity, Severity::Problem);
        assert!(slow.text.contains("100 Mbps"));
    }

    #[test]
    fn optical_readings_are_judged_by_their_margin() {
        let fiber = |value, flagged| Facts {
            fiber: Some(Fiber {
                rx_power: Some(Reading {
                    value,
                    alarm: None,
                    warning: Some(Thresholds {
                        low: -28.5,
                        high: -7.0,
                        flagged,
                    }),
                }),
                ..Fiber::default()
            }),
            ..Facts::default()
        };
        assert_eq!(
            worst(&fiber(-24.0, false)).unwrap().severity,
            Severity::Good
        );
        assert_eq!(
            worst(&fiber(-27.0, false)).unwrap().severity,
            Severity::Notice
        );
        assert_eq!(
            worst(&fiber(-29.0, false)).unwrap().severity,
            Severity::Problem
        );
        assert_eq!(
            worst(&fiber(-24.0, true)).unwrap().severity,
            Severity::Problem
        );
    }

    #[test]
    fn everything_that_the_optical_module_reports_is_judged() {
        let reading = |flagged| Reading {
            value: 3.0,
            alarm: None,
            // As cut off as the page shows the voltage.
            warning: Some(Thresholds {
                low: 3.0,
                high: 3.0,
                flagged,
            }),
        };
        let judge = |fiber: Fiber| {
            worst(&Facts {
                fiber: Some(fiber),
                ..Facts::default()
            })
            .map(|finding| finding.severity)
        };
        let bias = |tx_bias| Fiber {
            tx_bias: Some(tx_bias),
            ..Fiber::default()
        };
        assert_eq!(judge(bias(reading(true))), Some(Severity::Problem));
        assert_eq!(judge(bias(reading(false))), Some(Severity::Good));
        let vcc = |flagged| Fiber {
            vcc: Some(reading(flagged)),
            ..Fiber::default()
        };
        assert_eq!(judge(vcc(true)), Some(Severity::Problem));
        assert_eq!(judge(vcc(false)), None);
        let down = Fiber {
            up: Some(false),
            ..Fiber::default()
        };
        assert_eq!(judge(down), Some(Severity::Problem));
        let unknown = Fiber {
            rx_power: Some(Reading {
                value: -24.0,
                alarm: None,
                warning: None,
            }),
            ..Fiber::default()
        };
        assert_eq!(judge(unknown), Some(Severity::Good));
    }

    #[test]
    fn passthrough_to_whoever_asks_first_is_a_notice() {
        let facts = |mode: &str| Facts {
            passthrough: Some(PageSettings::from_document(
                Page::IpPassthrough,
                &Document::parse(&format!(
                    r#"<form action="/a"><select name="passmode"><option value="{mode}" selected>x
                    </option></select></form>"#
                )),
            )),
            ..Facts::default()
        };
        assert_eq!(
            worst(&facts("dhcps-fixed")).unwrap().severity,
            Severity::Good
        );
        let first = worst(&facts("dhcps-fcfs")).unwrap();
        assert_eq!(first.severity, Severity::Notice);
        assert!(first.text.contains("dhcps-fixed"));
    }

    #[test]
    fn long_leases_are_noticed() {
        let facts = |days: &str, minutes: &str| Facts {
            dhcp: Some(PageSettings::from_document(
                Page::Dhcp,
                &Document::parse(&format!(
                    r#"<form action="/a"><input name="dhcpday" value="{days}"><input name="dhcphour"
                    value="0"><input name="dhcpmin" value="{minutes}"><input name="dhcpsec" value="0">
                    </form>"#
                )),
            )),
            ..Facts::default()
        };
        let severity = |facts| worst(&facts).unwrap().severity;
        assert_eq!(severity(facts("0", "10")), Severity::Good);
        assert_eq!(severity(facts("1", "0")), Severity::Notice);
        assert_eq!(worst(&facts("", "10")), None);
    }

    #[test]
    fn passthrough_without_a_public_device_is_a_problem() {
        let facts = |on, ipv4: &str| Facts {
            wan: Broadband::parse(&Document::parse(
                "<h2>Primary Broadband</h2><table><tr><th>Broadband Connection</th><td>Up</td></tr>
                 <tr><th>Broadband IPv4 Address</th><td>192.0.2.7</td></tr></table>",
            )),
            firewall: Some(Firewall {
                ip_passthrough: Some(true),
                ..Firewall::default()
            }),
            devices: Some(vec![Device {
                mac: "02:00:00:00:00:01".into(),
                on: Some(on),
                ipv4: Some(ipv4.into()),
                ..Device::default()
            }]),
            ..Facts::default()
        };
        let severity = |facts| worst(&facts).unwrap().severity;
        assert_eq!(severity(facts(true, "192.0.2.7")), Severity::Good);
        assert_eq!(severity(facts(true, "192.168.1.65")), Severity::Problem);
        assert_eq!(severity(facts(false, "192.0.2.7")), Severity::Problem);
    }

    #[test]
    fn slower_speed_tests_are_noticed() {
        let result = |mbps| SpeedResult {
            direction: "upstream".into(),
            mbps: Some(mbps),
            status: "Success".into(),
            ..SpeedResult::default()
        };
        let facts = |speeds: &[f64]| Facts {
            speed: Some(speeds.iter().copied().map(result).collect()),
            ..Facts::default()
        };
        assert_eq!(
            worst(&facts(&[1200.0, 1270.0])).unwrap().severity,
            Severity::Good
        );
        assert_eq!(
            worst(&facts(&[300.0, 1270.0])).unwrap().severity,
            Severity::Notice
        );
        assert_eq!(worst(&facts(&[])), None);
    }

    #[test]
    fn pages_that_could_not_be_read_are_not_silent() {
        let facts = Facts {
            unread: vec!["nattable does not look as expected".into()],
            ..Facts::default()
        };
        assert_eq!(worst(&facts).unwrap().severity, Severity::Problem);
    }
}
