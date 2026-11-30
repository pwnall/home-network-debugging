//! Output.

use std::collections::BTreeMap;
use std::fmt::{Display, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use nest_wifi_pro_ethernet::Report;
use nest_wifi_pro_ethernet::findings::{Finding, Severity};
use nest_wifi_pro_ethernet::monitor::{Reading, UnitEvent, UnitEventKind};
use nest_wifi_pro_ethernet::survey::{
    BridgeView, Cadence, EndReason, RouterView, SeenUnit, Sender,
};
use nest_wifi_pro_ethernet::unit::{Role, UnitStatus};
use serde::Serialize;
use serde_json::{Value, json};

use super::output::{note, out};
use super::{NetworkArg, ShowArgs};

/// Offsets of clocks beyond this mean that a number is not a clock.
const PLAUSIBLE_CLOCK_SECONDS: f64 = 24.0 * 3600.0;

/// Whether a character could do something to a terminal, or make a text look like another one.
fn is_unprintable(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

/// Text from the network, without characters that could do something to a terminal.
pub fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if is_unprintable(c) {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// JSON has rules of its own for escaping, and allows more characters than terminals should get.
fn escaped(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if c != '\n' && is_unprintable(c) {
            let _ = write!(out, "\\u{:04x}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

pub fn json(value: &impl Serialize) -> Result<()> {
    out!("{}", escaped(&serde_json::to_string_pretty(value)?));
    Ok(())
}

/// A document without line breaks.
pub fn json_line(value: &Value) -> String {
    escaped(&value.to_string())
}

fn or_unknown<T: Display>(value: Option<T>) -> String {
    value.map_or_else(
        || "unknown".to_owned(),
        |value| printable(&value.to_string()),
    )
}

/// Columns that are as wide as their longest cell.
fn table(header: &[&str], rows: &[Vec<String>]) {
    let mut widths: Vec<usize> = header.iter().map(|cell| cell.chars().count()).collect();
    for row in rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let line = |cells: &mut dyn Iterator<Item = &str>| {
        let cells: Vec<_> = cells
            .zip(&widths)
            .map(|(cell, &width)| format!("{cell:<width$}"))
            .collect();
        out!("{}", cells.join("  ").trim_end());
    };
    line(&mut header.iter().copied());
    for row in rows {
        line(&mut row.iter().map(String::as_str));
    }
}

fn findings(title: &str, findings: &[Finding], all: bool) {
    let shown: Vec<_> = findings
        .iter()
        .filter(|finding| all || finding.severity > Severity::Good)
        .collect();
    out!("\n{title}");
    for finding in &shown {
        let severity = match finding.severity {
            Severity::Good => "good",
            Severity::Notice => "NOTICE",
            Severity::Problem => "PROBLEM",
        };
        let text = printable(&finding.text);
        out!("  {severity:<7}  {:<8}  {text}", finding.area);
    }
    let good = findings.len() - shown.len();
    if good > 0 {
        out!("  Good: {good}. --all lists them.");
    }
    if findings.is_empty() {
        out!("  none");
    }
}

pub fn report(
    report: &Report,
    network: NetworkArg,
    judged: &[Finding],
    show: &ShowArgs,
    as_json: bool,
) -> Result<()> {
    if as_json {
        let mut value = serde_json::to_value(report)?;
        // The list of everybody on the network is private.
        if let Some(value) = value.as_object_mut().filter(|_| !show.senders) {
            value.remove("senders");
        }
        return json(&json!({ "report": value, "network": network, "findings": judged }));
    }
    let dropped = report.end.dropped.map_or_else(
        || "an unknown number".to_owned(),
        |dropped| dropped.to_string(),
    );
    let end = match report.end.reason {
        EndReason::Stopped => ", stopped early",
        EndReason::Failed(_) => ", ENDED BY AN ERROR",
        _ => "",
    };
    out!(
        "{} frames in {:.1} s{end}. Lost: {dropped}.",
        report.frames,
        report.seconds
    );
    out!("\nSpanning tree");
    for bridge in &report.bridges {
        print_bridge(bridge);
    }
    if report.bridges.is_empty() {
        out!("  no BPDU");
    }
    out!("\nWiFi units on the wire");
    for unit in &report.units {
        print_unit(unit);
    }
    if report.units.is_empty() {
        out!("  none");
    }
    if !report.routers.is_empty() {
        out!("\nIPv6 routers");
        for router in &report.routers {
            print_router(router);
        }
    }
    if !report.dhcp_servers.is_empty() {
        out!("\nDHCP servers");
        for server in &report.dhcp_servers {
            let senders: Vec<_> = server.senders.iter().map(ToString::to_string).collect();
            let senders = senders.join(", ");
            out!(
                "  {}, answers: {}, from {senders}",
                server.address,
                server.answers
            );
        }
    }
    out!("\nProtocols");
    counts(&report.protocols);
    if !report.vlans.is_empty() {
        out!("\nVLANs");
        counts(&report.vlans);
    }
    if show.senders {
        out!("\nSenders");
        for sender in &report.senders {
            print_sender(sender);
        }
    }
    let title = match network {
        NetworkArg::Home => "Findings, as for the home network",
        NetworkArg::Gateway => "Findings, as for the network of the gateway",
    };
    findings(title, judged, show.all);
    Ok(())
}

fn counts<T: Display>(counts: &BTreeMap<T, u64>) {
    for (name, count) in counts {
        out!("  {count:>8}  {}", printable(&name.to_string()));
    }
    if counts.is_empty() {
        out!("  none");
    }
}

fn cadence(cadence: &Cadence) -> String {
    let mut text = match cadence.count {
        1 => "once".to_owned(),
        count => format!("{count} times"),
    };
    if let (Some(shortest), Some(typical), Some(longest)) = (
        cadence.shortest_seconds,
        cadence.typical_seconds,
        cadence.longest_seconds,
    ) {
        let _ = write!(
            text,
            ", every {typical:.1} s ({shortest:.1} to {longest:.1})"
        );
    }
    text
}

fn print_bridge(bridge: &BridgeView) {
    let sources: Vec<_> = bridge.sources.iter().map(ToString::to_string).collect();
    let sources = sources.join(", ");
    let name = bridge.bridge.map_or_else(
        || format!("bridge of {sources}"),
        |bridge| format!("bridge {bridge}"),
    );
    let vendor = bridge
        .bridge
        .and_then(|bridge| bridge.mac.vendor())
        .unwrap_or("unknown vendor");
    out!("  {name} ({vendor})");
    out!("    {}, {}", bridge.version, cadence(&bridge.bpdus));
    out!("    from {sources}");
    let ports: Vec<_> = bridge
        .ports
        .iter()
        .map(|port| format!("{port:#06x}"))
        .collect();
    let mut port = format!("port {}", ports.join(", "));
    if let Some(role) = bridge.role {
        let _ = write!(port, ", role {role}");
    }
    if let Some(forwarding) = bridge.forwarding {
        port += if forwarding {
            ", forwarding"
        } else {
            ", not forwarding"
        };
    }
    out!("    {port}");
    out!(
        "    times of the root: hello {} s, max age {} s, forward delay {} s",
        bridge.hello_seconds,
        bridge.max_age_seconds,
        bridge.forward_delay_seconds
    );
    if let Some(period) = bridge.root() {
        out!(
            "    names the root {} ({}), cost {}",
            period.root,
            period.root.mac.vendor().unwrap_or("unknown vendor"),
            period.cost
        );
    }
    out!(
        "    changes of the root: {}, of the topology: {}",
        bridge.root_changes,
        bridge.topology_changes
    );
}

fn print_unit(unit: &SeenUnit) {
    out!("  {}, seen by its {}", unit.mac, unit.evidence);
    for sender in &unit.senders {
        print_sender(sender);
    }
}

fn print_sender(sender: &Sender) {
    out!(
        "    {} ({})",
        sender.mac,
        sender.vendor.unwrap_or("unknown vendor")
    );
    let list = |name: &str, values: Vec<String>| {
        if !values.is_empty() {
            out!("      {name}: {}", printable(&values.join(", ")));
        }
    };
    list(
        "addresses",
        sender.addresses.iter().map(ToString::to_string).collect(),
    );
    for (name, times) in &sender.signals {
        out!("      {}: {}", printable(name), cadence(times));
    }
    let offers = sender.offers.iter().map(|(service, ports)| {
        let ports: Vec<_> = ports.iter().map(ToString::to_string).collect();
        if ports.is_empty() {
            service.clone()
        } else {
            format!("{service} on port {}", ports.join(" and "))
        }
    });
    list("offers", offers.collect());
    list("looks for", sender.asks_for.iter().cloned().collect());
    list("software", sender.servers.iter().cloned().collect());
    if let Some(offset) = sender.probe_clock_offset_seconds {
        if offset.abs() < PLAUSIBLE_CLOCK_SECONDS {
            out!("      clock: {offset:+.1} s, if the probe's transaction ID is the time");
        } else {
            out!("      clock: unknown, as the probe's transaction ID is not the time");
        }
    }
}

fn print_router(router: &RouterView) {
    let ad = &router.last;
    let address = router
        .address
        .map_or_else(String::new, |address| format!(" {address}"));
    out!(
        "  {}{address} ({}), {}",
        router.mac,
        router.vendor.unwrap_or("unknown vendor"),
        cadence(&router.advertisements)
    );
    let role = if ad.lifetime_seconds == 0 {
        "not a default router".to_owned()
    } else {
        format!(
            "default router for {} s, preference {}",
            ad.lifetime_seconds, ad.preference
        )
    };
    let flags = [
        (ad.managed, ", addresses by DHCPv6"),
        (ad.other_config, ", other settings by DHCPv6"),
        (ad.stub_router, ", stub router flag"),
    ]
    .into_iter()
    .filter_map(|(set, text)| set.then_some(text))
    .collect::<String>();
    out!("    {role}{flags}");
    for prefix in &ad.prefixes {
        out!(
            "    addresses {}, for {} s",
            prefix.prefix,
            prefix.valid_seconds
        );
    }
    for route in &ad.routes {
        out!(
            "    route to {}, preference {}, for {} s",
            route.prefix,
            route.preference,
            route.lifetime_seconds
        );
    }
    if !ad.dns.is_empty() {
        let servers: Vec<_> = ad.dns.iter().map(ToString::to_string).collect();
        out!("    DNS servers {}", servers.join(", "));
    }
}

fn uptime(seconds: Option<u64>) -> String {
    seconds.map_or_else(
        || "unknown".to_owned(),
        |seconds| {
            let minutes = seconds / 60;
            format!(
                "{} d {} h {} min",
                minutes / 1440,
                minutes / 60 % 24,
                minutes % 60
            )
        },
    )
}

/// The kind of WAN address. The address itself is nobody's business, and the one of a leaf means nothing.
fn wan(status: &UnitStatus) -> String {
    match status.role {
        Some(Role::Leaf) => "-".to_owned(),
        _ => or_unknown(status.wan_kind()),
    }
}

fn mesh(status: &UnitStatus) -> String {
    let interface = or_unknown(status.mesh.interface.as_ref());
    match status.mesh.channel {
        Some(channel) => format!("{interface}, channel {channel}"),
        None => interface,
    }
}

pub fn units(readings: &[Reading], judged: &[Finding], all: bool, as_json: bool) -> Result<()> {
    if as_json {
        return json(&json!({ "units": readings, "findings": judged }));
    }
    let rows: Vec<_> = readings
        .iter()
        .filter_map(|reading| {
            let status = reading.status.as_ref()?;
            Some(vec![
                printable(&reading.host),
                or_unknown(status.role.as_ref()),
                uptime(status.uptime_seconds),
                or_unknown(status.software.as_ref()),
                wan(status),
                mesh(status),
            ])
        })
        .collect();
    if !rows.is_empty() {
        let header = ["ADDRESS", "ROLE", "UPTIME", "SOFTWARE", "WAN", "MESH"];
        table(&header, &rows);
        findings("Findings", judged, all);
        out!(
            "\nWhat units say about their Ethernet links is wrong, so it is not shown. The switch's ports and \
             its table of addresses show which units are wired, see trendnet-teg3102ws-config."
        );
    }
    for error in readings.iter().filter_map(|reading| reading.error.as_ref()) {
        note!("Error: {}", printable(error));
    }
    Ok(())
}

/// The time of day, in UTC.
fn clock() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        % 86400;
    format!(
        "{:02}:{:02}:{:02}Z",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    )
}

/// What happened, and which units do not answer. Several lines.
pub fn readings(readings: &[Reading], events: &[UnitEvent]) -> String {
    let there = readings
        .iter()
        .filter(|reading| reading.status.is_some())
        .count();
    let mut text = format!("{}  {there} of {} units answer", clock(), readings.len());
    for event in events {
        let _ = write!(text, "\n           {}", printable(&event.to_string()));
    }
    for reading in readings {
        // The event has it, too.
        let is_new = events.iter().any(|event| {
            event.host == reading.host && matches!(event.kind, UnitEventKind::Gone { .. })
        });
        if let Some(error) = reading.error.as_ref().filter(|_| !is_new) {
            let _ = write!(text, "\n           {}", printable(error));
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_from_the_network_cannot_control_the_terminal() {
        assert_eq!(
            printable("a\u{1b}[31mb\u{9b}c\nd\u{202e}e\u{7f}\u{e9}"),
            "a\\u{1b}[31mb\\u{9b}c\\u{a}d\\u{202e}e\\u{7f}\u{e9}"
        );
        let json = serde_json::to_string(&json!({ "a": "\u{1b}\u{9b}\u{202e}\n\u{e9}" })).unwrap();
        let escaped = escaped(&json);
        assert_eq!(escaped, "{\"a\":\"\\u001b\\u009b\\u202e\\n\u{e9}\"}");
        // It still means the same.
        let back: Value = serde_json::from_str(&escaped).unwrap();
        assert_eq!(back["a"], "\u{1b}\u{9b}\u{202e}\n\u{e9}");
    }
}
