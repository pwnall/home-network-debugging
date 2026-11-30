//! Output.

use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use serde::Serialize;
use serde_json::{Value, json};
use trendnet_teg3102ws_config::actions::{CableTest, PingSummary};
use trendnet_teg3102ws_config::area::Use;
use trendnet_teg3102ws_config::flash::{FlashStatus, Saved, Unfinished};
use trendnet_teg3102ws_config::guard::{UndoReason, WatchReport};
use trendnet_teg3102ws_config::health::{Facts, Finding, Severity};
use trendnet_teg3102ws_config::monitor::{Interval, Sample, Traffic};
use trendnet_teg3102ws_config::settings::{AreaSettings, Diff, Differences};
use trendnet_teg3102ws_config::status::{
    Board, Counters, Igmp, Load, LogEntry, LoopState, MacEntry, Neighbor, PortStatus, Sfp,
    SpanningTree, StpPort, SystemInfo, root_of,
};
use trendnet_teg3102ws_config::store::Unsaved;
use trendnet_teg3102ws_config::{Aftermath, Applied, Area, Identity, Plan, PortId};

/// Like `println!`, but does not panic when nobody reads the output any more, as a guard has to go on then, and
/// does not let a device's texts control the terminal.
macro_rules! out {
    ($($text:tt)*) => { $crate::cli::print::write_line(&mut std::io::stdout(), &format!($($text)*)) };
}

/// Like `out!`, for what is not the result of a command.
macro_rules! note {
    ($($text:tt)*) => { $crate::cli::print::write_line(&mut std::io::stderr(), &format!($($text)*)) };
}

pub(super) use {note, out};

pub fn write_line(stream: &mut impl std::io::Write, text: &str) {
    let _ = writeln!(stream, "{}", clean(text));
}

/// Replaces what could control a terminal, begin another line, or make a text look like another. The replacement is
/// also right within JSON.
fn clean(text: &str) -> String {
    let mut clean = String::with_capacity(text.len());
    for c in text.chars() {
        let hidden = matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{feff}' | '\u{2028}' | '\u{2029}');
        if c.is_control() || hidden {
            // A String does not fail.
            let _ = write!(clean, "\\u{:04x}", u32::from(c));
        } else {
            clean.push(c);
        }
    }
    clean
}

pub fn json(value: &impl Serialize) -> Result<()> {
    lines(&serde_json::to_string_pretty(value)?);
    Ok(())
}

/// Prints a text that has several lines on purpose.
fn lines(text: &str) {
    for line in text.lines() {
        out!("{line}");
    }
}

/// Prints what a command did.
pub fn result(as_json: bool, value: &Value, text: &str) -> Result<()> {
    if as_json {
        return json(value);
    }
    out!("{text}");
    Ok(())
}

fn or_unknown<T: ToString>(value: Option<T>) -> String {
    value.map_or_else(|| "unknown".to_owned(), |value| value.to_string())
}

fn or_blank<T: ToString>(value: Option<T>) -> String {
    value.map_or_else(String::new, |value| value.to_string())
}

fn on(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "on",
        Some(false) => "off",
        None => "unknown",
    }
}

fn yes(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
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

/// Columns that are as wide as their longest cell.
fn table(header: &[&str], rows: &[Vec<String>]) {
    let width = |column: usize| {
        rows.iter()
            .filter_map(|row| row.get(column))
            .map(|cell| clean(cell).chars().count())
            .chain(header.get(column).map(|cell| cell.chars().count()))
            .max()
            .unwrap_or_default()
    };
    let widths: Vec<_> = (0..header.len()).map(width).collect();
    let line = |cells: &mut dyn Iterator<Item = &str>| {
        let cells: Vec<_> = cells
            .zip(&widths)
            .map(|(cell, &width)| format!("{:<width$}", clean(cell)))
            .collect();
        out!("{}", cells.join("  ").trim_end());
    };
    line(&mut header.iter().copied());
    for row in rows {
        line(&mut row.iter().map(String::as_str));
    }
}

fn pairs(rows: &[(&str, String)]) {
    let width = rows
        .iter()
        .map(|(name, _)| name.len())
        .max()
        .unwrap_or_default();
    for (name, value) in rows {
        out!("{name:<width$}  {value}");
    }
}

fn identity(identity: &Identity) -> String {
    let mac = identity
        .mac
        .map_or_else(String::new, |mac| format!(", {mac}"));
    format!("{identity}{mac}")
}

/// A port number in text form, sorted like a number.
fn port_name(port: Option<PortId>) -> String {
    or_blank(port)
}

pub fn status(all: &[Facts], as_json: bool) -> Result<()> {
    if as_json {
        return json(&all);
    }
    for (index, facts) in all.iter().enumerate() {
        if index > 0 {
            out!("");
        }
        let mut rows = vec![("switch", facts.key.clone())];
        if let Some(system) = &facts.system {
            rows.push(("name", or_unknown(system.name.as_ref())));
            rows.push(("firmware", or_unknown(system.firmware.as_ref())));
            rows.push(("uptime", uptime(system.uptime_s)));
        }
        if let Some(idle) = facts.load.as_ref().and_then(|load| load.cpu_idle_percent) {
            rows.push(("CPU idle", format!("{idle:.0}%")));
        }
        for port in facts.ports.iter().filter(|port| port.up == Some(true)) {
            let devices = facts
                .macs
                .iter()
                .filter(|entry| entry.port == Some(port.port))
                .count();
            let description = port
                .description
                .as_ref()
                .map_or_else(String::new, |text| format!(", {text}"));
            rows.push((
                "port",
                format!(
                    "{}: {}, {devices} addresses{description}",
                    port.port,
                    port.link_text()
                ),
            ));
        }
        rows.push((
            "spanning tree",
            match (
                facts.tree.as_ref().and_then(|tree| tree.enabled),
                root_of(&facts.stp),
            ) {
                (Some(false), _) => "OFF".to_owned(),
                (_, Some(None)) => "this switch is the root".to_owned(),
                (_, Some(Some(port))) => format!("the root is at port {port}"),
                (_, None) => "unknown".to_owned(),
            },
        ));
        if let Some(unsaved) = &facts.unsaved {
            rows.push(("not saved", format!("{} changes", unsaved.len())));
        }
        for error in &facts.unread {
            rows.push(("not read", error.clone()));
        }
        pairs(&rows);
    }
    Ok(())
}

pub fn findings(all: &[(String, Vec<Finding>)], with_good: bool, as_json: bool) -> Result<()> {
    if as_json {
        let all: Vec<_> = all
            .iter()
            .map(|(key, findings)| json!({ "switch": key, "findings": findings }))
            .collect();
        return json(&all);
    }
    for (key, findings) in all {
        if all.len() > 1 {
            out!("{key}:");
        }
        let mut good = 0;
        for finding in findings {
            let severity = match finding.severity {
                Severity::Good => "good",
                Severity::Notice => "NOTICE",
                Severity::Problem => "PROBLEM",
            };
            if finding.severity == Severity::Good && !with_good {
                good += 1;
                continue;
            }
            out!("{severity:<7}  {:<11}  {}", finding.area, finding.text);
        }
        if good > 0 {
            out!("{good} checks are good. --all lists them.");
        }
    }
    Ok(())
}

pub fn system(
    system: &SystemInfo,
    load: Option<&Load>,
    board: Option<&Board>,
    as_json: bool,
) -> Result<()> {
    if as_json {
        return json(&json!({ "system": system, "load": load, "board": board }));
    }
    let mut rows = vec![
        ("model", or_unknown(system.model.as_ref())),
        ("name", or_unknown(system.name.as_ref())),
        ("firmware", or_unknown(system.firmware.as_ref())),
        ("hardware", or_unknown(system.hardware.as_ref())),
        ("MAC", or_unknown(system.mac)),
        ("uptime", uptime(system.uptime_s)),
        ("clock", or_unknown(system.clock.as_ref())),
    ];
    if board.and_then(Board::has_sensor) == Some(true) {
        rows.push((
            "temperature",
            system.celsius.map_or_else(
                || "unknown".to_owned(),
                |celsius| format!("{celsius:.0} °C"),
            ),
        ));
    }
    if let Some(load) = load {
        let percent = |value: Option<f64>| {
            value.map_or_else(|| "unknown".to_owned(), |value| format!("{value:.1}%"))
        };
        rows.push(("CPU idle", percent(load.cpu_idle_percent)));
        rows.push(("CPU interrupts", percent(load.cpu_interrupt_percent)));
        rows.push((
            "memory",
            format!(
                "{} of {} kB used",
                or_unknown(load.memory_used_kb),
                or_unknown(load.memory_kb)
            ),
        ));
    }
    pairs(&rows);
    Ok(())
}

pub fn ports(ports: &[PortStatus], as_json: bool) -> Result<()> {
    if as_json {
        return json(&ports);
    }
    let rows: Vec<_> = ports
        .iter()
        .map(|port| {
            vec![
                port.port.to_string(),
                on(port.enabled).to_owned(),
                port.link_text(),
                or_unknown(port.configured_speed.as_ref()),
                on(port.flow_control).to_owned(),
                yes(port.isolated).to_owned(),
                or_unknown(port.vlan),
                or_unknown(port.mtu),
                or_blank(port.description.as_ref()),
            ]
        })
        .collect();
    let header = [
        "port",
        "state",
        "link",
        "speed",
        "flow",
        "isolated",
        "VLAN",
        "MTU",
        "description",
    ];
    table(&header, &rows);
    Ok(())
}

pub fn counters(counters: &[Counters], as_json: bool) -> Result<()> {
    let wide = counters.iter().any(Counters::is_wide);
    if as_json {
        return json(&json!({ "more_than_32_bits": wide.then_some(true), "ports": counters }));
    }
    let rows: Vec<_> = counters
        .iter()
        .flat_map(|port| [(port, "rx", port.rx), (port, "tx", port.tx)])
        .map(|(port, name, direction)| {
            vec![
                port.port.to_string(),
                name.to_owned(),
                or_unknown(direction.octets),
                or_unknown(direction.unicast),
                or_unknown(direction.multicast),
                or_unknown(direction.broadcast),
                or_unknown(direction.discards),
                or_unknown(direction.errors),
            ]
        })
        .collect();
    let header = [
        "port",
        "",
        "bytes",
        "unicast",
        "multicast",
        "broadcast",
        "discards",
        "errors",
    ];
    table(&header, &rows);
    if wide {
        out!("The counters have more than 32 bits.");
    }
    Ok(())
}

pub fn traffic(interval: &Interval, as_json: bool) -> Result<()> {
    if as_json {
        return json(interval);
    }
    let rows: Vec<_> = interval
        .ports
        .iter()
        .flat_map(|port| [(port, "rx", port.rx), (port, "tx", port.tx)])
        .map(|(port, name, traffic)| {
            vec![
                port.port.to_string(),
                name.to_owned(),
                mbps(traffic),
                or_unknown(traffic.frames),
                or_unknown(traffic.discards),
                or_unknown(traffic.errors),
            ]
        })
        .collect();
    table(&["port", "", "Mbps", "frames", "discards", "errors"], &rows);
    for event in &interval.events {
        out!("{event}");
    }
    Ok(())
}

fn mbps(traffic: Traffic) -> String {
    traffic
        .mbps
        .map_or_else(|| "-".to_owned(), |mbps| format!("{mbps:.1}"))
}

pub fn mac_table(entries: &[MacEntry], as_json: bool) -> Result<()> {
    if as_json {
        let entries: Vec<_> = entries
            .iter()
            .map(
                |entry| json!({ "entry": entry, "vendor": entry.mac.and_then(|mac| mac.vendor()) }),
            )
            .collect();
        return json(&entries);
    }
    let rows: Vec<_> = entries
        .iter()
        .map(|entry| {
            vec![
                port_name(entry.port),
                or_unknown(entry.mac),
                or_unknown(entry.vlan),
                if entry.fixed == Some(true) {
                    "fixed"
                } else {
                    ""
                }
                .to_owned(),
                or_blank(entry.mac.and_then(|mac| mac.vendor())),
            ]
        })
        .collect();
    table(&["port", "address", "VLAN", "", "vendor"], &rows);
    Ok(())
}

pub fn spanning_tree(tree: &SpanningTree, ports: &[StpPort], as_json: bool) -> Result<()> {
    let root = root_of(ports);
    if as_json {
        return json(&json!({
            "tree": tree,
            "is_root": root.map(|port| port.is_none()),
            "root_port": root.flatten(),
            "ports": ports,
        }));
    }
    pairs(&[
        ("spanning tree", on(tree.enabled).to_owned()),
        ("mode", or_unknown(tree.protocol.as_ref())),
        ("priority", or_unknown(tree.priority)),
        (
            "root",
            match root {
                Some(None) => "this switch".to_owned(),
                Some(Some(port)) => format!("at port {port}"),
                None => "unknown".to_owned(),
            },
        ),
        ("root address", or_unknown(tree.root.mac)),
        ("root priority", or_unknown(tree.root.priority)),
        ("cost to the root", or_unknown(tree.root.cost)),
    ]);
    out!("");
    let rows: Vec<_> = ports
        .iter()
        .map(|port| {
            let bpdus = tree.bpdus.iter().find(|bpdus| bpdus.port == port.port);
            let both = |effective: Option<String>, set: Option<String>| {
                format!("{} ({})", or_unknown(effective), or_unknown(set))
            };
            let text = |value: Option<u64>| value.map(|value| value.to_string());
            let flag = |value: Option<bool>| Some(yes(value).to_owned());
            vec![
                port.port.to_string(),
                on(port.enabled).to_owned(),
                or_unknown(port.role.as_ref()),
                or_unknown(port.state.as_ref()),
                both(text(port.cost), text(port.cost_configured)),
                both(flag(port.edge), flag(port.edge_configured)),
                or_unknown(bpdus.and_then(|bpdus| bpdus.rx)),
                or_unknown(bpdus.and_then(|bpdus| bpdus.tx)),
                or_unknown(bpdus.and_then(|bpdus| bpdus.invalid)),
            ]
        })
        .collect();
    let header = [
        "port",
        "STP",
        "role",
        "state",
        "cost (set)",
        "edge (set)",
        "BPDUs rx",
        "tx",
        "invalid",
    ];
    table(&header, &rows);
    Ok(())
}

pub fn loops(enabled: Option<bool>, loops: &[LoopState], as_json: bool) -> Result<()> {
    if as_json {
        return json(&json!({ "enabled": enabled, "ports": loops }));
    }
    out!("Loopback detection is {}.", on(enabled));
    let rows: Vec<_> = loops
        .iter()
        .map(|state| vec![state.port.to_string(), or_unknown(state.state.as_ref())])
        .collect();
    table(&["port", "state"], &rows);
    Ok(())
}

pub fn modules(
    modules: &std::collections::BTreeMap<PortId, Option<Sfp>>,
    as_json: bool,
) -> Result<()> {
    if as_json {
        return json(modules);
    }
    if modules.is_empty() {
        out!("The switch does not tell which ports are for fiber.");
    }
    let reading = |value: Option<f64>, unit: &str| {
        value.map_or_else(
            || "unknown".to_owned(),
            |value| format!("{value:.2} {unit}"),
        )
    };
    for (index, (port, module)) in modules.iter().enumerate() {
        if index > 0 {
            out!("");
        }
        let Some(module) = module else {
            out!("Port {port} has no module.");
            continue;
        };
        if module.present.is_none() {
            out!("The switch does not tell whether there is a module in port {port}.");
            continue;
        }
        let mut rows = vec![
            ("port", port.to_string()),
            (
                "module",
                format!(
                    "{} {}",
                    or_unknown(module.vendor.as_ref()),
                    or_unknown(module.part.as_ref())
                ),
            ),
            ("speed", or_unknown(module.bit_rate.as_ref())),
            ("connector", or_unknown(module.connector.as_ref())),
            ("wavelength", or_unknown(module.wavelength.as_ref())),
        ];
        if module.measures != Some(false) {
            rows.extend([
                ("received light", reading(module.rx_dbm, "dBm")),
                ("sent light", reading(module.tx_dbm, "dBm")),
                ("temperature", reading(module.celsius, "°C")),
                ("supply", reading(module.volts, "V")),
                ("laser", reading(module.laser_ma, "mA")),
                ("no light", yes(module.rx_lost).to_owned()),
                ("laser fault", yes(module.tx_fault).to_owned()),
                ("alarms", or_unknown(module.alarms.as_ref())),
                ("warnings", or_unknown(module.warnings.as_ref())),
            ]);
        }
        pairs(&rows);
    }
    Ok(())
}

pub fn igmp(igmp: &Igmp, as_json: bool) -> Result<()> {
    if as_json {
        return json(igmp);
    }
    out!("IGMP snooping is {}.", on(igmp.enabled));
    for vlan in &igmp.vlans {
        out!(
            "VLAN {}: {}, querier {} {}, routers at {}",
            or_unknown(vlan.vlan),
            on(vlan.enabled),
            or_unknown(vlan.querier.as_ref()),
            or_blank(vlan.querier_ip.as_ref()),
            vlan.router_ports.as_deref().unwrap_or("no ports")
        );
        for group in &vlan.groups {
            out!(
                "  {}: {}",
                or_unknown(group.address.as_ref()),
                or_unknown(group.ports.as_ref())
            );
        }
    }
    Ok(())
}

pub fn neighbors(neighbors: &[Neighbor], as_json: bool) -> Result<()> {
    if as_json {
        return json(&neighbors);
    }
    if neighbors.is_empty() {
        out!("No neighbors use LLDP, or LLDP is off.");
        return Ok(());
    }
    let rows: Vec<_> = neighbors
        .iter()
        .map(|neighbor| {
            vec![
                neighbor.port.to_string(),
                or_unknown(neighbor.name.as_ref()),
                or_unknown(neighbor.chassis.as_ref()),
                or_unknown(neighbor.remote_port.as_ref()),
                or_unknown(neighbor.link.as_ref()),
                or_blank(neighbor.description.as_ref()),
            ]
        })
        .collect();
    let header = ["port", "name", "address", "its port", "link", "description"];
    table(&header, &rows);
    Ok(())
}

pub fn logs(entries: &[LogEntry], last: Option<usize>, as_json: bool) -> Result<()> {
    let start = last.map_or(0, |last| entries.len().saturating_sub(last));
    let shown = entries.get(start..).unwrap_or_default();
    if as_json {
        return json(&shown);
    }
    let rows: Vec<_> = shown
        .iter()
        .map(|entry| {
            vec![
                entry.unix_time.map_or_else(|| "unknown".to_owned(), utc),
                or_unknown(entry.severity.as_ref()),
                or_unknown(entry.category.as_ref()),
                or_blank(entry.message.as_ref()),
            ]
        })
        .collect();
    table(&["switch's time", "severity", "category", "message"], &rows);
    if shown.iter().any(|entry| !entry.has_time()) {
        note!("The switch's clock was not set for some of these.");
    }
    Ok(())
}

/// A time in UTC, as in `2026-11-30 12:00:00`.
fn utc(unix_time: u64) -> String {
    let days = unix_time / 86400;
    let seconds = unix_time % 86400;
    // The civil calendar from the number of days. A year starts in March here, so that the leap day is its last.
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let day_of_era = shifted % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < 10 {
        month_from_march + 3
    } else {
        month_from_march - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    )
}

pub fn areas(as_json: bool) -> Result<()> {
    if as_json {
        let areas: Vec<_> = Area::ALL
            .iter()
            .map(|area| {
                let fields: Vec<_> = area
                    .fields()
                    .iter()
                    .map(|field| {
                        json!({
                            "name": field.name,
                            "values": field.kind.to_string(),
                            "risk": field.risk,
                            "about": field.about,
                        })
                    })
                    .collect();
                json!({
                    "name": area.name(),
                    "about": area.about(),
                    "use": area.usage(),
                    "ports": area.has_ports(),
                    "settings": fields,
                })
            })
            .collect();
        return json(&areas);
    }
    let rows: Vec<_> = Area::ALL
        .iter()
        .map(|area| {
            let usage = match area.usage() {
                Use::Set if area.has_ports() => "set PORTS",
                Use::Set => "set",
                Use::Keep => "compare",
                _ => "show",
            };
            vec![
                area.name().to_owned(),
                usage.to_owned(),
                area.about().to_owned(),
            ]
        })
        .collect();
    table(&["area", "use", "about"], &rows);
    Ok(())
}

pub fn settings(settings: &AreaSettings, ports: Option<&[PortId]>, as_json: bool) -> Result<()> {
    let area = settings.area;
    let shown = |port: Option<PortId>| {
        ports.is_none_or(|ports| port.is_some_and(|port| ports.contains(&port)))
    };
    let rows = || settings.values.iter().filter(|(key, _)| shown(key.port));
    if as_json {
        let values: Vec<_> = rows()
            .map(|(key, value)| {
                let field = area.field(&key.name);
                json!({
                    "port": key.port,
                    "name": key.name,
                    "value": value,
                    "values": field.map(|field| field.kind.to_string()),
                })
            })
            .collect();
        return json(&json!({ "area": area, "settings": values }));
    }
    for (key, value) in rows() {
        match area.field(&key.name) {
            Some(field) => out!("{area}.{key} = {value}   {} ({})", field.about, field.kind),
            None => out!("{area}.{key} = {value}   (not changed by this tool)"),
        }
    }
    Ok(())
}

pub fn differences(diffs: &Differences, as_json: bool) -> Result<()> {
    if as_json {
        return json(diffs);
    }
    for diff in &diffs.settings {
        out!("{diff}");
    }
    if diffs.is_empty() {
        out!("No differences.");
    }
    not_compared(diffs);
    Ok(())
}

fn not_compared(diffs: &Differences) {
    for (area, why) in &diffs.only_first {
        note!("NOT COMPARED: {area}, as it is not there any more ({why}).");
    }
    for (area, why) in &diffs.only_second {
        note!("Only there now: {area} (before: {why}).");
    }
}

/// Shows what would be changed.
pub fn plan(plan: &Plan) {
    out!("switch: {}", identity(&plan.switch));
    for diff in plan.diffs() {
        out!("{diff}");
    }
    if plan.is_empty() {
        out!("The settings already have these values.");
        return;
    }
    out!("This {}.", plan.risk.describe());
    for text in &plan.notes {
        out!("Note: {text}.");
    }
}

/// Shows what is about to be changed.
pub fn announce(plan: &Plan) {
    note!("switch: {}", identity(&plan.switch));
    for diff in plan.diffs() {
        note!("to be changed: {diff}");
    }
    for text in &plan.notes {
        note!("Note: {text}.");
    }
}

/// What became of the changes to an area.
#[derive(Debug, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum ChangeResult {
    Kept {
        #[serde(flatten)]
        applied: Applied,
        /// What the guard saw, if there was one.
        guard: Option<WatchReport>,
    },
    Undone {
        switch: Identity,
        area: String,
        reason: UndoReason,
        outcome: Aftermath,
        /// What is worse than before the change, although it was undone.
        still_wrong: Vec<String>,
        guard: WatchReport,
    },
    Failed {
        switch: Identity,
        area: String,
        error: String,
        outcome: Option<Aftermath>,
    },
    Skipped {
        switch: Identity,
        area: String,
        name: String,
        why: String,
    },
}

impl ChangeResult {
    pub fn is_kept(&self) -> bool {
        matches!(self, Self::Kept { .. })
    }
}

pub fn changed(result: &ChangeResult) {
    match result {
        ChangeResult::Kept { applied, .. }
            if applied.diffs.is_empty() && applied.notes.is_empty() =>
        {
            out!("The settings already have these values.");
        }
        ChangeResult::Kept { applied, guard } => {
            out!("Changed on {}:", identity(&applied.switch));
            for diff in &applied.diffs {
                out!("{diff}");
            }
            for diff in &applied.collateral {
                note!("ALSO CHANGED, without being asked for: {diff}");
            }
            for text in &applied.notes {
                note!("Note: {text}.");
            }
            if let Some(report) = guard {
                out!("{}", watched(report));
            }
            out!(
                "This is not saved to flash. A power cycle undoes it. `flash save --yes` saves it."
            );
        }
        ChangeResult::Undone {
            switch,
            area,
            reason,
            outcome,
            still_wrong,
            guard,
        } => {
            if outcome.is_good() {
                note!("The change to {area} of {switch} was undone: {reason}. {outcome}.");
            } else {
                note!(
                    "THE CHANGE TO {area} OF {switch} WAS NOT UNDONE: {reason}. {outcome}. `settings restore` with \
                     a stored file may help."
                );
            }
            if guard.rounds > 0 {
                note!("{}", watched(guard));
            }
            if !still_wrong.is_empty() {
                note!(
                    "THE NETWORK IS STILL WORSE THAN BEFORE: {}. Cables, a restart of the Nest network, or a power \
                     cycle of the switch may help.",
                    still_wrong.join("; ")
                );
            }
        }
        ChangeResult::Failed {
            switch,
            area,
            error,
            ..
        } => note!("{switch}: {area}: {error}."),
        ChangeResult::Skipped {
            switch,
            area,
            name,
            why,
        } => note!("{switch}: Skipping {area}.{name}: {why}."),
    }
}

fn watched(report: &WatchReport) -> String {
    format!(
        "Looked at it {} times after the change. {} times, something was wrong.",
        report.rounds, report.failed_rounds
    )
}

pub fn diffs(diffs: &[Diff]) {
    for diff in diffs {
        out!("{diff}");
    }
}

fn unsaved_rows(unsaved: Option<&Unsaved>) {
    match unsaved {
        Some(unsaved) => {
            out!("Changed with this tool, and not saved to flash:");
            for change in unsaved.list() {
                out!("  {change}");
            }
        }
        None => out!("This tool changed nothing that is not saved."),
    }
}

/// Shows what a run is changing, or was when it ended.
pub fn unfinished(switch: &Identity, unfinished: Option<&Unfinished>, as_json: bool) -> Result<()> {
    if as_json {
        return json(&json!({ "switch": switch, "unfinished": unfinished }));
    }
    out!("switch: {}", identity(switch));
    match unfinished {
        Some(unfinished) => unfinished_rows(unfinished),
        None => out!("No run was ended in the middle of a change."),
    }
    Ok(())
}

fn unfinished_rows(unfinished: &Unfinished) {
    if unfinished.running {
        out!("Another run is making or guarding these changes:");
    } else {
        out!("AN EARLIER RUN ENDED IN THE MIDDLE of these changes. Some may have been made:");
    }
    for change in unfinished.changes.list() {
        out!("  {change}");
    }
    if !unfinished.running {
        out!(
            "`unfinished undo --yes` puts the old values back. `unfinished accept --yes` leaves them as they are. \
             Nothing else is changed or saved until then."
        );
    }
}

pub fn flash_status(switch: &Identity, status: &FlashStatus, as_json: bool) -> Result<()> {
    if as_json {
        return json(&json!({ "switch": switch, "flash": status }));
    }
    out!("switch: {}", identity(switch));
    if let Some(unfinished) = &status.unfinished {
        unfinished_rows(unfinished);
    }
    unsaved_rows(status.unsaved.as_ref());
    if let Some(time) = status.save_in_doubt_unix_time {
        out!(
            "At {} UTC, this tool had the switch save, and the answer got lost. SO ANYTHING MAY BE SAVED: a power \
             cycle need not undo it.",
            utc(time)
        );
    }
    match (&status.since_saved, status.saved_unix_time) {
        (Some(diffs), Some(time)) if diffs.is_empty() => {
            out!(
                "The settings are what this tool saved at {} UTC.",
                utc(time)
            );
        }
        (Some(diffs), Some(time)) => {
            out!("Different from what this tool saved at {} UTC:", utc(time));
            for diff in &diffs.settings {
                out!("  {diff}");
            }
            not_compared(diffs);
        }
        _ => out!("This tool never saved, so it does not know what is in the flash."),
    }
    out!("Others can save as well: the switch's web page does so after each of its changes.");
    Ok(())
}

pub fn saved(switch: &Identity, saved: &Saved, as_json: bool) -> Result<()> {
    if as_json {
        return json(&json!({ "saved": true, "switch": switch, "details": saved }));
    }
    out!("switch: {}", identity(switch));
    out!("The switch says that it saved its settings to flash.");
    match saved.flash_changed {
        Some(true) => out!("The contents of the flash changed."),
        Some(false) => out!("The contents of the flash did not change."),
        None => out!("That was not checked. `--compare` does."),
    }
    Ok(())
}

pub fn ping(output: &str, summary: Option<PingSummary>, as_json: bool) -> Result<()> {
    if as_json {
        return json(&json!({ "output": output, "summary": summary }));
    }
    // The text is the switch's, so it is set off from this tool's.
    for line in output.trim_end().lines() {
        out!("  {line}");
    }
    Ok(())
}

pub fn cable_test(switch: &Identity, test: &CableTest, as_json: bool) -> Result<()> {
    if as_json {
        return json(&json!({ "switch": switch, "test": test }));
    }
    out!("switch: {}", identity(switch));
    for pair in &test.pairs {
        let meters = pair
            .meters
            .map_or_else(String::new, |meters| format!(", {meters} m"));
        out!(
            "port {}, pair {}: {}{meters}",
            test.port,
            pair.name,
            or_unknown(pair.status.as_ref())
        );
    }
    Ok(())
}

/// Prints what a command did to a switch.
pub fn done(switch: &Identity, as_json: bool, mut value: Value, text: &str) -> Result<()> {
    if as_json {
        value["switch"] = serde_json::to_value(switch)?;
        return json(&value);
    }
    out!("switch: {}", identity(switch));
    out!("{text}");
    Ok(())
}

/// Seconds since midnight UTC are enough to tell readings apart.
fn clock() -> String {
    let seconds = unix_seconds() % 86400;
    format!(
        "{:02}:{:02}:{:02}Z",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    )
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn failure_json(key: &str, message: &str) -> Value {
    json!({ "key": key, "unix_time": unix_seconds(), "failure": message })
}

pub fn monitor_failure(key: &str, message: &str, as_json: bool) {
    if as_json {
        out!("{}", failure_json(key, message));
    } else {
        out!("{}  {key}  FAILED  {message}", clock());
    }
}

pub fn sample(sample: &Sample, interval: Option<&Interval>, quiet: bool, as_json: bool) {
    let empty = Interval::default();
    let shown = interval.unwrap_or(&empty);
    if quiet && shown.lost() == 0 && shown.events.is_empty() {
        return;
    }
    if as_json {
        out!("{}", json!({ "sample": sample, "interval": interval }));
        return;
    }
    let interval = shown;
    let mut line = format!("{}  {}", clock(), sample.key);
    if let Some(idle) = sample.cpu_idle_percent {
        line += &format!("  CPU idle {idle:.0}%");
    }
    for port in sample.ports.iter().filter(|port| port.up == Some(true)) {
        line += &format!("  {}:", port.port);
        match interval
            .ports
            .iter()
            .find(|traffic| traffic.port == port.port)
        {
            Some(traffic) => {
                line += &format!("{}/{}", mbps(traffic.rx), mbps(traffic.tx));
                if traffic.lost() > 0 {
                    line += &format!(" LOST {}", traffic.lost());
                }
            }
            None => line += "up",
        }
    }
    out!("{line}");
    for event in &interval.events {
        out!("{}  {}  {event}", clock(), sample.key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn devices_cannot_control_the_terminal() {
        assert_eq!(clean("plain \u{e9} °C"), "plain \u{e9} °C");
        // Nor add a line that looks like this tool's.
        assert_eq!(
            clean("x\nNothing was changed"),
            "x\\u000aNothing was changed"
        );
        assert_eq!(
            clean("\x1b[2J\r\x07\u{9b}x\u{202e}y\u{7f}"),
            "\\u001b[2J\\u000d\\u0007\\u009bx\\u202ey\\u007f"
        );
        // Also right within JSON.
        let text = serde_json::to_string(&"\u{9b}\u{202e}\x1b").unwrap();
        let back: String = serde_json::from_str(&clean(&text)).unwrap();
        assert_eq!(back, "\u{9b}\u{202e}\x1b");
    }

    #[test]
    fn times_are_shown_in_utc() {
        for (time, text) in [
            (0, "1970-01-01 00:00:00"),
            (946_684_799, "1999-12-31 23:59:59"),
            (951_782_400, "2000-02-29 00:00:00"),
            (1_764_547_200, "2025-12-01 00:00:00"),
            (4_107_542_400, "2100-03-01 00:00:00"),
        ] {
            assert_eq!(utc(time), text);
        }
        // Whatever the switch says.
        assert!(!utc(u64::MAX / 2).is_empty());
    }

    #[test]
    fn uptimes_are_shown() {
        assert_eq!(uptime(Some(90_061)), "1 d 1 h 1 min");
        assert_eq!(uptime(None), "unknown");
    }
}
