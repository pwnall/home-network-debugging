//! Output.

use std::collections::BTreeMap;
use std::io::{IsTerminal, stdout};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use att_bgw320_config::actions::Check;
use att_bgw320_config::error::Aftermath;
use att_bgw320_config::form::is_secret;
use att_bgw320_config::form::{Field, Form};
use att_bgw320_config::guard::UndoReason;
use att_bgw320_config::health::{Facts, Finding, Severity};
use att_bgw320_config::monitor::{Interval, Sample};
use att_bgw320_config::page::Access;
use att_bgw320_config::settings::{Applied, HIDDEN, SnapshotDiff};
use att_bgw320_config::status::{
    Broadband, Device, Fiber, Lan, LogEntry, NatTable, Reading, SpeedResult, SystemInfo,
    public_address_is_used,
};
use att_bgw320_config::{Change, Document, Page};
use serde::Serialize;
use serde_json::json;

/// Like `println!`, but does not panic when nobody reads the output any more. A guard has to go on then.
macro_rules! out {
    ($($text:tt)*) => {{
        use std::io::Write;
        let _ = writeln!(std::io::stdout(), $($text)*);
    }};
}

/// Like `out!`, for what is not the result of a command.
macro_rules! note {
    ($($text:tt)*) => {{
        use std::io::Write;
        let _ = writeln!(std::io::stderr(), $($text)*);
    }};
}

pub(super) use {note, out};

pub fn json(value: &impl Serialize) -> Result<()> {
    out!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn or_unknown<T: ToString>(value: Option<T>) -> String {
    value.map_or_else(|| "unknown".to_owned(), |value| value.to_string())
}

fn up(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "up",
        Some(false) => "down",
        None => "unknown",
    }
}

fn on(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "on",
        Some(false) => "off",
        None => "unknown",
    }
}

fn uptime(value: Option<Duration>) -> String {
    value.map_or_else(
        || "unknown".to_owned(),
        |uptime| {
            let minutes = uptime.as_secs() / 60;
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
            .map(|row| row[column].chars().count())
            .chain([header[column].chars().count()])
            .max()
            .unwrap_or_default()
    };
    let widths: Vec<_> = (0..header.len()).map(width).collect();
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

pub fn status(facts: &Facts, as_json: bool) -> Result<()> {
    if as_json {
        return json(&json!({
            "system": facts.system,
            "broadband": facts.wan,
            "fiber": facts.fiber,
            "lan": facts.lan,
            "firewall": facts.firewall,
            "nat_sessions": facts.nat.as_ref().map(|nat| nat.in_use),
            "unread": facts.unread,
        }));
    }
    let mut rows = Vec::new();
    if let Some(system) = &facts.system {
        rows.push(("software", or_unknown(system.software.as_ref())));
        rows.push(("uptime", uptime(system.uptime)));
    }
    if let Some(wan) = &facts.wan {
        rows.push(("Internet", up(Some(wan.up)).to_owned()));
        rows.push(("IPv6", up(wan.ipv6_up).to_owned()));
        rows.push(("optical link", or_unknown(wan.pon_state.as_ref())));
    }
    if let Some(fiber) = &facts.fiber {
        rows.push(("received light", reading(fiber.rx_power, "dBm")));
    }
    if let Some(lan) = &facts.lan {
        for port in lan.ports.iter().filter(|port| port.up == Some(true)) {
            let drops = or_unknown(port.tx.dropped);
            let mbps = or_unknown(port.mbps);
            rows.push((
                "port",
                format!("{}: {mbps} Mbps, {drops} drops", port.number),
            ));
        }
        let used = facts.devices.as_ref().and_then(|devices| {
            let public = facts.wan.as_ref().and_then(|wan| wan.ipv4.as_deref());
            public_address_is_used(devices, public)
        });
        let detail = match (lan.ip_passthrough, used) {
            (Some(true), Some(true)) => ", and a device has the public address",
            (Some(true), Some(false)) => ", BUT NO DEVICE HAS THE PUBLIC ADDRESS",
            _ => "",
        };
        rows.push(("passthrough", format!("{}{detail}", on(lan.ip_passthrough))));
    }
    if let Some(nat) = &facts.nat {
        rows.push((
            "NAT sessions",
            format!("{} of {}", nat.in_use, nat.available),
        ));
    }
    if let Some(last) = facts.speed.as_ref().and_then(|speed| speed.first()) {
        rows.push(("last speed test", speed_text(last)));
    }
    for error in &facts.unread {
        rows.push(("not read", error.clone()));
    }
    pairs(&rows);
    Ok(())
}

pub fn findings(findings: &[Finding], all: bool, as_json: bool) -> Result<()> {
    let shown: Vec<_> = findings
        .iter()
        .filter(|finding| all || as_json || finding.severity > Severity::Good)
        .collect();
    if as_json {
        return json(&shown);
    }
    for finding in &shown {
        let severity = match finding.severity {
            Severity::Good => "good",
            Severity::Notice => "NOTICE",
            Severity::Problem => "PROBLEM",
        };
        out!("{severity:<7}  {:<11}  {}", finding.area, finding.text);
    }
    let good = findings.len() - shown.len();
    if good > 0 {
        out!("{good} checks are good. --all lists them.");
    }
    Ok(())
}

pub fn system(system: &SystemInfo, as_json: bool) -> Result<()> {
    if as_json {
        return json(system);
    }
    pairs(&[
        ("manufacturer", or_unknown(system.manufacturer.as_ref())),
        ("model", system.model.clone()),
        ("serial", or_unknown(system.serial.as_ref())),
        ("software", or_unknown(system.software.as_ref())),
        ("hardware", or_unknown(system.hardware.as_ref())),
        ("MAC", or_unknown(system.mac.as_ref())),
        ("first use", or_unknown(system.first_use.as_ref())),
        ("uptime", uptime(system.uptime)),
        ("clock", or_unknown(system.time.as_ref())),
    ]);
    Ok(())
}

pub fn broadband(wan: &Broadband, as_json: bool) -> Result<()> {
    if as_json {
        return json(wan);
    }
    let line = format!(
        "{}, {} Mbps, {} duplex",
        up(wan.line_up),
        or_unknown(wan.line_mbps),
        or_unknown(wan.line_duplex.as_ref())
    );
    let counters = &wan.counters;
    let pair = |rx: Option<u64>, tx: Option<u64>| {
        format!("{} received, {} sent", or_unknown(rx), or_unknown(tx))
    };
    pairs(&[
        ("source", or_unknown(wan.source.as_ref())),
        ("connection", up(Some(wan.up)).to_owned()),
        ("IPv4", or_unknown(wan.ipv4.as_ref())),
        ("IPv4 router", or_unknown(wan.ipv4_gateway.as_ref())),
        ("DNS", wan.dns.join(", ")),
        ("MTU", or_unknown(wan.mtu)),
        ("IPv6", up(wan.ipv6_up).to_owned()),
        ("IPv6 address", or_unknown(wan.ipv6.as_ref())),
        ("IPv6 router", or_unknown(wan.ipv6_gateway.as_ref())),
        ("IPv6 MTU", or_unknown(wan.ipv6_mtu)),
        ("optical link", or_unknown(wan.pon_state.as_ref())),
        ("module link", line),
        ("packets", pair(counters.rx_packets, counters.tx_packets)),
        ("bytes", pair(counters.rx_bytes, counters.tx_bytes)),
        ("drops", pair(counters.rx_drops, counters.tx_drops)),
        ("errors", pair(counters.rx_errors, counters.tx_errors)),
    ]);
    Ok(())
}

fn reading(reading: Option<Reading>, unit: &str) -> String {
    let Some(reading) = reading else {
        return "unknown".to_owned();
    };
    match reading.warning {
        Some(range) => format!(
            "{:.1} {unit} (good from {:.1} to {:.1})",
            reading.value, range.low, range.high
        ),
        None => format!("{:.1} {unit}", reading.value),
    }
}

pub fn fiber(fiber: &Fiber, as_json: bool) -> Result<()> {
    if as_json {
        return json(fiber);
    }
    pairs(&[
        ("link", up(fiber.up).to_owned()),
        (
            "module",
            format!(
                "{} {}, {}",
                or_unknown(fiber.vendor.as_ref()),
                or_unknown(fiber.part.as_ref()),
                or_unknown(fiber.wavelength.as_ref())
            ),
        ),
        ("received power", reading(fiber.rx_power, "dBm")),
        ("sent power", reading(fiber.tx_power, "dBm")),
        ("temperature", reading(fiber.temperature, "°C")),
        ("laser current", reading(fiber.tx_bias, "units")),
        ("transmitter fault", or_unknown(fiber.tx_fault)),
        ("no light", or_unknown(fiber.rx_lost)),
    ]);
    Ok(())
}

pub fn lan(lan: &Lan, as_json: bool) -> Result<()> {
    if as_json {
        return json(lan);
    }
    pairs(&[
        ("address", or_unknown(lan.ipv4.as_ref())),
        ("DHCP", on(lan.dhcp).to_owned()),
        ("DHCP leases", or_unknown(lan.dhcp_leases)),
        ("passthrough", on(lan.ip_passthrough).to_owned()),
        ("IPv6 network", or_unknown(lan.ipv6_subnet.as_ref())),
        ("IPv6 delegated", or_unknown(lan.ipv6_delegated.as_ref())),
        ("IPv6 discards", or_unknown(lan.ipv6_tx_discards)),
    ]);
    out!();
    let rows: Vec<_> = lan
        .interfaces
        .iter()
        .map(|interface| {
            vec![
                interface.name.clone(),
                on(interface.enabled).to_owned(),
                or_unknown(interface.active),
                or_unknown(interface.inactive),
            ]
        })
        .collect();
    table(&["interface", "state", "active", "inactive"], &rows);
    out!();
    let rows: Vec<_> = lan
        .ports
        .iter()
        .map(|port| {
            vec![
                port.number.to_string(),
                up(port.up).to_owned(),
                or_unknown(port.mbps),
                or_unknown(port.tx.packets),
                or_unknown(port.tx.dropped),
                or_unknown(port.tx.errors),
                or_unknown(port.rx.packets),
                or_unknown(port.rx.dropped),
                or_unknown(port.rx.errors),
            ]
        })
        .collect();
    let header = [
        "port", "state", "Mbps", "sent", "drops", "errors", "received", "drops", "errors",
    ];
    table(&header, &rows);
    Ok(())
}

pub fn devices(devices: &[Device], as_json: bool) -> Result<()> {
    if as_json {
        return json(&devices);
    }
    let rows: Vec<_> = devices
        .iter()
        .map(|device| {
            vec![
                device.mac.clone(),
                on(device.on).to_owned(),
                device.name.clone().unwrap_or_default(),
                device.ipv4.clone().unwrap_or_default(),
                device.ipv6.len().to_string(),
                device.connection.clone().unwrap_or_default(),
                device.speed.clone().unwrap_or_default(),
                device.last_activity.clone().unwrap_or_default(),
            ]
        })
        .collect();
    let header = [
        "MAC",
        "state",
        "name",
        "IPv4",
        "IPv6",
        "connection",
        "speed",
        "last activity",
    ];
    table(&header, &rows);
    Ok(())
}

pub fn nat(nat: &NatTable, all: bool, as_json: bool) -> Result<()> {
    if as_json {
        return json(nat);
    }
    out!(
        "{} of {} sessions are in use. {} are listed.",
        nat.in_use,
        nat.available,
        nat.sessions.len()
    );
    if all {
        let port = |port: Option<u16>| port.map_or_else(String::new, |port| port.to_string());
        let rows: Vec<_> = nat
            .sessions
            .iter()
            .map(|session| {
                vec![
                    session.protocol.clone(),
                    session.tcp_state.clone().unwrap_or_default(),
                    session.source.clone(),
                    port(session.source_port),
                    session.destination.clone(),
                    port(session.destination_port),
                    or_unknown(session.lifetime),
                ]
            })
            .collect();
        let header = [
            "proto",
            "state",
            "source",
            "port",
            "destination",
            "port",
            "lifetime",
        ];
        table(&header, &rows);
        return Ok(());
    }
    let kinds = count(nat.sessions.iter().map(|session| {
        vec![
            session.family.clone(),
            session.protocol.clone(),
            session.tcp_state.clone().unwrap_or_default(),
        ]
    }));
    table(&["sessions", "family", "proto", "state"], &kinds);
    out!();
    let ports = count(nat.sessions.iter().map(|session| {
        let port = session
            .destination_port
            .map_or_else(String::new, |port| port.to_string());
        vec![session.protocol.clone(), port]
    }));
    table(
        &["sessions", "proto", "destination port"],
        &ports[..ports.len().min(10)],
    );
    Ok(())
}

/// How often each key occurs, most frequent first.
fn count(keys: impl Iterator<Item = Vec<String>>) -> Vec<Vec<String>> {
    let mut counts: BTreeMap<Vec<String>, usize> = BTreeMap::new();
    for key in keys {
        *counts.entry(key).or_default() += 1;
    }
    let mut counts: Vec<_> = counts.into_iter().collect();
    counts.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
    counts
        .into_iter()
        .map(|(key, count)| [vec![count.to_string()], key].concat())
        .collect()
}

pub fn logs(logs: &[LogEntry], last: Option<usize>, as_json: bool) -> Result<()> {
    let shown = last.map_or(logs, |last| &logs[logs.len().saturating_sub(last)..]);
    if as_json {
        return json(&shown);
    }
    if let (Some(first), Some(end)) = (logs.first(), logs.last()) {
        out!(
            "{} entries from {} to {}.",
            logs.len(),
            first.time,
            end.time
        );
    } else {
        out!("The log is empty.");
        return Ok(());
    }
    if last.is_some() {
        let rows: Vec<_> = shown
            .iter()
            .map(|entry| {
                vec![
                    entry.time.clone(),
                    entry.protocol.clone(),
                    entry.source.clone(),
                    entry.destination.clone(),
                    entry.reason.clone(),
                ]
            })
            .collect();
        table(&["time", "proto", "source", "destination", "reason"], &rows);
        return Ok(());
    }
    let reasons = count(
        logs.iter()
            .map(|entry| vec![entry.protocol.clone(), entry.reason.clone()]),
    );
    table(&["entries", "proto", "reason"], &reasons);
    out!();
    let destinations = count(
        logs.iter()
            .map(|entry| vec![entry.protocol.clone(), entry.destination.clone()]),
    );
    let top = &destinations[..destinations.len().min(10)];
    table(&["entries", "proto", "destination"], top);
    Ok(())
}

fn speed_text(result: &SpeedResult) -> String {
    format!(
        "{} {} Mbps, {} ms, {} at {}",
        result.direction,
        result
            .mbps
            .map_or_else(|| "unknown".to_owned(), |mbps| format!("{mbps:.0}")),
        or_unknown(result.latency_ms),
        result.status,
        result.time
    )
}

pub fn speed(results: &[SpeedResult], as_json: bool) -> Result<()> {
    if as_json {
        return json(&results);
    }
    for result in results {
        out!("{}", speed_text(result));
    }
    Ok(())
}

pub fn checks(checks: &[Check], as_json: bool) -> Result<()> {
    if as_json {
        return json(&checks);
    }
    for check in checks {
        out!("{:<8}  {}", check.result, check.name);
    }
    Ok(())
}

pub fn pages(as_json: bool) -> Result<()> {
    if as_json {
        let pages: Vec<_> = Page::ALL
            .iter()
            .map(|page| {
                json!({
                    "name": page.name(),
                    "title": page.title(),
                    "open": page.access() == Access::Open,
                    "purpose": format!("{:?}", page.purpose()).to_lowercase(),
                })
            })
            .collect();
        return json(&pages);
    }
    let rows: Vec<_> = Page::ALL
        .iter()
        .map(|page| {
            vec![
                page.name().to_owned(),
                format!("{:?}", page.access()).to_lowercase(),
                format!("{:?}", page.purpose()).to_lowercase(),
                page.title().to_owned(),
            ]
        })
        .collect();
    table(&["page", "access", "purpose", "title"], &rows);
    Ok(())
}

pub fn document(doc: &Document, as_json: bool) -> Result<()> {
    if as_json {
        return json(doc);
    }
    if let Some(notice) = &doc.notice {
        out!(
            "{}{}",
            if notice.error { "ERROR: " } else { "" },
            notice.text
        );
    }
    for section in &doc.sections {
        if !section.heading.is_empty() {
            out!("## {}", section.heading);
        }
        for table in &section.tables {
            for row in &table.rows {
                out!("{}", row.join(" | "));
            }
        }
    }
    if let Some(output) = doc.output.as_deref().filter(|output| !output.is_empty()) {
        out!("{output}");
    }
    forms(&doc.forms);
    Ok(())
}

fn forms(forms: &[Form]) {
    for form in forms {
        if form.settings().next().is_none() && form.buttons.is_empty() {
            continue;
        }
        out!("Form {}", form.action);
        for field in form.settings() {
            out!("  {}", field_text(field));
        }
        for button in &form.buttons {
            let state = if button.disabled { " (disabled)" } else { "" };
            out!("  @{} {:?}{state}", button.name, button.label);
        }
    }
}

fn field_text(field: &Field) -> String {
    let mut text = format!("{} = {:?}", field.name, field.display());
    if let Some(options) = field.options() {
        let options: Vec<_> = options.iter().map(|(value, _)| value.as_str()).collect();
        // Some lists have more than 100 choices.
        let more = options.len().saturating_sub(12);
        text += &format!(" of {}", options[..options.len().min(12)].join(", "));
        if more > 0 {
            text += &format!(" and {more} more");
        }
    }
    if field.disabled {
        text += " (disabled)";
    }
    if let Some(label) = &field.label {
        text += &format!(" -- {label}");
    }
    text
}

/// What became of the changes to a page.
#[derive(Debug, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum ChangeResult {
    Kept(Applied),
    Undone {
        page: Page,
        reason: UndoReason,
        outcome: Aftermath,
    },
    Failed {
        page: Page,
        error: String,
    },
    Skipped {
        page: String,
        name: String,
        why: String,
    },
}

pub fn settings(page: Page, doc: &Document, as_json: bool) -> Result<()> {
    if !as_json {
        forms(&doc.forms);
        return Ok(());
    }
    let fields: Vec<_> = doc
        .forms
        .iter()
        .flat_map(Form::settings)
        .map(|field| {
            json!({
                "name": field.name,
                "label": field.label,
                "value": field.display(),
                "options": field.options(),
                "editable": !field.disabled,
            })
        })
        .collect();
    json(&json!({ "page": page, "fields": fields }))
}

pub fn snapshot_diffs(diffs: &[SnapshotDiff], as_json: bool) -> Result<()> {
    if as_json {
        return json(&diffs);
    }
    let show = |value: &Option<String>| {
        value
            .as_ref()
            .map_or_else(|| "(absent)".to_owned(), |value| format!("{value:?}"))
    };
    for diff in diffs {
        out!(
            "{}.{}: {} -> {}",
            diff.page,
            diff.name,
            show(&diff.before),
            show(&diff.after)
        );
    }
    if diffs.is_empty() {
        out!("No differences.");
    }
    Ok(())
}

pub fn planned(page: Page, changes: &[Change]) {
    for change in changes {
        let value = if is_secret(&change.name) {
            HIDDEN
        } else {
            &change.value
        };
        out!("{page}.{} -> {value:?}", change.name);
    }
}

pub fn changed(result: &ChangeResult) {
    match result {
        ChangeResult::Kept(applied) if applied.diffs.is_empty() => {
            out!(
                "The settings of {} already have these values.",
                applied.page
            );
        }
        ChangeResult::Kept(applied) => {
            for diff in &applied.diffs {
                out!("{diff}");
            }
        }
        ChangeResult::Undone {
            page,
            reason,
            outcome,
        } if outcome.is_good() => {
            note!("The change to {page} was undone: {reason}. {outcome}.");
        }
        ChangeResult::Undone {
            page,
            reason,
            outcome,
        } => {
            note!(
                "THE CHANGE TO {page} WAS NOT UNDONE: {reason}. {outcome}. Try `settings restore` with a \
                 saved file."
            );
        }
        ChangeResult::Failed { page, error } => note!("{page} was not changed: {error}."),
        ChangeResult::Skipped { page, name, why } => note!("Skipping {page}.{name}: {why}."),
    }
}

/// Seconds since midnight UTC are enough to tell readings apart.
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

pub fn connection_change(name: &str, up: bool, lasted: Option<Duration>, as_json: bool) {
    let seconds = lasted.map(|lasted| lasted.as_secs());
    if as_json {
        let unix_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        out!(
            "{}",
            json!({ "unix_time": unix_time, "name": name, "up": up, "after_seconds": seconds })
        );
        return;
    }
    let state = if up { "up" } else { "DOWN" };
    match seconds {
        Some(seconds) => out!("{}  {name}: {state} after {seconds} s", clock()),
        None => out!("{}  {name}: {state}", clock()),
    }
}

pub fn failure_json(message: &str) -> serde_json::Value {
    let unix_time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    json!({ "unix_time": unix_time, "failure": message })
}

pub fn monitor_failure(message: &str, as_json: bool) -> Result<()> {
    if as_json {
        out!("{}", failure_json(message));
    } else {
        out!("{}  FAILED  {message}", clock());
    }
    Ok(())
}

pub fn sample(
    sample: &Sample,
    interval: Option<&Interval>,
    quiet: bool,
    as_json: bool,
) -> Result<()> {
    if as_json {
        out!("{}", json!({ "sample": sample, "interval": interval }));
        return Ok(());
    }
    let empty = Interval::default();
    let interval = interval.unwrap_or(&empty);
    let lost = interval.wan_lost.unwrap_or_default() > 0 || !interval.port_lost.is_empty();
    if quiet && !lost && interval.events.is_empty() {
        return Ok(());
    }
    let mbps = |value: Option<f64>| value.map_or_else(|| "-".to_owned(), |v| format!("{v:.1}"));
    let mut line = format!(
        "{}  {}  down {} up {} Mbps",
        clock(),
        if sample.wan_up { "up" } else { "DOWN" },
        mbps(interval.down_mbps),
        mbps(interval.up_mbps),
    );
    if let Some(dbm) = sample.rx_dbm {
        line += &format!("  {dbm:.1} dBm");
    }
    if let Some(celsius) = sample.celsius {
        line += &format!("  {celsius:.0} °C");
    }
    if let Some(sessions) = sample.nat_sessions {
        line += &format!("  {sessions} sessions");
    }
    if let Some(lost @ 1..) = interval.wan_lost {
        line += &format!("  WAN lost {lost}");
    }
    for (port, lost) in &interval.port_lost {
        line += &format!("  port {port} lost {lost}");
    }
    out!("{line}");
    let mark = if stdout().is_terminal() {
        "\x1b[1m"
    } else {
        ""
    };
    let end = if mark.is_empty() { "" } else { "\x1b[0m" };
    for event in &interval.events {
        out!("{}  {mark}{event}{end}", clock());
    }
    Ok(())
}
