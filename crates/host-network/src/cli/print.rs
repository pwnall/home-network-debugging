//! Output.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use connection_check::{ConnectionChange, WatchReport};
use host_network::ethernet::{DriverInfo, EthernetLink};
use host_network::facts::{Facts, WifiFacts};
use host_network::guard::{Done, UndoReason};
use host_network::health::{Finding, Severity};
use host_network::kernel::{
    Adapter, AdapterChange, Address, Event, MAIN_TABLE, Neighbor, PathLookup, Route, RouteKind,
    Rule, TimedEvent,
};
use host_network::manager::{Applied, Device, Profile};
use host_network::ping::{PingEvent, PingSummary};
use host_network::profile::{PROPERTIES, PropertyDiff};
use host_network::resolver::{DnsState, Lookup, MdnsBrowse};
use host_network::snapshot::SnapshotDiff;
use host_network::trace::Hop;
use host_network::wifi::{AccessPoint, Rate, WifiLink, printable_ssid};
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

pub(super) use note;

fn json(value: &impl Serialize) -> Result<()> {
    out!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

/// One document per line.
fn json_line(value: &impl Serialize) {
    if let Ok(text) = serde_json::to_string(value) {
        out!("{text}");
    }
}

fn table(header: &[&str], rows: &[Vec<String>]) {
    let width = |column: usize| {
        let cells = rows.iter().filter_map(|row| row.get(column));
        cells
            .map(|cell| cell.chars().count())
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
    let width = rows.iter().map(|(name, _)| name.len()).max();
    let width = width.unwrap_or_default();
    for (name, value) in rows.iter().filter(|(_, value)| !value.is_empty()) {
        out!("{name:<width$}  {value}");
    }
}

fn text<T: ToString>(value: Option<T>) -> String {
    value.map(|value| value.to_string()).unwrap_or_default()
}

/// The name of a variant without a name for people.
fn word(value: &impl Serialize) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(name)) => name.replace('_', " "),
        _ => "unknown".to_owned(),
    }
}

fn yes(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

/// Text that comes from elsewhere, without what could confuse a terminal.
fn clean(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

fn mbps(value: f64) -> String {
    format!("{value:.0} Mbps")
}

fn clock(unix_time: f64) -> String {
    // Times are only compared with each other, and with other tools that use UTC.
    let seconds = Duration::try_from_secs_f64(unix_time).unwrap_or_default();
    let day = seconds.as_secs() % 86_400;
    format!(
        "{:02}:{:02}:{:02}.{:03}Z",
        day / 3600,
        day / 60 % 60,
        day % 60,
        seconds.subsec_millis()
    )
}

fn now() -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    clock(now.unwrap_or_default().as_secs_f64())
}

/// The result of a command that has no other.
pub fn done(as_json: bool, text: &str) -> Result<()> {
    if as_json {
        return json(&json!({ "result": text }));
    }
    out!("{text}");
    Ok(())
}

pub fn properties(as_json: bool) -> Result<()> {
    if as_json {
        let list = PROPERTIES.iter().map(|property| {
            json!({ "name": property.name, "about": property.about, "values": property.values() })
        });
        return json(&list.collect::<Vec<_>>());
    }
    let rows: Vec<_> = PROPERTIES
        .iter()
        .map(|property| {
            vec![
                property.name.to_owned(),
                property.about.to_owned(),
                property.values(),
            ]
        })
        .collect();
    table(&["name", "about", "values"], &rows);
    Ok(())
}

fn addresses(adapter: &Adapter) -> String {
    let shown = |address: &&Address| !address.temporary && !address.deprecated;
    let list: Vec<_> = adapter
        .addresses
        .iter()
        .filter(shown)
        .map(|address| address.cidr.to_string())
        .collect();
    list.join(" ")
}

fn speed(facts: &Facts, interface: &str) -> String {
    if let Some(wifi) = facts.wifi.get(interface) {
        let link = wifi.link.as_ref();
        let rate = link.and_then(|link| link.tx.as_ref());
        return rate.map(|rate| mbps(rate.mbps)).unwrap_or_default();
    }
    let cable = facts.cables.get(interface);
    let speed = cable.and_then(|cable| cable.speed_mbps);
    speed.map(|speed| mbps(speed.into())).unwrap_or_default()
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
            "default_routes": default_routes(facts).collect::<Vec<_>>(),
            "unread": facts.unread,
        }));
    }
    let rows: Vec<_> = facts
        .adapters
        .iter()
        .filter(|adapter| {
            let known = facts.device(&adapter.name);
            known.is_none_or(|device| !matches!(device.kind.as_str(), "loopback" | "wifi-p2p"))
        })
        .map(|adapter| {
            let device = facts.device(&adapter.name);
            let role = facts.layout.port(&adapter.name);
            let profile = device.and_then(|device| device.active.as_ref());
            vec![
                adapter.name.clone(),
                adapter.kind.to_string(),
                role.map(|port| port.role.clone()).unwrap_or_default(),
                if adapter.carrier { "up" } else { "down" }.to_owned(),
                speed(facts, &adapter.name),
                profile
                    .map(|profile| clean(&profile.id))
                    .unwrap_or_default(),
                addresses(adapter),
            ]
        })
        .collect();
    table(
        &[
            "adapter",
            "kind",
            "role",
            "link",
            "speed",
            "profile",
            "addresses",
        ],
        &rows,
    );
    out!("");
    if let Some(overview) = &facts.overview {
        out!("Internet: {} ({})", overview.connectivity, overview.state);
    }
    for route in default_routes(facts) {
        out!(
            "default route: {} through {}, metric {}",
            text(route.gateway),
            route.interface.as_deref().unwrap_or("several adapters"),
            route.metric.unwrap_or(0)
        );
    }
    for (name, wifi) in &facts.wifi {
        if let Some(link) = &wifi.link {
            out!("{name}: {}", wifi_line(link));
        }
    }
    for error in &facts.unread {
        note!("Not read: {error}.");
    }
    Ok(())
}

fn default_routes(facts: &Facts) -> impl Iterator<Item = &Route> {
    facts.routes.iter().filter(|route| {
        route.to.is_none() && route.table == MAIN_TABLE && route.kind == RouteKind::Unicast
    })
}

fn wifi_json(facts: &Facts) -> serde_json::Value {
    let list = facts.wifi.iter().map(|(name, wifi)| {
        let value = json!({
            "interface": wifi.interface,
            "link": wifi.link,
            "power_save": wifi.power_save,
            "access_points": wifi.access_points,
        });
        (name.clone(), value)
    });
    serde_json::Value::Object(list.collect())
}

fn wifi_line(link: &WifiLink) -> String {
    let mut parts = vec![
        printable_ssid(link.ssid.as_deref().unwrap_or_default()),
        link.bssid.to_string(),
    ];
    if let Some(channel) = link.channel {
        parts.push(format!("channel {channel}"));
    }
    if let Some(frequency) = link.frequency_mhz {
        parts.push(format!("{frequency} MHz"));
    }
    if let Some(width) = link.width_mhz {
        parts.push(format!("{width} MHz wide"));
    }
    if let Some(signal) = link.signal_average_dbm.or(link.signal_dbm) {
        parts.push(format!("{signal} dBm"));
    }
    parts.join(", ")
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

pub fn adapter(
    facts: &Facts,
    interface: &str,
    driver: Option<&DriverInfo>,
    as_json: bool,
) -> Result<()> {
    let adapter = facts.adapter(interface);
    let device = facts.device(interface);
    let cable = facts.cables.get(interface);
    let wifi = facts.wifi.get(interface);
    let dns = facts.dns.as_ref().and_then(|dns| {
        let mut links = dns.links.iter();
        links.find(|link| link.interface.as_deref() == Some(interface))
    });
    let routes: Vec<_> = facts
        .routes
        .iter()
        .filter(|route| route.table == MAIN_TABLE)
        .filter(|route| route.interface.as_deref() == Some(interface))
        .collect();
    if as_json {
        return json(&json!({
            "adapter": adapter,
            "device": device,
            "cable": cable,
            "driver": driver,
            "wifi": wifi.and_then(|wifi| wifi.link.as_ref()),
            "power_save": wifi.and_then(|wifi| wifi.power_save),
            "dns": dns,
            "routes": routes,
            "settings": facts.applied.get(interface).map(host_network::Settings::list),
        }));
    }
    if let Some(adapter) = adapter {
        show_adapter(adapter);
    }
    if let Some(device) = device {
        show_device(device);
    }
    if let Some(driver) = driver {
        pairs(&[
            ("driver", text(driver.driver.as_ref())),
            ("driver version", text(driver.version.as_ref())),
            ("firmware", text(driver.firmware.as_ref())),
        ]);
    }
    if let Some(cable) = cable {
        show_cable(cable);
    }
    if let Some(WifiFacts {
        link: Some(link),
        power_save,
        ..
    }) = wifi
    {
        show_link(link, *power_save);
    }
    if let Some(dns) = dns {
        let servers: Vec<_> = dns
            .servers
            .iter()
            .map(|server| server.address.to_string())
            .collect();
        pairs(&[("DNS servers", servers.join(" "))]);
    }
    for route in routes {
        out!("route: {}", route_line(route));
    }
    if let Some(settings) = facts.applied.get(interface) {
        out!("");
        out!("Settings:");
        for (name, value) in settings.list() {
            out!("  {name} = {}", clean(&value));
        }
    }
    Ok(())
}

fn show_adapter(adapter: &Adapter) {
    let hardware = adapter.device.as_ref();
    pairs(&[
        ("adapter", adapter.name.clone()),
        ("other names", adapter.alternative_names.join(" ")),
        ("kind", adapter.kind.to_string()),
        ("MAC", text(adapter.mac)),
        (
            "permanent MAC",
            text(
                adapter
                    .permanent_mac
                    .filter(|mac| Some(*mac) != adapter.mac),
            ),
        ),
        (
            "product",
            clean(&text(hardware.and_then(|device| device.product.as_ref()))),
        ),
        ("bus", text(hardware.and_then(|device| device.bus.as_ref()))),
        (
            "USB",
            hardware
                .and_then(|device| device.usb_speed_mbps)
                .map(|speed| mbps(speed.into()))
                .unwrap_or_default(),
        ),
        ("MTU", text(adapter.mtu)),
        ("state", adapter.state.clone()),
        ("link", yes(adapter.carrier).to_owned()),
        ("link changes", text(adapter.carrier_changes)),
    ]);
    for address in &adapter.addresses {
        let mut notes = Vec::new();
        for (is, note) in [
            (address.dynamic, "dynamic"),
            (address.temporary, "temporary"),
            (address.deprecated, "deprecated"),
            (address.tentative, "tentative"),
            (address.duplicate, "DUPLICATE"),
        ] {
            if is {
                notes.push(note.to_owned());
            }
        }
        if let Some(valid) = address.valid_for_seconds {
            notes.push(format!("valid for {valid} s"));
        }
        out!("address: {} {}", address.cidr, notes.join(", "));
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
}

fn show_device(device: &Device) {
    let mut state = device.state.name().to_owned();
    if !device.reason.is_empty() {
        state = format!("{state}: {}", device.reason);
    }
    pairs(&[
        ("NetworkManager", state),
        (
            "profile",
            device
                .active
                .as_ref()
                .map(|active| clean(&active.id))
                .unwrap_or_default(),
        ),
        ("managed", yes(device.managed).to_owned()),
        ("Internet IPv4", device.connectivity4.to_owned()),
        ("Internet IPv6", device.connectivity6.to_owned()),
    ]);
    for (name, value) in &device.dhcp4 {
        out!("DHCP {name}: {}", clean(value));
    }
}

fn show_cable(cable: &EthernetLink) {
    pairs(&[
        (
            "speed",
            cable
                .speed_mbps
                .map(|speed| mbps(speed.into()))
                .unwrap_or_default(),
        ),
        ("duplex", text(cable.duplex)),
        ("negotiated", text(cable.autonegotiation.map(yes))),
        ("port", text(cable.port.as_ref())),
        ("offered", cable.advertised.join(" ")),
        ("offered by the other end", cable.partner.join(" ")),
        (
            "Energy Efficient Ethernet",
            cable
                .eee
                .as_ref()
                .map(|eee| {
                    format!(
                        "{}, {}",
                        if eee.enabled { "enabled" } else { "disabled" },
                        if eee.active { "active" } else { "not active" }
                    )
                })
                .unwrap_or_default(),
        ),
        (
            "flow control",
            cable
                .pause
                .map(|pause| format!("receive {}, send {}", yes(pause.rx), yes(pause.tx)))
                .unwrap_or_default(),
        ),
    ]);
    for error in &cable.unread {
        note!("Not read: {error}.");
    }
}

fn rate(rate: &Rate) -> String {
    let mut parts = vec![mbps(rate.mbps), rate.generation.to_string()];
    if let Some(mcs) = rate.mcs {
        parts.push(format!("MCS {mcs}"));
    }
    if let Some(streams) = rate.streams {
        parts.push(format!("{streams} streams"));
    }
    if let Some(width) = rate.width_mhz {
        parts.push(format!("{width} MHz"));
    }
    parts.join(", ")
}

fn show_link(link: &WifiLink, power_save: Option<bool>) {
    let dbm = |value: Option<i32>| {
        value
            .map(|value| format!("{value} dBm"))
            .unwrap_or_default()
    };
    pairs(&[
        (
            "network",
            printable_ssid(link.ssid.as_deref().unwrap_or_default()),
        ),
        ("access point", link.bssid.to_string()),
        (
            "frequency",
            link.frequency_mhz
                .map(|mhz| format!("{mhz} MHz"))
                .unwrap_or_default(),
        ),
        ("channel", text(link.channel)),
        (
            "width",
            link.width_mhz
                .map(|mhz| format!("{mhz} MHz"))
                .unwrap_or_default(),
        ),
        ("signal", dbm(link.signal_dbm)),
        ("average signal", dbm(link.signal_average_dbm)),
        ("beacon signal", dbm(link.beacon_signal_average_dbm)),
        ("sends at", link.tx.as_ref().map(rate).unwrap_or_default()),
        (
            "receives at",
            link.rx.as_ref().map(rate).unwrap_or_default(),
        ),
        (
            "connected for",
            link.connected_for_seconds
                .map(|s| format!("{s} s"))
                .unwrap_or_default(),
        ),
        ("sent", text(link.tx_packets)),
        ("sent again", text(link.tx_retries)),
        ("not delivered", text(link.tx_failed)),
        ("received", text(link.rx_packets)),
        ("dropped", text(link.rx_dropped)),
        ("beacons lost", text(link.beacon_loss)),
        ("power saving", text(power_save.map(yes))),
    ]);
}

pub fn wifi_status(facts: &Facts, as_json: bool) -> Result<()> {
    if as_json {
        return json(&wifi_json(facts));
    }
    if facts.wifi.is_empty() {
        out!("This computer has no WiFi.");
    }
    for (name, wifi) in &facts.wifi {
        match &wifi.link {
            Some(link) => show_link(link, wifi.power_save),
            None => out!("{name} is not connected."),
        }
    }
    Ok(())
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
    let rows: Vec<_> = points
        .into_iter()
        .map(|point| {
            let load = point.channel_utilization_percent;
            vec![
                if point.associated { "*" } else { "" }.to_owned(),
                point.bssid.to_string(),
                point
                    .ssid
                    .as_deref()
                    .map_or_else(|| "(hidden)".to_owned(), printable_ssid),
                text(point.band),
                text(point.channel),
                text(point.width_mhz),
                point
                    .signal_dbm
                    .map(|dbm| format!("{dbm:.0}"))
                    .unwrap_or_default(),
                load.map(|percent| format!("{percent:.0}%"))
                    .unwrap_or_default(),
                text(point.stations),
                text(point.generation),
                point.security.join(" "),
                point
                    .seen_ms_ago
                    .map(|ms| format!("{} s", ms / 1000))
                    .unwrap_or_default(),
            ]
        })
        .collect();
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
        &rows,
    );
    Ok(())
}

pub fn counters(counters: &BTreeMap<String, u64>, as_json: bool) -> Result<()> {
    if as_json {
        return json(counters);
    }
    let width = counters.keys().map(String::len).max().unwrap_or_default();
    for (name, value) in counters.iter().filter(|(_, value)| **value > 0) {
        out!("{name:<width$}  {value}");
    }
    let zero = counters.values().filter(|value| **value == 0).count();
    out!("{zero} others are zero.");
    Ok(())
}

pub fn counter_changes(changes: &BTreeMap<String, u64>, as_json: bool) -> Result<()> {
    if as_json {
        json_line(&json!({ "time": now(), "changes": changes }));
        return Ok(());
    }
    let list: Vec<_> = changes
        .iter()
        .map(|(name, more)| format!("{name} +{more}"))
        .collect();
    out!("{}  {}", now(), list.join(", "));
    Ok(())
}

fn route_line(route: &Route) -> String {
    let mut line = match route.to {
        Some(to) => to.to_string(),
        None => format!("default ({})", route.family),
    };
    if let Some(gateway) = route.gateway {
        line.push_str(&format!(" via {gateway}"));
    }
    if let Some(interface) = &route.interface {
        line.push_str(&format!(" through {interface}"));
    }
    for hop in &route.next_hops {
        line.push_str(&format!(
            " [{} through {}]",
            text(hop.gateway),
            text(hop.interface.as_ref())
        ));
    }
    if let Some(metric) = route.metric {
        line.push_str(&format!(", metric {metric}"));
    }
    line.push_str(&format!(", {}", route.protocol));
    if route.kind != RouteKind::Unicast {
        line.push_str(&format!(", {}", route.kind));
    }
    line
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
    if all {
        for rule in rules {
            out!(
                "rule {}: {} table {}",
                rule.priority,
                rule.action,
                text(rule.table)
            );
        }
    }
    Ok(())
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
            ]);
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
    let rows: Vec<_> = neighbors
        .iter()
        .map(|neighbor| {
            vec![
                neighbor.address.to_string(),
                text(neighbor.mac),
                neighbor.interface.clone(),
                neighbor.state.to_string(),
                if neighbor.router { "router" } else { "" }.to_owned(),
            ]
        })
        .collect();
    table(&["address", "MAC", "adapter", "state", ""], &rows);
    Ok(())
}

pub fn dns(state: &DnsState, as_json: bool) -> Result<()> {
    if as_json {
        return json(state);
    }
    if let Some(mode) = &state.mode {
        out!("/etc/resolv.conf: {mode}");
    }
    for link in &state.links {
        let servers: Vec<_> = link
            .servers
            .iter()
            .map(|server| server.address.to_string())
            .collect();
        let domains: Vec<_> = link
            .domains
            .iter()
            .map(|domain| clean(&domain.name))
            .collect();
        out!(
            "{}: {}{}{}",
            link.interface.as_deref().unwrap_or("?"),
            if servers.is_empty() {
                "no servers".to_owned()
            } else {
                servers.join(" ")
            },
            if domains.is_empty() {
                String::new()
            } else {
                format!(", for {}", domains.join(" "))
            },
            if link.default_route == Some(true) {
                ", for all names"
            } else {
                ""
            }
        );
    }
    for error in &state.unread {
        note!("Not read: {error}.");
    }
    Ok(())
}

pub fn lookup(found: &Lookup, as_json: bool) -> Result<()> {
    if as_json {
        return json(found);
    }
    for address in &found.addresses {
        out!("{}", address.address);
    }
    let protocols: Vec<_> = found.how.protocols.iter().map(word).collect();
    let sources: Vec<_> = found.how.sources.iter().map(word).collect();
    out!(
        "{} by {} ({}) in {} ms",
        clean(&found.name),
        protocols.join(" "),
        sources.join(" "),
        found.took_ms
    );
    Ok(())
}

pub fn services(found: &MdnsBrowse, as_json: bool) -> Result<()> {
    if as_json {
        return json(found);
    }
    let rows: Vec<_> = found
        .services
        .iter()
        .map(|service| {
            vec![
                clean(&service.service_type),
                clean(&service.name),
                text(service.interface.as_ref()),
                clean(&text(service.host.as_ref())),
                text(service.address),
                text(service.port),
            ]
        })
        .collect();
    table(
        &["service", "name", "adapter", "host", "address", "port"],
        &rows,
    );
    for error in &found.unread {
        note!("Not read: {error}.");
    }
    Ok(())
}

pub fn ping_event(event: &PingEvent, verbose: bool, as_json: bool) {
    if as_json {
        let boring = matches!(
            event,
            PingEvent::Reply {
                late: false,
                duplicate: false,
                ..
            }
        );
        if verbose || !boring {
            json_line(event);
        }
        return;
    }
    match event {
        PingEvent::Reply {
            sequence,
            rtt_ms,
            late,
            duplicate,
            ..
        } => {
            let note = match (late, duplicate) {
                (true, _) => " too late",
                (_, true) => " again",
                _ => "",
            };
            if verbose || *late || *duplicate {
                out!("{}  {sequence}: {rtt_ms:.3} ms{note}", now());
            }
        }
        PingEvent::Lost { sequence } => out!("{}  {sequence}: lost", now()),
        PingEvent::Error {
            sequence,
            what,
            from,
        } => {
            let from = from
                .map(|from| format!(", says {from}"))
                .unwrap_or_default();
            out!("{}  {sequence}: {what}{from}", now());
        }
        _ => {}
    }
}

pub fn ping_summary(summary: &PingSummary, as_json: bool) -> Result<()> {
    if as_json {
        json_line(&json!({ "event": "summary", "summary": summary }));
        return Ok(());
    }
    let ms = |value: Option<f64>| value.map(|ms| format!("{ms:.3}")).unwrap_or_default();
    out!(
        "sent {}, received {}, lost {} ({:.2}%), late {}, duplicates {}",
        summary.sent,
        summary.received,
        summary.lost,
        summary.loss_percent.unwrap_or_default(),
        summary.late,
        summary.duplicates
    );
    if summary.min_ms.is_some() {
        out!(
            "ms: min {}, median {}, average {}, 95% {}, 99% {}, max {}, jitter {}",
            ms(summary.min_ms),
            ms(summary.median_ms),
            ms(summary.average_ms),
            ms(summary.p95_ms),
            ms(summary.p99_ms),
            ms(summary.max_ms),
            ms(summary.jitter_ms)
        );
    }
    if let Some(outage) = &summary.longest_outage {
        out!(
            "longest outage: {} pings, {:.0} ms",
            outage.lost,
            outage.duration_ms
        );
    }
    for (kind, count) in &summary.errors {
        out!("{kind}: {count}");
    }
    Ok(())
}

pub fn trace(hops: &[Hop], as_json: bool) -> Result<()> {
    if as_json {
        return json(&hops);
    }
    for hop in hops {
        let responders: Vec<_> = hop
            .responders
            .iter()
            .map(|responder| {
                let times: Vec<_> = responder
                    .rtts_ms
                    .iter()
                    .map(|ms| format!("{ms:.1}"))
                    .collect();
                let error = responder.error.as_ref();
                let error = error.map(|error| format!(" ({error})")).unwrap_or_default();
                format!("{} {} ms{error}", responder.address, times.join(" "))
            })
            .collect();
        let lost = if hop.lost > 0 {
            format!("  {} lost", hop.lost)
        } else {
            String::new()
        };
        out!("{:>2}  {}{lost}", hop.ttl, responders.join("  "));
    }
    Ok(())
}

pub fn connection_change(change: &ConnectionChange, as_json: bool) {
    if as_json {
        json_line(&json!({
            "time": now(),
            "check": change.name,
            "up": change.up,
            "lasted_seconds": change.lasted.map(|lasted| lasted.as_secs_f64()),
        }));
        return;
    }
    let lasted = match (change.lasted, change.up) {
        (Some(lasted), true) => format!(" after {:.1} s", lasted.as_secs_f64()),
        _ => String::new(),
    };
    let state = if change.up { "up" } else { "DOWN" };
    out!("{}  {}: {state}{lasted}", now(), change.name);
}

fn adapter_change(change: &AdapterChange) -> String {
    match change {
        AdapterChange::Name { before, after } => format!("renamed from {before} to {after}"),
        AdapterChange::Up { after } => format!("turned {}", if *after { "on" } else { "off" }),
        AdapterChange::Carrier { after, times } => {
            let times = times
                .map(|times| format!(" ({times} changes)"))
                .unwrap_or_default();
            format!("link {}{times}", if *after { "up" } else { "DOWN" })
        }
        AdapterChange::State { after, .. } => format!("state {after}"),
        AdapterChange::Mtu { after, .. } => format!("MTU {after}"),
        AdapterChange::Mac { after, .. } => format!("MAC {after}"),
        _ => "changed".to_owned(),
    }
}

fn event_line(event: &Event) -> String {
    match event {
        Event::AdapterAppeared { link, .. } => format!("{}: appeared", link.name),
        Event::AdapterChanged { interface, changes } => {
            let changes: Vec<_> = changes.iter().map(adapter_change).collect();
            format!("{interface}: {}", changes.join(", "))
        }
        Event::AdapterRemoved { interface } => format!("{interface}: removed"),
        Event::AddressAdded { interface, address } => {
            format!("{interface}: address {} added", address.cidr)
        }
        Event::AddressChanged { interface, address } => {
            format!("{interface}: address {} changed", address.cidr)
        }
        Event::AddressRemoved { interface, address } => {
            format!("{interface}: address {} removed", address.cidr)
        }
        Event::RouteAdded { route } => format!("route added: {}", route_line(route)),
        Event::RouteRemoved { route } => format!("route removed: {}", route_line(route)),
        Event::MessagesLost => "the kernel dropped messages".to_owned(),
        _ => "something changed".to_owned(),
    }
}

pub fn event(event: &TimedEvent, as_json: bool) {
    if as_json {
        json_line(event);
        return;
    }
    out!("{}  {}", clock(event.unix_time), event_line(&event.event));
}

pub fn profiles(profiles: &[Profile], devices: &[Device], as_json: bool) -> Result<()> {
    if as_json {
        return json(&profiles);
    }
    let rows: Vec<_> = profiles
        .iter()
        .map(|profile| {
            let user = devices.iter().find(|device| {
                let active = device.active.as_ref();
                active.is_some_and(|active| active.uuid == profile.uuid)
            });
            let method = |name| {
                profile
                    .settings
                    .get(name)
                    .ok()
                    .flatten()
                    .unwrap_or_default()
            };
            let kind = profile.settings.kind().unwrap_or_default();
            vec![
                clean(&profile.id),
                kind.trim_start_matches("802-3-").to_owned(),
                user.map(|device| device.interface.clone())
                    .unwrap_or_default(),
                profile.settings.interface().unwrap_or_default().to_owned(),
                yes(profile.settings.autoconnect()).to_owned(),
                method("ipv4.method"),
                method("ipv6.method"),
                if profile.in_memory { "memory" } else { "disk" }.to_owned(),
            ]
        })
        .collect();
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
        &rows,
    );
    Ok(())
}

pub fn profile(profile: &Profile, as_json: bool) -> Result<()> {
    if as_json {
        return json(&json!({
            "id": profile.id,
            "uuid": profile.uuid,
            "file": profile.file,
            "in_memory": profile.in_memory,
            "settings": profile.settings.list(),
        }));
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

/// Says what is going to happen. With JSON, only if nothing else will be said.
pub fn plan(what: &str, diffs: &[PropertyDiff], dry_run: bool, as_json: bool) -> Result<()> {
    if as_json {
        if dry_run {
            return json(&json!({ "would": what, "diffs": diffs }));
        }
        return Ok(());
    }
    out!("{}{what}", if dry_run { "Would " } else { "Going to " });
    for diff in diffs {
        out!("  {}", diff_line(diff));
    }
    Ok(())
}

pub fn change_done(done: &Done, report: Option<&WatchReport>, as_json: bool) -> Result<()> {
    if as_json {
        return json(&json!({ "result": "kept", "done": done, "report": report }));
    }
    let how = match done.applied {
        Applied::Reapplied => "without taking the adapter down",
        Applied::Reactivated => "by taking the adapter down and up again",
        Applied::NotActive => "and is not in use",
    };
    out!("Done, {how}.");
    if let Some(report) = report {
        out!(
            "The connection survived it ({}; {} of {} checks failed).",
            report.watched.join(", "),
            report.failed_rounds,
            report.rounds
        );
    }
    Ok(())
}

pub fn undone(
    reason: &UndoReason,
    outcome: &Result<(), String>,
    report: &WatchReport,
    as_json: bool,
) -> Result<()> {
    if as_json {
        return json(&json!({
            "result": "undone",
            "reason": reason,
            "complete": outcome.is_ok(),
            "problem": outcome.as_ref().err(),
            "report": report,
        }));
    }
    out!("Undone: {reason}.");
    match outcome {
        Ok(()) => out!("Everything is as it was."),
        Err(problem) => out!("NOT everything is as it was: {problem}."),
    }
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
        match diff {
            SnapshotDiff::Added { profile } => out!("{}: added", clean(profile)),
            SnapshotDiff::Removed { profile } => out!("{}: removed", clean(profile)),
            SnapshotDiff::Changed { profile, diffs } => {
                out!("{}:", clean(profile));
                for diff in diffs {
                    out!("  {}", diff_line(diff));
                }
            }
            SnapshotDiff::Moved {
                interface,
                before,
                after,
            } => {
                let name = |name: &Option<String>| {
                    name.as_deref().map_or_else(|| "nothing".to_owned(), clean)
                };
                out!(
                    "{interface}: uses {} instead of {}",
                    name(after),
                    name(before)
                );
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_shown() {
        assert_eq!(clock(1_700_000_000.25), "22:13:20.250Z");
        assert_eq!(clock(-1.0), "00:00:00.000Z");
    }

    #[test]
    fn control_characters_do_not_reach_the_terminal() {
        assert_eq!(clean("a\u{1b}[2Jb\n"), "a\u{fffd}[2Jb\u{fffd}");
    }
}
