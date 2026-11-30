//! The parsers against pages that were captured from a real gateway.
//!
//! Captured pages are private, so they are not in the repository. `att-bgw320-config capture` writes
//! them to `data/gateway-pages`. Without them, these tests do nothing.

use std::collections::BTreeMap;
use std::path::PathBuf;

use att_bgw320_config::document::State;
use att_bgw320_config::form::is_secret;
use att_bgw320_config::page::Purpose;
use att_bgw320_config::settings::{PageSettings, SnapshotPage};
use att_bgw320_config::status::{
    Broadband, Fiber, Firewall, Lan, NatTable, SpeedResult, SystemInfo, parse_devices, parse_logs,
};
use att_bgw320_config::{Document, Page};

/// The captured pages, or nothing.
fn pages() -> BTreeMap<Page, (String, Document)> {
    let directory = std::env::var_os("BGW320_PAGES").map_or_else(
        || {
            PathBuf::from(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../data/gateway-pages"
            ))
        },
        PathBuf::from,
    );
    let pages: BTreeMap<_, _> = Page::ALL
        .iter()
        .filter_map(|&page| {
            let html = std::fs::read(directory.join(format!("{page}.html"))).ok()?;
            let html = String::from_utf8_lossy(&html).into_owned();
            let doc = Document::parse(&html);
            Some((page, (html, doc)))
        })
        .collect();
    if pages.is_empty() {
        eprintln!("There are no captured pages, so there is nothing to test.");
    }
    pages
}

/// Removes everything from each `start` to the `end` after it.
fn without(html: &str, start: &str, end: &str) -> String {
    let mut parts = html.split(start);
    let mut out = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        out += part.split_once(end).map_or("", |(_, rest)| rest);
    }
    out
}

#[test]
fn pages_are_recognized() {
    for (page, (_, doc)) in pages() {
        assert_eq!(doc.state, State::Page, "{page}");
        assert!(!doc.title.is_empty(), "{page}");
        assert!(!doc.sections.is_empty(), "{page}");
        assert!(
            doc.sections.iter().all(|section| section.heading != "Help"),
            "{page}"
        );
    }
}

#[test]
fn forms_can_be_submitted() {
    for (page, (html, doc)) in pages() {
        for form in &doc.forms {
            assert!(
                form.action.starts_with("/cgi-bin/"),
                "{page}: {}",
                form.action
            );
            let nonce = form.field("nonce").and_then(|field| field.value.as_deref());
            assert!(
                nonce.is_some_and(|nonce| nonce.len() > 30),
                "{page}: {}",
                form.action
            );
        }
        // No control is lost, wherever it is in the markup. Plain buttons, text areas, and what browsers
        // with scripts leave out are not there.
        let html = without(&without(&html, "<noscript", "</noscript>"), "<!--", "-->");
        let parsed: usize = doc
            .forms
            .iter()
            .map(|f| f.fields.len() + f.buttons.len())
            .sum();
        let controls = html.matches("<input").count() + html.matches("<select").count();
        let left_out =
            html.matches(r#"type="button""#).count() + html.matches(r#"type="file""#).count();
        let radios = html.matches(r#"type="radio""#).count();
        let groups = doc
            .forms
            .iter()
            .flat_map(|form| &form.fields)
            .filter(|field| format!("{:?}", field.kind).starts_with("Radio"))
            .count();
        // The markup of the basic Wi-Fi and status pages has forms inside forms, which browsers ignore.
        if !html.contains("vrestart.ha") {
            assert_eq!(parsed + left_out + radios, controls + groups, "{page}");
        }
    }
}

#[test]
fn settings_pages_have_settings() {
    for (page, (_, doc)) in pages() {
        if page.purpose() != Purpose::Settings {
            continue;
        }
        let settings = PageSettings::from_document(page, &doc);
        let lists = matches!(
            page,
            Page::AppHosting
                | Page::CustomServices
                | Page::IpAllocation
                | Page::PacketFilter
                | Page::PublicSubnetHosts
        );
        assert!(lists || !settings.fields.is_empty(), "{page}");
        assert!(lists || doc.form_with("Save").is_some(), "{page}");
    }
}

#[test]
fn status_pages_have_all_values() {
    let pages = pages();
    let doc = |page: Page| pages.get(&page).map(|(_, doc)| doc);
    if let Some(doc) = doc(Page::SysInfo) {
        let system = SystemInfo::parse(doc).unwrap();
        assert_eq!(system.model, "BGW320-500");
        assert!(system.uptime.is_some() && system.software.is_some() && system.time.is_some());
    }
    if let Some(doc) = doc(Page::BroadbandStatus) {
        let wan = Broadband::parse(doc).unwrap();
        let counters = wan.counters;
        assert!(wan.ipv4.is_some() && wan.mtu.is_some() && wan.pon_state.is_some());
        assert!(counters.rx_bytes.is_some() && counters.tx_bytes.is_some());
        assert!(counters.rx_drops.is_some() && counters.rx_errors.is_some());
        assert!(wan.ipv6_up.is_some() && wan.line_mbps.is_some());
    }
    if let Some(doc) = doc(Page::Fiber) {
        let fiber = Fiber::parse(doc).unwrap();
        for reading in [fiber.rx_power, fiber.tx_power, fiber.temperature] {
            let reading = reading.unwrap();
            let warning = reading.warning.unwrap();
            assert!(warning.low < warning.high, "{reading:?}");
        }
        assert!((-40.0..0.0).contains(&fiber.rx_power.unwrap().value));
    }
    if let Some(doc) = doc(Page::LanStatus) {
        let lan = Lan::parse(doc).unwrap();
        assert_eq!(lan.ports.len(), 4);
        assert!(
            lan.ports
                .iter()
                .all(|port| port.up.is_some() && port.tx.dropped.is_some())
        );
        assert!(lan.interfaces.len() >= 4);
    }
    if let Some(doc) = doc(Page::Devices) {
        let devices = parse_devices(doc);
        assert!(
            devices
                .iter()
                .all(|device| device.mac.len() == 17 && device.on.is_some())
        );
        assert!(!devices.is_empty());
    }
    if let Some(doc) = doc(Page::Firewall) {
        let firewall = Firewall::parse(doc);
        assert!(firewall.packet_filter.is_some() && firewall.ip_passthrough.is_some());
    }
    if let Some(doc) = doc(Page::NatTable) {
        let nat = NatTable::parse(doc).unwrap();
        assert!(!nat.sessions.is_empty());
        assert!(
            nat.sessions
                .iter()
                .all(|s| !s.source.is_empty() && s.lifetime.is_some())
        );
    }
    if let Some(doc) = doc(Page::Logs) {
        assert!(parse_logs(doc).iter().all(|entry| entry.time.contains('T')));
    }
    if let Some(doc) = doc(Page::SpeedTest) {
        assert!(
            SpeedResult::parse_all(doc)
                .iter()
                .all(|result| result.mbps.is_some())
        );
    }
}

/// Everything in the captured pages and the configuration that must not be shown.
fn secrets(pages: &BTreeMap<Page, (String, Document)>) -> Vec<String> {
    let mut secrets: Vec<String> = pages
        .values()
        .flat_map(|(_, doc)| &doc.forms)
        .flat_map(|form| &form.fields)
        .filter(|field| field.is_secret() || is_secret(&field.name))
        .filter_map(|field| field.value.clone())
        .collect();
    // The printed Wi-Fi password is in the label of the password field.
    for (html, _) in pages.values() {
        for part in html.split("Password").skip(1) {
            let near: String = part.chars().take(300).collect();
            if let Some((_, default)) = near.split_once("Default:") {
                let text = Document::parse(&format!("<h1>{default}</h1>")).sections;
                let word = text
                    .first()
                    .and_then(|section| section.heading.split_whitespace().next());
                secrets.extend(word.map(str::to_owned));
            }
        }
    }
    let config = concat!(env!("CARGO_MANIFEST_DIR"), "/../../data/network.json");
    let config: serde_json::Value = std::fs::read_to_string(config)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default();
    for name in ["access-code", "default-access-code"] {
        secrets.extend(config["gateway"][name].as_str().map(str::to_owned));
    }
    secrets.retain(|secret| secret.len() >= 8);
    secrets.sort();
    secrets.dedup();
    secrets
}

#[test]
fn secrets_stay_out_of_all_output() {
    let pages = pages();
    let secrets = secrets(&pages);
    // The network's password, and the printed one.
    assert!(pages.is_empty() || secrets.len() >= 2);
    for (page, (_, doc)) in &pages {
        let settings = PageSettings::from_document(*page, doc);
        let output = serde_json::to_string(doc).unwrap()
            + &serde_json::to_string(&SnapshotPage::from(&settings)).unwrap()
            + &format!("{:?}", settings.diff(&settings));
        for secret in &secrets {
            assert!(!output.contains(secret.as_str()), "{page} shows a secret");
        }
    }
}
