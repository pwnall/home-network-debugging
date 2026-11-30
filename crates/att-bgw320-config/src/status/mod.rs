//! Typed views of the status pages.
//!
//! Values that a page does not show are `None`, so that one missing value does not hide the others. The
//! gateway hides some rows while a feature is off.

mod fiber;
mod lan;
mod tables;
mod wan;

pub use fiber::{Fiber, Reading, Thresholds};
pub use lan::{Interface, Lan, Port, PortCounters};
pub use tables::{
    Device, DeviceAddress, LogEntry, NatSession, NatTable, SpeedResult, parse_devices, parse_logs,
    public_address_is_used,
};
pub use wan::{Broadband, SystemInfo, WanCounters};

use std::time::Duration;

use serde::Serialize;

use crate::client::Gateway;
use crate::document::{Document, Section};
use crate::error::{Error, Result};
use crate::page::Page;

/// The state of the firewall's features.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Firewall {
    /// Whether packets are filtered by the user's rules.
    pub packet_filter: Option<bool>,
    /// Whether one device gets the public address.
    pub ip_passthrough: Option<bool>,
    /// Whether one device gets all unsolicited traffic.
    pub nat_default_server: Option<bool>,
    /// Whether any advanced option is on.
    pub advanced: Option<bool>,
}

impl Firewall {
    /// Reads the Firewall Status page.
    #[must_use]
    pub fn parse(doc: &Document) -> Self {
        let on = |label| doc.value(label).and_then(on_off);
        Self {
            packet_filter: on("Packet Filter"),
            ip_passthrough: on("IP Passthrough"),
            nat_default_server: on("NAT Default Server"),
            advanced: on("Firewall Advanced"),
        }
    }
}

impl Gateway {
    /// Reads the System Information page.
    ///
    /// # Errors
    ///
    /// When the page cannot be read, or shows no model.
    pub async fn system_info(&mut self) -> Result<SystemInfo> {
        let doc = self.read(Page::SysInfo).await?;
        SystemInfo::parse(&doc).ok_or_else(|| missing(Page::SysInfo, "the model number"))
    }

    /// Reads the Broadband Status page.
    ///
    /// # Errors
    ///
    /// When the page cannot be read, or shows no connection state.
    pub async fn broadband(&mut self) -> Result<Broadband> {
        let doc = self.read(Page::BroadbandStatus).await?;
        Broadband::parse(&doc).ok_or_else(|| missing(Page::BroadbandStatus, "the connection state"))
    }

    /// Reads the Fiber Status page.
    ///
    /// # Errors
    ///
    /// When the page cannot be read, or shows no optical readings.
    pub async fn fiber(&mut self) -> Result<Fiber> {
        let doc = self.read(Page::Fiber).await?;
        Fiber::parse(&doc).ok_or_else(|| missing(Page::Fiber, "the optical readings"))
    }

    /// Reads the Home Network Status page.
    ///
    /// # Errors
    ///
    /// When the page cannot be read, or shows no Ethernet ports.
    pub async fn lan(&mut self) -> Result<Lan> {
        let doc = self.read(Page::LanStatus).await?;
        Lan::parse(&doc).ok_or_else(|| missing(Page::LanStatus, "the Ethernet ports"))
    }

    /// Reads the Device List page.
    ///
    /// # Errors
    ///
    /// When the page cannot be read.
    pub async fn devices(&mut self) -> Result<Vec<Device>> {
        Ok(parse_devices(&self.read(Page::Devices).await?))
    }

    /// Reads the NAT Table page. Needs the access code.
    ///
    /// # Errors
    ///
    /// When the page cannot be read, or shows no totals.
    pub async fn nat_table(&mut self) -> Result<NatTable> {
        let doc = self.read(Page::NatTable).await?;
        NatTable::parse(&doc).ok_or_else(|| missing(Page::NatTable, "the session totals"))
    }

    /// Reads the firewall log.
    ///
    /// # Errors
    ///
    /// When the page cannot be read.
    pub async fn logs(&mut self) -> Result<Vec<LogEntry>> {
        Ok(parse_logs(&self.read(Page::Logs).await?))
    }

    /// Reads the results of earlier speed tests. Needs the access code.
    ///
    /// # Errors
    ///
    /// When the page cannot be read.
    pub async fn speed_history(&mut self) -> Result<Vec<SpeedResult>> {
        Ok(SpeedResult::parse_all(&self.read(Page::SpeedTest).await?))
    }

    /// Reads the Firewall Status page.
    ///
    /// # Errors
    ///
    /// When the page cannot be read.
    pub async fn firewall(&mut self) -> Result<Firewall> {
        Ok(Firewall::parse(&self.read(Page::Firewall).await?))
    }
}

fn missing(page: Page, what: &str) -> Error {
    Error::Unexpected {
        page,
        what: format!("it does not show {what}"),
    }
}

/// `On (public IP address)` is on.
fn on_off(text: &str) -> Option<bool> {
    match text
        .split_whitespace()
        .next()?
        .to_ascii_lowercase()
        .as_str()
    {
        "on" | "up" | "enabled" | "available" => Some(true),
        "off" | "down" | "disabled" | "unavailable" => Some(false),
        _ => None,
    }
}

fn text(section: Option<&Section>, label: &str) -> Option<String> {
    section
        .and_then(|section| section.value(label))
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn number<T: std::str::FromStr>(section: Option<&Section>, label: &str) -> Option<T> {
    section
        .and_then(|section| section.value(label))?
        .parse()
        .ok()
}

/// Days, hours, minutes and seconds, as in `12:14:40:27`.
fn uptime(text: &str) -> Option<Duration> {
    let parts: Vec<u64> = text
        .split(':')
        .map(|part| part.trim().parse().ok())
        .collect::<Option<_>>()?;
    let [days, hours, minutes, seconds] = parts[..] else {
        return None;
    };
    Some(Duration::from_secs(
        ((days * 24 + hours) * 60 + minutes) * 60 + seconds,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn states_and_uptimes_are_parsed() {
        assert_eq!(on_off("On (public IP address)"), Some(true));
        assert_eq!(on_off("Disabled"), Some(false));
        assert_eq!(on_off("maybe"), None);
        assert_eq!(on_off(""), None);
        assert_eq!(
            uptime("12:14:40:27"),
            Some(Duration::from_secs(12 * 86400 + 14 * 3600 + 40 * 60 + 27))
        );
        assert_eq!(uptime("14:40:27"), None);
        assert_eq!(uptime("a:b:c:d"), None);
    }

    #[test]
    fn firewall_states_are_parsed() {
        let doc = Document::parse(
            "<table><tr><th>Packet Filter</th><td>Off</td></tr>
             <tr><th>IP Passthrough</th><td>On</td></tr></table>",
        );
        let firewall = Firewall::parse(&doc);
        assert_eq!(firewall.packet_filter, Some(false));
        assert_eq!(firewall.ip_passthrough, Some(true));
        assert_eq!(firewall.advanced, None);
    }
}
