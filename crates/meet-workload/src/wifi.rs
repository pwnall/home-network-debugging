//! Which WiFi unit a computer is using, so that results line up with roaming. Linux only.

use serde::Serialize;
use std::process::Command;

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Link {
    pub bssid: String,
    pub freq_mhz: f64,
    pub signal_dbm: i32,
    pub tx_mbps: Option<f64>,
    pub rx_mbps: Option<f64>,
    /// Totals since this computer joined the access point. The driver counts them, or not.
    pub tx_retries: Option<u64>,
    pub tx_failed: Option<u64>,
}

/// What does not change during a call.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Details {
    pub interface: String,
    pub driver: Option<String>,
    pub power_save: Option<bool>,
}

/// The first word after `name`, in output like that of `iw`.
fn field<T: std::str::FromStr>(text: &str, name: &str) -> Option<T> {
    text.lines()
        .find_map(|l| l.trim().strip_prefix(name)?.split_whitespace().next())?
        .parse()
        .ok()
}

/// Parses `iw dev <interface> link` and `iw dev <interface> station dump`. `None` means not
/// connected.
pub fn parse(link: &str, station: &str) -> Option<Link> {
    Some(Link {
        bssid: field(link, "Connected to ")?,
        freq_mhz: field(link, "freq:").unwrap_or(0.0),
        signal_dbm: field(link, "signal:").unwrap_or(0),
        tx_mbps: field(link, "tx bitrate:"),
        rx_mbps: field(link, "rx bitrate:"),
        tx_retries: field(station, "tx retries:"),
        tx_failed: field(station, "tx failed:"),
    })
}

fn iw(args: &[&str]) -> std::io::Result<String> {
    let out = Command::new("iw").arg("dev").args(args).output()?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn read(interface: &str) -> std::io::Result<Option<Link>> {
    let link = iw(&[interface, "link"])?;
    let station = iw(&[interface, "station", "dump"])?;
    Ok(parse(&link, &station))
}

pub fn details(interface: &str) -> Details {
    let driver = std::fs::read_link(format!("/sys/class/net/{interface}/device/driver")).ok();
    let power_save: Option<String> = iw(&[interface, "get", "power_save"])
        .ok()
        .and_then(|text| field(&text, "Power save:"));
    Details {
        interface: interface.to_string(),
        driver: driver.and_then(|d| Some(d.file_name()?.to_str()?.to_string())),
        power_save: power_save.map(|s| s == "on"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINK: &str = "Connected to 02:00:00:00:00:01 (on wlan0)\n\tSSID: example\n\tfreq: 5745.0\n\tRX: 1 bytes (1 packets)\n\tsignal: -54 dBm\n\trx bitrate: 1921.5 MBit/s\n\ttx bitrate: 1225.0 MBit/s\n";

    #[test]
    fn parses_a_connected_link() {
        let station = "Station 02:00:00:00:00:01 (on wlan0)\n\ttx packets:\t10\n\ttx retries:\t7\n\ttx failed:\t0\n";
        assert_eq!(
            parse(LINK, station),
            Some(Link {
                bssid: "02:00:00:00:00:01".into(),
                freq_mhz: 5745.0,
                signal_dbm: -54,
                tx_mbps: Some(1225.0),
                rx_mbps: Some(1921.5),
                tx_retries: Some(7),
                tx_failed: Some(0),
            })
        );
    }

    #[test]
    fn missing_counters_are_none() {
        let link = parse(LINK, "").unwrap();
        assert_eq!((link.tx_retries, link.tx_failed), (None, None));
    }

    #[test]
    fn not_connected_is_none() {
        assert_eq!(parse("Not connected.\n", ""), None);
    }
}
