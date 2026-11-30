//! Which WiFi unit a computer is using, so that results line up with roaming. Linux only.

use serde::Serialize;
use std::io;

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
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

/// The connection of a WiFi adapter. `None` means not connected.
pub fn read(interface: &str) -> io::Result<Option<Link>> {
    system::read(interface)
}

pub fn details(interface: &str) -> Details {
    let driver = std::fs::read_link(format!("/sys/class/net/{interface}/device/driver")).ok();
    Details {
        interface: interface.to_string(),
        driver: driver.and_then(|d| Some(d.file_name()?.to_str()?.to_string())),
        power_save: system::power_save(interface),
    }
}

#[cfg(target_os = "linux")]
mod system {
    use super::Link;
    use host_network::wifi::{WifiLink, power_save_blocking, read_link_blocking};
    use std::io;

    impl From<WifiLink> for Link {
        fn from(link: WifiLink) -> Self {
            Self {
                bssid: link.bssid.to_string(),
                freq_mhz: link.frequency_mhz.unwrap_or_default().into(),
                signal_dbm: link.signal_dbm.unwrap_or_default(),
                tx_mbps: link.tx.map(|rate| rate.mbps),
                rx_mbps: link.rx.map(|rate| rate.mbps),
                tx_retries: link.tx_retries,
                tx_failed: link.tx_failed,
            }
        }
    }

    pub(super) fn read(interface: &str) -> io::Result<Option<Link>> {
        let link =
            read_link_blocking(interface).map_err(|error| io::Error::other(error.chain()))?;
        Ok(link.map(Link::from))
    }

    pub(super) fn power_save(interface: &str) -> Option<bool> {
        power_save_blocking(interface).ok().flatten()
    }
}

#[cfg(not(target_os = "linux"))]
mod system {
    use super::Link;
    use std::io;

    pub(super) fn read(_interface: &str) -> io::Result<Option<Link>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this operating system is not supported",
        ))
    }

    pub(super) fn power_save(_interface: &str) -> Option<bool> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_adapters_are_errors() {
        assert!(read("zz-missing0").is_err());
        let details = details("zz-missing0");
        assert_eq!((details.driver, details.power_save), (None, None));
    }

    /// The names are part of the files that calls leave behind.
    #[test]
    fn missing_counters_are_null() {
        let json = serde_json::to_value(Link::default()).unwrap();
        assert!(json["tx_retries"].is_null() && json["tx_failed"].is_null());
        assert_eq!(json["freq_mhz"], 0.0);
    }
}
