//! How to reach a switch.

use std::fmt;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::Path;

use crate::error::{Error, Result};
use crate::mac::Mac;

/// The port of the switch's web server. Turning HTTPS on in the switch turns this off.
const HTTP: u16 = 80;

/// The address of a switch, and the network adapter that leads to it.
///
/// Both switches can be in one subnet, and both have the same address after a factory reset. The adapter then
/// decides which one is talked to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    address: SocketAddrV4,
    interface: Option<String>,
    local: Option<(Ipv4Addr, u8)>,
}

impl Route {
    /// A route to the switch with an IPv4 address, such as `192.168.10.200`. A port can follow.
    ///
    /// # Errors
    ///
    /// When this is not an IPv4 address of a local network. The password would be sent there in plain text, so
    /// names and public addresses are refused.
    pub fn new(host: &str) -> Result<Self> {
        let bad = |why: &str| Error::Address {
            host: host.to_owned(),
            why: why.to_owned(),
        };
        let address = match (host.parse::<Ipv4Addr>(), host.parse::<SocketAddrV4>()) {
            (Ok(ip), _) => SocketAddrV4::new(ip, HTTP),
            (_, Ok(address)) => address,
            _ => return Err(bad("it is not an IPv4 address")),
        };
        let ip = address.ip();
        let local = ip.is_private()
            || ip.is_loopback()
            || ip.is_link_local()
            || ip.is_documentation()
            // Set aside for benchmarks, and for shared networks of providers.
            || matches!(ip.octets(), [198, 18 | 19, ..] | [100, 64..=127, ..]);
        if local {
            Ok(Self {
                address,
                interface: None,
                local: None,
            })
        } else {
            Err(bad(
                "it is not an address of a local network, and the password must not go elsewhere",
            ))
        }
    }

    /// Goes through a network adapter. `local` is the adapter's address and the length of its prefix.
    ///
    /// # Errors
    ///
    /// When `interface` cannot be the name of an adapter.
    pub fn via(
        mut self,
        interface: impl Into<String>,
        local: Option<(Ipv4Addr, u8)>,
    ) -> Result<Self> {
        let interface = interface.into();
        let plain = |c: char| c.is_ascii_graphic() && c != '/';
        if interface.is_empty()
            || interface.len() > 15
            || interface.starts_with('.')
            || !interface.chars().all(plain)
        {
            return Err(Error::Address {
                host: interface,
                why: "it is not the name of a network adapter".to_owned(),
            });
        }
        self.interface = Some(interface);
        self.local = local;
        Ok(self)
    }

    /// The switch's address and port.
    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.address.into()
    }

    /// The switch's address.
    #[must_use]
    pub fn ip(&self) -> Ipv4Addr {
        *self.address.ip()
    }

    /// The network adapter. `None` if this computer's routes decide.
    #[must_use]
    pub fn interface(&self) -> Option<&str> {
        self.interface.as_deref()
    }

    /// The network adapter's address and the length of its prefix, if known.
    #[must_use]
    pub fn local(&self) -> Option<(Ipv4Addr, u8)> {
        self.local
    }

    /// The same route to another address of the switch.
    pub(crate) fn moved_to(&self, ip: Ipv4Addr) -> Self {
        Self {
            address: SocketAddrV4::new(ip, self.address.port()),
            ..self.clone()
        }
    }

    /// The Ethernet address of the network adapter, which the switch has in its MAC table. Only works on Linux.
    #[must_use]
    pub fn own_mac(&self) -> Option<Mac> {
        let interface = self.interface.as_deref()?;
        std::fs::read_to_string(format!("/sys/class/net/{interface}/address"))
            .ok()?
            .parse()
            .ok()
    }

    /// Why a transfer that must not break off should not go this way. `None` if it is a wired adapter with a link.
    #[must_use]
    pub fn not_wired(&self) -> Option<String> {
        if self.ip().is_loopback() {
            // A fake switch. A real one cannot be there.
            return None;
        }
        let Some(interface) = &self.interface else {
            return Some("no network adapter was chosen. --interface chooses one".to_owned());
        };
        let why = not_wired(&Path::new("/sys/class/net").join(interface))?;
        Some(format!("{interface} {why}"))
    }

    /// What to say when the switch cannot be reached.
    pub(crate) fn hint(&self) -> String {
        match (&self.interface, self.local) {
            (Some(interface), Some((ip, _))) => format!(
                "Check that {interface} is connected and has the address {ip}. Two adapters in one subnet \
                 can also keep the answers from arriving (ARP flux)"
            ),
            (Some(interface), None) => format!("Check that {interface} is connected"),
            (None, _) => "No network adapter was chosen, so this computer's routes decide. \
                          --interface chooses one"
                .to_owned(),
        }
    }
}

/// What is wrong with a network adapter, from what Linux tells about it in a directory.
fn not_wired(directory: &Path) -> Option<&'static str> {
    let read = |name: &str| std::fs::read_to_string(directory.join(name)).ok();
    let is = |name: &str, value: &str| read(name).is_some_and(|text| text.trim() == value);
    let Some(events) = read("uevent") else {
        return Some("is not there, or this system does not tell about it");
    };
    let wireless = ["wireless", "phy80211"]
        .iter()
        .any(|name| directory.join(name).exists());
    if wireless || events.contains("DEVTYPE=wlan") {
        Some("is wireless")
    } else if !is("type", "1") || events.contains("DEVTYPE=") {
        Some("is not a plain Ethernet adapter")
    } else if !is("carrier", "1") {
        Some("has no link")
    } else {
        None
    }
}

impl fmt::Display for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.address.port() == HTTP {
            write!(f, "{}", self.address.ip())?;
        } else {
            write!(f, "{}", self.address)?;
        }
        match &self.interface {
            Some(interface) => write!(f, " through {interface}"),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_local_addresses_are_accepted() {
        for (host, address) in [
            ("192.168.10.200", "192.168.10.200:80"),
            ("10.1.2.3", "10.1.2.3:80"),
            ("192.0.2.1", "192.0.2.1:80"),
            ("127.0.0.1:8080", "127.0.0.1:8080"),
        ] {
            let route = Route::new(host).unwrap();
            assert_eq!(route.address().to_string(), address);
        }
        for host in [
            "",
            "switch.example",
            "8.8.8.8",
            "192.168.10.200/path",
            "user@192.168.10.200",
            "192.168.10.200:99999",
            "[::1]:80",
            "http://192.168.10.200",
            "192.168.10.200 ",
        ] {
            assert!(Route::new(host).is_err(), "{host}");
        }
    }

    #[test]
    fn adapters_are_named() {
        let route = Route::new("192.0.2.1").unwrap();
        assert_eq!(route.to_string(), "192.0.2.1");
        assert_eq!(route.own_mac(), None);
        let local = Some((Ipv4Addr::new(192, 0, 2, 9), 24));
        let via = route.clone().via("eth7", local).unwrap();
        assert_eq!(via.to_string(), "192.0.2.1 through eth7");
        assert!(
            via.hint().contains("eth7") && via.hint().contains("192.0.2.9"),
            "{}",
            via.hint()
        );
        let moved = via.moved_to(Ipv4Addr::new(192, 0, 2, 5));
        assert_eq!(moved.to_string(), "192.0.2.5 through eth7");
        for name in ["", "..", "../x", "a b", "a-name-that-is-too-long"] {
            assert!(route.clone().via(name, None).is_err(), "{name}");
        }
    }

    #[test]
    fn wired_adapters_are_told_apart() {
        let adapter = |files: &[(&str, &str)]| {
            let directory = tempfile::tempdir().unwrap();
            for (name, text) in files {
                std::fs::write(directory.path().join(name), text).unwrap();
            }
            not_wired(directory.path())
        };
        let events = ("uevent", "INTERFACE=eth7\nIFINDEX=7\n");
        let ethernet = ("type", "1\n");
        let link = ("carrier", "1\n");
        assert_eq!(adapter(&[events, ethernet, link]), None);
        for (files, why) in [
            (&[][..], "not there"),
            (&[ethernet, link], "not there"),
            (&[events, ethernet, link, ("wireless", "")], "wireless"),
            (&[events, ethernet, link, ("phy80211", "")], "wireless"),
            (&[("uevent", "DEVTYPE=wlan\n"), ethernet, link], "wireless"),
            (&[("uevent", "DEVTYPE=bridge\n"), ethernet, link], "plain"),
            (&[events, ("type", "65534"), link], "plain"),
            (&[events, link], "plain"),
            (&[events, ethernet, ("carrier", "0")], "no link"),
            (&[events, ethernet], "no link"),
        ] {
            let found = adapter(files).unwrap();
            assert!(found.contains(why), "{files:?}: {found}");
        }
        let route = Route::new("192.0.2.1").unwrap();
        assert!(route.not_wired().unwrap().contains("--interface"));
        let odd = route.via("no-such-one", None).unwrap();
        assert!(
            odd.not_wired()
                .unwrap()
                .contains("no-such-one is not there")
        );
        let fake = Route::new("127.0.0.1").unwrap().via("lo", None).unwrap();
        assert_eq!(fake.not_wired(), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_adapter_s_own_address_is_found() {
        let route = Route::new("127.0.0.1").unwrap().via("lo", None).unwrap();
        assert_eq!(route.own_mac(), Some(Mac::new([0; 6])));
    }
}
