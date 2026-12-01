//! The network configuration file, `data/network.json`. `prompt/live-setup.md` describes it.

use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;

use connection_check::ConnectionCheck;
use serde_json::{Map, Value};

use crate::client::{Login, Password};
use crate::error::{Error, Result};
use crate::mac::Mac;
use crate::route::Route;

/// The length of the networks' prefixes, unless the file has another one.
const PREFIX: u8 = 24;

/// The network configuration file. `{:?}` does not show what is in it, which includes passwords of other devices.
#[derive(Clone)]
pub struct Config {
    path: String,
    root: Map<String, Value>,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// A switch in the configuration file.
#[derive(Debug, Clone)]
pub struct Entry {
    /// Its name in the file, such as `switch` or `switch2`.
    pub key: String,
    /// Its address.
    pub host: String,
    /// Its user and password, if the file has them.
    pub login: Option<Login>,
    /// Its Ethernet address, if the file has it.
    pub mac: Option<Mac>,
    /// The network adapter that leads to it.
    pub adapter: Option<Adapter>,
}

/// A network adapter of this computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Adapter {
    /// Its name.
    pub interface: String,
    /// Its address and the length of its prefix, if they are known.
    pub local: Option<(Ipv4Addr, u8)>,
}

impl Config {
    /// Reads the file.
    ///
    /// # Errors
    ///
    /// When it cannot be read. The error does not quote the file, which has passwords.
    pub fn read(path: &Path) -> Result<Self> {
        let name = path.display().to_string();
        let bad = |why: String| Error::Config {
            path: name.clone(),
            why,
        };
        let text = fs::read_to_string(path).map_err(|error| bad(error.to_string()))?;
        let root = serde_json::from_str::<Value>(&text)
            // The message of the parser would not quote values, but say where it stopped.
            .map_err(|error| bad(format!("not valid JSON (line {})", error.line())))?;
        match root {
            Value::Object(root) => Ok(Self { path: name, root }),
            _ => Err(bad("not a JSON object".to_owned())),
        }
    }

    fn bad(&self, why: String) -> Error {
        Error::Config {
            path: self.path.clone(),
            why,
        }
    }

    fn section(&self, name: &str) -> Option<&Map<String, Value>> {
        self.root.get(name)?.as_object()
    }

    /// A switch.
    ///
    /// # Errors
    ///
    /// When the file does not have it, or not all that is needed.
    pub fn switch(&self, key: &str) -> Result<Entry> {
        let section = self
            .section(key)
            .ok_or_else(|| self.bad(format!("it has no object {key:?}")))?;
        let text = |name: &str| section.get(name).and_then(Value::as_str);
        let host =
            text("ip").ok_or_else(|| self.bad(format!("{key}.ip is missing, or not a text")))?;
        for name in ["username", "password", "mac", "interface"] {
            if section.contains_key(name) && text(name).is_none() {
                return Err(self.bad(format!("{key}.{name} is not a text")));
            }
        }
        let mac = text("mac")
            .map(|mac| {
                mac.parse()
                    .map_err(|_| self.bad(format!("{key}.mac is not an Ethernet address")))
            })
            .transpose()?;
        let login = text("password").map(|password| Login {
            user: text("username").unwrap_or("admin").to_owned(),
            password: Password::new(password),
        });
        let adapter = match text("interface") {
            Some(interface) => Some(Adapter {
                interface: interface.to_owned(),
                local: self.address_of(interface),
            }),
            None => self.adapter_to(key)?,
        };
        Ok(Entry {
            key: key.to_owned(),
            host: host.to_owned(),
            login,
            mac,
            adapter,
        })
    }

    /// The adapters of this computer: what they lead to, and their settings.
    fn adapters(&self) -> impl Iterator<Item = (&str, &Map<String, Value>)> {
        self.section("primary")
            .into_iter()
            .flatten()
            .filter_map(|(role, adapter)| {
                let name = role.strip_prefix("eth-")?;
                // The names of the others say what they lead to.
                let leads_to = if name == "main" { "switch" } else { name };
                Some((leads_to, adapter.as_object()?))
            })
    }

    /// The adapter that leads to a device.
    fn adapter_to(&self, device: &str) -> Result<Option<Adapter>> {
        let Some((_, adapter)) = self.adapters().find(|(leads_to, _)| *leads_to == device) else {
            return Ok(None);
        };
        let interface = adapter
            .get("interface")
            .and_then(Value::as_str)
            .ok_or_else(|| self.bad(format!("the adapter for {device} has no interface")))?;
        Ok(Some(Adapter {
            interface: interface.to_owned(),
            local: local_address(adapter),
        }))
    }

    /// The address of an adapter.
    fn address_of(&self, interface: &str) -> Option<(Ipv4Addr, u8)> {
        let named = |adapter: &&Map<String, Value>| {
            adapter.get("interface").and_then(Value::as_str) == Some(interface)
        };
        let adapter = self.adapters().map(|(_, adapter)| adapter).find(named)?;
        local_address(adapter)
    }

    /// The route to a switch. `interface` replaces the adapter in the file.
    ///
    /// # Errors
    ///
    /// When the address or the adapter cannot be used.
    pub fn route(&self, entry: &Entry, interface: Option<&str>) -> Result<Route> {
        let route = Route::new(&entry.host)?;
        match (interface, &entry.adapter) {
            (Some(interface), _) => route.via(interface, self.address_of(interface)),
            (None, Some(adapter)) => route.via(adapter.interface.clone(), adapter.local),
            (None, None) => Ok(route),
        }
    }

    /// Checks of the devices that have an adapter of their own, and of the router. Not of the Internet.
    #[must_use]
    pub fn checks(&self) -> Vec<ConnectionCheck> {
        let device = |name: &str, interface: Option<&str>| {
            let host = self.section(name)?.get("ip")?.as_str()?;
            let address = host
                .parse::<SocketAddr>()
                .ok()
                .or_else(|| Some(SocketAddr::new(host.parse::<IpAddr>().ok()?, 80)))?;
            Some(ConnectionCheck::device(name, address, interface))
        };
        self.adapters()
            .filter_map(|(name, adapter)| {
                device(name, adapter.get("interface").and_then(Value::as_str))
            })
            // Over WiFi, like everything that other devices do.
            .chain(device("router", None))
            .collect()
    }

    /// The names of the switches in the file. They have an address.
    #[must_use]
    pub fn switches(&self) -> Vec<String> {
        self.root
            .iter()
            .filter(|(name, value)| name.starts_with("switch") && value.get("ip").is_some())
            .map(|(name, _)| name.clone())
            .collect()
    }
}

fn local_address(adapter: &Map<String, Value>) -> Option<(Ipv4Addr, u8)> {
    let ip = adapter.get("ip")?.as_str()?.parse().ok()?;
    let prefix = match adapter.get("prefix") {
        Some(prefix) => prefix
            .as_u64()
            .and_then(|prefix| u8::try_from(prefix).ok())?,
        None => PREFIX,
    };
    Some((ip, prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(text: &str) -> Result<Config> {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("network.json");
        fs::write(&path, text).unwrap();
        Config::read(&path)
    }

    const FILE: &str = r#"{
        "primary": {
            "hostname": "computer",
            "eth-main": { "interface": "eth1", "ip": "192.0.2.2" },
            "eth-switch2": { "interface": "eth2", "ip": "192.0.2.3", "prefix": 25 },
            "eth-gateway": { "interface": "eth3", "ip": "198.51.100.2" }
        },
        "switch": { "ip": "192.0.2.1", "username": "admin", "password": "made-up" },
        "switch2": { "ip": "192.0.2.5", "password": "made-up", "mac": "02:00:00:00:00:02" },
        "switch3": { "ip": "192.0.2.6", "interface": "eth2" },
        "gateway": { "ip": "198.51.100.1" },
        "router": { "ip": "203.0.113.1" },
        "wifi": { "password": "made-up-wifi" }
    }"#;

    #[test]
    fn switches_and_their_adapters_are_found() {
        let config = config(FILE).unwrap();
        let route = |key: &str, interface| {
            let entry = config.switch(key).unwrap();
            config.route(&entry, interface).unwrap()
        };
        assert_eq!(route("switch", None).to_string(), "192.0.2.1 through eth1");
        assert_eq!(route("switch2", None).to_string(), "192.0.2.5 through eth2");
        let local = Some((Ipv4Addr::new(192, 0, 2, 3), 25));
        assert_eq!(route("switch2", None).local(), local);
        // The second switch through the first one.
        let other = route("switch2", Some("eth1"));
        assert_eq!(other.local(), Some((Ipv4Addr::new(192, 0, 2, 2), 24)));
        assert_eq!(route("switch3", None).local(), local);
        assert_eq!(route("switch", Some("eth9")).local(), None);
        let entry = config.switch("switch2").unwrap();
        assert_eq!(entry.mac, Some(Mac::new([2, 0, 0, 0, 0, 2])));
        assert_eq!(entry.login.unwrap().user, "admin");
        assert!(config.switch("switch3").unwrap().login.is_none());
        assert_eq!(config.switches(), ["switch", "switch2", "switch3"]);
    }

    #[test]
    fn secrets_are_not_shown() {
        let config = config(FILE).unwrap();
        for text in [
            format!("{config:?}"),
            format!("{config:#?}"),
            format!("{:?}", config.switch("switch")),
        ] {
            assert!(!text.contains("made-up"), "{text}");
        }
        assert!(format!("{config:?}").contains("network.json"));
    }

    #[test]
    fn devices_are_checked_through_their_adapters() {
        let config = config(FILE).unwrap();
        let mut names: Vec<_> = config
            .checks()
            .into_iter()
            .map(|check| check.name)
            .collect();
        names.sort();
        assert_eq!(names, ["gateway", "router", "switch", "switch2"]);
        let text = format!("{:?}", config.checks());
        assert!(
            text.contains("198.51.100.1:80") && text.contains("eth3"),
            "{text}"
        );
    }

    #[test]
    fn a_file_without_adapters_works() {
        let config = config(r#"{"switch": {"ip": "192.0.2.1"}}"#).unwrap();
        let entry = config.switch("switch").unwrap();
        assert_eq!(config.route(&entry, None).unwrap().interface(), None);
        assert!(config.checks().is_empty());
    }

    #[test]
    fn mistakes_are_named_without_secrets() {
        for (text, wanted) in [
            ("[]", "not a JSON object"),
            ("{\n \"s3cret\" }", "line 2"),
            ("{}", "no object \"switch\""),
            (r#"{"switch": "s3cret"}"#, "no object"),
            (
                r#"{"switch": {"ip": 5, "password": "s3cret"}}"#,
                "switch.ip",
            ),
            (
                r#"{"switch": {"ip": "192.0.2.1", "password": 9753197531}}"#,
                "switch.password",
            ),
            (
                r#"{"switch": {"ip": "192.0.2.1", "mac": "s3cret"}}"#,
                "switch.mac",
            ),
            (
                r#"{"switch": {"ip": "192.0.2.1"}, "primary": {"eth-main": {"ip": "s3cret"}}}"#,
                "adapter for switch",
            ),
        ] {
            let error = config(text)
                .and_then(|config| config.switch("switch"))
                .unwrap_err();
            let error = error.to_string();
            assert!(error.contains(wanted), "{error}");
            assert!(
                !error.contains("s3cret") && !error.contains("9753197531"),
                "{error}"
            );
        }
        let missing = Config::read(Path::new("/nonexistent/network.json")).unwrap_err();
        assert!(missing.to_string().contains("/nonexistent/network.json"));
    }
}
