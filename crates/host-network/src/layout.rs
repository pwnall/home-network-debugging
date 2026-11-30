//! How this computer should be connected, from the project's `data/network.json`.
//!
//! The file says which adapter leads to which device, and with which address. Such an adapter is a *port*. It
//! must not attract any other traffic. The Internet is reached through WiFi.

use std::fmt;
use std::net::IpAddr;
use std::path::Path;

use serde::Serialize;
use serde_json::{Map, Value as Json};

use crate::address::Cidr;
use crate::error::{Error, Result};
use crate::manager::{Device, Profile};
use crate::profile::{PropertyDiff, Settings};

/// The length of the networks' prefixes, unless the file has another one.
const PREFIX: u8 = 24;

/// How this computer should be connected.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Layout {
    /// The adapters that lead to one device each.
    pub ports: Vec<Port>,
    /// The WiFi networks that this computer can use, the preferred one first.
    pub networks: Vec<WifiNetwork>,
    /// The home network's router.
    pub router: Option<IpAddr>,
}

/// An adapter that leads to one device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Port {
    /// What the file calls it, such as `eth-main`.
    pub role: String,
    /// The adapter.
    pub interface: String,
    /// Its address.
    pub address: Cidr,
    /// What it leads to, such as `switch`.
    pub leads_to: Option<String>,
    /// The address of that device.
    pub device: Option<IpAddr>,
}

/// A WiFi network that this computer can use.
#[derive(Clone, PartialEq, Eq)]
pub struct WifiNetwork {
    /// What the file calls it, such as `wifi`.
    pub role: String,
    /// Its name.
    pub ssid: String,
    /// Its password.
    pub password: String,
}

impl fmt::Debug for WifiNetwork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WifiNetwork")
            .field("role", &self.role)
            .field("ssid", &self.ssid)
            .finish_non_exhaustive()
    }
}

impl Layout {
    /// Reads the file.
    pub fn read(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|source| Error::io(format!("read {}", path.display()), source))?;
        Self::parse(&text).map_err(|why| Error::Config {
            path: path.display().to_string(),
            why,
        })
    }

    /// Reads the contents of the file. The error says what is wrong, without repeating any of it.
    pub fn parse(text: &str) -> Result<Self, String> {
        let root: Map<String, Json> =
            serde_json::from_str(text).map_err(|error| format!("not a JSON object: {error}"))?;
        let empty = Map::new();
        let section = |name: &str| root.get(name).and_then(Json::as_object);
        let mut ports = Vec::new();
        for (role, port) in section("primary").unwrap_or(&empty) {
            if !role.starts_with("eth-") {
                continue;
            }
            let context = format!("primary.{role}");
            let port = port
                .as_object()
                .ok_or_else(|| format!("{context} is not an object"))?;
            // The names of the others say what they lead to.
            let leads_to = match role.as_str() {
                "eth-main" => "switch",
                other => other.trim_start_matches("eth-"),
            };
            let device = section(leads_to);
            let device = device
                .map(|device| address(device, "ip", leads_to))
                .transpose()?;
            let prefix = match port.get("prefix") {
                None => PREFIX,
                Some(prefix) => prefix
                    .as_u64()
                    .and_then(|prefix| prefix.try_into().ok())
                    .ok_or_else(|| format!("{context}.prefix is not a prefix length"))?,
            };
            ports.push(Port {
                role: role.clone(),
                interface: string(port, "interface", &context)?.to_owned(),
                address: Cidr::new(address(port, "ip", &context)?, prefix)
                    .ok_or_else(|| format!("{context}.prefix is too long"))?,
                leads_to: device.is_some().then(|| leads_to.to_owned()),
                device,
            });
        }
        let mut networks = Vec::new();
        for role in ["wifi", "backup-wifi"] {
            let Some(network) = section(role) else {
                continue;
            };
            networks.push(WifiNetwork {
                role: role.to_owned(),
                ssid: string(network, "ap-name", role)?.to_owned(),
                password: string(network, "password", role)?.to_owned(),
            });
        }
        let router = section("router");
        Ok(Self {
            ports,
            networks,
            router: router
                .map(|router| address(router, "ip", "router"))
                .transpose()?,
        })
    }

    /// Finds a port by role or adapter.
    #[must_use]
    pub fn port(&self, name: &str) -> Option<&Port> {
        self.ports
            .iter()
            .find(|port| port.role == name || port.interface == name)
    }

    /// Finds a WiFi network by role or name.
    #[must_use]
    pub fn network(&self, name: &str) -> Option<&WifiNetwork> {
        self.networks
            .iter()
            .find(|network| network.role == name || network.ssid == name)
    }
}

fn string<'a>(object: &'a Map<String, Json>, key: &str, context: &str) -> Result<&'a str, String> {
    let value = object.get(key).and_then(Json::as_str);
    value.ok_or_else(|| format!("{context}.{key} is missing, or not a text"))
}

fn address(object: &Map<String, Json>, key: &str, context: &str) -> Result<IpAddr, String> {
    let text = string(object, key, context)?;
    text.parse()
        .map_err(|_| format!("{context}.{key} is not an IP address"))
}

/// What has to be done so that a port is as it should be.
#[derive(Debug, Clone, PartialEq)]
pub enum Plan {
    /// Nothing.
    Nothing,
    /// This computer has no such adapter.
    NoAdapter,
    /// A stored profile needs other settings.
    Update {
        /// The profile.
        profile: Box<Profile>,
        /// Its new settings.
        settings: Settings,
        /// What changes.
        diffs: Vec<PropertyDiff>,
    },
    /// A stored profile is right, but the adapter does not use it, or not with its current settings.
    Apply {
        /// The profile.
        profile: Box<Profile>,
        /// How the adapter's settings differ from it, if it is in use.
        diffs: Vec<PropertyDiff>,
    },
    /// There is no profile for the adapter.
    Add(Settings),
}

impl Port {
    /// Finds out what has to be done.
    ///
    /// `applied` are the settings that the adapter has right now.
    pub fn plan(
        &self,
        device: Option<&Device>,
        profiles: &[Profile],
        applied: Option<&Settings>,
    ) -> Result<Plan> {
        let Some(device) = device else {
            return Ok(Plan::NoAdapter);
        };
        let active = device.active.as_ref();
        let in_use = active.and_then(|active| profiles.iter().find(|p| p.uuid == active.uuid));
        let Some(profile) = in_use.or_else(|| self.stored(profiles)) else {
            let mut settings = Settings::ethernet(&self.role, &self.interface)?;
            settings.isolate(&self.interface, self.address)?;
            return Ok(Plan::Add(settings));
        };
        let diffs = profile
            .settings
            .isolation_diff(&self.interface, self.address)?;
        if !diffs.is_empty() || profile.in_memory {
            let mut settings = profile.settings.clone();
            settings.isolate(&self.interface, self.address)?;
            return Ok(Plan::Update {
                profile: Box::new(profile.clone()),
                settings,
                diffs,
            });
        }
        let diffs = match (in_use, applied) {
            (Some(profile), Some(applied)) => profile.settings.diff(applied),
            _ => Vec::new(),
        };
        if in_use.is_some() && diffs.is_empty() {
            return Ok(Plan::Nothing);
        }
        Ok(Plan::Apply {
            profile: Box::new(profile.clone()),
            diffs,
        })
    }

    /// The profile that NetworkManager would use for this adapter.
    fn stored<'a>(&self, profiles: &'a [Profile]) -> Option<&'a Profile> {
        profiles
            .iter()
            .filter(|profile| profile.settings.interface() == Some(&self.interface))
            .filter(|profile| profile.settings.kind() == Some("802-3-ethernet"))
            .max_by_key(|profile| {
                let number = |section, key| {
                    let value = profile.settings.raw(section, key);
                    value.and_then(crate::value::Value::as_integer).unwrap_or(0)
                };
                (
                    number("connection", "autoconnect-priority"),
                    number("connection", "timestamp"),
                )
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = r#"{
        "primary": {
            "hostname": "computer",
            "eth-main": { "interface": "eth1", "ip": "192.0.2.2" },
            "eth-gateway": { "interface": "eth2", "ip": "198.51.100.2", "prefix": 25 },
            "eth-spare": { "interface": "eth3", "ip": "203.0.113.2" }
        },
        "switch": { "ip": "192.0.2.1", "password": "not used here" },
        "gateway": { "ip": "198.51.100.1" },
        "router": { "ip": "10.0.0.1" },
        "wifi": { "ap-name": "network", "password": "a secret" }
    }"#;

    #[test]
    fn the_file_is_read() {
        let layout = Layout::parse(FILE).unwrap();
        let ports: Vec<_> = layout
            .ports
            .iter()
            .map(|port| {
                let leads_to = port.leads_to.as_deref().unwrap_or("nothing");
                format!(
                    "{} {} {} {leads_to}",
                    port.role, port.interface, port.address
                )
            })
            .collect();
        assert_eq!(
            ports,
            [
                "eth-gateway eth2 198.51.100.2/25 gateway",
                "eth-main eth1 192.0.2.2/24 switch",
                "eth-spare eth3 203.0.113.2/24 nothing",
            ]
        );
        assert_eq!(layout.router, Some("10.0.0.1".parse().unwrap()));
        assert_eq!(layout.port("eth1"), layout.port("eth-main"));
        assert_eq!(layout.network("network"), layout.network("wifi"));
        assert!(!format!("{layout:?}").contains("a secret"));
    }

    #[test]
    fn an_empty_file_says_nothing() {
        assert_eq!(Layout::parse("{}").unwrap(), Layout::default());
    }

    #[test]
    fn mistakes_are_named_without_secrets() {
        for (text, wanted) in [
            ("[]", "not a JSON object"),
            (
                r#"{"primary":{"eth-main":1}}"#,
                "primary.eth-main is not an object",
            ),
            (
                r#"{"primary":{"eth-main":{"ip":"192.0.2.2"}}}"#,
                "primary.eth-main.interface",
            ),
            (
                r#"{"primary":{"eth-x":{"interface":"a","ip":"b"}}}"#,
                "primary.eth-x.ip",
            ),
            (
                r#"{"primary":{"eth-x":{"interface":"a","ip":"192.0.2.2","prefix":33}}}"#,
                "primary.eth-x.prefix is too long",
            ),
            (r#"{"wifi":{"password":"a secret"}}"#, "wifi.ap-name"),
        ] {
            let error = Layout::parse(text).unwrap_err();
            assert!(error.starts_with(wanted), "{error}");
            assert!(!error.contains("a secret"), "{error}");
        }
    }
}
