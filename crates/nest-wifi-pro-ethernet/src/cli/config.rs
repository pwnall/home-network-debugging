//! The network configuration file.

use std::fs;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use nest_wifi_pro_ethernet::findings::Network;
#[cfg(target_os = "linux")]
use nest_wifi_pro_ethernet::{Error, Interface};
use serde_json::Value;

use super::NetworkArg;
use super::output::note;
use super::print::printable;

/// What this tool uses of the file. Parts that are not needed can be missing. The rest, such as passwords, is
/// not kept, and errors do not quote anything.
pub struct Config {
    path: PathBuf,
    is_there: bool,
    interface: Option<String>,
    gateway_interface: Option<String>,
    router: Option<String>,
    leaves: Result<Vec<String>, &'static str>,
    gateway: Option<String>,
}

impl Config {
    /// Reads the file. One that is not there is empty.
    pub fn read(path: &Path) -> Result<Self> {
        let json = match fs::read(path) {
            // The error has a place in the file.
            Ok(text) => Some(
                serde_json::from_slice(&text)
                    .with_context(|| format!("{} is not valid JSON", path.display()))?,
            ),
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("cannot read the configuration file {}", path.display())
                });
            }
        };
        Ok(Self::new(path, json.as_ref()))
    }

    /// Reads the file. One that cannot be read is empty, and a note says so.
    pub fn read_if_possible(path: &Path) -> Self {
        Self::read(path).unwrap_or_else(|error| {
            let error = printable(&format!("{error:#}"));
            note!("Note: {error}. So nothing of it is used.");
            Self::new(path, None)
        })
    }

    fn new(path: &Path, json: Option<&Value>) -> Self {
        let value = |pointer: &str| json.and_then(|json| json.pointer(pointer));
        let text = |pointer: &str| Some(value(pointer)?.as_str()?.to_owned());
        let leaves = match value("/router/leaves") {
            None => Ok(Vec::new()),
            Some(Value::Array(leaves)) => leaves
                .iter()
                .map(|leaf| leaf.as_str().map(str::to_owned))
                .collect::<Option<_>>()
                .ok_or("has something else than texts"),
            Some(_) => Err("is not a list"),
        };
        Self {
            path: path.to_owned(),
            is_there: json.is_some(),
            interface: text("/primary/eth-main/interface"),
            gateway_interface: text("/primary/eth-gateway/interface"),
            router: text("/router/ip"),
            leaves,
            gateway: text("/gateway/ip"),
        }
    }

    /// Finds the interface that is connected to the first switch.
    #[cfg(target_os = "linux")]
    pub fn find_interface(&self) -> Result<Interface> {
        let key = "primary.eth-main.interface";
        let name = self
            .interface
            .as_ref()
            .with_context(|| self.missing(key, "Name an interface"))?;
        match Interface::find(name) {
            Err(Error::NoSuchInterface { .. }) => bail!(
                "there is no network interface with the name that {key} has in {}",
                self.path.display()
            ),
            result => Ok(result?),
        }
    }

    /// Which network a capture is judged as.
    pub fn network(&self, asked: Option<NetworkArg>, interface: Option<&str>) -> NetworkArg {
        asked.unwrap_or_else(|| {
            if interface.is_some() && interface == self.gateway_interface.as_deref() {
                NetworkArg::Gateway
            } else {
                NetworkArg::Home
            }
        })
    }

    /// What is expected of the network.
    pub fn expected(&self, network: NetworkArg) -> Network {
        let address = |host: &Option<String>| host.as_deref().and_then(ip_address);
        match network {
            NetworkArg::Home => Network::Home {
                router: address(&self.router),
            },
            NetworkArg::Gateway => Network::Gateway {
                gateway: address(&self.gateway),
            },
        }
    }

    /// The units that are listed, each with the name of the value that lists it.
    pub fn units(&self) -> Result<Vec<(&'static str, String)>> {
        let router = self
            .router
            .clone()
            .with_context(|| self.missing("router.ip", "Name the units' addresses"))?;
        let leaves = match &self.leaves {
            Ok(leaves) => leaves.clone(),
            Err(what) => bail!("router.leaves in {} {what}", self.path.display()),
        };
        let leaves = leaves.into_iter().map(|leaf| ("router.leaves", leaf));
        Ok([("router.ip", router)].into_iter().chain(leaves).collect())
    }

    /// The file's name.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn missing(&self, key: &str, remedy: &str) -> String {
        let path = self.path.display();
        if self.is_there {
            format!("{path} has no {key}. {remedy}")
        } else {
            format!("there is no file {path}. {remedy}")
        }
    }
}

/// The address of a host. `None` if it has a name.
pub fn ip_address(host: &str) -> Option<IpAddr> {
    host.parse()
        .or_else(|_| host.parse().map(|address: SocketAddr| address.ip()))
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Result<Config> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("network.json");
        fs::write(&path, text)?;
        Config::read(&path)
    }

    fn error<T>(result: Result<T>) -> String {
        match result {
            Ok(_) => panic!("not an error"),
            Err(error) => format!("{error:#}"),
        }
    }

    #[test]
    fn the_configuration_has_defaults() {
        let full = read(
            r#"{"primary": {"eth-main": {"interface": "no-such-if0"}, "eth-gateway": {"interface": "eth8"}},
                "router": {"ip": "192.0.2.1", "leaves": ["192.0.2.2", "192.0.2.3"]},
                "gateway": {"ip": "198.51.100.1"}}"#,
        )
        .unwrap();
        let units: Vec<_> = full
            .units()
            .unwrap()
            .into_iter()
            .map(|unit| unit.1)
            .collect();
        assert_eq!(units, ["192.0.2.1", "192.0.2.2", "192.0.2.3"]);
        let small = read(r#"{"router": {"ip": "192.0.2.1"}}"#).unwrap();
        assert_eq!(small.units().unwrap().len(), 1);
        #[cfg(target_os = "linux")]
        {
            let error = error(small.find_interface());
            assert!(error.contains("has no primary.eth-main"), "{error}");
        }
    }

    #[test]
    fn networks_are_told_apart_by_their_interface() {
        let config = read(
            r#"{"primary": {"eth-main": {"interface": "eth9"}, "eth-gateway": {"interface": "eth8"}},
                "router": {"ip": "192.0.2.1:80"}, "gateway": {"ip": "198.51.100.1"}}"#,
        )
        .unwrap();
        for (interface, network) in [
            (Some("eth8"), NetworkArg::Gateway),
            (Some("eth9"), NetworkArg::Home),
            (Some("eth7"), NetworkArg::Home),
            (None, NetworkArg::Home),
        ] {
            assert_eq!(config.network(None, interface), network);
            let asked = Some(NetworkArg::Gateway);
            assert_eq!(config.network(asked, interface), NetworkArg::Gateway);
        }
        let home = Network::Home {
            router: Some("192.0.2.1".parse().unwrap()),
        };
        assert_eq!(config.expected(NetworkArg::Home), home);
        let gateway = Network::Gateway {
            gateway: Some("198.51.100.1".parse().unwrap()),
        };
        assert_eq!(config.expected(NetworkArg::Gateway), gateway);
        let named = read(r#"{"router": {"ip": "unit.home"}}"#).unwrap();
        let unknown = Network::Home { router: None };
        assert_eq!(named.expected(NetworkArg::Home), unknown);
        // Without an interface in the file, none is the gateway's.
        assert_eq!(named.network(None, None), NetworkArg::Home);
    }

    #[test]
    fn errors_do_not_quote_the_file() {
        for text in [
            r#"{"router": s3cret}"#,
            r#"{"router": {"ip": "192.0.2.1", "leaves": "s3cret"}}"#,
            r#"{"router": {"ip": "192.0.2.1", "leaves": ["s3cret", 1]}}"#,
            r#"{"router": "s3cret"}"#,
        ] {
            let error = error(read(text).and_then(|config| config.units()));
            assert!(!error.contains("s3cret"), "{error}");
        }
        #[cfg(target_os = "linux")]
        for name in ["s3cret", "../s3cret", "s3cret and more than a name has"] {
            let text = format!(r#"{{"primary": {{"eth-main": {{"interface": "{name}"}}}}}}"#);
            let error = error(read(&text).unwrap().find_interface());
            assert!(!error.contains("s3cret"), "{error}");
            assert!(error.contains("primary.eth-main.interface"), "{error}");
        }
    }

    #[test]
    fn a_file_that_is_not_there_is_empty() {
        let path = Path::new("/nonexistent/network.json");
        let missing = Config::read(path).unwrap();
        let error = error(missing.units());
        assert!(error.contains("there is no file"), "{error}");
        let unknown = Network::Home { router: None };
        assert_eq!(missing.expected(NetworkArg::Home), unknown);
        // One that cannot be read is, too, if it does not matter.
        let directory = Config::read_if_possible(Path::new("/"));
        assert!(!directory.is_there);
    }
}
