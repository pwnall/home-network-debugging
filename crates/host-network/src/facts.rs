//! Everything that is known about this computer's connections, in one place.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use connection_check::ConnectionCheck;
use futures_util::future::join_all;
use serde::Serialize;

use crate::error::Result;
use crate::ethernet::{Ethernet, EthernetLink};
use crate::kernel::{Adapter, AdapterKind, Kernel, PathLookup, Route, Rule};
use crate::layout::{Layout, Port};
use crate::manager::{Device, Manager, Overview, Profile};
use crate::profile::Settings;
use crate::resolver::{DnsState, Resolver};
use crate::wifi::{AccessPoint, Wifi, WifiInterface, WifiLink};

/// An IPv4 and an IPv6 address on the Internet. The kernel tells which way packets to them take, which includes
/// rules, VPNs and routes to parts of the Internet. Nothing is sent to them.
pub const INTERNET: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
];

/// How long a device can take to answer. Long enough for a second attempt of the kernel.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(2);
/// The port of the devices' web pages. Devices that refuse connections to it answer too.
const ANSWER_PORT: u16 = 80;

/// What is known.
///
/// Parts that could not be read are `None`, or missing if there is one for each adapter or address.
/// [`Facts::unread`] says why.
#[derive(Debug, Clone, Default)]
pub struct Facts {
    /// How this computer should be connected.
    pub layout: Layout,
    /// NetworkManager's overall state.
    pub overview: Option<Overview>,
    /// The adapters, as NetworkManager sees them.
    pub devices: Option<Vec<Device>>,
    /// The stored profiles that this user may read.
    pub profiles: Option<Vec<Profile>>,
    /// How many stored profiles this user may not read. They can belong to another user.
    pub unreadable_profiles: usize,
    /// The settings that adapters have right now.
    pub applied: BTreeMap<String, Settings>,
    /// The adapters, as the kernel sees them.
    pub adapters: Option<Vec<Adapter>>,
    /// The routes of all tables.
    pub routes: Option<Vec<Route>>,
    /// Which table of routes is used when.
    pub rules: Option<Vec<Rule>>,
    /// The cables.
    pub cables: BTreeMap<String, EthernetLink>,
    /// The WiFi adapters.
    pub wifi: Option<BTreeMap<String, WifiFacts>>,
    /// DNS.
    pub dns: Option<DnsState>,
    /// How the layout's devices, its router and [`INTERNET`] are reached, without choosing an adapter.
    pub paths: BTreeMap<IpAddr, PathLookup>,
    /// Which devices of the layout answered. Empty until [`Facts::ask`].
    pub answers: Vec<Answer>,
    /// What could not be read, and why.
    pub unread: Vec<String>,
}

/// What is known about a WiFi adapter.
#[derive(Debug, Clone, PartialEq)]
pub struct WifiFacts {
    /// The adapter.
    pub interface: WifiInterface,
    /// The connection. `None` if it could not be read, and `Some(None)` if there is none.
    pub link: Option<Option<WifiLink>>,
    /// Whether the adapter sleeps between packets.
    pub power_save: Option<bool>,
    /// The access points that it received.
    pub access_points: Option<Vec<AccessPoint>>,
}

impl WifiFacts {
    /// The connection, if it is known that there is one.
    #[must_use]
    pub fn connection(&self) -> Option<&WifiLink> {
        self.link.as_ref()?.as_ref()
    }
}

/// Whether a device of the layout answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Answer {
    /// The device.
    pub device: IpAddr,
    /// The adapter that it was asked through. `None` if the routes decided.
    pub interface: Option<String>,
    /// Whether it accepted or refused a TCP connection.
    pub answered: bool,
}

impl Facts {
    /// Reads everything that this computer knows. Nothing is sent to other devices.
    ///
    /// Parts that fail are left out, and named in [`Facts::unread`].
    pub async fn read(layout: Layout) -> Self {
        let mut facts = Self {
            layout,
            ..Self::default()
        };
        if let Some(kernel) = facts.keep(Kernel::open()) {
            facts.read_kernel(&kernel).await;
        }
        if let Some(manager) = facts.keep(Manager::connect().await) {
            facts.read_manager(&manager).await;
        }
        if let Some(resolver) = facts.keep(Resolver::connect().await) {
            facts.read_dns(&resolver).await;
        }
        facts.read_cables().await;
        facts.wifi = facts.read_wifi().await;
        facts
    }

    /// Asks the layout's devices whether they are there, all at the same time. Each is asked through the
    /// adapter that leads to it, and if it does not answer, also through others that are in the same network.
    /// The router is asked without choosing an adapter.
    pub async fn ask(&mut self) {
        let ports = self.layout.ports.iter().filter_map(|port| {
            let device = port.device?;
            Some(ask_port(&self.layout, port, device))
        });
        let router = async {
            match self.layout.router {
                Some(router) => Some(ask(router, None).await),
                None => None,
            }
        };
        let (ports, router) = tokio::join!(join_all(ports), router);
        self.answers = ports.into_iter().flatten().chain(router).collect();
    }

    fn keep<T>(&mut self, result: Result<T>) -> Option<T> {
        let error = |error: crate::Error| self.unread.push(error.chain());
        result.map_err(error).ok()
    }

    async fn read_kernel(&mut self, kernel: &Kernel) {
        self.adapters = self.keep(kernel.adapters().await);
        self.routes = self.keep(kernel.routes().await);
        self.rules = self.keep(kernel.rules().await);
        let devices = self.layout.ports.iter().filter_map(|port| port.device);
        let devices: Vec<_> = devices.chain(self.layout.router).collect();
        for address in devices.into_iter().chain(INTERNET) {
            if let Some(path) = self.keep(kernel.path_to(address, None, None).await) {
                self.paths.insert(address, path);
            }
        }
    }

    async fn read_manager(&mut self, manager: &Manager) {
        self.overview = self.keep(manager.overview().await);
        self.devices = self.keep(manager.devices().await);
        if let Some((profiles, unreadable)) = self.keep(manager.readable_profiles().await) {
            self.profiles = Some(profiles);
            self.unreadable_profiles = unreadable;
        }
        let devices = self.devices.iter().flatten();
        let in_use: Vec<_> = devices
            .filter(|device| device.active.is_some())
            .map(|device| device.interface.clone())
            .collect();
        for interface in in_use {
            if let Some((settings, _)) = self.keep(manager.applied(&interface).await) {
                self.applied.insert(interface, settings);
            }
        }
    }

    async fn read_dns(&mut self, resolver: &Resolver) {
        self.dns = self.keep(resolver.state().await);
        let unread = self.dns.iter().flat_map(|dns| &dns.unread);
        self.unread
            .extend(unread.map(|error| format!("DNS: {error}")));
    }

    async fn read_cables(&mut self) {
        let Some(cables) = self.named(&AdapterKind::Ethernet) else {
            return;
        };
        if cables.is_empty() {
            return;
        }
        let Some(ethernet) = self.keep(Ethernet::open()) else {
            return;
        };
        for name in cables {
            if let Some(link) = self.keep(ethernet.link(&name).await) {
                self.cables.insert(name, link);
            }
        }
    }

    async fn read_wifi(&mut self) -> Option<BTreeMap<String, WifiFacts>> {
        let radios = self.named(&AdapterKind::Wifi)?;
        let mut all = BTreeMap::new();
        // Computers without WiFi may not have nl80211 either.
        if radios.is_empty() {
            return Some(all);
        }
        let wifi = self.keep(Wifi::open())?;
        for interface in self.keep(wifi.interfaces().await)? {
            if !radios.contains(&interface.name) {
                continue;
            }
            let index = interface.index;
            let facts = WifiFacts {
                link: self.keep(wifi.link(index).await),
                power_save: self.keep(wifi.power_save(index).await).flatten(),
                access_points: self.keep(wifi.scan_results(index).await),
                interface,
            };
            all.insert(facts.interface.name.clone(), facts);
        }
        Some(all)
    }

    /// The names of the adapters of a kind.
    fn named(&self, kind: &AdapterKind) -> Option<Vec<String>> {
        let adapters = self.adapters.as_ref()?.iter();
        let of_kind = adapters.filter(|adapter| adapter.kind == *kind);
        Some(of_kind.map(|adapter| adapter.name.clone()).collect())
    }

    /// An adapter, as the kernel sees it.
    #[must_use]
    pub fn adapter(&self, interface: &str) -> Option<&Adapter> {
        let mut adapters = self.adapters.iter().flatten();
        adapters.find(|adapter| adapter.name == interface)
    }

    /// An adapter, as NetworkManager sees it.
    #[must_use]
    pub fn device(&self, interface: &str) -> Option<&Device> {
        let mut devices = self.devices.iter().flatten();
        devices.find(|device| device.interface == interface)
    }

    /// Whether a device answered that was asked through an adapter, or without choosing one. `None` if it was
    /// not asked.
    #[must_use]
    pub fn answered(&self, device: IpAddr, interface: Option<&str>) -> Option<bool> {
        let mut answers = self.answers.iter();
        let answer = answers
            .find(|answer| answer.device == device && answer.interface.as_deref() == interface);
        answer.map(|answer| answer.answered)
    }
}

async fn ask_port(layout: &Layout, port: &Port, device: IpAddr) -> Vec<Answer> {
    let own = ask(device, Some(&port.interface)).await;
    if own.answered {
        return vec![own];
    }
    let others = layout
        .ports
        .iter()
        .filter(|other| other.interface != port.interface && other.address.contains(device));
    let others = others.map(|other| ask(device, Some(&other.interface)));
    let mut answers = join_all(others).await;
    answers.push(own);
    answers
}

async fn ask(device: IpAddr, interface: Option<&str>) -> Answer {
    let address = SocketAddr::new(device, ANSWER_PORT);
    let check = ConnectionCheck::device("device", address, interface);
    Answer {
        device,
        interface: interface.map(str::to_owned),
        answered: check.answers(ANSWER_TIMEOUT).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn devices_are_asked_through_their_adapters() {
        // The loopback adapter takes everything, and nothing answers that this computer does not have.
        let layout = r#"{
            "primary": {
                "eth-main": { "interface": "lo", "ip": "127.0.0.2", "prefix": 8 },
                "eth-silent": { "interface": "lo0", "ip": "192.0.2.2" },
                "eth-swapped": { "interface": "zz-missing0", "ip": "127.0.0.3", "prefix": 8 }
            },
            "switch": { "ip": "127.0.0.4" },
            "silent": { "ip": "192.0.2.1" },
            "swapped": { "ip": "127.0.0.5" },
            "router": { "ip": "127.0.0.1" }
        }"#;
        let mut facts = Facts {
            layout: Layout::parse(layout).unwrap(),
            ..Facts::default()
        };
        facts.layout.ports[1].interface = "lo".to_owned();
        assert_eq!(facts.answered("127.0.0.1".parse().unwrap(), None), None);
        facts.ask().await;
        for (device, interface, answered) in [
            ("127.0.0.1", None, Some(true)),
            ("127.0.0.4", Some("lo"), Some(true)),
            // It was not asked elsewhere, as it answered.
            ("127.0.0.4", Some("zz-missing0"), None),
            ("127.0.0.5", Some("zz-missing0"), Some(false)),
            ("127.0.0.5", Some("lo"), Some(true)),
            ("192.0.2.1", Some("lo"), Some(false)),
            ("192.0.2.1", Some("zz-missing0"), None),
        ] {
            let device = device.parse().unwrap();
            assert_eq!(
                facts.answered(device, interface),
                answered,
                "{device} {interface:?}"
            );
        }
    }
}
