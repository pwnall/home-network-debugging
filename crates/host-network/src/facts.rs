//! Everything that is known about this computer's connections, in one place.

use std::collections::BTreeMap;
use std::net::IpAddr;

use crate::error::Result;
use crate::ethernet::{Ethernet, EthernetLink};
use crate::kernel::{Adapter, AdapterKind, Kernel, PathLookup, Route, Rule};
use crate::layout::Layout;
use crate::manager::{Device, Manager, Overview, Profile};
use crate::profile::Settings;
use crate::resolver::{DnsState, Resolver};
use crate::wifi::{AccessPoint, Wifi, WifiInterface, WifiLink};

/// What is known. Parts that could not be read are missing.
#[derive(Debug, Clone, Default)]
pub struct Facts {
    /// How this computer should be connected.
    pub layout: Layout,
    /// NetworkManager's overall state.
    pub overview: Option<Overview>,
    /// The adapters, as NetworkManager sees them.
    pub devices: Vec<Device>,
    /// The stored profiles.
    pub profiles: Vec<Profile>,
    /// The settings that adapters have right now.
    pub applied: BTreeMap<String, Settings>,
    /// The adapters, as the kernel sees them.
    pub adapters: Vec<Adapter>,
    /// The routes of all tables.
    pub routes: Vec<Route>,
    /// Which table of routes is used when.
    pub rules: Vec<Rule>,
    /// The cables.
    pub cables: BTreeMap<String, EthernetLink>,
    /// The WiFi connections.
    pub wifi: BTreeMap<String, WifiFacts>,
    /// DNS.
    pub dns: Option<DnsState>,
    /// How the devices of the layout are reached, by address, without choosing an adapter.
    pub paths: BTreeMap<IpAddr, PathLookup>,
    /// What could not be read, and why.
    pub unread: Vec<String>,
}

/// What is known about a WiFi adapter.
#[derive(Debug, Clone, PartialEq)]
pub struct WifiFacts {
    /// The adapter.
    pub interface: WifiInterface,
    /// The connection.
    pub link: Option<WifiLink>,
    /// Whether the adapter sleeps between packets.
    pub power_save: Option<bool>,
    /// The access points that it received.
    pub access_points: Vec<AccessPoint>,
}

impl Facts {
    /// Reads everything.
    ///
    /// Parts that fail are left out, and named in [`Facts::unread`].
    pub async fn read(layout: Layout) -> Self {
        let mut facts = Self {
            layout,
            ..Self::default()
        };
        let mut unread = Vec::new();
        if let Some(kernel) = keep(Kernel::open(), &mut unread) {
            facts.read_kernel(&kernel, &mut unread).await;
        }
        if let Some(manager) = keep(Manager::connect().await, &mut unread) {
            facts.read_manager(&manager, &mut unread).await;
        }
        if let Some(resolver) = keep(Resolver::connect().await, &mut unread) {
            facts.dns = keep(resolver.state().await, &mut unread);
        }
        facts.read_hardware(&mut unread).await;
        facts.unread = unread;
        facts
    }

    async fn read_kernel(&mut self, kernel: &Kernel, unread: &mut Vec<String>) {
        self.adapters = keep(kernel.adapters().await, unread).unwrap_or_default();
        self.routes = keep(kernel.routes().await, unread).unwrap_or_default();
        self.rules = keep(kernel.rules().await, unread).unwrap_or_default();
        let devices = self.layout.ports.iter().filter_map(|port| port.device);
        let addresses: Vec<_> = devices.chain(self.layout.router).collect();
        for address in addresses {
            if let Some(path) = keep(kernel.path_to(address, None, None).await, unread) {
                self.paths.insert(address, path);
            }
        }
    }

    async fn read_manager(&mut self, manager: &Manager, unread: &mut Vec<String>) {
        self.overview = keep(manager.overview().await, unread);
        self.devices = keep(manager.devices().await, unread).unwrap_or_default();
        self.profiles = keep(manager.profiles().await, unread).unwrap_or_default();
        for device in self.devices.iter().filter(|device| device.active.is_some()) {
            if let Some((settings, _)) = keep(manager.applied(&device.interface).await, unread) {
                self.applied.insert(device.interface.clone(), settings);
            }
        }
    }

    async fn read_hardware(&mut self, unread: &mut Vec<String>) {
        let named = |kind: &AdapterKind| -> Vec<_> {
            self.adapters
                .iter()
                .filter(|adapter| adapter.kind == *kind)
                .map(|adapter| adapter.name.clone())
                .collect()
        };
        let (cables, radios) = (named(&AdapterKind::Ethernet), named(&AdapterKind::Wifi));
        if !cables.is_empty()
            && let Some(ethernet) = keep(Ethernet::open(), unread)
        {
            for name in cables {
                if let Some(link) = keep(ethernet.link(&name).await, unread) {
                    self.cables.insert(name, link);
                }
            }
        }
        // Computers without WiFi may not have nl80211 either.
        if radios.is_empty() {
            return;
        }
        let Some(wifi) = keep(Wifi::open(), unread) else {
            return;
        };
        let interfaces = keep(wifi.interfaces().await, unread).unwrap_or_default();
        for interface in interfaces {
            if !radios.contains(&interface.name) {
                continue;
            }
            let index = interface.index;
            let facts = WifiFacts {
                link: keep(wifi.link(index).await, unread).flatten(),
                power_save: keep(wifi.power_save(index).await, unread).flatten(),
                access_points: keep(wifi.scan_results(index).await, unread).unwrap_or_default(),
                interface,
            };
            self.wifi.insert(facts.interface.name.clone(), facts);
        }
    }

    /// An adapter, as the kernel sees it.
    #[must_use]
    pub fn adapter(&self, interface: &str) -> Option<&Adapter> {
        self.adapters
            .iter()
            .find(|adapter| adapter.name == interface)
    }

    /// An adapter, as NetworkManager sees it.
    #[must_use]
    pub fn device(&self, interface: &str) -> Option<&Device> {
        self.devices
            .iter()
            .find(|device| device.interface == interface)
    }
}

fn keep<T>(result: Result<T>, unread: &mut Vec<String>) -> Option<T> {
    result.map_err(|error| unread.push(error.chain())).ok()
}
