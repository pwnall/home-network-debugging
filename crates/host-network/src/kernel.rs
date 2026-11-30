//! What the kernel knows about adapters, addresses, routes and neighbors, read through rtnetlink.
//!
//! Nothing here needs privileges, and nothing changes the network.
//!
//! * [`Kernel::adapters`], [`Kernel::routes`], [`Kernel::rules`] and [`Kernel::neighbors`] are lists.
//! * [`Kernel::path_to`] asks the kernel which way packets to an address take.
//! * [`Kernel::events`] reports changes while they happen.
//!
//! Things that are not obvious:
//!
//! * The same default route is usually there once per adapter. The one with the smallest metric is used, and
//!   rules and other tables can override all of them. [`Kernel::path_to`] takes that into account.
//! * The kernel flags a list that changed while it was sent, as entries can be missing then. Such lists are
//!   requested again.
//! * A list can still be older than another one. For example, an address can belong to an adapter that is not
//!   listed yet. Adapters that are not known by name are called `if` and their number.

mod adapter;
mod device;
mod events;
mod message;
mod names;
mod neighbor;
mod route;
mod rule;

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::IpAddr;
use std::path::Path as FilePath;

use rtnetlink::packet_route::RouteNetlinkMessage;
use rtnetlink::packet_route::address::AddressMessage;
use rtnetlink::packet_route::link::{LinkAttribute, LinkExtentMask, LinkMessage};
use rtnetlink::packet_route::neighbour::NeighbourMessage;
use rtnetlink::packet_route::route::{RouteMessage, RouteType};
use rtnetlink::packet_route::rule::RuleMessage;

pub use adapter::{Adapter, AdapterKind, Address, Counters, LinkState, Scope};
pub use device::Device;
pub use events::{AdapterChange, Event, EventOptions, Events, TimedEvent};
pub use neighbor::{Neighbor, NeighborState};
pub use route::{
    Family, MAIN_TABLE, NextHop, Path, PathLookup, Route, RouteKind, RoutePreference,
    RouteProtocol, Unreachable,
};
pub use rule::{Rule, RuleAction};

use crate::error::{Error, Result};
use device::Hardware;
use message::Requester;

const SYSFS: &str = "/sys";

/// A connection to the kernel.
#[derive(Debug, Clone)]
pub struct Kernel {
    requester: Requester,
}

/// The adapters' names.
#[derive(Debug, Clone, Default)]
struct Names(BTreeMap<u32, String>);

impl Names {
    fn new(links: &[LinkMessage]) -> Self {
        let name = |link: &LinkMessage| (link.header.index, LinkState::read(link).name);
        Self(links.iter().map(name).collect())
    }

    fn of(&self, index: u32) -> String {
        let name = self.0.get(&index).cloned();
        name.unwrap_or_else(|| adapter::unnamed(index))
    }
}

/// What events are differences of.
#[derive(Debug, Default)]
struct Snapshot {
    links: Vec<LinkMessage>,
    addresses: Vec<AddressMessage>,
    routes: Vec<RouteMessage>,
}

impl Kernel {
    /// Connects to the kernel. A task takes care of the connection until the last clone is dropped.
    ///
    /// # Errors
    ///
    /// When the kernel has no rtnetlink, or outside of a tokio runtime.
    ///
    /// # Panics
    ///
    /// If the tokio runtime has no I/O driver. The other functions also need its time driver.
    pub fn open() -> Result<Self> {
        Ok(Self {
            requester: Requester::open()?,
        })
    }

    /// The network adapters, with their addresses and counters.
    ///
    /// # Errors
    ///
    /// When the kernel cannot list them.
    pub async fn adapters(&self) -> Result<Vec<Adapter>> {
        let links = self.links(&[]).await?;
        let mut addresses: HashMap<u32, Vec<Address>> = HashMap::new();
        for (index, address) in self.addresses().await?.iter().filter_map(Address::read) {
            addresses.entry(index).or_default().push(address);
        }
        let describe = move |link: &LinkMessage| {
            let hardware = Hardware::read(FilePath::new(SYSFS), &LinkState::read(link).name);
            let addresses = addresses.remove(&link.header.index).unwrap_or_default();
            Adapter::read(link, hardware, addresses)
        };
        // Files are read here.
        tokio::task::spawn_blocking(move || links.iter().map(describe).collect())
            .await
            .map_err(|error| Error::kernel("describe the adapters", error))
    }

    /// The network adapter with a name or an alternative name.
    ///
    /// # Errors
    ///
    /// [`Error::NoSuchAdapter`], and when the kernel cannot list the adapters.
    pub async fn adapter(&self, name: &str) -> Result<Adapter> {
        let mut adapters = self.adapters().await?.into_iter();
        adapters
            .find(|adapter| adapter.is_named(name))
            .ok_or_else(|| Error::NoSuchAdapter(name.to_owned()))
    }

    /// The routes in all tables.
    ///
    /// # Errors
    ///
    /// When the kernel cannot list them.
    pub async fn routes(&self) -> Result<Vec<Route>> {
        let routes = self.route_messages().await?;
        let names = self.names().await?;
        let read = |route| Route::read(route, |index| names.of(index));
        Ok(routes.iter().filter_map(read).collect())
    }

    /// The rules for which table of routes is used, in the kernel's order.
    ///
    /// # Errors
    ///
    /// When the kernel cannot list them.
    pub async fn rules(&self) -> Result<Vec<Rule>> {
        let request = RouteNetlinkMessage::GetRule(RuleMessage::default());
        let messages = self.requester.list("list the routing rules", request);
        let read = |message| match message {
            RouteNetlinkMessage::NewRule(rule) => Rule::read(&rule),
            _ => None,
        };
        Ok(messages.await?.into_iter().filter_map(read).collect())
    }

    /// Other devices that the kernel knows on the networks that this computer is connected to.
    ///
    /// The kernel forgets devices that are not talked to.
    ///
    /// # Errors
    ///
    /// When the kernel cannot list them.
    pub async fn neighbors(&self) -> Result<Vec<Neighbor>> {
        let request = RouteNetlinkMessage::GetNeighbour(NeighbourMessage::default());
        let messages = self.requester.list("list the neighbors", request).await?;
        let names = self.names().await?;
        let read = |message| match message {
            RouteNetlinkMessage::NewNeighbour(neighbor) => {
                Neighbor::read(&neighbor, |index| names.of(index))
            }
            _ => None,
        };
        Ok(messages.into_iter().filter_map(read).collect())
    }

    /// Asks the kernel how packets to an address leave this computer, optionally for a program that chose an
    /// adapter or a source address. Nothing is sent to the address.
    ///
    /// For IPv6 with both, rules for the source are ignored if they lead to another adapter.
    ///
    /// # Errors
    ///
    /// * [`Error::NoSuchAdapter`] if there is no such adapter.
    /// * [`Error::InvalidValue`] if the source address is not one of this computer, unless the kernel does not
    ///   mind, as it often does for IPv6.
    /// * When the kernel fails for another reason than that the address cannot be reached.
    pub async fn path_to(
        &self,
        address: IpAddr,
        interface: Option<&str>,
        from: Option<IpAddr>,
    ) -> Result<PathLookup> {
        let from = from.filter(|from| !from.is_unspecified());
        if let Some(from) = from.filter(|from| from.is_ipv4() != address.is_ipv4()) {
            return Err(wrong_source(from, "it has another version of IP"));
        }
        let links = self.links(&[LinkExtentMask::SkipStats]).await?;
        let index = match interface {
            Some(name) => Some(index_of(&links, name)?),
            None => None,
        };
        match self.find_path(address, index, from).await? {
            Ok(route) => {
                let names = Names::new(&links);
                let path = Path::read(address, from, &route, |index| names.of(index));
                Ok(PathLookup::Reachable(path))
            }
            Err(error) => {
                let Some(reason) = Unreachable::read(&error) else {
                    return Err(Error::kernel(lookup_of(address), error));
                };
                if let Some(from) = from {
                    self.check_source(from, reason).await?;
                }
                Ok(PathLookup::Unreachable(reason))
            }
        }
    }

    /// Reports changes from now on.
    ///
    /// # Errors
    ///
    /// When the kernel does not report changes, or cannot list what there is now.
    pub async fn events(&self, options: EventOptions) -> Result<Events> {
        Events::open(self.clone(), options).await
    }

    /// The route to an address. The inner error is the kernel's answer.
    async fn find_path(
        &self,
        address: IpAddr,
        interface: Option<u32>,
        from: Option<IpAddr>,
    ) -> Result<io::Result<RouteMessage>> {
        let found = self.find_route(address, interface, from).await?;
        let (Some(wanted), Some(_), IpAddr::V6(_), Ok(route)) = (interface, from, address, &found)
        else {
            return Ok(found);
        };
        // The kernel takes the adapter as a mere wish for IPv6 if there is a source, unlike for the packets of
        // a program that chose both.
        if route.header.kind != RouteType::Local && Path::adapter(route) == Some(wanted) {
            return Ok(found);
        }
        self.find_route(address, interface, None).await
    }

    async fn find_route(
        &self,
        address: IpAddr,
        interface: Option<u32>,
        from: Option<IpAddr>,
    ) -> Result<io::Result<RouteMessage>> {
        let what = lookup_of(address);
        let request = RouteNetlinkMessage::GetRoute(Path::request(address, interface, from));
        match self.requester.get(&what, request).await? {
            Ok(RouteNetlinkMessage::NewRoute(route)) => Ok(Ok(route)),
            Ok(_) => Err(Error::unexpected(what, "the answer is not a route")),
            Err(error) => Ok(Err(error)),
        }
    }

    /// Fails if a lookup failed because of the source address. The kernel has the same errors for that.
    async fn check_source(&self, from: IpAddr, reason: Unreachable) -> Result<()> {
        if reason == Unreachable::Blackhole && from.is_ipv4() && from.is_loopback() {
            return Err(wrong_source(from, "it is only for this computer itself"));
        }
        if !self.is_local(from).await? {
            return Err(wrong_source(from, "this computer does not have it"));
        }
        Ok(())
    }

    /// Whether packets to an address stay in this computer.
    async fn is_local(&self, address: IpAddr) -> Result<bool> {
        let route = self.find_route(address, None, None).await?;
        Ok(route.is_ok_and(|route| route.header.kind == RouteType::Local))
    }

    /// The adapters are listed last, so that the ones of all addresses and routes are known.
    async fn snapshot(&self) -> Result<Snapshot> {
        let routes = self.route_messages().await?;
        let addresses = self.addresses().await?;
        let links = self.links(&[LinkExtentMask::SkipStats]).await?;
        Ok(Snapshot {
            links,
            addresses,
            routes,
        })
    }

    async fn links(&self, options: &[LinkExtentMask]) -> Result<Vec<LinkMessage>> {
        let mut request = LinkMessage::default();
        if !options.is_empty() {
            let options = LinkAttribute::ExtMask(options.to_vec());
            request.attributes.push(options);
        }
        let request = RouteNetlinkMessage::GetLink(request);
        let messages = self.requester.list("list the adapters", request).await?;
        let read = |message| match message {
            RouteNetlinkMessage::NewLink(link) => Some(link),
            _ => None,
        };
        Ok(messages.into_iter().filter_map(read).collect())
    }

    async fn names(&self) -> Result<Names> {
        let links = self.links(&[LinkExtentMask::SkipStats]).await?;
        Ok(Names::new(&links))
    }

    async fn addresses(&self) -> Result<Vec<AddressMessage>> {
        let request = RouteNetlinkMessage::GetAddress(AddressMessage::default());
        let messages = self.requester.list("list the addresses", request).await?;
        let read = |message| match message {
            RouteNetlinkMessage::NewAddress(address) => Some(address),
            _ => None,
        };
        Ok(messages.into_iter().filter_map(read).collect())
    }

    async fn route_messages(&self) -> Result<Vec<RouteMessage>> {
        let request = RouteNetlinkMessage::GetRoute(RouteMessage::default());
        let messages = self.requester.list("list the routes", request).await?;
        let read = |message| match message {
            RouteNetlinkMessage::NewRoute(route) => Some(route),
            _ => None,
        };
        Ok(messages.into_iter().filter_map(read).collect())
    }
}

/// The number of the adapter with a name.
fn index_of(links: &[LinkMessage], name: &str) -> Result<u32> {
    links
        .iter()
        .find(|link| adapter::is_named(link, name))
        .map(|link| link.header.index)
        .ok_or_else(|| Error::NoSuchAdapter(name.to_owned()))
}

fn lookup_of(address: IpAddr) -> String {
    format!("look up the route to {address}")
}

fn wrong_source(address: IpAddr, why: &str) -> Error {
    Error::InvalidValue {
        name: "the source address".to_owned(),
        value: address.to_string(),
        why: why.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOOPBACK: [&str; 2] = ["127.0.0.1", "::1"];

    async fn loopback(kernel: &Kernel) -> Adapter {
        let adapters = kernel.adapters().await.unwrap();
        let is_loopback = |adapter: &Adapter| adapter.kind == AdapterKind::Loopback;
        adapters.into_iter().find(is_loopback).unwrap()
    }

    #[tokio::test]
    async fn the_loopback_adapter_is_listed() {
        let kernel = Kernel::open().unwrap();
        let adapter = loopback(&kernel).await;
        assert!(adapter.index > 0);
        assert!(adapter.mtu.unwrap() > 0);
        assert!(adapter.counters.is_some());
        assert_eq!((adapter.device, adapter.permanent_mac), (None, None));
        let same = kernel.adapter(&adapter.name).await.unwrap();
        assert_eq!(same.index, adapter.index);
        let missing = kernel.adapter("zz-missing0").await;
        assert!(matches!(missing, Err(Error::NoSuchAdapter(name)) if name == "zz-missing0"));
    }

    #[tokio::test]
    async fn addresses_of_this_computer_are_local() {
        let kernel = Kernel::open().unwrap();
        let adapter = loopback(&kernel).await;
        for address in LOOPBACK.map(|text| text.parse::<IpAddr>().unwrap()) {
            let mut addresses = adapter.addresses.iter();
            if !addresses.any(|found| found.cidr.address == address) {
                continue;
            }
            for interface in [None, Some(adapter.name.as_str())] {
                let lookup = kernel.path_to(address, interface, Some(address)).await;
                let path = lookup.unwrap().path().unwrap().clone();
                assert_eq!(path.kind, RouteKind::Local);
                assert_eq!(path.interface.as_ref(), Some(&adapter.name));
                assert_eq!((path.gateway, path.source), (None, Some(address)));
                assert!(path.table.is_some() && !path.is_guess());
            }
            assert!(kernel.is_local(address).await.unwrap());
        }
        let foreign = [192, 0, 2, 99].into();
        assert!(!kernel.is_local(foreign).await.unwrap());
    }

    #[tokio::test]
    async fn an_unspecified_source_is_none() {
        let kernel = Kernel::open().unwrap();
        for address in LOOPBACK.map(|text| text.parse::<IpAddr>().unwrap()) {
            let unspecified = match address {
                IpAddr::V4(_) => IpAddr::from([0; 4]),
                IpAddr::V6(_) => IpAddr::from([0; 16]),
            };
            let plain = kernel.path_to(address, None, None).await.unwrap();
            let same = kernel.path_to(address, None, Some(unspecified)).await;
            assert_eq!(same.unwrap(), plain);
        }
    }

    #[tokio::test]
    async fn impossible_lookups_are_refused() {
        let kernel = Kernel::open().unwrap();
        let [v4, v6] = LOOPBACK.map(|text| text.parse::<IpAddr>().unwrap());
        let wrong = kernel.path_to(v4, Some("zz-missing0"), None).await;
        assert!(matches!(wrong, Err(Error::NoSuchAdapter(_))));
        let wrong = kernel.path_to(v4, None, Some(v6)).await;
        assert!(matches!(wrong, Err(Error::InvalidValue { .. })));
        let foreign = [192, 0, 2, 99].into();
        for (to, from) in [(v4, foreign), (foreign, v4)] {
            let wrong = kernel.path_to(to, None, Some(from)).await;
            let is_wrong = matches!(wrong, Err(Error::InvalidValue { .. }));
            // Without a route, the kernel does not get to check the source.
            let is_unreachable = matches!(wrong, Ok(PathLookup::Unreachable(_)));
            assert!(is_wrong || to == foreign && is_unreachable, "{wrong:?}");
        }
    }

    #[tokio::test]
    async fn everything_can_be_listed_at_once() {
        let kernel = Kernel::open().unwrap();
        for _ in 0..5 {
            let (adapters, routes, rules, neighbors) = tokio::join!(
                kernel.adapters(),
                kernel.routes(),
                kernel.rules(),
                kernel.neighbors(),
            );
            assert!(!adapters.unwrap().is_empty());
            let routes = routes.unwrap();
            assert!(routes.iter().all(|route| route.table > 0), "{routes:?}");
            let rules = rules.unwrap();
            assert!(rules.iter().any(|rule| rule.table == Some(MAIN_TABLE)));
            neighbors.unwrap();
        }
    }

    #[tokio::test]
    async fn other_tasks_can_use_it() {
        let kernel = Kernel::open().unwrap();
        let clone = kernel.clone();
        let lookup = async move { clone.path_to([127, 0, 0, 1].into(), None, None).await };
        let events = async move {
            let mut events = kernel.events(EventOptions::default()).await.unwrap();
            tokio::time::timeout(std::time::Duration::from_millis(1), events.next()).await
        };
        tokio::spawn(lookup).await.unwrap().unwrap();
        let _ = tokio::spawn(events).await.unwrap();
    }

    #[tokio::test]
    async fn the_connection_ends_with_the_last_clone() {
        let tasks = tokio::runtime::Handle::current().metrics();
        assert_eq!(tasks.num_alive_tasks(), 0);
        let kernel = Kernel::open().unwrap();
        let clone = kernel.clone();
        assert!(clone.links(&[]).await.is_ok());
        drop(kernel);
        assert!(clone.links(&[]).await.is_ok());
        assert_eq!(tasks.num_alive_tasks(), 1);
        drop(clone);
        while tasks.num_alive_tasks() > 0 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn lists_that_nobody_waits_for_do_not_hinder_the_next_one() {
        let kernel = Kernel::open().unwrap();
        for _ in 0..20 {
            tokio::select! {
                biased;
                () = tokio::task::yield_now() => {}
                routes = kernel.routes() => drop(routes.unwrap()),
            }
            kernel.adapters().await.unwrap();
        }
    }

    #[tokio::test]
    async fn lists_that_are_waited_for_later_do_not_hinder_the_next_one() {
        let kernel = Kernel::open().unwrap();
        for polls in 1..10 {
            let mut routes = std::pin::pin!(kernel.routes());
            for _ in 0..polls {
                tokio::select! {
                    biased;
                    _ = &mut routes => break,
                    () = tokio::task::yield_now() => {}
                }
            }
            let limit = std::time::Duration::from_secs(60);
            let adapters = tokio::time::timeout(limit, kernel.adapters()).await;
            adapters.unwrap().unwrap();
        }
    }
}
