//! What a change is meant to lead to, as the kernel sees it.
//!
//! NetworkManager stores and accepts settings that have no effect, for example because DHCP does not work or
//! because another program interferes. [`Expectation`] says what should be there, and compares that with what
//! the kernel has.

use std::net::IpAddr;

use crate::address::Cidr;
use crate::error::{Error, Result};
use crate::guard::Change;
use crate::kernel::{Adapter, Family, Kernel, MAIN_TABLE, Route, RouteKind, Scope};
use crate::layout::Port;
use crate::manager::Device;
use crate::profile::Settings;
use crate::wifi::Wifi;

/// What an adapter should be like.
#[derive(Debug, Clone, PartialEq)]
pub struct Expectation {
    interface: String,
    state: State,
    /// Whether an IPv4 address has to be had from the network, if the settings say that it comes from there.
    offered: bool,
    /// Whether it should sleep between packets, if it matters.
    power_save: Option<bool>,
}

/// What the WiFi driver says about an adapter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Radio {
    /// The name of the network that it is connected to.
    pub ssid: Option<String>,
    /// Whether it sleeps between packets. `None` if its driver cannot.
    pub power_save: Option<bool>,
}

#[derive(Debug, Clone, PartialEq)]
enum State {
    /// It has no addresses.
    Down,
    /// It has what the settings say. Other things do not matter.
    Settings(Settings),
    /// The same, and there is nothing else.
    Only(Settings),
}

impl Expectation {
    /// What a change is meant to lead to. `devices` are the adapters before it.
    ///
    /// `None` if it has no effect on adapters. A changed profile that no adapter uses has none, nor has one that only
    /// is stored.
    #[must_use]
    pub fn of(change: &Change, devices: &[Device]) -> Option<Self> {
        let user = |uuid: &str| {
            let mut devices = devices.iter();
            let device = devices.find(|device| {
                let active = device.active.as_ref();
                active.is_some_and(|active| active.uuid == uuid)
            });
            device.map(|device| device.interface.clone())
        };
        let (interface, state) = match change {
            Change::Update {
                profile,
                settings,
                activate_on,
                ..
            } => {
                // A profile that is limited to another adapter moves there.
                let moved = settings.interface().map(str::to_owned);
                let interface = match activate_on {
                    Some(interface) => interface.clone(),
                    None => user(&profile.uuid).map(|user| moved.unwrap_or(user))?,
                };
                (interface, State::Settings(settings.clone()))
            }
            Change::Add {
                settings,
                activate_on,
                ..
            } => (activate_on.clone()?, State::Settings(settings.clone())),
            Change::Activate { profile, interface } => {
                (interface.clone(), State::Settings(profile.settings.clone()))
            }
            Change::Reapply {
                interface,
                settings,
                ..
            } => (interface.clone(), State::Settings(settings.clone())),
            Change::Disconnect { interface, .. } => (interface.clone(), State::Down),
            Change::Store { .. } => return None,
        };
        Some(Self {
            interface,
            state,
            offered: true,
            power_save: power_save(change),
        })
    }

    /// Without an IPv4 address that has to be had from the network. For adapters that had none before, such as
    /// those that lead to a switch, which has no DHCP server.
    #[must_use]
    pub const fn without_offered_address(mut self) -> Self {
        self.offered = false;
        self
    }

    /// The same, if the adapter has no IPv4 address right now.
    ///
    /// # Errors
    ///
    /// When the kernel cannot be asked.
    pub async fn unless_missing_already(self) -> Result<Self> {
        Ok(match self.read().await? {
            Some((adapter, _)) if has_ipv4(&adapter) => self,
            _ => self.without_offered_address(),
        })
    }

    /// The adapter.
    #[must_use]
    pub fn interface(&self) -> &str {
        &self.interface
    }

    /// The settings that it should have. `None` if it should be down.
    #[must_use]
    pub const fn settings(&self) -> Option<&Settings> {
        match &self.state {
            State::Down => None,
            State::Settings(settings) | State::Only(settings) => Some(settings),
        }
    }

    /// What a port should be like: it has its address, and attracts no other traffic.
    ///
    /// # Errors
    ///
    /// Not with a layout that was read.
    pub fn port(port: &Port) -> Result<Self> {
        let mut settings = Settings::new();
        settings.isolate(&port.interface, port.address)?;
        Ok(Self {
            interface: port.interface.clone(),
            state: State::Only(settings),
            offered: true,
            power_save: None,
        })
    }

    /// Reads what the kernel has, and says what is missing or wrong.
    ///
    /// # Errors
    ///
    /// When the kernel cannot be asked.
    pub async fn read_missing(&self) -> Result<Vec<String>> {
        self.read_missing_with(async |index| {
            let wifi = Wifi::open()?;
            let link = wifi.link(index).await?;
            Ok(Radio {
                ssid: link.and_then(|link| link.ssid),
                power_save: match self.power_save {
                    Some(_) => wifi.power_save(index).await?,
                    None => None,
                },
            })
        })
        .await
    }

    /// The same, with a way to ask the WiFi driver.
    async fn read_missing_with(
        &self,
        radio: impl AsyncFnOnce(u32) -> Result<Radio>,
    ) -> Result<Vec<String>> {
        let Some((adapter, routes)) = self.read().await? else {
            return Ok(self.missing(None, &[], &Radio::default()));
        };
        let wifi = self.settings().and_then(Settings::ssid).is_some();
        let radio = match wifi {
            true => radio(adapter.index).await?,
            false => Radio::default(),
        };
        Ok(self.missing(Some(&adapter), &routes, &radio))
    }

    /// Reads what the kernel has, and says what others than NetworkManager added, if the settings are all that
    /// should be there.
    ///
    /// # Errors
    ///
    /// When the kernel cannot be asked.
    pub async fn read_others(&self) -> Result<Vec<String>> {
        let State::Only(settings) = &self.state else {
            return Ok(Vec::new());
        };
        let Some((adapter, routes)) = self.read().await? else {
            return Ok(Vec::new());
        };
        let mut found = default_routes(&self.interface, settings, &adapter, &routes);
        found.extend(others(&self.interface, settings, &adapter, &routes));
        Ok(found)
    }

    async fn read(&self) -> Result<Option<(Adapter, Vec<Route>)>> {
        let kernel = Kernel::open()?;
        let adapter = match kernel.adapter(&self.interface).await {
            Err(Error::NoSuchAdapter(_)) => return Ok(None),
            adapter => adapter?,
        };
        Ok(Some((adapter, kernel.routes().await?)))
    }

    /// What is missing or wrong. Empty if all is as it should be.
    ///
    /// `radio` only matters for WiFi.
    #[must_use]
    pub fn missing(
        &self,
        adapter: Option<&Adapter>,
        routes: &[Route],
        radio: &Radio,
    ) -> Vec<String> {
        let interface = &self.interface;
        let Some(adapter) = adapter else {
            return match self.state {
                State::Down => Vec::new(),
                _ => vec![format!("there is no adapter {interface}")],
            };
        };
        let mut missing = Vec::new();
        match &self.state {
            State::Down => missing.extend(still_there(interface, adapter)),
            State::Settings(settings) => {
                missing.extend(addresses(interface, settings, adapter));
                missing.extend(self.offered_address(settings, adapter));
                missing.extend(default_routes(interface, settings, adapter, routes));
                if let Some(ssid) = settings.ssid()
                    && radio.ssid.as_deref().map(str::as_bytes) != Some(&ssid)
                {
                    missing.push(format!("{interface} has not joined the network"));
                }
                missing.extend(self.other_power_save(radio));
            }
            State::Only(settings) => {
                missing.extend(addresses(interface, settings, adapter));
                missing.extend(default_routes(interface, settings, adapter, routes));
                missing.extend(others(interface, settings, adapter, routes));
            }
        }
        missing
    }

    /// A driver that cannot save power does not have to do so.
    fn other_power_save(&self, radio: &Radio) -> Option<String> {
        let interface = &self.interface;
        match (self.power_save?, radio.power_save?) {
            (false, true) => Some(format!("{interface} still saves power")),
            (true, false) => Some(format!("{interface} does not save power")),
            _ => None,
        }
    }

    fn offered_address(&self, settings: &Settings, adapter: &Adapter) -> Option<String> {
        let wanted = self.offered && text(settings, "ipv4.method").as_deref() == Some("auto");
        (wanted && !has_ipv4(adapter)).then(|| format!("{} has no IPv4 address", self.interface))
    }
}

/// Whether WiFi should save power after a change. Only if the change is about that, or brings an adapter up. Other
/// programs can turn it on or off too, which is no reason to undo something else.
fn power_save(change: &Change) -> Option<bool> {
    const NAME: &str = "wifi.powersave";
    let settings = match change {
        Change::Update {
            profile,
            settings,
            activate_on,
            ..
        } => {
            let changed = text(&profile.settings, NAME) != text(settings, NAME);
            (changed || activate_on.is_some()).then_some(settings)?
        }
        Change::Add { settings, .. } => settings,
        Change::Activate { profile, .. } => &profile.settings,
        Change::Reapply { .. } | Change::Disconnect { .. } | Change::Store { .. } => return None,
    };
    match text(settings, NAME)?.as_str() {
        "disable" => Some(false),
        "enable" => Some(true),
        // It is up to NetworkManager's own configuration, or to others.
        _ => None,
    }
}

/// Whether an adapter has an IPv4 address.
fn has_ipv4(adapter: &Adapter) -> bool {
    let mut addresses = adapter.addresses.iter();
    addresses.any(|address| address.cidr.address.is_ipv4())
}

/// The addresses of an adapter that should be down. Link-local ones can stay.
fn still_there(interface: &str, adapter: &Adapter) -> Option<String> {
    let mut addresses = adapter.addresses.iter();
    let address = addresses.find(|address| address.scope == Scope::Global)?;
    Some(format!(
        "{interface} still has the address {}",
        address.cidr
    ))
}

fn addresses(interface: &str, settings: &Settings, adapter: &Adapter) -> Vec<String> {
    let mut missing = Vec::new();
    for wanted in settings.addresses() {
        let found = adapter
            .addresses
            .iter()
            .find(|address| address.cidr == wanted);
        match found {
            Some(address) if address.duplicate => missing.push(format!(
                "{interface} cannot use the address {wanted}, as another device has it"
            )),
            Some(address) if !address.tentative => {}
            _ => missing.push(format!("{interface} does not have the address {wanted}")),
        }
    }
    missing
}

/// Default routes that must not be there.
fn default_routes(
    interface: &str,
    settings: &Settings,
    adapter: &Adapter,
    routes: &[Route],
) -> Vec<String> {
    let mut wrong = Vec::new();
    for (family, section) in [(Family::Ipv4, "ipv4"), (Family::Ipv6, "ipv6")] {
        let never = text(settings, &format!("{section}.never-default")).as_deref() == Some("yes");
        let method = text(settings, &format!("{section}.method"));
        let none = matches!(method.as_deref(), Some("disabled" | "link-local"));
        let found = routes
            .iter()
            .any(|route| route.family == family && route.to.is_none() && matters(route, adapter));
        if (never || none) && found {
            wrong.push(format!("{interface} has a default route for {family}"));
        }
    }
    wrong
}

/// What attracts traffic for other networks than that of the only address.
fn others(
    interface: &str,
    settings: &Settings,
    adapter: &Adapter,
    routes: &[Route],
) -> Vec<String> {
    let own = settings.addresses();
    let mut wrong = Vec::new();
    for address in &adapter.addresses {
        if address.scope == Scope::Global && !own.contains(&address.cidr) {
            wrong.push(format!("{interface} also has the address {}", address.cidr));
        }
    }
    for route in routes.iter().filter(|route| matters(route, adapter)) {
        if let Some(to) = route.to
            && !is_local(to.address)
            && !own.iter().any(|own| is_inside(to, *own))
        {
            wrong.push(format!("{interface} has a route to {to}"));
        }
    }
    wrong
}

/// Whether packets can use a route through an adapter, unless rules say something else.
fn matters(route: &Route, adapter: &Adapter) -> bool {
    let is_it = |name: Option<&String>| name.is_some_and(|name| adapter.is_named(name));
    route.table == MAIN_TABLE
        && route.kind == RouteKind::Unicast
        && (is_it(route.interface.as_ref())
            || route
                .next_hops
                .iter()
                .any(|hop| is_it(hop.interface.as_ref())))
}

/// Whether all addresses of a network are also in another one.
fn is_inside(network: Cidr, other: Cidr) -> bool {
    network.prefix >= other.prefix && other.contains(network.address)
}

/// Link-local and multicast addresses are the same on every adapter.
const fn is_local(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => address.is_link_local() || address.is_multicast(),
        IpAddr::V6(address) => address.is_unicast_link_local() || address.is_multicast(),
    }
}

/// A property that this library knows.
fn text(settings: &Settings, name: &str) -> Option<String> {
    settings.get(name).ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::{AdapterKind, Address, NextHop, RouteProtocol};
    use crate::value::Value;

    fn cidr(text: &str) -> Cidr {
        text.parse().unwrap()
    }

    fn address(text: &str) -> Address {
        let cidr = cidr(text);
        Address {
            scope: if is_local(cidr.address) {
                Scope::Link
            } else {
                Scope::Global
            },
            cidr,
            peer: None,
            label: None,
            dynamic: false,
            temporary: false,
            deprecated: false,
            tentative: false,
            duplicate: false,
            valid_for_seconds: None,
            preferred_for_seconds: None,
        }
    }

    fn adapter(addresses: Vec<Address>) -> Adapter {
        Adapter {
            index: 9,
            name: "eth9".to_owned(),
            alternative_names: vec!["enx020000000001".to_owned()],
            kind: AdapterKind::Ethernet,
            mac: None,
            permanent_mac: None,
            mtu: None,
            up: true,
            carrier: true,
            state: "up".to_owned(),
            carrier_changes: None,
            qdisc: None,
            device: None,
            addresses,
            counters: None,
        }
    }

    /// A route through `eth9`.
    fn route(to: Option<&str>, family: Family) -> Route {
        Route {
            family,
            to: to.map(cidr),
            from: None,
            table: MAIN_TABLE,
            kind: RouteKind::Unicast,
            protocol: RouteProtocol::Static,
            scope: Scope::Global,
            gateway: None,
            interface: Some("eth9".to_owned()),
            source: None,
            metric: None,
            preference: None,
            mtu: None,
            expires_in_seconds: None,
            on_link: false,
            dead: false,
            link_down: false,
            next_hops: Vec::new(),
        }
    }

    fn settings(assignments: &[(&str, &str)]) -> Settings {
        let mut settings = Settings::new();
        for (name, value) in assignments {
            settings.set(name, value).unwrap();
        }
        settings
    }

    fn expect(state: State) -> Expectation {
        Expectation {
            interface: "eth9".to_owned(),
            state,
            offered: true,
            power_save: None,
        }
    }

    fn in_network(ssid: Option<&str>) -> Radio {
        Radio {
            ssid: ssid.map(str::to_owned),
            power_save: None,
        }
    }

    const STATIC: (&str, &str) = ("ipv4.addresses", "192.0.2.2/24");

    #[test]
    fn missing_addresses_are_found() {
        let tentative = Address {
            tentative: true,
            ..address("192.0.2.2/24")
        };
        let duplicate = Address {
            duplicate: true,
            ..address("192.0.2.2/24")
        };
        for (assignments, there, wanted) in [
            (&[STATIC][..], vec![address("192.0.2.2/24")], None),
            (
                &[STATIC],
                vec![],
                Some("eth9 does not have the address 192.0.2.2/24"),
            ),
            (
                &[STATIC],
                vec![address("192.0.2.2/25")],
                Some("eth9 does not have the address 192.0.2.2/24"),
            ),
            (
                &[STATIC],
                vec![tentative],
                Some("eth9 does not have the address 192.0.2.2/24"),
            ),
            (
                &[STATIC],
                vec![duplicate],
                Some("eth9 cannot use the address 192.0.2.2/24, as another device has it"),
            ),
            (
                &[STATIC],
                vec![address("192.0.2.2/24"), address("198.51.100.2/24")],
                None,
            ),
            (
                &[("ipv4.method", "auto")],
                vec![address("198.51.100.2/24")],
                None,
            ),
            (
                &[("ipv4.method", "auto")],
                vec![address("2001:db8::2/64")],
                Some("eth9 has no IPv4 address"),
            ),
            (&[("ipv4.method", "disabled")], vec![], None),
            (
                &[("ipv6.addresses", "2001:db8::2/64")],
                vec![],
                Some("eth9 does not have the address 2001:db8::2/64"),
            ),
        ] {
            let expectation = expect(State::Settings(settings(assignments)));
            let missing = expectation.missing(Some(&adapter(there)), &[], &Radio::default());
            let wanted: Vec<_> = wanted.into_iter().collect();
            assert_eq!(missing, wanted, "{assignments:?}");
        }
    }

    #[test]
    fn offered_addresses_do_not_have_to_be_there() {
        let expectation = expect(State::Settings(settings(&[
            ("ipv4.method", "auto"),
            STATIC,
        ])));
        let nothing = adapter(vec![]);
        assert_eq!(
            expectation
                .missing(Some(&nothing), &[], &Radio::default())
                .len(),
            2
        );
        assert_eq!(
            expectation
                .without_offered_address()
                .missing(Some(&nothing), &[], &Radio::default()),
            ["eth9 does not have the address 192.0.2.2/24"]
        );
    }

    #[test]
    fn default_routes_are_only_wrong_for_their_own_family() {
        let v4 = || route(None, Family::Ipv4);
        let v6 = || route(None, Family::Ipv6);
        let next_hop = |interface: &str| NextHop {
            gateway: None,
            interface: Some(interface.to_owned()),
            weight: 1,
            dead: false,
            link_down: false,
        };
        let hops = |names: [&str; 2]| Route {
            interface: None,
            next_hops: names.map(next_hop).to_vec(),
            ..v4()
        };
        let elsewhere = Route {
            interface: Some("wlan0".to_owned()),
            ..v4()
        };
        let other_name = Route {
            interface: Some("enx020000000001".to_owned()),
            ..v4()
        };
        let other_table = Route { table: 100, ..v4() };
        let unreachable = Route {
            kind: RouteKind::Unreachable,
            ..v4()
        };
        let never4 = &[("ipv4.never-default", "yes"), ("ipv6.method", "auto")][..];
        let never6 = &[("ipv6.never-default", "yes")][..];
        let off6 = &[("ipv6.method", "disabled")][..];
        let local6 = &[("ipv6.method", "link-local")][..];
        let found4 = Some("eth9 has a default route for IPv4");
        let found6 = Some("eth9 has a default route for IPv6");
        for (assignments, routes, wanted) in [
            (never4, vec![v4()], found4),
            (never4, vec![v6()], None),
            (never4, vec![elsewhere, other_table, unreachable], None),
            (never4, vec![hops(["wlan0", "eth9"])], found4),
            (never4, vec![hops(["wlan0", "eth8"])], None),
            (never4, vec![other_name], found4),
            (
                never4,
                vec![route(Some("198.51.100.0/24"), Family::Ipv4)],
                None,
            ),
            (never6, vec![v6()], found6),
            (never6, vec![v4()], None),
            (off6, vec![v6()], found6),
            (local6, vec![v6()], found6),
            (&[("ipv6.method", "auto")], vec![v4(), v6()], None),
        ] {
            let expectation = expect(State::Settings(settings(assignments)));
            let missing = expectation.missing(Some(&adapter(vec![])), &routes, &Radio::default());
            let wanted: Vec<_> = wanted.into_iter().collect();
            assert_eq!(missing, wanted, "{assignments:?} {routes:?}");
        }
    }

    #[test]
    fn the_network_has_to_be_the_right_one() {
        let mut wifi = Settings::new();
        wifi.set("wifi.ssid", "network").unwrap();
        for (joined, count) in [(Some("network"), 0), (Some("other"), 1), (None, 1)] {
            let missing = expect(State::Settings(wifi.clone())).missing(
                Some(&adapter(vec![])),
                &[],
                &in_network(joined),
            );
            assert_eq!(missing.len(), count, "{missing:?}");
        }
        assert_eq!(
            wifi.raw("802-11-wireless", "ssid"),
            Some(&Value::bytes(b"network"))
        );
    }

    #[tokio::test]
    async fn addresses_are_only_expected_where_there_were_some() {
        for (interface, offered) in [("lo", true), ("zz-missing0", false)] {
            let expectation = Expectation {
                interface: interface.to_owned(),
                ..expect(State::Settings(Settings::new()))
            };
            let expectation = expectation.unless_missing_already().await.unwrap();
            assert_eq!(expectation.offered, offered, "{interface}");
        }
    }

    #[test]
    fn power_saving_has_to_be_as_wanted() {
        let mut wifi = Settings::new();
        wifi.set("wifi.ssid", "network").unwrap();
        for (wanted, now, text) in [
            (Some(false), Some(true), "eth9 still saves power"),
            (Some(true), Some(false), "eth9 does not save power"),
            (Some(false), Some(false), ""),
            (Some(true), Some(true), ""),
            // It is not about that, or the driver cannot save power.
            (None, Some(true), ""),
            (None, Some(false), ""),
            (Some(false), None, ""),
            (Some(true), None, ""),
        ] {
            let mut expectation = expect(State::Settings(wifi.clone()));
            expectation.power_save = wanted;
            let mut radio = in_network(Some("network"));
            radio.power_save = now;
            let missing = expectation.missing(Some(&adapter(vec![])), &[], &radio);
            assert_eq!(missing.join(", "), text, "{wanted:?} {now:?}");
        }
    }

    #[tokio::test]
    async fn the_kernel_is_asked_which_network_it_is() {
        // Every computer has this adapter, and it has no WiFi.
        let expectation = |assignments: &[(&str, &str)]| Expectation {
            interface: "lo".to_owned(),
            state: State::Settings(settings(assignments)),
            offered: true,
            power_save: None,
        };
        let wifi = expectation(&[("wifi.ssid", "network")]);
        let missing = async |ssid: Option<&str>| {
            let radio = async |_| Ok(in_network(ssid));
            wifi.read_missing_with(radio).await.unwrap()
        };
        assert_eq!(missing(Some("network")).await, [""; 0]);
        let wanted = ["lo has not joined the network"];
        assert_eq!(missing(Some("other")).await, wanted);
        assert_eq!(missing(None).await, wanted);
        let not_asked = async |_| Err(Error::Unsupported("it was asked".to_owned()));
        assert!(wifi.read_missing_with(not_asked).await.is_err());
        let other = expectation(&[("ipv6.method", "link-local")]);
        assert_eq!(other.read_missing_with(not_asked).await.unwrap(), [""; 0]);
    }

    #[tokio::test]
    async fn what_others_added_is_only_looked_for_on_ports() {
        let layout = |address| Port {
            role: "eth-main".to_owned(),
            interface: "lo".to_owned(),
            address: cidr(address),
            leads_to: None,
            device: None,
        };
        // This computer may have added something to it.
        let port = Expectation::port(&layout("127.0.0.2/8")).unwrap();
        let missing = port.read_missing().await.unwrap();
        let [address, others @ ..] = &missing[..] else {
            panic!("it does not have the address");
        };
        assert_eq!(address, "lo does not have the address 127.0.0.2/8");
        assert_eq!(port.read_others().await.unwrap(), others);
        let missing = Port {
            interface: "zz-missing0".to_owned(),
            ..layout("192.0.2.2/24")
        };
        let missing = Expectation::port(&missing).unwrap();
        assert_eq!(missing.read_others().await.unwrap(), [""; 0]);
    }

    #[test]
    fn adapters_that_go_down_lose_their_addresses() {
        for (there, count) in [
            (Some(adapter(vec![address("192.0.2.2/24")])), 1),
            (Some(adapter(vec![address("fe80::1/64")])), 0),
            (None, 0),
        ] {
            let missing = expect(State::Down).missing(there.as_ref(), &[], &Radio::default());
            assert_eq!(missing.len(), count, "{missing:?}");
        }
        let missing =
            expect(State::Settings(Settings::new())).missing(None, &[], &Radio::default());
        assert_eq!(missing, ["there is no adapter eth9"]);
    }

    #[test]
    fn ports_have_nothing_else() {
        let port = Port {
            role: "eth-main".to_owned(),
            interface: "eth9".to_owned(),
            address: cidr("192.0.2.2/24"),
            leads_to: None,
            device: None,
        };
        let expectation = Expectation::port(&port).unwrap();
        let own = || address("192.0.2.2/24");
        for (addresses, routes, wanted) in [
            (
                vec![own(), address("fe80::1/64")],
                vec![
                    route(Some("192.0.2.0/24"), Family::Ipv4),
                    route(Some("169.254.0.0/16"), Family::Ipv4),
                    route(Some("fe80::/64"), Family::Ipv6),
                ],
                None,
            ),
            (
                vec![],
                vec![],
                Some("eth9 does not have the address 192.0.2.2/24"),
            ),
            (
                vec![own(), address("198.51.100.2/24")],
                vec![],
                Some("eth9 also has the address 198.51.100.2/24"),
            ),
            (
                vec![own(), address("2001:db8::2/64")],
                vec![],
                Some("eth9 also has the address 2001:db8::2/64"),
            ),
            (
                vec![own()],
                vec![route(None, Family::Ipv4)],
                Some("eth9 has a default route for IPv4"),
            ),
            (
                vec![own()],
                vec![route(None, Family::Ipv6)],
                Some("eth9 has a default route for IPv6"),
            ),
            (
                vec![own()],
                vec![route(Some("2001:db8::/48"), Family::Ipv6)],
                Some("eth9 has a route to 2001:db8::/48"),
            ),
            (
                vec![own()],
                vec![route(Some("192.0.0.0/16"), Family::Ipv4)],
                Some("eth9 has a route to 192.0.0.0/16"),
            ),
        ] {
            let missing =
                expectation.missing(Some(&adapter(addresses)), &routes, &Radio::default());
            let wanted: Vec<_> = wanted.into_iter().collect();
            assert_eq!(missing, wanted);
        }
    }
}
