//! Changes, while they happen.
//!
//! The kernel's messages say what something is like now, and are also sent when nothing has changed. Events
//! are differences to what was known before.
//!
//! The kernel does not report everything. It removes IPv4 routes silently when an adapter is switched off or
//! an address is removed, and replaced routes of both versions of IP as well. It drops messages when they come
//! faster than they are read, and tells only that it did. In these cases, everything is listed again a moment
//! later, and the differences are reported.
//!
//! NetworkManager renews IPv6 routes with every router advertisement by removing them and adding them again.
//! So, removed routes are only reported a moment later, if they are still gone.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::mem;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::future::BoxFuture;
use futures_util::stream::BoxStream;
use futures_util::{FutureExt, StreamExt};
use netlink_packet_core::{NLM_F_REPLACE, NetlinkMessage, NetlinkPayload};
use rtnetlink::constants::{
    RTMGRP_IPV4_IFADDR, RTMGRP_IPV4_ROUTE, RTMGRP_IPV6_IFADDR, RTMGRP_IPV6_ROUTE, RTMGRP_LINK,
    RTMGRP_NEIGH,
};
use rtnetlink::packet_route::address::AddressMessage;
use rtnetlink::packet_route::link::LinkMessage;
use rtnetlink::packet_route::neighbour::NeighbourMessage;
use rtnetlink::packet_route::route::RouteMessage;
use rtnetlink::packet_route::{AddressFamily, RouteNetlinkMessage};
use rtnetlink::proto::{Connection, new_connection};
use rtnetlink::sys::{AsyncSocket, SocketAddr, protocols::NETLINK_ROUTE};
use serde::Serialize;
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout_at};

use super::adapter::{Address, LinkState, unnamed};
use super::message::{Body, Message};
use super::neighbor::Neighbor;
use super::route::{MAIN_TABLE, Route};
use super::{Kernel, Snapshot};
use crate::address::MacAddress;
use crate::error::{Error, Result};

/// How long no message has to come before everything is listed again.
///
/// The kernel reports that an adapter was switched off before it removes the routes, and it tells that it
/// dropped messages before it delivers older ones. Routes that are renewed are gone for less than a
/// millisecond.
const SETTLE: Duration = Duration::from_millis(100);

/// How long messages can delay that.
const SETTLE_LIMIT: Duration = Duration::from_secs(1);

/// Which changes are reported.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct EventOptions {
    /// Whether changes of neighbors are reported. There are many of them.
    pub neighbors: bool,
    /// Whether changes of routes in other tables than the main one are reported.
    pub all_tables: bool,
}

/// Something that changed.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Event {
    /// An adapter was added.
    AdapterAppeared {
        /// The kernel's number for it.
        index: u32,
        /// What it is like.
        link: LinkState,
    },
    /// An adapter is different.
    AdapterChanged {
        /// Its name.
        interface: String,
        /// The differences.
        changes: Vec<AdapterChange>,
    },
    /// An adapter was removed.
    AdapterRemoved {
        /// Its name.
        interface: String,
    },
    /// An address was added. Those that the kernel still checks become usable with a later change.
    AddressAdded {
        /// The adapter.
        interface: String,
        /// The address.
        address: Address,
    },
    /// An address is different in another way than its lifetime.
    AddressChanged {
        /// The adapter.
        interface: String,
        /// What it is like now.
        address: Address,
    },
    /// An address was removed.
    AddressRemoved {
        /// The adapter.
        interface: String,
        /// What it was like, without its lifetimes.
        address: Address,
    },
    /// A route was added. Each of several next hops counts as a route.
    RouteAdded {
        /// The route.
        route: Route,
    },
    /// A route was removed, and was not added again for a moment.
    RouteRemoved {
        /// The route.
        route: Route,
    },
    /// A neighbor was added, or is probably different. Unlike for the other events, this is not checked.
    NeighborChanged {
        /// What it is like now.
        neighbor: Neighbor,
    },
    /// A neighbor was forgotten.
    NeighborRemoved {
        /// What was known about it.
        neighbor: Neighbor,
    },
    /// The kernel dropped messages, so that some changes are not known. The ones that last are reported a
    /// moment later, except for neighbors.
    MessagesLost,
}

/// A difference between two states of an adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "what", rename_all = "snake_case")]
#[non_exhaustive]
pub enum AdapterChange {
    /// It was renamed.
    Name {
        /// The old name.
        before: String,
        /// The new name.
        after: String,
    },
    /// It was switched on or off by software.
    Up {
        /// Whether it is on now.
        after: bool,
    },
    /// The link came or went.
    Carrier {
        /// Whether there is a link now. It can be the same as before, if the link only went away for a short
        /// time.
        after: bool,
        /// How often it came or went. Zero if the adapter was only switched on or off.
        times: Option<u32>,
    },
    /// It can be used now, or not any more. See [`super::Adapter::state`].
    State {
        /// The old state.
        before: Option<String>,
        /// The new state.
        after: String,
    },
    /// The size of the largest packet changed.
    Mtu {
        /// The old size, in bytes.
        before: Option<u32>,
        /// The new size, in bytes.
        after: u32,
    },
    /// The hardware address changed.
    Mac {
        /// The old address.
        before: Option<MacAddress>,
        /// The new address.
        after: MacAddress,
    },
}

/// Something that changed, and when.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TimedEvent {
    /// When the kernel's message was received, in seconds since 1970, by this computer's clock.
    pub unix_time: f64,
    /// What changed.
    #[serde(flatten)]
    pub event: Event,
}

impl TimedEvent {
    fn new(time: SystemTime, event: Event) -> Self {
        let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
        Self {
            unix_time: since.as_secs_f64(),
            event,
        }
    }
}

type Messages = BoxStream<'static, NetlinkMessage<Message>>;

/// Changes, while they happen.
///
/// Messages are kept in memory until [`Events::next`] is called, so it should be called all the time.
pub struct Events {
    kernel: Kernel,
    messages: Messages,
    connection: JoinHandle<()>,
    state: State,
    ready: VecDeque<TimedEvent>,
    /// Routes that were removed, and can be added again.
    removed: Vec<(SystemTime, Route)>,
    /// When everything is listed again at the latest, if it has to be.
    refresh_by: Option<Instant>,
    /// The new lists, while they are made. Kept here so that cancelling [`Events::next`] does not start over.
    refreshing: Option<BoxFuture<'static, Result<Snapshot>>>,
}

impl fmt::Debug for Events {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Events")
            .field("state", &self.state)
            .field("ready", &self.ready)
            .finish_non_exhaustive()
    }
}

impl Drop for Events {
    fn drop(&mut self) {
        self.connection.abort();
    }
}

impl Events {
    pub(super) async fn open(kernel: Kernel, options: EventOptions) -> Result<Self> {
        let (connection, messages) = subscribe(options)?;
        Self::start(kernel, options, connection, messages).await
    }

    async fn start(
        kernel: Kernel,
        options: EventOptions,
        connection: Connection<Message>,
        messages: Messages,
    ) -> Result<Self> {
        // From here on, `drop` ends the task.
        let mut events = Self {
            kernel,
            messages,
            connection: tokio::spawn(connection),
            state: State::new(options),
            ready: VecDeque::new(),
            removed: Vec::new(),
            refresh_by: None,
            refreshing: None,
        };
        // What has changed since the subscription is in the messages, too. That does no harm.
        let snapshot = events.kernel.snapshot().await?;
        events.state.replace(snapshot);
        Ok(events)
    }

    /// Waits for the next change. Nothing is lost if this is cancelled.
    ///
    /// # Errors
    ///
    /// When the kernel cannot list what there is now, which is tried again with the next call, or when the
    /// connection ended.
    pub async fn next(&mut self) -> Result<TimedEvent> {
        loop {
            if let Some(event) = self.ready.pop_front() {
                return Ok(event);
            }
            // Messages that come while everything is listed have to wait, as they can be newer than the lists.
            if self.refreshing.is_none()
                && let Some(message) = self.receive().await?
            {
                self.take(message);
            } else {
                self.refresh().await?;
            }
        }
    }

    /// The next message. `None` if it is time to list everything again.
    async fn receive(&mut self) -> Result<Option<NetlinkMessage<Message>>> {
        let message = match self.refresh_by {
            None => self.messages.next().await,
            Some(limit) if limit <= Instant::now() => return Ok(None),
            Some(limit) => {
                let limit = limit.min(Instant::now() + SETTLE);
                match timeout_at(limit, self.messages.next()).await {
                    Ok(message) => message,
                    Err(_) => return Ok(None),
                }
            }
        };
        match message {
            Some(message) => Ok(Some(message)),
            None => Err(Error::kernel(
                "report changes",
                "the netlink socket was closed",
            )),
        }
    }

    fn take(&mut self, message: NetlinkMessage<Message>) {
        let flags = message.header.flags;
        let (time, mut changes) = match message.payload {
            NetlinkPayload::InnerMessage(message) => {
                (message.received, self.state.apply(message.body, flags))
            }
            NetlinkPayload::Overrun(_) => {
                // Older messages are still to come. They must not undo what a list tells.
                self.refresh_by = None;
                let changes = Changes {
                    events: vec![Event::MessagesLost],
                    incomplete: true,
                };
                (SystemTime::now(), changes)
            }
            _ => return,
        };
        for event in changes.events {
            match event {
                Event::RouteAdded { route } if self.is_renewed(&route) => {}
                Event::RouteRemoved { route } => {
                    self.removed.push((time, route));
                    changes.incomplete = true;
                }
                event => self.ready.push_back(TimedEvent::new(time, event)),
            }
        }
        if changes.incomplete && self.refresh_by.is_none() {
            self.refresh_by = Some(Instant::now() + SETTLE_LIMIT);
        }
    }

    /// Whether a route was only removed for a moment.
    fn is_renewed(&mut self, route: &Route) -> bool {
        let mut removed = self.removed.iter();
        let position = removed.position(|(_, removed)| removed.is_same(route));
        position.is_some_and(|position| {
            self.removed.remove(position);
            true
        })
    }

    async fn refresh(&mut self) -> Result<()> {
        let kernel = self.kernel.clone();
        let list = || async move { kernel.snapshot().await }.boxed();
        let snapshot = self.refreshing.get_or_insert_with(list).await;
        self.refreshing = None;
        let snapshot = snapshot?;
        self.refresh_by = None;
        let mut events = self.state.replace(snapshot);
        events.retain(
            |event| !matches!(event, Event::RouteAdded { route } if self.is_renewed(route)),
        );
        for (time, route) in self.removed.drain(..) {
            let event = TimedEvent::new(time, Event::RouteRemoved { route });
            self.ready.push_back(event);
        }
        let now = SystemTime::now();
        let events = events.into_iter();
        self.ready
            .extend(events.map(|event| TimedEvent::new(now, event)));
        Ok(())
    }
}

/// Opens a socket for the kernel's messages.
fn subscribe(options: EventOptions) -> Result<(Connection<Message>, Messages)> {
    let failed = |error| Error::io("subscribe to changes of the network", error);
    let (mut connection, _, messages) = new_connection::<Message>(NETLINK_ROUTE).map_err(failed)?;
    let mut groups = RTMGRP_LINK
        | RTMGRP_IPV4_IFADDR
        | RTMGRP_IPV6_IFADDR
        | RTMGRP_IPV4_ROUTE
        | RTMGRP_IPV6_ROUTE;
    if options.neighbors {
        groups |= RTMGRP_NEIGH;
    }
    let socket = connection.socket_mut().socket_mut();
    socket.bind(&SocketAddr::new(0, groups)).map_err(failed)?;
    // Programs cannot send to this socket, unless they are privileged.
    let from_kernel = |(message, source): (_, SocketAddr)| async move {
        (source.port_number() == 0).then_some(message)
    };
    Ok((connection, messages.filter_map(from_kernel).boxed()))
}

/// What is known.
#[derive(Debug, Default)]
struct State {
    options: EventOptions,
    links: BTreeMap<u32, LinkState>,
    /// The adapters' numbers, and their addresses without lifetimes.
    addresses: Vec<(u32, Address)>,
    /// The routes. Several next hops are several routes.
    routes: Vec<Route>,
    /// What was learned and not reported yet.
    changes: Changes,
}

/// What a message changed.
#[derive(Debug, Default)]
struct Changes {
    events: Vec<Event>,
    /// Whether there can be more changes than the message tells.
    incomplete: bool,
}

impl State {
    fn new(options: EventOptions) -> Self {
        Self {
            options,
            ..Self::default()
        }
    }

    /// Learns from a message.
    fn apply(&mut self, message: Body, flags: u16) -> Changes {
        match message {
            Body::Known(message) => self.learn(message, flags),
            Body::Unknown { .. } => self.changes.incomplete = true,
        }
        mem::take(&mut self.changes)
    }

    fn learn(&mut self, message: RouteNetlinkMessage, flags: u16) {
        match message {
            RouteNetlinkMessage::NewLink(link) => self.add_link(&link),
            RouteNetlinkMessage::DelLink(link) => self.remove_link(&link),
            RouteNetlinkMessage::NewAddress(address) => self.add_address(&address),
            RouteNetlinkMessage::DelAddress(address) => self.remove_address(&address),
            RouteNetlinkMessage::NewRoute(route) => self.add_routes(&route, flags),
            RouteNetlinkMessage::DelRoute(route) => self.remove_routes(&route),
            RouteNetlinkMessage::NewNeighbour(neighbor) => {
                let neighbor = self.neighbor(&neighbor);
                let event = neighbor.map(|neighbor| Event::NeighborChanged { neighbor });
                self.changes.events.extend(event);
            }
            RouteNetlinkMessage::DelNeighbour(neighbor) => {
                let neighbor = self.neighbor(&neighbor);
                let event = neighbor.map(|neighbor| Event::NeighborRemoved { neighbor });
                self.changes.events.extend(event);
            }
            _ => {}
        }
    }

    /// Learns everything anew.
    fn replace(&mut self, snapshot: Snapshot) -> Vec<Event> {
        for link in &snapshot.links {
            self.add_link(link);
        }
        let addresses = snapshot.addresses.iter().filter_map(Address::read);
        let addresses: Vec<_> = addresses.collect();
        self.forget_addresses(|index, old| {
            let mut addresses = addresses.iter();
            !addresses.any(|(other, new)| *other == index && is_same_address(old, new))
        });
        for address in &snapshot.addresses {
            self.add_address(address);
        }
        let routes = snapshot.routes.iter().flat_map(|route| self.routes(route));
        let routes: Vec<_> = routes.collect();
        self.forget_routes(|old| !routes.iter().any(|new| new.is_same(old)));
        for route in routes {
            self.add_route(route);
        }
        // The adapters' names are needed up to here.
        let is_gone = |index: &u32| {
            let mut links = snapshot.links.iter();
            !links.any(|link| link.header.index == *index)
        };
        let gone: Vec<_> = self.links.keys().copied().filter(is_gone).collect();
        for index in gone {
            self.forget_link(index);
        }
        mem::take(&mut self.changes).events
    }

    fn report(&mut self, event: Event) {
        self.changes.events.push(event);
    }

    /// The name of an adapter.
    fn name(&self, index: u32) -> String {
        let link = self.links.get(&index);
        link.map_or_else(|| unnamed(index), |link| link.name.clone())
    }

    fn add_link(&mut self, message: &LinkMessage) {
        if is_about_bridge(message) {
            return;
        }
        let index = message.header.index;
        let new = LinkState::read(message);
        let Some(known) = self.links.get_mut(&index) else {
            self.links.insert(index, new.clone());
            return self.report(Event::AdapterAppeared { index, link: new });
        };
        let before = known.name.clone();
        let changes = differences(known, new);
        if changes.is_empty() {
            return;
        }
        let interface = known.name.clone();
        for route in &mut self.routes {
            if interface != before && route.interface.as_ref() == Some(&before) {
                route.interface = Some(interface.clone());
            }
        }
        self.changes.incomplete |= changes.contains(&AdapterChange::Up { after: false });
        self.report(Event::AdapterChanged { interface, changes });
    }

    fn remove_link(&mut self, message: &LinkMessage) {
        if is_about_bridge(message) {
            return;
        }
        let index = message.header.index;
        self.forget_addresses(|owner, _| owner == index);
        self.forget_link(index);
        self.changes.incomplete = true;
    }

    fn forget_link(&mut self, index: u32) {
        if let Some(link) = self.links.remove(&index) {
            let interface = link.name;
            self.report(Event::AdapterRemoved { interface });
        }
    }

    fn add_address(&mut self, message: &AddressMessage) {
        let Some((index, address)) = Address::read(message) else {
            return;
        };
        let interface = self.name(index);
        let new = address.without_lifetimes();
        let mut known = self.addresses.iter_mut();
        match known.find(|(owner, known)| *owner == index && is_same_address(known, &new)) {
            Some((_, known)) if *known == new => {}
            Some((_, known)) => {
                *known = new;
                self.report(Event::AddressChanged { interface, address });
            }
            None => {
                self.addresses.push((index, new));
                self.report(Event::AddressAdded { interface, address });
            }
        }
    }

    fn remove_address(&mut self, message: &AddressMessage) {
        let Some((index, address)) = Address::read(message) else {
            return;
        };
        self.forget_addresses(|owner, known| owner == index && is_same_address(known, &address));
        self.changes.incomplete |= address.cidr.address.is_ipv4();
    }

    fn forget_addresses(&mut self, is_gone: impl Fn(u32, &Address) -> bool) {
        let (gone, kept) = mem::take(&mut self.addresses)
            .into_iter()
            .partition(|(index, address)| is_gone(*index, address));
        self.addresses = kept;
        for (index, address) in gone {
            let interface = self.name(index);
            self.report(Event::AddressRemoved { interface, address });
        }
    }

    /// Reads a route that is reported, once per next hop.
    fn routes(&self, message: &RouteMessage) -> Vec<Route> {
        Route::read(message, |index| self.name(index))
            .filter(|route| self.options.all_tables || route.table == MAIN_TABLE)
            .map(Route::per_next_hop)
            .unwrap_or_default()
    }

    fn add_routes(&mut self, message: &RouteMessage, flags: u16) {
        for route in self.routes(message) {
            let is_new = self.add_route(route);
            // The message does not tell which route was replaced.
            self.changes.incomplete |= is_new && flags & NLM_F_REPLACE != 0;
        }
    }

    fn add_route(&mut self, route: Route) -> bool {
        if self.routes.iter().any(|known| known.is_same(&route)) {
            return false;
        }
        self.routes.push(route.clone());
        self.report(Event::RouteAdded { route });
        true
    }

    fn remove_routes(&mut self, message: &RouteMessage) {
        for route in self.routes(message) {
            if !self.forget_routes(|known| known.is_same(&route)) {
                // What was removed is not what is known.
                self.changes.incomplete = true;
            }
        }
    }

    /// Returns whether there was one.
    fn forget_routes(&mut self, is_gone: impl Fn(&Route) -> bool) -> bool {
        let (gone, kept): (Vec<_>, _) = mem::take(&mut self.routes).into_iter().partition(is_gone);
        self.routes = kept;
        let is_known = !gone.is_empty();
        for route in gone {
            self.report(Event::RouteRemoved { route });
        }
        is_known
    }

    fn neighbor(&self, message: &NeighbourMessage) -> Option<Neighbor> {
        Neighbor::read(message, |index| self.name(index))
    }
}

/// Whether a message is about the adapter's role in a bridge. The adapter is not removed when it leaves the
/// bridge.
fn is_about_bridge(message: &LinkMessage) -> bool {
    message.header.interface_family != AddressFamily::Unspec
}

fn is_same_address(one: &Address, other: &Address) -> bool {
    (one.cidr, one.peer) == (other.cidr, other.peer)
}

/// Updates the state of an adapter, and returns what was different. Some messages are about WiFi and have only
/// few of the attributes. What they leave out stays as it is.
fn differences(known: &mut LinkState, new: LinkState) -> Vec<AdapterChange> {
    let mut changes = Vec::new();
    if known.name != new.name {
        changes.push(AdapterChange::Name {
            before: mem::replace(&mut known.name, new.name.clone()),
            after: new.name,
        });
    }
    if known.up != new.up {
        known.up = new.up;
        changes.push(AdapterChange::Up { after: new.up });
    }
    let times = match (known.carrier_changes, new.carrier_changes) {
        (Some(before), Some(after)) => Some(after.saturating_sub(before)),
        _ => None,
    };
    if known.carrier != new.carrier || times.is_some_and(|times| times > 0) {
        known.carrier = new.carrier;
        changes.push(AdapterChange::Carrier {
            after: new.carrier,
            times,
        });
    }
    known.carrier_changes = new.carrier_changes.or(known.carrier_changes);
    if let Some(after) = new.state
        && known.state.as_ref() != Some(&after)
    {
        let before = known.state.replace(after.clone());
        changes.push(AdapterChange::State { before, after });
    }
    if let Some(after) = new.mtu
        && known.mtu != Some(after)
    {
        let before = known.mtu.replace(after);
        changes.push(AdapterChange::Mtu { before, after });
    }
    if let Some(after) = new.mac
        && known.mac != Some(after)
    {
        let before = known.mac.replace(after);
        changes.push(AdapterChange::Mac { before, after });
    }
    changes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::message::tests::{attribute, read};
    use crate::kernel::route::RouteKind;
    use futures_util::stream;
    use netlink_packet_core::{NLM_F_REQUEST, NetlinkHeader};

    const UP: u32 = 1;
    const CARRIER: u32 = 0x1_0000;

    fn link(message_type: u16, family: i32, flags: u32, attributes: &[Vec<u8>]) -> Body {
        let mut fixed = vec![u8::try_from(family).unwrap(), 0, 1, 0];
        fixed.extend(7_u32.to_ne_bytes());
        fixed.extend(flags.to_ne_bytes());
        fixed.extend([0; 4]);
        read(message_type, &[&fixed, &attributes.concat()])
    }

    fn full_link(name: &str, flags: u32, mtu: u32, carrier_changes: u32) -> Body {
        let state = if flags & CARRIER == 0 { 2 } else { 6 };
        let attributes = [
            attribute(libc::IFLA_IFNAME, name.as_bytes()),
            attribute(libc::IFLA_MTU, &mtu.to_ne_bytes()),
            attribute(libc::IFLA_OPERSTATE, &[state]),
            attribute(libc::IFLA_CARRIER_CHANGES, &carrier_changes.to_ne_bytes()),
            attribute(libc::IFLA_ADDRESS, &[2, 0, 0, 0, 0, 1]),
        ];
        link(libc::RTM_NEWLINK, libc::AF_UNSPEC, flags, &attributes)
    }

    fn address(message_type: u16, flags: u8, last: u8) -> Body {
        let mut fixed = vec![u8::try_from(libc::AF_INET).unwrap(), 24, flags, 0];
        fixed.extend(7_u32.to_ne_bytes());
        let lifetimes = [u32::from(last), 60, 0, 0].map(u32::to_ne_bytes).concat();
        let attributes = [
            attribute(libc::IFA_LOCAL, &[192, 0, 2, last]),
            attribute(libc::IFA_CACHEINFO, &lifetimes),
        ];
        read(message_type, &[&fixed, &attributes.concat()])
    }

    fn route(message_type: u16, table: u8, gateway: u8, flags: u32) -> Body {
        let mut fixed = vec![u8::try_from(libc::AF_INET).unwrap(), 0, 0, 0];
        fixed.extend([table, 16, 0, 1]);
        fixed.extend(flags.to_ne_bytes());
        let attributes = [
            attribute(libc::RTA_GATEWAY, &[192, 0, 2, gateway]),
            attribute(libc::RTA_OIF, &7_u32.to_ne_bytes()),
        ];
        read(message_type, &[&fixed, &attributes.concat()])
    }

    /// A state with one adapter, one address and one route.
    fn known() -> State {
        let mut state = State::default();
        for message in [
            full_link("lan0", UP | CARRIER, 1500, 1),
            address(libc::RTM_NEWADDR, 0, 7),
            route(libc::RTM_NEWROUTE, 254, 1, 0),
        ] {
            assert_eq!(state.apply(message, 0).events.len(), 1);
        }
        state
    }

    /// What the kernel lists if it is in the given state.
    fn snapshot(messages: Vec<Body>) -> Snapshot {
        let mut snapshot = Snapshot::default();
        for message in messages {
            match message {
                Body::Known(RouteNetlinkMessage::NewLink(link)) => snapshot.links.push(link),
                Body::Known(RouteNetlinkMessage::NewAddress(address)) => {
                    snapshot.addresses.push(address);
                }
                Body::Known(RouteNetlinkMessage::NewRoute(route)) => snapshot.routes.push(route),
                _ => panic!("{message:?}"),
            }
        }
        snapshot
    }

    fn changes(state: &mut State, message: Body) -> Vec<AdapterChange> {
        match &state.apply(message, 0).events[..] {
            [] => Vec::new(),
            [Event::AdapterChanged { changes, .. }] => changes.clone(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn changes_of_adapters_are_told() {
        let mut state = known();
        let same = full_link("lan0", UP | CARRIER, 1500, 1);
        assert_eq!(changes(&mut state, same), []);
        assert_eq!(
            changes(&mut state, full_link("lan0", UP, 1500, 2)),
            [
                AdapterChange::Carrier {
                    after: false,
                    times: Some(1),
                },
                AdapterChange::State {
                    before: Some("up".into()),
                    after: "down".into(),
                },
            ]
        );
        assert_eq!(
            changes(&mut state, full_link("lan0", UP, 9000, 2)),
            [AdapterChange::Mtu {
                before: Some(1500),
                after: 9000,
            }]
        );
    }

    #[test]
    fn a_link_that_goes_and_comes_back_is_told() {
        assert_eq!(
            changes(&mut known(), full_link("lan0", UP | CARRIER, 1500, 3)),
            [AdapterChange::Carrier {
                after: true,
                times: Some(2),
            }]
        );
    }

    #[test]
    fn messages_about_wifi_do_not_change_what_they_leave_out() {
        let mut state = known();
        let name = attribute(libc::IFLA_IFNAME, b"lan0\0");
        let wireless = attribute(libc::IFLA_WIRELESS, &[1, 2]);
        let message = link(
            libc::RTM_NEWLINK,
            libc::AF_UNSPEC,
            UP | CARRIER,
            &[name, wireless],
        );
        assert_eq!(changes(&mut state, message), []);
        assert_eq!(state.links[&7].mtu, Some(1500));
        assert_eq!(state.links[&7].carrier_changes, Some(1));
    }

    #[test]
    fn leaving_a_bridge_is_not_a_removal() {
        let mut state = known();
        let left = link(libc::RTM_DELLINK, libc::AF_BRIDGE, UP, &[]);
        assert!(state.apply(left, 0).events.is_empty());
        let joined = link(libc::RTM_NEWLINK, libc::AF_BRIDGE, 0, &[]);
        assert!(state.apply(joined, 0).events.is_empty());
        let removed = link(libc::RTM_DELLINK, libc::AF_UNSPEC, 0, &[]);
        let changes = state.apply(removed, 0);
        let [
            Event::AddressRemoved { .. },
            Event::AdapterRemoved { interface },
        ] = &changes.events[..]
        else {
            panic!("{changes:?}");
        };
        assert_eq!(interface, "lan0");
        assert!(changes.incomplete);
    }

    #[test]
    fn renewed_addresses_are_not_told() {
        let mut state = known();
        for _ in 0..2 {
            let renewed = address(libc::RTM_NEWADDR, 0, 7);
            assert!(state.apply(renewed, 0).events.is_empty());
        }
        let deprecated = state.apply(address(libc::RTM_NEWADDR, 0x20, 7), 0);
        let [Event::AddressChanged { interface, address }] = &deprecated.events[..] else {
            panic!("{deprecated:?}");
        };
        assert_eq!(interface, "lan0");
        assert!(address.deprecated);
        assert_eq!(address.valid_for_seconds, Some(60));
        assert!(!deprecated.incomplete);
    }

    #[test]
    fn removed_addresses_can_take_routes_with_them() {
        let mut state = known();
        let removed = state.apply(address(libc::RTM_DELADDR, 0, 7), 0);
        assert!(matches!(
            &removed.events[..],
            [Event::AddressRemoved { .. }]
        ));
        assert!(removed.incomplete);
        let again = state.apply(address(libc::RTM_DELADDR, 0, 7), 0);
        assert!(again.events.is_empty());
    }

    #[test]
    fn routes_are_told_once() {
        let mut state = known();
        // It is not a different route if its adapter has no link.
        let same = state.apply(route(libc::RTM_NEWROUTE, 254, 1, 0x10), NLM_F_REPLACE);
        assert!(same.events.is_empty() && !same.incomplete);
        let replaced = state.apply(route(libc::RTM_NEWROUTE, 254, 2, 0), NLM_F_REPLACE);
        let [Event::RouteAdded { route: added }] = &replaced.events[..] else {
            panic!("{replaced:?}");
        };
        assert_eq!(added.interface.as_deref(), Some("lan0"));
        assert_eq!(added.kind, RouteKind::Unicast);
        assert!(replaced.incomplete);
        let removed = state.apply(route(libc::RTM_DELROUTE, 254, 2, 1), 0);
        assert!(matches!(&removed.events[..], [Event::RouteRemoved { .. }]));
        let unknown = state.apply(route(libc::RTM_DELROUTE, 254, 3, 0), 0);
        assert!(unknown.events.is_empty() && unknown.incomplete);
    }

    /// An IPv6 route with several gateways.
    fn multipath(message_type: u16, gateways: &[u8]) -> Body {
        let mut fixed = vec![u8::try_from(libc::AF_INET6).unwrap(), 0, 0, 0];
        fixed.extend([254, 9, 0, 1, 0, 0, 0, 0]);
        let mut hops = Vec::new();
        for last in gateways {
            let mut address = [0; 16];
            (address[0], address[1], address[15]) = (0xfe, 0x80, *last);
            let gateway = attribute(libc::RTA_GATEWAY, &address);
            hops.extend(u16::try_from(8 + gateway.len()).unwrap().to_ne_bytes());
            hops.extend([0, 0]);
            hops.extend(7_u32.to_ne_bytes());
            hops.extend(gateway);
        }
        let preference = attribute(libc::RTA_PREF, &[gateways[0]]);
        let hops = attribute(libc::RTA_MULTIPATH, &hops);
        read(message_type, &[&fixed, &preference, &hops])
    }

    #[test]
    fn several_gateways_are_told_one_by_one() {
        let mut state = known();
        let first = state.apply(multipath(libc::RTM_NEWROUTE, &[1, 2]), 0);
        assert_eq!(first.events.len(), 2);
        let reordered = state.apply(multipath(libc::RTM_NEWROUTE, &[2, 1]), 0);
        assert!(reordered.events.is_empty(), "{reordered:?}");
        let more = state.apply(multipath(libc::RTM_NEWROUTE, &[3, 2, 1]), 0);
        let [Event::RouteAdded { route: third }] = &more.events[..] else {
            panic!("{more:?}");
        };
        assert_eq!(third.gateway, Some("fe80::3".parse().unwrap()));
        assert_eq!(third.preference, None);
        let fewer = state.apply(multipath(libc::RTM_DELROUTE, &[2]), 0);
        let [Event::RouteRemoved { route: second }] = &fewer.events[..] else {
            panic!("{fewer:?}");
        };
        assert_eq!(second.gateway, Some("fe80::2".parse().unwrap()));
        assert!(!fewer.incomplete);
    }

    /// Events that start with a known state.
    fn events() -> Events {
        Events {
            kernel: Kernel::open().unwrap(),
            messages: stream::pending().boxed(),
            connection: tokio::spawn(async {}),
            state: known(),
            ready: VecDeque::new(),
            removed: Vec::new(),
            refresh_by: None,
            refreshing: None,
        }
    }

    fn message(body: Body) -> NetlinkMessage<Message> {
        let payload = NetlinkPayload::InnerMessage(Message::new(body));
        NetlinkMessage::new(NetlinkHeader::default(), payload)
    }

    #[tokio::test]
    async fn renewed_routes_are_not_told() {
        let mut events = events();
        events.take(message(route(libc::RTM_DELROUTE, 254, 1, 0)));
        assert_eq!((events.ready.len(), events.removed.len()), (0, 1));
        assert!(events.refresh_by.is_some());
        events.take(message(route(libc::RTM_NEWROUTE, 254, 1, 0)));
        assert_eq!((events.ready.len(), events.removed.len()), (0, 0));
        events.take(message(route(libc::RTM_NEWROUTE, 254, 2, 0)));
        assert_eq!((events.ready.len(), events.removed.len()), (1, 0));
    }

    #[tokio::test]
    async fn routes_that_stay_away_are_told() {
        let mut events = events();
        events.take(message(route(libc::RTM_DELROUTE, 254, 1, 0)));
        let taken = TimedEvent::new(SystemTime::now(), Event::MessagesLost);
        let removed = events.next().await.unwrap();
        let Event::RouteRemoved { route } = removed.event else {
            panic!("{removed:?}");
        };
        assert_eq!(route.gateway, Some([192, 0, 2, 1].into()));
        // It has the time of the message.
        assert!(removed.unix_time <= taken.unix_time);
        assert!(events.removed.is_empty() && events.refresh_by.is_none());
    }

    #[tokio::test]
    async fn nothing_is_lost_by_cancelling() {
        let mut events = events();
        let removed = message(route(libc::RTM_DELROUTE, 254, 1, 0));
        let added = message(route(libc::RTM_NEWROUTE, 254, 2, 0));
        events.messages = stream::iter([removed, added])
            .chain(stream::pending())
            .boxed();
        // The time is too short for the lists, and for the messages to settle.
        let mut told = Vec::new();
        while told.len() < 2 {
            let limit = Duration::from_micros(1);
            if let Ok(event) = tokio::time::timeout(limit, events.next()).await {
                told.push(event.unwrap().event);
            }
        }
        let [
            Event::RouteAdded { route: added },
            Event::RouteRemoved { route: removed },
        ] = &told[..]
        else {
            panic!("{told:?}");
        };
        assert_eq!(added.gateway, Some([192, 0, 2, 2].into()));
        assert_eq!(removed.gateway, Some([192, 0, 2, 1].into()));
    }

    #[test]
    fn other_tables_are_optional() {
        let mut state = known();
        let other = route(libc::RTM_NEWROUTE, 100, 9, 0);
        assert!(state.apply(other.clone(), 0).events.is_empty());
        state.options.all_tables = true;
        assert_eq!(state.apply(other, 0).events.len(), 1);
    }

    #[test]
    fn renamed_adapters_keep_their_routes() {
        let mut state = known();
        let renamed = full_link("uplink", UP | CARRIER, 1500, 1);
        assert_eq!(
            changes(&mut state, renamed),
            [AdapterChange::Name {
                before: "lan0".into(),
                after: "uplink".into(),
            }]
        );
        let same = state.apply(route(libc::RTM_NEWROUTE, 254, 1, 0), 0);
        assert!(same.events.is_empty(), "{same:?}");
    }

    #[test]
    fn switched_off_adapters_take_routes_with_them() {
        let mut state = known();
        let off = state.apply(full_link("lan0", 0, 1500, 2), 0);
        assert!(off.incomplete);
        let events = state.replace(snapshot(vec![
            full_link("lan0", 0, 1500, 2),
            address(libc::RTM_NEWADDR, 0, 7),
        ]));
        assert!(matches!(&events[..], [Event::RouteRemoved { .. }]));
    }

    #[test]
    fn new_lists_tell_what_was_missed() {
        let mut state = known();
        let nothing_new = snapshot(vec![
            full_link("lan0", UP | CARRIER, 1500, 1),
            address(libc::RTM_NEWADDR, 0, 7),
            route(libc::RTM_NEWROUTE, 254, 1, 0x10),
            route(libc::RTM_NEWROUTE, 255, 1, 0),
        ]);
        assert_eq!(state.replace(nothing_new), []);
        let events = state.replace(snapshot(vec![
            full_link("lan0", UP | CARRIER, 1500, 5),
            address(libc::RTM_NEWADDR, 0, 8),
            route(libc::RTM_NEWROUTE, 254, 2, 0),
        ]));
        assert!(
            matches!(
                &events[..],
                [
                    Event::AdapterChanged { .. },
                    Event::AddressRemoved { .. },
                    Event::AddressAdded { .. },
                    Event::RouteRemoved { .. },
                    Event::RouteAdded { .. },
                ]
            ),
            "{events:?}"
        );
        let events = state.replace(Snapshot::default());
        let [
            Event::AddressRemoved { interface, .. },
            Event::RouteRemoved { .. },
            Event::AdapterRemoved { .. },
        ] = &events[..]
        else {
            panic!("{events:?}");
        };
        assert_eq!(interface, "lan0");
    }

    #[test]
    fn neighbors_are_told() {
        let mut state = known();
        let neighbor = |message_type| {
            let mut fixed = vec![u8::try_from(libc::AF_INET).unwrap(), 0, 0, 0];
            fixed.extend(7_u32.to_ne_bytes());
            fixed.extend([2, 0, 0, 0]);
            let address = attribute(libc::NDA_DST, &[192, 0, 2, 1]);
            read(message_type, &[&fixed, &address])
        };
        let changed = state.apply(neighbor(libc::RTM_NEWNEIGH), 0);
        let [Event::NeighborChanged { neighbor: changed }] = &changed.events[..] else {
            panic!("{changed:?}");
        };
        assert_eq!(changed.interface, "lan0");
        let removed = state.apply(neighbor(libc::RTM_DELNEIGH), 0);
        assert!(matches!(
            &removed.events[..],
            [Event::NeighborRemoved { .. }]
        ));
    }

    #[test]
    fn unreadable_messages_make_everything_be_listed_again() {
        let unknown = Body::Unknown { message_type: 16 };
        let changes = State::default().apply(unknown, 0);
        assert!(changes.incomplete && changes.events.is_empty());
    }

    #[test]
    fn events_are_flat_in_json() {
        let time = UNIX_EPOCH + Duration::from_millis(1500);
        let event = TimedEvent::new(time, Event::MessagesLost);
        assert_eq!(
            serde_json::to_string(&event).unwrap(),
            r#"{"unix_time":1.5,"event":"messages_lost"}"#
        );
    }

    /// A request that the kernel answers with one message.
    fn request() -> Vec<u8> {
        let mut header = NetlinkHeader::default();
        header.flags = NLM_F_REQUEST;
        let mut request = LinkMessage::default();
        request.header.index = 1;
        let request = Message::new(Body::Known(RouteNetlinkMessage::GetLink(request)));
        let mut request = NetlinkMessage::new(header, NetlinkPayload::InnerMessage(request));
        request.finalize();
        let mut bytes = vec![0; request.buffer_len()];
        request.serialize(&mut bytes);
        bytes
    }

    #[tokio::test]
    async fn dropped_messages_are_reported() {
        let kernel = Kernel::open().unwrap();
        let options = EventOptions::default();
        let (mut connection, messages) = subscribe(options).unwrap();
        // The answers fill the buffer, as nothing reads them yet.
        let socket = connection.socket_mut().socket_mut();
        for _ in 0..2000 {
            let _ = socket.send_to(&request(), &SocketAddr::new(0, 0), 0);
        }
        let mut events = Events::start(kernel, options, connection, messages)
            .await
            .unwrap();
        let lost = async { while events.next().await.unwrap().event != Event::MessagesLost {} };
        let limit = Duration::from_secs(60);
        tokio::time::timeout(limit, lost).await.unwrap();
        assert!(events.refresh_by.is_some());
        // Everything is listed again. Usually, there is no event then.
        let refresh = async {
            while events.refresh_by.is_some() {
                let _ = tokio::time::timeout(SETTLE, events.next()).await;
            }
        };
        tokio::time::timeout(limit, refresh).await.unwrap();
    }

    #[tokio::test]
    async fn the_connection_ends_with_the_events() {
        let kernel = Kernel::open().unwrap();
        let options = EventOptions {
            neighbors: true,
            all_tables: true,
        };
        let events = kernel.events(options).await.unwrap();
        assert!(!events.state.links.is_empty());
        let connection = events.connection.abort_handle();
        assert!(!connection.is_finished());
        drop(events);
        while !connection.is_finished() {
            tokio::task::yield_now().await;
        }
    }
}
