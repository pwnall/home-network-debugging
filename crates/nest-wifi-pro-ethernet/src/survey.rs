//! Sums up what the frames of a capture say.
//!
//! What devices send decides what they are, not only their vendor: phones and speakers also have Google's
//! addresses. See [`Evidence`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::bpdu::{Bpdu, BridgeId, ConfigBpdu, PortRole, StpVersion};
use crate::dhcp::Dhcp;
use crate::dns::DnsMessage;
use crate::frame::{Decoded, Frame, Message};
use crate::mac::Mac;
use crate::router_ad::RouterAd;
use crate::ssdp::{Ssdp, SsdpKind};

// A capture can be long, and anybody on the network can send made-up frames.
const MOST_SENDERS: usize = 4096;
const MOST_BRIDGES: usize = 256;
const MOST_PER_SENDER: usize = 64;
const MOST_PROTOCOLS: usize = 256;
const MOST_INTERVALS: usize = 1024;
const MOST_ROOTS: usize = 1024;
const MOST_EVENTS: usize = 10_000;

/// What a capture was taken from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Medium {
    /// A wired interface.
    Wired,
    /// A WiFi interface. Access points keep some frames to themselves, BPDUs included.
    Wifi,
    /// A file.
    File,
}

/// How a capture ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "reason", content = "error", rename_all = "lowercase")]
#[non_exhaustive]
pub enum EndReason {
    /// After the time that was asked for, or at the end of the file.
    Done,
    /// Because somebody stopped it.
    Stopped,
    /// Because of an error.
    Failed(String),
}

/// How a capture ended, and what got lost. Parts that are not known are `None`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct End {
    /// Why.
    #[serde(flatten)]
    pub reason: EndReason,
    /// How long the capture took. Otherwise, the time between the earliest and the latest frame counts.
    pub seconds: Option<f64>,
    /// How many frames were lost because this computer was too slow.
    pub dropped: Option<u64>,
    /// How often the link went down or came back.
    pub link_changes: Option<u64>,
}

impl End {
    /// A capture that was read from a file.
    #[must_use]
    pub const fn of_file(reason: EndReason, dropped: Option<u64>) -> Self {
        Self {
            reason,
            seconds: None,
            dropped,
            link_changes: None,
        }
    }
}

/// What a report leaves out, because there is too much of it. Anybody can send made-up frames, and they can
/// take the place of what matters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct LeftOut {
    /// Frames of further senders.
    pub frames_of_senders: u64,
    /// BPDUs of further bridges.
    pub bpdus_of_bridges: u64,
    /// Router advertisements of further routers.
    pub advertisements_of_routers: u64,
    /// Answers of further DHCP servers.
    pub answers_of_dhcp_servers: u64,
    /// Further addresses, ports and priorities of a bridge, and further senders of a DHCP server's answers.
    pub device_details: u64,
    /// Further kinds of messages, addresses, services and software of a sender.
    pub sender_details: u64,
    /// Further times in which a bridge named the same root.
    pub root_periods: u64,
    /// Further events.
    pub events: u64,
}

/// How often something was seen.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Cadence {
    /// How many times.
    pub count: u64,
    /// The first time, in seconds since 1970.
    pub first_unix_time: f64,
    /// The last time, in seconds since 1970.
    pub last_unix_time: f64,
    /// The shortest time in between.
    pub shortest_seconds: Option<f64>,
    /// The typical time in between: the median of the first ones.
    pub typical_seconds: Option<f64>,
    /// The longest time in between.
    pub longest_seconds: Option<f64>,
}

/// Why a device is one of the WiFi units.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Evidence {
    /// It sent BPDUs from one of Google's addresses.
    pub bpdu: bool,
    /// It sent the probe for other DHCP servers that only these units send.
    pub dhcp_probe: bool,
    /// It announced from one of Google's addresses that it is an Internet gateway.
    pub gateway: bool,
}

impl Evidence {
    /// Whether there is any.
    #[must_use]
    pub const fn is_any(self) -> bool {
        self.bpdu || self.dhcp_probe || self.gateway
    }

    const fn merge(&mut self, other: Self) {
        self.bpdu |= other.bpdu;
        self.dhcp_probe |= other.dhcp_probe;
        self.gateway |= other.gateway;
    }
}

impl fmt::Display for Evidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let parts: Vec<_> = [
            (self.bpdu, "BPDUs"),
            (self.dhcp_probe, "DHCP probes"),
            (self.gateway, "gateway announcements"),
        ]
        .into_iter()
        .filter_map(|(seen, name)| seen.then_some(name))
        .collect();
        f.write_str(&parts.join(", "))
    }
}

/// What was seen from one Ethernet address.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Sender {
    /// The address.
    pub mac: Mac,
    /// The organization that the address belongs to.
    pub vendor: Option<&'static str>,
    /// Why this is a WiFi unit, if it is one.
    pub evidence: Evidence,
    /// The IP addresses that it used.
    pub addresses: BTreeSet<IpAddr>,
    /// What it sent, and how often.
    pub signals: BTreeMap<String, Cadence>,
    /// The services that it offers with mDNS, and their ports if they are known.
    pub offers: BTreeMap<String, BTreeSet<u16>>,
    /// The services that it looks for with mDNS.
    pub asks_for: BTreeSet<String>,
    /// The software that it names in SSDP.
    pub servers: BTreeSet<String>,
    /// How far the transaction ID of its last DHCP probe was ahead of the time of the frame, if both are
    /// seconds since 1970.
    pub probe_clock_offset_seconds: Option<f64>,
}

/// A WiFi unit that was seen on the wire.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SeenUnit {
    /// The unit's main address: the one of the bridge inside of it, if it is known.
    pub mac: Mac,
    /// Why this is a WiFi unit.
    pub evidence: Evidence,
    /// All addresses that the unit sent from.
    pub senders: Vec<Sender>,
}

/// A time in which a bridge named the same root.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RootPeriod {
    /// The root.
    pub root: BridgeId,
    /// The bridge's distance to it.
    pub cost: u32,
    /// The first BPDU, in seconds since 1970.
    pub first_unix_time: f64,
    /// The last BPDU, in seconds since 1970.
    pub last_unix_time: f64,
    /// How many BPDUs there were.
    pub bpdus: u64,
}

/// A bridge whose BPDUs were seen.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct BridgeView {
    /// The bridge, as it called itself last. `None` if its BPDUs do not say.
    pub bridge: Option<BridgeId>,
    /// All priorities that it gave itself.
    pub priorities: BTreeSet<u16>,
    /// The addresses that the BPDUs came from.
    pub sources: BTreeSet<Mac>,
    /// The version of the protocol.
    pub version: StpVersion,
    /// The ports that the BPDUs came out of.
    pub ports: BTreeSet<u16>,
    /// The role of the last port.
    pub role: Option<PortRole>,
    /// Whether the last port forwarded.
    pub forwarding: Option<bool>,
    /// The time between the root's BPDUs, as configured.
    pub hello_seconds: f64,
    /// When the root's information is too old.
    pub max_age_seconds: f64,
    /// How long ports listen, and how long they learn.
    pub forward_delay_seconds: f64,
    /// How often BPDUs were seen.
    pub bpdus: Cadence,
    /// The roots that the bridge named, in order. The last one is the last, even if others are left out.
    pub roots: Vec<RootPeriod>,
    /// How often the bridge named another root than before.
    pub root_changes: u64,
    /// How often the bridge began to announce a changed topology.
    pub topology_changes: u64,
    /// How many of its BPDUs announced a changed topology.
    pub topology_change_bpdus: u64,
}

impl BridgeView {
    /// The last period, which says what the root is now.
    #[must_use]
    pub fn root(&self) -> Option<&RootPeriod> {
        self.roots.last()
    }

    /// Whether the bridge is the root, by what it said last. `None` if its BPDUs do not say who it is.
    ///
    /// The distance to the root does not show this. For MSTP, it is 0 for all bridges of the root's region.
    #[must_use]
    pub fn is_root(&self) -> Option<bool> {
        Some(self.bridge?.mac == self.root()?.root.mac)
    }

    /// Whether BPDUs came from one of Google's addresses.
    #[must_use]
    pub fn is_google(&self) -> bool {
        self.sources.iter().any(|source| source.is_google())
    }
}

/// A device that sent IPv6 router advertisements.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RouterView {
    /// The sender.
    pub mac: Mac,
    /// The organization that the sender's address belongs to.
    pub vendor: Option<&'static str>,
    /// The sender's IP address.
    pub address: Option<IpAddr>,
    /// The last advertisement.
    pub last: RouterAd,
    /// The longest time for which it offered itself as the default router.
    pub longest_lifetime_seconds: u16,
    /// How often advertisements were seen.
    pub advertisements: Cadence,
}

/// A DHCP server that answered somebody.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DhcpServerView {
    /// The server's address, as it gave it itself.
    pub address: Ipv4Addr,
    /// The addresses that the answers came from.
    pub senders: BTreeSet<Mac>,
    /// How many answers were seen.
    pub answers: u64,
}

/// Something that happened during a capture.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Event {
    /// Seconds since the frame that came first. Negative if the clock was set back, or a file is out of order.
    pub seconds: f64,
    /// What happened.
    #[serde(flatten)]
    pub kind: EventKind,
}

/// What can happen during a capture.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum EventKind {
    /// A bridge sent its first BPDU.
    BridgeSeen {
        source: Mac,
        bridge: Option<BridgeId>,
        root: BridgeId,
        cost: u32,
    },
    /// A bridge named another root, or another distance to it.
    RootChanged {
        source: Mac,
        from: BridgeId,
        to: BridgeId,
        cost: u32,
    },
    /// A bridge began to announce that the topology changed.
    TopologyChange { source: Mac },
    /// A bridge told the one closer to the root that the topology changed.
    TopologyChangeNotice { source: Mac },
    /// A WiFi unit was recognized for the first time.
    UnitSeen { source: Mac, by: &'static str },
    /// A device sent its first router advertisement.
    RouterSeen {
        source: Mac,
        address: Option<IpAddr>,
        lifetime_seconds: u16,
    },
    /// A DHCP server answered for the first time.
    DhcpServerSeen { source: Mac, address: Ipv4Addr },
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:+9.3} s  ", self.seconds)?;
        match &self.kind {
            EventKind::BridgeSeen {
                source,
                bridge,
                root,
                cost,
            } => {
                write!(f, "bridge ")?;
                match bridge {
                    Some(bridge) => write!(f, "{bridge}")?,
                    None => write!(f, "of {source}")?,
                }
                write!(f, " names the root {root}, cost {cost}")
            }
            EventKind::RootChanged {
                source,
                from,
                to,
                cost,
            } if from == to => write!(f, "{source} is at cost {cost} from the root {to} now"),
            EventKind::RootChanged {
                source,
                from,
                to,
                cost,
            } => write!(f, "{source} changes the root: {from} -> {to}, cost {cost}"),
            EventKind::TopologyChange { source } => {
                write!(f, "{source} announces a changed topology")
            }
            EventKind::TopologyChangeNotice { source } => {
                write!(f, "{source} reports a changed topology")
            }
            EventKind::UnitSeen { source, by } => write!(f, "WiFi unit {source}, by {by}"),
            EventKind::RouterSeen {
                source,
                address,
                lifetime_seconds,
            } => {
                write!(f, "IPv6 router {source}")?;
                if let Some(address) = address {
                    write!(f, " {address}")?;
                }
                write!(f, ", lifetime {lifetime_seconds} s")
            }
            EventKind::DhcpServerSeen { source, address } => {
                write!(f, "DHCP server {address} answers, from {source}")
            }
        }
    }
}

/// Everything that was found out.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Report {
    /// What the capture was taken from.
    pub medium: Medium,
    /// When the earliest frame was seen, in seconds since 1970.
    pub start_unix_time: Option<f64>,
    /// How long the capture took.
    pub seconds: f64,
    /// How the capture ended.
    pub end: End,
    /// How many frames there were.
    pub frames: u64,
    /// How many of them are not whole in the capture.
    pub cut_short: u64,
    /// What is not in here.
    pub left_out: LeftOut,
    /// Bridges, by their address.
    pub bridges: Vec<BridgeView>,
    /// How many notices of a changed topology were seen.
    pub topology_change_notices: u64,
    /// WiFi units, by their main address.
    pub units: Vec<SeenUnit>,
    /// Devices that sent IPv6 router advertisements.
    pub routers: Vec<RouterView>,
    /// DHCP servers that answered somebody.
    pub dhcp_servers: Vec<DhcpServerView>,
    /// How many frames each protocol had.
    pub protocols: BTreeMap<String, u64>,
    /// How many frames each VLAN had. Frames without a tag are not counted.
    pub vlans: BTreeMap<u16, u64>,
    /// What looked wrong, and how often. Frames that the capture cut short are not counted.
    pub malformed: BTreeMap<String, u64>,
    /// What happened.
    pub events: Vec<Event>,
    /// Everybody who sent something.
    pub senders: Vec<Sender>,
}

/// Collects what frames say.
#[derive(Debug)]
pub struct Survey {
    medium: Medium,
    /// The time of the frame that came first.
    first: Option<SystemTime>,
    /// The earliest and the latest time. They are not those of the first and the last frame if a clock was set,
    /// or files were merged.
    range: Option<(SystemTime, SystemTime)>,
    frames: u64,
    cut_short: u64,
    left_out: LeftOut,
    bridges: BTreeMap<Mac, Bridge>,
    topology_change_notices: u64,
    senders: BTreeMap<Mac, SenderState>,
    routers: BTreeMap<(Mac, Option<IpAddr>), Router>,
    dhcp_servers: BTreeMap<Ipv4Addr, DhcpServerView>,
    protocols: BTreeMap<String, u64>,
    vlans: BTreeMap<u16, u64>,
    malformed: BTreeMap<String, u64>,
    events: Vec<Event>,
}

/// Times at which something was seen.
#[derive(Debug, Clone)]
struct Times {
    count: u64,
    first: SystemTime,
    last: SystemTime,
    shortest: Option<Duration>,
    longest: Option<Duration>,
    /// The first intervals, to find out which one is typical.
    intervals: Vec<Duration>,
}

impl Times {
    const fn new(time: SystemTime) -> Self {
        Self {
            count: 1,
            first: time,
            last: time,
            shortest: None,
            longest: None,
            intervals: Vec::new(),
        }
    }

    fn add(&mut self, time: SystemTime) {
        self.count += 1;
        // Clocks can be set back.
        if let Ok(interval) = time.duration_since(self.last) {
            self.shortest = Some(self.shortest.map_or(interval, |it| it.min(interval)));
            self.longest = Some(self.longest.map_or(interval, |it| it.max(interval)));
            if self.intervals.len() < MOST_INTERVALS {
                self.intervals.push(interval);
            }
        }
        self.last = time;
    }

    fn cadence(&self) -> Cadence {
        let mut sorted = self.intervals.clone();
        sorted.sort_unstable();
        let seconds = |interval: Option<Duration>| interval.map(|it| it.as_secs_f64());
        Cadence {
            count: self.count,
            first_unix_time: unix_time(self.first),
            last_unix_time: unix_time(self.last),
            shortest_seconds: seconds(self.shortest),
            typical_seconds: seconds(sorted.get(sorted.len() / 2).copied()),
            longest_seconds: seconds(self.longest),
        }
    }
}

#[derive(Debug)]
struct Bridge {
    bridge: Option<BridgeId>,
    priorities: BTreeSet<u16>,
    sources: BTreeSet<Mac>,
    last: ConfigBpdu,
    ports: BTreeSet<u16>,
    times: Times,
    roots: Vec<RootPeriod>,
    root_changes: u64,
    topology_changes: u64,
    topology_change_bpdus: u64,
}

impl Bridge {
    fn view(self) -> BridgeView {
        BridgeView {
            bridge: self.bridge,
            priorities: self.priorities,
            sources: self.sources,
            version: self.last.version,
            ports: self.ports,
            role: self.last.role,
            forwarding: self.last.forwarding,
            hello_seconds: self.last.hello.as_secs_f64(),
            max_age_seconds: self.last.max_age.as_secs_f64(),
            forward_delay_seconds: self.last.forward_delay.as_secs_f64(),
            bpdus: self.times.cadence(),
            roots: self.roots,
            root_changes: self.root_changes,
            topology_changes: self.topology_changes,
            topology_change_bpdus: self.topology_change_bpdus,
        }
    }
}

#[derive(Debug)]
struct SenderState {
    vendor: Option<&'static str>,
    is_google: bool,
    evidence: Evidence,
    addresses: BTreeSet<IpAddr>,
    signals: BTreeMap<String, Times>,
    offers: BTreeMap<String, BTreeSet<u16>>,
    asks_for: BTreeSet<String>,
    servers: BTreeSet<String>,
    probe_clock_offset_seconds: Option<f64>,
    left_out: u64,
}

impl SenderState {
    fn new(mac: Mac) -> Self {
        Self {
            vendor: mac.vendor(),
            is_google: mac.is_google(),
            evidence: Evidence::default(),
            addresses: BTreeSet::new(),
            signals: BTreeMap::new(),
            offers: BTreeMap::new(),
            asks_for: BTreeSet::new(),
            servers: BTreeSet::new(),
            probe_clock_offset_seconds: None,
            left_out: 0,
        }
    }

    fn view(&self, mac: Mac) -> Sender {
        Sender {
            mac,
            vendor: self.vendor,
            evidence: self.evidence,
            addresses: self.addresses.clone(),
            signals: self
                .signals
                .iter()
                .map(|(name, times)| (name.clone(), times.cadence()))
                .collect(),
            offers: self.offers.clone(),
            asks_for: self.asks_for.clone(),
            servers: self.servers.clone(),
            probe_clock_offset_seconds: self.probe_clock_offset_seconds,
        }
    }

    fn signal(&mut self, name: String, time: SystemTime) {
        if let Some(times) = self.signals.get_mut(&name) {
            times.add(time);
        } else if self.signals.len() < MOST_PER_SENDER {
            self.signals.insert(name, Times::new(time));
        } else {
            self.left_out += 1;
        }
    }

    fn address(&mut self, address: IpAddr) {
        if !address.is_unspecified() {
            insert_limited(&mut self.addresses, address, &mut self.left_out);
        }
    }
}

#[derive(Debug)]
struct Router {
    last: RouterAd,
    longest_lifetime_seconds: u16,
    times: Times,
}

impl Survey {
    /// A survey without frames.
    #[must_use]
    pub fn new(medium: Medium) -> Self {
        Self {
            medium,
            first: None,
            range: None,
            frames: 0,
            cut_short: 0,
            left_out: LeftOut::default(),
            bridges: BTreeMap::new(),
            topology_change_notices: 0,
            senders: BTreeMap::new(),
            routers: BTreeMap::new(),
            dhcp_servers: BTreeMap::new(),
            protocols: BTreeMap::new(),
            vlans: BTreeMap::new(),
            malformed: BTreeMap::new(),
            events: Vec::new(),
        }
    }

    /// Adds a frame. Returns what happened with it.
    pub fn add(&mut self, frame: &Frame<'_>) -> Vec<Event> {
        self.frames += 1;
        self.first.get_or_insert(frame.time);
        let (earliest, latest) = self.range.unwrap_or((frame.time, frame.time));
        self.range = Some((earliest.min(frame.time), latest.max(frame.time)));
        if frame.is_cut_short() {
            self.cut_short += 1;
        }
        let decoded = match frame.decode() {
            Ok(decoded) => decoded,
            Err(error) => {
                self.count_malformed(frame, error.protocol, error.why);
                return Vec::new();
            }
        };
        count(
            &mut self.protocols,
            &decoded.message.protocol(),
            MOST_PROTOCOLS,
        );
        if let Some(vlan) = decoded.vlan {
            *self.vlans.entry(vlan).or_default() += 1;
        }
        let mut happened = Vec::new();
        let known = self.senders.contains_key(&decoded.source);
        if !known && self.senders.len() >= MOST_SENDERS {
            self.left_out.frames_of_senders += 1;
        } else {
            self.add_to_sender(frame, &decoded, &mut happened);
        }
        match &decoded.message {
            Message::Bpdu(Bpdu::Config(bpdu)) => {
                self.add_bpdu(frame.time, decoded.source, bpdu, &mut happened);
            }
            Message::Bpdu(Bpdu::TopologyChange) => {
                self.topology_change_notices += 1;
                happened.push(EventKind::TopologyChangeNotice {
                    source: decoded.source,
                });
            }
            Message::RouterAd(ad) => self.add_router(frame.time, &decoded, ad, &mut happened),
            Message::Dhcp(dhcp) => self.add_dhcp_answer(&decoded, dhcp, &mut happened),
            Message::Mdns(dns) if !dns.is_complete => {
                self.count_malformed(frame, "mDNS", "a record is wrong or cut off");
            }
            Message::Malformed(malformed) => {
                self.count_malformed(frame, malformed.protocol, malformed.why);
            }
            _ => {}
        }
        let seconds = self.seconds_since_first(frame.time);
        let happened: Vec<_> = happened
            .into_iter()
            .map(|kind| Event { seconds, kind })
            .collect();
        let room = MOST_EVENTS.saturating_sub(self.events.len());
        self.events.extend(happened.iter().take(room).cloned());
        self.left_out.events += happened.len().saturating_sub(room) as u64;
        happened
    }

    /// Ends the survey.
    #[must_use]
    pub fn finish(self, end: End) -> Report {
        let seconds = end.seconds.unwrap_or_else(|| {
            self.range
                .map_or(0.0, |(earliest, latest)| signed_seconds(earliest, latest))
        });
        let units = self.units();
        let sender_details = self.senders.values().map(|sender| sender.left_out).sum();
        Report {
            medium: self.medium,
            start_unix_time: self.range.map(|(earliest, _)| unix_time(earliest)),
            seconds,
            end,
            frames: self.frames,
            cut_short: self.cut_short,
            left_out: LeftOut {
                sender_details,
                ..self.left_out
            },
            topology_change_notices: self.topology_change_notices,
            units,
            senders: self
                .senders
                .iter()
                .map(|(mac, sender)| sender.view(*mac))
                .collect(),
            bridges: self.bridges.into_values().map(Bridge::view).collect(),
            routers: self
                .routers
                .into_iter()
                .map(|((mac, address), router)| RouterView {
                    mac,
                    vendor: mac.vendor(),
                    address,
                    last: router.last,
                    longest_lifetime_seconds: router.longest_lifetime_seconds,
                    advertisements: router.times.cadence(),
                })
                .collect(),
            dhcp_servers: self.dhcp_servers.into_values().collect(),
            protocols: self.protocols,
            vlans: self.vlans,
            malformed: self.malformed,
            events: self.events,
        }
    }

    fn seconds_since_first(&self, time: SystemTime) -> f64 {
        self.first.map_or(0.0, |first| signed_seconds(first, time))
    }

    /// Frames that were cut short are bound to look wrong.
    fn count_malformed(&mut self, frame: &Frame<'_>, protocol: &str, why: &str) {
        if !frame.is_cut_short() {
            let what = format!("{protocol}: {why}");
            count(&mut self.malformed, &what, MOST_PROTOCOLS);
        }
    }

    fn add_to_sender(
        &mut self,
        frame: &Frame<'_>,
        decoded: &Decoded,
        happened: &mut Vec<EventKind>,
    ) {
        let source = decoded.source;
        let sender = self
            .senders
            .entry(source)
            .or_insert_with(|| SenderState::new(source));
        let was_unit = sender.evidence.is_any();
        sender.signal(signal_name(&decoded.message), frame.time);
        // Frames for single devices can come from far away, through a router.
        if decoded.destination.is_group()
            && let Some(address) = decoded.source_ip
        {
            sender.address(address);
        }
        match &decoded.message {
            Message::Bpdu(_) => sender.evidence.bpdu |= sender.is_google,
            Message::Arp(arp) if arp.sender_mac == source => sender.address(arp.sender.into()),
            Message::Dhcp(dhcp) => add_dhcp_probe(sender, dhcp, frame.time),
            Message::Mdns(dns) => add_services(sender, dns),
            Message::Ssdp(ssdp) => add_ssdp(sender, ssdp),
            _ => {}
        }
        if !was_unit && sender.evidence.is_any() {
            let by = if sender.evidence.bpdu {
                "its BPDUs"
            } else if sender.evidence.dhcp_probe {
                "its DHCP probes"
            } else {
                "its gateway announcements"
            };
            happened.push(EventKind::UnitSeen { source, by });
        }
    }

    fn add_bpdu(
        &mut self,
        time: SystemTime,
        source: Mac,
        bpdu: &ConfigBpdu,
        happened: &mut Vec<EventKind>,
    ) {
        // The priority is left out, as Nest units change theirs.
        let key = bpdu.bridge.map_or(source, |bridge| bridge.mac);
        if !self.bridges.contains_key(&key) && self.bridges.len() >= MOST_BRIDGES {
            self.left_out.bpdus_of_bridges += 1;
            return;
        }
        let period = RootPeriod {
            root: bpdu.root,
            cost: bpdu.root_path_cost,
            first_unix_time: unix_time(time),
            last_unix_time: unix_time(time),
            bpdus: 1,
        };
        let mut is_new = false;
        let bridge = self.bridges.entry(key).or_insert_with(|| {
            is_new = true;
            Bridge {
                bridge: bpdu.bridge,
                priorities: BTreeSet::new(),
                sources: BTreeSet::new(),
                last: bpdu.clone(),
                ports: BTreeSet::new(),
                times: Times::new(time),
                roots: vec![period.clone()],
                root_changes: 0,
                topology_changes: 0,
                topology_change_bpdus: 0,
            }
        });
        if is_new {
            happened.push(EventKind::BridgeSeen {
                source,
                bridge: bpdu.bridge,
                root: bpdu.root,
                cost: bpdu.root_path_cost,
            });
        } else {
            bridge.times.add(time);
            match bridge.roots.last_mut() {
                Some(last) if last.root == period.root && last.cost == period.cost => {
                    last.last_unix_time = period.last_unix_time;
                    last.bpdus += 1;
                }
                _ => {
                    if bridge.last.root != period.root {
                        bridge.root_changes += 1;
                    }
                    happened.push(EventKind::RootChanged {
                        source,
                        from: bridge.last.root,
                        to: period.root,
                        cost: period.cost,
                    });
                    // Keeps the last one.
                    if bridge.roots.len() >= MOST_ROOTS {
                        bridge.roots.pop();
                        self.left_out.root_periods += 1;
                    }
                    bridge.roots.push(period);
                }
            }
        }
        if bpdu.topology_change {
            bridge.topology_change_bpdus += 1;
            if is_new || !bridge.last.topology_change {
                bridge.topology_changes += 1;
                happened.push(EventKind::TopologyChange { source });
            }
        }
        let left_out = &mut self.left_out.device_details;
        insert_limited(&mut bridge.sources, source, left_out);
        insert_limited(&mut bridge.ports, bpdu.port, left_out);
        if let Some(id) = bpdu.bridge {
            insert_limited(&mut bridge.priorities, id.priority, left_out);
            bridge.bridge = Some(id);
        }
        bridge.last = bpdu.clone();
    }

    fn add_router(
        &mut self,
        time: SystemTime,
        decoded: &Decoded,
        ad: &RouterAd,
        happened: &mut Vec<EventKind>,
    ) {
        let key = (decoded.source, decoded.source_ip);
        if let Some(router) = self.routers.get_mut(&key) {
            router.times.add(time);
            router.longest_lifetime_seconds =
                router.longest_lifetime_seconds.max(ad.lifetime_seconds);
            router.last = ad.clone();
        } else if self.routers.len() < MOST_BRIDGES {
            happened.push(EventKind::RouterSeen {
                source: decoded.source,
                address: decoded.source_ip,
                lifetime_seconds: ad.lifetime_seconds,
            });
            let router = Router {
                last: ad.clone(),
                longest_lifetime_seconds: ad.lifetime_seconds,
                times: Times::new(time),
            };
            self.routers.insert(key, router);
        } else {
            self.left_out.advertisements_of_routers += 1;
        }
    }

    fn add_dhcp_answer(&mut self, decoded: &Decoded, dhcp: &Dhcp, happened: &mut Vec<EventKind>) {
        if !dhcp.is_from_server() {
            return;
        }
        let address = dhcp.server.or(match decoded.source_ip {
            Some(IpAddr::V4(address)) => Some(address),
            _ => None,
        });
        let Some(address) = address else {
            return;
        };
        let source = decoded.source;
        if !self.dhcp_servers.contains_key(&address) {
            if self.dhcp_servers.len() >= MOST_BRIDGES {
                self.left_out.answers_of_dhcp_servers += 1;
                return;
            }
            happened.push(EventKind::DhcpServerSeen { source, address });
        }
        let server = self
            .dhcp_servers
            .entry(address)
            .or_insert_with(|| DhcpServerView {
                address,
                senders: BTreeSet::new(),
                answers: 0,
            });
        server.answers += 1;
        insert_limited(
            &mut server.senders,
            source,
            &mut self.left_out.device_details,
        );
    }

    /// Groups senders into units. A leaf sends BPDUs from another address than its IP packets, and both are
    /// in its BPDUs.
    fn units(&self) -> Vec<SeenUnit> {
        let mut main = BTreeMap::new();
        for (bridge, state) in &self.bridges {
            for source in &state.sources {
                if source.is_google() && bridge.is_google() {
                    main.insert(*source, *bridge);
                    main.insert(*bridge, *bridge);
                }
            }
        }
        for (mac, sender) in &self.senders {
            if sender.evidence.is_any() {
                main.entry(*mac).or_insert(*mac);
            }
        }
        let mut units: BTreeMap<Mac, SeenUnit> = BTreeMap::new();
        for (mac, main) in main {
            let Some(sender) = self.senders.get(&mac) else {
                continue;
            };
            let unit = units.entry(main).or_insert_with(|| SeenUnit {
                mac: main,
                evidence: Evidence::default(),
                senders: Vec::new(),
            });
            unit.evidence.merge(sender.evidence);
            unit.senders.push(sender.view(mac));
        }
        units.into_values().collect()
    }
}

/// What a message is counted as, for its sender.
fn signal_name(message: &Message) -> String {
    match message {
        Message::Bpdu(Bpdu::Config(_)) => "STP".to_owned(),
        Message::Bpdu(Bpdu::TopologyChange) => "STP topology change notice".to_owned(),
        Message::Arp(arp) => arp.purpose().to_owned(),
        Message::Dhcp(dhcp) => dhcp.purpose().to_owned(),
        Message::Mdns(dns) if dns.is_response => "mDNS answer".to_owned(),
        Message::Mdns(_) => "mDNS question".to_owned(),
        // A burst has a message for each target.
        Message::Ssdp(ssdp) => ssdp.purpose(),
        other => other.protocol().into_owned(),
    }
}

fn add_dhcp_probe(sender: &mut SenderState, dhcp: &Dhcp, time: SystemTime) {
    if let Some(clock) = dhcp.probe_clock() {
        sender.evidence.dhcp_probe = true;
        sender.probe_clock_offset_seconds = Some(signed_seconds(time, clock));
    }
}

fn add_services(sender: &mut SenderState, dns: &DnsMessage) {
    for offer in dns.offers() {
        if sender.offers.len() < MOST_PER_SENDER || sender.offers.contains_key(&offer.service) {
            let ports = sender.offers.entry(offer.service).or_default();
            if let Some(port) = offer.port {
                insert_limited(ports, port, &mut sender.left_out);
            }
        } else {
            sender.left_out += 1;
        }
    }
    for service in dns.asks_for() {
        insert_limited(&mut sender.asks_for, service, &mut sender.left_out);
    }
}

fn add_ssdp(sender: &mut SenderState, ssdp: &Ssdp) {
    let Some(server) = &ssdp.server else {
        return;
    };
    insert_limited(&mut sender.servers, server.clone(), &mut sender.left_out);
    let is_gateway = server.contains("MiniUPnPd")
        || ssdp
            .target
            .as_deref()
            .is_some_and(|target| target.contains("InternetGatewayDevice"));
    if sender.is_google && is_gateway && ssdp.kind != SsdpKind::Search {
        sender.evidence.gateway = true;
    }
}

fn insert_limited<T: Ord>(set: &mut BTreeSet<T>, value: T, left_out: &mut u64) {
    if set.len() < MOST_PER_SENDER {
        set.insert(value);
    } else if !set.contains(&value) {
        *left_out += 1;
    }
}

fn count(counts: &mut BTreeMap<String, u64>, name: &str, limit: usize) {
    if let Some(count) = counts.get_mut(name) {
        *count += 1;
    } else {
        let name = if counts.len() < limit { name } else { "others" };
        *counts.entry(name.to_owned()).or_default() += 1;
    }
}

/// Seconds since 1970.
fn unix_time(time: SystemTime) -> f64 {
    signed_seconds(UNIX_EPOCH, time)
}

/// The seconds from `from` to `to`. Negative if `to` comes first.
fn signed_seconds(from: SystemTime, to: SystemTime) -> f64 {
    match to.duration_since(from) {
        Ok(since) => since.as_secs_f64(),
        Err(error) => -error.duration().as_secs_f64(),
    }
}
