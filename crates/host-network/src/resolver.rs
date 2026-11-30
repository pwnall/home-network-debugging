//! DNS settings and name lookups, through systemd-resolved and Avahi.
//!
//! * systemd-resolved has DNS servers for the whole system and for each network adapter. [`Resolver::state`]
//!   reads them, and [`Resolver::lookup`] looks up a name in the way that most programs do.
//! * avahi-daemon finds names and services of the local network through mDNS. On many systems, the mDNS of
//!   systemd-resolved is off, and only [`Resolver::lookup_mdns`] finds names that end in `.local`.
//!
//! Nothing here needs privileges, and nothing starts a service that does not run.
//!
//! systemd-resolved does not tell when most of its properties change, so the property cache of [`zbus`] would
//! keep old values. Each [`Resolver::state`] reads all of them anew.
//!
//! A message bus has limits for each connection. dbus-daemon refuses calls when 128 others wait for their
//! answers, even if the caller gave up on those. So there are never many calls at once, and no calls whose
//! answers would come too late.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::time::Duration;

use futures_util::future::{join3, ready, try_join};
use futures_util::{Stream, StreamExt, stream};
use nix::net::if_::{if_indextoname, if_nameindex};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::time::{Instant, timeout, timeout_at};
use zbus::message::Type as MessageType;
use zbus::proxy::MethodFlags;
use zbus::{Connection, DBusError, MatchRule, MessageStream, OwnedObjectPath, OwnedVariant};

use crate::error::{Error, Result, dbus_name};

const RESOLVED: &str = "systemd-resolved";
const RESOLVED_NAME: &str = "org.freedesktop.resolve1";
const MANAGER_PATH: &str = "/org/freedesktop/resolve1";
const MANAGER: &str = "org.freedesktop.resolve1.Manager";
const LINK: &str = "org.freedesktop.resolve1.Link";
const NO_SUCH_LINK: &str = "org.freedesktop.resolve1.NoSuchLink";

const AVAHI: &str = "avahi-daemon";
const AVAHI_NAME: &str = "org.freedesktop.Avahi";
const SERVICE_TYPE_BROWSER: &str = "org.freedesktop.Avahi.ServiceTypeBrowser";
const SERVICE_BROWSER: &str = "org.freedesktop.Avahi.ServiceBrowser";

/// How long a service can take to answer, unless told otherwise. systemd-resolved tries for up to two minutes
/// when DNS servers do not answer. Avahi gives up after five seconds.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);

const LONGEST_BROWSE: Duration = Duration::from_secs(3600);

/// How many things are done at once. Each of them waits for the answer to one call at a time. The message bus
/// allows 128 such calls and 512 match rules, and Avahi 1024 browsers and other objects.
const RESOLVES_AT_ONCE: usize = 48;
const BROWSERS_AT_ONCE: usize = 64;
const LINKS_AT_ONCE: usize = 32;

/// No domain name is longer, not even with escapes. A bus closes connections that send much too long texts.
const LONGEST_NAME: usize = 1024;

/// Why something is missing when the time is up.
const OUT_OF_TIME: &str = "there was not enough time to find all";
const OUT_OF_TIME_TO_RESOLVE: &str = "there was not enough time to ask for all addresses";

/// The loopback adapter always has this index. It has no DNS servers of its own.
const LOOPBACK_INDEX: u32 = 1;

/// A flag of systemd-resolved for lookups: do not answer from the cache.
const NO_CACHE: u64 = 1 << 12;
/// Flags of systemd-resolved for answers.
const AUTHENTICATED: u64 = 1 << 9;
const CONFIDENTIAL: u64 = 1 << 18;
/// The flags that name protocols. They come first.
const PROTOCOLS: u64 = 0b1_1111;
const SOURCES: [(u64, Source); 6] = [
    (1 << 19, Source::Synthetic),
    (1 << 20, Source::Cache),
    (1 << 21, Source::Zone),
    (1 << 22, Source::TrustAnchor),
    (1 << 23, Source::Network),
    (1 << 27, Source::Hook),
];

/// Any adapter, IP protocol or kind of address, for Avahi.
const AVAHI_ANY: i32 = -1;
const AVAHI_IPV4: i32 = 0;
const AVAHI_IPV6: i32 = 1;
/// A flag of Avahi for lookups: use mDNS even if the name does not end in `.local`.
const AVAHI_USE_MULTICAST: u32 = 2;
/// Flags of Avahi for answers.
const AVAHI_CACHED: u32 = 1;
const AVAHI_WIDE_AREA: u32 = 2;
const AVAHI_LOCAL: u32 = 8;
const AVAHI_STATIC: u32 = 32;

/// Defines a setting that systemd-resolved sends as text.
macro_rules! setting {
    (
        $(#[$doc:meta])*
        $name:ident { $($(#[$variant_doc:meta])* $variant:ident = $text:literal,)+ }
    ) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
        #[serde(rename_all = "snake_case")]
        #[non_exhaustive]
        pub enum $name {
            $($(#[$variant_doc])* $variant,)+
            /// Something that this library does not know.
            #[serde(untagged)]
            Other(String),
        }

        impl From<String> for $name {
            fn from(text: String) -> Self {
                match text.as_str() {
                    $($text => Self::$variant,)+
                    _ => Self::Other(text),
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(match self {
                    $(Self::$variant => $text,)+
                    Self::Other(text) => text,
                })
            }
        }
    };
}

setting! {
    /// How `/etc/resolv.conf` is managed. Programs that do not use the name service of the C library follow it.
    ResolvConfMode {
        /// It names the DNS servers of systemd-resolved. Programs ask them directly.
        Uplink = "uplink",
        /// It names the local DNS server of systemd-resolved.
        Stub = "stub",
        /// It always names the local DNS server of systemd-resolved, and no search domains.
        Static = "static",
        /// There is no such file.
        Missing = "missing",
        /// Something else writes it. systemd-resolved uses the servers in it.
        Foreign = "foreign",
    }
}

setting! {
    /// How LLMNR or mDNS is used.
    Support {
        /// For lookups and to make this computer's name known.
        Yes = "yes",
        /// Not at all.
        No = "no",
        /// Only for lookups.
        Resolve = "resolve",
    }
}

setting! {
    /// How DNSSEC is used.
    DnssecMode {
        /// Answers must be valid.
        Yes = "yes",
        /// Answers are not checked.
        No = "no",
        /// Answers are checked if the DNS server supports it.
        AllowDowngrade = "allow-downgrade",
    }
}

setting! {
    /// How DNS over TLS is used.
    DnsOverTls {
        /// Always.
        Yes = "yes",
        /// Never.
        No = "no",
        /// If the DNS server supports it.
        Opportunistic = "opportunistic",
    }
}

setting! {
    /// Which protocols the local DNS server of systemd-resolved listens to.
    StubListener {
        /// UDP and TCP.
        Yes = "yes",
        /// There is no local DNS server.
        No = "no",
        /// Only UDP.
        Udp = "udp",
        /// Only TCP.
        Tcp = "tcp",
    }
}

/// A way to look up names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Protocol {
    /// Ordinary DNS.
    Dns,
    /// LLMNR over IPv4.
    LlmnrIpv4,
    /// LLMNR over IPv6.
    LlmnrIpv6,
    /// mDNS over IPv4.
    MdnsIpv4,
    /// mDNS over IPv6.
    MdnsIpv6,
    /// The bit of a protocol that this library does not know.
    Unknown(u32),
}

impl Protocol {
    /// The protocols in a bit mask of systemd-resolved.
    fn in_mask(mask: u64) -> Vec<Self> {
        (0..u64::BITS)
            .filter(|bit| mask & (1 << bit) != 0)
            .map(|bit| match bit {
                0 => Self::Dns,
                1 => Self::LlmnrIpv4,
                2 => Self::LlmnrIpv6,
                3 => Self::MdnsIpv4,
                4 => Self::MdnsIpv6,
                other => Self::Unknown(other),
            })
            .collect()
    }
}

/// Where (a part of) an answer came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Source {
    /// Made up locally, such as the addresses of `localhost`, or read from `/etc/hosts`.
    Synthetic,
    /// Earlier answers.
    Cache,
    /// What this computer tells others through LLMNR or mDNS.
    Zone,
    /// A DNSSEC trust anchor.
    TrustAnchor,
    /// The network.
    Network,
    /// A program that systemd-resolved asks.
    Hook,
}

/// The kind of an IP address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    /// IPv4.
    Ipv4,
    /// IPv6.
    Ipv6,
}

impl Family {
    const fn for_resolved(family: Option<Self>) -> i32 {
        match family {
            None => libc::AF_UNSPEC,
            Some(Self::Ipv4) => libc::AF_INET,
            Some(Self::Ipv6) => libc::AF_INET6,
        }
    }

    const fn for_avahi(family: Option<Self>) -> i32 {
        match family {
            None => AVAHI_ANY,
            Some(Self::Ipv4) => AVAHI_IPV4,
            Some(Self::Ipv6) => AVAHI_IPV6,
        }
    }

    const fn from_avahi(protocol: i32) -> Option<Self> {
        match protocol {
            AVAHI_IPV4 => Some(Self::Ipv4),
            AVAHI_IPV6 => Some(Self::Ipv6),
            _ => None,
        }
    }
}

/// A DNS server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DnsServer {
    /// Its address.
    pub address: IpAddr,
    /// Its port, if it is not the usual one.
    pub port: Option<u16>,
    /// The name that its TLS certificate must have.
    pub name: Option<String>,
}

impl fmt::Display for DnsServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.address, self.port) {
            (address, None) => write!(f, "{address}")?,
            (IpAddr::V4(address), Some(port)) => write!(f, "{address}:{port}")?,
            (IpAddr::V6(address), Some(port)) => write!(f, "[{address}]:{port}")?,
        }
        if let Some(name) = &self.name {
            write!(f, "#{name}")?;
        }
        Ok(())
    }
}

/// A domain whose names are looked up in a certain place.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SearchDomain {
    /// The domain. `.` stands for all names.
    pub name: String,
    /// Whether it is only used to choose an adapter, and not to complete names that have no dots.
    pub route_only: bool,
}

/// DNS settings and state that are not about one adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GlobalDns {
    /// The DNS servers. Those that can only be reached through a certain adapter (`fe80::1%eth0`) are left
    /// out, because systemd-resolved does not tell them from the adapter's own.
    pub servers: Vec<DnsServer>,
    /// The DNS servers that are used if there are no others at all.
    pub fallback_servers: Vec<DnsServer>,
    /// The one of `servers` or `fallback_servers` that is in use.
    pub current_server: Option<DnsServer>,
    /// The domains that are looked up with `servers`.
    pub domains: Vec<SearchDomain>,
    /// How LLMNR is used at most. Adapters can use it less.
    pub llmnr: Option<Support>,
    /// How mDNS is used at most. Adapters can use it less.
    pub mdns: Option<Support>,
    /// How DNSSEC is used, unless an adapter has another setting.
    pub dnssec: Option<DnssecMode>,
    /// Whether DNSSEC is on, and no DNS server is known not to support it.
    pub dnssec_supported: Option<bool>,
    /// How DNS over TLS is used, unless an adapter has another setting.
    pub dns_over_tls: Option<DnsOverTls>,
    /// Which protocols the local DNS server listens to.
    pub stub_listener: Option<StubListener>,
    /// The name of this computer in LLMNR and mDNS.
    pub hostname: Option<String>,
}

/// DNS settings and state of a network adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinkDns {
    /// The kernel's number for the adapter.
    pub index: u32,
    /// The name of the adapter.
    pub interface: Option<String>,
    /// The DNS servers.
    pub servers: Vec<DnsServer>,
    /// The DNS server that is in use. It changes when a server does not answer.
    pub current_server: Option<DnsServer>,
    /// The domains that are looked up through this adapter.
    pub domains: Vec<SearchDomain>,
    /// Whether names that are in no adapter's domains are looked up through this adapter.
    pub default_route: Option<bool>,
    /// What is actually used on this adapter. Empty without a connection.
    pub scopes: Vec<Protocol>,
    /// How mDNS is set up. `scopes` tell whether the adapter can do it, too.
    pub mdns: Option<Support>,
    /// How LLMNR is set up. `scopes` tell whether the adapter can do it, too.
    pub llmnr: Option<Support>,
    /// How DNSSEC is used.
    pub dnssec: Option<DnssecMode>,
    /// Whether DNSSEC is on, and the DNS server is not known not to support it.
    pub dnssec_supported: Option<bool>,
    /// How DNS over TLS is used.
    pub dns_over_tls: Option<DnsOverTls>,
}

/// What systemd-resolved did since it started. Counters can be reset by an administrator.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DnsStatistics {
    /// Requests without an answer so far.
    pub transactions_in_progress: Option<u64>,
    /// All requests. A lookup can need several.
    pub transactions: Option<u64>,
    /// Answers in the cache, including those that a name does not exist.
    pub cache_entries: Option<u64>,
    /// How often the cache had an answer.
    pub cache_hits: Option<u64>,
    /// How often the cache had no answer.
    pub cache_misses: Option<u64>,
    /// Answers with a valid signature.
    pub dnssec_secure: Option<u64>,
    /// Answers that rightfully have no signature.
    pub dnssec_insecure: Option<u64>,
    /// Answers that are probably forged.
    pub dnssec_bogus: Option<u64>,
    /// Answers that could not be checked.
    pub dnssec_indeterminate: Option<u64>,
}

/// The DNS settings and state of this computer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DnsState {
    /// How `/etc/resolv.conf` is managed.
    pub mode: Option<ResolvConfMode>,
    /// What is not about one adapter.
    pub global: GlobalDns,
    /// The adapters, without the loopback adapter.
    pub links: Vec<LinkDns>,
    /// What was done so far.
    pub statistics: DnsStatistics,
    /// Parts that could not be read, and why.
    pub unread: Vec<String>,
}

/// An address of a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct LookupAddress {
    /// The address.
    pub address: IpAddr,
    /// The adapter that it was found through. Link-local addresses only work there.
    pub interface_index: Option<u32>,
}

/// How a name was found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LookupPath {
    /// The protocols that the answer was found with, be it now or before it was cached.
    pub protocols: Vec<Protocol>,
    /// Where the answer came from. Empty if the service did not tell.
    pub sources: Vec<Source>,
}

/// A successful lookup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Lookup {
    /// The name that has the addresses. It differs from the wanted name if that is an alias, was completed
    /// with a search domain, or is an address.
    pub name: String,
    /// The addresses. Never empty.
    pub addresses: Vec<LookupAddress>,
    /// How it was found.
    pub how: LookupPath,
    /// Whether DNSSEC proves the answer, or it was made by this computer.
    pub authenticated: bool,
    /// Whether nobody on the network could read the request and its answer.
    pub confidential: bool,
    /// How long it took, in milliseconds.
    pub took_ms: u64,
    /// Parts of the answer that could not be read, and why.
    pub unread: Vec<String>,
}

/// Why a lookup failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum LookupErrorKind {
    /// The name does not exist.
    NoSuchName,
    /// The name exists, but has no address of the wanted kind.
    NoAddress,
    /// No DNS server is known for the name, or for the adapter.
    NoServers,
    /// Nobody answered. With mDNS, this is also the only sign that a name does not exist.
    Timeout,
    /// There is no network, or it went away.
    NetworkDown,
    /// The DNS server refused, or failed itself. The D-Bus name ends with its response code.
    ServerError,
    /// The answer is not usable.
    InvalidAnswer,
    /// The answer is not properly signed.
    DnssecFailed,
    /// There is no adapter with this index.
    NoSuchInterface,
    /// The name cannot be looked up.
    InvalidName,
    /// The service that does lookups does not run.
    NotRunning,
    /// This user cannot do lookups.
    Denied,
    /// Something else.
    Other,
}

impl LookupErrorKind {
    fn of(error: &zbus::Error) -> Self {
        if let zbus::Error::InputOutput(error) = error
            && error.kind() == io::ErrorKind::TimedOut
        {
            return Self::Timeout;
        }
        if not_running(error) {
            return Self::NotRunning;
        }
        dbus_name(error).map_or(Self::Other, |name| Self::of_dbus_name(&name))
    }

    fn of_dbus_name(name: &str) -> Self {
        if let Some(name) = name.strip_prefix("org.freedesktop.resolve1.") {
            return match name {
                "DnsError.NXDOMAIN" => Self::NoSuchName,
                "NoSuchRR" => Self::NoAddress,
                "NoNameServers" => Self::NoServers,
                "NetworkDown" | "Aborted" => Self::NetworkDown,
                "InvalidReply" | "CNameLoop" => Self::InvalidAnswer,
                "DnssecFailed" | "NoTrustAnchor" => Self::DnssecFailed,
                "NoSuchLink" => Self::NoSuchInterface,
                _ if name.starts_with("DnsError.") => Self::ServerError,
                _ => Self::Other,
            };
        }
        if let Some(name) = name.strip_prefix("org.freedesktop.Avahi.") {
            return match name {
                "NotFoundError" | "DNSNXDOMAIN" => Self::NoSuchName,
                "TimeoutError" => Self::Timeout,
                "NoNetworkError" => Self::NetworkDown,
                "InvalidInterfaceError" => Self::NoSuchInterface,
                "InvalidHostNameError" | "InvalidDomainNameError" => Self::InvalidName,
                "InvalidPacketError" => Self::InvalidAnswer,
                _ if name.starts_with("DNS") => Self::ServerError,
                _ => Self::Other,
            };
        }
        // systemd-resolved passes errors of the kernel on.
        if let Some(name) = name.strip_prefix("System.Error.") {
            return match name {
                "ENETDOWN" | "ENETUNREACH" | "EHOSTDOWN" | "EHOSTUNREACH" | "ENONET" => {
                    Self::NetworkDown
                }
                _ => Self::Other,
            };
        }
        match name.strip_prefix("org.freedesktop.DBus.Error.") {
            Some("Timeout" | "TimedOut" | "NoReply") => Self::Timeout,
            Some("InvalidArgs") => Self::InvalidName,
            Some("AccessDenied" | "InteractiveAuthorizationRequired") => Self::Denied,
            _ => Self::Other,
        }
    }
}

/// A failed lookup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, thiserror::Error)]
#[error("cannot look up {name:?}: {message}")]
pub struct LookupError {
    /// The wanted name.
    pub name: String,
    /// What went wrong.
    pub kind: LookupErrorKind,
    /// The D-Bus name of the error, such as `org.freedesktop.resolve1.DnsError.NXDOMAIN`. `None` if the error
    /// does not come from a service.
    pub dbus_error: Option<String>,
    /// The error in words.
    pub message: String,
    /// How long it took, in milliseconds.
    pub took_ms: u64,
}

/// How a lookup ends.
pub type LookupResult = std::result::Result<Lookup, LookupError>;

/// A service that a device of the local network offers through mDNS.
///
/// A service that is found in several ways is listed several times.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct MdnsService {
    /// Its type, such as `_ipp._tcp`.
    pub service_type: String,
    /// Its name.
    pub name: String,
    /// The domain of its type and name. Almost always `local`.
    pub domain: String,
    /// The adapter that it was found through.
    pub interface_index: Option<u32>,
    /// The name of this adapter.
    pub interface: Option<String>,
    /// The IP protocol that it was found with. Its address can be of another kind.
    pub family: Option<Family>,
    /// Whether this computer offers it.
    pub local: bool,
    /// The name of the device. `None` if the device did not tell in time, or is gone.
    pub host: Option<String>,
    /// One of the addresses of the device.
    pub address: Option<IpAddr>,
    /// The port of the service.
    pub port: Option<u16>,
}

/// The services of the local network.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct MdnsBrowse {
    /// The services, in the order of their types and names.
    pub services: Vec<MdnsService>,
    /// Parts that could not be read, and why.
    pub unread: Vec<String>,
}

/// Looks up names, and reads how that is done.
///
/// Must be used in a Tokio runtime.
#[derive(Debug, Clone)]
pub struct Resolver {
    connection: Connection,
    timeout: Duration,
}

impl Resolver {
    /// Connects to the system bus.
    ///
    /// # Errors
    ///
    /// When there is no system bus. Whether the services run is only known when they are used.
    pub async fn connect() -> Result<Self> {
        let connection = limited(DEFAULT_TIMEOUT, Connection::system())
            .await
            .map_err(|error| Error::service("D-Bus", "connect to the system bus", error))?;
        Ok(Self::from_connection(connection))
    }

    /// Uses an existing connection, to the system bus or to something that offers the same services.
    pub fn from_connection(connection: Connection) -> Self {
        Self {
            connection,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Sets how long a service can take for an answer. Initially 15 seconds.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Reads the DNS settings and state of systemd-resolved. DNS delegates, which exist since version 258 and
    /// must be set up by hand, are left out.
    ///
    /// # Errors
    ///
    /// When systemd-resolved does not run, or does not answer. Parts that cannot be read are left out and
    /// listed in [`DnsState::unread`].
    pub async fn state(&self) -> Result<DnsState> {
        self.state_of(&interfaces()?).await
    }

    async fn state_of(&self, interfaces: &[(u32, String)]) -> Result<DnsState> {
        let mut unread = Vec::new();
        let manager = self
            .properties(MANAGER_PATH, MANAGER)
            .await
            .map_err(|error| failed(RESOLVED, "read the DNS settings", error))?;
        let mut manager = PropertyReader::new("global", manager, &mut unread);
        let mode = manager.setting("ResolvConfMode");
        let mut global = manager.global();
        let statistics = manager.statistics();
        let reads: Vec<_> = interfaces
            .iter()
            .map(|(index, _)| self.link_properties(*index))
            .collect();
        let all_values: Vec<_> = stream::iter(reads).buffered(LINKS_AT_ONCE).collect().await;
        let mut links = Vec::new();
        for ((index, name), values) in interfaces.iter().zip(all_values) {
            match values {
                Ok(Some(values)) => {
                    links.push(PropertyReader::new(name, values, &mut unread).link(*index, name));
                }
                Ok(None) => {}
                Err(error) => unread.push(format!("{name}: {}", describe(&error))),
            }
        }
        global.forget_servers_of(&links);
        Ok(DnsState {
            mode,
            global,
            links,
            statistics,
            unread,
        })
    }

    /// `None` if systemd-resolved does not know the adapter (yet, or any more).
    async fn link_properties(&self, index: u32) -> zbus::Result<Option<PropertyValues>> {
        let Ok(index) = i32::try_from(index) else {
            return Ok(None);
        };
        let manager = ManagerProxy::new(&self.connection).await?;
        let path = match limited(self.timeout, manager.get_link(index)).await {
            Err(error) if dbus_name(&error).as_deref() == Some(NO_SUCH_LINK) => return Ok(None),
            path => path?,
        };
        self.properties(path.as_str(), LINK).await.map(Some)
    }

    async fn properties(&self, path: &str, interface: &str) -> zbus::Result<PropertyValues> {
        let object = PropertiesProxy::builder(&self.connection)
            .destination(RESOLVED_NAME)
            .path(path)
            .build()
            .await?;
        limited(self.timeout, object.get_all(interface)).await
    }

    /// Looks up the addresses of a name, like most programs do.
    ///
    /// The answer can come from the cache of systemd-resolved, or be made up locally. `interface_index` limits
    /// the lookup to the DNS servers and the local network of an adapter. All protocols that suit the name
    /// are used. Without a `family`, kinds of addresses that this computer does not have itself are left out.
    ///
    /// # Errors
    ///
    /// When the name has no addresses, or nobody could be asked.
    pub async fn lookup(
        &self,
        name: &str,
        interface_index: Option<u32>,
        family: Option<Family>,
    ) -> LookupResult {
        self.ask_resolved(name, interface_index, family, 0).await
    }

    /// Looks up the addresses of a name without the cache of systemd-resolved, to find out whether its DNS
    /// servers work. Names that are known locally are still not asked for. [`LookupPath::sources`] tell.
    ///
    /// # Errors
    ///
    /// When the name has no addresses, or nobody could be asked.
    pub async fn lookup_uncached(
        &self,
        name: &str,
        interface_index: Option<u32>,
        family: Option<Family>,
    ) -> LookupResult {
        self.ask_resolved(name, interface_index, family, NO_CACHE)
            .await
    }

    async fn ask_resolved(
        &self,
        name: &str,
        interface_index: Option<u32>,
        family: Option<Family>,
        flags: u64,
    ) -> LookupResult {
        let attempt = Attempt::start(name)?;
        let index = attempt.signed_index(interface_index, 0)?;
        let family = Family::for_resolved(family);
        let answer = async {
            let manager = ManagerProxy::new(&self.connection).await?;
            manager.resolve_hostname(index, name, family, flags).await
        };
        match limited(self.timeout, answer).await {
            Ok(answer) => attempt.resolved_answer(answer),
            Err(error) => Err(attempt.failed(&error)),
        }
    }

    /// Looks up an address of a name through mDNS, with Avahi.
    ///
    /// `.local` is added to a name without dots. mDNS is also used for names outside of `.local`. The answer
    /// has one address. Without a `family`, it is the one that comes first. Adapters that Avahi is told to
    /// ignore find nothing.
    ///
    /// # Errors
    ///
    /// When nobody has the name, or avahi-daemon does not run.
    pub async fn lookup_mdns(
        &self,
        name: &str,
        interface_index: Option<u32>,
        family: Option<Family>,
    ) -> LookupResult {
        let attempt = Attempt::start(name)?;
        let index = attempt.signed_index(interface_index, AVAHI_ANY)?;
        let family = Family::for_avahi(family);
        let full_name = if name.contains('.') {
            name.to_owned()
        } else {
            format!("{name}.local")
        };
        let answer = async {
            let avahi = AvahiProxy::new(&self.connection).await?;
            avahi
                .resolve_host_name(index, AVAHI_ANY, &full_name, family, AVAHI_USE_MULTICAST)
                .await
        };
        match limited(self.timeout, answer).await {
            Ok(answer) => attempt.avahi_answer(answer),
            Err(error) => Err(attempt.failed(&error)),
        }
    }

    /// Finds the services that devices of the local network offer through mDNS, with Avahi.
    ///
    /// Takes `limit` at most, and usually much less. A few seconds are needed to find anything. Services that
    /// go away meanwhile are kept.
    ///
    /// # Errors
    ///
    /// When avahi-daemon does not run or is older than version 0.8. Parts that cannot be read, or not in time,
    /// are left out and listed in [`MdnsBrowse::unread`].
    pub async fn browse_mdns(&self, limit: Duration) -> Result<MdnsBrowse> {
        let deadline = Instant::now() + limit.min(LONGEST_BROWSE);
        let (types_sender, types) = unbounded_channel();
        let (services_sender, services) = unbounded_channel();
        let find_types = async move {
            let avahi = AvahiProxy::new(&self.connection).await?;
            let prepare = async move {
                avahi
                    .service_type_browser_prepare(AVAHI_ANY, AVAHI_ANY, "", 0)
                    .await
            };
            self.browse(SERVICE_TYPE_BROWSER, prepare, &types_sender, deadline)
                .await
        };
        // Each step works with what the one before found so far, and ends soon after it.
        let find_services = async move {
            unique(types, FoundType::identity)
                .map(|found| self.browse_type(found, &services_sender, deadline))
                .buffer_unordered(BROWSERS_AT_ONCE)
                .concat()
                .await
        };
        let resolve = unique(services, FoundService::identity)
            .map(|found| self.resolve_service(found, deadline))
            .buffer_unordered(RESOLVES_AT_ONCE)
            .unzip();
        let (types, unread_types, resolved) = join3(find_types, find_services, resolve).await;
        let (mut services, unresolved): (Vec<_>, Vec<_>) = resolved;

        let mut unread: Vec<_> = types
            .map_err(|error| failed(AVAHI, "browse the services", error))?
            .into_iter()
            .map(|why| format!("the service types: {why}"))
            .chain(unread_types)
            .chain(unresolved.into_iter().flatten())
            .collect();
        services.sort_unstable();
        unread.sort_unstable();
        unread.dedup();
        Ok(MdnsBrowse { services, unread })
    }

    /// Finds the services of a type. Returns what cannot be read.
    async fn browse_type(
        &self,
        found: FoundType,
        services: &UnboundedSender<FoundService>,
        deadline: Instant,
    ) -> Vec<String> {
        let (service_type, domain) = found.identity();
        let browse = async {
            let avahi = AvahiProxy::new(&self.connection).await?;
            let prepare = async move {
                avahi
                    .service_browser_prepare(AVAHI_ANY, AVAHI_ANY, &service_type, &domain, 0)
                    .await
            };
            self.browse(SERVICE_BROWSER, prepare, services, deadline)
                .await
        };
        let unread = browse.await.unwrap_or_else(|error| vec![describe(&error)]);
        unread
            .into_iter()
            .map(|why| format!("{}: {why}", printable(&found.service_type)))
            .collect()
    }

    /// Listens to a browser until it has told all that Avahi knows soon, or the time is up. Returns what cannot
    /// be read.
    async fn browse<T>(
        &self,
        interface: &'static str,
        prepare: impl Future<Output = zbus::Result<OwnedObjectPath>> + Send + 'static,
        items: &UnboundedSender<T>,
        deadline: Instant,
    ) -> zbus::Result<Vec<String>>
    where
        T: DeserializeOwned + zbus::Type,
    {
        let open = limited(self.timeout, self.open_browser(interface, prepare));
        let Some(opened) = before(deadline, open).await else {
            return Ok(vec![OUT_OF_TIME.to_owned()]);
        };
        let (signals, browser) = opened?;

        // The answer to the start is stuck behind signals that nobody reads, so both are waited for at once.
        let mut unread = Vec::new();
        let start = limited(self.timeout, browser.call("Start", MethodFlags::empty()));
        let listen = listen(signals, items, &mut unread);
        match before(deadline, try_join(start, listen)).await {
            Some(ended) => {
                ended?;
            }
            None => unread.push(OUT_OF_TIME.to_owned()),
        }
        Ok(unread)
    }

    /// Makes a browser that is not started yet, and receives its signals.
    ///
    /// When this is given up, another task still waits for Avahi, and frees the browser. Nobody else would know
    /// about it. The same goes for the match rule at the message bus.
    async fn open_browser(
        &self,
        interface: &'static str,
        prepare: impl Future<Output = zbus::Result<OwnedObjectPath>> + Send + 'static,
    ) -> zbus::Result<(MessageStream, Browser)> {
        let connection = self.connection.clone();
        let open = async move {
            let browser = Browser {
                path: prepare.await?,
                connection,
                interface,
            };
            Ok((browser.signals().await?, browser))
        };
        let limit = self.timeout.max(DEFAULT_TIMEOUT);
        let opened = tokio::spawn(limited(limit, open)).await;
        opened.unwrap_or_else(|error| Err(zbus::Error::Failure(error.to_string())))
    }

    /// Finds the address of a service. Also returns why it is missing, unless the device just does not answer.
    async fn resolve_service(
        &self,
        found: FoundService,
        deadline: Instant,
    ) -> (MdnsService, Option<String>) {
        let ask = async {
            let avahi = AvahiProxy::new(&self.connection).await?;
            avahi
                .resolve_service(
                    found.interface,
                    found.protocol,
                    &found.name,
                    &found.service_type,
                    &found.domain,
                    AVAHI_ANY,
                    0,
                )
                .await
        };
        let answer = before(deadline, limited(self.timeout, ask)).await;
        let why = why_unresolved(&found, answer.as_ref());
        let answer = answer.and_then(zbus::Result::ok);
        let interface_index = positive_index(found.interface);
        let service = MdnsService {
            service_type: found.service_type,
            name: found.name,
            domain: found.domain,
            interface_index,
            interface: interface_index.and_then(interface_name),
            family: Family::from_avahi(found.protocol),
            local: found.flags & AVAHI_LOCAL != 0,
            address: answer
                .as_ref()
                .and_then(|answer| answer.address.parse().ok()),
            port: answer.as_ref().map(|answer| answer.port),
            host: answer.map(|answer| answer.host),
        };
        (service, why)
    }

    /// Makes systemd-resolved forget the answers that it got so far. **This is a change**, although a harmless
    /// one: the next lookups take longer.
    ///
    /// # Errors
    ///
    /// When systemd-resolved does not run, or refuses.
    pub async fn flush_caches(&self) -> Result<()> {
        let flush = async {
            let manager = ManagerProxy::new(&self.connection).await?;
            manager.flush_caches().await
        };
        limited(self.timeout, flush)
            .await
            .map_err(|error| failed(RESOLVED, "flush the caches", error))
    }
}

#[zbus::proxy(
    interface = "org.freedesktop.resolve1.Manager",
    default_service = "org.freedesktop.resolve1",
    default_path = "/org/freedesktop/resolve1"
)]
trait Manager {
    #[zbus(no_autostart)]
    fn get_link(&self, index: i32) -> zbus::Result<OwnedObjectPath>;

    #[zbus(no_autostart)]
    fn resolve_hostname(
        &self,
        index: i32,
        name: &str,
        family: i32,
        flags: u64,
    ) -> zbus::Result<ResolvedAnswer>;

    #[zbus(no_autostart)]
    fn flush_caches(&self) -> zbus::Result<()>;
}

/// The proxy of [`zbus::fdo`] would start a service that does not run.
#[zbus::proxy(interface = "org.freedesktop.DBus.Properties", assume_defaults = false)]
trait Properties {
    #[zbus(no_autostart)]
    fn get_all(&self, interface: &str) -> zbus::Result<PropertyValues>;
}

/// The second version of Avahi's interface has browsers that do nothing until they are started, so that no
/// signals are lost.
#[zbus::proxy(
    interface = "org.freedesktop.Avahi.Server2",
    default_service = "org.freedesktop.Avahi",
    default_path = "/"
)]
trait Avahi {
    #[zbus(no_autostart)]
    fn resolve_host_name(
        &self,
        interface: i32,
        protocol: i32,
        name: &str,
        address_protocol: i32,
        flags: u32,
    ) -> zbus::Result<AvahiHost>;

    #[zbus(no_autostart)]
    #[allow(clippy::too_many_arguments)]
    fn resolve_service(
        &self,
        interface: i32,
        protocol: i32,
        name: &str,
        service_type: &str,
        domain: &str,
        address_protocol: i32,
        flags: u32,
    ) -> zbus::Result<AvahiService>;

    #[zbus(no_autostart)]
    fn service_type_browser_prepare(
        &self,
        interface: i32,
        protocol: i32,
        domain: &str,
        flags: u32,
    ) -> zbus::Result<OwnedObjectPath>;

    #[zbus(no_autostart)]
    fn service_browser_prepare(
        &self,
        interface: i32,
        protocol: i32,
        service_type: &str,
        domain: &str,
        flags: u32,
    ) -> zbus::Result<OwnedObjectPath>;
}

/// The properties of an object, and their names.
type PropertyValues = HashMap<String, OwnedVariant>;
/// An address of a lookup of systemd-resolved.
type ResolvedAddress = (i32, i32, Vec<u8>);
/// Addresses, name, and flags.
type ResolvedAnswer = (Vec<ResolvedAddress>, String, u64);
/// A DNS server of an adapter: family, address, port, and name.
type LinkServer = (i32, Vec<u8>, u16, String);
/// The same for the whole system, with the index of an adapter first.
type ManagerServer = (i32, i32, Vec<u8>, u16, String);

#[derive(Debug, serde::Deserialize, zbus::Type)]
#[cfg_attr(test, derive(Serialize))]
struct AvahiHost {
    interface: i32,
    protocol: i32,
    name: String,
    _address_protocol: i32,
    address: String,
    flags: u32,
}

#[derive(Debug, serde::Deserialize, zbus::Type)]
#[cfg_attr(test, derive(Serialize))]
struct AvahiService {
    _interface: i32,
    _protocol: i32,
    _name: String,
    _service_type: String,
    _domain: String,
    host: String,
    _address_protocol: i32,
    address: String,
    port: u16,
    _texts: Vec<Vec<u8>>,
    _flags: u32,
}

#[derive(Debug, serde::Deserialize, zbus::Type)]
struct FoundType {
    _interface: i32,
    _protocol: i32,
    service_type: String,
    domain: String,
    _flags: u32,
}

#[derive(Debug, serde::Deserialize, zbus::Type)]
struct FoundService {
    interface: i32,
    protocol: i32,
    name: String,
    service_type: String,
    domain: String,
    flags: u32,
}

impl FoundType {
    fn identity(&self) -> (String, String) {
        (self.service_type.clone(), self.domain.clone())
    }
}

impl FoundService {
    /// The same service can be found with a type and with subtypes of it.
    fn identity(&self) -> (i32, i32, String, String, String) {
        (
            self.interface,
            self.protocol,
            self.name.clone(),
            self.service_type.clone(),
            self.domain.clone(),
        )
    }
}

/// Leaves out items that came before.
fn unique<T, K: Ord>(
    mut items: UnboundedReceiver<T>,
    identity: impl Fn(&T) -> K,
) -> impl Stream<Item = T> {
    let mut seen = BTreeSet::new();
    stream::poll_fn(move |context| items.poll_recv(context))
        .filter(move |item| ready(seen.insert(identity(item))))
}

/// Passes the items of a browser of Avahi on until it has told all that it knows.
async fn listen<T>(
    mut signals: MessageStream,
    items: &UnboundedSender<T>,
    unread: &mut Vec<String>,
) -> zbus::Result<()>
where
    T: DeserializeOwned + zbus::Type,
{
    while let Some(signal) = signals.next().await {
        let signal = signal?;
        let header = signal.header();
        match header.member().map(|member| member.as_str()) {
            Some("ItemNew") => match signal.body().deserialize() {
                // The receiver only goes away when everything is given up.
                Ok(item) => drop(items.send(item)),
                Err(error) => unread.push(describe(&error)),
            },
            Some("AllForNow") => return Ok(()),
            Some("Failure") => {
                let why = signal.body().deserialize();
                unread.push(why.unwrap_or_else(|error| describe(&error)));
                return Ok(());
            }
            _ => {}
        }
    }
    unread.push("the connection was closed".to_owned());
    Ok(())
}

/// Why a service has no address. `None` if it has one, or the device does not answer.
fn why_unresolved(
    found: &FoundService,
    answer: Option<&zbus::Result<AvahiService>>,
) -> Option<String> {
    let why = match answer {
        None => return Some(OUT_OF_TIME_TO_RESOLVE.to_owned()),
        Some(Ok(answer)) if answer.address.parse::<IpAddr>().is_ok() => return None,
        Some(Ok(answer)) => not_an_address(&answer.address),
        Some(Err(error)) if LookupErrorKind::of(error) == LookupErrorKind::Timeout => return None,
        Some(Err(error)) => describe(error),
    };
    let service_type = printable(&found.service_type);
    Some(format!("{service_type}: {:?}: {why}", found.name))
}

/// An object of Avahi. Avahi keeps it until it is freed, or the connection is closed.
#[derive(Debug)]
struct Browser {
    connection: Connection,
    interface: &'static str,
    path: OwnedObjectPath,
}

impl Browser {
    async fn signals(&self) -> zbus::Result<MessageStream> {
        let rule = MatchRule::builder()
            .msg_type(MessageType::Signal)
            .sender(AVAHI_NAME)
            .path(self.path.as_str())
            .interface(self.interface)
            .build()?;
        MessageStream::for_match_rule(rule, &self.connection, None).await
    }

    async fn call(&self, method: &'static str, flags: MethodFlags) -> zbus::Result<()> {
        call_browser(&self.connection, &self.path, self.interface, method, flags).await
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let (connection, path) = (self.connection.clone(), self.path.clone());
        let interface = self.interface;
        runtime.spawn(async move {
            let flags = MethodFlags::NO_REPLY_EXPECTED;
            let free = call_browser(&connection, &path, interface, "Free", flags);
            // Nothing can be done about a failure. Avahi frees the object when the connection is closed.
            let _ = timeout(DEFAULT_TIMEOUT, free).await;
        });
    }
}

async fn call_browser(
    connection: &Connection,
    path: &OwnedObjectPath,
    interface: &'static str,
    method: &'static str,
    flags: MethodFlags,
) -> zbus::Result<()> {
    let browser = zbus::Proxy::new(connection, AVAHI_NAME, path.as_str(), interface).await?;
    let flags = flags | MethodFlags::NO_AUTO_START;
    browser
        .call_with_flags::<_, _, ()>(method, flags, &())
        .await
        .map(|_| ())
}

impl GlobalDns {
    /// Forgets the servers that belong to an adapter. systemd-resolved lists them too, and those that run on
    /// this computer (such as `127.0.0.1`) look like they were not about an adapter.
    fn forget_servers_of(&mut self, links: &[LinkDns]) {
        let of_links = links.iter().flat_map(|link| &link.servers);
        for local in of_links.filter(|server| server.address.is_loopback()) {
            if let Some(position) = self.servers.iter().rposition(|server| server == local) {
                self.servers.remove(position);
            }
        }
    }
}

/// The properties of an object of systemd-resolved, read at once.
#[derive(Debug)]
struct PropertyReader<'a> {
    /// What they are about.
    of: String,
    values: PropertyValues,
    /// Gets what cannot be read.
    unread: &'a mut Vec<String>,
}

impl<'a> PropertyReader<'a> {
    fn new(of: &str, values: PropertyValues, unread: &'a mut Vec<String>) -> Self {
        Self {
            of: of.to_owned(),
            values,
            unread,
        }
    }

    fn global(&mut self) -> GlobalDns {
        GlobalDns {
            servers: self.global_servers("DNSEx"),
            fallback_servers: self.global_servers("FallbackDNSEx"),
            current_server: self
                .get("CurrentDNSServerEx")
                .and_then(|server| self.manager_server("CurrentDNSServerEx", server)),
            domains: self.global_domains(),
            llmnr: self.setting("LLMNR"),
            mdns: self.setting("MulticastDNS"),
            dnssec: self.setting("DNSSEC"),
            dnssec_supported: self.get("DNSSECSupported"),
            dns_over_tls: self.setting("DNSOverTLS"),
            stub_listener: self.setting("DNSStubListener"),
            hostname: self.get("LLMNRHostname"),
        }
    }

    fn statistics(&mut self) -> DnsStatistics {
        let transactions: Option<(u64, u64)> = self.get("TransactionStatistics");
        let cache: Option<(u64, u64, u64)> = self.get("CacheStatistics");
        let dnssec: Option<(u64, u64, u64, u64)> = self.get("DNSSECStatistics");
        DnsStatistics {
            transactions_in_progress: transactions.map(|counters| counters.0),
            transactions: transactions.map(|counters| counters.1),
            cache_entries: cache.map(|counters| counters.0),
            cache_hits: cache.map(|counters| counters.1),
            cache_misses: cache.map(|counters| counters.2),
            dnssec_secure: dnssec.map(|counters| counters.0),
            dnssec_insecure: dnssec.map(|counters| counters.1),
            dnssec_bogus: dnssec.map(|counters| counters.2),
            dnssec_indeterminate: dnssec.map(|counters| counters.3),
        }
    }

    fn link(&mut self, index: u32, name: &str) -> LinkDns {
        LinkDns {
            index,
            interface: Some(name.to_owned()),
            servers: self.link_servers(),
            current_server: self
                .get("CurrentDNSServerEx")
                .and_then(|server| self.link_server("CurrentDNSServerEx", server)),
            domains: self.link_domains(),
            default_route: self.get("DefaultRoute"),
            scopes: Protocol::in_mask(self.get("ScopesMask").unwrap_or(0)),
            mdns: self.setting("MulticastDNS"),
            llmnr: self.setting("LLMNR"),
            dnssec: self.setting("DNSSEC"),
            dnssec_supported: self.get("DNSSECSupported"),
            dns_over_tls: self.setting("DNSOverTLS"),
        }
    }

    /// The servers of the whole system. The property also has those of adapters, with the index of the adapter.
    /// Servers on this computer always have the index of the loopback adapter.
    fn global_servers(&mut self, property: &str) -> Vec<DnsServer> {
        let servers: Vec<ManagerServer> = self.get(property).unwrap_or_default();
        servers
            .into_iter()
            .filter(|server| [0, LOOPBACK_INDEX.cast_signed()].contains(&server.0))
            .filter_map(|server| self.manager_server(property, server))
            .collect()
    }

    fn link_servers(&mut self) -> Vec<DnsServer> {
        let servers: Vec<LinkServer> = self.get("DNSEx").unwrap_or_default();
        servers
            .into_iter()
            .filter_map(|server| self.link_server("DNSEx", server))
            .collect()
    }

    fn manager_server(&mut self, property: &str, server: ManagerServer) -> Option<DnsServer> {
        let (_, family, address, port, name) = server;
        self.link_server(property, (family, address, port, name))
    }

    /// `None` also stands for a property that has no server.
    fn link_server(&mut self, property: &str, server: LinkServer) -> Option<DnsServer> {
        let (family, bytes, port, name) = server;
        if family == libc::AF_UNSPEC && bytes.is_empty() {
            return None;
        }
        let Some(address) = parse_address(family, &bytes) else {
            let why = unknown_address(family, &bytes);
            self.unread.push(format!("{}: {property}: {why}", self.of));
            return None;
        };
        Some(DnsServer {
            address,
            port: Some(port).filter(|port| *port != 0),
            name: Some(name).filter(|name| !name.is_empty()),
        })
    }

    /// The domains of the whole system. The property also has those of adapters.
    fn global_domains(&mut self) -> Vec<SearchDomain> {
        let domains: Vec<(i32, String, bool)> = self.get("Domains").unwrap_or_default();
        domains
            .into_iter()
            .filter(|domain| domain.0 == 0)
            .map(|(_, name, route_only)| SearchDomain { name, route_only })
            .collect()
    }

    fn link_domains(&mut self) -> Vec<SearchDomain> {
        let domains: Vec<(String, bool)> = self.get("Domains").unwrap_or_default();
        domains
            .into_iter()
            .map(|(name, route_only)| SearchDomain { name, route_only })
            .collect()
    }

    fn setting<T: From<String>>(&mut self, property: &str) -> Option<T> {
        self.get::<String>(property).map(T::from)
    }

    fn get<T: TryFrom<OwnedVariant>>(&mut self, property: &str) -> Option<T> {
        let Some(value) = self.values.remove(property) else {
            self.unread
                .push(format!("{}: {property} is missing", self.of));
            return None;
        };
        let signature = value.value_signature().to_string();
        let value = T::try_from(value).ok();
        if value.is_none() {
            let why = format!("{}: {property} has the type {signature}", self.of);
            self.unread.push(why);
        }
        value
    }
}

/// A lookup while it is done.
#[derive(Debug)]
struct Attempt<'a> {
    name: &'a str,
    started: Instant,
}

impl<'a> Attempt<'a> {
    fn start(name: &'a str) -> std::result::Result<Self, LookupError> {
        let attempt = Self {
            name,
            started: Instant::now(),
        };
        // zbus would send these, and the bus would close the connection.
        let why = if name.len() > LONGEST_NAME {
            "the name is too long"
        } else if name.contains('\0') {
            "a name cannot have NUL characters"
        } else {
            return Ok(attempt);
        };
        Err(attempt.failure(LookupErrorKind::InvalidName, None, why.to_owned()))
    }

    fn took_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// An index as the services want it, or `any`. The services do not tell when there is no such adapter.
    fn signed_index(&self, index: Option<u32>, any: i32) -> std::result::Result<i32, LookupError> {
        let Some(index) = index else { return Ok(any) };
        let exists = if_nameindex().map_or(true, |all| {
            all.iter().any(|adapter| adapter.index() == index)
        });
        let signed = i32::try_from(index).ok().filter(|_| exists);
        signed.ok_or_else(|| {
            let message = format!("there is no network adapter with the index {index}");
            self.failure(LookupErrorKind::NoSuchInterface, None, message)
        })
    }

    fn failed(&self, error: &zbus::Error) -> LookupError {
        let kind = LookupErrorKind::of(error);
        self.failure(kind, dbus_name(error), describe(error))
    }

    fn failure(
        &self,
        kind: LookupErrorKind,
        dbus_error: Option<String>,
        message: String,
    ) -> LookupError {
        LookupError {
            name: self.name.to_owned(),
            kind,
            dbus_error,
            message,
            took_ms: self.took_ms(),
        }
    }

    fn resolved_answer(&self, answer: ResolvedAnswer) -> LookupResult {
        let (raw_addresses, name, flags) = answer;
        let mut addresses = Vec::new();
        let mut unread = Vec::new();
        for (index, family, bytes) in raw_addresses {
            match parse_address(family, &bytes) {
                Some(address) => addresses.push(LookupAddress {
                    address,
                    interface_index: positive_index(index),
                }),
                None => unread.push(unknown_address(family, &bytes)),
            }
        }
        if addresses.is_empty() {
            let message = format!("the answer has no known addresses. {}", unread.join(". "));
            let kind = LookupErrorKind::InvalidAnswer;
            return Err(self.failure(kind, None, message.trim_end().to_owned()));
        }
        let sources = SOURCES.iter().filter(|(flag, _)| flags & flag != 0);
        Ok(Lookup {
            name,
            addresses,
            how: LookupPath {
                protocols: Protocol::in_mask(flags & PROTOCOLS),
                sources: sources.map(|(_, source)| *source).collect(),
            },
            authenticated: flags & AUTHENTICATED != 0,
            confidential: flags & CONFIDENTIAL != 0,
            took_ms: self.took_ms(),
            unread,
        })
    }

    fn avahi_answer(&self, answer: AvahiHost) -> LookupResult {
        let Ok(address) = answer.address.parse() else {
            let message = not_an_address(&answer.address);
            return Err(self.failure(LookupErrorKind::InvalidAnswer, None, message));
        };
        let protocol = if answer.flags & AVAHI_WIDE_AREA != 0 {
            Some(Protocol::Dns)
        } else {
            Family::from_avahi(answer.protocol).map(|family| match family {
                Family::Ipv4 => Protocol::MdnsIpv4,
                Family::Ipv6 => Protocol::MdnsIpv6,
            })
        };
        let source = if answer.flags & (AVAHI_LOCAL | AVAHI_STATIC) != 0 {
            Source::Zone
        } else if answer.flags & AVAHI_CACHED != 0 {
            Source::Cache
        } else {
            Source::Network
        };
        Ok(Lookup {
            name: answer.name,
            addresses: vec![LookupAddress {
                address,
                interface_index: positive_index(answer.interface),
            }],
            how: LookupPath {
                protocols: protocol.into_iter().collect(),
                sources: vec![source],
            },
            authenticated: answer.flags & AVAHI_LOCAL != 0,
            confidential: answer.flags & AVAHI_LOCAL != 0,
            took_ms: self.took_ms(),
            unread: Vec::new(),
        })
    }
}

/// The network adapters, without the loopback adapter.
fn interfaces() -> Result<Vec<(u32, String)>> {
    let interfaces = if_nameindex()
        .map_err(|error| Error::kernel("list the network adapters", io::Error::from(error)))?;
    let mut interfaces: Vec<_> = interfaces
        .iter()
        .map(|interface| {
            let name = interface.name().to_string_lossy().into_owned();
            (interface.index(), name)
        })
        .filter(|(index, _)| *index != LOOPBACK_INDEX)
        .collect();
    interfaces.sort_unstable();
    Ok(interfaces)
}

/// `None` if there is no such adapter (any more). [`if_indextoname`] then succeeds without a name.
fn interface_name(index: u32) -> Option<String> {
    let name = if_indextoname(index).ok()?;
    Some(name.to_string_lossy().into_owned()).filter(|name| !name.is_empty())
}

/// The services use zero and negative numbers when an adapter does not matter.
fn positive_index(index: i32) -> Option<u32> {
    u32::try_from(index).ok().filter(|index| *index > 0)
}

fn parse_address(family: i32, bytes: &[u8]) -> Option<IpAddr> {
    match family {
        libc::AF_INET => <[u8; 4]>::try_from(bytes).ok().map(IpAddr::from),
        libc::AF_INET6 => <[u8; 16]>::try_from(bytes).ok().map(IpAddr::from),
        _ => None,
    }
}

fn unknown_address(family: i32, bytes: &[u8]) -> String {
    let length = bytes.len();
    format!("there is an address of the unknown family {family} with {length} bytes")
}

fn not_an_address(text: &str) -> String {
    format!("{text:?} is not an address")
}

/// `None` if the time is up. A call is not even made then, although Tokio would start it.
async fn before<T>(deadline: Instant, call: impl Future<Output = T>) -> Option<T> {
    if Instant::now() >= deadline {
        return None;
    }
    timeout_at(deadline, call).await.ok()
}

async fn limited<T>(
    limit: Duration,
    call: impl Future<Output = zbus::Result<T>>,
) -> zbus::Result<T> {
    match timeout(limit, call).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "no answer in time").into()),
    }
}

fn failed(service: &'static str, what: &str, error: zbus::Error) -> Error {
    let what = if not_running(&error) {
        "it does not run"
    } else {
        what
    };
    Error::service(service, what, error)
}

/// Whether nobody has the name of the service. Which of the two errors it is depends on the bus daemon.
fn not_running(error: &zbus::Error) -> bool {
    use zbus::fdo::Error::{NameHasNoOwner, ServiceUnknown};
    matches!(error, zbus::Error::FDO(error)
        if matches!(**error, NameHasNoOwner(_) | ServiceUnknown(_)))
}

/// Without control characters, which would do strange things in a terminal. Parts of some texts come from the
/// network.
fn printable(text: &str) -> String {
    text.replace(char::is_control, "\u{fffd}")
}

/// An error in words, without its D-Bus name if there are other words.
fn describe(error: &zbus::Error) -> String {
    let text = match error {
        zbus::Error::MethodError(_, text, _) => text.as_deref(),
        zbus::Error::FDO(error) => error.description(),
        _ => None,
    };
    match text {
        Some(text) if !text.is_empty() => printable(text),
        _ => printable(&error.to_string()),
    }
}

/// The services are played by objects at the other end of a socket, without a bus.
#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;
    use std::result::Result;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    use serde_json::json;
    use tokio::sync::Notify;
    use zbus::connection::Builder;
    use zbus::object_server::SignalEmitter;
    use zbus::{Guid, ObjectServer, fdo, interface};

    use super::*;

    /// Longer than anything here takes, also on a busy computer.
    const LIMIT: Duration = Duration::from_secs(120);
    const LINK_PATH: &str = "/org/freedesktop/resolve1/link/_37";

    /// A resolver, and the other end of its connection, which must be kept.
    async fn connected(
        serve: impl FnOnce(Builder<'static>) -> Builder<'static>,
    ) -> (Resolver, Connection) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let client = Builder::unix_stream(ours).p2p().build();
        let service = Builder::unix_stream(theirs).server(Guid::generate()).p2p();
        let (client, service) = tokio::try_join!(client, serve(service).build()).unwrap();
        let resolver = Resolver::from_connection(client).with_timeout(LIMIT);
        (resolver, service)
    }

    async fn resolved() -> (Resolver, Connection) {
        connected(|service| {
            service
                .serve_at(MANAGER_PATH, FakeManager)
                .serve_at(LINK_PATH, FakeLink)
        })
        .await
    }

    #[derive(Debug, zbus::DBusError)]
    #[zbus(prefix = "org.freedesktop.resolve1")]
    enum FakeError {
        #[zbus(error)]
        Other(zbus::Error),
        NoSuchLink(String),
        NoNameServers(String),
        #[zbus(name = "DnsError.NXDOMAIN")]
        NxDomain(String),
        #[zbus(name = "DnsError.REFUSED")]
        Refused(String),
    }

    struct FakeManager;

    #[interface(name = "org.freedesktop.resolve1.Manager")]
    impl FakeManager {
        fn get_link(&self, index: i32) -> Result<OwnedObjectPath, FakeError> {
            match index {
                7 => Ok(OwnedObjectPath::try_from(LINK_PATH).unwrap()),
                8 => Ok(OwnedObjectPath::try_from("/gone").unwrap()),
                _ => Err(FakeError::NoSuchLink(format!("Link {index} not known"))),
            }
        }

        async fn resolve_hostname(
            &self,
            index: i32,
            name: &str,
            family: i32,
            flags: u64,
        ) -> Result<ResolvedAnswer, FakeError> {
            let v4 = (9, libc::AF_INET, vec![192, 0, 2, 1]);
            let v6 = (
                0,
                libc::AF_INET6,
                [&[0x20, 1, 0xd, 0xb8], &[0; 12][..]].concat(),
            );
            let odd = (9, 99, vec![1, 2, 3]);
            let network = 1 | 1 << 23;
            let (addresses, flags) = match name {
                "example.com" if flags == 0 => (vec![v4, v6], 1 | 1 << 20),
                "example.com" => (vec![v4], network | AUTHENTICATED | CONFIDENTIAL),
                "family.example.com" => match family {
                    libc::AF_INET => (vec![v4], network),
                    libc::AF_INET6 => (vec![v6], network),
                    _ => (vec![v6, v4], network),
                },
                "adapter.example.com" => {
                    (vec![(index, libc::AF_INET, vec![192, 0, 2, 2])], network)
                }
                "odd.example.com" => (vec![odd, v4], network),
                "odder.example.com" => (vec![odd], network),
                "refused.example.com" => {
                    // DNS servers can add texts.
                    let why = "refused: \x1b[2J".to_owned();
                    return Err(FakeError::Refused(why));
                }
                "adrift.example.com" => {
                    return Err(FakeError::NoNameServers("No servers".to_owned()));
                }
                "bad..example.com" => {
                    let why = "Invalid hostname".to_owned();
                    return Err(zbus::Error::from(fdo::Error::InvalidArgs(why)).into());
                }
                "slow.example.com" => std::future::pending().await,
                _ => return Err(FakeError::NxDomain(format!("Name '{name}' not found"))),
            };
            Ok((addresses, format!("www.{name}"), flags))
        }

        fn flush_caches(&self) {}

        #[zbus(property, name = "ResolvConfMode")]
        fn resolv_conf_mode(&self) -> &str {
            "stub"
        }

        #[zbus(property, name = "DNSEx")]
        fn dns_ex(&self) -> Vec<ManagerServer> {
            let (global, link) = (vec![192, 0, 2, 53], vec![198, 51, 100, 53]);
            // Servers on this computer have the index of the loopback adapter, also if an adapter has them.
            let (local, local_of_link) = (vec![127, 0, 0, 1], vec![127, 0, 0, 2]);
            vec![
                (0, libc::AF_INET, global, 853, "dns.example".to_owned()),
                (1, libc::AF_INET, local, 5353, String::new()),
                (1, libc::AF_INET, local_of_link.clone(), 0, String::new()),
                (7, libc::AF_INET, link, 0, String::new()),
                (1, libc::AF_INET, local_of_link, 0, String::new()),
            ]
        }

        #[zbus(property, name = "FallbackDNSEx")]
        fn fallback_dns_ex(&self) -> Vec<ManagerServer> {
            vec![(0, 99, vec![1, 2], 0, String::new())]
        }

        #[zbus(property, name = "CurrentDNSServerEx")]
        fn current_dns_server_ex(&self) -> ManagerServer {
            (0, libc::AF_UNSPEC, Vec::new(), 0, String::new())
        }

        #[zbus(property, name = "Domains")]
        fn domains(&self) -> Vec<(i32, &str, bool)> {
            vec![(0, "example.com", true), (7, "home.example", false)]
        }

        #[zbus(property, name = "LLMNR")]
        fn llmnr(&self) -> &str {
            "resolve"
        }

        #[zbus(property, name = "MulticastDNS")]
        fn multicast_dns(&self) -> &str {
            "sometimes"
        }

        #[zbus(property, name = "DNSSEC")]
        fn dnssec(&self) -> &str {
            "allow-downgrade"
        }

        #[zbus(property, name = "DNSSECSupported")]
        fn dnssec_supported(&self) -> bool {
            true
        }

        #[zbus(property, name = "DNSOverTLS")]
        fn dns_over_tls(&self) -> &str {
            "opportunistic"
        }

        #[zbus(property, name = "DNSStubListener")]
        fn dns_stub_listener(&self) -> &str {
            "udp"
        }

        #[zbus(property, name = "TransactionStatistics")]
        fn transaction_statistics(&self) -> (u64, u64) {
            (1, u64::MAX)
        }

        #[zbus(property, name = "CacheStatistics")]
        fn cache_statistics(&self) -> &str {
            "of another type"
        }
    }

    struct FakeLink;

    #[interface(name = "org.freedesktop.resolve1.Link")]
    impl FakeLink {
        #[zbus(property, name = "DNSEx")]
        fn dns_ex(&self) -> Vec<LinkServer> {
            let mut address = vec![0x20, 1, 0xd, 0xb8];
            address.resize(16, 0);
            vec![
                (libc::AF_INET6, address, 0, String::new()),
                (libc::AF_INET, vec![192, 0, 2, 53], 5353, String::new()),
                (libc::AF_INET, vec![127, 0, 0, 2], 0, String::new()),
            ]
        }

        #[zbus(property, name = "CurrentDNSServerEx")]
        fn current_dns_server_ex(&self) -> LinkServer {
            (libc::AF_INET, vec![192, 0, 2, 53], 5353, String::new())
        }

        #[zbus(property, name = "Domains")]
        fn domains(&self) -> Vec<(&str, bool)> {
            vec![("home.example", false), (".", true)]
        }

        #[zbus(property, name = "DefaultRoute")]
        fn default_route(&self) -> bool {
            true
        }

        #[zbus(property, name = "ScopesMask")]
        fn scopes_mask(&self) -> u64 {
            0b1001_1001
        }

        #[zbus(property, name = "LLMNR")]
        fn llmnr(&self) -> &str {
            "no"
        }

        #[zbus(property, name = "MulticastDNS")]
        fn multicast_dns(&self) -> &str {
            "yes"
        }

        #[zbus(property, name = "DNSSEC")]
        fn dnssec(&self) -> &str {
            "no"
        }

        #[zbus(property, name = "DNSOverTLS")]
        fn dns_over_tls(&self) -> &str {
            "no"
        }
    }

    fn server(address: &str, port: Option<u16>, name: Option<&str>) -> DnsServer {
        DnsServer {
            address: address.parse().unwrap(),
            port,
            name: name.map(str::to_owned),
        }
    }

    fn domain(name: &str, route_only: bool) -> SearchDomain {
        SearchDomain {
            name: name.to_owned(),
            route_only,
        }
    }

    #[tokio::test]
    async fn state_has_the_whole_system_and_adapters() {
        let (resolver, _service) = resolved().await;
        let interfaces = [(7, "wired0"), (8, "gone0"), (9, "new0"), (u32::MAX, "far0")];
        let interfaces = interfaces.map(|(index, name)| (index, name.to_owned()));
        let state = resolver.state_of(&interfaces).await.unwrap();

        assert_eq!(state.mode, Some(ResolvConfMode::Stub));
        assert_eq!(
            state.global,
            GlobalDns {
                servers: vec![
                    server("192.0.2.53", Some(853), Some("dns.example")),
                    server("127.0.0.1", Some(5353), None),
                    server("127.0.0.2", None, None),
                ],
                fallback_servers: Vec::new(),
                current_server: None,
                domains: vec![domain("example.com", true)],
                llmnr: Some(Support::Resolve),
                mdns: Some(Support::Other("sometimes".to_owned())),
                dnssec: Some(DnssecMode::AllowDowngrade),
                dnssec_supported: Some(true),
                dns_over_tls: Some(DnsOverTls::Opportunistic),
                stub_listener: Some(StubListener::Udp),
                hostname: None,
            }
        );
        assert_eq!(
            state.statistics,
            DnsStatistics {
                transactions_in_progress: Some(1),
                transactions: Some(u64::MAX),
                ..DnsStatistics::default()
            }
        );
        assert_eq!(
            state.links,
            [LinkDns {
                index: 7,
                interface: Some("wired0".to_owned()),
                servers: vec![
                    server("2001:db8::", None, None),
                    server("192.0.2.53", Some(5353), None),
                    server("127.0.0.2", None, None),
                ],
                current_server: Some(server("192.0.2.53", Some(5353), None)),
                domains: vec![domain("home.example", false), domain(".", true)],
                default_route: Some(true),
                scopes: vec![
                    Protocol::Dns,
                    Protocol::MdnsIpv4,
                    Protocol::MdnsIpv6,
                    Protocol::Unknown(7),
                ],
                mdns: Some(Support::Yes),
                llmnr: Some(Support::No),
                dnssec: Some(DnssecMode::No),
                dnssec_supported: None,
                dns_over_tls: Some(DnsOverTls::No),
            }]
        );
        let (last, unread) = state.unread.split_last().unwrap();
        assert_eq!(
            unread,
            [
                "global: FallbackDNSEx: there is an address of the unknown family 99 with 2 bytes",
                "global: LLMNRHostname is missing",
                "global: CacheStatistics has the type s",
                "global: DNSSECStatistics is missing",
                "wired0: DNSSECSupported is missing",
            ]
        );
        assert!(last.starts_with("gone0: "), "{last}");
    }

    #[tokio::test]
    async fn state_does_not_need_adapters() {
        let (resolver, _service) = resolved().await;
        let state = resolver.state_of(&[]).await.unwrap();
        assert!(state.links.is_empty());
        resolver.flush_caches().await.unwrap();
    }

    #[tokio::test]
    async fn lookups_tell_how_a_name_was_found() {
        let (resolver, _service) = resolved().await;
        let lookup = resolver.lookup("example.com", None, None).await.unwrap();
        assert_eq!(lookup.name, "www.example.com");
        assert_eq!(
            lookup.addresses,
            [
                LookupAddress {
                    address: "192.0.2.1".parse().unwrap(),
                    interface_index: Some(9),
                },
                LookupAddress {
                    address: "2001:db8::".parse().unwrap(),
                    interface_index: None,
                },
            ]
        );
        assert_eq!(lookup.how.protocols, [Protocol::Dns]);
        assert_eq!(lookup.how.sources, [Source::Cache]);
        assert!(!lookup.authenticated && !lookup.confidential);

        let lookup = resolver.lookup_uncached("example.com", None, None).await;
        let lookup = lookup.unwrap();
        assert_eq!(lookup.how.sources, [Source::Network]);
        assert!(lookup.authenticated && lookup.confidential);
        assert!(lookup.unread.is_empty());
    }

    #[tokio::test]
    async fn lookups_can_be_limited() {
        let (resolver, _service) = resolved().await;
        let addresses = async |name, index, family| {
            let lookup = resolver.lookup(name, index, family).await.unwrap();
            let addresses = lookup.addresses.iter();
            addresses
                .map(|found| (found.address.is_ipv4(), found.interface_index))
                .collect::<Vec<_>>()
        };
        let name = "family.example.com";
        let (v4, v6) = ((true, Some(9)), (false, None));
        assert_eq!(addresses(name, None, None).await, [v6, v4]);
        assert_eq!(addresses(name, None, Some(Family::Ipv4)).await, [v4]);
        assert_eq!(addresses(name, None, Some(Family::Ipv6)).await, [v6]);
        // The fake service answers with the index that it got.
        let name = "adapter.example.com";
        let lo = Some(LOOPBACK_INDEX);
        assert_eq!(addresses(name, lo, None).await, [(true, lo)]);
        assert_eq!(addresses(name, None, None).await, [(true, None)]);
    }

    #[tokio::test]
    async fn failed_lookups_tell_why() {
        let (resolver, _service) = resolved().await;
        let failure = async |name, index| {
            let error = resolver.lookup(name, index, None).await.unwrap_err();
            (error.kind, error.dbus_error)
        };
        let resolve1 = |name: &str| Some(format!("org.freedesktop.resolve1.{name}"));
        assert_eq!(
            failure("none.example.com", None).await,
            (LookupErrorKind::NoSuchName, resolve1("DnsError.NXDOMAIN"))
        );
        assert_eq!(
            failure("refused.example.com", None).await,
            (LookupErrorKind::ServerError, resolve1("DnsError.REFUSED"))
        );
        assert_eq!(
            failure("adrift.example.com", None).await,
            (LookupErrorKind::NoServers, resolve1("NoNameServers"))
        );
        let invalid = "org.freedesktop.DBus.Error.InvalidArgs".to_owned();
        assert_eq!(
            failure("bad..example.com", None).await,
            (LookupErrorKind::InvalidName, Some(invalid))
        );
        for index in [0, i32::MAX.unsigned_abs(), u32::MAX] {
            let failure = failure("example.com", Some(index)).await;
            assert_eq!(failure, (LookupErrorKind::NoSuchInterface, None));
        }

        let error = resolver.lookup("none.example.com", None, None).await;
        assert_eq!(
            error.unwrap_err().to_string(),
            r#"cannot look up "none.example.com": Name 'none.example.com' not found"#
        );
        let error = resolver.lookup("refused.example.com", None, None).await;
        assert_eq!(error.unwrap_err().message, "refused: \u{fffd}[2J");
    }

    #[tokio::test]
    async fn names_that_cannot_be_sent_are_not_sent() {
        let (resolver, _service) = resolved().await;
        let long = "a.".repeat(LONGEST_NAME);
        for name in ["nul\0.example.com", "\0", &long] {
            for error in [
                resolver.lookup(name, None, None).await,
                resolver.lookup_mdns(name, None, None).await,
            ] {
                let error = error.unwrap_err();
                assert_eq!(error.kind, LookupErrorKind::InvalidName);
                assert_eq!(error.dbus_error, None);
            }
        }
    }

    #[tokio::test]
    async fn unknown_addresses_are_not_lost() {
        let (resolver, _service) = resolved().await;
        let lookup = resolver.lookup("odd.example.com", None, None).await;
        let lookup = lookup.unwrap();
        assert_eq!(lookup.addresses.len(), 1);
        assert_eq!(
            lookup.unread,
            ["there is an address of the unknown family 99 with 3 bytes"]
        );
        let error = resolver.lookup("odder.example.com", None, None).await;
        let error = error.unwrap_err();
        assert_eq!(error.kind, LookupErrorKind::InvalidAnswer);
        assert!(error.message.contains("family 99"), "{}", error.message);
    }

    #[tokio::test]
    async fn silent_services_are_not_waited_for_forever() {
        let (resolver, _service) = resolved().await;
        let resolver = resolver.with_timeout(Duration::from_millis(50));
        let error = resolver.lookup("slow.example.com", None, None).await;
        let error = error.unwrap_err();
        assert_eq!(error.kind, LookupErrorKind::Timeout);
        assert!(error.took_ms >= 50);

        // Without any objects, calls are not even refused.
        let (resolver, _service) = connected(|service| service).await;
        let resolver = resolver.with_timeout(Duration::from_millis(50));
        assert!(resolver.state().await.is_err());
        assert!(resolver.browse_mdns(LIMIT).await.is_err());
    }

    #[tokio::test]
    async fn resolvers_can_be_used_in_other_tasks() {
        let (resolver, _service) = resolved().await;
        let task = tokio::spawn(async move {
            let found = resolver.state().await.is_ok()
                && resolver.lookup("example.com", None, None).await.is_ok();
            let found_mdns = resolver.lookup_mdns("device", None, None).await.is_ok()
                || resolver.browse_mdns(LIMIT).await.is_ok();
            (found, found_mdns)
        });
        // There is no Avahi.
        assert_eq!(task.await.unwrap(), (true, false));
    }

    #[tokio::test]
    async fn lost_connections_are_errors() {
        let (resolver, service) = resolved().await;
        service.close().await.unwrap();
        assert!(resolver.state().await.is_err());
        let error = resolver.lookup("example.com", None, None).await;
        assert_eq!(error.unwrap_err().kind, LookupErrorKind::Other);
    }

    /// What a fake Avahi did.
    #[derive(Default)]
    struct Log {
        made: AtomicU32,
        freed: AtomicU32,
        resolved: AtomicU32,
        /// How many calls wait for an answer, and how many did at most.
        waiting: AtomicU32,
        most_waiting: AtomicU32,
        /// Something happened that never ends by itself.
        stuck: Notify,
        /// Lets a slow browser be made.
        go_on: Notify,
    }

    impl Log {
        async fn all_freed(&self) {
            let freed = async {
                while self.freed.load(Ordering::Relaxed) < self.made.load(Ordering::Relaxed) {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            timeout(LIMIT, freed).await.unwrap();
        }

        /// Answers a call slowly.
        async fn wait(&self) {
            let waiting = 1 + self.waiting.fetch_add(1, Ordering::Relaxed);
            self.most_waiting.fetch_max(waiting, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(20)).await;
            self.waiting.fetch_sub(1, Ordering::Relaxed);
        }
    }

    #[derive(Clone)]
    struct FakeAvahi {
        types: Vec<String>,
        log: Arc<Log>,
    }

    impl FakeAvahi {
        /// Has services of several types.
        fn new(types: &[&str]) -> Self {
            Self {
                types: types.iter().copied().map(str::to_owned).collect(),
                log: Arc::default(),
            }
        }

        async fn connected(&self) -> (Resolver, Connection) {
            connected(|service| service.serve_at("/", self.clone())).await
        }

        fn next_path(&self, kind: &str) -> OwnedObjectPath {
            let number = self.log.made.fetch_add(1, Ordering::Relaxed);
            OwnedObjectPath::try_from(format!("/Client1/{kind}{number}")).unwrap()
        }
    }

    #[derive(Debug, zbus::DBusError)]
    #[zbus(prefix = "org.freedesktop.Avahi")]
    enum FakeAvahiError {
        #[zbus(error)]
        Other(zbus::Error),
        TimeoutError(String),
        TooManyObjectsError(String),
    }

    #[interface(name = "org.freedesktop.Avahi.Server2")]
    impl FakeAvahi {
        async fn service_type_browser_prepare(
            &self,
            _interface: i32,
            _protocol: i32,
            _domain: &str,
            _flags: u32,
            #[zbus(object_server)] server: &ObjectServer,
        ) -> fdo::Result<OwnedObjectPath> {
            let path = self.next_path("ServiceTypeBrowser");
            let browser = FakeTypeBrowser {
                types: self.types.clone(),
                log: self.log.clone(),
            };
            server.at(&path, browser).await?;
            Ok(path)
        }

        async fn service_browser_prepare(
            &self,
            _interface: i32,
            _protocol: i32,
            service_type: &str,
            domain: &str,
            _flags: u32,
            #[zbus(object_server)] server: &ObjectServer,
        ) -> fdo::Result<OwnedObjectPath> {
            assert_eq!(domain, "local");
            if service_type == "_slow._tcp" {
                self.log.stuck.notify_one();
                self.log.go_on.notified().await;
            } else if service_type.starts_with("_busy") {
                self.log.wait().await;
            }
            let path = self.next_path("ServiceBrowser");
            let browser = FakeServiceBrowser {
                service_type: service_type.to_owned(),
                log: self.log.clone(),
            };
            server.at(&path, browser).await?;
            Ok(path)
        }

        #[allow(clippy::too_many_arguments)]
        async fn resolve_service(
            &self,
            interface: i32,
            protocol: i32,
            name: &str,
            service_type: &str,
            domain: &str,
            address_protocol: i32,
            flags: u32,
        ) -> Result<AvahiService, FakeAvahiError> {
            assert_eq!((address_protocol, flags), (AVAHI_ANY, 0));
            self.log.resolved.fetch_add(1, Ordering::Relaxed);
            let address = match name {
                "Silent" => return Err(FakeAvahiError::TimeoutError("Timeout".to_owned())),
                "Refused" => {
                    let why = "Too many objects".to_owned();
                    return Err(FakeAvahiError::TooManyObjectsError(why));
                }
                name if name.starts_with("Hung") => std::future::pending().await,
                "Busy" => {
                    self.log.wait().await;
                    "192.0.2.9"
                }
                "Odd" => "not an address",
                _ => "192.0.2.9",
            };
            Ok(AvahiService {
                _interface: interface,
                _protocol: protocol,
                _name: name.to_owned(),
                _service_type: service_type.to_owned(),
                _domain: domain.to_owned(),
                host: "device.local".to_owned(),
                _address_protocol: 0,
                address: address.to_owned(),
                port: 631,
                _texts: vec![b"key=value".to_vec()],
                _flags: 4,
            })
        }

        async fn resolve_host_name(
            &self,
            interface: i32,
            protocol: i32,
            name: &str,
            address_protocol: i32,
            flags: u32,
        ) -> Result<AvahiHost, FakeAvahiError> {
            assert_eq!((protocol, flags), (AVAHI_ANY, AVAHI_USE_MULTICAST));
            let (address, flags) = match (name, address_protocol) {
                ("device.local", AVAHI_ANY | AVAHI_IPV4) => ("192.0.2.9", 4),
                ("device.local", AVAHI_IPV6) => ("fe80::9", 4 | AVAHI_CACHED),
                ("this.local", _) => ("192.0.2.1", 4 | AVAHI_CACHED | AVAHI_LOCAL),
                ("odd.local", _) => ("not an address", 4),
                ("wide.example.com", _) => ("192.0.2.2", AVAHI_WIDE_AREA),
                ("gone.local", _) => {
                    let gone = fdo::Error::NameHasNoOwner("Name does not exist".to_owned());
                    return Err(zbus::Error::from(gone).into());
                }
                _ => return Err(FakeAvahiError::TimeoutError("Timeout reached".to_owned())),
            };
            let protocol = i32::from(address.contains(':'));
            Ok(AvahiHost {
                interface: if interface == AVAHI_ANY { 2 } else { interface },
                protocol,
                name: name.to_owned(),
                _address_protocol: protocol,
                address: address.to_owned(),
                flags,
            })
        }
    }

    struct FakeTypeBrowser {
        types: Vec<String>,
        log: Arc<Log>,
    }

    #[interface(name = "org.freedesktop.Avahi.ServiceTypeBrowser")]
    impl FakeTypeBrowser {
        async fn start(
            &self,
            #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        ) -> fdo::Result<()> {
            for (interface, name) in (1..).zip(&self.types) {
                let item = (interface, 0, name, "local", 4_u32);
                emitter.emit(SERVICE_TYPE_BROWSER, "ItemNew", &item).await?;
            }
            for ignored in ["CacheExhausted", "SomethingNew", "AllForNow"] {
                emitter.emit(SERVICE_TYPE_BROWSER, ignored, &()).await?;
            }
            Ok(())
        }

        fn free(&self) {
            self.log.freed.fetch_add(1, Ordering::Relaxed);
        }
    }

    struct FakeServiceBrowser {
        service_type: String,
        log: Arc<Log>,
    }

    impl FakeServiceBrowser {
        fn names(&self) -> Vec<String> {
            match self.service_type.as_str() {
                "_ipp._tcp" => ["Silent", "Refused", "Printer", "Odd"]
                    .map(str::to_owned)
                    .into(),
                "_print._sub._ipp._tcp" => vec!["Printer".to_owned()],
                // More than a stream of zbus has room for.
                "_many._tcp" => (0..500).map(|number| format!("{number:03}")).collect(),
                "_hung._tcp" => (0..300).map(|number| format!("Hung {number}")).collect(),
                busy if busy.starts_with("_busy") => vec!["Busy".to_owned()],
                _ => Vec::new(),
            }
        }
    }

    #[interface(name = "org.freedesktop.Avahi.ServiceBrowser")]
    impl FakeServiceBrowser {
        async fn start(
            &self,
            #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        ) -> fdo::Result<()> {
            match self.service_type.as_str() {
                "_endless._tcp" => {
                    self.log.stuck.notify_one();
                    return Ok(());
                }
                "_failing._tcp" => {
                    let why = "Out of ideas";
                    return Ok(emitter.emit(SERVICE_BROWSER, "Failure", &why).await?);
                }
                "_odd._tcp" => {
                    let odd = "of another type";
                    emitter.emit(SERVICE_BROWSER, "ItemNew", &odd).await?;
                }
                _ => {}
            }
            let service_type = self.service_type.trim_start_matches("_print._sub.");
            let flags = AVAHI_CACHED * u32::from(service_type != self.service_type);
            for name in self.names() {
                let item = (1, 1, name, service_type, "local", flags);
                emitter.emit(SERVICE_BROWSER, "ItemNew", &item).await?;
            }
            emitter.emit(SERVICE_BROWSER, "AllForNow", &()).await?;
            Ok(())
        }

        fn free(&self) {
            self.log.freed.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[tokio::test]
    async fn services_are_found_and_resolved() {
        let avahi = FakeAvahi::new(&[
            "_ipp._tcp",
            "_ipp._tcp",
            "_print._sub._ipp._tcp",
            "_many._tcp",
            "_failing._tcp",
            "_odd._tcp",
        ]);
        let (resolver, _service) = avahi.connected().await;
        let browse = resolver.browse_mdns(LIMIT).await.unwrap();

        let (many, others): (Vec<_>, Vec<_>) = browse
            .services
            .iter()
            .partition(|service| service.service_type == "_many._tcp");
        assert_eq!(many.len(), 500);
        assert!(many.is_sorted());
        let service = |name: &str, host: Option<&str>, address: Option<&str>| MdnsService {
            service_type: "_ipp._tcp".to_owned(),
            name: name.to_owned(),
            domain: "local".to_owned(),
            interface_index: Some(LOOPBACK_INDEX),
            interface: interface_name(LOOPBACK_INDEX),
            family: Some(Family::Ipv6),
            local: false,
            host: host.map(str::to_owned),
            address: address.map(|address| address.parse().unwrap()),
            port: host.map(|_| 631),
        };
        let expected = [
            service("Odd", Some("device.local"), None),
            service("Printer", Some("device.local"), Some("192.0.2.9")),
            service("Refused", None, None),
            service("Silent", None, None),
        ];
        assert_eq!(others, expected.each_ref());

        let (malformed, unread) = browse.unread.split_last().unwrap();
        assert_eq!(
            unread,
            [
                "_failing._tcp: Out of ideas",
                "_ipp._tcp: \"Odd\": \"not an address\" is not an address",
                "_ipp._tcp: \"Refused\": Too many objects",
            ]
        );
        assert!(malformed.starts_with("_odd._tcp: "), "{malformed}");
        avahi.log.all_freed().await;
        assert_eq!(avahi.log.made.load(Ordering::Relaxed), 6);
    }

    #[tokio::test]
    async fn browsers_are_freed_even_if_they_are_not_done() {
        let avahi = FakeAvahi::new(&["_endless._tcp"]);
        let (resolver, _service) = avahi.connected().await;
        let limit = Duration::from_secs(3);
        let browse = resolver.browse_mdns(limit).await.unwrap();
        let expected = "_endless._tcp: there was not enough time to find all";
        assert_eq!(browse.unread, [expected]);
        avahi.log.all_freed().await;
        assert_eq!(avahi.log.made.load(Ordering::Relaxed), 2);
    }

    /// Browses until something is stuck, and then gives up.
    async fn give_up(resolver: &Resolver, log: &Log) {
        tokio::select! {
            browse = resolver.browse_mdns(LIMIT) => panic!("{browse:?}"),
            () = log.stuck.notified() => {}
        }
    }

    #[tokio::test]
    async fn browsers_are_freed_when_nobody_waits_any_more() {
        let avahi = FakeAvahi::new(&["_endless._tcp"]);
        let (resolver, _service) = avahi.connected().await;
        give_up(&resolver, &avahi.log).await;
        avahi.log.all_freed().await;
        assert_eq!(avahi.log.made.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn browsers_that_come_too_late_are_freed() {
        let avahi = FakeAvahi::new(&["_slow._tcp"]);
        let (resolver, _service) = avahi.connected().await;
        give_up(&resolver, &avahi.log).await;
        avahi.log.go_on.notify_one();
        let made = async {
            while avahi.log.made.load(Ordering::Relaxed) < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        timeout(LIMIT, made).await.unwrap();
        avahi.log.all_freed().await;
    }

    #[tokio::test]
    async fn nothing_is_asked_when_the_time_is_up() {
        let avahi = FakeAvahi::new(&["_hung._tcp"]);
        let (resolver, _service) = avahi.connected().await;
        let browse = resolver.browse_mdns(Duration::ZERO).await.unwrap();
        assert!(browse.services.is_empty());
        let expected = "the service types: there was not enough time to find all";
        assert_eq!(browse.unread, [expected]);
        assert_eq!(avahi.log.made.load(Ordering::Relaxed), 0);

        // On a busy computer, everything takes longer. The last one has to be enough.
        for seconds in [3, 60] {
            let avahi = FakeAvahi::new(&["_hung._tcp"]);
            let (resolver, _service) = avahi.connected().await;
            let limit = Duration::from_secs(seconds);
            let browse = resolver.browse_mdns(limit).await.unwrap();
            let resolved = avahi.log.resolved.load(Ordering::Relaxed);
            let resolved = usize::try_from(resolved).unwrap();
            let enough = browse.services.len() >= 300 && resolved >= RESOLVES_AT_ONCE;
            if seconds == 3 && !enough {
                continue;
            }
            assert_eq!(browse.services.len(), 300);
            assert_eq!(browse.unread, [OUT_OF_TIME_TO_RESOLVE]);
            assert_eq!(resolved, RESOLVES_AT_ONCE);
            break;
        }
    }

    #[tokio::test]
    async fn the_limits_of_a_bus_are_kept() {
        let types: Vec<_> = (0..200).map(|n| format!("_busy{n}._tcp")).collect();
        let types: Vec<_> = types.iter().map(String::as_str).collect();
        let avahi = FakeAvahi::new(&types);
        let (resolver, _service) = avahi.connected().await;
        let browse = resolver.browse_mdns(LIMIT).await.unwrap();
        assert_eq!(browse.unread, [""; 0]);
        assert_eq!(browse.services.len(), 200);
        assert!(browse.services.iter().all(|service| service.port.is_some()));
        let most_waiting = avahi.log.most_waiting.load(Ordering::Relaxed);
        assert!((2..128).contains(&most_waiting), "{most_waiting}");
    }

    #[tokio::test]
    async fn mdns_lookups_tell_how_a_name_was_found() {
        let avahi = FakeAvahi::new(&[]);
        let (resolver, _service) = avahi.connected().await;
        let lookup = async |name, index, family| {
            let lookup = resolver.lookup_mdns(name, index, family).await.unwrap();
            let [found] = lookup.addresses.as_slice() else {
                panic!("{lookup:?}");
            };
            let place = format!("{} {:?}", found.address, found.interface_index);
            (lookup.name, place, lookup.how)
        };
        let expected = |name: &str, place: &str, protocol, source| {
            let how = LookupPath {
                protocols: vec![protocol],
                sources: vec![source],
            };
            (name.to_owned(), place.to_owned(), how)
        };
        use {Protocol::*, Source::*};
        assert_eq!(
            lookup("device", None, None).await,
            expected("device.local", "192.0.2.9 Some(2)", MdnsIpv4, Network)
        );
        let lo = Some(LOOPBACK_INDEX);
        assert_eq!(
            lookup("device.local", lo, Some(Family::Ipv6)).await,
            expected("device.local", "fe80::9 Some(1)", MdnsIpv6, Cache)
        );
        assert_eq!(
            lookup("this.local", None, None).await,
            expected("this.local", "192.0.2.1 Some(2)", MdnsIpv4, Zone)
        );
        assert_eq!(
            lookup("wide.example.com", None, None).await,
            expected("wide.example.com", "192.0.2.2 Some(2)", Dns, Network)
        );
    }

    #[tokio::test]
    async fn failed_mdns_lookups_tell_why() {
        let avahi = FakeAvahi::new(&[]);
        let (resolver, _service) = avahi.connected().await;
        let kind = async |name| {
            let error = resolver.lookup_mdns(name, None, None).await.unwrap_err();
            error.kind
        };
        assert_eq!(kind("none.local").await, LookupErrorKind::Timeout);
        assert_eq!(kind("odd.local").await, LookupErrorKind::InvalidAnswer);
        assert_eq!(kind("gone.local").await, LookupErrorKind::NotRunning);
    }

    #[test]
    fn services_that_do_not_run_are_named() {
        let gone = fdo::Error::ServiceUnknown("No such service".to_owned());
        let error = failed(AVAHI, "browse the services", gone.into());
        assert_eq!(error.to_string(), "avahi-daemon: it does not run");
        let error = failed(AVAHI, "browse the services", zbus::Error::InvalidReply);
        assert_eq!(error.to_string(), "avahi-daemon: browse the services");
    }

    #[test]
    fn errors_are_told_apart() {
        use LookupErrorKind::*;
        for (name, kind) in [
            ("org.freedesktop.resolve1.NoSuchRR", NoAddress),
            ("org.freedesktop.resolve1.NetworkDown", NetworkDown),
            ("org.freedesktop.resolve1.CNameLoop", InvalidAnswer),
            ("org.freedesktop.resolve1.DnssecFailed", DnssecFailed),
            ("org.freedesktop.resolve1.DnsError.SERVFAIL", ServerError),
            ("org.freedesktop.resolve1.DnsErrors", Other),
            ("org.freedesktop.resolve1.LinkBusy", Other),
            ("org.freedesktop.DBus.Error.Timeout", Timeout),
            ("org.freedesktop.DBus.Error.AccessDenied", Denied),
            ("org.freedesktop.DBus.Error.Failed", Other),
            ("System.Error.ENETUNREACH", NetworkDown),
            ("System.Error.ECONNREFUSED", Other),
            ("org.freedesktop.Avahi.NotFoundError", NoSuchName),
            ("org.freedesktop.Avahi.DNSNXDOMAIN", NoSuchName),
            ("org.freedesktop.Avahi.DNSSERVFAIL", ServerError),
            ("org.freedesktop.Avahi.OSError", Other),
            ("org.example.Error", Other),
        ] {
            assert_eq!(LookupErrorKind::of_dbus_name(name), kind, "{name}");
        }
    }

    #[test]
    fn addresses_must_have_the_right_length() {
        let parsed = parse_address(libc::AF_INET, &[192, 0, 2, 1]);
        assert_eq!(parsed, Some("192.0.2.1".parse().unwrap()));
        let parsed = parse_address(libc::AF_INET6, &[0; 16]);
        assert_eq!(parsed, Some("::".parse().unwrap()));
        for (family, bytes) in [
            (libc::AF_INET, &[0; 16][..]),
            (libc::AF_INET, &[0; 3]),
            (libc::AF_INET6, &[0; 4]),
            (libc::AF_UNSPEC, &[]),
        ] {
            assert_eq!(parse_address(family, bytes), None, "{family} {bytes:?}");
        }
    }

    #[test]
    fn servers_are_shown_like_in_configuration_files() {
        let name = Some("dns.example");
        for (server, text) in [
            (server("192.0.2.53", None, None), "192.0.2.53"),
            (server("192.0.2.53", Some(853), None), "192.0.2.53:853"),
            (
                server("2001:db8::53", None, name),
                "2001:db8::53#dns.example",
            ),
            (
                server("2001:db8::53", Some(853), name),
                "[2001:db8::53]:853#dns.example",
            ),
        ] {
            assert_eq!(server.to_string(), text);
        }
    }

    #[test]
    fn settings_keep_unknown_text() {
        for text in ["yes", "no", "allow-downgrade", "perhaps"] {
            assert_eq!(DnssecMode::from(text.to_owned()).to_string(), text);
        }
        let json = serde_json::to_value([
            DnssecMode::AllowDowngrade,
            DnssecMode::Other("perhaps".to_owned()),
        ]);
        assert_eq!(json.unwrap(), json!(["allow_downgrade", "perhaps"]));
        let json = serde_json::to_value([Protocol::LlmnrIpv4, Protocol::Unknown(40)]);
        assert_eq!(json.unwrap(), json!(["llmnr_ipv4", { "unknown": 40 }]));
    }

    #[test]
    fn all_bits_of_a_mask_are_seen() {
        assert_eq!(Protocol::in_mask(0), []);
        assert_eq!(Protocol::in_mask(u64::MAX).len(), 64);
        assert_eq!(Protocol::in_mask(1 << 63), [Protocol::Unknown(63)]);
    }

    #[test]
    fn adapters_of_this_computer_are_listed() {
        let interfaces = interfaces().unwrap();
        assert!(interfaces.iter().all(|(index, _)| *index > LOOPBACK_INDEX));
        assert_eq!(interface_name(0), None);
    }

    /// Only where there is systemd-resolved.
    #[tokio::test]
    async fn the_real_service_knows_this_computer() {
        let Ok(resolver) = Resolver::connect().await else {
            return;
        };
        if resolver.state().await.is_err() {
            return;
        }
        let lookup = resolver.lookup("localhost", None, None).await.unwrap();
        let mut addresses = lookup.addresses.iter();
        assert!(addresses.all(|found| found.address.is_loopback()));
        assert!(!lookup.how.sources.contains(&Source::Network));
    }
}
