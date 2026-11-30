//! Checks whether this computer's network connection works, and watches it during changes.
//!
//! A wrong change to the network can cut off whoever made it, be it a person or an AI agent that runs
//! elsewhere, and nobody is left to undo it. Tools that change the network use this library to notice that
//! by themselves.
//!
//! * [`Probe`] uses the network once. [`ConnectionCheck`] groups probes of the same thing.
//! * [`working`] finds out what works before a change, and [`watch`] whether it still does after it.
//! * [`follow`] reports when something goes down or comes back.
//!
//! Nothing here needs privileges.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use serde::Serialize;
use tokio::net::{TcpSocket, TcpStream, lookup_host};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use tokio::time::{Instant, MissedTickBehavior, interval, sleep, timeout};

const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const PROBE_INTERVAL: Duration = Duration::from_secs(5);

/// One attempt to use the network.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Probe {
    /// Opens a TCP connection.
    #[non_exhaustive]
    Tcp {
        /// Where to.
        address: SocketAddr,
        /// The network interface to use. Otherwise, the routes decide. Only works on Linux.
        interface: Option<String>,
    },
    /// Looks up a new name in a domain that has addresses for every name. Other names would be answered
    /// from a cache, without using the network.
    LookupIn(String),
}

impl Probe {
    /// Opens a TCP connection.
    #[must_use]
    pub const fn tcp(address: SocketAddr) -> Self {
        Self::Tcp {
            address,
            interface: None,
        }
    }

    /// Opens a TCP connection through a network interface.
    #[must_use]
    pub fn tcp_via(address: SocketAddr, interface: impl Into<String>) -> Self {
        Self::Tcp {
            address,
            interface: Some(interface.into()),
        }
    }

    /// Whether the network can be used in this way right now.
    pub async fn works(&self) -> bool {
        let attempt = async {
            match self {
                Self::Tcp { address, interface } => {
                    connect(*address, interface.as_deref()).await.is_ok()
                }
                // The dot at the end keeps the local network's domain out.
                Self::LookupIn(domain) => lookup_host(format!("{}.{domain}.:443", fresh_label()))
                    .await
                    .is_ok_and(|mut addresses| addresses.next().is_some()),
            }
        };
        timeout(PROBE_TIMEOUT, attempt).await.unwrap_or(false)
    }
}

async fn connect(address: SocketAddr, interface: Option<&str>) -> std::io::Result<TcpStream> {
    let socket = match address {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    if let Some(interface) = interface {
        #[cfg(target_os = "linux")]
        socket.bind_device(Some(interface.as_bytes()))?;
        #[cfg(not(target_os = "linux"))]
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!("cannot choose {interface} on this operating system"),
        ));
    }
    socket.connect(address).await
}

/// A name that nobody looked up before.
fn fresh_label() -> String {
    use std::hash::{BuildHasher, RandomState};
    format!("guard-{:016x}", RandomState::new().hash_one(0))
}

/// Something that works while the connection is good.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionCheck {
    /// What is checked.
    pub name: String,
    /// How it is checked. One that works is enough.
    pub probes: Vec<Probe>,
}

impl ConnectionCheck {
    /// A check with one or more probes.
    pub fn new(name: impl Into<String>, probes: impl IntoIterator<Item = Probe>) -> Self {
        Self {
            name: name.into(),
            probes: probes.into_iter().collect(),
        }
    }

    /// A check that a device accepts TCP connections.
    pub fn device(name: impl Into<String>, address: SocketAddr, interface: Option<&str>) -> Self {
        let probe = match interface {
            Some(interface) => Probe::tcp_via(address, interface),
            None => Probe::tcp(address),
        };
        Self::new(name, [probe])
    }

    /// Whether any of the probes works.
    pub async fn works(&self) -> bool {
        for probe in &self.probes {
            if probe.works().await {
                return true;
            }
        }
        false
    }

    /// The Internet over IPv4, over IPv6, and by name.
    #[must_use]
    pub fn internet() -> Vec<Self> {
        Self::internet_via(None)
    }

    /// The same through one network interface. Names are left out, as the system's resolver chooses its own
    /// interface.
    #[must_use]
    pub fn internet_via(interface: Option<&str>) -> Vec<Self> {
        const V4: [[u8; 4]; 3] = [[1, 1, 1, 1], [8, 8, 8, 8], [9, 9, 9, 9]];
        const V6: [[u16; 8]; 3] = [
            [0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111],
            [0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888],
            [0x2620, 0xfe, 0, 0, 0, 0, 0, 0xfe],
        ];
        let tcp = |address: IpAddr| {
            let address = SocketAddr::new(address, 443);
            match interface {
                Some(interface) => Probe::tcp_via(address, interface),
                None => Probe::tcp(address),
            }
        };
        let mut checks = vec![
            Self::new("IPv4", V4.map(|octets| tcp(octets.into()))),
            Self::new("IPv6", V6.map(|segments| tcp(segments.into()))),
        ];
        if interface.is_none() {
            checks.push(Self::new(
                "DNS",
                ["github.io", "blogspot.com", "wordpress.com"]
                    .map(|domain| Probe::LookupIn(domain.to_owned())),
            ));
        }
        checks
    }
}

/// Splits checks into the ones that work and the ones that do not, in their order.
pub async fn working(checks: &[ConnectionCheck]) -> (Vec<ConnectionCheck>, Vec<ConnectionCheck>) {
    let mut good = Vec::new();
    let mut bad = Vec::new();
    for check in checks {
        let list = if check.works().await {
            &mut good
        } else {
            &mut bad
        };
        list.push(check.clone());
    }
    (good, bad)
}

/// What was seen of a connection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct WatchReport {
    /// What worked before the change, and was watched.
    pub watched: Vec<String>,
    /// How often the connection was checked.
    pub rounds: u32,
    /// How many of these found something broken.
    pub failed_rounds: u32,
}

/// Watches a connection that worked. Returns why it counts as broken, or `None` if it lasted.
///
/// The connection has to work for `hold`, and can fail for `grace` in the meantime. It has to work at the
/// end.
pub async fn watch(
    checks: &[ConnectionCheck],
    hold: Duration,
    grace: Duration,
    report: &mut WatchReport,
    mut progress: impl FnMut(&str),
) -> Option<String> {
    let start = Instant::now();
    let mut last_good = start;
    let mut was_broken = false;
    loop {
        let mut broken = Vec::new();
        for check in checks {
            if !check.works().await {
                broken.push(check.name.as_str());
            }
        }
        report.rounds += 1;
        if broken.is_empty() {
            if was_broken {
                progress("everything works again");
            }
            was_broken = false;
            last_good = Instant::now();
            if start.elapsed() >= hold {
                return None;
            }
        } else {
            was_broken = true;
            report.failed_rounds += 1;
            progress(&format!("not working: {}", broken.join(", ")));
            if last_good.elapsed() >= grace {
                return Some(format!(
                    "{} did not work for {} s",
                    broken.join(", "),
                    last_good.elapsed().as_secs()
                ));
            }
        }
        sleep(PROBE_INTERVAL.min(hold)).await;
    }
}

/// Something that went down or came back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionChange {
    /// The check's name.
    pub name: String,
    /// Whether it works now.
    pub up: bool,
    /// How long it was in the other state. `None` if this is the first state seen.
    pub lasted: Option<Duration>,
}

/// Repeats checks, and reports what they find at first and whenever that changes. Ends when the receiver is
/// dropped, at the next change.
#[must_use]
pub fn follow(
    checks: Vec<ConnectionCheck>,
    every: Duration,
) -> UnboundedReceiver<ConnectionChange> {
    let (sender, changes) = unbounded_channel();
    for check in checks {
        let sender = sender.clone();
        // One task each, so that a slow check does not hide the others.
        tokio::spawn(async move {
            let mut known: Option<(bool, Instant)> = None;
            let mut ticks = interval(every);
            ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = ticks.tick() => {}
                    () = sender.closed() => return,
                }
                let began = Instant::now();
                let up = check.works().await;
                if known.is_some_and(|(before, _)| before == up) {
                    continue;
                }
                let change = ConnectionChange {
                    name: check.name.clone(),
                    up,
                    lasted: known.map(|(_, since)| began - since),
                };
                known = Some((up, began));
                if sender.send(change).is_err() {
                    return;
                }
            }
        });
    }
    changes
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn open() -> (TcpListener, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        (listener, address)
    }

    async fn closed() -> SocketAddr {
        open().await.1
    }

    #[tokio::test]
    async fn one_working_probe_is_enough() {
        let (_listener, address) = open().await;
        let check = ConnectionCheck::new("test", [Probe::tcp(closed().await), Probe::tcp(address)]);
        assert!(check.works().await);
        assert!(!ConnectionCheck::new("none", []).works().await);
    }

    #[tokio::test]
    #[cfg(target_os = "linux")]
    async fn the_chosen_interface_is_used() {
        let (_listener, address) = open().await;
        assert!(Probe::tcp_via(address, "lo").works().await);
        assert!(!Probe::tcp_via(address, "zz-missing0").works().await);
    }

    #[tokio::test]
    async fn working_checks_are_told_apart() {
        let (_listener, address) = open().await;
        let good = ConnectionCheck::device("good", address, None);
        let bad = ConnectionCheck::device("bad", closed().await, None);
        let split = working(&[bad.clone(), good.clone()]).await;
        assert_eq!(split, (vec![good], vec![bad]));
    }

    #[test]
    fn every_internet_probe_is_usable() {
        let counts = |checks: Vec<ConnectionCheck>| -> Vec<_> {
            checks.iter().map(|check| check.probes.len()).collect()
        };
        assert_eq!(counts(ConnectionCheck::internet()), [3, 3, 3]);
        assert_eq!(counts(ConnectionCheck::internet_via(Some("lo"))), [3, 3]);
        let [v4, v6] = &ConnectionCheck::internet_via(Some("lo"))[..] else {
            panic!("two checks");
        };
        assert_eq!(
            v4.probes[0],
            Probe::tcp_via("1.1.1.1:443".parse().unwrap(), "lo")
        );
        assert_eq!(
            v6.probes[2],
            Probe::tcp_via("[2620:fe::fe]:443".parse().unwrap(), "lo")
        );
    }

    #[tokio::test]
    async fn a_connection_that_lasts_is_good() {
        let (_listener, address) = open().await;
        let checks = [ConnectionCheck::device("test", address, None)];
        let mut report = WatchReport::default();
        let hold = Duration::from_millis(20);
        let broken = watch(&checks, hold, hold, &mut report, |_| {}).await;
        assert_eq!(broken, None);
        assert!(report.rounds >= 2);
        assert_eq!(report.failed_rounds, 0);
    }

    #[tokio::test]
    async fn a_connection_that_fails_is_reported() {
        let checks = [ConnectionCheck::device("test", closed().await, None)];
        let mut report = WatchReport::default();
        let mut said = Vec::new();
        let hold = Duration::from_millis(20);
        let broken = watch(&checks, hold, hold, &mut report, |text| {
            said.push(text.to_owned());
        })
        .await;
        assert_eq!(broken.unwrap(), "test did not work for 0 s");
        assert_eq!(said[0], "not working: test");
        assert_eq!(report.rounds, report.failed_rounds);
    }

    #[tokio::test]
    async fn changes_are_followed() {
        let (listener, address) = open().await;
        let checks = vec![ConnectionCheck::device("test", address, None)];
        let mut changes = follow(checks, Duration::from_millis(10));
        let first = changes.recv().await.unwrap();
        assert_eq!((first.up, first.lasted), (true, None));
        drop(listener);
        let second = changes.recv().await.unwrap();
        assert!(!second.up);
        assert!(second.lasted.is_some());
    }
}
