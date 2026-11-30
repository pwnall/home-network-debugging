//! Pings (ICMP echo) without privileges and without processes.
//!
//! What is not obvious:
//!
//! * Users may ping if `net.ipv4.ping_group_range` includes one of their groups. This goes for IPv6 too.
//! * Packets that this computer itself refuses, for example because there is no route, count as lost.
//! * Round-trip times are by the monotonic clock. They do not include the time until this process got to
//!   read the reply.
//! * Sequence numbers have 16 bits in packets and 64 bits here. The first one is 1.
//! * A loss is only known when the time for a reply is over. So events have the time at which their probe was
//!   sent. It is by this computer's clock, to compare it with other logs.

mod echo;
mod tracker;

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::pin::pin;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Serialize, Serializer};
use tokio::time::{MissedTickBehavior, interval, sleep_until};

use crate::error::{Error, Result};

pub(crate) use echo::{Answer, EchoSocket, Incoming};
use tracker::{MOST_WAITING, Tracker};

/// The shortest interval and timeout.
const SHORTEST: Duration = Duration::from_millis(1);
/// The longest interval and timeout.
const LONGEST: Duration = Duration::from_secs(3600);

/// How to ping.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PingOptions {
    /// How many probes to send. `None` goes on until it is stopped.
    pub count: Option<u32>,
    /// The time from one probe to the next. From 1 ms to 1 h.
    #[serde(serialize_with = "as_seconds")]
    pub interval: Duration,
    /// Probes without a reply for that long are lost. From 1 ms to 1 h, and less than 16384 intervals.
    #[serde(serialize_with = "as_seconds")]
    pub timeout: Duration,
    /// How many bytes of data each probe carries. The headers of IP and ICMP come on top of that: 28 bytes
    /// with IPv4, and 48 bytes with IPv6.
    ///
    /// With less than 8 bytes, replies to other programs may be mistaken for replies to this one, if the
    /// kernel gives them the same identifier one after the other.
    pub size: usize,
    /// The network adapter to use. Otherwise, the routes decide. Link-local addresses need it.
    pub interface: Option<String>,
    /// How many hops the probes can take. `None` is the system's default.
    pub ttl: Option<u8>,
    /// Does not split probes, and ignores what this computer learned about the path before. Probes that are
    /// too big then fail, which finds the path's MTU.
    ///
    /// Without it, probes are treated like other packets: this computer splits those that do not fit the path
    /// as far as it knows it, and routers must not split the others. So only the first one that is too big
    /// for the path fails.
    pub dont_fragment: bool,
}

impl Default for PingOptions {
    fn default() -> Self {
        Self {
            count: None,
            interval: Duration::from_secs(1),
            timeout: Duration::from_secs(2),
            size: 56,
            interface: None,
            ttl: None,
            dont_fragment: false,
        }
    }
}

impl PingOptions {
    fn check(&self, address: IpAddr) -> Result<()> {
        check_duration("the interval", self.interval)?;
        check_duration("the timeout", self.timeout)?;
        let invalid = |name: &str, value: String, why: String| {
            Err(Error::InvalidValue {
                name: name.to_owned(),
                value,
                why,
            })
        };
        if self.timeout.as_nanos() / self.interval.as_nanos() >= MOST_WAITING {
            return invalid(
                "the timeout",
                format!("{:?}", self.timeout),
                format!("it has to be shorter than {MOST_WAITING} intervals"),
            );
        }
        let largest = match address {
            IpAddr::V4(_) => 65507,
            IpAddr::V6(_) => 65527,
        };
        if self.size > largest {
            return invalid(
                "the size",
                self.size.to_string(),
                format!("it cannot be more than {largest} bytes"),
            );
        }
        if self.ttl == Some(0) {
            return invalid("the TTL", "0".to_owned(), "it starts from 1 hop".to_owned());
        }
        Ok(())
    }
}

/// Refuses durations that do not make sense.
pub(crate) fn check_duration(name: &str, value: Duration) -> Result<()> {
    if (SHORTEST..=LONGEST).contains(&value) {
        return Ok(());
    }
    Err(Error::InvalidValue {
        name: name.to_owned(),
        value: format!("{value:?}"),
        why: format!("it has to be from {SHORTEST:?} to {LONGEST:?}"),
    })
}

/// Serializes a duration as a number of seconds.
pub(crate) fn as_seconds<S: Serializer>(
    value: &Duration,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    serializer.serialize_f64(value.as_secs_f64())
}

/// Something that happened to a probe. `unix_time` is when the probe was sent, in seconds since 1970, by this
/// computer's clock.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
#[non_exhaustive]
pub enum PingEvent {
    /// There was a reply.
    Reply {
        /// When the probe was sent.
        unix_time: f64,
        /// The probe.
        sequence: u64,
        /// The round-trip time.
        rtt_ms: f64,
        /// How many hops the reply could still have taken.
        ttl: Option<u8>,
        /// Where the reply came from.
        from: Option<IpAddr>,
        /// There was a reply to the same probe before.
        duplicate: bool,
        /// The reply came when the probe already counted as lost, and it still does.
        late: bool,
    },
    /// There was no reply in time. Losses are reported in their order.
    Lost {
        /// When the probe was sent.
        unix_time: f64,
        /// The probe.
        sequence: u64,
    },
    /// The probe failed. It counts as lost, except if there was a reply before, or the error is a
    /// [`ProbeError::Redirect`]. There may be such an event after a loss, and several for the same probe.
    Error {
        /// When the probe was sent.
        unix_time: f64,
        /// The probe.
        sequence: u64,
        /// What went wrong.
        what: ProbeError,
        /// Who says so. This computer's own address if it did not find the device, and `None` if it did not
        /// send the probe.
        from: Option<IpAddr>,
    },
}

/// What went wrong with a probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum ProbeError {
    /// A router has no route to the address.
    NetworkUnreachable,
    /// The last router did not find the device. This computer's own address says so if it is in the same
    /// network.
    HostUnreachable,
    /// The device has no ICMP.
    ProtocolUnreachable,
    /// The device does not answer. Some firewalls say this.
    PortUnreachable,
    /// A firewall or a policy forbids it.
    Prohibited,
    /// The probe is too big, and must not be split.
    PacketTooBig {
        /// The largest packet that fits, with its headers.
        mtu_bytes: Option<u32>,
    },
    /// The probe took all of its hops.
    TtlExceeded,
    /// A router knows a better one. The probe is not lost because of this.
    Redirect {
        /// The better router.
        gateway: Option<IpAddr>,
    },
    /// This computer did not send the probe.
    NotSent {
        /// The kernel's reason.
        why: String,
    },
    /// Another ICMP error.
    Other {
        /// The type. ICMP and ICMPv6 have different ones.
        icmp_type: u8,
        /// The code.
        icmp_code: u8,
    },
}

impl ProbeError {
    /// The name of the kind of error, without its details.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::NetworkUnreachable => "network_unreachable",
            Self::HostUnreachable => "host_unreachable",
            Self::ProtocolUnreachable => "protocol_unreachable",
            Self::PortUnreachable => "port_unreachable",
            Self::Prohibited => "prohibited",
            Self::PacketTooBig { .. } => "packet_too_big",
            Self::TtlExceeded => "ttl_exceeded",
            Self::Redirect { .. } => "redirect",
            Self::NotSent { .. } => "not_sent",
            Self::Other { .. } => "other",
        }
    }
}

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NetworkUnreachable => f.write_str("network unreachable"),
            Self::HostUnreachable => f.write_str("host unreachable"),
            Self::ProtocolUnreachable => f.write_str("protocol unreachable"),
            Self::PortUnreachable => f.write_str("port unreachable"),
            Self::Prohibited => f.write_str("prohibited"),
            Self::PacketTooBig {
                mtu_bytes: Some(mtu),
            } => write!(f, "packet too big, the MTU is {mtu} bytes"),
            Self::PacketTooBig { mtu_bytes: None } => f.write_str("packet too big"),
            Self::TtlExceeded => f.write_str("TTL exceeded"),
            Self::Redirect {
                gateway: Some(gateway),
            } => write!(f, "redirected to {gateway}"),
            Self::Redirect { gateway: None } => f.write_str("redirected"),
            Self::NotSent { why } => write!(f, "not sent: {why}"),
            Self::Other {
                icmp_type,
                icmp_code,
            } => write!(f, "ICMP error of type {icmp_type}, code {icmp_code}"),
        }
    }
}

/// What came out of a ping.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct PingSummary {
    /// When the first probe was sent, in seconds since 1970, by this computer's clock.
    pub started_unix_time: Option<f64>,
    /// Probes, including those that this computer failed to send.
    pub sent: u64,
    /// Probes with a reply in time.
    pub received: u64,
    /// Probes without one.
    pub lost: u64,
    /// Probes that still had time when the ping was stopped. They are neither received nor lost.
    pub pending: u64,
    /// Lost probes whose reply came after all.
    pub late: u64,
    /// Replies to probes that already had one.
    pub duplicates: u64,
    /// The share of lost probes. `None` if none was received or lost.
    pub loss_percent: Option<f64>,
    /// The shortest round-trip time. All times are of replies that came in time.
    pub min_ms: Option<f64>,
    /// The average round-trip time.
    pub average_ms: Option<f64>,
    /// The median of the round-trip times, the lower one if there are two. This and the percentiles are
    /// exact to 0.4 %.
    pub median_ms: Option<f64>,
    /// 95 % of the round-trip times are not longer.
    pub p95_ms: Option<f64>,
    /// 99 % of the round-trip times are not longer.
    pub p99_ms: Option<f64>,
    /// The longest round-trip time.
    pub max_ms: Option<f64>,
    /// How much the round-trip time changes from one reply to the next, on average.
    pub jitter_ms: Option<f64>,
    /// The longest time without replies. `None` if nothing was lost.
    pub longest_outage: Option<Outage>,
    /// How often each kind of error was reported, by [`ProbeError::kind`].
    pub errors: BTreeMap<&'static str, u64>,
}

/// Losses one after the other.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Outage {
    /// When the first lost probe was sent, in seconds since 1970, by this computer's clock.
    pub unix_time: f64,
    /// How many probes were lost.
    pub lost: u64,
    /// The time from sending the first lost probe to sending the first one that was received again.
    pub duration_ms: f64,
    /// It went on until the end of the ping.
    pub ongoing: bool,
}

/// Sends probes to an address, and tells what happens to them, until as many as wanted are done or `stop`
/// completes. Use [`std::future::pending`] to never stop.
///
/// The future can be dropped at any time. It needs a tokio runtime with I/O and time.
///
/// # Errors
///
/// When the address or an option is invalid, the adapter does not exist, or this user must not ping. What
/// happens to probes, even if they cannot be sent, is no error.
pub async fn ping(
    address: IpAddr,
    options: &PingOptions,
    stop: impl Future<Output = ()>,
    mut on_event: impl FnMut(&PingEvent),
) -> Result<PingSummary> {
    let address = address.to_canonical();
    options.check(address)?;
    let mut socket = EchoSocket::open(address, options.interface.as_deref(), options.size)?;
    if let Some(ttl) = options.ttl {
        socket.set_ttl(ttl)?;
    }
    if options.dont_fragment {
        socket.forbid_fragments()?;
    }
    let mut tracker = Tracker::new(options.interval, options.timeout);
    let mut ticks = interval(options.interval);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut stop = pin!(stop);
    loop {
        let more = options
            .count
            .is_none_or(|count| tracker.sent < u64::from(count));
        let deadline = tracker.deadline();
        if !more && deadline.is_none() {
            break;
        }
        tokio::select! {
            () = &mut stop => break,
            ready = socket.ready() => ready?,
            () = until(deadline) => {}
            _ = ticks.tick(), if more => {
                let sequence = tracker.sent + 1;
                let (sent, result) = socket.send(sequence as u16);
                tracker.send(sent, unix_time(SystemTime::now()));
                if let Err(failure) = result {
                    tracker.failed(sequence, failure.into(), None, &mut on_event);
                }
            }
        }
        // All that came until now is read before anything counts as lost, even if this took a while.
        let read_until = socket
            .receive(|incoming| tracker.receive(incoming, Instant::now(), &mut on_event))
            .await?;
        tracker.expire(read_until, &mut on_event);
    }
    Ok(tracker.finish())
}

fn unix_time(time: SystemTime) -> f64 {
    let since = time.duration_since(UNIX_EPOCH);
    since.unwrap_or_default().as_secs_f64()
}

/// The unit in which times are reported.
pub(crate) fn milliseconds(nanoseconds: u128) -> f64 {
    nanoseconds as f64 / 1e6
}

/// Sleeps until a point in time, or forever.
pub(crate) async fn until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => sleep_until(deadline.into()).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::Notify;

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn events_are_serialized_with_their_names() {
        let event = PingEvent::Error {
            unix_time: 1_700_000_000.25,
            sequence: 3,
            what: ProbeError::PacketTooBig {
                mtu_bytes: Some(1400),
            },
            from: Some("192.0.2.1".parse().unwrap()),
        };
        assert_eq!(
            serde_json::to_value(event).unwrap(),
            serde_json::json!({
                "event": "error",
                "unix_time": 1_700_000_000.25,
                "sequence": 3,
                "what": {"kind": "packet_too_big", "mtu_bytes": 1400},
                "from": "192.0.2.1",
            })
        );
        let options = serde_json::to_value(PingOptions::default()).unwrap();
        assert_eq!(options["timeout"], 2.0);
    }

    #[test]
    fn kinds_of_errors_are_serialized_with_their_names() {
        for error in [
            ProbeError::NetworkUnreachable,
            ProbeError::HostUnreachable,
            ProbeError::ProtocolUnreachable,
            ProbeError::PortUnreachable,
            ProbeError::Prohibited,
            ProbeError::PacketTooBig { mtu_bytes: None },
            ProbeError::TtlExceeded,
            ProbeError::Redirect { gateway: None },
            ProbeError::NotSent { why: String::new() },
            ProbeError::Other {
                icmp_type: 12,
                icmp_code: 0,
            },
        ] {
            let json = serde_json::to_value(&error).unwrap();
            assert_eq!(json["kind"], error.kind());
        }
    }

    #[test]
    fn invalid_options_are_refused() {
        let v4 = IpAddr::from([192, 0, 2, 1]);
        let check = |address, change: &dyn Fn(&mut PingOptions)| {
            let mut options = PingOptions::default();
            change(&mut options);
            options.check(address).is_ok()
        };
        assert!(check(v4, &|_| {}));
        assert!(check(v4, &|options| options.size = 65507));
        assert!(!check(v4, &|options| options.size = 65508));
        let v6 = "2001:db8::1".parse().unwrap();
        assert!(check(v6, &|options| options.size = 65527));
        assert!(!check(v6, &|options| options.size = 65528));
        assert!(!check(v4, &|options| options.ttl = Some(0)));
        assert!(!check(v4, &|options| options.interval = Duration::ZERO));
        assert!(!check(v4, &|options| options.timeout = Duration::MAX));
        assert!(!check(v4, &|options| options.timeout = Duration::ZERO));
        assert!(check(v4, &|options| options.interval = MS));
        assert!(!check(v4, &|options| {
            options.interval = MS;
            options.timeout = Duration::from_secs(17);
        }));
    }

    /// Short options for pings that need no more than a moment.
    fn quick(count: u32) -> PingOptions {
        PingOptions {
            count: Some(count),
            interval: 10 * MS,
            timeout: Duration::from_secs(10),
            ..PingOptions::default()
        }
    }

    /// Lets a test fail instead of going on forever.
    async fn in_time<T>(running: impl Future<Output = T>) -> T {
        let result = tokio::time::timeout(Duration::from_secs(60), running).await;
        result.unwrap()
    }

    /// Pings. `None` if this computer does not let this user ping, or has no such address.
    async fn try_ping(
        address: &str,
        options: &PingOptions,
    ) -> Option<(PingSummary, Vec<PingEvent>)> {
        let mut events = Vec::new();
        let address = address.parse().unwrap();
        let running = ping(address, options, std::future::pending(), |event| {
            events.push(event.clone());
        });
        let summary = match in_time(running).await {
            Ok(summary) => summary,
            Err(Error::Io { what, source }) => {
                eprintln!("skipped: cannot {what}: {source}");
                return None;
            }
            Err(error) => panic!("{error:?}"),
        };
        if summary.errors.contains_key("not_sent") {
            eprintln!("skipped: {events:?}");
            return None;
        }
        Some((summary, events))
    }

    #[tokio::test]
    async fn this_computer_replies() {
        for address in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            let before = unix_time(SystemTime::now());
            let Some((summary, events)) = try_ping(address, &quick(3)).await else {
                continue;
            };
            let after = unix_time(SystemTime::now());
            let mut times = vec![before, summary.started_unix_time.unwrap()];
            assert_eq!((summary.sent, summary.received), (3, 3), "{summary:?}");
            assert_eq!((summary.lost, summary.duplicates), (0, 0));
            assert!(summary.min_ms.unwrap() > 0.0, "{summary:?}");
            assert_eq!(events.len(), 3);
            for (event, number) in events.iter().zip(1..) {
                let PingEvent::Reply {
                    unix_time,
                    sequence,
                    ttl,
                    from,
                    duplicate,
                    late,
                    ..
                } = event
                else {
                    panic!("{event:?}");
                };
                assert_eq!(*sequence, number);
                times.push(*unix_time);
                assert!(ttl.is_some());
                assert_eq!(
                    from.map(|from| from.to_string()).as_deref(),
                    Some(address.trim_start_matches("::ffff:"))
                );
                assert!(!duplicate && !late);
            }
            times.push(after);
            assert!(times.is_sorted(), "{times:?}");
            assert_eq!(times[1], times[2]);
        }
    }

    #[tokio::test]
    async fn all_sizes_are_possible() {
        for (address, sizes) in [("127.0.0.1", [0, 5, 65507]), ("::1", [0, 5, 65527])] {
            for size in sizes {
                let options = PingOptions { size, ..quick(1) };
                let Some((summary, events)) = try_ping(address, &options).await else {
                    continue;
                };
                assert_eq!(summary.received, 1, "{size} {events:?}");
            }
        }
    }

    #[tokio::test]
    async fn all_options_are_possible() {
        for address in ["127.0.0.1", "::1"] {
            let options = PingOptions {
                ttl: Some(1),
                dont_fragment: true,
                interface: Some("lo".to_owned()),
                ..quick(2)
            };
            let Some((summary, events)) = try_ping(address, &options).await else {
                continue;
            };
            assert_eq!(summary.received, 2, "{events:?}");
        }
    }

    #[tokio::test]
    async fn big_packets_are_not_split() {
        let options = PingOptions {
            size: 65527,
            dont_fragment: true,
            ..quick(2)
        };
        let Some((summary, events)) = try_ping("::1", &options).await else {
            return;
        };
        assert_eq!((summary.sent, summary.lost), (2, 2));
        for event in events {
            let PingEvent::Error {
                what: ProbeError::PacketTooBig { mtu_bytes },
                from: None,
                ..
            } = event
            else {
                panic!("{event:?}");
            };
            assert!(mtu_bytes.is_some_and(|mtu| mtu < 65575), "{mtu_bytes:?}");
        }
    }

    #[tokio::test]
    async fn silence_is_loss() {
        // By default, computers do not reply to this. It does not leave this one.
        let options = PingOptions {
            interface: Some("lo".to_owned()),
            timeout: 50 * MS,
            ..quick(2)
        };
        let Some((summary, events)) = try_ping("224.0.0.1", &options).await else {
            return;
        };
        if summary.received + summary.late > 0 {
            eprintln!("skipped: {events:?}");
            return;
        }
        assert_eq!((summary.lost, summary.pending), (2, 0), "{events:?}");
        let [
            PingEvent::Lost {
                unix_time,
                sequence: 1,
            },
            PingEvent::Lost { sequence: 2, .. },
        ] = &events[..]
        else {
            panic!("{events:?}");
        };
        // The time is not the one at which the loss was known.
        assert!(
            unix_time + 0.05 <= super::unix_time(SystemTime::now()),
            "{unix_time}"
        );
        assert_eq!(summary.longest_outage.unwrap().unix_time, *unix_time);
    }

    #[tokio::test]
    async fn a_ping_can_be_stopped() {
        let options = PingOptions {
            count: None,
            ..quick(0)
        };
        let enough = Notify::new();
        let mut events = 0;
        let address = IpAddr::from([127, 0, 0, 1]);
        let running = ping(address, &options, enough.notified(), |_| {
            events += 1;
            if events == 3 {
                enough.notify_one();
            }
        });
        match in_time(running).await {
            Ok(summary) if summary.errors.contains_key("not_sent") => {
                eprintln!("skipped: {summary:?}");
            }
            Ok(summary) => {
                assert!(summary.received >= 3, "{summary:?}");
                assert_eq!(summary.sent, summary.received + summary.pending);
            }
            Err(error) => eprintln!("skipped: {}", error.chain()),
        }
    }

    #[tokio::test]
    async fn nothing_can_be_sent() {
        let Some((summary, _)) = try_ping("127.0.0.1", &quick(0)).await else {
            return;
        };
        assert_eq!(summary, PingSummary::default());
    }

    #[tokio::test]
    async fn pings_do_not_get_each_others_replies() {
        let options = quick(20);
        let one = try_ping("127.0.0.1", &options);
        let two = try_ping("127.0.0.1", &options);
        let (Some((one, _)), Some((two, _))) = tokio::join!(one, two) else {
            return;
        };
        for summary in [one, two] {
            assert_eq!((summary.received, summary.duplicates), (20, 0));
        }
    }

    #[tokio::test]
    async fn the_adapter_has_to_exist() {
        for wrong in ["", "zz-missing0", "lo\0", "a-much-too-long-name"] {
            let options = PingOptions {
                interface: Some(wrong.to_owned()),
                ..quick(1)
            };
            let address = IpAddr::from([127, 0, 0, 1]);
            match ping(address, &options, std::future::pending(), |_| {}).await {
                Err(Error::NoSuchAdapter(name)) => assert_eq!(name, wrong),
                Err(Error::Io { what, source }) => {
                    eprintln!("skipped: cannot {what}: {source}");
                }
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn pings_can_run_in_tasks() {
        fn needs_send(_: impl Send) {}
        let options = PingOptions::default();
        let address = IpAddr::from([127, 0, 0, 1]);
        needs_send(ping(address, &options, std::future::pending(), |_| {}));
    }
}
