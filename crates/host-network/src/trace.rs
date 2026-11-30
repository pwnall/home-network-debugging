//! Finds the routers on the way to an address, without privileges and without processes.
//!
//! Probes are pings (see [`crate::ping`]) that can only take some hops. The router after that tells that it
//! dropped them.
//!
//! What is not obvious:
//!
//! * Many routers only send a few such errors per second, so losses at a hop do not mean that the hop loses
//!   other packets. They do if all following hops lose packets too.
//! * Several routers can be at the same distance. All probes look alike to routers that share the load by
//!   the addresses, the identifier, or the checksum, so they mostly take the same path.
//! * Probes that can go further than the destination are answered by it. They are not reported.
//! * A route that just goes silent is reported up to the most hops that were wanted.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::error::{Error, Result};
use crate::ping::{
    Answer, EchoSocket, Incoming, ProbeError, as_seconds, check_duration, milliseconds, until,
};

/// How many probes can be under way. Enough to be quick, and few enough to not look like an attack.
const IN_FLIGHT: usize = 16;

/// The data in a probe, in bytes. Makes 60 bytes with the headers of IPv4, like other such tools.
const SIZE: usize = 32;

/// How to trace a route.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TraceOptions {
    /// How far to go.
    pub max_hops: u8,
    /// How many probes to send for each hop.
    pub probes_per_hop: u8,
    /// How long to wait for each answer. From 1 ms to 1 h. Answers that take longer count too if they come
    /// while the trace still waits for others.
    #[serde(serialize_with = "as_seconds")]
    pub timeout: Duration,
    /// The network adapter to use. Otherwise, the routes decide. Link-local addresses need it.
    pub interface: Option<String>,
}

impl Default for TraceOptions {
    fn default() -> Self {
        Self {
            max_hops: 30,
            probes_per_hop: 3,
            timeout: Duration::from_secs(2),
            interface: None,
        }
    }
}

impl TraceOptions {
    fn check(&self) -> Result<()> {
        for (name, value) in [
            ("the number of hops", self.max_hops),
            ("the number of probes per hop", self.probes_per_hop),
        ] {
            if value == 0 {
                return Err(Error::InvalidValue {
                    name: name.to_owned(),
                    value: value.to_string(),
                    why: "it starts from 1".to_owned(),
                });
            }
        }
        check_duration("the timeout", self.timeout)
    }
}

/// What is at some distance.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Hop {
    /// The distance. 1 is the first router.
    pub ttl: u8,
    /// Who answered.
    pub responders: Vec<Responder>,
    /// How many probes had no answer, or could not be sent.
    pub lost: u32,
    /// The destination answered, even if with an error.
    pub reached: bool,
}

/// A device that answered.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Responder {
    /// Its address. This is this computer's own if it did not find the first router.
    pub address: IpAddr,
    /// The round-trip times to it.
    pub rtts_ms: Vec<f64>,
    /// Why it did not let the probes go on. `None` is the normal case: they reached it, or took all of
    /// their hops.
    pub error: Option<ProbeError>,
}

/// Finds the routers on the way to an address. The last hop is the destination, or a device that did not let
/// the probes go on. If no such device answers, the trace goes as far as it may.
///
/// The future can be dropped at any time. It needs a tokio runtime with I/O and time.
///
/// # Errors
///
/// When the address or an option is invalid, the adapter does not exist, this user must not ping, or this
/// computer cannot send the first probe.
pub async fn trace(address: IpAddr, options: &TraceOptions) -> Result<Vec<Hop>> {
    let address = address.to_canonical();
    options.check()?;
    let mut socket = EchoSocket::open(address, options.interface.as_deref(), SIZE)?;
    socket.keep_checksum();
    let mut route = Route::new(address, options);
    loop {
        while route.waiting.len() < IN_FLIGHT
            && let Some((sequence, ttl)) = route.next()
        {
            socket.set_ttl(ttl)?;
            let (sent, result) = socket.send(sequence);
            match result {
                Ok(()) => route.send(sequence, sent),
                Err(failure) if sequence == 0 => {
                    return Err(Error::io("send a probe", failure.error));
                }
                // Not worth losing what is known by now.
                Err(_) => {}
            }
        }
        let Some(deadline) = route.deadline() else {
            return Ok(route.hops());
        };
        tokio::select! {
            ready = socket.ready() => ready?,
            () = until(Some(deadline)) => {}
        }
        // All that came until now is read before anything counts as lost, even if this took a while.
        let read_until = socket
            .receive(|incoming| route.receive(incoming, Instant::now()))
            .await?;
        route.expire(read_until);
    }
}

/// An answer to a probe.
#[derive(Debug, Clone, PartialEq)]
struct Response {
    from: IpAddr,
    rtt_ms: f64,
    reached: bool,
    error: Option<ProbeError>,
}

/// Knows what became of each probe.
///
/// The first probes to all hops come first, then the second ones, and so on. That way routers get some time
/// between their probes, and all but the first round know where the route ends.
#[derive(Debug)]
struct Route {
    destination: IpAddr,
    max_hops: u8,
    timeout: Duration,
    /// Where the route ends, as far as it is known.
    last: u8,
    /// All probes, by their sequence number.
    probes: Vec<Probe>,
    /// The sequence number of the next probe.
    next: u16,
    /// The probes under way, in their order.
    waiting: VecDeque<u16>,
}

#[derive(Debug, Clone, Default)]
struct Probe {
    sent: Option<Instant>,
    response: Option<Response>,
}

impl Route {
    fn new(destination: IpAddr, options: &TraceOptions) -> Self {
        let count = usize::from(options.max_hops) * usize::from(options.probes_per_hop);
        Self {
            destination,
            max_hops: options.max_hops,
            timeout: options.timeout,
            last: options.max_hops,
            probes: vec![Probe::default(); count],
            next: 0,
            waiting: VecDeque::new(),
        }
    }

    /// The distance that a probe is for.
    const fn ttl(&self, sequence: u16) -> u8 {
        (sequence % self.max_hops as u16) as u8 + 1
    }

    /// The sequence number and distance of the next probe to send. `None` if there is none.
    fn next(&mut self) -> Option<(u16, u8)> {
        while usize::from(self.next) < self.probes.len() {
            let sequence = self.next;
            self.next += 1;
            let ttl = self.ttl(sequence);
            if ttl <= self.last {
                return Some((sequence, ttl));
            }
        }
        None
    }

    /// Notes that a probe was sent.
    fn send(&mut self, sequence: u16, sent: Instant) {
        if let Some(probe) = self.probes.get_mut(usize::from(sequence)) {
            probe.sent = Some(sent);
            self.waiting.push_back(sequence);
        }
    }

    /// When the next probe is lost.
    fn deadline(&self) -> Option<Instant> {
        let oldest = usize::from(*self.waiting.front()?);
        self.probes.get(oldest)?.sent?.checked_add(self.timeout)
    }

    /// Stops waiting for probes that were not answered in time.
    fn expire(&mut self, now: Instant) {
        while self.deadline().is_some_and(|deadline| deadline <= now) {
            self.waiting.pop_front();
        }
    }

    /// Takes what the socket received. `now` is when it was read.
    fn receive(&mut self, incoming: Incoming, now: Instant) {
        let (reached, error) = match incoming.answer {
            Answer::Reply { .. } => (true, None),
            Answer::Error(ProbeError::TtlExceeded) => (false, None),
            Answer::Error(ProbeError::Redirect { .. }) => return,
            Answer::Error(error) => (incoming.from == Some(self.destination), Some(error)),
        };
        let sequence = incoming.sequence;
        let Some(probe) = self.probes.get_mut(usize::from(sequence)) else {
            return;
        };
        let (Some(sent), None, Some(from)) = (probe.sent, &probe.response, incoming.from) else {
            return;
        };
        let ends_here = reached || error.is_some();
        // An answer from before its probe means that the wall clock was set.
        let rtt = incoming
            .at
            .checked_duration_since(sent)
            .unwrap_or_else(|| now.saturating_duration_since(sent));
        probe.response = Some(Response {
            from,
            rtt_ms: milliseconds(rtt.as_nanos()),
            reached,
            error,
        });
        if ends_here {
            self.last = self.last.min(self.ttl(sequence));
        }
        let mut waiting = std::mem::take(&mut self.waiting);
        waiting.retain(|other| *other != sequence && self.ttl(*other) <= self.last);
        self.waiting = waiting;
    }

    fn hops(&self) -> Vec<Hop> {
        (1..=self.last).map(|ttl| self.hop(ttl)).collect()
    }

    fn hop(&self, ttl: u8) -> Hop {
        let mut hop = Hop {
            ttl,
            responders: Vec::new(),
            lost: 0,
            reached: false,
        };
        let probes = self.probes.iter().skip(usize::from(ttl) - 1);
        for probe in probes.step_by(usize::from(self.max_hops)) {
            let Some(response) = &probe.response else {
                hop.lost += 1;
                continue;
            };
            hop.reached |= response.reached;
            let known = hop
                .responders
                .iter_mut()
                .find(|known| known.address == response.from && known.error == response.error);
            match known {
                Some(known) => known.rtts_ms.push(response.rtt_ms),
                None => hop.responders.push(Responder {
                    address: response.from,
                    rtts_ms: vec![response.rtt_ms],
                    error: response.error.clone(),
                }),
            }
        }
        hop
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    fn route(max_hops: u8, probes_per_hop: u8) -> (Route, Instant) {
        let options = TraceOptions {
            max_hops,
            probes_per_hop,
            timeout: 100 * MS,
            interface: None,
        };
        let destination = "198.51.100.1".parse().unwrap();
        (Route::new(destination, &options), Instant::now())
    }

    /// Sends the next probe, if there is one.
    fn send(route: &mut Route, now: Instant) -> Option<(u16, u8)> {
        let (sequence, ttl) = route.next()?;
        route.send(sequence, now);
        Some((sequence, ttl))
    }

    fn incoming(sequence: u16, from: &str, at: Instant, answer: Answer) -> Incoming {
        Incoming {
            sequence,
            from: Some(from.parse().unwrap()),
            at,
            answer,
        }
    }

    fn exceeded(sequence: u16, from: &str, at: Instant) -> Incoming {
        incoming(sequence, from, at, Answer::Error(ProbeError::TtlExceeded))
    }

    fn reply(sequence: u16, from: &str, at: Instant) -> Incoming {
        incoming(sequence, from, at, Answer::Reply { ttl: None })
    }

    /// Reads something at the time when it came.
    fn receive(route: &mut Route, incoming: Incoming) {
        let now = incoming.at;
        route.receive(incoming, now);
    }

    #[test]
    fn probes_go_out_in_rounds() {
        let (mut route, start) = route(3, 2);
        let sent: Vec<_> = std::iter::from_fn(|| send(&mut route, start)).collect();
        assert_eq!(sent, [(0, 1), (1, 2), (2, 3), (3, 1), (4, 2), (5, 3)]);
        assert_eq!(route.deadline(), Some(start + 100 * MS));
    }

    #[test]
    fn the_destination_ends_the_route() {
        let (mut route, start) = route(5, 2);
        for expected in 0..5 {
            assert_eq!(
                send(&mut route, start).map(|(sequence, _)| sequence),
                Some(expected)
            );
        }
        receive(&mut route, exceeded(0, "192.0.2.1", start + MS));
        // Those that go further than the destination may be answered first.
        receive(&mut route, reply(4, "198.51.100.1", start + 5 * MS));
        assert_eq!(route.last, 5);
        receive(&mut route, reply(2, "198.51.100.1", start + 6 * MS));
        assert_eq!(route.last, 3);
        assert_eq!(Vec::from(route.waiting.clone()), [1]);

        let later = start + 10 * MS;
        let rest: Vec<_> = std::iter::from_fn(|| send(&mut route, later)).collect();
        assert_eq!(rest, [(5, 1), (6, 2), (7, 3)]);
        receive(&mut route, exceeded(5, "192.0.2.1", later + 3 * MS));
        receive(&mut route, exceeded(6, "192.0.2.2", later + 4 * MS));
        route.expire(start + 100 * MS);
        assert_eq!(Vec::from(route.waiting.clone()), [7]);
        receive(&mut route, reply(7, "198.51.100.1", later + 7 * MS));
        assert_eq!(route.deadline(), None);

        let hops = route.hops();
        let responder = |address: &str, rtts: &[f64]| Responder {
            address: address.parse().unwrap(),
            rtts_ms: rtts.to_vec(),
            error: None,
        };
        assert_eq!(
            hops,
            [
                Hop {
                    ttl: 1,
                    responders: vec![responder("192.0.2.1", &[1.0, 3.0])],
                    lost: 0,
                    reached: false,
                },
                Hop {
                    ttl: 2,
                    responders: vec![responder("192.0.2.2", &[4.0])],
                    lost: 1,
                    reached: false,
                },
                Hop {
                    ttl: 3,
                    responders: vec![responder("198.51.100.1", &[6.0, 7.0])],
                    lost: 0,
                    reached: true,
                },
            ]
        );
    }

    #[test]
    fn an_error_ends_the_route() {
        let (mut route, start) = route(4, 1);
        while send(&mut route, start).is_some() {}
        receive(&mut route, exceeded(0, "192.0.2.1", start));
        receive(
            &mut route,
            incoming(1, "192.0.2.2", start, Answer::Error(ProbeError::Prohibited)),
        );
        assert_eq!(route.deadline(), None);
        let hops = route.hops();
        assert_eq!(hops.len(), 2);
        assert!(!hops[1].reached);
        assert_eq!(hops[1].responders[0].error, Some(ProbeError::Prohibited));
    }

    #[test]
    fn the_destination_can_answer_with_an_error() {
        for (from, reached) in [("198.51.100.1", true), ("192.0.2.2", false)] {
            let (mut route, start) = route(3, 1);
            while send(&mut route, start).is_some() {}
            let error = Answer::Error(ProbeError::PortUnreachable);
            receive(&mut route, incoming(1, from, start, error));
            let hops = route.hops();
            assert_eq!((hops.len(), hops[1].reached), (2, reached));
        }
    }

    #[test]
    fn a_clock_that_was_set_does_not_matter() {
        let (mut route, start) = route(1, 1);
        send(&mut route, start + 5 * MS);
        route.receive(exceeded(0, "192.0.2.1", start), start + 7 * MS);
        assert_eq!(route.hops()[0].responders[0].rtts_ms, [2.0]);
    }

    #[test]
    fn probes_that_cannot_be_sent_are_lost() {
        let (mut route, start) = route(2, 2);
        send(&mut route, start);
        receive(&mut route, exceeded(0, "192.0.2.1", start));
        while route.next().is_some() {}
        assert_eq!(route.deadline(), None);
        let lost: Vec<_> = route.hops().iter().map(|hop| hop.lost).collect();
        assert_eq!(lost, [1, 2]);
    }

    #[test]
    fn several_routers_can_be_at_the_same_distance() {
        let (mut route, start) = route(1, 3);
        while send(&mut route, start).is_some() {}
        receive(&mut route, exceeded(0, "192.0.2.1", start));
        receive(&mut route, exceeded(1, "192.0.2.2", start));
        receive(&mut route, exceeded(2, "192.0.2.1", start));
        let hops = route.hops();
        let counts: Vec<_> = hops[0]
            .responders
            .iter()
            .map(|responder| responder.rtts_ms.len())
            .collect();
        assert_eq!(counts, [2, 1]);
    }

    #[test]
    fn silent_hops_are_reported() {
        let (mut route, start) = route(2, 2);
        while send(&mut route, start).is_some() {}
        receive(&mut route, exceeded(0, "192.0.2.1", start + MS));
        route.expire(start + 99 * MS);
        assert_eq!(route.waiting.len(), 3);
        route.expire(start + 100 * MS);
        assert_eq!(route.deadline(), None);
        let hops = route.hops();
        assert_eq!((hops[0].lost, hops[1].lost), (1, 2));
        assert!(hops[1].responders.is_empty());
    }

    #[test]
    fn unexpected_answers_are_ignored() {
        let (mut route, start) = route(2, 2);
        receive(&mut route, reply(0, "192.0.2.1", start));
        send(&mut route, start);
        let redirect = ProbeError::Redirect { gateway: None };
        receive(
            &mut route,
            incoming(0, "192.0.2.1", start, Answer::Error(redirect)),
        );
        receive(&mut route, reply(1, "192.0.2.1", start));
        receive(&mut route, reply(u16::MAX, "192.0.2.1", start));
        assert_eq!(route.waiting.len(), 1);
        receive(&mut route, exceeded(0, "192.0.2.1", start));
        receive(&mut route, reply(0, "192.0.2.9", start));
        assert_eq!(route.last, 2);
        assert_eq!(route.hops()[0].responders.len(), 1);
    }

    #[test]
    fn the_largest_trace_fits_the_sequence_numbers() {
        let (mut route, start) = route(u8::MAX, u8::MAX);
        let mut count = 0;
        let mut last = None;
        while let Some(sent) = send(&mut route, start) {
            last = Some(sent);
            count += 1;
            route.waiting.clear();
        }
        assert_eq!(count, 255 * 255);
        assert_eq!(last, Some((255 * 255 - 1, 255)));
    }

    #[test]
    fn invalid_options_are_refused() {
        let check = |change: &dyn Fn(&mut TraceOptions)| {
            let mut options = TraceOptions::default();
            change(&mut options);
            options.check().is_ok()
        };
        assert!(check(&|_| {}));
        assert!(!check(&|options| options.max_hops = 0));
        assert!(!check(&|options| options.probes_per_hop = 0));
        assert!(!check(&|options| options.timeout = Duration::ZERO));
    }

    #[tokio::test]
    async fn this_computer_is_one_hop_away() {
        let options = TraceOptions {
            max_hops: 4,
            timeout: Duration::from_secs(10),
            interface: Some("lo".to_owned()),
            ..TraceOptions::default()
        };
        for address in ["127.0.0.1", "::1"] {
            let address = address.parse().unwrap();
            let hops = match trace(address, &options).await {
                Ok(hops) => hops,
                Err(Error::Io { what, source }) => {
                    eprintln!("skipped: cannot {what}: {source}");
                    continue;
                }
                Err(error) => panic!("{error:?}"),
            };
            let [hop] = &hops[..] else {
                panic!("{hops:?}");
            };
            assert!(hop.reached);
            assert_eq!((hop.ttl, hop.lost), (1, 0));
            let [responder] = &hop.responders[..] else {
                panic!("{hops:?}");
            };
            assert_eq!(responder.address, address);
            assert_eq!(responder.rtts_ms.len(), 3);
            assert_eq!(responder.error, None);
        }
    }

    #[tokio::test]
    async fn silence_ends_a_trace() {
        // By default, computers do not reply to this. It does not leave this one.
        let address = "224.0.0.1".parse().unwrap();
        let options = TraceOptions {
            max_hops: 20,
            probes_per_hop: 1,
            timeout: 50 * MS,
            interface: Some("lo".to_owned()),
        };
        let running = tokio::time::timeout(Duration::from_secs(60), trace(address, &options));
        match running.await.unwrap() {
            Ok(hops) if hops.iter().any(|hop| !hop.responders.is_empty()) => {
                eprintln!("skipped: {hops:?}");
            }
            Ok(hops) => {
                assert_eq!(hops.len(), 20);
                assert!(hops.iter().all(|hop| hop.lost == 1 && !hop.reached));
            }
            Err(error) => eprintln!("skipped: {}", error.chain()),
        }
    }

    #[test]
    fn traces_can_run_in_tasks() {
        fn needs_send(_: impl Send) {}
        let options = TraceOptions::default();
        needs_send(trace(IpAddr::from([127, 0, 0, 1]), &options));
    }
}
