//! Repeated readings, and what happened between them.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::client::Switch;
use crate::error::{Error, Result};
use crate::mac::Mac;
use crate::port::PortId;
use crate::status::{
    Bpdus, Counters, Direction, LoopState, PortStatus, SpanningTree, StpPort, SystemInfo, Wide,
    root_of,
};

/// How far, in seconds, this computer's clock and the switch's uptime can drift apart between samples without
/// meaning a restart.
const CLOCK_TOLERANCE: f64 = 60.0;

/// What 32 bits can count to, plus one.
const WRAP: u64 = 1 << 32;

/// What changes over time, read at one moment.
///
/// The parts are read one after the other, which takes a moment.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Sample {
    /// What the configuration calls the switch.
    pub key: String,
    /// The switch's Ethernet address.
    pub mac: Option<Mac>,
    /// When the counters were read, in seconds since 1970, by this computer's clock.
    pub unix_time: f64,
    /// Seconds since the switch's last restart.
    pub uptime_s: Option<u64>,
    /// The firmware version.
    pub firmware: Option<String>,
    /// Percent of the time in which the CPU had nothing to do.
    pub cpu_idle_percent: Option<f64>,
    /// The ports.
    pub ports: Vec<PortStatus>,
    /// The counters of the ports.
    pub counters: Vec<Counters>,
    /// The root of spanning tree.
    pub root: Option<Mac>,
    /// The spanning tree state of the ports. Empty if spanning tree is off.
    pub stp: Vec<StpPort>,
    /// Spanning tree messages.
    pub bpdus: Vec<Bpdus>,
    /// What loopback detection says.
    pub loops: Vec<LoopState>,
    /// The ports at which addresses were seen. Not stored, as they tell who is at home.
    #[serde(skip)]
    pub macs: BTreeMap<Mac, PortId>,
}

/// What went through a port in one direction between two samples.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub struct Traffic {
    /// The average speed. `None` if it cannot be told.
    pub mbps: Option<f64>,
    /// Frames.
    pub frames: Option<u64>,
    /// Frames that were thrown away.
    pub discards: Option<u64>,
    /// Frames with errors.
    pub errors: Option<u64>,
}

/// What went through a port between two samples.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct PortTraffic {
    /// The port.
    pub port: PortId,
    /// What the port received.
    pub rx: Traffic,
    /// What the port sent.
    pub tx: Traffic,
}

impl PortTraffic {
    /// Frames that were lost, in both directions.
    #[must_use]
    pub fn lost(&self) -> u64 {
        [
            self.rx.discards,
            self.rx.errors,
            self.tx.discards,
            self.tx.errors,
        ]
        .iter()
        .flatten()
        .fold(0, |sum, value| sum.saturating_add(*value))
    }
}

/// What happened between two samples.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Interval {
    /// The time between the samples.
    pub seconds: f64,
    /// Traffic per port.
    pub ports: Vec<PortTraffic>,
    /// What a person would want to know.
    pub events: Vec<String>,
}

/// How a counter went from one value to another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reset {
    /// It went on.
    No,
    /// It started at 0 in between.
    Yes,
}

/// How much a counter grew. `None` if that cannot be told. `wraps` tells whether it can start over by itself.
fn growth(old: Option<u64>, new: Option<u64>, reset: Reset, wraps: bool) -> Option<u64> {
    let (old, new) = (old?, new?);
    match reset {
        Reset::Yes => Some(new),
        Reset::No if new >= old => Some(new - old),
        // A counter of 32 bits that started over.
        Reset::No if wraps && old < WRAP => Some(new + (WRAP - old)),
        Reset::No => None,
    }
}

/// Whether the counters of a port were cleared. A single one that shrank may be a counter that started over, unless
/// it has more than 32 bits, or counts what is rare.
fn was_cleared(old: &Counters, new: &Counters, wide: Wide) -> bool {
    let shrank = |old: Option<u64>, new: Option<u64>| matches!((old, new), (Some(old), Some(new)) if new < old);
    let rare = |now: &Counters| {
        [
            now.rx.discards,
            now.rx.errors,
            now.tx.discards,
            now.tx.errors,
        ]
    };
    if rare(old)
        .into_iter()
        .zip(rare(new))
        .any(|(old, new)| shrank(old, new))
    {
        return true;
    }
    let pairs = || old.values().into_iter().zip(new.values());
    let cannot_wrap = |place: usize| {
        if place.is_multiple_of(6) {
            wide.octets
        } else {
            wide.frames
        }
    };
    if pairs()
        .enumerate()
        .any(|(place, (old, new))| cannot_wrap(place) && shrank(old, new))
    {
        return true;
    }
    let smaller = pairs().filter(|(old, new)| shrank(*old, *new)).count();
    let moved = pairs()
        .filter(|(old, _)| old.is_some_and(|old| old > 0))
        .count();
    // Errors stay at 0 on a good day, so only what counted at all is compared.
    smaller > 1 && smaller * 2 > moved || smaller == 1 && moved == 1
}

fn traffic(
    old: &Direction,
    new: &Direction,
    reset: Reset,
    seconds: f64,
    speed: Option<u64>,
    wide: Wide,
) -> Traffic {
    let frames = [
        growth(old.unicast, new.unicast, reset, !wide.frames),
        growth(old.multicast, new.multicast, reset, !wide.frames),
        growth(old.broadcast, new.broadcast, reset, !wide.frames),
    ];
    let octets = growth(old.octets, new.octets, reset, !wide.octets);
    // A counter of 32 bits can start over several times. How often is not known.
    let most = speed.map(|mbps| mbps as f64 * 1e6 / 8.0 * seconds);
    let ambiguous = !wide.octets && most.is_none_or(|most| most >= WRAP as f64);
    Traffic {
        // A rate since a restart would be for another time than the interval's.
        mbps: octets
            .filter(|_| reset == Reset::No && seconds > 0.0 && !ambiguous)
            .map(|octets| octets as f64 * 8.0 / 1e6 / seconds),
        frames: frames.iter().any(Option::is_some).then(|| {
            frames
                .iter()
                .flatten()
                .fold(0, |sum: u64, value| sum.saturating_add(*value))
        }),
        discards: growth(old.discards, new.discards, reset, false),
        errors: growth(old.errors, new.errors, reset, false),
    }
}

impl Sample {
    /// Which counters are known to have more than 32 bits.
    #[must_use]
    pub fn wide_counters(&self) -> Wide {
        self.counters
            .iter()
            .map(Counters::wide)
            .fold(Wide::default(), Wide::or)
    }

    fn port(&self, port: PortId) -> Option<&PortStatus> {
        self.ports.iter().find(|status| status.port == port)
    }
}

impl Interval {
    /// Compares two samples of the same switch.
    ///
    /// `wide` tells which counters are known to have more than 32 bits, from earlier samples. Rates of fast ports
    /// are not known without that: at 10 Gbps, 32 bits are full after three seconds.
    #[must_use]
    pub fn between(old: &Sample, new: &Sample, wide: Wide) -> Self {
        let seconds = new.unix_time - old.unix_time;
        let wide = wide.or(old.wide_counters()).or(new.wide_counters());
        let mut events = Vec::new();
        // Uptime goes on with the time, unless the switch restarted.
        let restarted = matches!((old.uptime_s, new.uptime_s), (Some(old), Some(new))
            if new < old || (new as f64) + CLOCK_TOLERANCE < old as f64 + seconds);
        if restarted {
            events.push(format!(
                "the switch restarted, {} s ago. What was not saved to flash is lost",
                new.uptime_s.unwrap_or_default()
            ));
        }
        if old.mac != new.mac {
            events.push("another switch answers".to_owned());
        }
        if old.firmware != new.firmware {
            let show = |text: &Option<String>| text.clone().unwrap_or_else(|| "unknown".to_owned());
            events.push(format!(
                "firmware: {} -> {}",
                show(&old.firmware),
                show(&new.firmware)
            ));
        }
        compare_ports(old, new, &mut events);
        compare_trees(old, new, restarted, &mut events);
        compare_loops(old, new, &mut events);
        for (mac, port) in &new.macs {
            if let Some(before) = old.macs.get(mac).filter(|before| *before != port) {
                events.push(format!("{mac} moved from port {before} to port {port}"));
            }
        }
        let mut ports = Vec::new();
        for now in &new.counters {
            let Some(before) = old.counters.iter().find(|old| old.port == now.port) else {
                continue;
            };
            let cleared = was_cleared(before, now, wide);
            if cleared && !restarted {
                events.push(format!("port {}: the counters were cleared", now.port));
            }
            let reset = if restarted || cleared {
                Reset::Yes
            } else {
                Reset::No
            };
            let speed = new.port(now.port).and_then(|port| port.mbps);
            let of = |old, new| traffic(old, new, reset, seconds, speed, wide);
            let port = PortTraffic {
                port: now.port,
                rx: of(&before.rx, &now.rx),
                tx: of(&before.tx, &now.tx),
            };
            // After a restart, the count is for another time.
            let errors = |traffic: &Traffic| traffic.errors.unwrap_or_default();
            let errors = errors(&port.rx).saturating_add(errors(&port.tx));
            if errors > 0 && reset == Reset::No {
                events.push(format!("port {}: {errors} frames with errors", now.port));
            }
            ports.push(port);
        }
        Self {
            seconds,
            ports,
            events,
        }
    }

    /// Frames that were lost at all ports.
    #[must_use]
    pub fn lost(&self) -> u64 {
        self.ports
            .iter()
            .fold(0, |sum, port| sum.saturating_add(port.lost()))
    }
}

fn compare_ports(old: &Sample, new: &Sample, events: &mut Vec<String>) {
    for now in &new.ports {
        let Some(before) = old.port(now.port) else {
            continue;
        };
        if before.up != now.up || before.mbps != now.mbps || before.full_duplex != now.full_duplex {
            events.push(format!(
                "port {}: {} -> {}",
                now.port,
                before.link_text(),
                now.link_text()
            ));
        }
        if before.enabled != now.enabled {
            let state = if now.enabled == Some(true) {
                "on"
            } else {
                "off"
            };
            events.push(format!("port {}: somebody turned it {state}", now.port));
        }
    }
}

fn compare_trees(old: &Sample, new: &Sample, restarted: bool, events: &mut Vec<String>) {
    if old.root != new.root {
        let show = |mac: Option<Mac>| mac.map_or_else(|| "none".to_owned(), |mac| mac.to_string());
        events.push(format!(
            "root of spanning tree: {} -> {}",
            show(old.root),
            show(new.root)
        ));
    }
    for now in &new.stp {
        let Some(before) = old.stp.iter().find(|before| before.port == now.port) else {
            continue;
        };
        if before.role != now.role || before.state != now.state {
            let show = |port: &StpPort| {
                format!(
                    "{}/{}",
                    port.role.as_deref().unwrap_or("unknown"),
                    port.state.as_deref().unwrap_or("unknown")
                )
            };
            events.push(format!(
                "port {}: spanning tree {} -> {}",
                now.port,
                show(before),
                show(now)
            ));
        }
    }
    if root_of(&old.stp) != root_of(&new.stp) && !new.stp.is_empty() {
        events.push(match root_of(&new.stp) {
            Some(None) => "this switch is the root of spanning tree now".to_owned(),
            Some(Some(port)) => format!("the root of spanning tree is at port {port} now"),
            None => "it cannot be told any more where the root of spanning tree is".to_owned(),
        });
    }
    if restarted {
        return;
    }
    for now in &new.bpdus {
        let before = old.bpdus.iter().find(|before| before.port == now.port);
        let invalid = before.and_then(|before| now.invalid?.checked_sub(before.invalid?));
        if let Some(invalid) = invalid.filter(|invalid| *invalid > 0) {
            events.push(format!(
                "port {}: {invalid} spanning tree messages that were not understood",
                now.port
            ));
        }
    }
}

fn compare_loops(old: &Sample, new: &Sample, events: &mut Vec<String>) {
    for now in &new.loops {
        let before = old.loops.iter().find(|before| before.port == now.port);
        if before.is_some_and(|before| before.state != now.state) {
            events.push(format!(
                "port {}: loopback detection says {}",
                now.port,
                now.state.as_deref().unwrap_or("nothing")
            ));
        }
    }
}

/// Leaves out what the switch does not have, such as spanning tree while it is off, or what it tells in an unknown
/// way.
fn if_there<T: Default>(result: Result<T>) -> Result<T> {
    match result {
        Err(
            Error::Unavailable { .. }
            | Error::Api { .. }
            | Error::Answer { .. }
            | Error::Forbidden { .. },
        ) => Ok(T::default()),
        other => other,
    }
}

impl Switch {
    /// Takes a sample.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read.
    pub async fn sample(&mut self) -> Result<Sample> {
        let SystemInfo {
            uptime_s,
            firmware,
            mac,
            ..
        } = self.system().await?;
        let unix_time = crate::unix_time_f64();
        let counters = self.counters().await?;
        let ports = self.ports().await?;
        let SpanningTree { root, bpdus, .. } = if_there(self.spanning_tree().await)?;
        let stp = if_there(self.stp_ports().await)?;
        let loops = if_there(self.loops().await)?;
        let macs = if_there(self.mac_table().await)?
            .into_iter()
            .filter_map(|entry| Some((entry.mac?, entry.port?)))
            .collect();
        // Not worth giving up for.
        let load = self.load().await.unwrap_or_default();
        Ok(Sample {
            key: self.key().to_owned(),
            mac,
            unix_time,
            uptime_s,
            firmware,
            cpu_idle_percent: load.cpu_idle_percent,
            ports,
            counters,
            root: root.mac,
            stp,
            bpdus,
            loops,
            macs,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const WIDE: Wide = Wide {
        octets: true,
        frames: true,
    };

    fn counters(octets: u64, frames: u64, errors: u64) -> Counters {
        let direction = Direction {
            octets: Some(octets),
            octets_64: false,
            unicast: Some(frames),
            multicast: Some(frames / 10),
            broadcast: Some(0),
            discards: Some(0),
            errors: Some(errors),
        };
        Counters {
            port: PortId::Physical(1),
            rx: direction,
            tx: direction,
        }
    }

    fn sample(seconds: f64, octets: u64, frames: u64) -> Sample {
        let port = json!({"portID": "1", "enable": true, "linkSpeed": "1G"});
        let tree = json!({"portID": "1", "portRole": "Designated", "portState": "Forwarding"});
        Sample {
            key: "switch".to_owned(),
            mac: Some(Mac::new([2, 0, 0, 0, 0, 1])),
            unix_time: 1000.0 + seconds,
            uptime_s: Some(5000 + seconds as u64),
            firmware: Some("v1.00.16".to_owned()),
            ports: vec![PortStatus::parse(&port).unwrap()],
            counters: vec![counters(octets, frames, 0)],
            root: Some(Mac::new([2, 0, 0, 0, 0, 1])),
            stp: vec![StpPort::parse(&tree).unwrap()],
            bpdus: vec![Bpdus {
                port: PortId::Physical(1),
                rx: Some(1),
                tx: Some(1),
                invalid: Some(0),
            }],
            loops: LoopState::parse_all(
                &json!({"status": [{"portNo": 1, "portStatus": "Normal"}]}),
            ),
            macs: [(Mac::new([2, 0, 0, 0, 0, 9]), PortId::Physical(1))].into(),
            ..Sample::default()
        }
    }

    #[test]
    fn rates_are_per_interval() {
        let old = sample(0.0, 1_000_000, 1000);
        let new = sample(10.0, 2_250_000, 1500);
        let interval = Interval::between(&old, &new, Wide::default());
        assert_eq!(interval.ports[0].rx.mbps, Some(1.0));
        assert_eq!(interval.ports[0].rx.frames, Some(550));
        assert_eq!(
            (interval.lost(), interval.events.len()),
            (0, 0),
            "{interval:?}"
        );
    }

    #[test]
    fn losses_are_counted_and_told() {
        let old = sample(0.0, 1_000_000, 1000);
        let mut new = sample(10.0, 1_000_000, 1000);
        new.counters[0].rx.errors = Some(3);
        new.counters[0].tx.discards = Some(4);
        let interval = Interval::between(&old, &new, Wide::default());
        assert_eq!(interval.lost(), 7);
        assert_eq!(interval.events, ["port 1: 3 frames with errors"]);
    }

    #[test]
    fn counters_of_32_bits_start_over() {
        let old = sample(0.0, WRAP - 1_000_000, 1000);
        let new = sample(10.0, 250_000, 1500);
        let interval = Interval::between(&old, &new, Wide::default());
        assert_eq!(interval.ports[0].rx.mbps, Some(1.0));
        assert!(interval.events.is_empty(), "{:?}", interval.events);
        // At 1 Gbps, 32 bits are full after 34 seconds.
        let late = sample(60.0, 250_000, 1500);
        assert_eq!(
            Interval::between(&old, &late, Wide::default()).ports[0]
                .rx
                .mbps,
            None
        );
        // Unless the counters are known to have more.
        let new = sample(60.0, WRAP, 1500);
        assert!(
            Interval::between(&old, &new, Wide::default()).ports[0]
                .rx
                .mbps
                .is_some()
        );
        let (old, new) = (sample(0.0, 1000, 1), sample(60.0, 2000, 2));
        assert_eq!(
            Interval::between(&old, &new, Wide::default()).ports[0]
                .rx
                .mbps,
            None
        );
        assert!(
            Interval::between(&old, &new, WIDE).ports[0]
                .rx
                .mbps
                .is_some()
        );
        // A counter of 64 bits does not start over.
        assert_eq!(growth(Some(WRAP + 5), Some(1), Reset::No, true), None);
        assert_eq!(growth(Some(5), Some(1), Reset::No, false), None);
    }

    /// Somebody clears the counters of a busy port twice. What is busy has passed its old value by the next look.
    #[test]
    fn errors_never_start_over_by_themselves() {
        for wide in [Wide::default(), WIDE] {
            let mut old = sample(0.0, 1_000_000, 1000);
            old.counters[0].rx.errors = Some(5);
            old.counters[0].tx.discards = Some(5);
            let new = sample(10.0, 2_000_000, 2000);
            let interval = Interval::between(&old, &new, wide);
            assert_eq!(interval.events, ["port 1: the counters were cleared"]);
            assert_eq!(interval.lost(), 0);
        }
        // Nor do counters that have more than 32 bits.
        let old = sample(0.0, WRAP + 1_000_000, 1000);
        let new = sample(10.0, 1_000_000, 2000);
        let interval = Interval::between(&old, &new, Wide::default());
        assert_eq!(interval.events, ["port 1: the counters were cleared"]);
        assert_eq!(interval.ports[0].rx.mbps, None);
    }

    /// The switch counts bytes with 64 bits, and frames with what may be 32.
    #[test]
    fn frames_can_start_over_while_bytes_cannot() {
        let mut old = sample(0.0, 9_000_000_000, 1000);
        let mut new = sample(10.0, 9_001_000_000, 1000);
        old.counters[0].rx.unicast = Some(WRAP - 5);
        new.counters[0].rx.unicast = Some(95);
        let interval = Interval::between(&old, &new, Wide::default());
        assert_eq!(interval.events, [""; 0]);
        assert_eq!(interval.ports[0].rx.frames, Some(100));
        assert_eq!(interval.ports[0].rx.mbps, Some(0.8));
    }

    #[test]
    fn cleared_counters_are_not_traffic() {
        let old = sample(0.0, 4_000_000_000, 900_000);
        let new = sample(10.0, 1000, 10);
        let interval = Interval::between(&old, &new, Wide::default());
        assert_eq!(interval.events, ["port 1: the counters were cleared"]);
        assert_eq!(interval.ports[0].rx.mbps, None);
        assert_eq!(interval.ports[0].rx.frames, Some(11));
    }

    #[test]
    fn restarts_are_told_once() {
        let old = sample(0.0, 4_000_000_000, 900_000);
        for (uptime, seconds) in [(5, 10.0), (4000, 10_000.0)] {
            let mut new = sample(seconds, 1000, 10);
            new.uptime_s = Some(uptime);
            new.counters[0].rx.errors = Some(2);
            let interval = Interval::between(&old, &new, Wide::default());
            assert_eq!(interval.events.len(), 1, "{:?}", interval.events);
            assert!(interval.events[0].contains("restarted"));
            assert_eq!(interval.ports[0].rx.mbps, None);
        }
        // The clocks drift a little.
        let mut new = sample(3600.0, 4_000_001_000, 900_010);
        new.uptime_s = Some(5000 + 3590);
        assert!(
            Interval::between(&old, &new, Wide::default())
                .events
                .is_empty()
        );
    }

    /// The switch's clock is not compared. Its uptime may go along with it, by 26 years.
    #[test]
    fn a_clock_that_jumps_is_not_a_restart() {
        let old = sample(0.0, 1_000_000, 1000);
        let mut new = sample(10.0, 2_250_000, 1500);
        new.uptime_s = new.uptime_s.map(|uptime| uptime + 848_315_200);
        let interval = Interval::between(&old, &new, Wide::default());
        assert_eq!(interval.events, [""; 0]);
        assert_eq!(interval.ports[0].rx.mbps, Some(1.0));
        // A restart after that is one.
        let late = sample(20.0, 1000, 10);
        let events = Interval::between(&new, &late, Wide::default()).events;
        assert!(events[0].contains("restarted"), "{events:?}");
    }

    #[test]
    fn changes_are_events() {
        let old = sample(0.0, 1000, 10);
        let mut new = sample(10.0, 1000, 10);
        let port = json!({"portID": "1", "enable": true, "linkSpeed": "100M_F"});
        new.ports = vec![PortStatus::parse(&port).unwrap()];
        new.root = Some(Mac::new([2, 0, 0, 0, 0, 2]));
        let tree = json!({"portID": "1", "portRole": "Alternate", "portState": "Discarding"});
        new.stp = vec![StpPort::parse(&tree).unwrap()];
        new.bpdus[0].invalid = Some(2);
        new.loops[0].state = Some("Loop".to_owned());
        new.macs = [(Mac::new([2, 0, 0, 0, 0, 9]), PortId::Physical(2))].into();
        new.firmware = None;
        new.mac = None;
        let events = Interval::between(&old, &new, Wide::default()).events;
        for (text, count) in [
            ("1000 Mbps -> 100 Mbps", 1),
            ("02:00:00:00:00:01 -> 02:00:00:00:00:02", 1),
            ("Designated/Forwarding -> Alternate/Discarding", 1),
            ("cannot be told any more", 1),
            ("2 spanning tree messages", 1),
            ("detection says Loop", 1),
            ("02:00:00:00:00:09 moved from port 1 to port 2", 1),
            ("firmware: v1.00.16 -> unknown", 1),
            ("another switch answers", 1),
        ] {
            let found = events.iter().filter(|event| event.contains(text)).count();
            assert_eq!(found, count, "{text}: {events:?}");
        }
        assert_eq!(events.len(), 9, "{events:?}");
    }

    #[test]
    fn stored_samples_do_not_tell_who_is_at_home() {
        let text = serde_json::to_string(&sample(0.0, 1, 1)).unwrap();
        assert!(!text.contains("02:00:00:00:00:09"), "{text}");
    }
}
