//! Repeated readings of units, and what happened between them.

use std::collections::BTreeMap;
use std::fmt;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::unit::{Role, UnitStatus, WanKind};

/// How far, in seconds, a unit's uptime can be behind without meaning a restart. A unit has some seconds to
/// answer, and does not start within this time.
const UPTIME_TOLERANCE_SECONDS: f64 = 10.0;

/// How much slower a unit's clock can be than the one of this computer.
const CLOCK_TOLERANCE: f64 = 0.001;

/// A clock that is never set. It also goes on while this computer sleeps, where the system tells.
#[derive(Debug, Clone, Copy)]
pub struct Clock {
    start: Instant,
    start_since_boot: Option<Duration>,
}

impl Clock {
    /// A clock that starts now.
    #[must_use]
    pub fn start() -> Self {
        Self {
            start: Instant::now(),
            start_since_boot: since_boot(),
        }
    }

    /// The time since the start.
    #[must_use]
    pub fn now(&self) -> Duration {
        self.start_since_boot
            .and_then(|start| since_boot()?.checked_sub(start))
            .unwrap_or_else(|| self.start.elapsed())
    }
}

/// The time since this computer started, sleep included. [`Instant`] leaves out sleep.
fn since_boot() -> Option<Duration> {
    if cfg!(target_os = "linux") {
        parse_since_boot(&std::fs::read_to_string("/proc/uptime").ok()?)
    } else {
        None
    }
}

fn parse_since_boot(text: &str) -> Option<Duration> {
    let seconds = text.split_ascii_whitespace().next()?.parse().ok()?;
    Duration::try_from_secs_f64(seconds).ok()
}

/// What a unit answered at one moment.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Reading {
    /// The unit's address.
    pub host: String,
    /// When the unit answered, or was given up on, by a [`Clock`].
    #[serde(skip)]
    pub time: Duration,
    /// What it answered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<UnitStatus>,
    /// Why it did not answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// What happened to a unit.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct UnitEvent {
    /// The unit's address.
    pub host: String,
    /// What happened.
    #[serde(flatten)]
    pub kind: UnitEventKind,
}

/// What can happen to a unit.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum UnitEventKind {
    /// It restarted.
    Restarted { uptime_seconds: u64 },
    /// It has other software.
    Software { from: String, to: String },
    /// It uses another radio for the mesh.
    MeshInterface { from: String, to: String },
    /// It uses another channel for the mesh.
    MeshChannel { from: u64, to: u64 },
    /// It has another role.
    Role { from: Role, to: Role },
    /// The router has another kind of address on the side of the Internet.
    Wan { from: WanKind, to: WanKind },
    /// The router has another address of the same kind.
    WanAddress,
    /// It did not answer, for the first time, or for the first time since it did.
    Gone { error: String },
    /// It answered, after it did not.
    Back { away_seconds: f64 },
}

impl fmt::Display for UnitEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: ", self.host)?;
        match &self.kind {
            UnitEventKind::Restarted { uptime_seconds } => {
                write!(f, "restarted, {uptime_seconds} s ago")
            }
            UnitEventKind::Software { from, to } => write!(f, "software {from} -> {to}"),
            UnitEventKind::MeshInterface { from, to } => write!(f, "mesh on {from} -> {to}"),
            UnitEventKind::MeshChannel { from, to } => write!(f, "mesh channel {from} -> {to}"),
            UnitEventKind::Role { from, to } => write!(f, "role {from} -> {to}"),
            UnitEventKind::Wan { from, to } => write!(f, "WAN address {from} -> {to}"),
            UnitEventKind::WanAddress => f.write_str("the WAN address changed"),
            UnitEventKind::Gone { error } => write!(f, "does not answer ({error})"),
            UnitEventKind::Back { away_seconds } => {
                write!(f, "answers, after {away_seconds:.0} s without an answer")
            }
        }
    }
}

/// Compares the readings of units with earlier ones.
#[derive(Debug, Default)]
pub struct Watch {
    units: BTreeMap<String, Known>,
}

/// What is known about a unit: the last value of everything that it ever said. Answers can be incomplete,
/// above all while something is wrong.
#[derive(Debug, Default)]
struct Known {
    /// Whether the unit ever answered.
    has_answered: bool,
    /// Since when the unit does not answer, if it does not.
    silent_since: Option<Duration>,
    /// The last answer, or the first question if there was none.
    last: Duration,
    uptime: Option<(Duration, u64)>,
    software: Option<String>,
    mesh_interface: Option<String>,
    mesh_channel: Option<u64>,
    role: Option<Role>,
    wan: Option<(WanKind, String)>,
}

impl Watch {
    /// A watch without readings.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether any unit ever answered.
    #[must_use]
    pub fn has_answers(&self) -> bool {
        self.units.values().any(|known| known.has_answered)
    }

    /// Adds a reading. Returns what happened to the unit since the reading before.
    pub fn observe(&mut self, reading: &Reading) -> Vec<UnitEvent> {
        let known = self
            .units
            .entry(reading.host.clone())
            .or_insert_with(|| Known {
                last: reading.time,
                ..Known::default()
            });
        let kinds = match &reading.status {
            Some(status) => known.answer(reading.time, status),
            None => {
                let error = reading.error.clone().unwrap_or_default();
                known.silence(error).into_iter().collect()
            }
        };
        if known.silent_since.is_none() {
            known.last = reading.time;
        }
        kinds
            .into_iter()
            .map(|kind| UnitEvent {
                host: reading.host.clone(),
                kind,
            })
            .collect()
    }
}

impl Known {
    fn silence(&mut self, error: String) -> Option<UnitEventKind> {
        if self.silent_since.is_some() {
            return None;
        }
        self.silent_since = Some(self.last);
        Some(UnitEventKind::Gone { error })
    }

    fn answer(&mut self, time: Duration, status: &UnitStatus) -> Vec<UnitEventKind> {
        self.has_answered = true;
        let mut kinds = Vec::new();
        if let Some(since) = self.silent_since.take() {
            kinds.push(UnitEventKind::Back {
                away_seconds: time.saturating_sub(since).as_secs_f64(),
            });
        }
        if let Some(uptime) = status.uptime_seconds
            && let Some(before) = self.uptime.replace((time, uptime))
            && has_restarted(before, (time, uptime))
        {
            kinds.push(UnitEventKind::Restarted {
                uptime_seconds: uptime,
            });
        }
        if let Some((from, to)) = update(&mut self.software, status.software.clone()) {
            kinds.push(UnitEventKind::Software { from, to });
        }
        if let Some((from, to)) = update(&mut self.mesh_interface, status.mesh.interface.clone()) {
            kinds.push(UnitEventKind::MeshInterface { from, to });
        }
        if let Some((from, to)) = update(&mut self.mesh_channel, status.mesh.channel) {
            kinds.push(UnitEventKind::MeshChannel { from, to });
        }
        if let Some((from, to)) = update(&mut self.role, status.role.clone()) {
            kinds.push(UnitEventKind::Role { from, to });
        }
        // The address of a leaf means nothing.
        if self.role == Some(Role::Leaf) {
            self.wan = None;
        } else if let Some(((from, _), (to, _))) = update(
            &mut self.wan,
            status.wan_kind().zip(status.wan_address.clone()),
        ) {
            kinds.push(if from == to {
                UnitEventKind::WanAddress
            } else {
                UnitEventKind::Wan { from, to }
            });
        }
        kinds
    }
}

/// Uptime goes on with the time, unless the unit restarted.
fn has_restarted((time_before, before): (Duration, u64), (time, after): (Duration, u64)) -> bool {
    let seconds = time.saturating_sub(time_before).as_secs_f64();
    let expected = before as f64 + seconds;
    let tolerance = UPTIME_TOLERANCE_SECONDS + seconds * CLOCK_TOLERANCE;
    after < before || after as f64 + tolerance < expected
}

/// Replaces a known value. Returns the old and the new one, if they differ. A value that is missing now stays
/// known.
fn update<T: Clone + PartialEq>(known: &mut Option<T>, new: Option<T>) -> Option<(T, T)> {
    let new = new?;
    let old = known.replace(new.clone())?;
    (old != new).then_some((old, new))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "192.0.2.1";

    fn status() -> UnitStatus {
        UnitStatus::parse(
            br#"{
                "system": {"groupRole": "root", "uptime": 1200},
                "software": {"softwareVersion": "1"},
                "wan": {"localIpAddress": "198.51.100.1"},
                "meshInfo": {"mesh-interface": "mesh-6000mhz", "mesh-channel": 37}
            }"#,
        )
        .unwrap()
    }

    fn answer(seconds: f64, status: UnitStatus) -> Reading {
        Reading {
            host: HOST.into(),
            time: Duration::from_secs_f64(seconds),
            status: Some(status),
            error: None,
        }
    }

    fn silence(seconds: f64) -> Reading {
        Reading {
            host: HOST.into(),
            time: Duration::from_secs_f64(seconds),
            status: None,
            error: Some("timed out".into()),
        }
    }

    /// The events of readings that come 60 seconds after each other, starting with a whole one. The uptime
    /// goes on, unless it is changed.
    fn after_each(changes: &[fn(&mut UnitStatus)]) -> Vec<Vec<UnitEventKind>> {
        let mut watch = Watch::new();
        assert!(watch.observe(&answer(1000.0, status())).is_empty());
        let mut events = Vec::new();
        for (number, change) in (1..).zip(changes) {
            let mut new = status();
            new.uptime_seconds = Some(1200 + 60 * number);
            change(&mut new);
            let time = 1000.0 + 60.0 * number as f64;
            let happened = watch.observe(&answer(time, new));
            events.push(happened.into_iter().map(|event| event.kind).collect());
        }
        events
    }

    fn after(change: fn(&mut UnitStatus)) -> Vec<UnitEventKind> {
        after_each(&[change]).remove(0)
    }

    /// Whether an uptime, and another one some seconds later, mean a restart.
    fn restarts(before: u64, seconds: f64, after: u64) -> bool {
        let mut watch = Watch::new();
        let mut observe = |time, uptime| {
            let mut status = status();
            status.uptime_seconds = Some(uptime);
            watch.observe(&answer(time, status))
        };
        assert!(observe(1000.0, before).is_empty());
        let restarted = UnitEventKind::Restarted {
            uptime_seconds: after,
        };
        observe(1000.0 + seconds, after)
            .iter()
            .any(|event| event.kind == restarted)
    }

    #[test]
    fn nothing_happens_between_equal_readings() {
        assert_eq!(after(|_| {}), []);
        // Nothing is known.
        assert_eq!(after(|new| *new = UnitStatus::default()), []);
    }

    #[test]
    fn changes_are_events() {
        let events = after(|new| {
            new.software = Some("2".into());
            new.mesh.interface = Some("mesh-5000mhz".into());
            new.mesh.channel = Some(149);
            new.wan_address = Some("192.168.1.65".into());
        });
        assert_eq!(
            events,
            [
                UnitEventKind::Software {
                    from: "1".into(),
                    to: "2".into(),
                },
                UnitEventKind::MeshInterface {
                    from: "mesh-6000mhz".into(),
                    to: "mesh-5000mhz".into(),
                },
                UnitEventKind::MeshChannel { from: 37, to: 149 },
                UnitEventKind::Wan {
                    from: WanKind::Public,
                    to: WanKind::Private,
                },
            ]
        );
    }

    #[test]
    fn incomplete_answers_erase_nothing() {
        let changed = |new: &mut UnitStatus| {
            new.uptime_seconds = Some(45);
            new.software = Some("2".into());
            new.mesh.interface = Some("mesh-5000mhz".into());
            new.mesh.channel = Some(5);
            new.role = Some(Role::Other("none".into()));
            new.wan_address = Some("192.168.1.65".into());
        };
        let direct = after(changed);
        assert_eq!(direct.len(), 6);
        // The same, with answers in between that have nothing, or little.
        let events = after_each(&[
            |new| *new = UnitStatus::default(),
            |new| new.wan_address = None,
            |new| new.wan_address = Some("soon".into()),
            changed,
        ]);
        assert_eq!(events, [vec![], vec![], vec![], direct]);
    }

    #[test]
    fn the_router_stays_the_router_if_it_does_not_say_so() {
        let private = |new: &mut UnitStatus| {
            new.wan_address = Some("192.168.1.65".into());
            new.role = None;
        };
        let wan = UnitEventKind::Wan {
            from: WanKind::Public,
            to: WanKind::Private,
        };
        assert_eq!(after(private), [wan]);
    }

    #[test]
    fn an_internet_connection_that_was_away_is_compared_with_the_one_before() {
        let events = after_each(&[
            |new| new.wan_address = Some(String::new()),
            |new| new.wan_address = Some("198.51.100.1".into()),
            |new| new.wan_address = Some("198.51.100.1".into()),
        ]);
        let wan = |from, to| vec![UnitEventKind::Wan { from, to }];
        assert_eq!(
            events,
            [
                wan(WanKind::Public, WanKind::None),
                wan(WanKind::None, WanKind::Public),
                vec![],
            ]
        );
    }

    #[test]
    fn restarts_are_seen_even_if_the_uptime_caught_up() {
        for uptime in [5, 1100, 1200, 4000] {
            assert!(restarts(1200, 3600.0, uptime), "{uptime}");
        }
        // A unit that starts again and again, between readings that come every minute.
        assert!(restarts(5, 60.0, 10));
        assert!(restarts(12, 60.0, 50));
    }

    #[test]
    fn slow_answers_and_clocks_are_not_restarts() {
        for (seconds, uptime) in [
            (60.0, 1260),
            (65.0, 1260),
            (55.0, 1260),
            (3600.0, 4790),
            (3600.0, 4810),
            // A day, after which the clocks differ by 80 seconds.
            (86_400.0, 87_520),
        ] {
            assert!(!restarts(1200, seconds, uptime), "{seconds} {uptime}");
        }
    }

    #[test]
    fn a_clock_only_goes_on() {
        let clock = Clock::start();
        let before = clock.now();
        std::thread::sleep(Duration::from_millis(50));
        let after = clock.now();
        assert!(
            after > before && after < Duration::from_secs(60),
            "{after:?}"
        );
        assert_eq!(
            parse_since_boot("12.50 345.67\n"),
            Some(Duration::from_millis(12_500))
        );
        for text in ["", "x", "-1 2", "inf", "NaN"] {
            assert_eq!(parse_since_boot(text), None, "{text}");
        }
        #[cfg(target_os = "linux")]
        assert!(since_boot().is_some());
        // Where the system does not tell.
        let other = Clock {
            start_since_boot: None,
            ..clock
        };
        assert!(other.now() > Duration::ZERO);
    }

    #[test]
    fn the_wan_address_is_not_told_and_only_matters_on_the_router() {
        let moved = |new: &mut UnitStatus| new.wan_address = Some("198.51.100.2".into());
        assert_eq!(after(moved), [UnitEventKind::WanAddress]);
        let event = UnitEvent {
            host: HOST.into(),
            kind: UnitEventKind::WanAddress,
        };
        assert!(!event.to_string().contains("198.51"));
        let events = after_each(&[
            |new| {
                new.wan_address = Some("192.168.1.65".into());
                new.role = Some(Role::Leaf);
            },
            |new| {
                new.wan_address = Some("192.168.1.66".into());
                new.role = None;
            },
        ]);
        assert_eq!(
            events,
            [
                vec![UnitEventKind::Role {
                    from: Role::Root,
                    to: Role::Leaf,
                }],
                vec![],
            ]
        );
    }

    #[test]
    fn units_go_away_and_come_back() {
        let texts = |events: Vec<UnitEvent>| -> Vec<String> {
            events.iter().map(ToString::to_string).collect()
        };
        let mut watch = Watch::new();
        watch.observe(&answer(1000.0, status()));
        assert!(watch.has_answers());
        assert_eq!(
            texts(watch.observe(&silence(1060.0))),
            ["192.0.2.1: does not answer (timed out)"]
        );
        assert!(watch.observe(&silence(1070.0)).is_empty());
        let mut new = status();
        new.uptime_seconds = Some(10);
        assert_eq!(
            texts(watch.observe(&answer(1120.0, new))),
            [
                "192.0.2.1: answers, after 120 s without an answer",
                "192.0.2.1: restarted, 10 s ago",
            ]
        );
    }

    #[test]
    fn units_can_be_away_from_the_start() {
        let mut watch = Watch::new();
        assert_eq!(watch.observe(&silence(900.0)).len(), 1);
        assert!(watch.observe(&silence(960.0)).is_empty());
        assert!(!watch.has_answers());
        let back = watch.observe(&answer(1020.0, status()));
        assert_eq!(
            back[0].kind,
            UnitEventKind::Back {
                away_seconds: 120.0
            }
        );
        assert_eq!(back.len(), 1);
        assert!(watch.has_answers());
    }
}
