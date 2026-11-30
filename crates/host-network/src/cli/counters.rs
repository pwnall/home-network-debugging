//! Counters that are followed for a long time, in which adapters can go and come back.

use std::collections::BTreeMap;
use std::time::Instant;

use host_network::ethernet::Ethernet;
use host_network::kernel::Kernel;
use host_network::{Error, Result};
use serde::Serialize;

/// What an adapter counted, by name.
pub type Values = BTreeMap<String, u64>;

/// Reads the counters of an adapter.
pub struct Reader {
    kernel: Kernel,
    ethernet: Ethernet,
    interface: String,
}

/// The counters at one time.
#[derive(Debug, Clone, Default)]
pub struct Reading {
    /// The kernel's number for the adapter. It is another one when the adapter comes back.
    index: u32,
    pub values: Values,
    /// Why the driver's own counters are missing.
    pub unread: Option<String>,
}

impl Reader {
    pub fn open(interface: &str) -> Result<Self> {
        Ok(Self {
            kernel: Kernel::open()?,
            ethernet: Ethernet::open()?,
            interface: interface.to_owned(),
        })
    }

    pub async fn read(&self) -> Result<Reading> {
        let adapter = self.kernel.adapter(&self.interface).await?;
        let mut reading = Reading {
            index: adapter.index,
            ..Reading::default()
        };
        if let Some(counters) = &adapter.counters {
            reading.values = named(counters)?;
        }
        match self.ethernet.counters(&adapter.name) {
            // Drivers have more, some with the same names.
            Ok(own) => {
                let own = own.into_iter();
                let own = own.map(|(name, value)| (format!("driver.{name}"), value));
                reading.values.extend(own);
            }
            Err(error @ Error::NoSuchAdapter(_)) => return Err(error),
            Err(error) => reading.unread = Some(error.chain()),
        }
        Ok(reading)
    }
}

/// The names that counters have in JSON.
fn named(counters: &impl Serialize) -> Result<Values> {
    let values = serde_json::to_value(counters).and_then(serde_json::from_value);
    values.map_err(|error| Error::Unexpected {
        what: "the counters".to_owned(),
        why: error.to_string(),
    })
}

/// What happened since the last reading.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum CounterEvent {
    /// Time went by.
    Counted {
        /// How long it was.
        elapsed_seconds: f64,
        /// What was counted. Without what was not.
        changes: Values,
        /// Counters that are lower than before, as they started again, with their value.
        lower: Values,
        /// Why some counters are missing. The next differences include this time for them.
        #[serde(skip_serializing_if = "Option::is_none")]
        unread: Option<String>,
    },
    /// The adapter disappeared.
    Gone,
    /// It is there again, and counts from zero.
    Back {
        /// What it counted already.
        changes: Values,
    },
    /// Nothing is known about this time. The next differences include it.
    Unread {
        /// Why.
        why: String,
    },
}

/// Compares readings.
pub struct Follower {
    last: Reading,
    read_at: Instant,
    is_gone: bool,
}

impl Follower {
    pub const fn new(first: Reading, read_at: Instant) -> Self {
        Self {
            last: first,
            read_at,
            is_gone: false,
        }
    }

    /// Takes the next reading. `None` if there is nothing new to say.
    pub fn next(&mut self, reading: Result<Reading>, read_at: Instant) -> Option<CounterEvent> {
        let reading = match reading {
            Ok(reading) => reading,
            Err(Error::NoSuchAdapter(_)) => {
                let is_new = !std::mem::replace(&mut self.is_gone, true);
                return is_new.then_some(CounterEvent::Gone);
            }
            Err(error) => {
                return Some(CounterEvent::Unread { why: error.chain() });
            }
        };
        let elapsed = read_at.saturating_duration_since(self.read_at);
        (self.is_gone, self.read_at) = (false, read_at);
        if reading.index != self.last.index {
            let changes = counted(&reading.values);
            self.last = reading;
            return Some(CounterEvent::Back { changes });
        }
        let (changes, lower) = differences(&self.last.values, &reading.values);
        // What could not be read is compared with what it was before.
        self.last.values.extend(reading.values);
        Some(CounterEvent::Counted {
            elapsed_seconds: elapsed.as_secs_f64(),
            changes,
            lower,
            unread: reading.unread,
        })
    }
}

/// The counters that are not zero.
fn counted(values: &Values) -> Values {
    let counted = values.iter().filter(|(_, value)| **value > 0);
    counted
        .map(|(name, value)| (name.clone(), *value))
        .collect()
}

/// What was counted, and the counters that are lower than before.
fn differences(before: &Values, after: &Values) -> (Values, Values) {
    let (mut changes, mut lower) = (Values::new(), Values::new());
    for (name, value) in after {
        // Nothing is known about what was counted before it was read for the first time.
        let Some(old) = before.get(name) else {
            continue;
        };
        match value.checked_sub(*old) {
            None => lower.insert(name.clone(), *value),
            Some(0) => None,
            Some(more) => changes.insert(name.clone(), more),
        };
    }
    (changes, lower)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn values(list: &[(&str, u64)]) -> Values {
        let list = list.iter();
        list.map(|(name, value)| ((*name).to_owned(), *value))
            .collect()
    }

    fn reading(index: u32, list: &[(&str, u64)]) -> Reading {
        Reading {
            index,
            values: values(list),
            unread: None,
        }
    }

    fn counted(changes: &[(&str, u64)], lower: &[(&str, u64)]) -> CounterEvent {
        CounterEvent::Counted {
            elapsed_seconds: 10.0,
            changes: values(changes),
            lower: values(lower),
            unread: None,
        }
    }

    /// Follows readings that are 10 seconds apart.
    fn follow(readings: Vec<Result<Reading>>) -> Vec<Option<CounterEvent>> {
        let start = Instant::now();
        let mut readings = readings.into_iter();
        let first = readings.next().unwrap().unwrap();
        let mut follower = Follower::new(first, start);
        let times = (1..).map(|number| start + number * Duration::from_secs(10));
        readings
            .zip(times)
            .map(|(reading, time)| follower.next(reading, time))
            .collect()
    }

    fn gone() -> Result<Reading> {
        Err(Error::NoSuchAdapter("eth1".to_owned()))
    }

    #[test]
    fn differences_are_told_with_their_time() {
        let events = follow(vec![
            Ok(reading(1, &[("a", 5), ("b", 5), ("c", 5)])),
            Ok(reading(1, &[("a", 5), ("b", 7), ("c", 1)])),
            Ok(reading(1, &[("a", 6), ("b", 7), ("c", 2)])),
        ]);
        assert_eq!(
            events,
            [
                Some(counted(&[("b", 2)], &[("c", 1)])),
                Some(counted(&[("a", 1), ("c", 1)], &[])),
            ]
        );
    }

    #[test]
    fn an_adapter_can_go_and_come_back() {
        let events = follow(vec![
            Ok(reading(1, &[("a", 5)])),
            gone(),
            gone(),
            Ok(reading(2, &[("a", 3), ("b", 0)])),
            Ok(reading(2, &[("a", 4), ("b", 0)])),
            // Too quickly to be noticed.
            Ok(reading(3, &[("a", 100)])),
            Ok(reading(3, &[("a", 100)])),
        ]);
        let back = |value| {
            let changes = values(&[("a", value)]);
            Some(CounterEvent::Back { changes })
        };
        assert_eq!(
            events,
            [
                Some(CounterEvent::Gone),
                None,
                back(3),
                Some(counted(&[("a", 1)], &[])),
                back(100),
                Some(counted(&[], &[])),
            ]
        );
    }

    #[test]
    fn counters_that_cannot_be_read_for_a_while_do_not_start_again() {
        let failing = Reading {
            unread: Some("busy".to_owned()),
            ..reading(1, &[("a", 6)])
        };
        let events = follow(vec![
            Ok(reading(1, &[("a", 5), ("driver.b", 1000)])),
            Ok(failing),
            Err(Error::Unsupported("nothing works".to_owned())),
            Ok(reading(
                1,
                &[("a", 7), ("driver.b", 1002), ("driver.new", 9)],
            )),
        ]);
        assert_eq!(
            events[0],
            Some(CounterEvent::Counted {
                elapsed_seconds: 10.0,
                changes: values(&[("a", 1)]),
                lower: Values::new(),
                unread: Some("busy".to_owned()),
            })
        );
        let why = "nothing works".to_owned();
        assert_eq!(events[1], Some(CounterEvent::Unread { why }));
        // This is about two intervals, and nothing is known about the new one.
        assert_eq!(
            events[2],
            Some(CounterEvent::Counted {
                elapsed_seconds: 20.0,
                changes: values(&[("a", 1), ("driver.b", 2)]),
                lower: Values::new(),
                unread: None,
            })
        );
    }

    #[tokio::test]
    async fn counters_are_read() {
        let reading = Reader::open("lo").unwrap().read().await.unwrap();
        assert!(reading.values.contains_key("rx_packets"), "{reading:?}");
        let missing = Reader::open("zz-missing0").unwrap().read().await;
        assert!(matches!(missing, Err(Error::NoSuchAdapter(_))));
    }
}
