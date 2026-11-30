//! Repeated readings, and what happened between them.

use serde::Serialize;

use crate::client::Gateway;
use crate::error::Result;
use crate::page::Page;
use crate::status::{
    Broadband, Device, Fiber, Lan, Port, SystemInfo, WanCounters, public_address_is_used,
};

/// How far, in seconds, this computer's clock and the gateway's uptime can drift apart between samples
/// without meaning a restart. A sample takes some seconds, and more while the gateway is busy.
const CLOCK_TOLERANCE: f64 = 60.0;

/// What changes over time, read at one moment.
///
/// The pages are read one after the other, which takes about 6 seconds.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Sample {
    /// When the sample was taken, in seconds since 1970, by this computer's clock.
    pub unix_time: f64,
    /// Seconds since the gateway's last restart.
    pub uptime: Option<u64>,
    /// The gateway's software version.
    pub software: Option<String>,
    /// Whether the Internet connection is up.
    pub wan_up: bool,
    /// Whether IPv6 works.
    pub ipv6_up: Option<bool>,
    /// The public IPv4 address.
    pub ipv4: Option<String>,
    /// Whether an active device has the public address, if IP Passthrough is on.
    pub passthrough_works: Option<bool>,
    /// The state of the optical link.
    pub pon_state: Option<String>,
    /// Counters of the Internet connection.
    pub wan: WanCounters,
    /// The Ethernet ports.
    pub ports: Vec<Port>,
    /// Received optical power, in dBm.
    pub rx_dbm: Option<f64>,
    /// Transmitted optical power, in dBm.
    pub tx_dbm: Option<f64>,
    /// The optical module's temperature, in degrees Celsius.
    pub celsius: Option<f64>,
    /// Connections that the gateway tracks. Needs the access code.
    pub nat_sessions: Option<u32>,
}

impl Sample {
    /// Combines the pages that a sample is made of.
    #[must_use]
    pub fn new(
        unix_time: f64,
        system: &SystemInfo,
        wan: Broadband,
        lan: Lan,
        devices: &[Device],
        fiber: Option<&Fiber>,
        nat_sessions: Option<u32>,
    ) -> Self {
        let value = |reading: Option<crate::status::Reading>| reading.map(|reading| reading.value);
        Self {
            unix_time,
            uptime: system.uptime.map(|uptime| uptime.as_secs()),
            software: system.software.clone(),
            wan_up: wan.up,
            ipv6_up: wan.ipv6_up,
            passthrough_works: lan
                .ip_passthrough
                .filter(|on| *on)
                .and_then(|_| public_address_is_used(devices, wan.ipv4.as_deref())),
            ipv4: wan.ipv4,
            pon_state: wan.pon_state,
            wan: wan.counters,
            ports: lan.ports,
            rx_dbm: fiber.and_then(|fiber| value(fiber.rx_power)),
            tx_dbm: fiber.and_then(|fiber| value(fiber.tx_power)),
            celsius: fiber.and_then(|fiber| value(fiber.temperature)),
            nat_sessions,
        }
    }
}

/// What happened between two samples.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Interval {
    /// The time between the samples.
    pub seconds: f64,
    /// The average speed from the Internet.
    pub down_mbps: Option<f64>,
    /// The average speed to the Internet.
    pub up_mbps: Option<f64>,
    /// Packets from the Internet that the gateway dropped, and errors.
    pub wan_lost: Option<u64>,
    /// Packets that did not fit the home ports, and errors, by port number.
    pub port_lost: Vec<(usize, u64)>,
    /// What a person would want to know.
    pub events: Vec<String>,
}

impl Interval {
    /// Compares two samples.
    #[must_use]
    pub fn between(old: &Sample, new: &Sample) -> Self {
        let seconds = new.unix_time - old.unix_time;
        let mut events = Vec::new();
        // Uptime goes on with the time, unless the gateway restarted.
        let restarted = matches!((old.uptime, new.uptime), (Some(old), Some(new))
            if new < old || new as f64 + CLOCK_TOLERANCE < old as f64 + seconds);
        if restarted {
            events.push(format!(
                "the gateway restarted, {} s ago",
                new.uptime.unwrap_or_default()
            ));
        }
        // Each group of counters is cleared on its own.
        let wan_cleared = new.wan.values().zip(old.wan.values()).any(shrank);
        if wan_cleared && !restarted {
            events.push("the counters of the Internet connection were cleared".to_owned());
        }
        let wan_reset = restarted || wan_cleared;

        let mut changed = |what: &str, old: Option<String>, new: Option<String>| {
            if old != new {
                let show = |value: Option<String>| value.unwrap_or_else(|| "unknown".to_owned());
                events.push(format!("{what}: {} -> {}", show(old), show(new)));
            }
        };
        let up = |up: bool| Some(if up { "up" } else { "down" }.to_owned());
        changed("Internet connection", up(old.wan_up), up(new.wan_up));
        changed("IPv6", old.ipv6_up.and_then(up), new.ipv6_up.and_then(up));
        changed("optical link", old.pon_state.clone(), new.pon_state.clone());
        changed("software", old.software.clone(), new.software.clone());
        if old.passthrough_works != new.passthrough_works {
            events.push(
                match new.passthrough_works {
                    Some(true) => "a device has the public address",
                    Some(false) => "IP Passthrough is on, but no device has the public address",
                    None => "IP Passthrough is off, or it cannot be told",
                }
                .to_owned(),
            );
        }
        if old.ipv4 != new.ipv4 {
            // The address itself is nobody's business.
            events.push("the public IPv4 address changed".to_owned());
        }
        let mut port_lost = Vec::new();
        for port in &new.ports {
            let Some(before) = old.ports.iter().find(|before| before.number == port.number) else {
                continue;
            };
            if before.up != port.up {
                let state = if port.up == Some(true) { "up" } else { "down" };
                events.push(format!("port {}: {state}", port.number));
            } else if before.mbps != port.mbps {
                events.push(format!(
                    "port {}: {} -> {} Mbps",
                    port.number,
                    before.mbps.unwrap_or_default(),
                    port.mbps.unwrap_or_default()
                ));
            }
            let losses = |port: &Port| {
                [
                    port.tx.dropped,
                    port.tx.errors,
                    port.rx.dropped,
                    port.rx.errors,
                ]
            };
            let cleared = losses(port).into_iter().zip(losses(before)).any(shrank);
            if cleared && !restarted {
                events.push(format!("port {}: the counters were cleared", port.number));
            }
            let lost: u64 = losses(port)
                .into_iter()
                .zip(losses(before))
                .filter_map(|(new, old)| growth(old?, new?, restarted || cleared).into())
                .sum();
            if lost > 0 {
                port_lost.push((port.number, lost));
            }
        }

        let grew = |old: Option<u64>, new: Option<u64>| Some(growth(old?, new?, wan_reset));
        // Rates since a restart would be for another time than the interval's.
        let mbps = |old, new| {
            grew(old, new)
                .filter(|_| seconds > 0.0 && !wan_reset)
                .map(|bytes| bytes as f64 * 8.0 / 1e6 / seconds)
        };
        let lost = [
            grew(old.wan.rx_drops, new.wan.rx_drops),
            grew(old.wan.tx_drops, new.wan.tx_drops),
            grew(old.wan.rx_errors, new.wan.rx_errors),
            grew(old.wan.tx_errors, new.wan.tx_errors),
        ];
        Self {
            seconds,
            down_mbps: mbps(old.wan.rx_bytes, new.wan.rx_bytes),
            up_mbps: mbps(old.wan.tx_bytes, new.wan.tx_bytes),
            wan_lost: lost
                .iter()
                .any(Option::is_some)
                .then(|| lost.iter().flatten().sum()),
            port_lost,
            events,
        }
    }
}

/// How much a counter grew. Counters start over when they are `reset`. Losses are too rare for their
/// counters to wrap around.
fn growth(old: u64, new: u64, reset: bool) -> u64 {
    if reset { new } else { new.saturating_sub(old) }
}

/// Whether a counter, given as its new and old value, was set back.
fn shrank((new, old): (Option<u64>, Option<u64>)) -> bool {
    matches!((new, old), (Some(new), Some(old)) if new < old)
}

impl Gateway {
    /// Takes a sample. The NAT table is large, so it is only read if `nat` is set.
    ///
    /// # Errors
    ///
    /// When a page cannot be read.
    pub async fn sample(&mut self, nat: bool) -> Result<Sample> {
        let system = self.system_info().await?;
        let wan = self.broadband().await?;
        let unix_time = crate::unix_time_f64();
        let lan = self.lan().await?;
        let devices = self.devices().await?;
        // Not there when the gateway is connected through its Ethernet port.
        let fiber = self.fiber().await.ok();
        let nat_sessions = if nat && self.can_read(Page::NatTable) {
            Some(self.nat_table().await?.in_use)
        } else {
            None
        };
        Ok(Sample::new(
            unix_time,
            &system,
            wan,
            lan,
            &devices,
            fiber.as_ref(),
            nat_sessions,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::PortCounters;

    fn sample() -> Sample {
        Sample {
            unix_time: 1000.0,
            uptime: Some(500),
            software: Some("6.40.4".into()),
            wan_up: true,
            ipv6_up: Some(true),
            ipv4: Some("192.0.2.1".into()),
            passthrough_works: Some(true),
            pon_state: Some("OPERATION (O5)".into()),
            wan: WanCounters {
                rx_bytes: Some(10_000_000_000),
                tx_bytes: Some(5_000_000_000),
                rx_drops: Some(1),
                ..WanCounters::default()
            },
            ports: vec![Port {
                number: 1,
                up: Some(true),
                mbps: Some(1000),
                tx: PortCounters {
                    dropped: Some(100),
                    ..PortCounters::default()
                },
                ..Port::default()
            }],
            rx_dbm: Some(-24.0),
            tx_dbm: Some(6.0),
            celsius: Some(42.0),
            nat_sessions: None,
        }
    }

    #[test]
    fn rates_and_losses_are_per_interval() {
        let old = sample();
        let mut new = sample();
        new.unix_time += 10.0;
        new.uptime = Some(510);
        new.wan.rx_bytes = Some(10_012_500_000);
        new.wan.rx_drops = Some(4);
        new.ports[0].tx.dropped = Some(107);
        let interval = Interval::between(&old, &new);
        assert_eq!(interval.down_mbps, Some(10.0));
        assert_eq!(interval.up_mbps, Some(0.0));
        assert_eq!(interval.wan_lost, Some(3));
        assert_eq!(interval.port_lost, [(1, 7)]);
        assert!(interval.events.is_empty(), "{:?}", interval.events);
    }

    #[test]
    fn changes_are_events_without_the_address() {
        let old = sample();
        let mut new = sample();
        new.wan_up = false;
        new.ipv4 = Some("198.51.100.1".into());
        new.ports[0].mbps = Some(100);
        new.pon_state = None;
        new.passthrough_works = Some(false);
        let events = Interval::between(&old, &new).events.join("\n");
        assert!(
            events.contains("Internet connection: up -> down"),
            "{events}"
        );
        assert!(events.contains("port 1: 1000 -> 100 Mbps"), "{events}");
        assert!(events.contains("OPERATION (O5) -> unknown"), "{events}");
        assert!(events.contains("address changed"), "{events}");
        assert!(events.contains("no device has"), "{events}");
        assert!(!events.contains("198.51"), "{events}");
    }

    #[test]
    fn restarts_do_not_look_like_traffic() {
        let old = sample();
        let mut new = sample();
        new.unix_time += 10.0;
        new.uptime = Some(5);
        new.wan.rx_bytes = Some(1000);
        new.wan.rx_drops = Some(2);
        new.ports[0].tx.dropped = Some(3);
        let interval = Interval::between(&old, &new);
        assert_eq!(interval.down_mbps, None);
        assert_eq!(interval.wan_lost, Some(2));
        assert_eq!(interval.port_lost, [(1, 3)]);
        assert_eq!(interval.events.len(), 1);
        assert!(interval.events[0].contains("restarted"));
    }

    #[test]
    fn restarts_are_seen_when_the_uptime_has_caught_up() {
        for (old_uptime, new_uptime, seconds, restarted) in [
            (1200, 3000, 3600.0, true),
            (70, 90, 200.0, true),
            (1200, 4790, 3600.0, false),
            (1200, 4810, 3600.0, false),
        ] {
            let mut old = sample();
            let mut new = sample();
            old.uptime = Some(old_uptime);
            new.uptime = Some(new_uptime);
            new.unix_time += seconds;
            let interval = Interval::between(&old, &new);
            assert_eq!(!interval.events.is_empty(), restarted, "{interval:?}");
        }
    }

    #[test]
    fn each_group_of_counters_is_cleared_on_its_own() {
        let after = |change: &dyn Fn(&mut Sample)| {
            let mut new = sample();
            new.unix_time += 10.0;
            new.uptime = Some(510);
            change(&mut new);
            Interval::between(&sample(), &new)
        };
        let lan = after(&|new| new.ports[0].tx.dropped = Some(0));
        assert_eq!(lan.events, ["port 1: the counters were cleared"]);
        assert!(lan.port_lost.is_empty());
        assert_eq!(lan.down_mbps, Some(0.0));

        let wan = after(&|new| new.wan.rx_bytes = Some(1000));
        assert_eq!(
            wan.events,
            ["the counters of the Internet connection were cleared"]
        );
        assert_eq!(wan.down_mbps, None);
        assert!(wan.port_lost.is_empty());

        // More traffic than before, but fewer drops.
        let busy = after(&|new| {
            new.wan.rx_bytes = Some(20_000_000_000);
            new.wan.rx_drops = Some(0);
        });
        assert_eq!(busy.events.len(), 1);
        assert_eq!(busy.wan_lost, Some(0));
        assert_eq!(busy.down_mbps, None);
    }
}
