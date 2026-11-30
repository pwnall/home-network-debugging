//! What happens while a command runs, one line each. All lines have the time of what they are about.

use std::time::SystemTime;

use anyhow::Result;
use connection_check::ConnectionChange;
use host_network::kernel::{AdapterChange, Event, TimedEvent};
use host_network::ping::{PingEvent, PingSummary};
use serde::Serialize;
use serde_json::json;

use super::counters::{CounterEvent, Values};
use super::output::{json_line, list, out, text, time, unit, unix_time};
use super::print::route_line;

/// A line of JSON with a time.
#[derive(Serialize)]
struct Timed<T> {
    unix_time: f64,
    #[serde(flatten)]
    what: T,
}

pub fn ping(event: &PingEvent, verbose: bool, as_json: bool) -> Result<()> {
    if is_boring(event) && !verbose {
        return Ok(());
    }
    if as_json {
        return json_line(event);
    }
    if let Some(line) = ping_line(event) {
        out!("{line}");
    }
    Ok(())
}

/// Whether nothing is special about an answer.
const fn is_boring(event: &PingEvent) -> bool {
    matches!(
        event,
        PingEvent::Reply {
            late: false,
            duplicate: false,
            ..
        }
    )
}

fn ping_line(event: &PingEvent) -> Option<String> {
    let (sent, sequence, what) = match event {
        PingEvent::Reply {
            unix_time,
            sequence,
            rtt_ms,
            late,
            duplicate,
            ..
        } => {
            let note = match (late, duplicate) {
                (true, _) => " too late",
                (_, true) => " again",
                _ => "",
            };
            (unix_time, sequence, format!("{rtt_ms:.3} ms{note}"))
        }
        PingEvent::Lost {
            unix_time,
            sequence,
        } => (unix_time, sequence, "lost".to_owned()),
        PingEvent::Error {
            unix_time,
            sequence,
            what,
            from,
        } => {
            let from = from.map(|from| format!(", says {from}"));
            (unix_time, sequence, format!("{what}{}", text(from)))
        }
        _ => return None,
    };
    Some(format!("{}  {sequence}: {what}", time(*sent)))
}

pub fn ping_summary(summary: &PingSummary, as_json: bool) -> Result<()> {
    if as_json {
        return json_line(&Timed {
            unix_time: unix_time(SystemTime::now()),
            what: json!({ "event": "summary", "summary": summary }),
        });
    }
    let since = summary.started_unix_time;
    let since = since.map(|since| format!(", since {}", time(since)));
    out!(
        "sent {}, received {}, lost {} ({:.2}%), late {}, duplicates {}{}",
        summary.sent,
        summary.received,
        summary.lost,
        summary.loss_percent.unwrap_or_default(),
        summary.late,
        summary.duplicates,
        text(since)
    );
    if summary.min_ms.is_some() {
        let ms = |value: Option<f64>| text(value.map(|ms| format!("{ms:.3}")));
        out!(
            "ms: min {}, median {}, average {}, 95% {}, 99% {}, max {}, jitter {}",
            ms(summary.min_ms),
            ms(summary.median_ms),
            ms(summary.average_ms),
            ms(summary.p95_ms),
            ms(summary.p99_ms),
            ms(summary.max_ms),
            ms(summary.jitter_ms)
        );
    }
    if let Some(outage) = &summary.longest_outage {
        out!(
            "longest outage: {} pings, {:.0} ms, from {}",
            outage.lost,
            outage.duration_ms,
            time(outage.unix_time)
        );
    }
    for (kind, count) in &summary.errors {
        out!("{kind}: {count}");
    }
    Ok(())
}

pub fn connection(change: &ConnectionChange, as_json: bool) -> Result<()> {
    let began = unix_time(change.time);
    if as_json {
        return json_line(&Timed {
            unix_time: began,
            what: json!({
                "check": change.name,
                "up": change.up,
                "lasted_seconds": change.lasted.map(|lasted| lasted.as_secs_f64()),
            }),
        });
    }
    out!("{}  {}", time(began), connection_line(change));
    Ok(())
}

fn connection_line(change: &ConnectionChange) -> String {
    let state = if change.up { "up" } else { "DOWN" };
    let lasted = change
        .lasted
        .map(|lasted| format!(" after {:.1} s", lasted.as_secs_f64()));
    format!("{}: {state}{}", change.name, text(lasted))
}

pub fn kernel(event: &TimedEvent, as_json: bool) -> Result<()> {
    if as_json {
        return json_line(event);
    }
    out!("{}  {}", time(event.unix_time), event_line(&event.event));
    Ok(())
}

fn adapter_change(change: &AdapterChange) -> String {
    match change {
        AdapterChange::Name { before, after } => format!("renamed from {before} to {after}"),
        AdapterChange::Up { after } => format!("turned {}", if *after { "on" } else { "off" }),
        AdapterChange::Carrier { after, times } => {
            let times = times.map(|times| format!(" ({times} changes)"));
            let state = if *after { "up" } else { "DOWN" };
            format!("link {state}{}", text(times))
        }
        AdapterChange::State { after, .. } => format!("state {after}"),
        AdapterChange::Mtu { after, .. } => format!("MTU {after}"),
        AdapterChange::Mac { after, .. } => format!("MAC {after}"),
        _ => "changed".to_owned(),
    }
}

fn event_line(event: &Event) -> String {
    match event {
        Event::AdapterAppeared { link, .. } => format!("{}: appeared", link.name),
        Event::AdapterChanged { interface, changes } => {
            let changes = changes.iter().map(adapter_change);
            format!("{interface}: {}", list(changes, ", "))
        }
        Event::AdapterRemoved { interface } => format!("{interface}: removed"),
        Event::AddressAdded { interface, address } => {
            format!("{interface}: address {} added", address.cidr)
        }
        Event::AddressChanged { interface, address } => {
            format!("{interface}: address {} changed", address.cidr)
        }
        Event::AddressRemoved { interface, address } => {
            format!("{interface}: address {} removed", address.cidr)
        }
        Event::RouteAdded { route } => format!("route added: {}", route_line(route)),
        Event::RouteRemoved { route } => format!("route removed: {}", route_line(route)),
        Event::MessagesLost => "the kernel dropped messages".to_owned(),
        _ => "something changed".to_owned(),
    }
}

/// What an adapter counted. The time is the end of what it is about.
pub fn counters(
    interface: &str,
    event: &CounterEvent,
    at: SystemTime,
    as_json: bool,
) -> Result<()> {
    let at = unix_time(at);
    if as_json {
        return json_line(&Timed {
            unix_time: at,
            what: event,
        });
    }
    out!("{}  {interface}: {}", time(at), counter_line(event));
    Ok(())
}

fn counter_line(event: &CounterEvent) -> String {
    let added = |values: &Values| list(values.iter().map(|(name, n)| format!("{name} +{n}")), ", ");
    match event {
        CounterEvent::Counted {
            elapsed_seconds,
            changes,
            lower,
            unread,
        } => {
            let seconds = unit(Some(format!("{elapsed_seconds:.1}")), "s");
            let mut parts = Vec::new();
            if !changes.is_empty() {
                parts.push(added(changes));
            }
            if !lower.is_empty() {
                let lower = lower.iter().map(|(name, value)| format!("{name} {value}"));
                parts.push(format!("lower than before: {}", list(lower, ", ")));
            }
            if let Some(why) = unread {
                parts.push(format!("not read: {why}"));
            }
            if parts.is_empty() {
                parts.push("no changes".to_owned());
            }
            format!("in {seconds}: {}", parts.join("; "))
        }
        CounterEvent::Gone => "GONE".to_owned(),
        CounterEvent::Back { changes } => format!("back, and counts anew: {}", added(changes)),
        CounterEvent::Unread { why } => format!("not read: {why}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use host_network::ping::ProbeError;
    use std::time::{Duration, UNIX_EPOCH};

    const SENT: f64 = 1_700_000_000.25;

    fn reply(late: bool, duplicate: bool) -> PingEvent {
        PingEvent::Reply {
            unix_time: SENT,
            sequence: 5,
            rtt_ms: 1.5,
            ttl: None,
            from: None,
            duplicate,
            late,
        }
    }

    #[test]
    fn pings_have_the_time_of_sending() {
        let error = PingEvent::Error {
            unix_time: SENT,
            sequence: 5,
            what: ProbeError::HostUnreachable,
            from: Some("192.0.2.1".parse().unwrap()),
        };
        let lost = PingEvent::Lost {
            unix_time: SENT,
            sequence: 5,
        };
        for (event, line) in [
            (reply(false, false), "5: 1.500 ms"),
            (reply(true, true), "5: 1.500 ms too late"),
            (reply(false, true), "5: 1.500 ms again"),
            (lost, "5: lost"),
            (error, "5: host unreachable, says 192.0.2.1"),
        ] {
            let line = format!("2023-11-14 22:13:20.250Z  {line}");
            assert_eq!(ping_line(&event), Some(line));
        }
        assert!(is_boring(&reply(false, false)));
        assert!(!is_boring(&reply(true, false)) && !is_boring(&reply(false, true)));
    }

    #[test]
    fn changes_of_the_connection_are_told_with_their_duration() {
        let change = |up, lasted| ConnectionChange {
            name: "switch".to_owned(),
            time: UNIX_EPOCH,
            up,
            lasted,
        };
        let lasted = Some(Duration::from_millis(1500));
        assert_eq!(connection_line(&change(true, None)), "switch: up");
        assert_eq!(
            connection_line(&change(false, lasted)),
            "switch: DOWN after 1.5 s"
        );
        assert_eq!(
            connection_line(&change(true, lasted)),
            "switch: up after 1.5 s"
        );
    }

    #[test]
    fn counters_are_told_with_their_time() {
        let values = |list: &[(&str, u64)]| {
            let list = list.iter();
            list.map(|(name, value)| ((*name).to_owned(), *value))
                .collect()
        };
        let counted = |changes, lower, unread: Option<&str>| CounterEvent::Counted {
            elapsed_seconds: 10.04,
            changes: values(changes),
            lower: values(lower),
            unread: unread.map(str::to_owned),
        };
        for (event, line) in [
            (counted(&[], &[], None), "in 10.0 s: no changes"),
            (
                counted(&[("a", 1), ("b", 2)], &[], None),
                "in 10.0 s: a +1, b +2",
            ),
            (
                counted(&[("a", 1)], &[("b", 0)], Some("busy")),
                "in 10.0 s: a +1; lower than before: b 0; not read: busy",
            ),
            (CounterEvent::Gone, "GONE"),
            (
                CounterEvent::Back {
                    changes: values(&[("a", 3)]),
                },
                "back, and counts anew: a +3",
            ),
            (
                CounterEvent::Unread {
                    why: "busy".to_owned(),
                },
                "not read: busy",
            ),
        ] {
            assert_eq!(counter_line(&event), line);
        }
    }

    #[test]
    fn all_lines_of_json_have_a_time() {
        for what in [
            serde_json::to_value(reply(false, false)).unwrap(),
            serde_json::to_value(Timed {
                unix_time: SENT,
                what: CounterEvent::Gone,
            })
            .unwrap(),
            serde_json::to_value(Timed {
                unix_time: SENT,
                what: json!({ "check": "switch" }),
            })
            .unwrap(),
        ] {
            assert_eq!(what["unix_time"], SENT, "{what}");
            assert!(what.as_object().unwrap().len() > 1, "{what}");
        }
    }
}
