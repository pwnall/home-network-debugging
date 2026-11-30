//! What became of each probe of a ping.

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use super::echo::{Answer, Incoming};
use super::{Outage, PingEvent, PingSummary, ProbeError, milliseconds};

/// How many probes are remembered, to recognize late replies and duplicates. Less than the sequence numbers
/// that fit in a packet, so that these are unambiguous.
const WINDOW: usize = 1 << 15;
/// How many intervals a probe can wait for its reply. Much less than the window.
pub(super) const MOST_WAITING: u128 = 1 << 14;

/// A probe that was sent.
#[derive(Debug, Clone, Copy)]
struct Probe {
    sent: Instant,
    unix_time: f64,
    state: State,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum State {
    Waiting,
    Answered(Duration),
    Lost,
    AnsweredLate,
}

/// What a reply says about its probe.
struct Answered {
    unix_time: f64,
    rtt: Duration,
    duplicate: bool,
    late: bool,
}

/// Knows what became of each probe.
///
/// Replies can overtake each other, but outages and jitter are about the order of the probes. So probes are
/// counted in that order, each one when it and all before it are settled.
#[derive(Debug)]
pub(super) struct Tracker {
    timeout: Duration,
    /// When the first probe was sent.
    started_unix_time: Option<f64>,
    /// The newest probes, in their order.
    window: VecDeque<Probe>,
    /// How many probes were sent. The newest one has this sequence number.
    pub(super) sent: u64,
    /// How many probes were counted.
    counted: u64,
    late: u64,
    duplicates: u64,
    errors: BTreeMap<&'static str, u64>,
    statistics: Statistics,
}

impl Tracker {
    pub(super) fn new(interval: Duration, timeout: Duration) -> Self {
        Self {
            timeout,
            started_unix_time: None,
            window: VecDeque::new(),
            sent: 0,
            counted: 0,
            late: 0,
            duplicates: 0,
            errors: BTreeMap::new(),
            statistics: Statistics::new(interval),
        }
    }

    /// Notes that the next probe was sent.
    pub(super) fn send(&mut self, sent: Instant, unix_time: f64) {
        self.started_unix_time.get_or_insert(unix_time);
        if self.window.len() >= WINDOW {
            self.window.pop_front();
        }
        self.window.push_back(Probe {
            sent,
            unix_time,
            state: State::Waiting,
        });
        self.sent += 1;
    }

    fn probe(&mut self, sequence: u64) -> Option<&mut Probe> {
        let forgotten = self.sent.checked_sub(self.window.len() as u64)?;
        let index = sequence.checked_sub(forgotten)?.checked_sub(1)?;
        self.window.get_mut(usize::try_from(index).ok()?)
    }

    /// When the next probe is lost.
    pub(super) fn deadline(&mut self) -> Option<Instant> {
        let timeout = self.timeout;
        self.probe(self.counted + 1)
            .and_then(|probe| probe.sent.checked_add(timeout))
    }

    /// Takes what the socket received. `now` is when it was read.
    pub(super) fn receive(
        &mut self,
        incoming: Incoming,
        now: Instant,
        on_event: &mut impl FnMut(&PingEvent),
    ) {
        match incoming.answer {
            Answer::Reply { ttl } => {
                // Replies are read in the order in which they came. Whatever was not answered before this
                // one came is not answered in time.
                self.expire(incoming.at, on_event);
                let Some(sequence) = widen(incoming.sequence, self.sent) else {
                    return;
                };
                let Some(answered) = self.answered(sequence, incoming.at, now) else {
                    return;
                };
                on_event(&PingEvent::Reply {
                    unix_time: answered.unix_time,
                    sequence,
                    rtt_ms: milliseconds(answered.rtt.as_nanos()),
                    ttl,
                    from: incoming.from,
                    duplicate: answered.duplicate,
                    late: answered.late,
                });
            }
            Answer::Error(what) => {
                if let Some(sequence) = widen(incoming.sequence, self.sent) {
                    self.failed(sequence, what, incoming.from, on_event);
                }
            }
        }
    }

    /// Notes a reply. `None` if its probe is forgotten.
    fn answered(&mut self, sequence: u64, at: Instant, now: Instant) -> Option<Answered> {
        let probe = self.probe(sequence)?;
        // A reply from before its probe means that the wall clock was set.
        let rtt = at
            .checked_duration_since(probe.sent)
            .unwrap_or_else(|| now.saturating_duration_since(probe.sent));
        let unix_time = probe.unix_time;
        let (duplicate, late) = match probe.state {
            State::Waiting => {
                probe.state = State::Answered(rtt);
                (false, false)
            }
            State::Lost => {
                probe.state = State::AnsweredLate;
                (false, true)
            }
            State::Answered(_) => (true, false),
            State::AnsweredLate => (true, true),
        };
        if duplicate {
            self.duplicates += 1;
        } else if late {
            self.late += 1;
        }
        Some(Answered {
            unix_time,
            rtt,
            duplicate,
            late,
        })
    }

    /// Notes an error.
    pub(super) fn failed(
        &mut self,
        sequence: u64,
        what: ProbeError,
        from: Option<IpAddr>,
        on_event: &mut impl FnMut(&PingEvent),
    ) {
        let Some(probe) = self.probe(sequence) else {
            return;
        };
        if probe.state == State::Waiting && !matches!(what, ProbeError::Redirect { .. }) {
            probe.state = State::Lost;
        }
        let unix_time = probe.unix_time;
        *self.errors.entry(what.kind()).or_default() += 1;
        on_event(&PingEvent::Error {
            unix_time,
            sequence,
            what,
            from,
        });
    }

    /// Counts probes as lost that were not answered in time.
    pub(super) fn expire(&mut self, now: Instant, on_event: &mut impl FnMut(&PingEvent)) {
        let timeout = self.timeout;
        loop {
            let sequence = self.counted + 1;
            let Some(probe) = self.probe(sequence) else {
                break;
            };
            if probe.state == State::Waiting {
                if now.saturating_duration_since(probe.sent) < timeout {
                    break;
                }
                probe.state = State::Lost;
                on_event(&PingEvent::Lost {
                    unix_time: probe.unix_time,
                    sequence,
                });
            }
            let probe = *probe;
            self.statistics.count(probe);
            self.counted = sequence;
        }
    }

    pub(super) fn finish(mut self) -> PingSummary {
        let mut pending = 0;
        for sequence in self.counted + 1..=self.sent {
            match self.probe(sequence).copied() {
                Some(probe) if probe.state != State::Waiting => self.statistics.count(probe),
                _ => pending += 1,
            }
        }
        PingSummary {
            started_unix_time: self.started_unix_time,
            sent: self.sent,
            pending,
            late: self.late,
            duplicates: self.duplicates,
            errors: self.errors,
            ..self.statistics.summary()
        }
    }
}

/// The sequence number with the given low bits that is closest to the newest one. `None` if it was not sent
/// yet.
fn widen(low: u16, newest: u64) -> Option<u64> {
    let age = (newest as u16).wrapping_sub(low);
    newest
        .checked_sub(u64::from(age))
        .filter(|sequence| *sequence > 0)
}

/// Adds up probes. The memory it uses does not grow.
#[derive(Debug)]
struct Statistics {
    interval: Duration,
    received: u64,
    lost: u64,
    min: Option<u64>,
    max: Option<u64>,
    sum: u128,
    histogram: Histogram,
    last_rtt: Option<Duration>,
    changes: u64,
    sum_of_changes: u128,
    current_outage: Option<Losses>,
    longest_outage: Option<Outage>,
}

/// Losses since the last reply.
#[derive(Debug, Clone, Copy)]
struct Losses {
    count: u64,
    unix_time: f64,
    first: Instant,
    last: Instant,
}

impl Losses {
    /// The outage, if it lasted until then.
    fn until(&self, end: Instant, ongoing: bool) -> Outage {
        Outage {
            unix_time: self.unix_time,
            lost: self.count,
            duration_ms: milliseconds(end.saturating_duration_since(self.first).as_nanos()),
            ongoing,
        }
    }
}

impl Statistics {
    fn new(interval: Duration) -> Self {
        Self {
            interval,
            received: 0,
            lost: 0,
            min: None,
            max: None,
            sum: 0,
            histogram: Histogram::new(),
            last_rtt: None,
            changes: 0,
            sum_of_changes: 0,
            current_outage: None,
            longest_outage: None,
        }
    }

    /// Adds the next probe.
    fn count(&mut self, probe: Probe) {
        match probe.state {
            State::Waiting => {}
            State::Lost | State::AnsweredLate => {
                self.lost += 1;
                let losses = self.current_outage.get_or_insert(Losses {
                    count: 0,
                    unix_time: probe.unix_time,
                    first: probe.sent,
                    last: probe.sent,
                });
                losses.count += 1;
                losses.last = probe.sent;
            }
            State::Answered(rtt) => {
                self.received += 1;
                let nanoseconds = u64::try_from(rtt.as_nanos()).unwrap_or(u64::MAX);
                self.min = Some(self.min.map_or(nanoseconds, |min| min.min(nanoseconds)));
                self.max = Some(self.max.map_or(nanoseconds, |max| max.max(nanoseconds)));
                self.sum += u128::from(nanoseconds);
                self.histogram.add(nanoseconds);
                if let Some(last) = self.last_rtt.replace(rtt) {
                    self.changes += 1;
                    self.sum_of_changes += rtt.abs_diff(last).as_nanos();
                }
                if let Some(losses) = self.current_outage.take() {
                    self.longest_outage =
                        longer(self.longest_outage, losses.until(probe.sent, false));
                }
            }
        }
    }

    /// The part of the summary that is known here.
    fn summary(&self) -> PingSummary {
        let settled = self.received + self.lost;
        let average = |sum: u128, count: u64| (count > 0).then(|| milliseconds(sum) / count as f64);
        let exact = |value: Option<u64>| value.map(|value| milliseconds(value.into()));
        let percentile = |percent| {
            let (value, min, max) = (self.histogram.percentile(percent)?, self.min?, self.max?);
            Some(milliseconds(value.max(min).min(max).into()))
        };
        // The next probe would have been the first one that could have worked.
        let ongoing = self
            .current_outage
            .map(|losses| losses.until(losses.last + self.interval, true));
        PingSummary {
            received: self.received,
            lost: self.lost,
            loss_percent: (settled > 0).then(|| self.lost as f64 * 100.0 / settled as f64),
            min_ms: exact(self.min),
            average_ms: average(self.sum, self.received),
            median_ms: percentile(50),
            p95_ms: percentile(95),
            p99_ms: percentile(99),
            max_ms: exact(self.max),
            jitter_ms: average(self.sum_of_changes, self.changes),
            longest_outage: match ongoing {
                Some(ongoing) => longer(self.longest_outage, ongoing),
                None => self.longest_outage,
            },
            ..PingSummary::default()
        }
    }
}

fn longer(known: Option<Outage>, new: Outage) -> Option<Outage> {
    Some(match known {
        Some(known) if known.duration_ms >= new.duration_ms => known,
        _ => new,
    })
}

/// Counts of values. Those from 256 on share their place with others that differ by less than 1/128.
#[derive(Debug)]
struct Histogram {
    counts: Vec<u64>,
    total: u64,
}

/// Places for each power of two.
const PLACES: usize = 128;

impl Histogram {
    fn new() -> Self {
        Self {
            counts: vec![0; Self::place(u64::MAX) + 1],
            total: 0,
        }
    }

    const fn place(value: u64) -> usize {
        let bits = u64::BITS - value.leading_zeros();
        let shift = bits.saturating_sub(PLACES.ilog2() + 1);
        shift as usize * PLACES + (value >> shift) as usize
    }

    /// The middle of the values that share a place.
    const fn value(place: usize) -> u64 {
        let shift = (place / PLACES).saturating_sub(1);
        let lowest = ((place - shift * PLACES) as u64) << shift;
        lowest + ((1 << shift) >> 1)
    }

    fn add(&mut self, value: u64) {
        if let Some(count) = self.counts.get_mut(Self::place(value)) {
            *count += 1;
            self.total += 1;
        }
    }

    /// The smallest value that is not less than `percent` of all values.
    fn percentile(&self, percent: u32) -> Option<u64> {
        let rank = (u128::from(self.total) * u128::from(percent)).div_ceil(100);
        let mut below = 0;
        self.counts
            .iter()
            .position(|count| {
                below += u128::from(*count);
                *count > 0 && below >= rank
            })
            .map(Self::value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    /// A tracker with an interval of 100 ms and a timeout of 250 ms, and what it reported.
    struct Run {
        tracker: Tracker,
        start: Instant,
        events: Vec<PingEvent>,
    }

    impl Run {
        fn new() -> Self {
            Self {
                tracker: Tracker::new(100 * MS, 250 * MS),
                start: Instant::now(),
                events: Vec::new(),
            }
        }

        fn at(&self, ms: u32) -> Instant {
            self.start + ms * MS
        }

        /// Sends the next probe. Returns its sequence number.
        fn send(&mut self, ms: u32) -> u64 {
            let now = self.at(ms);
            self.tracker.send(now, f64::from(ms) / 1000.0);
            self.tracker.sent
        }

        fn receive(&mut self, ms: u32, sequence: u16, answer: Answer) {
            let at = self.at(ms);
            let incoming = Incoming {
                sequence,
                from: None,
                at,
                answer,
            };
            let events = &mut self.events;
            self.tracker
                .receive(incoming, at, &mut |event| events.push(event.clone()));
        }

        fn reply(&mut self, ms: u32, sequence: u16) {
            self.receive(ms, sequence, Answer::Reply { ttl: Some(64) });
        }

        fn error(&mut self, ms: u32, sequence: u16, what: ProbeError) {
            self.receive(ms, sequence, Answer::Error(what));
        }

        fn expire(&mut self, ms: u32) {
            let now = self.at(ms);
            let events = &mut self.events;
            self.tracker
                .expire(now, &mut |event| events.push(event.clone()));
        }

        /// The events in short form.
        fn story(&self) -> Vec<String> {
            self.events
                .iter()
                .map(|event| match event {
                    PingEvent::Reply {
                        sequence,
                        rtt_ms,
                        duplicate,
                        late,
                        ..
                    } => {
                        let duplicate = if *duplicate { " again" } else { "" };
                        let late = if *late { " late" } else { "" };
                        format!("{sequence} in {rtt_ms}{duplicate}{late}")
                    }
                    PingEvent::Lost { sequence, .. } => format!("{sequence} lost"),
                    PingEvent::Error { sequence, what, .. } => format!("{sequence} {what}"),
                })
                .collect()
        }
    }

    #[test]
    fn replies_are_matched_and_counted() {
        let mut run = Run::new();
        for (ms, sequence, rtt) in [(0, 1, 10), (100, 2, 30), (200, 3, 20)] {
            assert_eq!(run.send(ms), u64::from(sequence));
            run.reply(ms + rtt, sequence);
        }
        assert_eq!(run.story(), ["1 in 10", "2 in 30", "3 in 20"]);
        let summary = run.tracker.finish();
        assert_eq!((summary.sent, summary.received, summary.lost), (3, 3, 0));
        assert_eq!(summary.loss_percent, Some(0.0));
        assert_eq!((summary.min_ms, summary.max_ms), (Some(10.0), Some(30.0)));
        assert_eq!(summary.average_ms, Some(20.0));
        assert_eq!(summary.jitter_ms, Some(15.0));
        assert!((summary.median_ms.unwrap() - 20.0).abs() < 0.08);
        assert_eq!(summary.longest_outage, None);
        assert!(summary.errors.is_empty());
    }

    #[test]
    fn a_ping_without_probes_has_no_statistics() {
        let summary = Run::new().tracker.finish();
        assert_eq!(summary, PingSummary::default());
    }

    #[test]
    fn losses_late_replies_and_duplicates_are_told_apart() {
        let mut run = Run::new();
        for ms in [0, 100, 200] {
            run.send(ms);
        }
        run.reply(210, 3);
        run.reply(220, 3);
        run.reply(240, 2);
        // Too late, even if nobody noticed it until then.
        run.reply(260, 1);
        run.reply(270, 1);
        assert_eq!(
            run.story(),
            [
                "3 in 10",
                "3 in 20 again",
                "2 in 140",
                "1 lost",
                "1 in 260 late",
                "1 in 270 again late"
            ]
        );
        let summary = run.tracker.finish();
        assert_eq!((summary.received, summary.lost), (2, 1));
        assert_eq!((summary.late, summary.duplicates), (1, 2));
        assert_eq!(summary.max_ms, Some(140.0));
    }

    #[test]
    fn jitter_is_by_the_order_of_probes() {
        let mut run = Run::new();
        for ms in [0, 100, 200] {
            run.send(ms);
        }
        run.reply(210, 3);
        run.reply(211, 1);
        run.reply(212, 2);
        // 211, 112, 10.
        assert_eq!(run.tracker.finish().jitter_ms, Some(100.5));
    }

    #[test]
    fn unanswered_probes_are_lost_in_order() {
        let mut run = Run::new();
        run.send(0);
        run.send(100);
        assert_eq!(run.tracker.deadline(), Some(run.at(250)));
        run.expire(249);
        assert!(run.events.is_empty());
        run.expire(250);
        assert_eq!(run.tracker.deadline(), Some(run.at(350)));
        run.expire(400);
        assert_eq!(run.story(), ["1 lost", "2 lost"]);
        assert_eq!(run.tracker.deadline(), None);
    }

    #[test]
    fn stopping_leaves_probes_pending() {
        let mut run = Run::new();
        for ms in [0, 100, 200] {
            run.send(ms);
        }
        run.reply(201, 2);
        let summary = run.tracker.finish();
        assert_eq!((summary.received, summary.lost), (1, 0));
        assert_eq!(summary.pending, 2);
        assert_eq!(summary.loss_percent, Some(0.0));
    }

    #[test]
    fn the_longest_outage_is_found() {
        let mut run = Run::new();
        for number in 1..=8 {
            run.send(number * 100 - 100);
            // One is lost, then two, then one again.
            if ![2, 4, 5, 8].contains(&number) {
                run.reply(number * 100 - 90, number as u16);
            }
        }
        run.expire(5000);
        let summary = run.tracker.finish();
        assert_eq!((summary.received, summary.lost), (4, 4));
        assert_eq!(summary.loss_percent, Some(50.0));
        assert_eq!(
            summary.longest_outage,
            Some(Outage {
                unix_time: 0.3,
                lost: 2,
                duration_ms: 200.0,
                ongoing: false
            })
        );
    }

    #[test]
    fn an_outage_can_last_until_the_end() {
        let mut run = Run::new();
        run.send(0);
        run.reply(1, 1);
        run.send(100);
        run.send(200);
        run.expire(5000);
        assert_eq!(
            run.tracker.finish().longest_outage,
            Some(Outage {
                unix_time: 0.1,
                lost: 2,
                duration_ms: 200.0,
                ongoing: true
            })
        );
    }

    #[test]
    fn errors_settle_probes() {
        let mut run = Run::new();
        run.send(0);
        run.error(1, 1, ProbeError::HostUnreachable);
        run.expire(500);
        run.send(600);
        run.error(601, 2, ProbeError::Redirect { gateway: None });
        run.reply(610, 2);
        run.send(700);
        run.expire(1000);
        run.error(1010, 3, ProbeError::HostUnreachable);
        assert_eq!(
            run.story(),
            [
                "1 host unreachable",
                "2 redirected",
                "2 in 10",
                "3 lost",
                "3 host unreachable"
            ]
        );
        let summary = run.tracker.finish();
        assert_eq!((summary.received, summary.lost), (1, 2));
        let errors: Vec<_> = summary.errors.into_iter().collect();
        assert_eq!(errors, [("host_unreachable", 2), ("redirect", 1)]);
    }

    #[test]
    fn times_are_those_of_sending() {
        let mut run = Run::new();
        for ms in [100, 200, 300, 400] {
            run.send(ms);
        }
        run.reply(430, 2);
        run.error(440, 3, ProbeError::HostUnreachable);
        run.expire(5000);
        run.reply(5010, 1);
        let times: Vec<_> = run
            .events
            .iter()
            .map(|event| match event {
                PingEvent::Reply { unix_time, .. } => ("reply", *unix_time),
                PingEvent::Lost { unix_time, .. } => ("lost", *unix_time),
                PingEvent::Error { unix_time, .. } => ("error", *unix_time),
            })
            .collect();
        assert_eq!(
            times,
            [
                ("lost", 0.1),
                ("reply", 0.2),
                ("error", 0.3),
                ("lost", 0.4),
                ("reply", 0.1)
            ]
        );
        let summary = run.tracker.finish();
        assert_eq!(summary.started_unix_time, Some(0.1));
        assert_eq!(summary.longest_outage.unwrap().unix_time, 0.3);
    }

    #[test]
    fn unknown_sequence_numbers_are_ignored() {
        let mut run = Run::new();
        run.reply(0, 1);
        run.send(0);
        for wrong in [0, 2, u16::MAX] {
            run.reply(1, wrong);
            run.error(1, wrong, ProbeError::TtlExceeded);
        }
        assert!(run.events.is_empty());
    }

    #[test]
    fn a_clock_that_was_set_does_not_matter() {
        let mut run = Run::new();
        run.send(100);
        let now = run.at(110);
        let incoming = Incoming {
            sequence: 1,
            from: None,
            at: run.start,
            answer: Answer::Reply { ttl: None },
        };
        let events = &mut run.events;
        run.tracker
            .receive(incoming, now, &mut |event| events.push(event.clone()));
        assert_eq!(run.story(), ["1 in 10"]);
    }

    #[test]
    fn sequence_numbers_wrap_around() {
        assert_eq!(widen(5, 5), Some(5));
        assert_eq!(widen(6, 5), None);
        assert_eq!(widen(0, 5), None);
        assert_eq!(widen(0xffff, 0x1_0002), Some(0xffff));
        assert_eq!(widen(0, 0x1_0002), Some(0x1_0000));
        assert_eq!(widen(3, 0x1_0002), Some(3));
        assert_eq!(widen(u16::MAX, u64::MAX), Some(u64::MAX));
    }

    #[test]
    fn long_runs_work_in_bounded_memory() {
        let mut tracker = Tracker::new(MS, MS);
        let start = Instant::now();
        let mut last = None;
        for number in 1..=200_000_u32 {
            let sent = start + number * MS;
            tracker.send(sent, 0.0);
            assert_eq!(tracker.sent, u64::from(number));
            let at = sent + MS / 2;
            let incoming = Incoming {
                sequence: number as u16,
                from: None,
                at,
                answer: Answer::Reply { ttl: None },
            };
            tracker.receive(incoming, at, &mut |event| last = Some(event.clone()));
            tracker.expire(at, &mut |event| panic!("{event:?}"));
        }
        assert!(matches!(
            last,
            Some(PingEvent::Reply {
                sequence: 200_000,
                late: false,
                ..
            })
        ));
        assert_eq!(tracker.window.len(), WINDOW);
        let summary = tracker.finish();
        assert_eq!((summary.sent, summary.received), (200_000, 200_000));
        assert_eq!(summary.p99_ms, Some(0.5));
    }

    #[test]
    fn the_histogram_is_accurate() {
        let mut value = 0;
        while value < u64::MAX / 2 {
            let place = Histogram::place(value);
            let middle = Histogram::value(place);
            assert!(middle.abs_diff(value) <= value / 256, "{value}");
            assert_eq!(Histogram::place(middle), place, "{value}");
            assert!(Histogram::place(value + 1) - place <= 1, "{value}");
            value += 1 + value / 300;
        }
        let mut histogram = Histogram::new();
        assert_eq!(histogram.percentile(50), None);
        histogram.add(u64::MAX);
        assert!(histogram.percentile(1).unwrap() >= u64::MAX - u64::MAX / 256);
        histogram.add(0);
        assert_eq!(histogram.percentile(50), Some(0));
    }

    #[test]
    fn percentiles_are_by_rank() {
        let mut histogram = Histogram::new();
        for value in 1..=100 {
            histogram.add(value);
        }
        for percent in [1, 50, 95, 99, 100] {
            assert_eq!(histogram.percentile(percent), Some(u64::from(percent)));
        }
    }
}
