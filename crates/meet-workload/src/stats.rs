//! What a receiver saw, per second, and how a call would have felt.

use crate::profile::{self, Media, Packet, StreamSpec};
use serde::Serialize;
use std::collections::{HashMap, VecDeque};

/// A second closes this long after it ends. Anything later is lost, as it would be in a call.
const CLOSE_AFTER_US: i64 = 2_000_000;
/// Audio this much later than the fastest recent packet misses a typical jitter buffer.
const AUDIO_LATE_US: i64 = 200_000;
/// The fastest packet of this many recent seconds is the reference for delay. A window keeps clock
/// drift between the machines out of the result.
const DELAY_WINDOW_S: u64 = 60;

/// One second of one direction. Delays are tenths of a millisecond above the fastest recent packet.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Bucket {
    pub second: u32,
    pub audio_expected: u16,
    pub audio_received: u16,
    pub audio_late: u16,
    pub video_expected: u16,
    pub video_received: u16,
    pub frames_expected: u16,
    pub frames_complete: u16,
    pub freezes: u16,
    pub freeze_ms: u32,
    pub reordered: u16,
    pub delay_p50: u16,
    pub delay_p95: u16,
    pub delay_max: u16,
    /// Longest silence between two packets, ending in this second.
    pub max_gap_ms: u16,
}

impl Bucket {
    pub fn expected(&self) -> u32 {
        u32::from(self.audio_expected) + u32::from(self.video_expected)
    }
    pub fn lost(&self) -> u32 {
        self.expected()
            .saturating_sub(u32::from(self.audio_received) + u32::from(self.video_received))
    }
    pub fn loss_percent(&self) -> f64 {
        percent(self.lost(), self.expected())
    }
    /// Audio that had to be concealed: lost, or too late to play.
    pub fn audio_missing(&self) -> u32 {
        u32::from(self.audio_expected.saturating_sub(self.audio_received))
            + u32::from(self.audio_late)
    }
    /// A second a person would notice. The limits are this project's choice; Google publishes none.
    pub fn is_bad(&self) -> bool {
        percent(self.audio_missing(), self.audio_expected.into()) >= 5.0
            || self.freezes > 0
            || percent(self.frames_complete.into(), self.frames_expected.into()) < 90.0
                && self.frames_expected > 0
    }
}

pub fn percent(part: u32, whole: u32) -> f64 {
    if whole == 0 {
        0.0
    } else {
        100.0 * f64::from(part) / f64::from(whole)
    }
}

/// The value below which fraction `q` of `sorted` lies.
pub fn quantile<T: Copy>(sorted: &[T], q: f64) -> Option<T> {
    let last = sorted.len().checked_sub(1)?;
    Some(sorted[(last as f64 * q).round() as usize])
}

#[derive(Debug)]
struct Stream {
    media: Media,
    plan: Vec<Packet>,
    got: Vec<bool>,
    highest: Option<u32>,
    /// Packets received of frames that are not complete yet.
    partial: HashMap<u32, u16>,
    /// The last frame shown, and when.
    shown: Option<(u32, i64)>,
    /// How long recent frames stayed on screen.
    durations: VecDeque<i64>,
}

impl Stream {
    /// Shows a complete frame at `now`. Returns the freeze it ended, if any.
    ///
    /// The rule is the W3C's for `freezeCount`: the gap reaches three times the average duration
    /// of the last 30 frames, or that average plus 150 ms, whichever is larger.
    fn show(&mut self, frame: u32, now: i64) -> Option<i64> {
        if self.shown.is_some_and(|(last, _)| frame <= last) {
            return None;
        }
        let freeze = self.freeze_until(now);
        if let Some((_, at)) = self.shown.replace((frame, now)) {
            self.durations.push_back(now - at);
            if self.durations.len() > 30 {
                self.durations.pop_front();
            }
        }
        freeze
    }

    fn freeze_until(&self, now: i64) -> Option<i64> {
        let gap = now - self.shown?.1;
        let count = self.durations.len() as i64;
        let average = self.durations.iter().sum::<i64>().checked_div(count)?;
        (gap >= (3 * average).max(average + 150_000)).then_some(gap)
    }
}

/// Measures one direction of a call. Times are microseconds from the local start of the call.
#[derive(Debug)]
pub struct Receiver {
    streams: Vec<Stream>,
    buckets: Vec<Bucket>,
    delays: Vec<Vec<u32>>,
    closed: usize,
    /// Fastest one-way time per local second. Includes the offset between the two clocks.
    fastest: VecDeque<(u64, i64)>,
    last_arrival: Option<i64>,
}

impl Receiver {
    pub fn new(specs: &[StreamSpec], seconds: u32) -> Receiver {
        let mut buckets: Vec<Bucket> = (0..seconds)
            .map(|second| Bucket {
                second,
                ..Bucket::default()
            })
            .collect();
        let mut streams: Vec<Stream> = specs
            .iter()
            .map(|spec| Stream {
                media: spec.media,
                plan: Vec::new(),
                got: Vec::new(),
                highest: None,
                partial: HashMap::new(),
                shown: None,
                durations: VecDeque::new(),
            })
            .collect();
        for packet in profile::schedule(specs, seconds) {
            let stream = &mut streams[usize::from(packet.stream)];
            let bucket = &mut buckets[second_of(packet.due_us)];
            match stream.media {
                Media::Audio => bucket.audio_expected += 1,
                Media::Video => {
                    bucket.video_expected += 1;
                    let first = stream.plan.last().is_none_or(|p| p.frame != packet.frame);
                    if first {
                        buckets[second_of(packet.frame_due_us)].frames_expected += 1;
                    }
                }
            }
            stream.plan.push(packet);
            stream.got.push(false);
        }
        Receiver {
            streams,
            delays: vec![Vec::new(); buckets.len()],
            buckets,
            closed: 0,
            fastest: VecDeque::new(),
            last_arrival: None,
        }
    }

    /// Records a media packet that arrived at `now_us`, sent at the sender's `sent_us`.
    pub fn on_media(&mut self, stream: u8, seq: u32, sent_us: u64, now_us: u64) {
        let Some(stream) = self.streams.get_mut(usize::from(stream)) else {
            return;
        };
        let Some(&packet) = stream.plan.get(seq as usize) else {
            return;
        };
        let (Ok(sent), Ok(now)) = (i64::try_from(sent_us), i64::try_from(now_us)) else {
            return;
        };
        if sent > i64::MAX / 4 || now > i64::MAX / 4 {
            return;
        }
        if std::mem::replace(&mut stream.got[seq as usize], true) {
            return;
        }
        let second = second_of(packet.due_us);

        let transit = now - sent;
        let local_second = now_us / 1_000_000;
        match self.fastest.back_mut() {
            Some((s, fastest)) if *s == local_second => *fastest = transit.min(*fastest),
            _ => self.fastest.push_back((local_second, transit)),
        }
        while self
            .fastest
            .front()
            .is_some_and(|(s, _)| s + DELAY_WINDOW_S < local_second)
        {
            self.fastest.pop_front();
        }
        let delay = transit - base(&self.fastest);
        let gap = self.last_arrival.replace(now).map_or(0, |last| now - last);

        // Too late to matter. It still updated the clock reference above.
        if second < self.closed {
            return;
        }
        let bucket = &mut self.buckets[second];
        bucket.max_gap_ms = bucket.max_gap_ms.max(saturate(gap / 1000));
        self.delays[second].push(u32::try_from(delay / 100).unwrap_or(u32::MAX));
        if stream.highest.is_some_and(|h| seq < h) {
            bucket.reordered = bucket.reordered.saturating_add(1);
        }
        stream.highest = stream.highest.max(Some(seq));
        match stream.media {
            Media::Audio => {
                bucket.audio_received += 1;
                if delay > AUDIO_LATE_US {
                    bucket.audio_late += 1;
                }
            }
            Media::Video => {
                bucket.video_received += 1;
                let have = stream.partial.entry(packet.frame).or_default();
                *have += 1;
                if *have < packet.frame_packets {
                    return;
                }
                stream.partial.remove(&packet.frame);
                let freeze = stream.show(packet.frame, now);
                let frame_second = second_of(packet.frame_due_us);
                if frame_second >= self.closed {
                    self.buckets[frame_second].frames_complete += 1;
                }
                if let Some(freeze) = freeze {
                    add_freeze(&mut self.buckets[second], freeze);
                }
            }
        }
    }

    /// Closes the seconds that ended long enough before `now_us`.
    pub fn tick(&mut self, now_us: u64) {
        let sender_now = now_us as i64 - base(&self.fastest);
        while self.closed < self.buckets.len()
            && sender_now >= (self.closed as i64 + 1) * 1_000_000 + CLOSE_AFTER_US
        {
            let k = self.closed;
            if k + 1 == self.buckets.len() {
                // A picture that never came back froze until the end of the call.
                let end = self.buckets.len() as i64 * 1_000_000 + base(&self.fastest);
                for freeze in self
                    .streams
                    .iter()
                    .filter(|s| s.media == Media::Video)
                    .filter_map(|s| s.freeze_until(end))
                {
                    add_freeze(&mut self.buckets[k], freeze);
                }
            }
            let mut delays = std::mem::take(&mut self.delays[k]);
            delays.sort_unstable();
            let at = |q| quantile(&delays, q).map_or(0, |d| saturate(i64::from(d)));
            let (p50, p95, max) = (at(0.5), at(0.95), at(1.0));
            let bucket = &mut self.buckets[k];
            (bucket.delay_p50, bucket.delay_p95, bucket.delay_max) = (p50, p95, max);
            self.closed += 1;
        }
    }

    /// The seconds that will not change any more.
    pub fn closed(&self) -> &[Bucket] {
        &self.buckets[..self.closed]
    }
}

fn base(fastest: &VecDeque<(u64, i64)>) -> i64 {
    fastest.iter().map(|f| f.1).min().unwrap_or(0)
}

fn second_of(us: u64) -> usize {
    (us / 1_000_000) as usize
}

fn saturate(value: i64) -> u16 {
    value.clamp(0, i64::from(u16::MAX)) as u16
}

fn add_freeze(bucket: &mut Bucket, freeze_us: i64) {
    bucket.freezes = bucket.freezes.saturating_add(1);
    bucket.freeze_ms = bucket
        .freeze_ms
        .saturating_add(u32::try_from(freeze_us / 1000).unwrap_or(u32::MAX));
}

/// Totals of one direction.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Summary {
    /// Seconds with results. Fewer than the call's length when reports did not get through.
    pub seconds: u32,
    pub bad_seconds: u32,
    pub expected: u32,
    pub lost: u32,
    pub loss_percent: f64,
    pub audio_missing_percent: f64,
    pub frames_damaged_percent: f64,
    pub freezes: u32,
    pub freeze_ms: u32,
    pub reordered: u32,
    /// Per-second 95th percentile of the delay above the fastest packet: typical and worst second.
    pub delay_p95_typical_ms: f64,
    pub delay_p95_worst_ms: f64,
    pub max_gap_ms: u16,
}

pub fn summarize(buckets: &[Bucket]) -> Summary {
    let sum = |f: fn(&Bucket) -> u32| buckets.iter().map(f).fold(0u32, u32::saturating_add);
    let (expected, lost) = (sum(Bucket::expected), sum(Bucket::lost));
    let frames = sum(|b| b.frames_expected.into());
    let complete = sum(|b| b.frames_complete.into());
    let mut p95: Vec<u16> = buckets
        .iter()
        .filter(|b| b.lost() < b.expected())
        .map(|b| b.delay_p95)
        .collect();
    p95.sort_unstable();
    let ms = |q| quantile(&p95, q).map_or(0.0, |v| f64::from(v) / 10.0);
    Summary {
        seconds: buckets.len() as u32,
        bad_seconds: buckets.iter().filter(|b| b.is_bad()).count() as u32,
        expected,
        lost,
        loss_percent: percent(lost, expected),
        audio_missing_percent: percent(
            sum(Bucket::audio_missing),
            sum(|b| b.audio_expected.into()),
        ),
        frames_damaged_percent: percent(frames.saturating_sub(complete), frames),
        freezes: sum(|b| b.freezes.into()),
        freeze_ms: sum(|b| b.freeze_ms),
        reordered: sum(|b| b.reordered.into()),
        delay_p95_typical_ms: ms(0.5),
        delay_p95_worst_ms: ms(1.0),
        max_gap_ms: buckets.iter().map(|b| b.max_gap_ms).max().unwrap_or(0),
    }
}

/// Joins seconds that are at most one second apart into (first, last) runs.
pub fn runs(seconds: impl IntoIterator<Item = u32>) -> Vec<(u32, u32)> {
    let mut out: Vec<(u32, u32)> = Vec::new();
    for s in seconds {
        match out.last_mut() {
            Some((_, last)) if s <= *last + 2 => *last = s,
            _ => out.push((s, s)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{by_name, schedule};

    const SECONDS: u32 = 10;

    /// Plays the group profile's downlink through `deliver`, which maps a packet to its one-way
    /// time in microseconds, or drops it. `offset` is the difference between the clocks.
    fn play(offset: i64, deliver: impl Fn(&Packet) -> Option<u64>) -> Vec<Bucket> {
        let specs = by_name("group").unwrap().down;
        let mut rx = Receiver::new(specs, SECONDS);
        let mut arrivals: Vec<(u64, Packet)> = schedule(specs, SECONDS)
            .into_iter()
            .filter_map(|p| deliver(&p).map(|d| (p.due_us + d, p)))
            .collect();
        arrivals.sort_by_key(|a| a.0);
        let local = |t: u64| (t as i64 + offset) as u64;
        for (at, p) in &arrivals {
            rx.on_media(p.stream, p.seq, p.due_us, local(*at));
            rx.tick(local(*at));
        }
        rx.tick(local(u64::from(SECONDS) * 1_000_000 + 5_000_000));
        assert_eq!(rx.closed().len(), SECONDS as usize);
        rx.closed().to_vec()
    }

    #[test]
    fn a_perfect_network_is_perfect_whatever_the_clocks_say() {
        for offset in [0, 5_000_000_000] {
            let s = summarize(&play(offset, |_| Some(4_000)));
            assert!(s.expected > 4000, "{s:?}");
            assert_eq!(
                (s.lost, s.bad_seconds, s.freezes, s.reordered),
                (0, 0, 0, 0),
                "{s:?}"
            );
            assert_eq!(s.frames_damaged_percent, 0.0);
            assert_eq!(s.delay_p95_worst_ms, 0.0);
        }
    }

    #[test]
    fn a_receiver_that_starts_after_the_sender_still_closes_every_second() {
        let s = summarize(&play(-3_000, |_| Some(4_000)));
        assert_eq!((s.seconds, s.lost), (SECONDS, 0));
    }

    #[test]
    fn counts_losses_exactly() {
        let dropped = |p: &Packet| p.seq % 50 == 7;
        let expect = schedule(by_name("group").unwrap().down, SECONDS)
            .iter()
            .filter(|p| dropped(p))
            .count();
        let s = summarize(&play(0, |p| (!dropped(p)).then_some(4_000)));
        assert_eq!(s.lost as usize, expect);
        assert!((s.loss_percent - 2.0).abs() < 0.2, "{s:?}");
        assert!(
            s.frames_damaged_percent > 2.0,
            "a lost packet damages a whole frame: {s:?}"
        );
    }

    #[test]
    fn a_blackout_is_lost_seconds_and_one_freeze_per_video() {
        let dark = 3_000_000..6_000_000;
        let buckets = play(0, |p| (!dark.contains(&p.due_us)).then_some(4_000));
        for b in &buckets {
            assert_eq!(b.loss_percent() > 99.0, (3..6).contains(&b.second), "{b:?}");
        }
        let s = summarize(&buckets);
        assert_eq!(s.freezes, 6, "six video streams: {s:?}");
        assert!(
            (18_000..19_000).contains(&s.freeze_ms),
            "six times three seconds: {s:?}"
        );
        assert_eq!(
            runs(buckets.iter().filter(|b| b.is_bad()).map(|b| b.second)),
            [(3, 6)]
        );
        assert!(s.max_gap_ms >= 2_900);
    }

    #[test]
    fn a_blackout_to_the_end_is_a_freeze_too() {
        let buckets = play(0, |p| (p.due_us < 7_000_000).then_some(4_000));
        assert_eq!(summarize(&buckets).freezes, 6);
        assert_eq!(buckets[9].loss_percent(), 100.0);
    }

    #[test]
    fn silence_from_the_start_is_total_loss() {
        let s = summarize(&play(0, |_| None));
        assert_eq!((s.loss_percent, s.bad_seconds), (100.0, SECONDS));
    }

    #[test]
    fn slow_packets_make_late_audio_without_loss() {
        let buckets = play(0, |p| {
            Some(if (4_000_000..4_500_000).contains(&p.due_us) {
                304_000
            } else {
                4_000
            })
        });
        let s = summarize(&buckets);
        assert_eq!(s.lost, 0);
        assert_eq!(
            buckets[4].audio_late, 75,
            "half a second of three audio streams"
        );
        assert!(buckets[4].is_bad());
        assert!(
            (buckets[4].delay_p95 as i32 - 3000).abs() < 10,
            "{:?}",
            buckets[4]
        );
    }

    #[test]
    fn packets_after_the_deadline_are_lost() {
        let buckets = play(0, |p| {
            Some(if second_of(p.due_us) == 4 {
                2_900_000
            } else {
                4_000
            })
        });
        // The first 100 ms of that second arrive just before it closes.
        assert!(buckets[4].loss_percent() > 85.0, "{:?}", buckets[4]);
        assert_eq!(buckets[3].lost(), 0);
    }

    #[test]
    fn duplicates_and_nonsense_are_ignored() {
        let specs = by_name("audio").unwrap().up;
        let mut rx = Receiver::new(specs, 2);
        for _ in 0..3 {
            rx.on_media(0, 0, 0, 1_000);
        }
        rx.on_media(9, 0, 0, 1_000);
        rx.on_media(0, u32::MAX, 0, 1_000);
        rx.on_media(0, 1, u64::MAX, 1_000);
        rx.tick(10_000_000);
        assert_eq!(rx.closed()[0].audio_received, 1);
    }

    #[test]
    fn reordering_is_counted() {
        let s = summarize(&play(0, |p| {
            Some(if p.seq % 100 == 3 { 34_000 } else { 4_000 })
        }));
        assert_eq!(s.lost, 0);
        assert!(s.reordered > 0);
    }

    #[test]
    fn nearby_seconds_join() {
        assert_eq!(runs([1, 2, 4, 9, 10]), [(1, 4), (9, 10)]);
        assert_eq!(runs([]), []);
    }
}
