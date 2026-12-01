//! What consecutive runs of the tool remember about the firmware of a switch.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::partition::{Partition, PartitionId, Partitions};
use super::version::Version;
use crate::mac::Mac;

/// How far, in seconds, a time by the switch can be from the same one by this computer.
const TOLERANCE: u64 = 60;

/// The same for a switch that did not restart, at first. The clocks drift apart by up to a second in [`DRIFT`].
const NO_RESTART: u64 = 15;
const DRIFT: u64 = 10_000;

/// A restart takes more seconds than this: 82 were measured. However long ago it was, clocks that are further apart do not
/// show that there was none.
const SHORTEST_RESTART: u64 = 60;

/// A look is remembered once it is so many seconds after the last one.
const BETWEEN_LOOKS: u64 = 600;

/// What is remembered about the firmware of one switch. It is stored under the Ethernet address of the switch, so that it
/// is neither lost nor mistaken when switches are replaced or called something else, or when the rest is forgotten.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FirmwareMemory {
    /// A write that began, and whose end is not known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub writing: Option<WriteRecord>,
    /// The last write that ended.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub written: Option<WriteRecord>,
    /// When a partition was last chosen for the next start.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activated: Option<ActivationRecord>,
    /// A write by somebody else, as with the web page. What it changed is not known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub foreign: Option<SaidRecord>,
    /// When everything was last found to be good after a start. Forgotten when something is written or chosen.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified: Option<VerificationRecord>,
    /// The last start that this tool made and saw.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started: Option<StartRecord>,
    /// The partition that is taken for one that starts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trusted: Option<Image>,
    /// The partition that was to start, and did not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed: Option<Image>,
    /// What the switch says although nothing goes on, until it restarts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub left_over: Option<SaidRecord>,
}

impl FirmwareMemory {
    /// Whether nothing is remembered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Whether nothing is remembered that speaks for or against a partition.
    pub(crate) fn is_new(&self) -> bool {
        let Self {
            writing,
            written,
            activated,
            foreign,
            trusted,
            failed,
            verified: _,
            started: _,
            left_over: _,
        } = self;
        writing.is_none()
            && written.is_none()
            && activated.is_none()
            && foreign.is_none()
            && trusted.is_none()
            && failed.is_none()
    }

    /// The last write, if the switch is not known to have restarted since then.
    #[must_use]
    pub fn written_since_start(&self) -> Option<&WriteRecord> {
        let written = self.written.as_ref();
        written.filter(|written| !written.event.restarted)
    }

    /// The last choice, if the switch is not known to have restarted since then.
    #[must_use]
    pub fn activated_since_start(&self) -> Option<&ActivationRecord> {
        let activated = self.activated.as_ref();
        activated.filter(|activated| !activated.event.restarted)
    }

    /// The last write by somebody else, if the switch is not known to have restarted since then.
    #[must_use]
    pub fn foreign_since_start(&self) -> Option<&SaidRecord> {
        let foreign = self.foreign.as_ref();
        foreign.filter(|foreign| !foreign.event.restarted)
    }

    /// Whether this tool did something that waits for a restart, or for its end.
    #[must_use]
    pub fn waits(&self) -> bool {
        self.writing.is_some()
            || self.written_since_start().is_some()
            || self.activated_since_start().is_some()
    }

    /// Whether a partition is taken for one that starts, with what it has.
    pub(crate) fn trusts(&self, partition: PartitionId, partitions: &Partitions) -> bool {
        self.trusted
            .as_ref()
            .is_some_and(|image| image.partition == partition && image.is_in(partitions))
    }

    /// The last write of this tool, and its end, if that was not good, and the partition is not known to start nevertheless.
    pub(crate) fn bad_write(&self, partitions: &Partitions) -> Option<(&WriteRecord, &WriteEnd)> {
        let written = self.written.as_ref()?;
        let end = written.bad_end()?;
        let is_shown = self.verified.as_ref().is_some_and(|verified| {
            verified.partition == written.partition && verified.shows_partition()
        });
        (!is_shown && !self.trusts(written.partition, partitions)).then_some((written, end))
    }

    /// Whether a partition was to start with what it has, and did not.
    pub(crate) fn failed_in(&self, partition: PartitionId, partitions: &Partitions) -> bool {
        self.failed
            .as_ref()
            .is_some_and(|image| image.partition == partition && image.is_in(partitions))
    }

    /// Whether the switch says this although nothing goes on.
    pub(crate) fn is_left_over(&self, said: &str, now: Option<Moment>) -> bool {
        self.left_over.as_ref().is_some_and(|left_over| {
            left_over.said == said && now.is_some_and(|now| left_over.event.is_same_start(now))
        })
    }

    /// What was done, and by whom, since when the switch may have restarted.
    fn events(&self) -> impl Iterator<Item = &Event> {
        let writing = self.writing.iter().map(|record| &record.event);
        writing.chain(self.ended_events())
    }

    /// The same without a write whose end is not known.
    fn ended_events(&self) -> impl Iterator<Item = &Event> {
        let written = self.written.iter().map(|record| &record.event);
        let activated = self.activated.iter().map(|record| &record.event);
        let foreign = self.foreign.iter().map(|record| &record.event);
        written.chain(activated).chain(foreign)
    }

    fn events_mut(&mut self) -> impl Iterator<Item = &mut Event> {
        let writing = self.writing.iter_mut().map(|record| &mut record.event);
        let written = self.written.iter_mut().map(|record| &mut record.event);
        let activated = self.activated.iter_mut().map(|record| &mut record.event);
        let foreign = self.foreign.iter_mut().map(|record| &mut record.event);
        writing.chain(written).chain(activated).chain(foreign)
    }

    /// Notes what the switch shows at a moment: that it restarted, or that it did not.
    pub(crate) fn look(&mut self, now: Moment) {
        for event in self.events_mut() {
            event.look(now);
        }
        if let Some(started) = &mut self.started {
            started.event.look(now);
        }
        if let Some(left_over) = &mut self.left_over {
            left_over.event.look(now);
        }
    }

    /// Notes that the switch restarted, for certain.
    pub(crate) fn note_restart(&mut self) {
        for event in self.events_mut() {
            event.restarted = true;
        }
        self.started = None;
        self.left_over = None;
    }

    /// Notes that everything was found to be good after a start.
    pub(crate) fn note_verified(&mut self, record: VerificationRecord) {
        for event in self.events_mut() {
            event.verified = true;
        }
        self.verified = Some(record);
    }

    /// Notes that somebody else wrote firmware, so that nothing is known any more about what starts.
    pub(crate) fn note_foreign(&mut self, record: SaidRecord) {
        self.trusted = None;
        self.verified = None;
        self.started = None;
        self.foreign = Some(record);
    }

    /// Whether firmware was written or chosen, the switch may have restarted since, and nobody found that to be good.
    pub(crate) fn is_unverified(&self, now: Option<Moment>) -> bool {
        self.ended_events()
            .any(|event| !event.verified && !now.is_some_and(|now| event.is_same_start(now)))
    }

    /// Whether the same was done as in another memory, whatever was seen since.
    pub(crate) fn did_the_same(&self, other: &Self) -> bool {
        let whens = |memory: &Self| -> Vec<_> {
            let events = memory.events();
            events.map(|event| (event.when, event.restarted)).collect()
        };
        whens(self) == whens(other)
    }

    /// Whether the switch may still not have restarted since something that was done.
    pub(crate) fn may_wait_for_restart(&self, now: Moment) -> bool {
        self.events().any(|event| event.may_be_same_start(now))
    }
}

/// A moment in the life of a switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Moment {
    /// In seconds since 1970, by this computer's clock.
    pub unix_time: u64,
    /// How long the switch was up, as far as it told.
    pub uptime_s: u64,
    /// When the switch started by its own clock, as it stands now, in seconds since 1970.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own_start: Option<u64>,
}

impl Moment {
    /// Whether the switch restarted between a moment and this one, for certain.
    ///
    /// No clock is trusted alone. This computer's clock can be wrong. And the uptime may go along with the switch's clock
    /// when somebody sets that. So the uptime has to be less than it was, and not more than the time since then. And the
    /// switch's clock must not explain that: if the uptime went along with it, the time of the start by that clock would be
    /// the same, or the uptime would be 0, as it does not get less. That clock goes on from some stored time after a
    /// restart. A restart after which that happens to be the time of the last start is not certain, nor is one that was
    /// too long ago.
    pub(crate) fn shows_restart_since(self, then: Self) -> bool {
        let elapsed = self.unix_time.saturating_sub(then.unix_time);
        let is_another_start = self
            .own_start
            .zip(then.own_start)
            .is_some_and(|(now, then)| now.abs_diff(then) > TOLERANCE);
        self.uptime_s < then.uptime_s
            && self.uptime_s <= elapsed.saturating_add(TOLERANCE)
            && self.uptime_s > 0
            && is_another_start
    }

    /// Whether the switch did not restart between a moment and this one, for certain. Both clocks have to say so.
    pub(crate) fn is_same_start(self, then: Self) -> bool {
        self.differs_by(then)
            .is_some_and(|(seconds, drift)| seconds <= drift.min(SHORTEST_RESTART))
    }

    /// Whether the switch may not have restarted between a moment and this one, as the clocks may be that far apart.
    pub(crate) fn may_be_same_start(self, then: Self) -> bool {
        self.differs_by(then)
            .is_some_and(|(seconds, drift)| seconds <= drift)
    }

    /// How far the clocks got apart since a moment, in seconds, and how far they can. `None` if one of them went back.
    fn differs_by(self, then: Self) -> Option<(u64, u64)> {
        let elapsed = self.unix_time.checked_sub(then.unix_time)?;
        let up = self.uptime_s.checked_sub(then.uptime_s)?;
        Some((elapsed.abs_diff(up), NO_RESTART + elapsed / DRIFT))
    }

    /// For how long something went on since a moment, at least. A clock that jumped ahead does not make it longer.
    pub(crate) fn least_since(self, then: Self) -> u64 {
        let elapsed = self.unix_time.saturating_sub(then.unix_time);
        elapsed.min(self.uptime_s.saturating_sub(then.uptime_s))
    }
}

/// Something that happened, and what the switch did since.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// When.
    #[serde(flatten)]
    pub when: Moment,
    /// When it was last seen that the switch did not restart since. From one look to the next, clocks do not get far apart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_look: Option<Moment>,
    /// Whether the switch is known to have restarted since.
    #[serde(default)]
    pub restarted: bool,
    /// Whether everything was found to be good after that.
    #[serde(default)]
    pub verified: bool,
}

impl Event {
    pub(crate) const fn at(when: Moment) -> Self {
        Self {
            when,
            last_look: None,
            restarted: false,
            verified: false,
        }
    }

    fn latest(&self) -> Moment {
        self.last_look.unwrap_or(self.when)
    }

    /// Whether the switch did not restart since, for certain.
    pub(crate) fn is_same_start(&self, now: Moment) -> bool {
        !self.restarted && now.is_same_start(self.latest())
    }

    /// Whether the switch may not have restarted since.
    pub(crate) fn may_be_same_start(&self, now: Moment) -> bool {
        !self.restarted && now.may_be_same_start(self.latest())
    }

    /// Whether the switch restarted since, for certain.
    pub(crate) fn is_over(&self, now: Moment) -> bool {
        self.restarted || now.shows_restart_since(self.latest())
    }

    fn look(&mut self, now: Moment) {
        self.restarted = self.is_over(now);
        let since = now.unix_time.saturating_sub(self.latest().unix_time);
        if since >= BETWEEN_LOOKS && self.is_same_start(now) {
            self.last_look = Some(now);
        }
    }
}

/// Firmware that was written to a partition, or may have been.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteRecord {
    /// The Ethernet address of the switch.
    pub mac: Mac,
    /// The partition.
    pub partition: PartitionId,
    /// The version that was written.
    pub version: Version,
    /// The SHA-256 of the file.
    pub sha256: String,
    /// When the switch was told to write.
    #[serde(flatten)]
    pub event: Event,
    /// The partitions before.
    pub before: Partitions,
    /// What the switch should show for the partition.
    pub expected: Partition,
    /// What came of it. `None` while that is not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<WriteEnd>,
}

impl WriteRecord {
    /// How it ended, if that was not good.
    #[must_use]
    pub fn bad_end(&self) -> Option<&WriteEnd> {
        self.end.as_ref().filter(|end| **end != WriteEnd::Good)
    }

    /// Whether the other partition changed as well, so that none is known to start.
    #[must_use]
    pub fn harmed_both(&self) -> bool {
        matches!(self.end, Some(WriteEnd::OtherChanged(_)))
    }
}

/// What came of a write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "end", content = "why", rename_all = "snake_case")]
#[non_exhaustive]
pub enum WriteEnd {
    /// The switch says that it wrote it, and shows what was written.
    Good,
    /// The switch says that it wrote it, and shows something else.
    NotAsExpected(String),
    /// The other partition changed, which was to stay as it was.
    OtherChanged(String),
    /// The switch says that it failed.
    Failed(String),
    /// The switch refused, and did not write anything, as far as it tells.
    Refused(String),
    /// The switch restarted in the middle, or before that could be told.
    Restarted,
    /// The end is not known.
    Unclear(String),
}

impl fmt::Display for WriteEnd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Good => f.write_str("the switch says that it was written"),
            Self::NotAsExpected(what) => {
                write!(f, "the switch does not show what was written: {what}")
            }
            Self::OtherChanged(what) => f.write_str(what),
            Self::Failed(why) => write!(f, "the switch says that it failed: {why}"),
            Self::Refused(why) => write!(f, "the switch refused to write it: {why}"),
            Self::Restarted => {
                f.write_str("the switch restarted before it was known whether it was written")
            }
            Self::Unclear(why) => write!(f, "it is not known whether it was written: {why}"),
        }
    }
}

/// A partition that was chosen for the next start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivationRecord {
    /// The partition.
    pub partition: PartitionId,
    /// The one that was active before.
    pub before: PartitionId,
    /// When.
    #[serde(flatten)]
    pub event: Event,
    /// Whether the switch showed it afterwards.
    pub seen: bool,
}

/// What the switch said.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaidRecord {
    /// What it was.
    pub said: String,
    /// When that was seen.
    #[serde(flatten)]
    pub event: Event,
}

/// A start after which everything was good.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationRecord {
    /// The partition that was active.
    pub partition: PartitionId,
    /// The version that ran.
    pub version: Version,
    /// When that was seen last.
    #[serde(flatten)]
    pub when: Moment,
    /// When that was seen first, with the same partitions, in seconds since 1970.
    pub first_unix_time: u64,
    /// The partitions.
    pub partitions: Partitions,
}

impl VerificationRecord {
    /// Whether the version that ran shows that it was this partition's.
    fn shows_partition(&self) -> bool {
        let other = self.partitions.get(self.partition.other());
        other.parsed_version() != Some(self.version)
    }

    /// For how long that version was good, at least. Two clocks have to say so.
    pub(crate) fn good_for(&self) -> u64 {
        let between = self.when.unix_time.saturating_sub(self.first_unix_time);
        between.min(self.when.uptime_s)
    }
}

/// A start that this tool made, and before and after which the same partition was active.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartRecord {
    /// The partition.
    pub partition: PartitionId,
    /// When it was seen.
    #[serde(flatten)]
    pub event: Event,
}

/// What a partition had when something was found out about it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Image {
    /// The partition.
    pub partition: PartitionId,
    /// What it had.
    pub contents: Partition,
}

impl Image {
    /// What a partition has.
    pub(crate) fn of(partition: PartitionId, partitions: &Partitions) -> Self {
        Self {
            partition,
            contents: partitions.get(partition).clone(),
        }
    }

    /// The active partition of a switch that runs its version.
    pub(crate) fn running(partitions: &Partitions, running: Option<Version>) -> Option<Self> {
        let image = Self::of(partitions.active?, partitions);
        (running.is_some() && image.contents.parsed_version() == running).then_some(image)
    }

    /// Whether the partition still has that.
    pub(crate) fn is_in(&self, partitions: &Partitions) -> bool {
        *partitions.get(self.partition) == self.contents
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(unix_time: u64, uptime_s: u64) -> Moment {
        Moment {
            unix_time,
            uptime_s,
            own_start: None,
        }
    }

    /// The same for a switch whose clock has a time for its start.
    fn started(unix_time: u64, uptime_s: u64, own_start: u64) -> Moment {
        Moment {
            own_start: Some(own_start),
            ..at(unix_time, uptime_s)
        }
    }

    /// After so many seconds, an uptime, and what the switch's clock says about the start.
    fn later(elapsed: u64, uptime_s: u64, own_start: u64) -> Moment {
        started(1_000_000 + elapsed, uptime_s, own_start)
    }

    /// Up for 5000 seconds.
    const THEN: Moment = Moment {
        unix_time: 1_000_000,
        uptime_s: 5000,
        own_start: Some(700_000),
    };

    fn write(end: Option<WriteEnd>) -> WriteRecord {
        WriteRecord {
            mac: Mac::new([2, 0, 0, 0, 0, 1]),
            partition: PartitionId::Two,
            version: Version::parse("1.00.17").unwrap(),
            sha256: "00".to_owned(),
            event: Event::at(THEN),
            before: Partitions::default(),
            expected: Partition::default(),
            end,
        }
    }

    fn activation() -> ActivationRecord {
        ActivationRecord {
            partition: PartitionId::Two,
            before: PartitionId::One,
            event: Event::at(THEN),
            seen: true,
        }
    }

    fn said(text: &str) -> SaidRecord {
        SaidRecord {
            said: text.to_owned(),
            event: Event::at(THEN),
        }
    }

    fn verification(unix_time: u64, uptime_s: u64) -> VerificationRecord {
        VerificationRecord {
            partition: PartitionId::Two,
            version: Version::parse("1.00.17").unwrap(),
            when: at(unix_time, uptime_s),
            first_unix_time: 1_000_000,
            partitions: Partitions::default(),
        }
    }

    fn partition(version: &str) -> Partition {
        Partition {
            version: Some(format!("IMG-{version}")),
            ..Partition::default()
        }
    }

    fn partitions(active: PartitionId, first: &str, second: &str) -> Partitions {
        Partitions {
            active: Some(active),
            first: partition(first),
            second: partition(second),
        }
    }

    /// Whoever sets a clock does not restart the switch.
    #[test]
    fn a_restart_is_only_certain_if_all_clocks_say_so() {
        for (now, certain) in [
            // The clock went on while the switch was down, stood still, or is from some time before.
            (later(600, 500, 705_100), true),
            (later(600, 500, 705_000), true),
            (later(600, 500, 600_000), true),
            (later(600, 660, 705_100), true),
            (later(6000, 4999, 706_000), true),
            // One that nobody set.
            (later(600, 500, 100_000), true),
            // It goes on.
            (later(600, 5600, 700_000), false),
            (later(0, 5000, 700_000), false),
            // The uptime went along with a clock that was set back. The second one was set back too far.
            (later(60, 3000, 700_000), false),
            (later(6000, 0, 400_000), false),
            (later(600, 500, 700_000), false),
            (later(600, 500, 700_059), false),
            // The clock does not tell.
            (at(1_000_600, 500), false),
            // It restarted, or this computer's clock jumped.
            (later(20_000, 8000, 709_000), false),
            (later(20_000, 5060, 712_000), false),
            // This computer's clock went back.
            (later(0, 400, 705_000), false),
        ] {
            assert_eq!(now.shows_restart_since(THEN), certain, "{now:?}");
        }
        let unknown = at(1_000_000, 5000);
        assert!(!later(600, 500, 705_000).shows_restart_since(unknown));
    }

    #[test]
    fn the_same_start_is_only_certain_if_all_clocks_say_so() {
        let then = at(1_000_000, 5000);
        for (now, same) in [
            (then, true),
            (at(1_000_600, 5600), true),
            (at(1_000_600, 5590), true),
            (at(1_000_600, 5560), false),
            // Clocks drift apart, but not for as long as a restart takes.
            (at(1_300_000, 305_044), true),
            (at(1_300_000, 304_956), true),
            (at(1_300_000, 305_046), false),
            (at(11_000_000, 10_005_060), true),
            (at(11_000_000, 10_005_061), false),
            (at(11_000_000, 10_004_940), true),
            (at(11_000_000, 10_004_918), false),
            (at(1_000_600, 5400), false),
            (at(1_000_600, 500), false),
            (at(1_000_600, 105_000), false),
            (at(1_004_200, 5600), false),
            (at(999_000, 5600), false),
        ] {
            assert_eq!(now.is_same_start(then), same, "{now:?}");
        }
        // That there was none can be possible nevertheless.
        for (now, possible) in [
            (at(11_000_000, 10_004_918), true),
            (at(11_000_000, 10_003_985), true),
            (at(11_000_000, 10_003_984), false),
            (at(1_000_600, 5560), false),
            (at(1_000_600, 500), false),
            (at(999_000, 5600), false),
        ] {
            assert_eq!(now.may_be_same_start(then), possible, "{now:?}");
        }
    }

    /// However long that takes, if somebody looks from time to time.
    #[test]
    fn looks_keep_clocks_together() {
        let year = 365 * 86400;
        // The switch's clock is fast by 50 seconds in a million.
        let after = |elapsed: u64| at(1_000_000 + elapsed, 5000 + elapsed + elapsed / 20_000);
        let mut event = Event::at(at(1_000_000, 5000));
        assert!(!event.is_same_start(after(year)));
        for day in (0..=365).step_by(5) {
            event.look(after(day * 86400));
        }
        assert!(event.is_same_start(after(year)));
        // A start in between is one, however long ago it is then.
        let restarted = |elapsed: u64| at(1_000_000 + elapsed, elapsed - 82);
        for days in [1, 10, 100, 1000] {
            let mut event = Event::at(at(1_000_000, 100));
            for day in 1..=days {
                event.look(restarted(day * 86400));
            }
            assert!(!event.is_same_start(restarted(days * 86400)), "{days}");
        }
        // One look that is wrong does not matter.
        let mut event = Event::at(at(1_000_000, 5000));
        event.look(at(5_000_000, 5600));
        assert!(event.is_same_start(after(1200)) && !event.restarted);
    }

    #[test]
    fn a_clock_that_jumps_ahead_does_not_make_time_pass() {
        let then = at(1_000_000, 5000);
        for (now, least) in [
            (at(1_000_600, 5600), 600),
            (at(1_007_200, 5001), 1),
            (at(1_000_001, 50_000), 1),
            (at(1_000_600, 100), 0),
            (at(900_000, 5600), 0),
        ] {
            assert_eq!(now.least_since(then), least, "{now:?}");
        }
    }

    #[test]
    fn restarts_are_noted() {
        let mut memory = FirmwareMemory {
            written: Some(write(Some(WriteEnd::Good))),
            activated: Some(activation()),
            foreign: Some(said("x")),
            left_over: Some(said("x")),
            started: Some(StartRecord {
                partition: PartitionId::One,
                event: Event::at(THEN),
            }),
            ..FirmwareMemory::default()
        };
        let (same, over) = (later(600, 5600, 700_000), later(1200, 500, 705_100));
        assert!(memory.waits() && memory.is_left_over("x", Some(same)));
        assert!(!memory.is_left_over("y", Some(same)) && !memory.is_left_over("x", None));
        assert!(memory.may_wait_for_restart(same) && !memory.may_wait_for_restart(over));
        memory.look(same);
        assert!(memory.written_since_start().is_some() && memory.activated_since_start().is_some());
        assert!(memory.foreign_since_start().is_some());
        let mut looked = memory.clone();
        looked.look(over);
        memory.note_restart();
        for memory in [&mut looked, &mut memory] {
            assert!(memory.written_since_start().is_none());
            assert!(memory.activated_since_start().is_none());
            assert!(memory.foreign_since_start().is_none());
            assert!(!memory.waits() && !memory.is_left_over("x", Some(over)));
            assert!(
                memory
                    .started
                    .as_ref()
                    .is_none_or(|started| started.event.restarted)
            );
            // It stays so, however long it is up then, and whatever the clocks say.
            memory.look(later(20_600, 20_500, 705_100));
            memory.look(same);
            assert!(!memory.waits() && !memory.may_wait_for_restart(same));
            memory.writing = Some(write(None));
            assert!(memory.waits());
        }
    }

    #[test]
    fn starts_that_nobody_looked_at_are_known() {
        let same = Some(later(600, 5600, 700_000));
        let mut memory = FirmwareMemory::default();
        assert!(!memory.is_unverified(None));
        memory.written = Some(write(Some(WriteEnd::Good)));
        // It did not start yet.
        assert!(!memory.is_unverified(same));
        // Perhaps it did.
        assert!(memory.is_unverified(None));
        assert!(memory.is_unverified(Some(at(1_020_000, 8000))));
        memory.note_restart();
        assert!(memory.is_unverified(same));
        memory.note_verified(verification(1_000_600, 5600));
        assert!(!memory.is_unverified(same) && !memory.is_unverified(None));
        // The next one, with what was before known to be good.
        memory.verified = None;
        memory.activated = Some(activation());
        assert!(!memory.is_unverified(same));
        memory.note_restart();
        assert!(memory.is_unverified(same));
        memory.note_verified(verification(1_000_600, 5600));
        memory.note_foreign(said("x"));
        assert!(!memory.is_unverified(same));
        memory.note_restart();
        assert!(memory.is_unverified(same));
    }

    #[test]
    fn how_long_something_was_good_is_told_by_two_clocks() {
        for (record, seconds) in [
            (verification(1_000_000, 90_000), 0),
            (verification(1_086_400, 90_000), 86_400),
            (verification(1_200_000, 86_000), 86_000),
            (verification(1_000_060, 848_000_000), 60),
            (verification(900_000, 90_000), 0),
        ] {
            assert_eq!(record.good_for(), seconds, "{record:?}");
        }
    }

    #[test]
    fn a_version_that_both_have_does_not_show_which_one_ran() {
        let mut record = verification(5, 5);
        record.partitions = partitions(PartitionId::Two, "1.00.17", "1.00.17");
        assert!(!record.shows_partition());
        record.partitions.first = partition("1.00.16");
        assert!(record.shows_partition());
        record.partitions.first = Partition::default();
        assert!(record.shows_partition());
    }

    #[test]
    fn what_a_partition_had_is_compared() {
        let mut partitions = partitions(PartitionId::One, "1.00.16", "1.00.17");
        let running = Version::parse("1.00.16");
        let image = Image::running(&partitions, running).unwrap();
        assert_eq!(image.partition, PartitionId::One);
        assert!(image.is_in(&partitions));
        assert!(Image::running(&partitions, Version::parse("1.00.17")).is_none());
        assert!(Image::running(&partitions, None).is_none());
        let memory = FirmwareMemory {
            trusted: Some(image.clone()),
            failed: Some(Image::of(PartitionId::Two, &partitions)),
            ..FirmwareMemory::default()
        };
        assert!(memory.trusts(PartitionId::One, &partitions));
        assert!(!memory.trusts(PartitionId::Two, &partitions));
        assert!(memory.failed_in(PartitionId::Two, &partitions));
        assert!(!memory.failed_in(PartitionId::One, &partitions));
        partitions.second = partition("1.00.16");
        assert!(image.is_in(&partitions));
        assert!(!memory.failed_in(PartitionId::Two, &partitions));
        partitions.active = None;
        assert!(Image::running(&partitions, running).is_none());
        partitions.first.size = Some(5);
        assert!(!image.is_in(&partitions));
        assert!(!memory.trusts(PartitionId::One, &partitions));
    }

    /// Unless it is known to start.
    #[test]
    fn writes_that_were_not_good_are_remembered() {
        let partitions = partitions(PartitionId::One, "1.00.16", "1.00.17");
        let mut memory = FirmwareMemory {
            written: Some(write(Some(WriteEnd::Good))),
            ..FirmwareMemory::default()
        };
        assert!(memory.bad_write(&partitions).is_none());
        memory.written = Some(write(Some(WriteEnd::Restarted)));
        assert!(memory.bad_write(&partitions).is_some());
        memory.trusted = Some(Image::of(PartitionId::One, &partitions));
        assert!(memory.bad_write(&partitions).is_some());
        memory.trusted = Some(Image::of(PartitionId::Two, &partitions));
        assert!(memory.bad_write(&partitions).is_none());
        memory.trusted = None;
        memory.verified = Some(verification(5, 5));
        assert!(memory.bad_write(&partitions).is_none());
    }

    #[test]
    fn what_was_done_is_compared() {
        let memory = FirmwareMemory {
            written: Some(write(Some(WriteEnd::Good))),
            ..FirmwareMemory::default()
        };
        let mut same = memory.clone();
        same.look(later(6000, 11_000, 700_000));
        same.trusted = Some(Image::of(PartitionId::Two, &Partitions::default()));
        assert!(same != memory && same.did_the_same(&memory));
        for change in [
            |memory: &mut FirmwareMemory| memory.activated = Some(activation()),
            |memory: &mut FirmwareMemory| memory.writing = Some(write(None)),
            |memory: &mut FirmwareMemory| memory.foreign = Some(said("x")),
            |memory: &mut FirmwareMemory| memory.written = None,
            FirmwareMemory::note_restart,
            |memory: &mut FirmwareMemory| {
                memory.written.as_mut().unwrap().event = Event::at(at(1, 1))
            },
        ] {
            let mut other = memory.clone();
            change(&mut other);
            assert!(!other.did_the_same(&memory), "{other:?}");
        }
    }

    #[test]
    fn only_what_is_about_partitions_is_news() {
        let mut memory = FirmwareMemory {
            verified: Some(verification(5, 5)),
            started: Some(StartRecord {
                partition: PartitionId::One,
                event: Event::at(THEN),
            }),
            ..FirmwareMemory::default()
        };
        assert!(memory.is_new() && !memory.is_empty());
        memory.note_foreign(said("x"));
        assert!(!memory.is_new());
        assert_eq!((&memory.verified, &memory.started), (&None, &None));
    }

    #[test]
    fn memories_survive_a_file() {
        for end in [
            None,
            Some(WriteEnd::Good),
            Some(WriteEnd::Failed("x".to_owned())),
            Some(WriteEnd::NotAsExpected("x".to_owned())),
            Some(WriteEnd::OtherChanged("x".to_owned())),
            Some(WriteEnd::Refused("x".to_owned())),
            Some(WriteEnd::Restarted),
            Some(WriteEnd::Unclear("x".to_owned())),
        ] {
            let image = Image {
                partition: PartitionId::One,
                contents: Partition::default(),
            };
            let mut memory = FirmwareMemory {
                writing: Some(write(end.clone())),
                written: Some(write(end)),
                activated: Some(activation()),
                foreign: Some(said("x")),
                verified: Some(verification(1_000_600, 5600)),
                started: Some(StartRecord {
                    partition: PartitionId::One,
                    event: Event::at(THEN),
                }),
                trusted: Some(image.clone()),
                failed: Some(image),
                left_over: Some(said("x")),
            };
            memory.look(later(6000, 11_000, 700_000));
            let text = serde_json::to_string(&memory).unwrap();
            assert_eq!(
                serde_json::from_str::<FirmwareMemory>(&text).unwrap(),
                memory
            );
            assert!(!memory.is_empty() && !memory.is_new());
        }
        assert_eq!(
            serde_json::to_string(&FirmwareMemory::default()).unwrap(),
            "{}"
        );
    }
}
