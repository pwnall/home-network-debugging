//! What consecutive runs of the tool remember about the firmware of a switch.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use super::older::OtherStart;
use super::partition::{Partition, PartitionId, Partitions};
use super::state::{QUIET, is_failed_write};
use super::version::{Version, is_older};
use crate::flash::restarted_since;
use crate::health::KNOWN_FIRMWARE;
use crate::mac::Mac;

/// How far, in seconds, two clocks can be apart for a switch that did not restart, at first. They drift apart by up to a
/// second in [`DRIFT`].
const NO_RESTART: u64 = 15;
const DRIFT: u64 = 10_000;

/// A restart takes more seconds than this until the uptime begins: 57 were measured. However long ago it was, clocks that are
/// further apart do not show that there was none.
const SHORTEST_RESTART: u64 = 50;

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
    /// The start at which everything was last found to be good, whatever was written or chosen since.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub good: Option<GoodStart>,
    /// The last start that this tool made and saw.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started: Option<StartRecord>,
    /// What the switch showed right after that one, whatever was seen since.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seen: Option<SeenStart>,
    /// The partition that is taken for one that starts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trusted: Option<Image>,
    /// What was taken for that before it was known that the other one starts as well.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ran: Option<Image>,
    /// The partition that was to start, and did not, or that somebody else did not write well.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed: Option<Image>,
    /// What the switch says although nothing goes on, until it restarts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub left_over: Option<SaidRecord>,
    /// The versions that were seen to say that nothing goes on.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub quiet: BTreeSet<Version>,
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
            ran: _,
            verified: _,
            good: _,
            started: _,
            seen: _,
            left_over: _,
            quiet: _,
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

    /// Whether a partition is known to start with what it has, also if another one did since. The version that runs now may
    /// show that in other words than the one that ran then.
    pub(crate) fn is_way_back(&self, partition: PartitionId, partitions: &Partitions) -> bool {
        let now = partitions.get(partition);
        let mut known = self.trusted.iter().chain(&self.ran);
        !self.is_bad(partition, partitions)
            && known.any(|image| image.partition == partition && image.contents.is_same_image(now))
    }

    /// Whether a partition ran when this tool wrote the other one, and shows the same since, whatever the switch said.
    pub(crate) fn ran_before_write(&self, partition: PartitionId, partitions: &Partitions) -> bool {
        let written = self.written.as_ref();
        let written =
            written.filter(|written| written.partition != partition && !written.harmed_both());
        !self.is_bad(partition, partitions)
            && written.is_some_and(|written| {
                let before = written.before.get(partition);
                before.is_same_image(partitions.get(partition))
            })
    }

    /// Whether something is known that speaks against a partition: it may be being written, was not written well, changed
    /// with a write of the other one, or did not start.
    fn is_bad(&self, partition: PartitionId, partitions: &Partitions) -> bool {
        let writing = self.writing.as_ref();
        let written = self.bad_write().map(|(written, _)| written);
        let mut writes = writing.into_iter().chain(written);
        let is_written = writes.any(|record| record.partition == partition);
        let is_harmed = self
            .written_since_start()
            .is_some_and(WriteRecord::harmed_both);
        is_written || is_harmed || self.failed_in(partition, partitions)
    }

    /// What the switch showed right after its last start, if this tool certainly made that one.
    fn seen_start(&self, now: Option<Moment>) -> Option<&SeenStart> {
        let seen = self.seen.as_ref()?;
        seen.event.is_same_start(now?).then_some(seen)
    }

    /// Whether the switch says the same about writes since its last start. Then, that is about none.
    pub(crate) fn says_since_start(&self, said: &str, now: Option<Moment>) -> bool {
        let seen = self.seen_start(now);
        seen.is_some_and(|seen| seen.said.as_deref() == Some(said))
    }

    /// Whether a version is known to say that nothing goes on if that is so. Others may have other words for it.
    pub(crate) fn knows_words(&self, version: Version) -> bool {
        Version::parse(KNOWN_FIRMWARE) == Some(version) || self.quiet.contains(&version)
    }

    /// Whether both partitions probably had what they show when the switch started, whatever it said since: they showed the
    /// same right after a start that this tool made, or after its last write, which a start came after.
    pub(crate) fn explains(&self, partitions: &Partitions, now: Option<Moment>) -> bool {
        if let Some(seen) = self.seen_start(now) {
            let mut all = PartitionId::ALL.into_iter();
            return all.all(|id| seen.partitions.get(id).is_same_image(partitions.get(id)));
        }
        let written = self.written.as_ref();
        let written = written.filter(|written| written.event.restarted);
        written.is_some_and(|written| {
            let shown = partitions.get(written.partition);
            written.expected.is_same_image(shown)
                && self.ran_before_write(written.partition.other(), partitions)
        })
    }

    /// Whether that is certain. What somebody else wrote before a start that this tool did not see may have been written back
    /// after it.
    pub(crate) fn proves(&self, partitions: &Partitions, now: Option<Moment>) -> bool {
        let is_seen = self.seen_start(now).is_some() || self.foreign.is_none();
        is_seen && self.explains(partitions, now)
    }

    /// The start for which this tool chose a partition, unless somebody found all to be good since. That does not count for a
    /// version that is older than the one that saved the settings, which is `saved_by`: it reads them at each start.
    pub(crate) fn chosen_start(&self, saved_by: Option<Version>) -> Option<OtherStart> {
        let chosen = self.activated.as_ref()?;
        let start = OtherStart {
            partition: chosen.partition,
            version: self.version_in(chosen.partition),
            other: self.version_in(chosen.partition.other()),
        };
        let is_open = !chosen.event.verified || is_older(start.version, saved_by);
        is_open.then_some(start)
    }

    /// The version that a partition has, as far as this is remembered.
    fn version_in(&self, partition: PartitionId) -> Option<Version> {
        let written = self.written.as_ref()?;
        match written.partition == partition {
            true => Some(written.version),
            false => written.before.get(partition).parsed_version(),
        }
    }

    /// The last write of this tool, and its end, if that was not good, and the partition is not known to start nevertheless.
    pub(crate) fn bad_write(&self) -> Option<(&WriteRecord, &WriteEnd)> {
        let written = self.written.as_ref()?;
        let end = written.bad_end()?;
        let is_shown = self.verified.as_ref().is_some_and(|verified| {
            verified.partition == written.partition && verified.shows_partition()
        });
        (!is_shown).then_some((written, end))
    }

    /// Whether a partition has what did not start, or was not written well by somebody else.
    pub(crate) fn failed_in(&self, partition: PartitionId, partitions: &Partitions) -> bool {
        self.failed
            .as_ref()
            .is_some_and(|image| image.is_there(partition, partitions))
    }

    /// The last write by somebody else, if it failed.
    pub(crate) fn foreign_failure(&self) -> Option<&SaidRecord> {
        let foreign = self.foreign.as_ref();
        foreign.filter(|foreign| is_failed_write(&foreign.said))
    }

    /// Whether somebody else did not write a partition well, for certain. It may also only have been a version with other
    /// words that said so.
    pub(crate) fn is_failure_certain(&self) -> bool {
        self.foreign_failure().is_some_and(|said| said.certain)
    }

    /// Whether the switch says this although nothing goes on.
    pub(crate) fn is_left_over(&self, said: &str, now: Option<Moment>) -> bool {
        self.left_over.as_ref().is_some_and(|left_over| {
            left_over.said == said && now.is_some_and(|now| left_over.event.is_same_start(now))
        })
    }

    /// What was done, and by whom, since when the switch may have restarted.
    fn events(&self) -> impl Iterator<Item = &Event> {
        let writes = self.writing.iter().chain(&self.written);
        let writes = writes.map(|record| &record.event);
        let activated = self.activated.iter().map(|record| &record.event);
        let foreign = self.foreign.iter().map(|record| &record.event);
        writes.chain(activated).chain(foreign)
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
        let started = self.started.iter_mut().map(|record| &mut record.event);
        let seen = self.seen.iter_mut().map(|record| &mut record.event);
        let good = self.good.iter_mut().map(|record| &mut record.event);
        let left_over = self.left_over.iter_mut().map(|record| &mut record.event);
        for event in started.chain(seen).chain(good).chain(left_over) {
            event.look(now);
        }
    }

    /// Notes that the switch restarted, for certain.
    pub(crate) fn note_restart(&mut self) {
        for event in self.events_mut() {
            event.restarted = true;
        }
        if let Some(good) = &mut self.good {
            good.event.restarted = true;
        }
        self.started = None;
        self.seen = None;
        self.left_over = None;
    }

    /// Notes what the switch showed right after a start that this tool made, and the version that ran. What it said before,
    /// and says again, was about no write.
    pub(crate) fn note_seen(&mut self, seen: Option<SeenStart>, running: Option<Version>) {
        let said = seen.as_ref().and_then(|seen| seen.said.as_ref());
        self.foreign = self.foreign.take().filter(|it| Some(&it.said) != said);
        if said.is_some_and(|said| said == QUIET) {
            self.quiet.extend(running);
        }
        self.seen = seen;
    }

    /// Notes that a partition starts, whatever its last write seemed to come to.
    pub(crate) fn note_started(&mut self, image: Image) {
        if let Some(written) = &mut self.written
            && written.partition == image.partition
        {
            written.end = Some(WriteEnd::Good);
        }
        self.trusted = Some(image);
    }

    /// The same, and remembers the one that was trusted before, against which nothing speaks.
    pub(crate) fn note_another(&mut self, image: Image) {
        let trusted = self.trusted.take();
        if let Some(old) = trusted.filter(|old| old.partition != image.partition) {
            self.ran = Some(old);
        }
        self.note_started(image);
    }

    /// Notes that a partition is about to be written, while the other one is known to run. That one says that nothing goes
    /// on, or nothing would be written.
    pub(crate) fn note_writing(&mut self, record: WriteRecord, runs: Image) {
        self.quiet.extend(runs.contents.parsed_version());
        self.writing = Some(record);
        self.trusted = Some(runs);
        self.verified = None;
    }

    /// Notes that this tool chose a partition for the next start, so that it is not from what somebody else wrote before.
    pub(crate) fn note_chosen(&mut self) {
        if let Some(foreign) = &mut self.foreign {
            foreign.chosen = true;
        }
    }

    /// Notes that everything was found to be good after a start, but for what this tool changed since.
    pub(crate) fn note_verified(&mut self, version: Version, now: Moment) {
        for event in self.events_mut() {
            event.verified = true;
        }
        let event = Event::at(now);
        self.good = Some(GoodStart { version, event });
    }

    /// Notes that somebody else wrote firmware, so that nothing is known any more about what starts.
    pub(crate) fn note_foreign(&mut self, record: SaidRecord) {
        self.trusted = None;
        self.ran = None;
        self.verified = None;
        self.started = None;
        self.foreign = Some(record);
    }

    /// Whether the switch may have started with other firmware, and nobody found all to be good since: something was written or
    /// chosen, another version runs than the one that was good, or it may have started since and `differ`, as the partitions
    /// do. It can have been the other one then, also if that one does not run any more.
    pub(crate) fn is_unverified(
        &self,
        now: Option<Moment>,
        running: Option<Version>,
        differ: bool,
    ) -> bool {
        let is_this_start = |event: &Event| now.is_some_and(|now| event.is_same_start(now));
        let is_another = |good: &GoodStart| {
            running != Some(good.version) || differ && !is_this_start(&good.event)
        };
        let mut events = self.events();
        events.any(|event| !event.verified && !is_this_start(event))
            || self.good.as_ref().is_some_and(is_another)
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
}

impl Moment {
    /// Whether the switch restarted between a moment and this one, for certain: it is up for less than it was. Setting a
    /// clock does not do that. But another run may have looked a bit later than this one, so there also has to be the time
    /// for it.
    pub(crate) fn shows_restart_since(self, then: Self) -> bool {
        let elapsed = self.unix_time.saturating_sub(then.unix_time);
        self.uptime_s < then.uptime_s && self.uptime_s <= elapsed
    }

    /// Whether the switch may not have restarted between a moment and this one. After a restart, it is up for less than it
    /// was, or for less than the time since then, unless this computer's clock was set back by as much.
    pub(crate) fn may_be_same_start(self, then: Self) -> bool {
        self.uptime_s >= then.uptime_s
            && !restarted_since(then.unix_time, self.unix_time, self.uptime_s)
    }

    /// Whether the switch did not restart between a moment and this one, for certain. Both clocks have to say so.
    pub(crate) fn is_same_start(self, then: Self) -> bool {
        let elapsed = self.unix_time.checked_sub(then.unix_time);
        let up = self.uptime_s.checked_sub(then.uptime_s);
        elapsed.zip(up).is_some_and(|(elapsed, up)| {
            elapsed.abs_diff(up) <= (NO_RESTART + elapsed / DRIFT).min(SHORTEST_RESTART)
        })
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

    /// What to know before it is started, if it is older than what ran when it was written: the other partition.
    pub(crate) fn risk(&self) -> Option<String> {
        let newer = self.ran().filter(|ran| self.version < *ran)?;
        Some(format!(
            "version {} IS OLDER than the {newer} that ran when it was written. If it is started, save nothing to flash, \
             change nothing on the switch's web page, and go back after the test",
            self.version
        ))
    }

    /// The version that ran when it was written, which is the one of the other partition.
    pub(crate) fn ran(&self) -> Option<Version> {
        self.before.get(self.partition.other()).parsed_version()
    }

    /// Whether the other partition shows what it had. Another version than the one that ran then may have other words for it.
    pub(crate) fn other_stayed(&self, partitions: &Partitions, running: Option<Version>) -> bool {
        let other = self.partition.other();
        let (before, now) = (self.before.get(other), partitions.get(other));
        before == now || self.ran() != running && before.is_same_image(now)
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
    /// Whether this tool chose a partition since.
    #[serde(default)]
    pub chosen: bool,
    /// Whether it is certainly about a write: the version that said it is known to say that nothing goes on otherwise.
    #[serde(default)]
    pub certain: bool,
}

impl SaidRecord {
    pub(crate) const fn new(said: String, when: Moment) -> Self {
        Self {
            said,
            event: Event::at(when),
            chosen: false,
            certain: false,
        }
    }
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

/// What the switch showed right after a start that this tool made. Nobody can have written anything since that start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeenStart {
    /// The partitions.
    pub partitions: Partitions,
    /// What it said about writes, if it did. That was about none.
    pub said: Option<String>,
    /// When it was seen.
    #[serde(flatten)]
    pub event: Event,
}

/// A start at which everything was good.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoodStart {
    /// The version that ran.
    pub version: Version,
    /// When that was seen.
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

    /// The same, if it is about a partition.
    fn is_there(&self, partition: PartitionId, partitions: &Partitions) -> bool {
        self.partition == partition && self.is_in(partitions)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(unix_time: u64, uptime_s: u64) -> Moment {
        Moment {
            unix_time,
            uptime_s,
        }
    }

    /// Up for 5000 seconds.
    const THEN: Moment = Moment {
        unix_time: 1_000_000,
        uptime_s: 5000,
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
        SaidRecord::new(text.to_owned(), THEN)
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

    #[test]
    fn restarts_show_in_the_uptime() {
        for (now, certain, possible) in [
            (at(1_000_600, 500), true, true),
            (at(1_000_600, 600), true, true),
            (at(1_006_000, 4999), true, true),
            // It went on, and nobody knows for how long.
            (at(1_000_600, 5600), false, false),
            (THEN, false, false),
            (at(1_000_660, 5540), false, false),
            // It restarted, and is up for longer than before.
            (at(1_020_000, 8000), false, true),
            (at(1_005_121, 5060), false, true),
            (at(1_005_120, 5060), false, false),
            // This computer's clock was set, by more or less than the switch was up.
            (at(1_004_200, 5600), false, false),
            (at(1_007_200, 5600), false, true),
            (at(900_000, 5600), false, false),
            // It was set back, or another run looked later.
            (at(1_000_000, 400), false, true),
            (at(999_999, 4999), false, true),
        ] {
            assert_eq!(now.shows_restart_since(THEN), certain, "{now:?}");
            assert_eq!(!now.may_be_same_start(THEN), possible, "{now:?}");
        }
        // It only began.
        assert!(!at(1_000_001, 29).shows_restart_since(at(1_000_002, 30)));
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
            (at(11_000_000, 10_005_050), true),
            (at(11_000_000, 10_005_051), false),
            (at(11_000_000, 10_004_950), true),
            (at(11_000_000, 10_004_943), false),
            (at(1_000_600, 5400), false),
            (at(1_000_600, 500), false),
            (at(1_000_600, 105_000), false),
            (at(1_004_200, 5600), false),
            (at(999_000, 5600), false),
        ] {
            assert_eq!(now.is_same_start(then), same, "{now:?}");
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
        let (same, over) = (at(1_000_600, 5600), at(1_001_200, 500));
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
            memory.look(at(1_020_600, 20_500));
            memory.look(same);
            assert!(!memory.waits() && !memory.may_wait_for_restart(same));
            memory.writing = Some(write(None));
            assert!(memory.waits());
        }
    }

    #[test]
    fn starts_that_nobody_looked_at_are_known() {
        let version = Version::parse("1.00.17");
        let unverified = |memory: &FirmwareMemory, now| memory.is_unverified(now, version, false);
        let same = Some(at(1_000_600, 5600));
        let mut memory = FirmwareMemory::default();
        assert!(!unverified(&memory, None));
        memory.written = Some(write(Some(WriteEnd::Good)));
        // It did not start yet.
        assert!(!unverified(&memory, same));
        // Perhaps it did.
        assert!(unverified(&memory, None));
        assert!(unverified(&memory, Some(at(1_020_000, 8000))));
        memory.note_restart();
        assert!(unverified(&memory, same));
        memory.note_verified(version.unwrap(), THEN);
        assert!(!unverified(&memory, same) && !unverified(&memory, None));
        // The next one, with what was before known to be good.
        memory.activated = Some(activation());
        assert!(!unverified(&memory, same));
        memory.note_restart();
        assert!(unverified(&memory, same));
        memory.note_verified(version.unwrap(), THEN);
        memory.note_foreign(said("x"));
        assert!(!unverified(&memory, same));
        memory.note_restart();
        assert!(unverified(&memory, same));
    }

    /// What was good then says nothing about another one.
    #[test]
    fn another_start_than_the_good_one_is_not_verified() {
        let version = Version::parse("1.00.17");
        let mut memory = FirmwareMemory::default();
        memory.note_verified(version.unwrap(), THEN);
        let (same, later) = (Some(at(1_000_600, 5600)), Some(at(1_000_600, 500)));
        for (now, running, differ, unverified) in [
            (same, version, true, false),
            (same, version, false, false),
            (same, Version::parse("1.00.16"), false, true),
            (same, None, false, true),
            // The other one may have run in the meantime.
            (later, version, true, true),
            (None, version, true, true),
            (later, version, false, false),
        ] {
            let found = memory.is_unverified(now, running, differ);
            assert_eq!(found, unverified, "{now:?} {running:?} {differ}");
        }
        // However long that is ago, if somebody looks.
        for day in 1..=100 {
            memory.look(at(1_000_000 + day * 86400, 5000 + day * 86410));
        }
        assert!(!memory.is_unverified(Some(at(9_640_000, 8_646_000)), version, true));
        memory.note_restart();
        assert!(memory.is_unverified(Some(at(9_640_000, 8_646_000)), version, true));
    }

    /// Only one after it counts.
    #[test]
    fn choices_after_a_write_by_somebody_else_are_noted() {
        let mut memory = FirmwareMemory::default();
        memory.note_chosen();
        memory.note_foreign(said("x"));
        assert!(!memory.foreign.as_ref().unwrap().chosen);
        memory.note_chosen();
        assert!(memory.foreign.as_ref().unwrap().chosen);
        memory.note_foreign(said("y"));
        assert!(!memory.foreign.unwrap().chosen);
        // An earlier version of this tool did not note them, nor what is certain.
        let old = r#"{"said": "x", "unix_time": 1, "uptime_s": 1}"#;
        let old: SaidRecord = serde_json::from_str(old).unwrap();
        assert!(!old.chosen && !old.certain);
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
        let ways = |memory: &FirmwareMemory, partitions: &Partitions| {
            PartitionId::ALL.map(|id| memory.is_way_back(id, partitions))
        };
        assert_eq!(ways(&memory, &partitions), [true, false]);
        assert!(memory.failed_in(PartitionId::Two, &partitions));
        assert!(!memory.failed_in(PartitionId::One, &partitions));
        // One that did not start is none, whatever it did before.
        let mut memory = FirmwareMemory {
            trusted: Some(Image::of(PartitionId::Two, &partitions)),
            ran: Some(image.clone()),
            ..memory
        };
        assert_eq!(ways(&memory, &partitions), [true, false]);
        memory.failed = None;
        assert_eq!(ways(&memory, &partitions), [true, true]);
        // Nor is one that is being written, or was not written well. It shows its old contents until the end.
        memory.writing = Some(write(None));
        assert_eq!(ways(&memory, &partitions), [true, false]);
        memory.writing = None;
        memory.written = Some(write(Some(WriteEnd::Restarted)));
        assert_eq!(ways(&memory, &partitions), [true, false]);
        memory.written = Some(write(Some(WriteEnd::Good)));
        assert_eq!(ways(&memory, &partitions), [true, true]);
        // Both are none if both got something, until one is known to start.
        memory.written = Some(write(Some(WriteEnd::OtherChanged(String::new()))));
        assert_eq!(ways(&memory, &partitions), [false, false]);
        memory.note_started(Image::of(PartitionId::Two, &partitions));
        assert_eq!(ways(&memory, &partitions), [true, true]);
        memory.written = None;
        memory.failed = Some(Image::of(PartitionId::Two, &partitions));
        partitions.second = partition("1.00.16");
        assert!(image.is_in(&partitions));
        assert!(!memory.failed_in(PartitionId::Two, &partitions));
        partitions.active = None;
        assert!(Image::running(&partitions, running).is_none());
        partitions.first.size = Some(5);
        assert!(!image.is_in(&partitions));
        assert!(!memory.is_way_back(PartitionId::One, &partitions));
    }

    /// Another version of the firmware says the same in other words.
    #[test]
    fn the_way_back_is_found_whatever_version_shows_it() {
        let then = Partition {
            version: Some("IMG-1.00.16".to_owned()),
            size: Some(5),
            created: Some("2026/4/8_11:36".to_owned()),
        };
        let memory = FirmwareMemory {
            trusted: Some(Image {
                partition: PartitionId::One,
                contents: then,
            }),
            ..FirmwareMemory::default()
        };
        for (version, size, created, known) in [
            ("IMG-1.00.16", 5, "2026/4/8_11:36", true),
            ("1.00.16", 5, "08-04-2026", true),
            ("IMG-1.00.17", 5, "2026/4/8_11:36", false),
            ("IMG-1.00.16", 6, "2026/4/8_11:36", false),
            ("new", 5, "2026/4/8_11:36", false),
        ] {
            let now = Partitions {
                first: Partition {
                    version: Some(version.to_owned()),
                    size: Some(size),
                    created: Some(created.to_owned()),
                },
                ..Partitions::default()
            };
            assert_eq!(memory.is_way_back(PartitionId::One, &now), known, "{now:?}");
        }
    }

    #[test]
    fn what_ran_before_a_write_is_known() {
        let (one, two) = (PartitionId::One, PartitionId::Two);
        let mut memory = FirmwareMemory::default();
        let mut now = partitions(two, "1.00.16", "1.00.17");
        assert!(!memory.ran_before_write(one, &now));
        let mut written = write(Some(WriteEnd::Good));
        written.before = partitions(one, "1.00.16", "1.00.16");
        memory.written = Some(written);
        assert!(memory.ran_before_write(one, &now) && !memory.ran_before_write(two, &now));
        // Both are, once it started.
        assert!(!memory.explains(&now, None));
        memory.written.as_mut().unwrap().expected = partition("1.00.17");
        assert!(!memory.explains(&now, None));
        memory.note_restart();
        assert!(memory.explains(&now, None));
        now.second = partition("1.00.18");
        assert!(!memory.explains(&now, None));
        now.second = partition("1.00.17");
        // Somebody else may have written one before that start, and back after it.
        assert!(memory.proves(&now, None));
        memory.note_foreign(said("x"));
        memory.note_restart();
        assert!(memory.explains(&now, None) && !memory.proves(&now, None));
        assert!(memory.ran_before_write(one, &now));
        memory.foreign = None;
        now.first = partition("1.00.15");
        assert!(!memory.ran_before_write(one, &now) && !memory.explains(&now, None));
        // Nor is one of which both got something.
        now.first = partition("1.00.16");
        assert!(memory.ran_before_write(one, &now));
        memory.written.as_mut().unwrap().end = Some(WriteEnd::OtherChanged("x".to_owned()));
        assert!(!memory.ran_before_write(one, &now));
    }

    /// Whatever is said or written after it.
    #[test]
    fn what_a_start_showed_is_known() {
        let mut memory = FirmwareMemory::default();
        let then = partitions(PartitionId::Two, "1.00.16", "1.00.17");
        let seen = |text: &str| {
            Some(SeenStart {
                partitions: then.clone(),
                said: Some(text.to_owned()),
                event: Event::at(THEN),
            })
        };
        let now = Some(at(1_000_600, 5600));
        let none = None;
        memory.note_seen(seen("x"), none);
        memory.note_foreign(said("y"));
        assert!(memory.proves(&then, now) && memory.says_since_start("x", now));
        assert!(!memory.says_since_start("y", now));
        // What is shown now may not be what started.
        let mut other = then.clone();
        other.first = partition("1.00.15");
        assert!(!memory.proves(&other, now) && !memory.explains(&other, now));
        // Another start may have come since.
        for now in [None, Some(at(1_000_600, 500)), Some(at(1_020_000, 8000))] {
            assert!(!memory.explains(&then, now) && !memory.says_since_start("x", now));
        }
        memory.look(at(1_000_600, 5600));
        assert!(memory.proves(&then, Some(at(1_001_200, 6200))));
        memory.look(at(1_001_200, 500));
        assert!(!memory.explains(&then, Some(at(1_001_200, 6200))));
        // What it says again after a start is no write by somebody else.
        memory.note_restart();
        assert_eq!(memory.seen, None);
        memory.note_seen(seen("z"), none);
        assert!(memory.foreign.is_some());
        memory.note_seen(seen("y"), none);
        assert_eq!(memory.foreign, None);
        memory.note_foreign(said("y"));
        memory.note_seen(None, none);
        assert!(memory.foreign.is_some());
    }

    /// Another version can call it something else that nothing goes on.
    #[test]
    fn versions_whose_words_are_known_are_remembered() {
        let version = |text| Version::parse(text).unwrap();
        let mut memory = FirmwareMemory::default();
        // The one that this tool was written for.
        assert!(memory.knows_words(version("1.00.16")));
        let (seen, other) = (version("1.00.17"), version("1.00.14"));
        for (text, known) in [
            (None, false),
            (Some("Upgrade Fail"), false),
            (Some(QUIET), true),
        ] {
            let seen_start = SeenStart {
                partitions: Partitions::default(),
                said: text.map(str::to_owned),
                event: Event::at(THEN),
            };
            memory.note_seen(Some(seen_start), Some(seen));
            assert_eq!(memory.knows_words(seen), known);
            assert!(!memory.knows_words(other));
        }
        // Also when it does not run any more.
        memory.note_restart();
        memory.note_foreign(said("x"));
        assert!(memory.knows_words(seen));
        // Nothing is written while one runs that says something else.
        let partitions = partitions(PartitionId::One, "1.00.14", "1.00.17");
        let runs = Image::of(PartitionId::One, &partitions);
        memory.note_writing(write(None), runs);
        assert!(memory.knows_words(other));
    }

    #[test]
    fn only_a_failure_in_words_that_are_known_is_certain() {
        let mut memory = FirmwareMemory::default();
        assert!(!memory.is_failure_certain());
        for (text, certain, wanted) in [
            ("Upgrade Fail, not finished", true, true),
            ("Upgrade Fail, not finished", false, false),
            ("Firmware Check Fail, not finished", true, false),
            ("None, finished", true, false),
        ] {
            memory.note_foreign(SaidRecord {
                certain,
                ..said(text)
            });
            assert_eq!(memory.is_failure_certain(), wanted, "{text}");
        }
    }

    /// It is the way back then.
    #[test]
    fn what_was_trusted_before_is_remembered() {
        let partitions = partitions(PartitionId::One, "1.00.16", "1.00.17");
        let image = |id| Image::of(id, &partitions);
        let (one, two) = (image(PartitionId::One), image(PartitionId::Two));
        let mut memory = FirmwareMemory::default();
        memory.note_another(two.clone());
        assert_eq!((&memory.trusted, &memory.ran), (&Some(two.clone()), &None));
        memory.note_another(one.clone());
        assert_eq!(
            (&memory.trusted, &memory.ran),
            (&Some(one.clone()), &Some(two.clone()))
        );
        // The same once more changes nothing.
        memory.note_another(one.clone());
        assert_eq!((memory.trusted, memory.ran), (Some(one), Some(two)));
    }

    /// Other words are no other contents if another version has them.
    #[test]
    fn a_partition_that_stayed_is_known_in_other_words() {
        let mut record = write(Some(WriteEnd::Good));
        record.before = partitions(PartitionId::One, "1.00.16", "1.00.16");
        record.before.first.size = Some(5);
        let same = record.before.clone();
        let mut words = same.clone();
        words.first.version = Some("v1.00.16".to_owned());
        let mut size = words.clone();
        size.first.size = Some(6);
        let (then, other) = (Version::parse("1.00.16"), Version::parse("1.00.14"));
        assert_eq!(record.ran(), then);
        for (now, running, stayed) in [
            (&same, then, true),
            (&same, other, true),
            (&words, then, false),
            (&words, other, true),
            (&words, None, true),
            (&size, other, false),
        ] {
            assert_eq!(record.other_stayed(now, running), stayed, "{now:?}");
        }
    }

    #[test]
    fn starts_that_were_chosen_are_known() {
        let mut memory = FirmwareMemory::default();
        assert_eq!(memory.chosen_start(None), None);
        memory.activated = Some(activation());
        let start = memory.chosen_start(None).unwrap();
        assert_eq!((start.partition, start.version), (PartitionId::Two, None));
        assert_eq!(start.other, None);
        let mut written = write(Some(WriteEnd::Good));
        written.before = partitions(PartitionId::One, "1.00.16", "1.00.16");
        memory.written = Some(written);
        let version = |memory: &FirmwareMemory| {
            let version = memory.chosen_start(None).unwrap().version;
            version.unwrap().to_string()
        };
        assert_eq!(version(&memory), "1.00.17");
        assert_eq!(
            memory.chosen_start(None).unwrap().other,
            Version::parse("1.00.16")
        );
        // Also after a restart, until it is known to be good.
        memory.note_restart();
        assert_eq!(version(&memory), "1.00.17");
        memory.activated.as_mut().unwrap().partition = PartitionId::One;
        assert_eq!(version(&memory), "1.00.16");
        memory.note_verified(Version::parse("1.00.16").unwrap(), THEN);
        for (saved_by, is_open) in [("1.00.15", false), ("1.00.16", false), ("1.00.17", true)] {
            let start = memory.chosen_start(Version::parse(saved_by));
            assert_eq!(start.is_some(), is_open, "{saved_by}");
        }
        assert_eq!(memory.chosen_start(None), None);
    }

    #[test]
    fn writes_of_older_versions_are_told() {
        let mut record = write(Some(WriteEnd::Good));
        for (other, older) in [("1.00.16", false), ("1.00.17", false), ("1.00.18", true)] {
            record.before = partitions(PartitionId::One, other, "1.00.19");
            assert_eq!(record.risk().is_some(), older, "{other}");
        }
        record.before = Partitions::default();
        assert_eq!(record.risk(), None);
    }

    /// Unless it is known to start.
    #[test]
    fn writes_that_were_not_good_are_remembered() {
        let partitions = partitions(PartitionId::One, "1.00.16", "1.00.17");
        let mut memory = FirmwareMemory {
            written: Some(write(Some(WriteEnd::Good))),
            ..FirmwareMemory::default()
        };
        assert!(memory.bad_write().is_none());
        memory.written = Some(write(Some(WriteEnd::Restarted)));
        assert!(memory.bad_write().is_some());
        memory.verified = Some(verification(5, 5));
        assert!(memory.bad_write().is_none());
        memory.verified = None;
        memory.note_started(Image::of(PartitionId::One, &partitions));
        assert!(memory.bad_write().is_some());
        memory.note_started(Image::of(PartitionId::Two, &partitions));
        assert!(memory.bad_write().is_none());
        // It did, whatever somebody else does later.
        memory.note_foreign(said("x"));
        assert!(memory.bad_write().is_none() && memory.trusted.is_none());
    }

    #[test]
    fn what_was_done_is_compared() {
        let memory = FirmwareMemory {
            written: Some(write(Some(WriteEnd::Good))),
            ..FirmwareMemory::default()
        };
        let mut same = memory.clone();
        same.look(at(1_006_000, 11_000));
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
                good: Some(GoodStart {
                    version: Version::parse("1.00.17").unwrap(),
                    event: Event::at(THEN),
                }),
                seen: Some(SeenStart {
                    partitions: Partitions::default(),
                    said: Some("x".to_owned()),
                    event: Event::at(THEN),
                }),
                started: Some(StartRecord {
                    partition: PartitionId::One,
                    event: Event::at(THEN),
                }),
                trusted: Some(image.clone()),
                ran: Some(image.clone()),
                failed: Some(image),
                left_over: Some(said("x")),
                quiet: [Version::parse("1.00.17").unwrap()].into(),
            };
            memory.look(at(1_006_000, 11_000));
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
