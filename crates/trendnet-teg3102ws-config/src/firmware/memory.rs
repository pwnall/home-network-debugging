//! What consecutive runs of the tool remember about the firmware of a switch.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::partition::{Partition, PartitionId, Partitions};
use super::version::Version;
use crate::mac::Mac;

/// How far, in seconds, a time by the switch can be from the same one by this computer.
const TOLERANCE: u64 = 60;

/// The same for a switch that did not restart. A restart takes longer.
const NO_RESTART: u64 = 15;

/// Clocks drift apart by up to a second in so many.
const DRIFT: u64 = 10_000;

/// What is remembered about the firmware of one switch. It is stored under the Ethernet address of the switch, so that it
/// is neither lost nor mistaken when switches are replaced, or the memory is made to forget which one this is.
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
    /// When everything was last found to be good after a start. Forgotten when something is written or chosen.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified: Option<VerificationRecord>,
    /// The last start that this tool made and saw.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started: Option<StartRecord>,
    /// The partition that is taken for one that starts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trusted: Option<TrustedPartition>,
}

impl FirmwareMemory {
    /// Whether nothing is remembered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Whether nothing is remembered that this tool did to the firmware, or found out about it.
    #[must_use]
    pub fn has_no_records(&self) -> bool {
        let Self {
            writing,
            written,
            activated,
            verified,
            started: _,
            trusted: _,
        } = self;
        writing.is_none() && written.is_none() && activated.is_none() && verified.is_none()
    }

    /// The last write, if the switch is not known to have restarted since then.
    #[must_use]
    pub fn written_since_start(&self) -> Option<&WriteRecord> {
        self.written.as_ref().filter(|written| !written.restarted)
    }

    /// The last choice, if the switch is not known to have restarted since then.
    #[must_use]
    pub fn activated_since_start(&self) -> Option<&ActivationRecord> {
        let activated = self.activated.as_ref();
        activated.filter(|activated| !activated.restarted)
    }

    /// Whether something was done that waits for a restart, or for its end.
    #[must_use]
    pub fn waits(&self) -> bool {
        self.writing.is_some()
            || self.written_since_start().is_some()
            || self.activated_since_start().is_some()
    }

    /// Notes that the switch restarted, if it shows that. Returns whether that is news.
    pub(crate) fn note_restart(&mut self, now: Moment, clock_is_set: Option<bool>) -> bool {
        let is_over = |then: Moment| now.shows_restart_since(then, clock_is_set);
        let mut news = false;
        if let Some(written) = &mut self.written
            && !written.restarted
            && is_over(written.when)
        {
            written.restarted = true;
            news = true;
        }
        if let Some(activated) = &mut self.activated
            && !activated.restarted
            && is_over(activated.when)
        {
            activated.restarted = true;
            news = true;
        }
        news
    }

    /// Notes that this tool restarted the switch.
    pub(crate) fn note_own_restart(&mut self) {
        if let Some(written) = &mut self.written {
            written.restarted = true;
        }
        if let Some(activated) = &mut self.activated {
            activated.restarted = true;
        }
    }

    /// Whether firmware was written or chosen, the switch may have restarted since, and nobody found that to be good.
    pub(crate) fn is_unverified(&self, now: Option<Moment>) -> bool {
        // A new write or choice also makes this forget that something was good.
        if self.verified.is_some() {
            return false;
        }
        let may_be_over = |restarted: bool, then: Moment| {
            restarted || now.is_none_or(|now| !now.is_same_start(then))
        };
        let written = self.written.as_ref();
        let activated = self.activated.as_ref();
        written.is_some_and(|written| may_be_over(written.restarted, written.when))
            || activated.is_some_and(|activated| may_be_over(activated.restarted, activated.when))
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
    /// Whether the switch restarted between a moment and this one, for certain. `clock_is_set` is about the switch's clock
    /// at this one.
    ///
    /// No clock is trusted alone. The uptime may go along with the switch's clock when somebody sets that, and this
    /// computer's clock can be wrong. So the uptime has to be less than it was, and not more than the time since then, and
    /// nobody may have set the switch's clock since the last start. A restart that was too long ago for that is not certain.
    pub(crate) fn shows_restart_since(self, then: Self, clock_is_set: Option<bool>) -> bool {
        let elapsed = self.unix_time.saturating_sub(then.unix_time);
        self.uptime_s < then.uptime_s
            && self.uptime_s <= elapsed.saturating_add(TOLERANCE)
            && clock_is_set == Some(false)
    }

    /// Whether the switch did not restart between a moment and this one, for certain. Both clocks have to say so.
    pub(crate) fn is_same_start(self, then: Self) -> bool {
        let (Some(elapsed), Some(up)) = (
            self.unix_time.checked_sub(then.unix_time),
            self.uptime_s.checked_sub(then.uptime_s),
        ) else {
            return false;
        };
        elapsed.abs_diff(up) <= NO_RESTART + elapsed / DRIFT
    }

    /// For how long something went on since a moment, at least. A clock that jumped ahead does not make it longer.
    pub(crate) fn least_since(self, then: Self) -> u64 {
        let elapsed = self.unix_time.saturating_sub(then.unix_time);
        elapsed.min(self.uptime_s.saturating_sub(then.uptime_s))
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
    pub when: Moment,
    /// Whether the switch is known to have restarted since.
    #[serde(default)]
    pub restarted: bool,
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
    pub when: Moment,
    /// Whether the switch is known to have restarted since.
    #[serde(default)]
    pub restarted: bool,
    /// Whether the switch showed it afterwards.
    pub seen: bool,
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
    pub(crate) fn shows_partition(&self) -> bool {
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
    pub when: Moment,
}

/// A partition that is taken for one that starts, as the version that ran was only in this one, or as it was the active one
/// before this tool chose another.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedPartition {
    /// The partition.
    pub partition: PartitionId,
    /// What it had.
    pub contents: Partition,
}

impl TrustedPartition {
    /// The active partition of a switch that runs a version.
    pub(crate) fn active(partitions: &Partitions, running: Option<Version>) -> Option<Self> {
        let partition = partitions.active?;
        let contents = partitions.get(partition).clone();
        (running.is_some() && contents.parsed_version() == running).then_some(Self {
            partition,
            contents,
        })
    }

    /// Whether it still has the same contents.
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
        }
    }

    fn write(end: Option<WriteEnd>) -> WriteRecord {
        WriteRecord {
            mac: Mac::new([2, 0, 0, 0, 0, 1]),
            partition: PartitionId::Two,
            version: Version::parse("1.00.17").unwrap(),
            sha256: "00".to_owned(),
            when: at(1_000_000, 5000),
            restarted: false,
            before: Partitions::default(),
            expected: Partition::default(),
            end,
        }
    }

    fn activation() -> ActivationRecord {
        ActivationRecord {
            partition: PartitionId::Two,
            before: PartitionId::One,
            when: at(1_000_000, 5000),
            restarted: false,
            seen: true,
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

    /// Whoever sets a clock does not restart the switch.
    #[test]
    fn a_restart_is_only_certain_if_all_clocks_say_so() {
        let then = at(1_000_000, 5000);
        let clear = Some(false);
        for (elapsed, uptime, clock_is_set, certain) in [
            (600, 500, clear, true),
            (600, 660, clear, true),
            (6000, 4999, clear, true),
            // It goes on.
            (600, 5600, clear, false),
            (0, 5000, clear, false),
            // It went back, with a clock that was set back.
            (60, 3000, clear, false),
            (6000, 5, Some(true), false),
            (6000, 0, None, false),
            // It restarted, or this computer's clock jumped.
            (20_000, 8000, clear, false),
            (20_000, 5060, clear, false),
            // This computer's clock went back.
            (0, 400, clear, false),
        ] {
            let now = at(1_000_000 + elapsed, uptime);
            let found = now.shows_restart_since(then, clock_is_set);
            assert_eq!(found, certain, "{elapsed} {uptime}");
        }
    }

    #[test]
    fn the_same_start_is_only_certain_if_all_clocks_say_so() {
        let then = at(1_000_000, 5000);
        for (now, same) in [
            (then, true),
            (at(1_000_600, 5600), true),
            (at(1_000_600, 5590), true),
            (at(1_000_600, 5560), false),
            // Clocks drift apart.
            (at(11_000_000, 10_006_000), true),
            (at(11_000_000, 10_004_000), true),
            (at(11_000_000, 10_007_000), false),
            (at(11_000_000, 10_003_000), false),
            (at(1_000_600, 5400), false),
            (at(1_000_600, 500), false),
            (at(1_000_600, 105_000), false),
            (at(1_004_200, 5600), false),
            (at(999_000, 5600), false),
        ] {
            assert_eq!(now.is_same_start(then), same, "{now:?}");
        }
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
            ..FirmwareMemory::default()
        };
        assert!(memory.waits());
        assert!(!memory.note_restart(at(1_000_600, 5600), Some(false)));
        assert!(memory.written_since_start().is_some() && memory.activated_since_start().is_some());
        assert!(memory.note_restart(at(1_000_600, 500), Some(false)));
        assert!(memory.written_since_start().is_none() && memory.activated_since_start().is_none());
        assert!(!memory.waits());
        // It stays so, however long it is up then.
        assert!(!memory.note_restart(at(1_020_600, 20_500), Some(false)));
        assert!(!memory.waits());
        memory.written = Some(write(Some(WriteEnd::Good)));
        assert!(memory.waits());
        memory.note_own_restart();
        assert!(!memory.waits());
        memory.writing = Some(write(None));
        memory.note_own_restart();
        // Nobody restarts while one is open.
        assert!(memory.waits());
    }

    #[test]
    fn starts_that_nobody_looked_at_are_known() {
        let same = Some(at(1_000_600, 5600));
        let mut memory = FirmwareMemory::default();
        assert!(!memory.is_unverified(None));
        memory.written = Some(write(Some(WriteEnd::Good)));
        // It did not start yet.
        assert!(!memory.is_unverified(same));
        // Perhaps it did.
        assert!(memory.is_unverified(None));
        assert!(memory.is_unverified(Some(at(1_020_000, 8000))));
        memory.note_own_restart();
        assert!(memory.is_unverified(same));
        memory.verified = Some(verification(1_000_600, 5600));
        assert!(!memory.is_unverified(same) && !memory.is_unverified(None));
        memory.verified = None;
        memory.written = None;
        memory.activated = Some(activation());
        assert!(!memory.is_unverified(same));
        memory.note_own_restart();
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
        let image = |version: &str| Partition {
            version: Some(format!("IMG-{version}")),
            ..Partition::default()
        };
        let mut record = verification(5, 5);
        record.partitions.second = image("1.00.17");
        record.partitions.first = image("1.00.17");
        assert!(!record.shows_partition());
        record.partitions.first = image("1.00.16");
        assert!(record.shows_partition());
        record.partitions.first = Partition::default();
        assert!(record.shows_partition());
    }

    #[test]
    fn the_active_partition_is_trusted_if_its_version_runs() {
        let image = |version: &str| Partition {
            version: Some(format!("IMG-{version}")),
            ..Partition::default()
        };
        let mut partitions = Partitions {
            active: Some(PartitionId::One),
            first: image("1.00.16"),
            second: image("1.00.17"),
        };
        let running = Version::parse("1.00.16");
        let trusted = TrustedPartition::active(&partitions, running).unwrap();
        assert_eq!(trusted.partition, PartitionId::One);
        assert!(trusted.is_in(&partitions));
        assert!(TrustedPartition::active(&partitions, Version::parse("1.00.17")).is_none());
        assert!(TrustedPartition::active(&partitions, None).is_none());
        partitions.second = image("1.00.16");
        assert!(trusted.is_in(&partitions));
        partitions.active = None;
        assert!(TrustedPartition::active(&partitions, running).is_none());
        partitions.first.size = Some(5);
        assert!(!trusted.is_in(&partitions));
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
            let memory = FirmwareMemory {
                writing: Some(write(end.clone())),
                written: Some(write(end)),
                activated: Some(activation()),
                verified: Some(verification(1_000_600, 5600)),
                started: Some(StartRecord {
                    partition: PartitionId::One,
                    when: at(1_000_600, 5600),
                }),
                trusted: Some(TrustedPartition {
                    partition: PartitionId::One,
                    contents: Partition::default(),
                }),
            };
            let text = serde_json::to_string(&memory).unwrap();
            assert_eq!(
                serde_json::from_str::<FirmwareMemory>(&text).unwrap(),
                memory
            );
            assert!(!memory.is_empty() && !memory.has_no_records());
        }
        assert_eq!(
            serde_json::to_string(&FirmwareMemory::default()).unwrap(),
            "{}"
        );
    }
}
