//! What is known about the firmware of a switch, and what that means for an installation.

use serde::Serialize;
use serde_json::Value;

use super::inspect::{AllowedVersions, Inspection};
use super::memory::{Event, FirmwareMemory, Moment, SaidRecord, WriteEnd, WriteRecord};
use super::older::{Newest, OtherStart, Place};
use super::partition::{PartitionId, Partitions};
use super::problem::{Problem, ProblemKind};
use super::version::{Version, is_older};
use crate::api::Request;
use crate::area::Area;
use crate::client::{Identity, MODEL, Switch};
use crate::error::{Error, Result};
use crate::flash::FlashStatus;
use crate::json::{Lenient, one_line};
use crate::mac::Mac;
use crate::status::{Load, SystemInfo};
use crate::store::WriterLock;

/// The hardware that the switches of this project have, and that TRENDnet's firmware is for.
pub(super) const HARDWARE: &str = "v1.0R";

/// The flash of this hardware. With another one, the switch would write to other places.
const FLASH: &str = "NOR16_NAND128";

/// A switch that started less than this many seconds ago may do so again. It should be looked at first.
const SETTLED: u64 = 3600;

/// For how many seconds new firmware has to have run before the old one is overwritten.
const TRIED: u64 = 3 * 86400;

/// Percent of the memory that can be in use. The file is in it several times while it is unpacked.
const MEMORY: f64 = 70.0;

/// What the switch calls the states that can be the end of a write.
const IDLE: &str = "None";
const DONE: [&str; 2] = ["Upgrade Success", "Upgrade Finish"];

/// What a write goes on with, before it says that it is done or failed.
const WRITING: [&str; 2] = ["Image Erasing", "Image Writing"];

/// What it says before it erases anything. Uploads are checked then as well, whether they are written or not.
const BEFORE_WRITE: [&str; 4] = [
    "Downloading",
    "Download Fail",
    "Firmware Check",
    "Firmware Check Fail",
];

/// What is shown of a switch on which nothing goes on, and which did not write anything.
pub(super) const QUIET: &str = "None, not finished";

/// What is wrong with a partition that has the same since.
pub(super) const FAILED: &str = "which did not start, or was not written well by somebody else, and still has the same contents";

/// What the switch answers to a question.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Told<T> {
    /// It says something.
    Says(T),
    /// It does not say anything, for a reason. Other firmware may not know the question. One that is busy may answer
    /// the same.
    DoesNotSay(String),
}

impl<T> Told<T> {
    /// What it says, if it does.
    #[must_use]
    pub const fn says(&self) -> Option<&T> {
        match self {
            Self::Says(said) => Some(said),
            Self::DoesNotSay(_) => None,
        }
    }

    /// `Err` if the switch could not be asked.
    pub(super) fn of(answer: Result<T>) -> Result<Self> {
        match answer {
            Ok(said) => Ok(Self::Says(said)),
            Err(
                error @ (Error::Status { .. }
                | Error::Answer { .. }
                | Error::Api { .. }
                | Error::Forbidden { .. }
                | Error::SessionExpired { .. }),
            ) => Ok(Self::DoesNotSay(error.chain())),
            Err(error) => Err(error),
        }
    }
}

/// What the switch says about writing firmware.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpgradeStatus {
    /// Whether it says that it is done. That stays so until the next start, or until it is told to write or to choose a
    /// partition, so it can be about an earlier write.
    pub finished: Option<bool>,
    /// What it is doing, such as `None` or `Firmware Check Fail`.
    pub status: Option<String>,
}

impl UpgradeStatus {
    pub(super) fn parse(contents: &Value) -> Result<Self> {
        let conf = contents
            .get("upgradeStatusConf")
            .filter(|conf| conf.is_object())
            .ok_or_else(|| Error::Answer {
                what: "the status of firmware upgrades".to_owned(),
                why: "it has no upgradeStatusConf".to_owned(),
            })?;
        Ok(Self {
            finished: conf.flag("upgradeFinish"),
            status: conf.text("upgradeStatus"),
        })
    }

    /// Whether nothing is going on, and nothing is left of an earlier write.
    #[must_use]
    pub fn is_idle(&self) -> bool {
        self.finished == Some(false) && self.is_quiet()
    }

    fn is_quiet(&self) -> bool {
        self.status.as_deref() == Some(IDLE)
    }

    /// What failed.
    #[must_use]
    pub fn failure(&self) -> Option<&str> {
        self.status.as_deref().filter(|status| is_failure(status))
    }

    /// Whether it says that it is done, as far as it tells that: 1.00.16 ends every write with that, also one that did not
    /// get through. It shows a text that says so only for a moment, and then the one of a switch on which nothing goes on.
    /// A write begins with taking back that it is finished.
    #[must_use]
    pub fn is_success(&self) -> bool {
        self.finished == Some(true)
            && self.status.as_deref().is_some_and(|status| {
                status == IDLE || DONE.iter().any(|done| status.eq_ignore_ascii_case(done))
            })
    }

    /// Whether the switch is at it, or may be. Only its text counts: that it is finished may be about an earlier write. A
    /// text that is not known, or missing, is none that says that nothing goes on.
    #[must_use]
    pub fn is_working(&self) -> bool {
        !self.is_quiet() && !self.is_success() && self.failure().is_none()
    }

    /// Whether its text is about an upload that is checked, or was, and says nothing about a write.
    fn is_before_write(&self) -> bool {
        let status = self.status.as_deref();
        status.is_some_and(|status| BEFORE_WRITE.contains(&status))
    }

    /// Whether its text is one that 1.00.16 has. Another version may have others, also while nothing goes on.
    pub(super) fn is_known(&self) -> bool {
        let is = |status: &str| {
            let mut known = DONE.iter().chain(&WRITING);
            status == IDLE || known.any(|known| status.eq_ignore_ascii_case(known))
        };
        self.is_before_write() || self.failure().is_some() || self.status.as_deref().is_some_and(is)
    }

    /// Whether somebody wrote firmware since the last start, or is at it, or may be.
    #[must_use]
    pub fn may_have_written(&self) -> bool {
        self.finished == Some(true) || !(self.is_quiet() || self.is_before_write())
    }
}

impl std::fmt::Display for UpgradeStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let status = self.status.as_deref().unwrap_or("nothing");
        let finished = match self.finished {
            Some(true) => "finished",
            Some(false) => "not finished",
            None => "not known whether finished",
        };
        write!(f, "{}, {finished}", one_line(status))
    }
}

impl Told<UpgradeStatus> {
    /// Why somebody may be writing firmware.
    pub(super) fn why_busy(&self) -> Option<String> {
        match self {
            Self::Says(status) if status.is_working() => Some(format!(
                "the switch says that it is writing firmware: {status}"
            )),
            Self::DoesNotSay(why) => Some(format!(
                "the switch does not say whether it is writing firmware: {why}"
            )),
            Self::Says(_) => None,
        }
    }
}

/// What the switch says about uploads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UploadStatus {
    /// Another one than 0 means that something is going on.
    pub code: i64,
    /// How much of a file is there.
    pub percent: Option<u64>,
    /// What is going on.
    pub message: Option<String>,
}

impl UploadStatus {
    /// Whether nothing is going on, as far as can be told.
    #[must_use]
    pub fn is_idle(&self) -> bool {
        self.percent == Some(0) && !self.is_busy()
    }

    /// Whether something is going on. If not, it need not be known that nothing is: 1.00.16 answers with code 0 and a
    /// message to a question that it does not know.
    #[must_use]
    pub fn is_busy(&self) -> bool {
        self.code != 0 || self.percent.is_some_and(|percent| percent > 0)
    }
}

impl std::fmt::Display for UploadStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let percent = self
            .percent
            .map_or_else(|| "unknown".to_owned(), |percent| format!("{percent}%"));
        write!(f, "code {}, {percent}", self.code)?;
        match &self.message {
            Some(message) => write!(f, ", {}", one_line(message)),
            None => Ok(()),
        }
    }
}

/// Whether a text is about something that failed.
fn is_failure(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    ["fail", "error"].iter().any(|word| lower.contains(word))
}

/// The same for something that was written, and not only checked. It may also say that something is finished.
pub(super) fn is_failed_write(text: &str) -> bool {
    is_failure(text) && !BEFORE_WRITE.iter().any(|before| text.starts_with(before))
}

/// What matters for the next start of a switch.
#[derive(Debug, Clone, Copy)]
pub(super) struct NextStart<'a> {
    /// What the configuration calls it.
    pub(super) key: &'a str,
    /// What this tool did.
    pub(super) memory: &'a FirmwareMemory,
    /// What it shows for the partitions.
    pub(super) partitions: &'a Partitions,
    /// The version that runs.
    pub(super) running: Option<Version>,
    /// When.
    pub(super) now: Option<Moment>,
}

impl NextStart<'_> {
    fn command(&self, command: &str) -> String {
        command_for(self.key, command)
    }

    fn activate(&self, partition: PartitionId) -> String {
        self.command(&format!("firmware activate {partition} --yes --i-know"))
    }

    /// What a person can do if the switch restarted since something happened, and only this tool does not know that.
    fn way_out(&self, event: &Event) -> String {
        let may_be_over = self.now.is_some_and(|now| !event.may_be_same_start(now));
        let active = self.partitions.active.filter(|_| may_be_over);
        active.map_or_else(String::new, |active| {
            format!(
                ". If it did restart since then, and runs, somebody can say so: {}",
                trust_command(self.key, active)
            )
        })
    }

    /// Why the next start may be from a partition that somebody else did not write well, unless this tool chose one since.
    fn foreign_failure(&self) -> Option<String> {
        let foreign = self.memory.foreign_failure()?;
        if foreign.chosen || foreign.event.restarted {
            return None;
        }
        let ran = |id: &PartitionId| self.memory.ran_before_write(*id, self.partitions);
        let ran = PartitionId::ALL.into_iter().find(ran);
        let (or_not, choice) = match ran.filter(|_| !foreign.certain) {
            // The other one is the one that says this, if it is a version with other words.
            Some(ran) => (
                ", or the version that runs says this while nothing goes on",
                format!(
                    "partition {ran} was chosen, if nobody else wrote that one: {}. It ran before the other one was written, \
                     and shows the same since",
                    self.activate(ran)
                ),
            ),
            None => (
                "",
                format!(
                    "the other one was chosen, if somebody knows which: {}, or 2",
                    self.activate(PartitionId::One)
                ),
            ),
        };
        Some(format!(
            "somebody else wrote firmware, and that did not end well ({}){or_not}. Which partition that was is not known, and \
             the next start may be from it. Do not restart the switch, and do not pull its plug, before it was written \
             again, with what wrote it, or before {choice}{}",
            foreign.said,
            self.way_out(&foreign.event)
        ))
    }

    /// Why nothing may start after a write of which both partitions may have got something, or after which somebody else
    /// wrote the other one.
    pub(super) fn harmed_both(&self) -> Option<String> {
        let written = self.memory.written_since_start()?;
        if !written.harmed_both() && written.other_stayed(self.partitions, self.running) {
            return None;
        }
        let other = written.partition.other();
        let (before, shown) = (written.before.get(other), self.partitions.get(other));
        Some(format!(
            "this tool wrote partition {} only, and partition {other} changed as well since the last start, so that neither \
             is known to start: it had {before}, and shows {shown}. What runs, runs from the memory, and may be all that is \
             left. Do not restart the switch, do not pull its plug, and get help{}",
            written.partition,
            self.way_out(&written.event)
        ))
    }

    /// Why a switch on which nothing is being written must not be restarted now.
    pub(super) fn why_not_restart(&self) -> Option<String> {
        if let Some(harm) = self.harmed_both().or_else(|| self.foreign_failure()) {
            return Some(harm);
        }
        let memory = self.memory;
        let bad = memory.bad_write();
        if !memory.waits() && bad.is_none() && memory.failed.is_none() {
            return None;
        }
        let Some(active) = self.partitions.active else {
            return Some(
                "the switch does not say which partition the next start is from, after firmware was written or chosen. Do \
                 not restart it, and do not pull its plug until that is known"
                    .to_owned(),
            );
        };
        let why = match bad {
            Some((written, end)) if written.partition == active => {
                format!("whose last write did not end well: {end}")
            }
            _ if memory.failed_in(active, self.partitions) => FAILED.to_owned(),
            _ => return None,
        };
        Some(format!(
            "the switch would start from partition {active}, {why}. Choose the other one first: {}",
            self.activate(active.other())
        ))
    }
}

/// What is known about the firmware of a switch.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FirmwareStatus {
    /// The switch.
    pub switch: Identity,
    /// The version that runs.
    pub version: Option<String>,
    /// The hardware version.
    pub hardware: Option<String>,
    /// Seconds since the last restart.
    pub uptime_s: Option<u64>,
    /// The kind of flash.
    pub flash_type: Option<String>,
    /// The number of partitions with firmware.
    pub partition_count: Option<u64>,
    /// Percent of the memory that is in use.
    pub memory_percent: Option<f64>,
    /// The partitions.
    pub partitions: Partitions,
    /// Whether firmware is being written.
    pub upgrade: Told<UpgradeStatus>,
    /// Whether a file is being uploaded.
    pub upload: Told<UploadStatus>,
    /// What could not be read, and why.
    pub unread: Vec<String>,
    /// What this tool did.
    pub memory: FirmwareMemory,
    /// Whether the run that writes firmware is still there.
    pub run_is_there: bool,
    /// What is known about the saved settings.
    pub flash: FlashStatus,
    /// Why firmware should not be sent through the network adapter.
    pub way: Option<String>,
    /// When the uptime was read, in seconds since 1970, by this computer.
    pub unix_time: u64,
}

impl FirmwareStatus {
    /// The version that runs, if it is understood.
    #[must_use]
    pub fn running_version(&self) -> Option<Version> {
        Version::parse(self.version.as_deref()?)
    }

    /// Why somebody may be writing firmware, as far as the switch tells, and what finds that out.
    pub(super) fn why_busy(&self) -> Option<String> {
        let busy = self.upgrade.why_busy()?;
        let is_left_over = self.memory.is_left_over(&busy, self.moment());
        let watch = self.command("firmware watch");
        (!is_left_over).then(|| {
            format!("{busy}. {watch} waits for the end, and finds out whether there is one")
        })
    }

    /// Why the switch must not be restarted now. Everything else that could be said about it comes after that.
    #[must_use]
    pub fn danger(&self) -> Option<Problem> {
        let busy = |text| Some(Problem::new(ProblemKind::Busy, text));
        if let Some(writing) = &self.memory.writing {
            return busy(format!(
                "partition {} may be being written",
                writing.partition
            ));
        }
        if let Some(why) = self.why_busy() {
            return busy(why);
        }
        let why = self.next_start().why_not_restart();
        why.map(|why| Problem::new(ProblemKind::Partitions, why))
    }

    /// What matters for the next start.
    pub(super) fn next_start(&self) -> NextStart<'_> {
        NextStart {
            key: &self.switch.key,
            memory: &self.memory,
            partitions: &self.partitions,
            running: self.running_version(),
            now: self.moment(),
        }
    }

    /// The version that ran when this tool saved the settings last, if it is understood.
    #[must_use]
    pub fn saved_by(&self) -> Option<Version> {
        Version::parse(self.flash.saved_firmware.as_deref()?)
    }

    /// Whether an older version runs than that one.
    pub(super) fn is_saved_by_newer(&self) -> bool {
        is_older(self.running_version(), self.saved_by())
    }

    /// The newest of what a file has to be compared with: the version that runs, the one that saved the settings, which both
    /// partitions use, and the one that an installation would write over. If it is not known which that is, it is either.
    #[must_use]
    pub fn newest(&self) -> Option<Newest> {
        let target = self.target();
        let others = PartitionId::ALL
            .into_iter()
            .filter(|id| target.is_none_or(|target| target == *id))
            .map(|id| {
                let version = self.partitions.get(id).parsed_version();
                (Place::Partition(id), version)
            });
        let runs = (Place::Runs, self.running_version());
        Newest::of([runs].into_iter().chain(others).chain([self.saved()]))
    }

    fn saved(&self) -> (Place, Option<Version>) {
        (Place::Saved, self.saved_by())
    }

    /// The newest of what a partition has to be compared with that is to start: the version that runs, and the one that saved
    /// the settings.
    pub(super) fn newest_user(&self) -> Option<Newest> {
        Newest::of([(Place::Runs, self.running_version()), self.saved()])
    }

    /// What speaks against a file for this switch: its hardware, and its versions.
    #[must_use]
    pub fn compare(&self, file: &Inspection, allowed: AllowedVersions) -> Vec<Problem> {
        let (version, hardware) = (self.version.as_deref(), self.hardware.as_deref());
        let mut problems = file.compare(version, hardware, allowed);
        let is_told = problems.iter().any(|it| it.kind == ProblemKind::Older);
        problems.extend(file.older_than(self.newest(), allowed).filter(|_| !is_told));
        problems
    }

    /// The partition from which the switch probably started: the active one, if nothing that is known speaks against it.
    ///
    /// The switch does not tell. What it calls active is probably the one for the next start, which was the one for this
    /// start if nobody chose another one since. See [`FirmwareStatus::runs_from`].
    ///
    /// # Errors
    ///
    /// Why that cannot be told.
    pub fn started_from(&self) -> Result<PartitionId, String> {
        // All that follows may have to be told to a person who looks for what to do.
        if let Some(danger) = self.danger() {
            return Err(danger.text);
        }
        let active = self
            .partitions
            .active
            .ok_or("the switch does not say which partition is active")?;
        if self.uptime_s.is_none() {
            return Err("the switch does not say how long it is up".to_owned());
        }
        let restart = format!("Restart it first: {}", self.restart());
        if let Some(written) = self.memory.written_since_start() {
            return Err(format!(
                "partition {} was written since the last start that this tool knows of. {restart}",
                written.partition
            ));
        }
        if let Some(activated) = self.memory.activated_since_start() {
            return Err(format!(
                "partition {} was chosen since the last start that this tool knows of. {restart}",
                activated.partition
            ));
        }
        if let Some(foreign) = self.memory.foreign_since_start() {
            return Err(format!(
                "somebody else wrote firmware since the last start that this tool knows of ({}). {restart}",
                foreign.said
            ));
        }
        let running = self
            .running_version()
            .ok_or("the version that runs is not understood")?;
        let shown = self
            .partitions
            .get(active)
            .parsed_version()
            .ok_or_else(|| format!("the version of partition {active} is not understood"))?;
        if running == shown {
            return Ok(active);
        }
        let other = active.other();
        let stay = match self.partitions.get(other).parsed_version() {
            // Nobody stays with one that does not know all of the settings.
            Some(version) if version == running && !self.is_saved_by_newer() => format!(
                "To stay with the version that runs: {}. ",
                self.command(&format!("firmware activate {other} --yes --i-know"))
            ),
            _ => String::new(),
        };
        Err(format!(
            "the switch runs version {running}, and partition {active}, which is active, has {shown}. Either somebody \
             chose or wrote a partition since the last start, or the switch could not start from that one. {stay}To start \
             the active one: {}",
            self.restart()
        ))
    }

    /// The partition that runs.
    ///
    /// Nothing is taken for granted. This tool has to have made the last start, and the same partition has to have been
    /// active before and after it. That the switch did start from it, and not from the other one because it could not, has
    /// to be known as well: either the version that runs is only in this one, and somebody found that to be good, or it is
    /// the one that is trusted.
    ///
    /// # Errors
    ///
    /// Why that cannot be told.
    pub fn runs_from(&self) -> Result<PartitionId, String> {
        let active = self.started_from()?;
        if !self.version_shows(active) {
            self.is_trusted(active)?;
            self.saw_start(active)?;
            return Ok(active);
        }
        self.saw_start(active)?;
        // Whoever wrote one of them may have written it since the last start.
        let known = self.memory.verified.as_ref().is_some_and(|verified| {
            verified.partition == active && verified.partitions == self.partitions
        });
        if known {
            Ok(active)
        } else {
            Err(format!(
                "the partitions differ, and this tool does not remember a start after which all was good. {} looks, and \
                 remembers that",
                self.command("firmware verify")
            ))
        }
    }

    /// Whether the version that runs is not the one of the other partition.
    pub(super) fn version_shows(&self, active: PartitionId) -> bool {
        let running = self.running_version();
        let other = self.partitions.get(active.other());
        running.is_some() && other.parsed_version() != running
    }

    /// The partition whose version runs, if the other one has another version, also while something else may be going on.
    pub(super) fn shown(&self) -> Option<PartitionId> {
        // What the switch shows may have changed since the start.
        let is_known = self.memory.foreign_since_start().is_none() || self.explains();
        let running = self.running_version();
        // Not if another version runs than when this tool wrote: a start that nobody saw came after that.
        let has_started = |written: &WriteRecord| {
            let ran = written.ran();
            ran.is_some() && ran != running
        };
        let written = self.memory.written_since_start();
        let is_known = is_known && written.is_none_or(has_started);
        PartitionId::ALL.into_iter().find(|partition| {
            let runs = self.partitions.get(*partition).parsed_version() == running;
            is_known && runs && self.version_shows(*partition)
        })
    }

    /// Whether it is certain that this is the partition that runs: this tool saw the start, or knows what both had then.
    /// Otherwise, somebody may have written one since.
    pub(super) fn is_certain(&self, shown: PartitionId) -> bool {
        let memory = &self.memory;
        memory.proves(&self.partitions, self.moment())
            || self.started_from() == Ok(shown) && self.saw_start(shown).is_ok()
    }

    fn explains(&self) -> bool {
        self.memory.explains(&self.partitions, self.moment())
    }

    /// The partition that has a newer version than the one that runs.
    pub(super) fn newer(&self) -> Option<PartitionId> {
        let running = self.running_version();
        PartitionId::ALL
            .into_iter()
            .find(|id| is_older(running, self.partitions.get(*id).parsed_version()))
    }

    /// Whether this tool made the last start, and the active partition was that before and after it.
    ///
    /// # Errors
    ///
    /// What is not known then.
    pub(super) fn saw_start(&self, active: PartitionId) -> Result<(), String> {
        let started = self.memory.started.as_ref().zip(self.moment());
        let seen = started.is_some_and(|(started, now)| {
            started.partition == active && started.event.is_same_start(now)
        });
        if seen {
            return Ok(());
        }
        Err(format!(
            "this tool did not make the last start, or did not look for long, or a clock jumped since, so somebody may have \
             chosen partition {active} after it. If that one is to run, let this tool make a start: {}",
            self.restart()
        ))
    }

    /// Whether the active partition is known to start, if the version that runs does not show that it did.
    ///
    /// # Errors
    ///
    /// What is not known then.
    pub(super) fn is_trusted(&self, active: PartitionId) -> Result<(), String> {
        let same =
            "both partitions have the version that runs, so that does not show which one does";
        if self.memory.is_new() {
            return Err(format!(
                "{same}. Let this tool make a start: {}",
                self.restart()
            ));
        }
        let word = format!(
            "If somebody knows that it does: {}",
            trust_command(&self.switch.key, active)
        );
        let Some(trusted) = &self.memory.trusted else {
            let why = match &self.memory.foreign {
                Some(foreign) => format!("somebody else wrote firmware ({})", foreign.said),
                None => "something was done before this tool saw any start".to_owned(),
            };
            return Err(format!(
                "{same}, and partition {active}, which is active, is not known to start, as {why}. {word}"
            ));
        };
        let partition = trusted.partition;
        if partition != active {
            return Err(format!(
                "{same}, and partition {active}, which is active, is not known to start. If it does not, partition \
                 {partition} may run. For certainty, choose that one again ({}), and then {}",
                self.command(&format!("firmware activate {partition} --yes --i-know")),
                self.restart()
            ));
        }
        if !trusted.is_in(&self.partitions) {
            return Err(format!(
                "{same}, and partition {active}, which is active, is not what it was: {}. Somebody else wrote it, so it is \
                 not known to start. {word}",
                trusted.contents
            ));
        }
        Ok(())
    }

    /// The moment that this is about, if the switch tells its uptime.
    pub(super) fn moment(&self) -> Option<Moment> {
        self.uptime_s.map(|uptime_s| Moment {
            unix_time: self.unix_time,
            uptime_s,
        })
    }

    /// A command for this switch, as a person can give it. The first switch is the default, so it has to be named.
    pub(super) fn command(&self, command: &str) -> String {
        command_for(&self.switch.key, command)
    }

    /// How a person can restart it, without losing anything.
    fn restart(&self) -> String {
        let restart = self.command("restart --yes");
        let save = self.command("flash save --yes");
        match self.flash.unsaved {
            // The newer version would get what this one saves.
            Some(_) if self.is_saved_by_newer() => {
                format!(
                    "{restart} (what is not saved is better lost, as a newer version saved the settings)"
                )
            }
            Some(_) => {
                format!("save what is not saved ({save}), or put it back, and then {restart}")
            }
            None => restart,
        }
    }

    /// Whether the partition that an installation would write is known to have nothing that could be lost.
    fn target_is_bad(&self) -> bool {
        let bad = self.memory.bad_write();
        self.target().is_some_and(|target| {
            bad.is_some_and(|(written, _)| written.partition == target)
                || self.memory.failed_in(target, &self.partitions)
        })
    }

    /// The partition that an installation would write.
    #[must_use]
    pub fn target(&self) -> Option<PartitionId> {
        self.runs_from().ok().map(PartitionId::other)
    }

    /// What speaks against an installation, whatever the file is.
    #[must_use]
    pub fn obstacles(&self) -> Vec<Problem> {
        // Alone, as others can advise a restart.
        if let Some(danger) = self.danger() {
            return vec![danger];
        }
        let mut problems = Vec::new();
        self.check_switch(&mut problems);
        self.check_partitions(&mut problems);
        self.check_busy(&mut problems);
        self.check_age(&mut problems);
        self.check_settings(&mut problems);
        let mut problem = |kind, text: String| problems.push(Problem::new(kind, text));
        match self.memory_percent {
            Some(percent) if percent > MEMORY => problem(
                ProblemKind::Memory,
                format!(
                    "{percent:.0}% of the switch's memory are in use, and the file has to fit into it several times. \
                     Restart the switch first"
                ),
            ),
            Some(_) => {}
            None => problem(
                ProblemKind::Memory,
                "the switch does not say how much of its memory is in use".to_owned(),
            ),
        }
        if let Some(why) = &self.way {
            problem(
                ProblemKind::Way,
                format!("firmware has to be sent over a cable: {why}"),
            );
        }
        problems
    }

    /// Checks whether this is the hardware that the firmware is for.
    fn check_switch(&self, problems: &mut Vec<Problem>) {
        let mut wrong = |what: &str, found: Option<&str>, wanted: &str| {
            if found.map(str::trim) != Some(wanted) {
                let found = found.map_or_else(|| "unknown".to_owned(), one_line);
                problems.push(Problem::new(
                    ProblemKind::OtherSwitch,
                    format!("the switch's {what} is {found}, and not {wanted}"),
                ));
            }
        };
        wrong("model", self.switch.model.as_deref(), MODEL);
        wrong("hardware", self.hardware.as_deref(), HARDWARE);
        wrong("flash", self.flash_type.as_deref(), FLASH);
        let count = self.partition_count.map(|count| count.to_string());
        wrong("number of partitions", count.as_deref(), "2");
    }

    fn check_partitions(&self, problems: &mut Vec<Problem>) {
        let mut problem = |text: String| {
            problems.push(Problem::new(ProblemKind::Partitions, text));
        };
        match self.runs_from() {
            Ok(active) if !self.partitions.get(active).is_complete() => problem(format!(
                "the switch does not tell everything about partition {active}, which has to stay"
            )),
            Ok(_) => {}
            Err(why) => problem(format!("it cannot be told which partition runs: {why}")),
        }
    }

    /// Checks whether somebody is at it already. A switch that says so was told of before.
    fn check_busy(&self, problems: &mut Vec<Problem>) {
        let mut problem = |text: String| problems.push(Problem::new(ProblemKind::Busy, text));
        match &self.upgrade {
            Told::Says(status) if status.is_idle() => {}
            Told::Says(status) => problem(format!(
                "the switch still has the end of an earlier write ({status}), which could be taken for the end of the \
                 next one. Restart the switch first"
            )),
            Told::DoesNotSay(_) => {
                problem("the switch does not say whether it is writing firmware".to_owned());
            }
        }
        match &self.upload {
            Told::Says(status) if status.is_idle() => {}
            Told::Says(status) => problem(format!(
                "the switch says that a file is being uploaded ({status}). Close its web page everywhere. If it goes \
                 on saying that, restart the switch"
            )),
            Told::DoesNotSay(_) => {
                problem("the switch does not say whether a file is being uploaded".to_owned());
            }
        }
    }

    /// Checks for how long the switch is up.
    fn check_age(&self, problems: &mut Vec<Problem>) {
        let mut problem = |text: String| problems.push(Problem::new(ProblemKind::TooEarly, text));
        let Some(uptime) = self.uptime_s else {
            // Told already.
            return;
        };
        if uptime < SETTLED {
            problem(format!(
                "the switch restarted {} minutes ago. Make sure that it stays up for an hour",
                uptime / 60
            ));
        } else if self.partitions.first != self.partitions.second
            && uptime < TRIED
            && !self.target_is_bad()
        {
            problem(format!(
                "the partitions differ, and the switch has only been up for {} hours. The image that is to be \
                 overwritten is the way back, so the other one has to run for three days first",
                uptime / 3600
            ));
        }
    }

    /// Checks whether the settings that run are the ones in the flash. Only those survive the restart.
    fn check_settings(&self, problems: &mut Vec<Problem>) {
        let status = self.command("flash status");
        for text in self.not_in_flash() {
            problems.push(Problem::new(ProblemKind::NotSaved, text));
        }
        let mut problem = |text: String| problems.push(Problem::new(ProblemKind::NotSaved, text));
        match &self.flash.since_saved {
            Some(diffs) if diffs.is_empty() => {}
            Some(_) => problem(format!(
                "the settings are not the ones that this tool saved last. See {status}"
            )),
            None => problem(format!(
                "this tool never saved the settings to flash, so it does not know what a restart brings back. If they \
                 are as they should be: {}",
                self.command("flash save --yes --compare")
            )),
        }
    }

    /// Why settings that run may not be in the flash, as far as this tool changed them.
    pub(super) fn not_in_flash(&self) -> Vec<String> {
        let mut why = Vec::new();
        let status = self.command("flash status");
        if self.flash.unfinished.is_some() {
            why.push(format!(
                "an earlier run ended in the middle of a change. See {}",
                self.command("unfinished show")
            ));
        }
        if self.flash.unsaved.is_some() {
            why.push(format!(
                "this tool made changes that are not saved to flash. See {status}"
            ));
        }
        if self.flash.save_in_doubt_unix_time.is_some() {
            why.push(format!(
                "it is not known whether the last save worked. See {status}"
            ));
        }
        why
    }
}

/// A command for a switch, as a person can give it.
pub(crate) fn command_for(key: &str, command: &str) -> String {
    format!("`{command} -s {key}`")
}

/// The command with which a person says that a partition starts.
pub(super) fn trust_command(key: &str, partition: PartitionId) -> String {
    command_for(key, &format!("firmware trust {partition} --yes --i-know"))
}

impl Switch {
    /// Reads both partitions.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read.
    pub async fn partitions(&mut self) -> Result<Partitions> {
        Ok(Partitions::parse(&self.read_value(Area::Firmware).await?))
    }

    /// Asks whether firmware is being written.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read, or does not tell.
    pub async fn upgrade_status(&mut self) -> Result<UpgradeStatus> {
        UpgradeStatus::parse(&self.ask_about(&Request::upgrade_status()).await?)
    }

    /// Asks whether a file is being uploaded.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read.
    pub async fn upload_status(&mut self) -> Result<UploadStatus> {
        match self.ask_about(&Request::upload_status()).await {
            Ok(contents) => Ok(UploadStatus {
                code: 0,
                percent: contents.number("rec_percent"),
                message: contents.text("message"),
            }),
            // Here, it is not a refusal, but says what is going on.
            Err(Error::Api { code, message, .. }) => Ok(UploadStatus {
                code,
                percent: None,
                message: Some(message).filter(|message| !message.is_empty()),
            }),
            Err(error) => Err(error),
        }
    }

    /// What is known about the firmware, and what speaks against an installation. Only reads.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read, or the memory of this tool is damaged.
    pub async fn firmware_status(&mut self) -> Result<FirmwareStatus> {
        let switch = match self.recognize().await {
            Ok(switch) => switch,
            Err(error) => return Err(self.explain_absence(error)),
        };
        let running = switch.firmware.clone();
        match self.read_firmware_status(switch).await {
            Err(error) => Err(self.explain_silence(error, running.as_deref())),
            status => status,
        }
    }

    async fn read_firmware_status(&mut self, switch: Identity) -> Result<FirmwareStatus> {
        let (upgrade, memory) = self.look_at_firmware().await?;
        let upload = Told::of(self.upload_status().await)
            .unwrap_or_else(|error| Told::DoesNotSay(error.chain()));
        let system = self.system().await?;
        let unix_time = crate::unix_time();
        // These are only of interest for an installation.
        let mut unread = Vec::new();
        let board = self.read_value(Area::Board).await;
        let board = board.map_err(|error| unread.push(error.chain())).ok();
        let load = self.load().await;
        let load = load.map_err(|error| unread.push(error.chain())).ok();
        Ok(FirmwareStatus {
            version: system.firmware,
            hardware: system.hardware,
            uptime_s: system.uptime_s,
            flash_type: board.as_ref().and_then(|board| board.text("flashType")),
            partition_count: board.and_then(|board| board.number("fwPartitionNo")),
            memory_percent: load.as_ref().and_then(used),
            partitions: self.partitions().await?,
            upgrade,
            upload,
            unread,
            run_is_there: memory.writing.is_some()
                && matches!(self.lock_writer(), Err(Error::Busy)),
            memory,
            flash: self.flash_status().await?,
            way: self.route().not_wired(),
            unix_time,
            switch,
        })
    }

    /// The start for which this tool chose a partition, as far as that can be told without the switch.
    fn chosen_start(&self) -> Option<OtherStart> {
        let mac = self.known_mac().ok().flatten()?;
        let memory = self.store()?.firmware_of(mac).ok()?;
        memory.chosen_start(self.saved_by().ok().flatten())
    }

    /// Says what may have become of a switch that cannot be looked at, if this tool chose another start for it.
    pub(crate) fn explain_absence(&self, error: Error) -> Error {
        match self.chosen_start() {
            Some(start) => start.explain(error),
            None => error,
        }
    }

    /// Says what is so with a switch that answers, but not all that has to be known, if this tool chose another start for it.
    fn explain_silence(&self, error: Error, running: Option<&str>) -> Error {
        let is_answer = matches!(
            error,
            Error::Unavailable { .. }
                | Error::Status {
                    status: 400..500,
                    ..
                }
                | Error::Answer { .. }
                | Error::Api { .. }
                | Error::Forbidden { .. }
        );
        match self.chosen_start().filter(|_| is_answer) {
            Some(start) => start.explain_silence(error, running),
            None => error,
        }
    }

    /// Asks whether firmware is being written, and notes what that means. Returns that together with what this tool
    /// remembers. Only reads.
    ///
    /// # Errors
    ///
    /// When the switch cannot be asked, or the memory of this tool is damaged.
    pub(crate) async fn look_at_firmware(
        &mut self,
    ) -> Result<(Told<UpgradeStatus>, FirmwareMemory)> {
        // First, as a run of this tool can end in the meantime.
        let mut memory = self.firmware_memory(None).await?;
        let told = match Told::of(self.upgrade_status().await) {
            // One that does not answer anything may be busy as well, but then nothing can be done anyway.
            Err(error) if error.is_temporary() && self.system().await.is_ok() => {
                Told::DoesNotSay("it answers other questions, but not this one".to_owned())
            }
            told => told?,
        };
        let mac = self.identity().await?.mac;
        // It said something else in between, so somebody may have done something.
        if let (Some(left_over), Some(mac)) = (&memory.left_over, mac)
            && told.why_busy().as_ref() != Some(&left_over.said)
        {
            self.change_firmware_memory(mac, |memory| memory.left_over = None)?;
            memory.left_over = None;
        }
        let Some(status) = told.says().filter(|status| status.may_have_written()) else {
            return Ok((told, memory));
        };
        if memory.writing.is_some() {
            return Ok((told, memory));
        }
        let system = self.system().await?;
        let now = moment(&system);
        let running = system.firmware.as_deref().and_then(Version::parse);
        // What a start ended is not told any more, also if nothing shows that start.
        let may_be_about = |event: &Event| match now {
            Some(now) => event.may_be_same_start(now),
            None => !event.restarted,
        };
        // That it is finished is taken back by a choice, of which there is none between a start and a write of this tool.
        let is_later = status.finished == Some(true)
            && memory
                .activated_since_start()
                .is_some_and(|choice| choice.seen);
        // What is left of a write says nothing about another one that goes on, and not that it failed if it did not.
        let is_before = status.is_before_write();
        let is_own = memory.written.as_ref().is_some_and(|written| {
            let is_left = status.failure().is_none() || written.bad_end().is_some();
            (is_before || is_left && !status.is_working()) && may_be_about(&written.event)
        });
        let is_own = is_own && !is_later;
        let said = status.to_string();
        // Nobody can have written anything before the start that this tool made was over.
        let is_about_none = memory.says_since_start(&said, now);
        let finished = UpgradeStatus {
            finished: Some(true),
            ..status.clone()
        };
        let is_known = memory.foreign.as_ref().is_some_and(|foreign| {
            let is_same = foreign.said == said || foreign.said == finished.to_string();
            (is_before || is_same) && may_be_about(&foreign.event)
        });
        if is_own || is_known || is_about_none {
            return Ok((told, memory));
        }
        let when = now.unwrap_or(Moment {
            unix_time: crate::unix_time(),
            uptime_s: 0,
        });
        let record = SaidRecord {
            certain: running.is_some_and(|running| memory.knows_words(running)),
            ..SaidRecord::new(said, when)
        };
        if let Some(mac) = mac {
            memory = self.change_firmware_memory(mac, |memory| {
                // Another run of this tool may have begun in the meantime.
                if memory.writing.is_none() {
                    memory.note_foreign(record);
                }
                memory.clone()
            })?;
        }
        Ok((told, memory))
    }

    /// What this tool remembers about the firmware of this switch, after noting what the switch shows: a restart, or that
    /// there was none. A restart also ends a write. Only reads. The caller has the lock, or nobody does.
    pub(crate) async fn firmware_memory(
        &mut self,
        lock: Option<&WriterLock>,
    ) -> Result<FirmwareMemory> {
        let mac = self.identity().await?.mac;
        let (Some(store), Some(mac)) = (self.store().cloned(), mac) else {
            return Ok(FirmwareMemory::default());
        };
        let mut memory = store.firmware_of(mac)?;
        if memory.is_empty() {
            return Ok(memory);
        }
        let system = self.system().await?;
        let Some(now) = moment(&system) else {
            return Ok(memory);
        };
        let before = memory.clone();
        memory.look(now);
        if memory != before {
            let stored = self.change_firmware_memory(mac, |memory| {
                memory.look(now);
                memory.clone()
            });
            // What cannot be stored is seen again by the next look.
            match stored {
                Ok(stored) => memory = stored,
                Err(error) => self.not_stored = Some(error.chain()),
            }
        }
        match memory.writing.clone() {
            Some(record) if self.is_past(&record, now).await? => {
                // The lock goes away with the run that began it. If that is still there, it notices by itself.
                let own = match lock {
                    Some(_) => None,
                    None => match self.lock_writer() {
                        Ok(lock) => Some(lock),
                        Err(_) => return Ok(memory),
                    },
                };
                self.forget_write(&record, WriteEnd::Restarted)?;
                drop(own);
                store.firmware_of(mac)
            }
            _ => Ok(memory),
        }
    }

    /// Whether the switch restarted since a write began, for certain, so that it cannot go on.
    pub(super) async fn is_past(&mut self, record: &WriteRecord, now: Moment) -> Result<bool> {
        if !record.event.is_over(now) {
            return Ok(false);
        }
        // If one goes on, it is another one, or other firmware does something to the uptime.
        let status = self.upgrade_status().await;
        Ok(status.map_or(true, |status| !status.is_working()))
    }

    /// Changes what is remembered about the firmware of this switch. It is on the disk afterwards.
    pub(crate) fn change_firmware_memory<T>(
        &self,
        mac: Mac,
        change: impl FnOnce(&mut FirmwareMemory) -> T,
    ) -> Result<T> {
        match self.store() {
            Some(store) => store.update_firmware(mac, change),
            None => Ok(change(&mut FirmwareMemory::default())),
        }
    }
}

/// The present moment in the life of a switch, if it tells its uptime.
pub(crate) fn moment(system: &SystemInfo) -> Option<Moment> {
    let uptime_s = system.uptime_s?;
    Some(Moment {
        unix_time: crate::unix_time(),
        uptime_s,
    })
}

/// Percent of the memory that is in use.
fn used(load: &Load) -> Option<f64> {
    let (all, used) = load.memory_kb.zip(load.memory_used_kb)?;
    (all > 0).then(|| used as f64 / all as f64 * 100.0)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::firmware::memory::{ActivationRecord, Image, StartRecord, VerificationRecord};
    use crate::firmware::partition::Partition;
    use crate::settings::Differences;
    use serde_json::json;

    const NOW: u64 = 1_800_000_000;

    pub fn partition(version: &str) -> Partition {
        Partition {
            version: Some(format!("IMG-{version}")),
            size: Some(20_000_000),
            created: Some("2026/4/8_11:36".to_owned()),
        }
    }

    pub fn at(unix_time: u64, uptime_s: u64) -> Moment {
        Moment {
            unix_time,
            uptime_s,
        }
    }

    /// The memory after this tool restarted the switch four days ago.
    fn memory(partition: PartitionId, contents: Partition) -> FirmwareMemory {
        FirmwareMemory {
            started: Some(StartRecord {
                partition,
                event: Event::at(at(NOW - 4 * 86400 + 100, 100)),
            }),
            trusted: Some(Image {
                partition,
                contents,
            }),
            ..FirmwareMemory::default()
        }
    }

    /// A switch that is ready for an installation: both partitions are the same, and this tool restarted it four days ago.
    pub fn ready() -> FirmwareStatus {
        FirmwareStatus {
            switch: Identity {
                key: "switch".to_owned(),
                route: "192.0.2.1".to_owned(),
                model: Some(MODEL.to_owned()),
                name: None,
                mac: Some(Mac::new([2, 0, 0, 0, 0, 1])),
                firmware: Some("v1.00.16".to_owned()),
            },
            version: Some("v1.00.16".to_owned()),
            hardware: Some(HARDWARE.to_owned()),
            uptime_s: Some(4 * 86400),
            flash_type: Some(FLASH.to_owned()),
            partition_count: Some(2),
            memory_percent: Some(46.0),
            partitions: Partitions {
                active: Some(PartitionId::One),
                first: partition("1.00.16"),
                second: partition("1.00.16"),
            },
            upgrade: upgrade(Some(false), IDLE),
            upload: Told::Says(UploadStatus {
                code: 0,
                percent: Some(0),
                message: None,
            }),
            unread: Vec::new(),
            memory: memory(PartitionId::One, partition("1.00.16")),
            run_is_there: false,
            flash: FlashStatus {
                unfinished: None,
                unsaved: None,
                save_in_doubt_unix_time: None,
                saved_unix_time: Some(1),
                saved_firmware: Some("v1.00.16".to_owned()),
                since_saved: Some(Differences::default()),
            },
            way: None,
            unix_time: NOW,
        }
    }

    pub fn upgrade(finished: Option<bool>, status: &str) -> Told<UpgradeStatus> {
        Told::Says(UpgradeStatus {
            finished,
            status: Some(status.to_owned()),
        })
    }

    /// Something that the switch said.
    pub fn said(text: &str, unix_time: u64) -> SaidRecord {
        SaidRecord::new(text.to_owned(), at(unix_time, 1000))
    }

    pub fn write_record(partition: PartitionId, unix_time: u64) -> WriteRecord {
        WriteRecord {
            mac: Mac::new([2, 0, 0, 0, 0, 1]),
            partition,
            version: Version::parse("1.00.17").unwrap(),
            sha256: String::new(),
            event: Event::at(at(unix_time, 1000)),
            before: ready().partitions,
            expected: Partition::default(),
            end: Some(WriteEnd::Good),
        }
    }

    fn kinds(status: &FirmwareStatus) -> Vec<ProblemKind> {
        let problems = status.obstacles();
        problems.iter().map(|problem| problem.kind).collect()
    }

    #[test]
    fn the_partition_that_does_not_run_is_written() {
        let mut status = ready();
        assert_eq!(kinds(&status), []);
        assert_eq!(status.runs_from(), Ok(PartitionId::One));
        assert_eq!(status.target(), Some(PartitionId::Two));
        status.partitions.active = Some(PartitionId::Two);
        status.memory = memory(PartitionId::Two, partition("1.00.16"));
        assert_eq!(kinds(&status), []);
        assert_eq!(status.target(), Some(PartitionId::One));
    }

    #[test]
    fn nothing_is_written_if_it_cannot_be_told_which_partition_runs() {
        let activation = || ActivationRecord {
            partition: PartitionId::Two,
            before: PartitionId::One,
            event: Event::at(at(NOW - 5 * 86400, 1000)),
            seen: true,
        };
        let two = PartitionId::Two;
        type Change = Box<dyn Fn(&mut FirmwareStatus)>;
        let cases: Vec<(&str, Change)> = vec![
            ("active", Box::new(|s| s.partitions.active = None)),
            ("uptime", Box::new(|s| s.uptime_s = None)),
            ("running", Box::new(|s| s.version = None)),
            (
                "odd running",
                Box::new(|s| s.version = Some("x".to_owned())),
            ),
            (
                "odd partition",
                Box::new(|s| s.partitions.first.version = None),
            ),
            // Somebody chose the other one on the web page.
            (
                "another version runs",
                Box::new(|s| s.partitions.first = partition("1.00.17")),
            ),
            // Somebody wrote the other one on the web page.
            (
                "the partitions differ",
                Box::new(|s| s.partitions.second = partition("1.00.17")),
            ),
            (
                "written since the start",
                Box::new(|s| s.memory.written = Some(write_record(PartitionId::Two, NOW - 100))),
            ),
            (
                "somebody else wrote since the start",
                Box::new(|s| s.memory.foreign = Some(said("x", NOW - 100))),
            ),
            (
                "somebody else wrote before the start",
                Box::new(|s| {
                    let mut foreign = said("x", NOW - 100);
                    foreign.event.restarted = true;
                    s.memory.foreign = Some(foreign);
                    s.memory.trusted = None;
                }),
            ),
            (
                "chosen since the start",
                Box::new(move |s| s.memory.activated = Some(activation())),
            ),
            // With the same version in both, only a start that this tool saw shows which one runs.
            (
                "nothing is remembered",
                Box::new(|s| s.memory = FirmwareMemory::default()),
            ),
            ("no start was seen", Box::new(|s| s.memory.started = None)),
            ("nothing is trusted", Box::new(|s| s.memory.trusted = None)),
            // Somebody chose the other one on the web page, before or after that was seen.
            (
                "another one is active",
                Box::new(move |s| s.partitions.active = Some(two)),
            ),
            (
                "another one started",
                Box::new(move |s| s.memory.started.as_mut().unwrap().partition = two),
            ),
            // This tool chose it, and what started may be the other one.
            (
                "a start from one that is not known to start",
                Box::new(move |s| {
                    s.partitions.active = Some(two);
                    s.memory.started.as_mut().unwrap().partition = two;
                }),
            ),
            (
                "the trusted one is not what it was",
                Box::new(|s| {
                    s.memory.trusted.as_mut().unwrap().contents.created = None;
                }),
            ),
            // It restarted since, or a clock jumped.
            ("another start", Box::new(|s| s.uptime_s = Some(2 * 86400))),
            (
                "the uptime jumped",
                Box::new(|s| s.uptime_s = Some(848_000_000)),
            ),
            (
                "this computer's clock jumped",
                Box::new(|s| s.unix_time += 7200),
            ),
            (
                "this computer's clock jumped back",
                Box::new(|s| s.unix_time -= 5 * 86400),
            ),
        ];
        for (what, change) in cases {
            let mut status = ready();
            change(&mut status);
            assert!(
                kinds(&status).contains(&ProblemKind::Partitions),
                "{what}: {:?}",
                status.obstacles()
            );
            assert_eq!(status.target(), None, "{what}");
        }
        // What was before a start that is certain is history.
        let mut status = ready();
        status.memory.written = Some(write_record(PartitionId::Two, NOW - 5 * 86400));
        status.memory.activated = Some(activation());
        for event in [
            &mut status.memory.written.as_mut().unwrap().event,
            &mut status.memory.activated.as_mut().unwrap().event,
        ] {
            event.restarted = true;
        }
        assert_eq!(kinds(&status), []);
        // What is wrong can be told to a person, with the switch that it is about.
        status.memory.started = None;
        let why = status.runs_from().unwrap_err();
        assert!(why.contains("`restart --yes -s switch`"), "{why}");
        status.partitions.active = Some(two);
        let why = status.runs_from().unwrap_err();
        let command = "`firmware activate 1 --yes --i-know -s switch`";
        assert!(why.contains(command), "{why}");
        // That nobody knows can only be told by somebody.
        let mut status = ready();
        status.memory.trusted.as_mut().unwrap().contents.size = None;
        for contents in [true, false] {
            if !contents {
                status.memory.trusted = None;
                status.memory.activated = Some(activation());
                let event = &mut status.memory.activated.as_mut().unwrap().event;
                event.restarted = true;
            }
            let why = status.runs_from().unwrap_err();
            let command = "`firmware trust 1 --yes --i-know -s switch`";
            assert!(why.contains(command), "{why}");
        }
    }

    #[test]
    fn files_are_compared_with_all_that_counts() {
        let newest = |status: &FirmwareStatus| status.newest().map(|newest| newest.to_string());
        let mut status = ready();
        assert_eq!(newest(&status).as_deref(), Some("1.00.16 that runs"));
        // What would be written over, and not what stays.
        status.partitions.second = partition("1.00.18");
        status.memory.verified = Some(VerificationRecord {
            partition: PartitionId::One,
            version: Version::parse("1.00.16").unwrap(),
            when: at(NOW, 4 * 86400),
            first_unix_time: NOW,
            partitions: status.partitions.clone(),
        });
        assert_eq!(status.target(), Some(PartitionId::Two));
        assert_eq!(newest(&status).as_deref(), Some("1.00.18 in partition 2"));
        status.flash.saved_firmware = Some("v1.00.19".to_owned());
        let saved = "1.00.19 that saved the settings";
        assert_eq!(newest(&status).as_deref(), Some(saved));
        // Either, if it is not known which one that is.
        status.flash.saved_firmware = None;
        status.memory = FirmwareMemory::default();
        status.partitions.first = partition("1.00.20");
        assert_eq!(status.target(), None);
        assert_eq!(newest(&status).as_deref(), Some("1.00.20 in partition 1"));
        // What is not understood does not count.
        status.version = None;
        status.partitions = Partitions::default();
        status.flash.saved_firmware = Some("new".to_owned());
        assert_eq!((newest(&status), status.saved_by()), (None, None));
    }

    /// Both partitions would get what it does not know.
    #[test]
    fn nobody_is_told_to_save_with_an_older_version() {
        let mut status = ready();
        status.flash.unsaved = Some(Default::default());
        assert!(status.restart().contains("`flash save --yes -s switch`"));
        status.flash.saved_firmware = Some("v1.00.17".to_owned());
        assert!(status.is_saved_by_newer());
        let text = status.restart();
        assert!(!text.contains("flash save"), "{text}");
        assert!(text.starts_with("`restart --yes -s switch`"), "{text}");
        status.flash.unsaved = None;
        assert_eq!(status.restart(), "`restart --yes -s switch`");
    }

    /// The one that ran is the one that is not known to say something else while nothing goes on.
    #[test]
    fn words_that_are_not_known_lead_to_the_partition_that_ran() {
        let mut status = ready();
        let mut written = write_record(PartitionId::Two, NOW - 5 * 86400);
        written.event.restarted = true;
        status.memory.written = Some(written);
        let mut failure = said("Upgrade Fail, not finished", NOW - 100);
        for (certain, first, or_two) in [
            (true, "1.00.16", true),
            (false, "1.00.16", false),
            // It is not what it was.
            (false, "1.00.15", true),
        ] {
            failure.certain = certain;
            status.memory.foreign = Some(failure.clone());
            status.partitions.first = partition(first);
            let text = status.danger().unwrap().text;
            assert_eq!(text.contains("`, or 2"), or_two, "{text}");
            let command = "`firmware activate 1 --yes --i-know -s switch`";
            assert!(text.contains(command) && !text.contains("activate 2"));
            assert!(text.contains("did not end well"));
        }
    }

    /// Nothing that advises a restart can be read then.
    #[test]
    fn nothing_else_is_told_while_a_restart_could_be_the_last() {
        type Change = Box<dyn Fn(&mut FirmwareStatus)>;
        let two = PartitionId::Two;
        let written = move |end: WriteEnd| {
            let mut record = write_record(two, NOW - 100);
            record.end = Some(end);
            Some(record)
        };
        let cases: Vec<(ProblemKind, Change)> = vec![
            (
                ProblemKind::Busy,
                Box::new(move |s| s.memory.writing = Some(write_record(two, 5))),
            ),
            (
                ProblemKind::Busy,
                Box::new(|s| s.upgrade = upgrade(Some(true), "Image Writing")),
            ),
            (
                ProblemKind::Busy,
                Box::new(|s| s.upgrade = Told::DoesNotSay("HTTP status 500".to_owned())),
            ),
            (
                ProblemKind::Partitions,
                Box::new(move |s| {
                    s.memory.written = written(WriteEnd::OtherChanged(String::new()))
                }),
            ),
            (
                ProblemKind::Partitions,
                Box::new(move |s| {
                    s.memory.written = written(WriteEnd::Good);
                    s.partitions.first.size = None;
                }),
            ),
            (
                ProblemKind::Partitions,
                Box::new(move |s| {
                    s.memory.written = written(WriteEnd::Good);
                    s.partitions.active = None;
                }),
            ),
            (
                ProblemKind::Partitions,
                Box::new(move |s| {
                    s.memory.written = written(WriteEnd::Restarted);
                    s.partitions.active = Some(two);
                }),
            ),
            (
                ProblemKind::Partitions,
                Box::new(move |s| {
                    s.memory.failed = Some(Image::of(two, &s.partitions));
                    s.partitions.active = Some(two);
                }),
            ),
            (
                ProblemKind::Partitions,
                Box::new(|s| {
                    s.memory.foreign = Some(said("Image Write Fail, finished", NOW - 100))
                }),
            ),
        ];
        for (index, (kind, change)) in cases.into_iter().enumerate() {
            let mut status = ready();
            // These advise a restart otherwise.
            status.memory_percent = Some(90.0);
            status.memory.activated = None;
            change(&mut status);
            assert_eq!(kinds(&status), [kind], "{index}");
            let danger = status.danger().unwrap().text;
            assert_eq!(status.runs_from(), Err(danger.clone()), "{index}");
            let advice = ["Restart it first", "Restart the switch first"];
            assert!(
                !advice.iter().any(|advice| danger.contains(advice)),
                "{danger}"
            );
        }
        // Unless it was found out that nothing goes on.
        let mut status = ready();
        status.upgrade = upgrade(Some(false), "Downloading");
        let busy = status.upgrade.why_busy().unwrap();
        assert!(status.danger().unwrap().text.starts_with(&busy));
        status.memory.left_over = Some(SaidRecord::new(busy, at(NOW - 100, 4 * 86400 - 100)));
        assert_eq!(status.danger(), None);
        // It is still no moment for an installation.
        assert_eq!(kinds(&status), [ProblemKind::Busy]);
        status.upgrade = upgrade(Some(false), "Image Writing");
        assert!(status.danger().is_some());
        status.upgrade = upgrade(Some(false), "Downloading");
        status.uptime_s = Some(100);
        assert!(status.danger().is_some());
    }

    #[test]
    fn the_way_back_is_only_overwritten_after_days() {
        let mut status = ready();
        status.version = Some("v1.00.17".to_owned());
        status.partitions.active = Some(PartitionId::Two);
        status.partitions.second = partition("1.00.17");
        // The version shows which one could start, so that it does not have to be trusted.
        status.memory = memory(PartitionId::Two, partition("1.00.17"));
        status.memory.trusted = None;
        assert_eq!(kinds(&status), [ProblemKind::Partitions]);
        let verified = VerificationRecord {
            partition: PartitionId::Two,
            version: Version::parse("1.00.17").unwrap(),
            when: at(NOW - 3 * 86400, 86400),
            first_unix_time: NOW - 3 * 86400,
            partitions: status.partitions.clone(),
        };
        status.memory.verified = Some(verified.clone());
        assert_eq!(kinds(&status), []);
        assert_eq!(status.target(), Some(PartitionId::One));
        // Somebody may have chosen and written them since a start that this tool did not make.
        let started = status.memory.started.take();
        assert_eq!(kinds(&status), [ProblemKind::Partitions]);
        status.memory.started = started;
        status.uptime_s = Some(2 * 86400);
        assert_eq!(
            kinds(&status),
            [ProblemKind::Partitions, ProblemKind::TooEarly]
        );
        let restarted = |days: u64| Event::at(at(NOW - days * 86400 + 100, 100));
        status.memory.started.as_mut().unwrap().event = restarted(2);
        assert_eq!(kinds(&status), [ProblemKind::TooEarly]);
        // Something that was not written well is no way back.
        let mut record = write_record(PartitionId::One, NOW - 3 * 86400);
        record.event.restarted = true;
        for (end, problems) in [
            (WriteEnd::Good, &[ProblemKind::TooEarly][..]),
            (WriteEnd::Restarted, &[]),
        ] {
            record.end = Some(end);
            status.memory.written = Some(record.clone());
            assert_eq!(kinds(&status), problems);
        }
        status.memory.written = None;
        // Nor is one that did not start.
        status.memory.failed = Some(Image::of(PartitionId::One, &status.partitions));
        assert_eq!(kinds(&status), []);
        status.memory.failed = None;
        // Another start than the one that was good, or something else in a partition.
        status.uptime_s = Some(4 * 86400);
        status.memory.started.as_mut().unwrap().event = restarted(4);
        status.memory.verified = Some(VerificationRecord {
            partition: PartitionId::One,
            ..verified.clone()
        });
        assert_eq!(kinds(&status), [ProblemKind::Partitions]);
        status.memory.verified = Some(verified);
        status.partitions.first.size = Some(5);
        assert_eq!(kinds(&status), [ProblemKind::Partitions]);
    }

    #[test]
    fn obstacles_are_told() {
        type Change = Box<dyn Fn(&mut FirmwareStatus)>;
        let set = |text: &str| Some(text.to_owned());
        let upload = |code, percent, message: Option<&str>| {
            Told::Says(UploadStatus {
                code,
                percent,
                message: message.map(str::to_owned),
            })
        };
        let busy = ProblemKind::Busy;
        let other = ProblemKind::OtherSwitch;
        let cases: Vec<(ProblemKind, Change)> = vec![
            (other, Box::new(move |s| s.switch.model = set("TPE-3102WS"))),
            (
                other,
                Box::new(move |s| s.switch.model = set("TEG-3102WSv2")),
            ),
            (other, Box::new(move |s| s.switch.model = None)),
            (other, Box::new(move |s| s.hardware = set("v2.0R"))),
            (other, Box::new(move |s| s.flash_type = set("NOR32"))),
            (other, Box::new(move |s| s.partition_count = Some(1))),
            (other, Box::new(move |s| s.partition_count = None)),
            (
                ProblemKind::Partitions,
                Box::new(|s| {
                    s.partitions.first.size = None;
                    s.partitions.second.size = None;
                }),
            ),
            // Left over from an earlier write.
            (
                busy,
                Box::new(move |s| s.upgrade = upgrade(Some(true), "None")),
            ),
            (
                busy,
                Box::new(move |s| s.upgrade = upgrade(Some(true), "Upgrade Finish")),
            ),
            (
                busy,
                Box::new(move |s| s.upgrade = upgrade(Some(false), "Download Fail")),
            ),
            (
                busy,
                Box::new(move |s| s.upgrade = upgrade(Some(false), "Image Writing")),
            ),
            (busy, Box::new(move |s| s.upgrade = upgrade(None, "None"))),
            (
                busy,
                Box::new(|s| s.upload = Told::DoesNotSay("x".to_owned())),
            ),
            (busy, Box::new(move |s| s.upload = upload(0, Some(5), None))),
            (busy, Box::new(move |s| s.upload = upload(0, None, None))),
            (
                busy,
                Box::new(move |s| s.upload = upload(0, None, Some("Query not exist"))),
            ),
            (
                busy,
                Box::new(move |s| s.upload = upload(1, None, Some("Before Firmware Upgrade"))),
            ),
            (busy, Box::new(move |s| s.upload = upload(1, Some(0), None))),
            (
                ProblemKind::TooEarly,
                Box::new(|s| s.uptime_s = Some(SETTLED - 1)),
            ),
            (
                ProblemKind::Memory,
                Box::new(|s| s.memory_percent = Some(90.0)),
            ),
            (ProblemKind::Memory, Box::new(|s| s.memory_percent = None)),
            (ProblemKind::Way, Box::new(move |s| s.way = set("WiFi"))),
            (
                ProblemKind::NotSaved,
                Box::new(|s| s.flash.since_saved = None),
            ),
            (
                ProblemKind::NotSaved,
                Box::new(|s| s.flash.save_in_doubt_unix_time = Some(1)),
            ),
            (
                ProblemKind::NotSaved,
                Box::new(|s| s.flash.unsaved = Some(Default::default())),
            ),
        ];
        for (index, (kind, change)) in cases.into_iter().enumerate() {
            let mut status = ready();
            change(&mut status);
            let kinds = kinds(&status);
            // These also make it unknown which partition runs.
            let known = kinds
                .iter()
                .filter(|found| **found != ProblemKind::Partitions || kind == **found);
            assert_eq!(
                known.copied().collect::<Vec<_>>(),
                [kind],
                "{index}: {:?}",
                status.obstacles()
            );
        }
    }

    #[test]
    fn states_of_a_write_are_understood() {
        let status = |finished: Value, text: Value| {
            let contents =
                json!({"upgradeStatusConf": {"upgradeFinish": finished, "upgradeStatus": text}});
            UpgradeStatus::parse(&contents).unwrap()
        };
        let idle = status(json!(false), json!("None"));
        assert!(idle.is_idle() && !idle.is_working());
        assert_eq!(idle.to_string(), QUIET);
        // Other versions may have other words.
        for (text, known) in [
            ("None", true),
            ("Downloading", true),
            ("Firmware Check", true),
            ("Image Erasing", true),
            ("Image Writing", true),
            ("Upgrade Success", true),
            ("Upgrade Fail", true),
            ("Idle", false),
            ("", false),
        ] {
            assert_eq!(
                status(json!(false), json!(text)).is_known(),
                known,
                "{text}"
            );
        }
        let done = status(json!(true), json!("Upgrade Finish"));
        assert!(done.is_success() && !done.is_working());
        for text in ["Download Fail", "Firmware Check Fail", "Image Write Error"] {
            for finished in [false, true] {
                let failed = status(json!(finished), json!(text));
                assert_eq!(failed.failure(), Some(text));
                assert!(!failed.is_success() && !failed.is_working());
            }
        }
        // What 1.00.16 says after a write.
        let quiet = status(json!(true), json!("None"));
        assert!(quiet.is_success() && !quiet.is_working() && !quiet.is_idle());
        for text in ["Downloading", "Firmware Check", "Upgrade Success"] {
            let working = status(json!(false), json!(text));
            assert!(working.is_working() && !working.is_success(), "{text}");
        }
        // That it is finished is still there from an earlier write. A text that is not known can be anything.
        for text in ["Image Erasing", "Image Writing", "Downloading", "", "new"] {
            for finished in [json!(true), json!(false), json!(null)] {
                let working = status(finished, json!(text));
                assert!(working.is_working(), "{text}");
                assert!(!working.is_idle() && !working.is_success());
            }
        }
        let unknown = status(json!(null), json!(null));
        assert!(!unknown.is_idle() && unknown.is_working());
        assert!(UpgradeStatus::parse(&json!({})).is_err());
        // What was written by somebody else is not known, but that it was only checked is.
        for (finished, text, written) in [
            (json!(false), json!("None"), false),
            (json!(null), json!("None"), false),
            (json!(true), json!("None"), true),
            (json!(false), json!("Downloading"), false),
            (json!(false), json!("Download Fail"), false),
            (json!(false), json!("Firmware Check"), false),
            (json!(false), json!("Firmware Check Fail"), false),
            (json!(true), json!("Firmware Check"), true),
            (json!(false), json!("Image Erasing"), true),
            (json!(false), json!("Image Write Fail"), true),
            (json!(true), json!("Upgrade Finish"), true),
            (json!(false), json!("new"), true),
            (json!(false), json!(null), true),
        ] {
            let status = status(finished, text);
            assert_eq!(status.may_have_written(), written, "{status}");
        }
    }

    /// Other firmware may not know the question, or call the answer something else. One that is busy may answer the same.
    #[test]
    fn answers_are_told_apart() {
        let status = |status| Error::Status {
            what: "x".to_owned(),
            status,
        };
        let api = |code| Error::Api {
            what: "x".to_owned(),
            code,
            message: String::new(),
        };
        let answer = || Error::Answer {
            what: "x".to_owned(),
            why: String::new(),
        };
        for error in [
            status(404),
            status(500),
            api(-1),
            api(1),
            api(5),
            answer(),
            Error::Forbidden {
                what: String::new(),
            },
        ] {
            let told = Told::<()>::of(Err(error)).unwrap();
            assert!(matches!(told, Told::DoesNotSay(_)), "{told:?}");
        }
        assert!(Told::<()>::of(Err(Error::PasswordNeeded)).is_err());
        assert_eq!(Told::of(Ok(5)).unwrap().says(), Some(&5));
        // For going back, only what is known to go on counts.
        let upload = |code, percent| UploadStatus {
            code,
            percent,
            message: Some("x".to_owned()),
        };
        assert!(!upload(0, None).is_idle() && !upload(0, None).is_busy());
        assert!(upload(0, Some(0)).is_idle() && upload(0, Some(1)).is_busy());
        assert!(upload(1, None).is_busy());
    }
}
