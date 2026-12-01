//! Choosing the partition for the next start, and looking what came of a start.

use serde::Serialize;
use tokio::time::{Instant, sleep};

use super::install::refused;
use super::memory::{
    ActivationRecord, StartRecord, TrustedPartition, VerificationRecord, WriteRecord,
};
use super::partition::{PartitionId, Partitions};
use super::problem::{Problem, ProblemKind};
use super::state::{FirmwareStatus, UpgradeStatus, command_for, moment};
use super::version::Version;
use crate::api::Request;
use crate::client::{Failure, Identity, Switch, means_unavailable};
use crate::error::{Error, Result};
use crate::health::{Severity, judge};
use crate::json::one_line;
use crate::mac::Mac;
use crate::settings::{Differences, Snapshot};
use crate::status::LogKind;

/// What the log says about settings that were not taken from the flash.
const BAD_LOG: [&str; 2] = ["restoration failed", "ubifs recovery"];

/// What choosing a partition would do, and what speaks against it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ActivationPlan {
    /// The switch.
    pub switch: Identity,
    /// The partition.
    pub partition: PartitionId,
    /// Whether it is another one than now. Otherwise, nothing is sent.
    pub needed: bool,
    /// What speaks against it. Nothing is sent then.
    pub problems: Vec<Problem>,
    /// What a person should know before confirming.
    pub notes: Vec<String>,
    /// What is known about the switch.
    pub status: FirmwareStatus,
}

impl ActivationPlan {
    fn new(partition: PartitionId, status: FirmwareStatus) -> Self {
        let mut problems = Vec::new();
        let mut problem = |kind, text: String| problems.push(Problem::new(kind, text));
        let chosen = status.partitions.get(partition);
        if !chosen.is_complete() {
            problem(
                ProblemKind::Partitions,
                format!(
                    "the switch does not tell everything about partition {partition}, so it may have nothing that starts: \
                     {chosen}"
                ),
            );
        }
        let last = status.memory.written.as_ref();
        if let Some(harm) = last.and_then(|last| harmed_both(last, &status.partitions)) {
            problem(ProblemKind::Partitions, harm);
        } else if let Some(end) = last
            .filter(|written| written.partition == partition)
            .and_then(WriteRecord::bad_end)
        {
            problem(
                ProblemKind::Partitions,
                format!("the last write of partition {partition} did not end well: {end}"),
            );
        }
        if let Some(writing) = &status.memory.writing {
            problem(
                ProblemKind::Busy,
                format!("partition {} may be being written", writing.partition),
            );
        }
        // As on the web page, the end of an earlier write is no obstacle.
        match &status.upgrade {
            Some(upgrade) if upgrade.is_working() => problem(
                ProblemKind::Busy,
                format!("the switch says that it is writing firmware: {upgrade}"),
            ),
            Some(_) => {}
            None => problem(
                ProblemKind::Busy,
                "the switch does not say whether it is writing firmware".to_owned(),
            ),
        }
        match &status.upload {
            Some(upload) if upload.is_idle() => {}
            Some(upload) => problem(
                ProblemKind::Busy,
                format!("the switch says that a file is being uploaded: {upload}"),
            ),
            None => problem(
                ProblemKind::Busy,
                "the switch does not say whether a file is being uploaded".to_owned(),
            ),
        }
        if status.flash.unfinished.is_some() {
            problem(
                ProblemKind::NotSaved,
                format!(
                    "an earlier run ended in the middle of a change. See {}",
                    status.command("unfinished show")
                ),
            );
        }
        let needed = status.partitions.active != Some(partition);
        let mut notes = vec![
            format!(
                "nothing starts by itself. {} does, and so does a power cut",
                status.command("restart --yes")
            ),
            format!(
                "whether partition {partition} starts is only known once it did. Whether the switch takes the other one \
                 if it does not is not known"
            ),
            "both use the same saved settings. What is not saved to flash is lost".to_owned(),
        ];
        if status.flash.unsaved.is_some() {
            notes.push(format!(
                "THERE ARE CHANGES THAT ARE NOT SAVED. See {}",
                status.command("flash status")
            ));
        }
        if needed
            && chosen.parsed_version().is_some()
            && chosen.parsed_version() == status.running_version()
        {
            notes.push(
                "the version that runs is the same, so nothing will show whether it started, or the switch took the \
                 other one. Nothing can be installed then"
                    .to_owned(),
            );
        }
        if chosen.parsed_version() < status.running_version() {
            notes.push(
                "that version is older than the one that runs. It may not understand settings that the newer one saved"
                    .to_owned(),
            );
        }
        Self {
            switch: status.switch.clone(),
            partition,
            needed,
            problems,
            notes,
            status,
        }
    }

    /// Whether nothing speaks against it.
    #[must_use]
    pub fn is_possible(&self) -> bool {
        self.problems.is_empty()
    }
}

/// Why nothing may start after a write of which both partitions may have got something, or after which somebody else wrote
/// the other one.
fn harmed_both(written: &WriteRecord, now: &Partitions) -> Option<String> {
    let other = written.partition.other();
    let (before, shown) = (written.before.get(other), now.get(other));
    let changed = written.harmed_both() || before != shown;
    (changed && !written.restarted).then(|| {
        format!(
            "this tool wrote partition {} only, and partition {other} changed as well since the last start, so that \
             neither is known to start: it had {before}, and shows {shown}. What runs, runs from the memory, and may be \
             all that is left. Do not restart the switch, do not pull its plug, and get help",
            written.partition
        )
    })
}

/// What came of choosing a partition.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Activated {
    /// The switch.
    pub switch: Identity,
    /// The partition.
    pub partition: PartitionId,
    /// Whether something was sent. It is not if the partition was chosen already.
    pub sent: bool,
    /// The partitions now.
    pub partitions: Partitions,
}

/// What is found after a start.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FirmwareVerification {
    /// What is known about the switch.
    pub status: FirmwareStatus,
    /// The partition that runs. `None` if that cannot be told.
    pub runs_from: Option<PartitionId>,
    /// The other one.
    pub way_back: Option<PartitionId>,
    /// How the settings differ from what was saved.
    pub differences: Option<Differences>,
    /// What is wrong.
    pub problems: Vec<String>,
    /// What a person should know.
    pub notes: Vec<String>,
}

impl FirmwareVerification {
    /// Whether everything is as it should be.
    #[must_use]
    pub fn is_good(&self) -> bool {
        self.problems.is_empty()
    }
}

impl Switch {
    /// Finds out what choosing a partition for the next start would do. Only reads.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read, or is another one than before.
    pub async fn plan_activation(&mut self, partition: PartitionId) -> Result<ActivationPlan> {
        let status = self.firmware_status().await?;
        Ok(ActivationPlan::new(partition, status))
    }

    /// Chooses the partition for the next start. Does not restart.
    ///
    /// # Errors
    ///
    /// [`Error::FirmwareRefused`] if something speaks against it, so that nothing was sent. When the switch refuses, or does
    /// not show it afterwards. [`Error::NotChecked`] means that it may be chosen.
    pub async fn activate(
        &mut self,
        partition: PartitionId,
        mut progress: impl FnMut(&str),
    ) -> Result<Activated> {
        let _lock = self.begin_writing().await?;
        let plan = self.plan_activation(partition).await?;
        if !plan.is_possible() {
            return Err(refused(&plan.problems));
        }
        let running = plan.status.running_version();
        let when = plan.status.moment();
        let before = plan.status.partitions;
        let (Some(active), Some(when)) = (before.active, when) else {
            return Err(refused(&[Problem::new(
                ProblemKind::Partitions,
                "the switch does not say which partition is active, or how long it is up",
            )]));
        };
        let mut done = Activated {
            switch: plan.switch,
            partition,
            sent: false,
            partitions: before.clone(),
        };
        if !plan.needed {
            return Ok(done);
        }
        let Some(mac) = done.switch.mac else {
            return Err(Error::MacUnknown);
        };
        let record = ActivationRecord {
            partition,
            before: active,
            when,
            restarted: false,
            seen: false,
        };
        // First, as what runs and what is active differ from then on.
        let earlier = plan.status.memory;
        let before_choice = TrustedPartition::active(&before, running);
        self.change_firmware_memory(mac, |memory| {
            memory.activated = Some(record);
            memory.verified = None;
            if memory.trusted.is_none() {
                memory.trusted = before_choice;
            }
        })?;
        let undo = |switch: &Self| switch.change_firmware_memory(mac, |memory| *memory = earlier);
        progress(&format!("choosing partition {partition}"));
        self.check_still(done.switch.mac).await?;
        let refusal = match self.send(&Request::start_from(partition)).await {
            Ok(_) => None,
            Err(Failure { error, sent: false }) => {
                undo(self)?;
                return Err(error);
            }
            Err(failure) => Some(failure.error),
        };
        done.sent = true;
        match self.read_active(partition).await {
            Ok(now) if now.active == Some(partition) => {
                done.partitions = now.clone();
                let only_that = Partitions {
                    active: before.active,
                    ..now
                };
                let remembered = self.change_firmware_memory(mac, |memory| {
                    if let Some(activated) = &mut memory.activated {
                        activated.seen = true;
                    }
                });
                if only_that == before {
                    remembered?;
                    return Ok(done);
                }
                Err(Error::FirmwareWrite {
                    what: format!(
                        "partition {partition} is for the next start now, but something else changed as well. Partition \
                         1 has {}, and partition 2 has {}",
                        done.partitions.first, done.partitions.second
                    ),
                })
            }
            Ok(now) => {
                // A refusal is certain. Anything else may still be done.
                if now == before
                    && matches!(refusal, Some(Error::Api { .. } | Error::Forbidden { .. }))
                {
                    undo(self)?;
                }
                Err(Error::FirmwareWrite {
                    what: format!(
                        "partition {partition} is not for the next start, but {}{}",
                        now.active.map_or_else(
                            || "one that is not known".to_owned(),
                            |active| active.to_string()
                        ),
                        refusal.map_or_else(String::new, |error| format!(": {}", error.chain()))
                    ),
                })
            }
            Err(error) => Err(Error::NotChecked {
                what: format!(
                    "partition {partition} may be for the next start or not, as that could not be read again. {} tells. Do \
                     not restart the switch until it is known",
                    command_for(self.key(), "firmware status")
                ),
                source: Box::new(refusal.unwrap_or(error)),
            }),
        }
    }

    /// Refuses to go on if somebody else writes firmware, perhaps with the web page, or may. A switch that does not know the
    /// question is none that does so. One that is too busy to answer may be just that.
    pub(crate) async fn refuse_busy(&mut self) -> Result<()> {
        let contents = match self.ask_about(&Request::upgrade_status()).await {
            Ok(contents) => contents,
            // It has no such request, or answers with its first page.
            Err(Error::Status { status: 404, .. } | Error::Answer { .. }) => return Ok(()),
            Err(Error::Api { code, .. }) if means_unavailable(code) => return Ok(()),
            Err(error) => return Err(error),
        };
        let status = UpgradeStatus::parse(&contents)?;
        if status.is_working() {
            return Err(Error::FirmwareBusy {
                status: status.to_string(),
            });
        }
        Ok(())
    }

    /// Refuses a restart that could be the last one. Returns whether the switch may start with other firmware, which can take
    /// longer.
    pub(crate) async fn check_next_start(&mut self) -> Result<bool> {
        self.refuse_busy().await?;
        let memory = self.firmware_memory().await?;
        let waits = memory.waits();
        let bad = memory.written.as_ref().filter(|written| {
            let proven = memory.verified.as_ref().is_some_and(|verified| {
                verified.partition == written.partition && verified.shows_partition()
            });
            written.bad_end().is_some() && !proven
        });
        if !waits && bad.is_none() {
            return Ok(false);
        }
        let problem = |problem: String| Error::FirmwareRefused {
            problems: vec![problem],
        };
        let partitions = self.partitions().await?;
        let last = memory.written.as_ref();
        if let Some(harm) = last.and_then(|last| harmed_both(last, &partitions)) {
            return Err(problem(harm));
        }
        let Some(active) = partitions.active else {
            return Err(problem(
                "the switch does not say which partition the next start is from, after firmware was written or chosen. \
                 Do not restart it, and do not pull its plug until that is known"
                    .to_owned(),
            ));
        };
        if let Some((written, end)) = bad.and_then(|written| Some((written, written.bad_end()?)))
            && active == written.partition
        {
            return Err(problem(format!(
                "the switch would start from partition {active}, whose last write did not end well: {end}. Choose the \
                 other one first: {}",
                command_for(
                    self.key(),
                    &format!("firmware activate {} --yes --i-know", active.other())
                )
            )));
        }
        Ok(waits)
    }

    /// Notes that this tool restarted the switch, if `certain`, and from which partition it started, if that can be told:
    /// the same one has to be active before and after that.
    pub(crate) async fn note_start(
        &mut self,
        before: Option<PartitionId>,
        certain: bool,
    ) -> Result<()> {
        let Some(mac) = self.recognized_mac() else {
            return Ok(());
        };
        let found = match before {
            Some(_) if certain => self.find_partitions().await.ok(),
            _ => None,
        };
        self.change_firmware_memory(mac, |memory| {
            memory.started = None;
            if !certain {
                return;
            }
            memory.note_own_restart();
            let Some(found) = found.filter(|found| found.partitions.active == before) else {
                return;
            };
            let running = found.version.as_deref().and_then(Version::parse);
            let start = before.zip(found.when);
            memory.started = start.map(|(partition, when)| StartRecord { partition, when });
            let trust_it = match &memory.trusted {
                // If this tool did not do anything yet that could have changed that.
                None => memory.activated.is_none() && memory.written.is_none(),
                // Somebody else installed another version in both.
                Some(trusted) => {
                    !trusted.is_in(&found.partitions)
                        && trusted.contents.parsed_version() != running
                }
            };
            if trust_it && let Some(trusted) = TrustedPartition::active(&found.partitions, running)
            {
                memory.trusted = Some(trusted);
            }
        })
    }

    /// Refuses to save settings to flash that may be what a start with other firmware made of them. Both partitions use the
    /// same ones, and what is saved is what they are compared with.
    pub(crate) async fn refuse_unverified(&mut self) -> Result<()> {
        let memory = self.firmware_memory().await?;
        if memory.written.is_none() && memory.activated.is_none() {
            return Ok(());
        }
        let now = moment(&self.system().await?);
        if memory.is_unverified(now) {
            return Err(Error::FirmwareUnverified {
                switch: self.key().to_owned(),
            });
        }
        Ok(())
    }

    /// Reads the partitions until one is active, or until that is not expected any more.
    async fn read_active(&mut self, wanted: PartitionId) -> Result<Partitions> {
        let start = Instant::now();
        loop {
            match self.partitions().await {
                Ok(partitions)
                    if partitions.active == Some(wanted)
                        || start.elapsed() >= self.timing().read_back_limit =>
                {
                    return Ok(partitions);
                }
                Ok(_) => {}
                Err(error) if error.is_temporary() && start.elapsed() < self.timing().patience => {}
                Err(error) => return Err(error),
            }
            sleep(self.timing().read_back_poll).await;
        }
    }

    /// Looks whether all is good after a start, and remembers that if it is. Only reads.
    ///
    /// `saved` is what the settings should be. `None` for what this tool saved to flash last. `switches` are the Ethernet
    /// addresses of the other switches.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read. That something is wrong is not an error.
    pub async fn verify_firmware(
        &mut self,
        saved: Option<&Snapshot>,
        switches: &[Mac],
    ) -> Result<FirmwareVerification> {
        let status = self.firmware_status().await?;
        // Only what is in the flash survives the next start.
        let mut problems = status.not_in_flash();
        let mut notes = Vec::new();
        let started_from = match status.started_from() {
            Ok(partition) => Some(partition),
            Err(why) => {
                problems.insert(0, why);
                None
            }
        };
        let seen = |partition| status.saw_start(partition);
        let shown = started_from.filter(|partition| status.version_shows(*partition));
        let known = started_from.map(|partition| match shown {
            Some(_) => Ok(()),
            None => status.is_trusted(partition).and_then(|()| seen(partition)),
        });
        if let Some(Err(why)) = &known {
            notes.push(format!("it is not known which partition runs: {why}"));
        }
        if let Some(Err(why)) = shown.map(seen) {
            notes.push(format!("nothing can be installed: {why}"));
        }
        let runs_from = started_from.filter(|_| known.is_some_and(|known| known.is_ok()));
        // Not if somebody may have chosen and written one since the last start.
        let proven = shown.is_some_and(|partition| seen(partition).is_ok());
        if let Some(upgrade) = status
            .upgrade
            .as_ref()
            .filter(|upgrade| upgrade.is_working())
        {
            problems.push(format!(
                "the switch says that it is writing firmware: {upgrade}"
            ));
        }
        let way_back = status.partitions.active.map(PartitionId::other);
        if let Some(way_back) =
            way_back.filter(|way_back| !status.partitions.get(*way_back).is_complete())
        {
            notes.push(format!(
                "partition {way_back} has nothing that could start, so there is no way back until it is written"
            ));
        }
        if let (Some(record), Some(running)) = (&status.memory.written, status.running_version()) {
            notes.push(format!(
                "version {} was written to partition {}, and version {running} runs",
                record.version, record.partition
            ));
        }
        let remembered = match self.store() {
            Some(store) => store.load()?.saved,
            None => None,
        };
        let differences = match saved.or(remembered.as_deref()) {
            Some(saved) if saved.mac.is_none() || saved.mac != status.switch.mac => {
                problems.push("the stored settings are not of this switch".to_owned());
                None
            }
            Some(saved) => Some(saved.compare(&self.snapshot().await?)),
            None => {
                problems.push(
                    "there are no stored settings to compare with. Give a file with --settings"
                        .to_owned(),
                );
                None
            }
        };
        if differences.as_ref().is_some_and(|diffs| !diffs.is_empty()) {
            problems.push(format!(
                "the settings are not what was saved. Do not save to flash, and change nothing on the switch's web page, \
                 which saves by itself. {} puts them back",
                status.command("settings restore FILE")
            ));
        }
        let facts = self.facts(switches).await?;
        problems.extend(
            judge(&facts)
                .into_iter()
                .filter(|finding| finding.severity == Severity::Problem)
                .map(|finding| format!("{}: {}", finding.area, finding.text)),
        );
        problems.extend(self.bad_log_entries().await?);
        if let Some(version) = status.running_version().filter(|_| problems.is_empty())
            && let (Some(partition), Some(when)) = (started_from, status.moment())
            && let Some(mac) = status.switch.mac
        {
            let mut record = VerificationRecord {
                partition,
                version,
                when,
                first_unix_time: when.unix_time,
                partitions: status.partitions.clone(),
            };
            self.change_firmware_memory(mac, |memory| {
                if let Some(earlier) = memory.verified.take().filter(|earlier| {
                    earlier.version == version && earlier.partitions == record.partitions
                }) {
                    record.first_unix_time = earlier.first_unix_time.min(when.unix_time);
                }
                if proven {
                    memory.trusted = TrustedPartition::active(&status.partitions, Some(version));
                }
                memory.verified = Some(record);
            })?;
        }
        Ok(FirmwareVerification {
            way_back,
            status,
            runs_from,
            differences,
            problems,
            notes,
        })
    }

    /// What the log since the last start says about settings that were lost.
    async fn bad_log_entries(&mut self) -> Result<Vec<String>> {
        let entries = match self.log(LogKind::Ram).await {
            Err(Error::Unavailable { .. }) => return Ok(Vec::new()),
            other => other?,
        };
        Ok(entries
            .into_iter()
            .filter_map(|entry| entry.message)
            .filter(|message| {
                let lower = message.to_ascii_lowercase();
                BAD_LOG.iter().any(|bad| lower.contains(bad))
            })
            .map(|message| format!("the log says: {}", one_line(&message)))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::super::memory::WriteEnd;
    use super::super::state::tests::{partition, ready, write_record};
    use super::*;

    fn plan(partition: PartitionId, status: FirmwareStatus) -> ActivationPlan {
        ActivationPlan::new(partition, status)
    }

    #[test]
    fn partitions_can_be_chosen() {
        let two = plan(PartitionId::Two, ready());
        assert!(two.is_possible() && two.needed, "{:?}", two.problems);
        let one = plan(PartitionId::One, ready());
        assert!(one.is_possible() && !one.needed);
        // After a write, which is still what the switch tells about.
        let mut written = ready();
        written.memory.written = Some(write_record(PartitionId::Two, written.unix_time - 5));
        written.partitions.second = partition("1.00.17");
        for (finished, text) in [(true, "Upgrade Finish"), (false, "Download Fail")] {
            written.upgrade = Some(UpgradeStatus {
                finished: Some(finished),
                status: Some(text.to_owned()),
            });
            assert!(plan(PartitionId::Two, written.clone()).is_possible());
        }
        // Going back to an older one has a note.
        let mut newer = ready();
        newer.version = Some("v1.00.17".to_owned());
        newer.partitions.active = Some(PartitionId::Two);
        newer.partitions.second = partition("1.00.17");
        let back = plan(PartitionId::One, newer);
        assert!(back.is_possible() && back.notes.iter().any(|note| note.contains("older")));
        // Nothing would show that the same version started.
        let shows = |plan: &ActivationPlan| {
            let mut notes = plan.notes.iter();
            !notes.any(|note| note.contains("nothing will show"))
        };
        assert!(shows(&back) && shows(&one) && !shows(&two));
    }

    #[test]
    fn partitions_that_may_be_damaged_are_not_chosen() {
        for end in [
            WriteEnd::NotAsExpected("x".to_owned()),
            WriteEnd::Failed("x".to_owned()),
            WriteEnd::Refused("x".to_owned()),
            WriteEnd::Restarted,
            WriteEnd::Unclear("x".to_owned()),
        ] {
            let mut status = ready();
            let mut record = write_record(PartitionId::Two, 5);
            record.end = Some(end);
            status.memory.written = Some(record);
            assert!(!plan(PartitionId::Two, status.clone()).is_possible());
            // The other one always can.
            status.partitions.active = Some(PartitionId::Two);
            assert!(plan(PartitionId::One, status).is_possible());
        }
        let mut empty = ready();
        empty.partitions.second.version = Some(String::new());
        assert!(!plan(PartitionId::Two, empty).is_possible());
        // After a write of which both got something, until something is known to have started.
        for partition in PartitionId::ALL {
            let mut status = ready();
            status.partitions.active = Some(partition.other());
            let mut record = write_record(PartitionId::Two, 5);
            record.end = Some(WriteEnd::OtherChanged("x".to_owned()));
            status.memory.written = Some(record.clone());
            let refused = plan(partition, status.clone());
            assert!(!refused.is_possible(), "{partition}");
            assert!(refused.problems[0].text.contains("neither"));
            record.restarted = true;
            status.memory.written = Some(record);
            let possible = plan(partition, status).is_possible();
            assert_eq!(possible, partition == PartitionId::One);
        }
    }

    #[test]
    fn nothing_is_chosen_while_something_goes_on() {
        type Change = Box<dyn Fn(&mut FirmwareStatus)>;
        let cases: Vec<Change> = vec![
            Box::new(|s| s.memory.writing = Some(write_record(PartitionId::Two, 5))),
            Box::new(|s| s.upgrade = None),
            Box::new(|s| {
                s.upgrade = Some(UpgradeStatus {
                    finished: Some(false),
                    status: Some("Image Writing".to_owned()),
                });
            }),
            // That it is finished is about an earlier one.
            Box::new(|s| {
                s.upgrade = Some(UpgradeStatus {
                    finished: Some(true),
                    status: Some("Image Erasing".to_owned()),
                });
            }),
            Box::new(|s| s.upload = None),
            Box::new(|s| s.upload.as_mut().unwrap().percent = Some(5)),
        ];
        for (index, change) in cases.into_iter().enumerate() {
            let mut status = ready();
            change(&mut status);
            assert!(!plan(PartitionId::Two, status).is_possible(), "{index}");
        }
    }
}
