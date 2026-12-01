//! Choosing the partition for the next start, looking what came of a start, and taking somebody's word for it.

use serde::Serialize;
use tokio::time::{Instant, sleep};

use super::install::refused;
use super::memory::{
    ActivationRecord, Event, FirmwareMemory, Image, StartRecord, VerificationRecord, WriteEnd,
};
use super::partition::{Partition, PartitionId, Partitions};
use super::problem::{Problem, ProblemKind};
use super::state::{
    FAILED, FirmwareStatus, Told, command_for, harmed_both, is_failed_write, moment, trust_command,
    why_not_restart,
};
use super::version::Version;
use crate::api::Request;
use crate::client::{Failure, Identity, Switch};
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
        let memory = &status.memory;
        let key = &status.switch.key;
        if let Some(harm) = harmed_both(key, memory, &status.partitions, status.moment()) {
            problem(ProblemKind::Partitions, harm);
        } else if let Some((_, end)) = memory
            .bad_write()
            .filter(|(written, _)| written.partition == partition)
        {
            problem(
                ProblemKind::Partitions,
                format!("the last write of partition {partition} did not end well: {end}"),
            );
        } else if memory.failed_in(partition, &status.partitions) {
            problem(
                ProblemKind::Partitions,
                format!("partition {partition} is the one {FAILED}. Write it again first"),
            );
        }
        if let Some(writing) = &memory.writing {
            problem(
                ProblemKind::Busy,
                format!("partition {} may be being written", writing.partition),
            );
        }
        // As on the web page, the end of an earlier write is no obstacle. Nor is it one if the switch does not know the
        // question about uploads, as nobody could go back from firmware that does not.
        if let Some(busy) = status.why_busy() {
            problem(ProblemKind::Busy, busy);
        }
        if let Some(upload) = status.upload.says().filter(|upload| upload.is_busy()) {
            problem(
                ProblemKind::Busy,
                format!("the switch says that a file is being uploaded: {upload}"),
            );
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
        let mut notes = Vec::new();
        // Not if it could be the last one.
        if problems.is_empty() {
            notes.push(format!(
                "nothing starts by itself. {} does, and so does a power cut",
                status.command("restart --yes")
            ));
        }
        notes.extend([
            format!(
                "whether partition {partition} starts is only known once it did. Whether the switch takes the other one \
                 if it does not is not known"
            ),
            "both use the same saved settings. What is not saved to flash is lost".to_owned(),
        ]);
        if status.flash.unsaved.is_some() {
            notes.push(format!(
                "THERE ARE CHANGES THAT ARE NOT SAVED. See {}",
                status.command("flash status")
            ));
        }
        if let Some(foreign) = memory.foreign_failure() {
            notes.push(format!(
                "somebody else wrote firmware, and that did not end well ({}). It may be in this partition",
                foreign.said
            ));
        }
        if memory.is_new() {
            notes.push(format!(
                "this tool made no start so far, so it does not know what starts. After this, nothing can be installed \
                 before somebody says so ({}). If partition {} is the one that runs, rather {} first",
                trust_command(key, partition),
                partition.other(),
                status.command("restart --yes")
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
    /// The other one, if it can be chosen, and is known to start.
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

/// What taking somebody's word would do, and what speaks against it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TrustPlan {
    /// The switch.
    pub switch: Identity,
    /// The partition.
    pub partition: PartitionId,
    /// What the switch shows for it.
    pub contents: Partition,
    /// What speaks against it. Nothing is changed then.
    pub problems: Vec<Problem>,
    /// What a person should know before confirming.
    pub notes: Vec<String>,
}

impl TrustPlan {
    /// Whether nothing speaks against it.
    #[must_use]
    pub fn is_possible(&self) -> bool {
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
        let Some(mac) = done.switch.mac else {
            return Err(Error::MacUnknown);
        };
        if !plan.needed {
            // Nobody but a person can know that it is not this one that somebody else did not write well.
            if plan.status.memory.foreign.is_some() {
                self.change_firmware_memory(mac, FirmwareMemory::note_chosen)?;
            }
            return Ok(done);
        }
        let record = ActivationRecord {
            partition,
            before: active,
            event: Event::at(when),
            seen: false,
        };
        self.check_still(done.switch.mac).await?;
        // First, as what runs and what is active differ from then on.
        self.change_firmware_memory(mac, |memory| {
            memory.activated = Some(record);
            memory.verified = None;
        })?;
        let FirmwareMemory {
            activated,
            verified,
            ..
        } = plan.status.memory;
        let undo = |switch: &Self| {
            switch.change_firmware_memory(mac, |memory| {
                memory.activated = activated;
                memory.verified = verified;
            })
        };
        progress(&format!("choosing partition {partition}"));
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
                    memory.note_chosen();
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

    /// Refuses to go on if somebody else writes firmware, perhaps with the web page, or may. One that is too busy to answer
    /// may be just that. Returns what this tool remembers.
    pub(crate) async fn refuse_busy(&mut self) -> Result<FirmwareMemory> {
        let (told, memory) = self.look_at_firmware().await?;
        match told.why_busy() {
            Some(why) if !self.is_left_over(&why, &memory).await? => Err(self.busy(why)),
            _ => Ok(memory),
        }
    }

    /// Whether the switch says this although nothing goes on.
    pub(super) async fn is_left_over(
        &mut self,
        said: &str,
        memory: &FirmwareMemory,
    ) -> Result<bool> {
        Ok(memory.left_over.is_some() && memory.is_left_over(said, moment(&self.system().await?)))
    }

    /// Refuses a restart that could be the last one. Returns whether the switch may start with other firmware, which can take
    /// longer. Only reads.
    ///
    /// # Errors
    ///
    /// [`Error::FirmwareRefused`] and [`Error::FirmwareBusy`] say what speaks against it.
    pub(crate) async fn check_next_start(&mut self) -> Result<bool> {
        let memory = self.refuse_busy().await?;
        let written = memory.written.as_ref();
        let is_bad = memory.failed.is_some() || written.is_some_and(|it| it.bad_end().is_some());
        let is_foreign = memory.foreign_since_start().is_some();
        // Whatever the switch does not tell, it can be restarted otherwise.
        if is_bad || is_foreign || memory.waits() {
            let partitions = self.partitions().await?;
            let now = moment(&self.system().await?);
            if let Some(why) = why_not_restart(self.key(), &memory, &partitions, now) {
                return Err(refused(&[Problem::new(ProblemKind::Partitions, why)]));
            }
        }
        Ok(is_foreign || memory.waits())
    }

    /// Why [`Switch::restart`] would refuse to work now, because of firmware. Only reads.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read, or the memory of this tool is damaged.
    pub async fn why_not_restart(&mut self) -> Result<Option<String>> {
        match self.check_next_start().await {
            Ok(_) => Ok(None),
            Err(Error::FirmwareRefused { problems }) => Ok(Some(problems.join("; "))),
            Err(Error::FirmwareBusy { why, .. }) => Ok(Some(why)),
            Err(error) => Err(error),
        }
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
            if !certain {
                memory.started = None;
                return;
            }
            // Only then, nothing speaks against it that it is the one that is active.
            let is_first = memory.is_new();
            memory.note_restart();
            let Some((partition, found)) = before
                .zip(found)
                .filter(|(before, found)| found.partitions.active == Some(*before))
            else {
                return;
            };
            memory.started = found.when.map(|when| StartRecord {
                partition,
                event: Event::at(when),
            });
            let running = found.version.as_deref().and_then(Version::parse);
            if is_first {
                memory.trusted = Image::running(&found.partitions, running);
            }
            let runs = |partition| found.partitions.get(partition).parsed_version() == running;
            let bad = match (runs(partition), runs(partition.other())) {
                _ if running.is_none() => None,
                (false, true) => Some(partition),
                // It was the other one, as this one does start.
                (true, false) if memory.foreign_failure().is_some() => Some(partition.other()),
                _ => None,
            };
            if let Some(bad) = bad {
                memory.failed = Some(Image::of(bad, &found.partitions));
                memory.note_started(Image::of(bad.other(), &found.partitions));
            }
        })
    }

    /// Whether the switch may have started with other firmware, and nobody found all to be good since.
    pub(crate) async fn is_unverified(&mut self) -> Result<bool> {
        let memory = self.firmware_memory(None).await?;
        if memory.is_new() {
            return Ok(false);
        }
        Ok(memory.is_unverified(moment(&self.system().await?)))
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
        let mut problems = Vec::new();
        let mut notes = Vec::new();
        let started_from = match status.started_from() {
            Ok(partition) => Some(partition),
            Err(why) => {
                problems.push(why);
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
        let other = status.partitions.active.map(PartitionId::other);
        let back = other.map(|other| ActivationPlan::new(other, status.clone()));
        let way_back = back.as_ref().filter(|plan| plan.is_possible());
        let way_back = way_back.map(|plan| plan.partition);
        let is_known = |other: &PartitionId| status.memory.is_way_back(*other, &status.partitions);
        if let Some(other) = way_back.filter(|other| !is_known(other)) {
            notes.push(format!(
                "partition {other} was never seen to start with what it has, so it is no way back"
            ));
        }
        let way_back = way_back.filter(is_known);
        for problem in back.iter().flat_map(|plan| &plan.problems) {
            match problem.kind {
                // Told already.
                _ if status.danger().is_some() => {}
                ProblemKind::NotSaved => {}
                ProblemKind::Partitions => {
                    notes.push(format!(
                        "there is no way back until this changes: {problem}"
                    ));
                }
                _ => problems.push(format!("there is no way back now: {problem}")),
            }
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
            Some(saved) => {
                let now = self.snapshot().await?;
                let differences = saved.compare(&now);
                let is_lost = saved.is_lost(&now, status.flash.unsaved.as_ref());
                if is_lost {
                    problems.push(format!(
                        "the settings are not what was saved. Do not save to flash, and change nothing on the switch's web \
                         page, which saves by itself. {} puts them back. If somebody looked at all that differs, and it is \
                         only called something else by this version: {}",
                        status.command("settings restore FILE --yes"),
                        status.command("flash save --yes --unverified")
                    ));
                } else if !differences.is_empty() {
                    notes.push(
                        "no setting got lost: what differs is what this tool changed, or what this version has more than \
                         the one that saved"
                            .to_owned(),
                    );
                }
                Some(differences)
            }
            None => {
                problems.push(
                    "there are no stored settings to compare with. Give a file with --settings"
                        .to_owned(),
                );
                None
            }
        };
        let mut facts = self.facts(switches).await?;
        // Told already.
        facts.no_restart = None;
        problems.extend(
            judge(&facts)
                .into_iter()
                .filter(|finding| finding.severity == Severity::Problem)
                .map(|finding| format!("{}: {}", finding.area, finding.text)),
        );
        problems.extend(self.bad_log_entries().await?);
        // Only what is in the flash survives the next start. That does not speak against saving it, if nothing else does.
        let mut unsaved = status.not_in_flash();
        if !unsaved.is_empty() && problems.is_empty() {
            let save = status.command("flash save --yes");
            unsaved.push(format!("all else is good, so this can be saved: {save}"));
        }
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
            let is_same = self.change_firmware_memory(mac, |memory| {
                if !memory.did_the_same(&status.memory) {
                    return false;
                }
                memory.note_verified();
                if !unsaved.is_empty() {
                    return true;
                }
                if let Some(earlier) = memory.verified.take().filter(|earlier| {
                    earlier.version == version && earlier.partitions == record.partitions
                }) {
                    record.first_unix_time = earlier.first_unix_time.min(when.unix_time);
                }
                if proven {
                    if let Some(old) = memory.trusted.take_if(|old| old.partition != partition) {
                        memory.ran = Some(old);
                    }
                    memory.note_started(Image::of(partition, &status.partitions));
                    memory.foreign = None;
                }
                memory.verified = Some(record);
                true
            })?;
            if !is_same {
                problems.push(
                    "something was written or chosen while this looked, so it counts for nothing. Look again".to_owned(),
                );
            }
        }
        problems.extend(unsaved);
        Ok(FirmwareVerification {
            way_back,
            status,
            runs_from,
            differences,
            problems,
            notes,
        })
    }

    /// Finds out what taking somebody's word would do. Only reads. See [`Switch::trust`].
    ///
    /// # Errors
    ///
    /// When the switch cannot be read, or is another one than before.
    pub async fn plan_trust(&mut self, partition: PartitionId) -> Result<TrustPlan> {
        let switch = self.recognize().await?;
        Ok(self.judge_trust(switch, partition).await?.0)
    }

    /// What speaks against it, and the memory and the partitions with it.
    async fn judge_trust(
        &mut self,
        switch: Identity,
        partition: PartitionId,
    ) -> Result<(TrustPlan, FirmwareMemory, Partitions)> {
        let mut problems = Vec::new();
        let mut problem = |kind, text: &str| problems.push(Problem::new(kind, text));
        // This is the only thing that goes on without the file, as it replaces it.
        let (told, memory) = match self.look_at_firmware().await {
            Err(Error::FirmwareDamaged { .. }) => {
                let told = Told::of(self.upgrade_status().await)?;
                (told, FirmwareMemory::default())
            }
            looked => looked?,
        };
        if let Some(busy) = told.why_busy()
            && !self.is_left_over(&busy, &memory).await?
        {
            problem(ProblemKind::Busy, &busy);
        }
        let system = self.system().await?;
        match moment(&system) {
            Some(now) if memory.may_wait_for_restart(now) => problem(
                ProblemKind::Partitions,
                "the switch did not restart since something was written or chosen, so nobody knows what starts",
            ),
            Some(_) => {}
            None => problem(
                ProblemKind::Partitions,
                "the switch does not say how long it is up",
            ),
        }
        let partitions = self.partitions().await?;
        let running = system.firmware.as_deref().and_then(Version::parse);
        let runs = Image::running(&partitions, running);
        if runs.is_none_or(|image| image.partition != partition) {
            problem(
                ProblemKind::Partitions,
                &format!(
                    "partition {partition} is not the active one, or its version does not run, so that it did not start. \
                     Only one that did is known to"
                ),
            );
        }
        // There is a better way then.
        let other = partition.other();
        if memory.trusts(other, &partitions) {
            problem(
                ProblemKind::Partitions,
                &format!(
                    "partition {other} is known to start, so choose that one: {}, and then {}",
                    command_for(
                        self.key(),
                        &format!("firmware activate {other} --yes --i-know")
                    ),
                    command_for(self.key(), "restart --yes")
                ),
            );
        }
        let plan = TrustPlan {
            switch,
            partition,
            contents: partitions.get(partition).clone(),
            problems,
            notes: vec![
                format!(
                    "THIS TOOL CANNOT KNOW THAT. If partition {partition} does not start, the switch may run partition {}, \
                     and an installation would overwrite that. Nothing may be left then that starts",
                    partition.other()
                ),
                "what is remembered about writes and choices before this is taken for over"
                    .to_owned(),
                format!(
                    "nothing is sent to the switch. Before something can be installed, it has to be restarted: {}",
                    command_for(self.key(), "restart --yes")
                ),
            ],
        };
        Ok((plan, memory, partitions))
    }

    /// Takes somebody's word for it that the switch restarted since anything was done to its firmware, and that the active
    /// partition starts. Nothing is sent to the switch.
    ///
    /// # Errors
    ///
    /// [`Error::FirmwareRefused`] if something speaks against it.
    pub async fn trust(&mut self, partition: PartitionId) -> Result<TrustPlan> {
        let (_lock, switch) = self.lock_and_recognize().await?;
        let (plan, mut memory, partitions) = self.judge_trust(switch, partition).await?;
        if !plan.is_possible() {
            return Err(refused(&plan.problems));
        }
        let (Some(store), Some(mac)) = (self.store(), plan.switch.mac) else {
            return Err(Error::MacUnknown);
        };
        if let Some(mut writing) = memory.writing.take() {
            writing.end = Some(WriteEnd::Restarted);
            memory.written = Some(writing);
        }
        memory.note_restart();
        memory.note_started(Image::of(partition, &partitions));
        // What somebody else did not write well is the other one then.
        match memory.foreign.take() {
            Some(foreign) if is_failed_write(&foreign.said) => {
                memory.failed = Some(Image::of(partition.other(), &partitions));
            }
            _ => memory.failed = memory.failed.filter(|failed| failed.partition != partition),
        }
        store.replace_firmware(mac, &memory)?;
        Ok(plan)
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
    use super::super::state::UploadStatus;
    use super::super::state::tests::{partition, ready, upgrade, write_record};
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
            written.upgrade = upgrade(Some(finished), text);
            assert!(plan(PartitionId::Two, written.clone()).is_possible());
        }
        // Going back to an older one has a note.
        let mut newer = ready();
        newer.version = Some("v1.00.17".to_owned());
        newer.partitions.active = Some(PartitionId::Two);
        newer.partitions.second = partition("1.00.17");
        let back = plan(PartitionId::One, newer);
        assert!(back.is_possible() && back.notes.iter().any(|note| note.contains("older")));
        // Firmware that does not know the question about uploads can be left.
        let mut odd = ready();
        odd.upload = Told::DoesNotSay("x".to_owned());
        assert!(plan(PartitionId::Two, odd).is_possible());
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
            record.event.restarted = true;
            status.memory.written = Some(record);
            let possible = plan(partition, status).is_possible();
            assert_eq!(possible, partition == PartitionId::One);
        }
        // One that did not start, until it has something else.
        let mut status = ready();
        status.memory.failed = Some(Image::of(PartitionId::Two, &status.partitions));
        let refused = plan(PartitionId::Two, status.clone());
        assert!(
            refused.problems[0].text.contains("did not start"),
            "{refused:?}"
        );
        status.partitions.second = partition("1.00.17");
        assert!(plan(PartitionId::Two, status).is_possible());
    }

    /// The first choice is not a start.
    #[test]
    fn a_choice_before_any_start_is_warned_of() {
        let mut status = ready();
        let warns = |status: &FirmwareStatus| {
            let plan = plan(PartitionId::Two, status.clone());
            plan.notes
                .iter()
                .any(|note| note.contains("firmware trust"))
        };
        assert!(!warns(&status));
        status.memory = FirmwareMemory::default();
        assert!(warns(&status));
    }

    #[test]
    fn nothing_is_chosen_while_something_goes_on() {
        type Change = Box<dyn Fn(&mut FirmwareStatus)>;
        let cases: Vec<Change> = vec![
            Box::new(|s| s.memory.writing = Some(write_record(PartitionId::Two, 5))),
            Box::new(|s| s.upgrade = Told::DoesNotSay("HTTP status 503".to_owned())),
            Box::new(|s| s.upgrade = upgrade(Some(false), "Image Writing")),
            // That it is finished is about an earlier one.
            Box::new(|s| s.upgrade = upgrade(Some(true), "Image Erasing")),
            Box::new(|s| {
                s.upload = Told::Says(UploadStatus {
                    code: 0,
                    percent: Some(5),
                    message: None,
                });
            }),
        ];
        for (index, change) in cases.into_iter().enumerate() {
            let mut status = ready();
            change(&mut status);
            assert!(!plan(PartitionId::Two, status).is_possible(), "{index}");
        }
    }
}
