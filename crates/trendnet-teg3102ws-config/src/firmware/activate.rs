//! Choosing the partition for the next start, looking what came of a start, and taking somebody's word for it.

use serde::Serialize;
use tokio::time::{Instant, sleep};

use super::install::{Found, refused};
use super::memory::{
    ActivationRecord, Event, FirmwareMemory, Image, SeenStart, StartRecord, VerificationRecord,
    WriteEnd,
};
use super::older::{factory_signs, older_risks};
use super::partition::{Partition, PartitionId, Partitions};
use super::problem::{Problem, ProblemKind};
use super::state::{
    FAILED, FirmwareStatus, NextStart, Told, UpgradeStatus, command_for, moment, trust_command,
};
use super::version::{Version, is_older};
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

/// For how many seconds a switch can be up at most if nobody can have written firmware since its start. It answers after some
/// 25 of them, and an upload alone takes 88.
const RIGHT_AFTER: u64 = 60;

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
    /// What can go wrong because its version is older than the one that runs.
    pub risks: Vec<String>,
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
        if let Some(harm) = status.next_start().harmed_both() {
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
        let mut notes = Vec::new();
        // What was changed with an older version is lost with the restart, as it should be.
        match status.flash.unfinished {
            Some(_) if status.is_saved_by_newer() => notes.push(
                "an earlier run ended in the middle of a change. What it changed is lost with the restart".to_owned(),
            ),
            Some(_) => problem(
                ProblemKind::NotSaved,
                format!(
                    "an earlier run ended in the middle of a change. See {}. {} leaves what it changed as it is",
                    status.command("unfinished show"),
                    status.command("unfinished accept --yes")
                ),
            ),
            None => {}
        }
        let needed = status.partitions.active != Some(partition);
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
        let risks = older_risks(chosen.parsed_version(), status.newest_user());
        Self {
            switch: status.switch.clone(),
            partition,
            needed,
            problems,
            risks,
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
    /// The partition whose version runs, if the other one has another version. What runs is from that one then, as far as
    /// the switch tells, also if it does not tell whether something is going on.
    pub shown: Option<PartitionId>,
    /// Whether that is certain, as somebody else can have written the partitions since the last start.
    pub is_certain: bool,
    /// The partition that has a newer version than the one that runs.
    pub newer: Option<PartitionId>,
    /// Whether the settings were saved by a newer version than the one that runs. What that one does not know of them would be
    /// lost with the next save.
    pub saved_by_newer: bool,
    /// Where to go if what runs is bad: a partition that can be chosen, is known to start, and has no older version than the
    /// one that saved the settings. If it is the active one, it was chosen already, and only has to be started. If settings
    /// got lost, it is only told if they may still be there for it.
    pub way_back: Option<PartitionId>,
    /// The other one, if it can be chosen, and is known to start, but has an older version than that. It does not bring
    /// settings back, so it is only told if none got lost.
    pub older_one: Option<PartitionId>,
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

/// What is found about the settings after a start.
#[derive(Default)]
struct SettingsFound {
    /// How they differ from what was saved.
    differences: Option<Differences>,
    /// Whether they were saved by a newer version than the one that runs.
    saved_by_newer: bool,
    /// Whether some are not what was saved.
    is_lost: bool,
    problems: Vec<String>,
    notes: Vec<String>,
}

/// Where else a switch can start from.
#[derive(Debug, Default)]
struct Ways {
    /// See [`FirmwareVerification::way_back`].
    back: Option<PartitionId>,
    /// See [`FirmwareVerification::older_one`].
    older: Option<PartitionId>,
    /// Whether the settings that were saved may still be there for the way back: it has the version that saved them, or one
    /// that is nearer to it than the one that runs.
    has_settings: bool,
    problems: Vec<String>,
    notes: Vec<String>,
}

impl Ways {
    /// `saved_by` is the version that saved the settings.
    fn new(status: &FirmwareStatus, saved_by: Option<Version>) -> Self {
        let mut ways = Self::default();
        let Some(active) = status.partitions.active else {
            return ways;
        };
        // It may be chosen already, and only wait for the restart that leads back from an older version.
        let older_runs = is_older(status.running_version(), saved_by);
        let is_chosen = older_runs && runs_other_than(active, status);
        let way = match is_chosen {
            true => active,
            false => active.other(),
        };
        let plan = ActivationPlan::new(way, status.clone());
        let version = status.partitions.get(way).parsed_version();
        let is_old = is_older(version, saved_by);
        ways.has_settings = !is_old && is_nearer(version, status.running_version(), saved_by);
        ways.tell_problems(&plan, status, is_old);
        let is_possible = plan.is_possible() && !(is_chosen && status.danger().is_some());
        match status.memory.is_way_back(way, &status.partitions) {
            _ if !is_possible => {}
            false => ways.notes.push(no_way_back(status, way)),
            true if is_old => ways.older = Some(way),
            true => ways.back = Some(way),
        }
        ways
    }

    /// Tells what speaks against one. `is_old` if its version is older than the one that saved the settings.
    fn tell_problems(&mut self, plan: &ActivationPlan, status: &FirmwareStatus, is_old: bool) {
        let (way, memory) = (plan.partition, &status.memory);
        let is_known = memory.is_way_back(way, &status.partitions);
        if let Some(danger) = status.danger() {
            let ran = memory.ran_before_write(way, &status.partitions);
            let is_way = !is_old && (is_known || ran);
            if danger.kind == ProblemKind::Busy && is_in_other_words(status) && is_way {
                self.notes.push(format!(
                    "unless somebody is writing it, partition {way} is the way back once that is over. {} tells how then",
                    status.command("firmware verify")
                ));
            }
            // All else was told already.
            return;
        }
        for problem in &plan.problems {
            match problem.kind {
                ProblemKind::NotSaved if is_known && self.has_settings => self.notes.push(format!(
                    "partition {way} is the way back, and cannot be chosen yet: {problem}"
                )),
                ProblemKind::NotSaved => {}
                ProblemKind::Partitions => self.notes.push(format!(
                    "there is no way back until this changes: {problem}"
                )),
                _ => self
                    .problems
                    .push(format!("there is no way back now: {problem}")),
            }
        }
    }
}

/// Whether a version is nearer to the one that saved the settings than the one that runs, so that each step leads there, and
/// nobody is sent to and fro. Also if that is not known.
fn is_nearer(
    version: Option<Version>,
    running: Option<Version>,
    saved_by: Option<Version>,
) -> bool {
    match (running, saved_by) {
        (Some(running), Some(saved)) if running == saved => false,
        (Some(running), Some(saved)) => running < saved || is_older(version, Some(running)),
        _ => true,
    }
}

/// Whether the partition that is active was chosen since the last start, so that the other one still runs, as far as the
/// versions tell, or this tool knows.
fn runs_other_than(active: PartitionId, status: &FirmwareStatus) -> bool {
    let chosen = status.memory.activated_since_start();
    let is_chosen = chosen.is_some_and(|it| it.partition == active && it.before != active);
    status.shown().map_or(is_chosen, |shown| shown != active)
}

/// Whether the switch does not say whether something is being written, or not in words that are known, so that nothing need
/// be. Not while this tool writes.
fn is_in_other_words(status: &FirmwareStatus) -> bool {
    let says = status.upgrade.says();
    status.memory.writing.is_none() && says.is_none_or(|says| !says.is_known())
}

/// What to say about settings that are not what was saved. `signs` are those of the settings of the factory.
fn lost_settings(
    status: &FirmwareStatus,
    ways: &Ways,
    saved_by_newer: bool,
    signs: &[String],
) -> Vec<String> {
    let mut texts = Vec::new();
    if !signs.is_empty() {
        texts.push(format!(
            "THE SWITCH MAY HAVE COME UP WITH THE SETTINGS OF THE FACTORY: {}",
            signs.join(", ")
        ));
    }
    let back = ways.back.filter(|_| ways.has_settings);
    let back = back.map_or_else(String::new, |partition| {
        format!(
            "Go back to partition {partition}, as it is told below, and then {}: what was saved may still be there. If it \
             is not: ",
            status.command("firmware verify")
        )
    });
    // What was lost must not become what is saved, and the other version would get that as well. Nor is all of it put back
    // if that did not end.
    let is_whole = signs.is_empty() && status.flash.unfinished.is_none();
    let keep = is_whole.then(|| {
        let when = match saved_by_newer {
            true => "Not in a test, as the newer version gets what this one saves: if",
            false => "If",
        };
        format!(
            ". {when} somebody looked at all that differs, and it is only called something else by this version: {}",
            status.command("flash save --yes --unverified")
        )
    });
    texts.push(format!(
        "the settings are not what was saved. Do not save to flash, and change nothing on the switch's web page, which saves \
         by itself. {back}{} with a file from before puts them back{}",
        status.command("settings restore FILE --yes"),
        keep.unwrap_or_default()
    ));
    texts
}

/// Why the other partition is not called the way back, although it can be chosen.
fn no_way_back(status: &FirmwareStatus, other: PartitionId) -> String {
    let memory = &status.memory;
    if !memory.ran_before_write(other, &status.partitions) {
        return format!(
            "partition {other} was never seen to start with what it has, so it is no way back"
        );
    }
    let why = match &memory.foreign {
        Some(foreign) => format!(
            "But the switch said what may be a write by somebody else ({}), so it",
            foreign.said
        ),
        None => "But more was done to the firmware since than this tool saw, so it".to_owned(),
    };
    format!(
        "partition {other} ran before the other one was written, and shows the same since. {why} is not certain that it \
         still starts. To go back nevertheless: {}, and then {}",
        status.command(&format!("firmware activate {other} --yes --i-know")),
        status.command("restart --yes")
    )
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
        plan.risks.iter().for_each(|risk| progress(risk));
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
            let system = self.system().await?;
            let next = NextStart {
                key: self.key(),
                memory: &memory,
                partitions: &partitions,
                running: system.firmware.as_deref().and_then(Version::parse),
                now: moment(&system),
            };
            if let Some(why) = next.why_not_restart() {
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
        let seen = match &found {
            Some(found) => self.see_start(found).await,
            None => None,
        };
        let running = found.as_ref().and_then(|found| found.version.as_deref());
        let running = running.and_then(Version::parse);
        self.change_firmware_memory(mac, |memory| {
            if !certain {
                memory.started = None;
                memory.seen = None;
                return;
            }
            // Only then, nothing speaks against it that it is the one that is active.
            let is_first = memory.is_new();
            memory.note_restart();
            memory.note_seen(seen, running);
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
            if is_first {
                memory.trusted = Image::running(&found.partitions, running);
            }
            let runs = |partition| found.partitions.get(partition).parsed_version() == running;
            let other = partition.other();
            let bad = match (runs(partition), runs(other)) {
                _ if running.is_none() => None,
                (false, true) => Some(partition),
                // It was the other one, as this one does start.
                (true, false) if memory.is_failure_certain() => Some(other),
                _ => None,
            };
            if let Some(bad) = bad {
                memory.failed = Some(Image::of(bad, &found.partitions));
                memory.note_started(Image::of(bad.other(), &found.partitions));
            }
        })
    }

    /// What the switch shows right after a start. `None` if that was too long ago, so that somebody may have written since.
    async fn see_start(&mut self, found: &Found) -> Option<SeenStart> {
        let when = found.when.filter(|when| when.uptime_s <= RIGHT_AFTER)?;
        let said = self.upgrade_status().await.ok();
        Some(SeenStart {
            partitions: found.partitions.clone(),
            said: said.map(|said| said.to_string()),
            event: Event::at(when),
        })
    }

    /// Whether the switch may have started with other firmware, and nobody found all to be good since.
    pub(crate) async fn is_unverified(&mut self) -> Result<bool> {
        let memory = self.firmware_memory(None).await?;
        if memory.is_new() && memory.good.is_none() {
            return Ok(false);
        }
        let system = self.system().await?;
        let running = system.firmware.as_deref().and_then(Version::parse);
        let partitions = self.partitions().await.ok();
        let differ = partitions.is_none_or(|now| !now.first.is_same_image(&now.second));
        Ok(memory.is_unverified(moment(&system), running, differ))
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
        let only = started_from.filter(|partition| status.version_shows(*partition));
        let known = started_from.map(|partition| match only {
            Some(_) => Ok(()),
            None => status.is_trusted(partition).and_then(|()| seen(partition)),
        });
        if let Some(Err(why)) = &known {
            notes.push(format!("it is not known which partition runs: {why}"));
        }
        if let Some(Err(why)) = only.map(seen) {
            notes.push(format!("nothing can be installed: {why}"));
        }
        let runs_from = started_from.filter(|_| known.is_some_and(|known| known.is_ok()));
        // Not if somebody may have chosen and written one since the last start.
        let proven = only.is_some_and(|partition| seen(partition).is_ok());
        let given = saved.and_then(|saved| Version::parse(saved.firmware.as_deref()?));
        let saved_by = status.saved_by().or(given);
        let mut ways = Ways::new(&status, saved_by);
        problems.append(&mut ways.problems);
        notes.append(&mut ways.notes);
        if let (Some(record), Some(running)) = (&status.memory.written, status.running_version()) {
            notes.push(format!(
                "version {} was written to partition {}, and version {running} runs",
                record.version, record.partition
            ));
        }
        let settings = self
            .look_at_settings(saved, &status, &ways, saved_by)
            .await?;
        problems.extend(settings.problems);
        notes.extend(settings.notes);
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
            unsaved.push(match settings.saved_by_newer {
                false => format!("all else is good, so this can be saved: {save}"),
                true => "all else is good. An older version runs than the one that saved, so this is better lost with the \
                         next start than saved"
                    .to_owned(),
            });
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
            let is_idle = status.upgrade.says().is_some_and(UpgradeStatus::is_idle);
            let is_same = self.change_firmware_memory(mac, |memory| {
                if !memory.did_the_same(&status.memory) {
                    return false;
                }
                memory.note_verified(version, when);
                if is_idle {
                    memory.quiet.insert(version);
                }
                if !unsaved.is_empty() {
                    return true;
                }
                if let Some(earlier) = memory.verified.take().filter(|earlier| {
                    earlier.version == version && earlier.partitions == record.partitions
                }) {
                    record.first_unix_time = earlier.first_unix_time.min(when.unix_time);
                }
                if proven {
                    memory.note_another(Image::of(partition, &status.partitions));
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
        let shown = status.shown();
        Ok(FirmwareVerification {
            shown,
            is_certain: shown.is_some_and(|shown| status.is_certain(shown)),
            newer: status.newer(),
            saved_by_newer: settings.saved_by_newer,
            way_back: ways.back.filter(|_| ways.has_settings || !settings.is_lost),
            older_one: ways.older.filter(|_| !settings.is_lost),
            status,
            runs_from,
            differences: settings.differences,
            problems,
            notes,
        })
    }

    /// Compares the settings with what was saved: `saved`, or what this tool saved to flash last.
    async fn look_at_settings(
        &mut self,
        saved: Option<&Snapshot>,
        status: &FirmwareStatus,
        ways: &Ways,
        saved_by: Option<Version>,
    ) -> Result<SettingsFound> {
        let mut found = SettingsFound::default();
        let remembered = match self.store() {
            Some(store) => store.load()?.saved,
            None => None,
        };
        let Some(saved) = saved.or(remembered.as_deref()) else {
            found.problems.push(
                "there are no stored settings to compare with. Give a file with --settings"
                    .to_owned(),
            );
            return Ok(found);
        };
        if saved.mac.is_none() || saved.mac != status.switch.mac {
            found
                .problems
                .push("the stored settings are not of this switch".to_owned());
            return Ok(found);
        }
        found.saved_by_newer = is_older(status.running_version(), saved_by);
        let now = self.snapshot().await?;
        let differences = saved.compare(&now);
        found.is_lost = saved.is_lost(&now, status.flash.unsaved.as_ref());
        if found.is_lost {
            let first_login = self.system().await?.first_login;
            let is_default = [first_login, self.has_default_password()].contains(&Some(true));
            let signs = factory_signs(saved, &now, is_default);
            found.problems = lost_settings(status, ways, found.saved_by_newer, &signs);
        } else if !differences.is_empty() {
            found.notes.push(
                "no setting got lost: what differs is what this tool changed, or what this version has more than the one \
                 that saved"
                    .to_owned(),
            );
        }
        found.differences = Some(differences);
        Ok(found)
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
        if memory.is_way_back(other, &partitions) {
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
        let other = partition.other();
        memory.failed = match memory.is_failure_certain() {
            true => Some(Image::of(other, &partitions)),
            false => memory.failed.filter(|failed| failed.partition != partition),
        };
        memory.foreign = None;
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
    use super::super::state::tests::{at, partition, ready, said, upgrade, write_record};
    use super::*;
    use crate::flash::Unfinished;
    use crate::store::Unsaved;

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
        // Going back to an older one has risks.
        let mut newer = ready();
        newer.version = Some("v1.00.17".to_owned());
        newer.partitions.active = Some(PartitionId::Two);
        newer.partitions.second = partition("1.00.17");
        let back = plan(PartitionId::One, newer.clone());
        assert!(back.is_possible() && back.risks[0].contains("1.00.16 IS OLDER than the 1.00.17"));
        assert!(plan(PartitionId::Two, newer.clone()).risks.is_empty());
        // One that is not known is not older.
        newer.partitions.first.version = Some("new".to_owned());
        assert!(plan(PartitionId::One, newer).risks.is_empty());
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

    /// With an older version, it is lost with the restart, as it should be.
    #[test]
    fn a_change_that_did_not_end_only_bars_the_newer_version() {
        let mut status = ready();
        status.flash.unfinished = Some(Unfinished {
            changes: Unsaved::default(),
            running: false,
        });
        let refused = plan(PartitionId::Two, status.clone());
        let text = refused.problems[0].to_string();
        assert!(
            text.contains("`unfinished accept --yes -s switch`"),
            "{text}"
        );
        // That is told with the way back.
        status.partitions.second = partition("1.00.15");
        status.memory.ran = Some(Image::of(PartitionId::Two, &status.partitions));
        for (saved, told) in [("1.00.15", true), ("1.00.16", false)] {
            let ways = Ways::new(&status, Version::parse(saved));
            assert_eq!((ways.back, ways.older), (None, None));
            let mut notes = ways.notes.iter();
            let is_told = notes.any(|note| note.contains("2 is the way back, and cannot be"));
            assert_eq!(is_told, told, "{saved}: {ways:?}");
        }
        // Nor is it called that while the switch does not say what goes on.
        status.upgrade = Told::DoesNotSay("x".to_owned());
        for (saved, told) in [("1.00.15", true), ("1.00.16", false)] {
            let ways = Ways::new(&status, Version::parse(saved));
            assert_eq!(ways.notes.len(), usize::from(told), "{saved}: {ways:?}");
        }
        status.upgrade = ready().upgrade;
        status.flash.saved_firmware = Some("v1.00.17".to_owned());
        assert!(plan(PartitionId::Two, status).is_possible());
    }

    /// The way back from an older version can be chosen already.
    #[test]
    fn a_way_back_that_is_chosen_is_one_unless_a_restart_is_dangerous() {
        let (one, two) = (PartitionId::One, PartitionId::Two);
        let mut status = ready();
        status.version = Some("v1.00.14".to_owned());
        status.partitions.second = partition("1.00.14");
        status.memory.trusted = Some(Image::of(two, &status.partitions));
        status.memory.ran = Some(Image::of(one, &status.partitions));
        let ways = |status: &FirmwareStatus| Ways::new(status, Version::parse("1.00.16"));
        // As the versions tell.
        assert_eq!(status.shown(), Some(two));
        assert_eq!(ways(&status).back, Some(one));
        // As this tool knows, if they do not.
        let mut foreign = said("Idle, not finished", status.unix_time - 100);
        status.memory.foreign = Some(foreign.clone());
        assert_eq!(status.shown(), None);
        assert_eq!(ways(&status).back, None);
        status.memory.activated = Some(ActivationRecord {
            partition: one,
            before: two,
            event: Event::at(at(status.unix_time - 200, 1000)),
            seen: true,
        });
        assert_eq!(ways(&status).back, Some(one));
        // Not if nothing may be restarted.
        foreign.said = "Upgrade Fail, not finished".to_owned();
        status.memory.foreign = Some(foreign);
        assert!(status.danger().is_some());
        assert_eq!(ways(&status).back, None);
        // Nor is anything called that while this tool writes, whatever the switch says.
        let mut status = ready();
        status.memory.ran = Some(Image::of(two, &status.partitions));
        status.upgrade = Told::DoesNotSay("x".to_owned());
        assert_eq!(ways(&status).notes.len(), 1);
        status.memory.writing = Some(write_record(one, 5));
        assert!(ways(&status).notes.is_empty());
    }

    /// What has the settings is the version that saved them, if it is not the one that lost them.
    #[test]
    fn ways_out_are_told_apart() {
        let two = PartitionId::Two;
        let ways = |running: &str, second: &str, saved: Option<&str>| {
            let mut status = ready();
            status.version = Some(format!("v{running}"));
            status.partitions.first = partition(running);
            status.partitions.second = partition(second);
            status.memory.ran = Some(Image::of(two, &status.partitions));
            let ways = Ways::new(&status, saved.and_then(Version::parse));
            assert!(
                ways.problems.is_empty() && ways.notes.is_empty(),
                "{ways:?}"
            );
            (ways.back, ways.older, ways.has_settings)
        };
        for (running, second, saved, wanted) in [
            // An upgrade, before and after something was saved with it.
            (
                "1.00.17",
                "1.00.16",
                Some("1.00.16"),
                (Some(two), None, true),
            ),
            (
                "1.00.17",
                "1.00.16",
                Some("1.00.17"),
                (None, Some(two), false),
            ),
            // An older version, and after it.
            (
                "1.00.14",
                "1.00.16",
                Some("1.00.16"),
                (Some(two), None, true),
            ),
            (
                "1.00.16",
                "1.00.14",
                Some("1.00.16"),
                (None, Some(two), false),
            ),
            (
                "1.00.14",
                "1.00.15",
                Some("1.00.16"),
                (None, Some(two), false),
            ),
            // Nothing was saved with the ones in between.
            (
                "1.00.17",
                "1.00.16",
                Some("1.00.15"),
                (Some(two), None, true),
            ),
            (
                "1.00.16",
                "1.00.17",
                Some("1.00.15"),
                (Some(two), None, false),
            ),
            (
                "1.00.14",
                "1.00.17",
                Some("1.00.16"),
                (Some(two), None, true),
            ),
            // A newer one that was left.
            (
                "1.00.16",
                "1.00.17",
                Some("1.00.16"),
                (Some(two), None, false),
            ),
            // The same.
            (
                "1.00.16",
                "1.00.16",
                Some("1.00.16"),
                (Some(two), None, false),
            ),
            ("1.00.16", "1.00.14", None, (Some(two), None, true)),
        ] {
            assert_eq!(
                ways(running, second, saved),
                wanted,
                "{running} {second} {saved:?}"
            );
        }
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
