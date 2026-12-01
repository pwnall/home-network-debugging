//! What is known about the firmware of a switch, and what that means for an installation.

use serde::Serialize;
use serde_json::Value;

use super::memory::{FirmwareMemory, Moment};
use super::partition::{PartitionId, Partitions};
use super::problem::{Problem, ProblemKind};
use super::version::Version;
use crate::api::Request;
use crate::area::Area;
use crate::client::{Identity, MODEL, Switch};
use crate::error::{Error, Result};
use crate::flash::FlashStatus;
use crate::json::{Lenient, one_line};
use crate::mac::Mac;
use crate::status::{Load, SystemInfo};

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

/// What the switch says about writing firmware.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpgradeStatus {
    /// Whether it says that it is done. That stays so until the next start, so it can be about an earlier write.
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
        self.finished == Some(false) && self.status.as_deref() == Some(IDLE)
    }

    /// What failed.
    #[must_use]
    pub fn failure(&self) -> Option<&str> {
        let status = self.status.as_deref()?;
        let lower = status.to_ascii_lowercase();
        ["fail", "error"]
            .iter()
            .any(|word| lower.contains(word))
            .then_some(status)
    }

    /// Whether it says in both ways that it is done. The web page only looks at one of them.
    #[must_use]
    pub fn is_success(&self) -> bool {
        self.finished == Some(true)
            && self
                .status
                .as_deref()
                .is_some_and(|status| DONE.iter().any(|done| status.eq_ignore_ascii_case(done)))
    }

    /// Whether a write is over, for better or worse.
    #[must_use]
    pub fn is_over(&self) -> bool {
        !self.is_working() && (self.finished == Some(true) || self.failure().is_some())
    }

    /// Whether the switch is at it, or may be. Only its text counts: that it is finished may be about an earlier write. A
    /// text that is not known, or missing, is none that says that nothing goes on.
    #[must_use]
    pub fn is_working(&self) -> bool {
        let is_quiet = self.status.as_deref() == Some(IDLE);
        !is_quiet && !self.is_success() && self.failure().is_none()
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
        let says_nothing = self
            .message
            .as_deref()
            .is_none_or(|message| message.eq_ignore_ascii_case("ok"));
        self.code == 0 && self.percent == Some(0) && says_nothing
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
    /// Whether firmware is being written. `None` if the switch does not tell.
    pub upgrade: Option<UpgradeStatus>,
    /// Whether a file is being uploaded. `None` if the switch does not tell.
    pub upload: Option<UploadStatus>,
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

    /// The partition from which the switch probably started: the active one, if nothing that is known speaks against it.
    ///
    /// The switch does not tell. What it calls active is probably the one for the next start, which was the one for this
    /// start if nobody chose another one since. See [`FirmwareStatus::runs_from`].
    ///
    /// # Errors
    ///
    /// Why that cannot be told.
    pub fn started_from(&self) -> Result<PartitionId, String> {
        let active = self
            .partitions
            .active
            .ok_or("the switch does not say which partition is active")?;
        if self.uptime_s.is_none() {
            return Err("the switch does not say how long it is up".to_owned());
        }
        if let Some(writing) = &self.memory.writing {
            return Err(format!(
                "partition {} may be being written",
                writing.partition
            ));
        }
        let restart = format!("Restart it first: {}", self.command("restart --yes"));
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
        let running = self
            .running_version()
            .ok_or("the version that runs is not understood")?;
        let shown = self
            .partitions
            .get(active)
            .parsed_version()
            .ok_or_else(|| format!("the version of partition {active} is not understood"))?;
        if running == shown {
            Ok(active)
        } else {
            Err(format!(
                "the switch runs version {running}, and partition {active}, which is active, has {shown}. Either \
                 somebody chose or wrote a partition since the last start, or the switch could not start from that one"
            ))
        }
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

    /// Whether this tool made the last start, and the active partition was that before and after it.
    ///
    /// # Errors
    ///
    /// What is not known then.
    pub(super) fn saw_start(&self, active: PartitionId) -> Result<(), String> {
        let started = self.memory.started.as_ref().zip(self.moment());
        let seen = started.is_some_and(|(started, now)| {
            started.partition == active && now.is_same_start(started.when)
        });
        if seen {
            return Ok(());
        }
        Err(format!(
            "this tool did not make the last start, or a clock jumped since, so somebody may have chosen partition {active} \
             after it. If that one is to run, let this tool make a start: {}",
            self.command("restart --yes")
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
        let Some(trusted) = &self.memory.trusted else {
            return Err(format!(
                "{same}. Let this tool make a start: {}",
                self.command("restart --yes")
            ));
        };
        let partition = trusted.partition;
        if partition != active {
            return Err(format!(
                "{same}, and partition {active}, which is active, is not known to start. If it does not, partition \
                 {partition} may run. For certainty, choose that one again ({}), and then {}",
                self.command(&format!("firmware activate {partition}")),
                self.command("restart --yes")
            ));
        }
        if !trusted.is_in(&self.partitions) {
            return Err(format!(
                "{same}, and partition {active}, which is active, is not what it was: {}. Somebody else wrote it, so it is \
                 not known to start",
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

    /// Whether the partition that an installation would write is known to have nothing that could be lost.
    fn target_is_bad(&self) -> bool {
        let written = self.memory.written.as_ref();
        written.is_some_and(|written| {
            self.target() == Some(written.partition) && written.bad_end().is_some()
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

    /// Checks whether somebody is at it already.
    fn check_busy(&self, problems: &mut Vec<Problem>) {
        let mut problem = |text: String| problems.push(Problem::new(ProblemKind::Busy, text));
        match &self.upgrade {
            Some(status) if status.is_idle() => {}
            Some(status) if status.is_working() => problem(format!(
                "the switch says that it is writing firmware: {status}"
            )),
            Some(status) => problem(format!(
                "the switch still has the end of an earlier write ({status}), which could be taken for the end of the \
                 next one. Restart the switch first"
            )),
            None => problem("the switch does not say whether it is writing firmware".to_owned()),
        }
        match &self.upload {
            Some(status) if status.is_idle() => {}
            Some(status) => problem(format!(
                "the switch says that a file is being uploaded ({status}). Close its web page everywhere. If it goes \
                 on saying that, restart the switch"
            )),
            None => {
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
        let switch = self.recognize().await?;
        self.settle_write(None).await?;
        let memory = self.firmware_memory().await?;
        let system = self.system().await?;
        let unix_time = crate::unix_time();
        let board = self.read_value(Area::Board).await?;
        let mut unread = Vec::new();
        let mut note = |error: Error| unread.push(error.chain());
        let memory_percent = match self.load().await {
            Ok(load) => used(&load),
            Err(error) => {
                note(error);
                None
            }
        };
        let upgrade = match self.upgrade_status().await {
            Ok(status) => Some(status),
            Err(error) => {
                note(error);
                None
            }
        };
        let upload = match self.upload_status().await {
            Ok(status) => Some(status),
            Err(error) => {
                note(error);
                None
            }
        };
        Ok(FirmwareStatus {
            version: system.firmware,
            hardware: system.hardware,
            uptime_s: system.uptime_s,
            flash_type: board.text("flashType"),
            partition_count: board.number("fwPartitionNo"),
            memory_percent,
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

    /// What this tool remembers about the firmware of this switch, after noting a restart that it shows. Only reads.
    pub(crate) async fn firmware_memory(&mut self) -> Result<FirmwareMemory> {
        let mac = self.identity().await?.mac;
        let (Some(store), Some(mac)) = (self.store().cloned(), mac) else {
            return Ok(FirmwareMemory::default());
        };
        let mut memory = store.load()?.firmware_of(mac);
        if !memory.waits() {
            return Ok(memory);
        }
        let system = self.system().await?;
        let Some(now) = moment(&system) else {
            return Ok(memory);
        };
        if memory.note_restart(now, system.clock_is_set()) {
            self.change_firmware_memory(mac, |memory| {
                memory.note_restart(now, system.clock_is_set());
            })?;
        }
        Ok(memory)
    }

    /// Changes what is remembered about the firmware of this switch. It is on the disk afterwards.
    pub(crate) fn change_firmware_memory(
        &self,
        mac: Mac,
        change: impl FnOnce(&mut FirmwareMemory),
    ) -> Result<()> {
        let Some(store) = self.store() else {
            return Ok(());
        };
        store.update_safely(|memory| {
            let firmware = memory.firmware.entry(mac).or_default();
            change(firmware);
            if firmware.is_empty() {
                memory.firmware.remove(&mac);
            }
        })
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
    use crate::firmware::memory::{
        ActivationRecord, StartRecord, TrustedPartition, VerificationRecord, WriteEnd, WriteRecord,
    };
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
                when: at(NOW - 4 * 86400 + 100, 100),
            }),
            trusted: Some(TrustedPartition {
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
            upgrade: Some(UpgradeStatus {
                finished: Some(false),
                status: Some(IDLE.to_owned()),
            }),
            upload: Some(UploadStatus {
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
                since_saved: Some(Differences::default()),
            },
            way: None,
            unix_time: NOW,
        }
    }

    pub fn write_record(partition: PartitionId, unix_time: u64) -> WriteRecord {
        WriteRecord {
            mac: Mac::new([2, 0, 0, 0, 0, 1]),
            partition,
            version: Version::parse("1.00.17").unwrap(),
            sha256: String::new(),
            when: at(unix_time, 1000),
            restarted: false,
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
            when: at(NOW - 5 * 86400, 1000),
            restarted: false,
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
                "being written",
                Box::new(|s| s.memory.writing = Some(write_record(PartitionId::Two, 5))),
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
        status.memory.written = Some(WriteRecord {
            restarted: true,
            ..write_record(PartitionId::Two, NOW - 5 * 86400)
        });
        status.memory.activated = Some(ActivationRecord {
            restarted: true,
            ..activation()
        });
        assert_eq!(kinds(&status), []);
        // What is wrong can be told to a person, with the switch that it is about.
        status.memory.started = None;
        let why = status.runs_from().unwrap_err();
        assert!(why.contains("`restart --yes -s switch`"), "{why}");
        status.partitions.active = Some(two);
        let why = status.runs_from().unwrap_err();
        assert!(why.contains("`firmware activate 1 -s switch`"), "{why}");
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
        status.memory.started.as_mut().unwrap().when = at(NOW - 2 * 86400 + 100, 100);
        assert_eq!(kinds(&status), [ProblemKind::TooEarly]);
        // Something that was not written well is no way back.
        let mut record = write_record(PartitionId::One, NOW - 3 * 86400);
        record.restarted = true;
        for (end, problems) in [
            (WriteEnd::Good, &[ProblemKind::TooEarly][..]),
            (WriteEnd::Restarted, &[]),
        ] {
            record.end = Some(end);
            status.memory.written = Some(record.clone());
            assert_eq!(kinds(&status), problems);
        }
        status.memory.written = None;
        // Another start than the one that was good, or something else in a partition.
        status.uptime_s = Some(4 * 86400);
        status.memory.started.as_mut().unwrap().when = at(NOW - 4 * 86400 + 100, 100);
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
        let upgrade = |finished, status: &str| {
            Some(UpgradeStatus {
                finished,
                status: Some(status.to_owned()),
            })
        };
        let upload = |code, percent, message: Option<&str>| {
            Some(UploadStatus {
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
            (busy, Box::new(move |s| s.upgrade = None)),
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
            (busy, Box::new(move |s| s.upload = None)),
            (busy, Box::new(move |s| s.upload = upload(0, Some(5), None))),
            (busy, Box::new(move |s| s.upload = upload(0, None, None))),
            (busy, Box::new(move |s| s.upload = upload(1, Some(0), None))),
            (
                busy,
                Box::new(move |s| s.upload = upload(0, Some(0), Some("Before Firmware Upgrade"))),
            ),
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
        assert!(idle.is_idle() && !idle.is_working() && !idle.is_over());
        let done = status(json!(true), json!("Upgrade Finish"));
        assert!(done.is_success() && done.is_over() && !done.is_working());
        for text in ["Download Fail", "Firmware Check Fail", "Image Write Error"] {
            for finished in [false, true] {
                let failed = status(json!(finished), json!(text));
                assert_eq!(failed.failure(), Some(text));
                assert!(failed.is_over() && !failed.is_success() && !failed.is_working());
            }
        }
        // The page would take this for a success.
        let odd = status(json!(true), json!("None"));
        assert!(!odd.is_success() && odd.is_over() && !odd.is_working());
        for text in ["Downloading", "Firmware Check", "Upgrade Success"] {
            let working = status(json!(false), json!(text));
            assert!(working.is_working() && !working.is_success(), "{text}");
        }
        // That it is finished is still there from an earlier write. A text that is not known can be anything.
        for text in ["Image Erasing", "Image Writing", "Downloading", "", "new"] {
            for finished in [json!(true), json!(false), json!(null)] {
                let working = status(finished, json!(text));
                assert!(working.is_working(), "{text}");
                assert!(!working.is_over() && !working.is_idle() && !working.is_success());
            }
        }
        let unknown = status(json!(null), json!(null));
        assert!(!unknown.is_idle() && unknown.is_working() && !unknown.is_over());
        assert!(UpgradeStatus::parse(&json!({})).is_err());
    }
}
