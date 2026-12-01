//! Installing firmware.
//!
//! 1. Everything is checked that can be checked by reading: the file, the switch, its settings, the way to it, and that
//!    the partition to be written is neither the one that runs nor the one for the next start.
//! 2. The flash and the settings are stored here.
//! 3. The switch has to be as it was, and nobody else may be at it: an upload deletes what a write by somebody else reads.
//! 4. The file goes into the memory of the switch, which unpacks it and tells its version. Until here, nothing is written,
//!    and whatever goes wrong, the switch is told to forget about the file.
//! 5. The switch has to be as it was, once more. However long all of this took, it may have started from the other
//!    partition in the meantime, and look the same.
//! 6. What is about to happen is written down, and the switch is told to write, if it still holds the file, and if nobody
//!    said to stop. Nothing that could take long comes between these looks and that. From here on, nothing stops this.
//! 7. The switch is asked until it says how that ended. See [`super::follow`].
//! 8. Both partitions are read again.
//!
//! The switch is never restarted, and the partition is not chosen for the next start. These are steps of their own.
//!
//! What the switch shows afterwards is from the file that was uploaded, or from the first 100 bytes of the partition. The
//! programs that write do not notice when that fails. So only a start from the partition can tell whether it is good, and
//! that is why the other one must stay as it is.

use std::future::Future;
use std::time::Duration;

use serde::Serialize;
use tokio::time::{Instant, sleep};

use super::follow::{Began, End, LEAST_LOOKS, LOOKS, Sending};
use super::inspect::{AllowedVersions, Inspection};
use super::memory::{Event, FirmwareMemory, Image, Moment, SaidRecord, WriteEnd, WriteRecord};
use super::older::{Place, older_risks};
use super::partition::{Partition, PartitionId, Partitions};
use super::problem::{Problem, ProblemKind};
use super::state::{FirmwareStatus, Told, command_for, moment};
use super::version::{Version, is_older};
use crate::age::Since;
use crate::api::Request;
use crate::archive;
use crate::client::{Identity, Sent, Switch};
use crate::error::{Error, Result};
use crate::json::{Lenient, one_line};
use crate::mac::Mac;
use crate::settings::{Snapshot, Stop};
use crate::store::{Store, WriterLock};

/// What to do while somebody else writes.
const HANDS_OFF: &str = "Do not restart the switch, do not pull its plug, and do not touch its web page until that is over";

/// For how many seconds firmware has to be in another switch, and to be good there, before it is written to this one.
const APART: u64 = 2 * 86400;

/// Another switch of the configuration.
#[derive(Debug, Clone)]
pub struct OtherSwitch {
    /// What the configuration calls it.
    pub key: String,
    /// Where things about it are remembered.
    pub store: Store,
    /// Its Ethernet address, if the configuration has it.
    pub mac: Option<Mac>,
}

impl OtherSwitch {
    /// Its Ethernet address, if it is known.
    ///
    /// # Errors
    ///
    /// When the memory cannot be read.
    pub fn known_mac(&self) -> Result<Option<Mac>> {
        match self.mac {
            Some(mac) => Ok(Some(mac)),
            None => Ok(self.store.load()?.mac),
        }
    }

    /// What this tool remembers about its firmware. If it is not known which switch it is, it can be any but `this`. What was
    /// done to another one, that it replaced, does not count.
    ///
    /// # Errors
    ///
    /// When the memory cannot be read.
    pub fn firmware(&self, this: Option<Mac>) -> Result<Vec<FirmwareMemory>> {
        let mut all = match self.known_mac()? {
            Some(mac) => [(mac, self.store.firmware_of(mac)?)].into(),
            None => self.store.all_firmware()?,
        };
        if let Some(this) = this {
            all.remove(&this);
        }
        Ok(all.into_values().collect())
    }
}

/// How to install firmware.
#[derive(Debug, Clone, Default)]
pub struct InstallOptions {
    /// Versions that are installed although they are not newer than the one that runs.
    pub allowed: AllowedVersions,
    /// Stops before anything is written: uploads the file, has the switch check it, and has the switch forget it.
    pub upload_only: bool,
    /// The other switches. They must not get new firmware at the same time.
    pub others: Vec<OtherSwitch>,
}

/// What an installation would do, and what speaks against it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct InstallPlan {
    /// The switch.
    pub switch: Identity,
    /// The version of the file.
    pub version: Option<Version>,
    /// The SHA-256 of the file for the switch.
    pub sha256: Option<String>,
    /// The partition that would be written.
    pub partition: Option<PartitionId>,
    /// What the switch should show for it afterwards.
    pub expected: Option<Partition>,
    /// Whether nothing is written.
    pub upload_only: bool,
    /// What speaks against it. Nothing is sent then.
    pub problems: Vec<Problem>,
    /// What can go wrong because the file is older than what is there.
    pub risks: Vec<String>,
    /// What a person should know before confirming.
    pub notes: Vec<String>,
    /// What is known about the switch.
    pub status: FirmwareStatus,
}

/// What is needed to write.
#[derive(Debug, Clone)]
struct Job {
    partition: PartitionId,
    version: Version,
    sha256: String,
    expected: Partition,
    when: Moment,
}

impl InstallPlan {
    /// `others` is what speaks against it because of other switches.
    fn new(
        file: &Inspection,
        status: FirmwareStatus,
        options: &InstallOptions,
        others: Vec<Problem>,
        remembers: bool,
    ) -> Self {
        let mut problems = file.problems.clone();
        problems.extend(file.origin());
        problems.extend(status.compare(file, options.allowed));
        problems.extend(status.obstacles());
        problems.extend(others);
        if !remembers {
            problems.push(Problem::new(
                ProblemKind::Way,
                "there is no memory, so a write could not be noted for other runs",
            ));
        }
        let partition = status.target();
        let version = file.contents.version;
        let newest = status.newest();
        let mut risks = older_risks(version, newest);
        let mut notes = file.notes.clone();
        if let Some(partition) = partition {
            let old = status.partitions.get(partition);
            notes.push(format!("partition {partition} has {old}, which is lost"));
            // After trying an older version, the one from before counts as newer, and would be written over itself.
            if version == old.parsed_version()
                && is_older(status.running_version(), version)
                && status.memory.is_way_back(partition, &status.partitions)
            {
                notes.push(format!(
                    "partition {partition} has that version already, and is known to start. To go back to it, nothing has to \
                     be written: {}",
                    status.command(&format!("firmware activate {partition} --yes --i-know"))
                ));
            }
            // Whatever runs. Not if it was told already.
            let is_told = newest.is_some_and(|it| it.place == Place::Partition(partition));
            if !is_told && is_older(version, old.parsed_version()) {
                risks.push(format!(
                    "the file is older than what partition {partition} has, too: {old}, which is lost"
                ));
            }
            notes.push(format!(
                "partition {} runs, is for the next start, and stays as it is. If it did not, there would be no way \
                 back",
                partition.other()
            ));
            if !options.upload_only
                && file
                    .contents
                    .kernel
                    .as_ref()
                    .map(Partition::expected)
                    .as_ref()
                    == Some(old)
            {
                notes.push(
                    "the switch shows the same before and after, so it cannot be told from that whether anything was \
                     written"
                        .to_owned(),
                );
            }
        }
        notes.push(
            "the switch is not restarted, and the partition is not chosen for the next start. At the end, it is told how"
                .to_owned(),
        );
        Self {
            switch: status.switch.clone(),
            version,
            sha256: file.imag_sha256.clone(),
            partition,
            expected: file.contents.kernel.as_ref().map(Partition::expected),
            upload_only: options.upload_only,
            problems,
            risks,
            notes,
            status,
        }
    }

    /// Whether nothing speaks against it.
    #[must_use]
    pub fn is_possible(&self) -> bool {
        self.job().is_ok()
    }

    /// What is needed to write, or why nothing is written.
    fn job(&self) -> Result<Job> {
        if !self.problems.is_empty() {
            return Err(refused(&self.problems));
        }
        match (
            self.partition,
            self.version,
            &self.sha256,
            &self.expected,
            self.status.moment(),
        ) {
            // Also checked here, whatever was checked before.
            (Some(partition), Some(version), Some(sha256), Some(expected), Some(when))
                if self.status.partitions.active == Some(partition.other()) =>
            {
                Ok(Job {
                    partition,
                    version,
                    sha256: sha256.clone(),
                    expected: expected.clone(),
                    when,
                })
            }
            _ => Err(Error::FirmwareRefused {
                problems: vec!["not all that is needed is known".to_owned()],
            }),
        }
    }
}

pub(super) fn refused(problems: &[Problem]) -> Error {
    Error::FirmwareRefused {
        problems: problems.iter().map(ToString::to_string).collect(),
    }
}

/// What speaks against an installation into a switch because of other ones.
fn others_too_close(
    options: &InstallOptions,
    this: Option<Mac>,
    version: Option<Version>,
) -> Vec<Problem> {
    let now = crate::unix_time();
    let mut problems = Vec::new();
    for other in &options.others {
        match other.firmware(this) {
            Ok(memories) => problems.extend(
                memories
                    .iter()
                    .filter_map(|memory| too_close(&other.key, memory, version, now)),
            ),
            Err(error) => problems.push(Problem::new(
                ProblemKind::TooEarly,
                format!(
                    "it is not known what was done to {}: {}",
                    other.key,
                    error.chain()
                ),
            )),
        }
    }
    problems
}

/// Whether another switch is at it, or got firmware that did not show yet that it is good.
fn too_close(
    key: &str,
    memory: &FirmwareMemory,
    version: Option<Version>,
    now: u64,
) -> Option<Problem> {
    let problem = |text| Some(Problem::new(ProblemKind::TooEarly, text));
    if let Some(writing) = &memory.writing {
        return problem(format!(
            "firmware may be being written to partition {} of {key}. See {}",
            writing.partition,
            command_for(key, "firmware status")
        ));
    }
    let written = memory.written.as_ref()?;
    let hours = now.saturating_sub(written.event.when.unix_time) / 3600;
    if hours < APART / 3600 {
        return problem(format!(
            "{key} got firmware {hours} hours ago. Wait for two days, so that it shows there what is wrong with it"
        ));
    }
    let verify = command_for(key, "firmware verify");
    let Some(good) = &memory.verified else {
        return problem(format!(
            "{key} got version {}, and nobody looked whether all is good since. See {verify}",
            written.version
        ));
    };
    if version == Some(written.version) && good.version != written.version {
        return problem(format!(
            "{key} got version {} as well, and does not run it. It has to hold there first",
            written.version
        ));
    }
    if good.good_for() < APART {
        return problem(format!(
            "{key} was good for {} hours with version {} when somebody looked last. It has to be up and good for two \
             days, after a first look right after the start. See {verify}",
            good.good_for() / 3600,
            good.version
        ));
    }
    None
}

/// What is stored before anything is sent.
#[derive(Debug, Clone)]
pub struct FirmwareBackup {
    /// The contents of the flash, as the switch packs them. They have the password.
    pub flash: Vec<u8>,
    /// The settings.
    pub settings: Snapshot,
    /// What was known about the firmware.
    pub status: FirmwareStatus,
}

/// What came of an installation.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Installed {
    /// The switch.
    pub switch: Identity,
    /// The version.
    pub version: Version,
    /// The partition.
    pub partition: PartitionId,
    /// Whether it was written. It is not if that was not asked for.
    pub written: bool,
    /// The partitions now.
    pub partitions: Partitions,
    /// The partition for the next start, if that is another one than before. Nobody asked for that.
    pub active_moved_to: Option<PartitionId>,
    /// What a person should know.
    pub notes: Vec<String>,
}

/// What is needed to write, after the switch checked the file.
struct Writer {
    held: Held,
    left: Left,
    /// Another session, which follows the write.
    watcher: Switch,
    /// The uptime that this one saw.
    uptime: Option<u64>,
}

/// What is left of an upload.
struct Left {
    /// What the switch has to be told.
    requests: Vec<Request>,
}

/// A file that the switch holds.
struct Held {
    /// Since when.
    since: Since,
    /// What the switch showed about its uptime then.
    when: Moment,
}

/// What is known after looking for a write that another run began.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Watched {
    /// It ended well.
    Ended(Box<Installed>),
    /// This tool remembers none, and the switch does not say that anything goes on.
    Nothing {
        /// What it says.
        said: String,
    },
    /// Somebody else's is over. How it ended, and which partition it was about, is not known.
    OthersEnded {
        /// What the switch said last.
        said: String,
    },
    /// The switch said the same for so long that nothing can be going on. That is remembered until it restarts.
    LeftOver {
        /// What it says.
        said: String,
    },
}

/// What the switch shows after a write, or after a start.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Found {
    pub(super) partitions: Partitions,
    pub(super) version: Option<String>,
    pub(super) when: Option<Moment>,
}

impl Found {
    /// What is wrong, other than the partition for the next start.
    fn wrong(&self, record: &WriteRecord, running: Option<&str>) -> Vec<String> {
        let mut wrong = Vec::new();
        let partition = record.partition;
        let shown = self.partitions.get(partition);
        if *shown != record.expected {
            let before = record.before.get(partition);
            let as_before = if shown == before { ", as before" } else { "" };
            wrong.push(format!(
                "the switch shows {shown} for partition {partition}{as_before}, and not {}",
                record.expected
            ));
        }
        if self.partitions.active.is_none() {
            wrong.push(
                "the switch does not say any more which partition the next start is from"
                    .to_owned(),
            );
        }
        if let Some(running) = running.filter(|running| Some(*running) != self.version.as_deref()) {
            wrong.push(format!(
                "the switch ran {}, and says that it runs {} now",
                one_line(running),
                one_line(self.version.as_deref().unwrap_or("nothing"))
            ));
        }
        wrong
    }

    /// That the other partition changed, which is worse than anything else: it was the way back.
    fn other_changed(&self, record: &WriteRecord) -> Option<String> {
        let other = record.partition.other();
        let (old, now) = (record.before.get(other), self.partitions.get(other));
        (old != now).then(|| {
            format!(
                "PARTITION {other} CHANGED, WHICH WAS NOT TO BE WRITTEN: it had {old}, and has {now}"
            )
        })
    }

    /// The partition for the next start, if it is another one than before.
    fn moved_to(&self, record: &WriteRecord) -> Option<PartitionId> {
        self.partitions
            .active
            .filter(|active| record.before.active != Some(*active))
    }
}

/// What to do after a write to a switch that did not end well.
fn advice(key: &str, record: &WriteRecord, end: &WriteEnd, found: Option<&Found>) -> String {
    let (partition, other) = (record.partition, record.partition.other());
    if matches!(end, WriteEnd::OtherChanged(_)) {
        return "DO NOT RESTART THE SWITCH, AND DO NOT PULL ITS PLUG. Neither partition is known to start now. What runs, \
                runs from the memory, and may be all that is left. Keep it running, change nothing, and get help. This \
                tool refuses to restart it"
            .to_owned();
    }
    let active = found.and_then(|found| found.partitions.active);
    let status = command_for(key, "firmware status");
    let restart = command_for(key, "restart --yes");
    if active == Some(partition) {
        let activate = command_for(key, &format!("firmware activate {other} --yes --i-know"));
        return format!(
            "THE NEXT START WOULD BE FROM PARTITION {partition}, which need not be good. Before anything restarts the \
             switch, choose the other one: {activate}. Do not pull the plug until then"
        );
    }
    match active {
        Some(active) => format!(
            "The next start is from partition {active}. Do not choose partition {partition} (`firmware activate`) until \
             it was written again. The switch has to be restarted before that: {restart}"
        ),
        None => format!(
            "IT IS NOT KNOWN WHICH PARTITION THE NEXT START IS FROM. It should be {other}. {status} tells. Do not restart \
             the switch, and do not pull its plug until it is known. Do not choose partition {partition} (`firmware \
             activate`) until it was written again"
        ),
    }
}

impl Switch {
    /// Finds out what an installation would do, and what speaks against it. Only reads.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read, or is another one than before. That something speaks against it is not an error.
    pub async fn plan_install(
        &mut self,
        file: &Inspection,
        options: &InstallOptions,
    ) -> Result<InstallPlan> {
        let status = self.firmware_status().await?;
        let others = others_too_close(options, status.switch.mac, file.contents.version);
        let remembers = self.store().is_some();
        Ok(InstallPlan::new(file, status, options, others, remembers))
    }

    /// Writes firmware to the partition that does not run.
    ///
    /// `keep` has to store what it gets, before anything is sent. `stop` ends the work before the switch is told to write.
    /// After that, it has no effect. `progress` is told what is going on, and must not panic.
    ///
    /// # Errors
    ///
    /// [`Error::FirmwareRefused`] if something speaks against it, and [`Error::FirmwareNotWritten`] if something went wrong
    /// before the switch was told to write. [`Error::FirmwareWrite`] means that the partition may be anything.
    /// [`Error::FirmwareWriting`] means that the switch may still be at it. Until the end is known, this library does not
    /// change anything in the switch.
    pub async fn install(
        &mut self,
        file: &Inspection,
        options: &InstallOptions,
        keep: impl FnOnce(&FirmwareBackup) -> Result<(), String>,
        stop: impl Future<Output = ()>,
        mut progress: impl FnMut(&str),
    ) -> Result<Installed> {
        let mut stop = Stop::new(stop);
        let _all = self.store().map(Store::lock_firmware).transpose()?;
        let _lock = self.begin_writing().await?;
        let plan = self.plan_install(file, options).await?;
        let job = plan.job()?;
        progress(&format!(
            "version {} for partition {} of {}, which runs partition {}",
            job.version,
            job.partition,
            plan.switch,
            job.partition.other()
        ));
        // While it can still be stopped.
        plan.risks.iter().for_each(|risk| progress(risk));
        // Another session, which is asked while the request to write is open. First, so that a login that fails does so
        // now.
        let mut watcher = self.sibling(self.route().clone(), self.login().cloned())?;
        watcher.recognize().await?;
        // As the watcher sees it: it has no memory, and takes what the switch shows.
        let uptime = watcher.system().await?.uptime_s;
        progress("downloading the contents of the flash");
        let backup = self.firmware_backup(&plan.status).await?;
        keep(&backup).map_err(|why| Error::FirmwareRefused {
            problems: vec![format!("the backup could not be stored: {why}")],
        })?;
        let mut left = Left {
            requests: Vec::new(),
        };
        let prepared = self
            .prepare(file, &plan, &job, &mut left, &mut stop, &mut progress)
            .await;
        let held = match prepared {
            Ok(held) => held,
            Err(error) => return Err(self.give_up(left, &error, &mut progress).await),
        };
        if options.upload_only {
            progress("having the switch forget the file");
            let note = self
                .clean_up(left)
                .await
                .map_err(|left| Error::FirmwareNotWritten {
                    why: "that was only tried, and the switch took the file".to_owned(),
                    left,
                })?;
            return Ok(Installed {
                switch: plan.switch,
                version: job.version,
                partition: job.partition,
                written: false,
                partitions: plan.status.partitions,
                active_moved_to: None,
                notes: vec![note],
            });
        }
        let close = others_too_close(options, plan.switch.mac, Some(job.version));
        if !close.is_empty() {
            let error = refused(&close);
            return Err(self.give_up(left, &error, &mut progress).await);
        }
        let writer = Writer {
            held,
            left,
            watcher,
            uptime,
        };
        self.write(&plan, job, writer, &mut stop, &mut progress)
            .await
    }

    /// Reads what is stored before an installation.
    async fn firmware_backup(&mut self, status: &FirmwareStatus) -> Result<FirmwareBackup> {
        let problem = |text: String| Error::FirmwareRefused {
            problems: vec![text],
        };
        let flash = self.backup().await?;
        if archive::files(&flash).is_none() {
            return Err(problem(
                "the backup of the flash is not as expected, so it may be of no use".to_owned(),
            ));
        }
        let settings = self.snapshot().await?;
        if let Some((area, why)) = settings.failed.iter().next() {
            return Err(problem(format!(
                "not all settings could be read for the backup: {area}: {why}"
            )));
        }
        Ok(FirmwareBackup {
            flash,
            settings,
            status: status.clone(),
        })
    }

    /// Puts the file into the memory of the switch, and makes sure that all is as it was. `left` is what the switch has to
    /// be told if this fails.
    async fn prepare(
        &mut self,
        file: &Inspection,
        plan: &InstallPlan,
        job: &Job,
        left: &mut Left,
        stop: &mut Stop<'_>,
        progress: &mut dyn FnMut(&str),
    ) -> Result<Held> {
        let invalid = |what: String| Error::Invalid { what };
        let stopped = || invalid("told to stop".to_owned());
        self.check_unchanged(plan, job).await?;
        let upload = self.upload_status().await?;
        if !upload.is_idle() {
            return Err(invalid(format!(
                "the switch says that a file is being uploaded: {upload}"
            )));
        }
        if stop.is_now().await {
            return Err(stopped());
        }
        let image = file.image();
        progress(&format!("uploading {} bytes", image.len()));
        let upload = Request::upload_image(job.version, image);
        left.requests = vec![Request::cancel_upload(), Request::cancel_image()];
        let sent = self
            .send_file(&upload, &Request::cancel_upload(), stop)
            .await?;
        if matches!(sent, Sent::Stopped) {
            return Err(stopped());
        }
        left.requests = vec![Request::cancel_image()];
        if stop.is_now().await {
            return Err(stopped());
        }
        self.expect_no_upgrade().await?;
        progress("having the switch check the file");
        let answer = self.send(&Request::check_image()).await?;
        let checked = Since::now();
        let said = answer.text("message").unwrap_or_default();
        if Version::parse(&said) != Some(job.version) {
            return Err(invalid(format!(
                "the switch says that the file has version {:?}, and not {}",
                one_line(&said),
                job.version
            )));
        }
        if stop.is_now().await {
            return Err(stopped());
        }
        // So that nothing comes between these looks and what they are for.
        self.extend_session().await;
        let held = Held {
            since: checked,
            when: self.check_unchanged(plan, job).await?,
        };
        self.check_held(&held, stop).await?;
        Ok(held)
    }

    /// Makes sure that the switch is still as it was planned for: the same one, which did not restart, to which nobody did
    /// anything, and with the same partitions. However long ago that was. Returns the moment for which that is known.
    async fn check_unchanged(&mut self, plan: &InstallPlan, job: &Job) -> Result<Moment> {
        let invalid = |what: &str| Error::Invalid {
            what: what.to_owned(),
        };
        self.check_still(plan.switch.mac).await?;
        let memory = self.expect_no_upgrade().await?;
        if !memory.did_the_same(&plan.status.memory) {
            return Err(invalid(
                "another run of this tool noted something about the firmware",
            ));
        }
        let system = self.system().await?;
        let when = moment(&system).filter(|now| now.is_same_start(job.when));
        let Some(when) = when.filter(|_| system.firmware == plan.status.version) else {
            return Err(invalid("the switch restarted, or a clock jumped"));
        };
        if self.partitions().await? != plan.status.partitions {
            return Err(invalid(
                "the partitions are not what they were, so somebody else is at it",
            ));
        }
        Ok(when)
    }

    /// Makes sure that the switch still holds the file, and that it is not time to stop. Asks nothing.
    async fn check_held(&self, held: &Held, stop: &mut Stop<'_>) -> Result<()> {
        let invalid = |what: &str| {
            Err(Error::Invalid {
                what: what.to_owned(),
            })
        };
        if held.since.elapsed() > self.timing().hold_limit {
            return invalid("the switch took too long, and may not hold the file any more");
        }
        if stop.is_now().await {
            return invalid("told to stop");
        }
        Ok(())
    }

    /// Makes sure that the switch does not say anything about a write. Returns what this tool remembers.
    async fn expect_no_upgrade(&mut self) -> Result<FirmwareMemory> {
        let (told, memory) = self.look_at_firmware().await?;
        let what = match told {
            Told::Says(status) if status.is_idle() => return Ok(memory),
            Told::Says(status) => format!("the switch says that it is writing firmware: {status}"),
            Told::DoesNotSay(_) => {
                "the switch does not say any more whether it is writing firmware".to_owned()
            }
        };
        Err(Error::Invalid { what })
    }

    /// Has the switch forget the file, and says what went wrong.
    async fn give_up(
        &mut self,
        left: Left,
        error: &Error,
        progress: &mut dyn FnMut(&str),
    ) -> Error {
        let why = error.chain();
        progress(&format!("giving up: {why}"));
        let left = self.clean_up(left).await;
        Error::FirmwareNotWritten {
            why,
            left: left.unwrap_or_else(|left| left),
        }
    }

    /// Has the switch forget the file. Returns what it says then, as an error if it may still have it.
    async fn clean_up(&mut self, left: Left) -> Result<String, String> {
        // Whatever else is wrong, it must not be told anything then.
        if let Ok(status) = self.upgrade_status().await
            && status.is_working()
            && status.may_have_written()
        {
            return Err(format!(
                "SOMEBODY ELSE IS WRITING FIRMWARE: the switch says \"{status}\". {HANDS_OFF}. {} waits for the end",
                command_for(self.key(), "firmware watch")
            ));
        }
        if left.requests.is_empty() {
            return Ok("Nothing was sent to the switch that would have to be undone".to_owned());
        }
        let mut failures = Vec::new();
        for request in &left.requests {
            if let Err(failure) = self.send(request).await {
                failures.push(Error::from(failure).chain());
            }
        }
        let deadline = Instant::now() + self.timing().cancel_limit;
        let last = loop {
            let last = match (self.upload_status().await, self.upgrade_status().await) {
                (Ok(upload), Ok(upgrade)) if upload.is_idle() && upgrade.is_idle() => {
                    return Ok(
                        "The switch does not have the file any more, as far as it tells".to_owned(),
                    );
                }
                (Ok(upload), Ok(upgrade)) => {
                    format!("it says \"{upload}\" about uploads, and \"{upgrade}\" about upgrades")
                }
                (Err(error), _) | (_, Err(error)) => error.chain(),
            };
            if Instant::now() >= deadline {
                break last;
            }
            sleep(self.timing().write_poll).await;
        };
        let failures = if failures.is_empty() {
            String::new()
        } else {
            format!(" ({})", failures.join("; "))
        };
        Err(format!(
            "THE SWITCH MAY STILL HAVE THE FILE: {last}{failures}. That does no harm, and it may not take another one until \
             it restarts. While it says that it is writing firmware, it is not restarted before {} found out that nothing \
             goes on",
            command_for(self.key(), "firmware watch")
        ))
    }

    /// Writes down what is about to happen, and has the switch write.
    async fn write(
        &mut self,
        plan: &InstallPlan,
        job: Job,
        writer: Writer,
        stop: &mut Stop<'_>,
        progress: &mut dyn FnMut(&str),
    ) -> Result<Installed> {
        let Writer {
            held,
            left,
            mut watcher,
            uptime,
        } = writer;
        let (true, Some(mac)) = (self.store().is_some(), plan.switch.mac) else {
            let error = Error::MacUnknown;
            return Err(self.give_up(left, &error, progress).await);
        };
        let record = WriteRecord {
            mac,
            partition: job.partition,
            version: job.version,
            sha256: job.sha256,
            event: Event::at(held.when),
            before: plan.status.partitions.clone(),
            expected: job.expected,
            end: None,
        };
        let mut request = Request::write_image(job.partition);
        request.patience = Some(self.timing().write_limit);
        // All that can take long comes first: a token, the disk, and a terminal that does not go on.
        let ready = match self.get_ready(&request).await {
            Ok(ready) => ready,
            Err(error) => return Err(self.give_up(left, &error, progress).await),
        };
        // It is known which one runs, so that one starts.
        let runs = Image::of(job.partition.other(), &plan.status.partitions);
        let mut noted = self.change_firmware_memory(mac, |memory| {
            memory.note_writing(record.clone(), runs);
        });
        if noted.is_ok() {
            progress(&format!(
                "WRITING PARTITION {}. Do not touch the switch until this is over: no restart, no power cut, nothing on \
                 its web page. From now on, Ctrl-C, SIGTERM and SIGHUP have no effect",
                job.partition
            ));
            // Nothing that waits may come between this and the request.
            noted = self.check_held(&held, stop).await;
        }
        let mut end = match noted {
            Ok(()) => {
                let began = Began {
                    before: Duration::ZERO,
                    since: Instant::now(),
                    uptime,
                };
                let sending: Sending<'_> = Some(Box::pin(self.send_ready(&request, &ready)));
                watcher.follow(sending, began, stop, progress).await
            }
            Err(error) => Err(error),
        };
        // What was refused, and changed nothing, is no write.
        if let Ok(End::Refused(why)) = &end
            && let Ok(found) = self.find_partitions().await
            && found.partitions == plan.status.partitions
        {
            let what = format!("the switch refused to write it: {why}");
            end = Err(Error::Invalid { what });
        }
        let end = match end {
            Ok(end) => end,
            Err(error) => {
                // If this cannot be noted, others have to look first, which does no harm.
                let before = plan.status.memory.clone();
                let forgotten = self.change_firmware_memory(mac, |memory| {
                    memory.writing = None;
                    memory.trusted = before.trusted;
                    memory.verified = before.verified;
                });
                if let Err(error) = forgotten {
                    progress(&error.chain());
                }
                return Err(self.give_up(left, &error, progress).await);
            }
        };
        if matches!(end, End::Refused(_)) {
            // It still has the file then.
            let left = self.clean_up(left).await.unwrap_or_else(|left| left);
            progress(&left);
        }
        let running = plan.status.version.as_deref();
        self.conclude(&plan.switch, record, end, running, progress)
            .await
    }

    /// Waits for the end of a write that another run began, and that is not known to have ended, or of one that somebody
    /// else began, as far as the switch tells. Only reads.
    ///
    /// # Errors
    ///
    /// As for [`Switch::install`]. [`Error::Busy`] if that run is still at it. [`Error::FirmwareBusy`] if it was time to
    /// stop before the end.
    pub async fn watch_write(
        &mut self,
        stop: impl Future<Output = ()>,
        mut progress: impl FnMut(&str),
    ) -> Result<Watched> {
        let mut stop = Stop::new(stop);
        let (_lock, switch) = self.lock_and_recognize().await?;
        let record = match (self.store(), switch.mac) {
            (Some(store), Some(mac)) => store.firmware_of(mac)?.writing,
            _ => None,
        };
        let Some(record) = record else {
            return self.watch_others(&mut stop, &mut progress).await;
        };
        let now = moment(&self.system().await?);
        let uptime = now.map(|now| now.uptime_s);
        let before = uptime
            .unwrap_or(0)
            .saturating_sub(record.event.when.uptime_s);
        progress(&format!(
            "watching the write of partition {}, which began {} minutes ago",
            record.partition,
            before / 60
        ));
        let began = Began {
            before: Duration::from_secs(before),
            since: Instant::now(),
            uptime,
        };
        // Nothing is stopped, as this only looks. The next run can go on.
        let mut never = Stop::new(std::future::pending());
        let follow = async {
            let is_past = match now {
                Some(now) => self.is_past(&record, now).await?,
                None => false,
            };
            match is_past {
                true => Ok(End::Restarted),
                false => self.follow(None, began, &mut never, &mut progress).await,
            }
        };
        let end = tokio::select! {
            biased;
            () = stop.wait() => None,
            end = follow => Some(end),
        };
        let Some(end) = end else {
            return Err(self.still_writing(&record));
        };
        let ended = self
            .conclude(&switch, record, end?, None, &mut progress)
            .await;
        ended.map(|installed| Watched::Ended(Box::new(installed)))
    }

    /// Waits until the switch does not say any more that firmware is being written, or until it said the same for longer
    /// than any write takes.
    async fn watch_others(
        &mut self,
        stop: &mut Stop<'_>,
        progress: &mut dyn FnMut(&str),
    ) -> Result<Watched> {
        // What it says, since when, and how often.
        let mut busy: Option<(String, Instant, u32)> = None;
        // How often it did not say it any more.
        let mut quiet = 0;
        let mut last: Option<String> = None;
        loop {
            let (why, answers) = match self.look_at_firmware().await {
                Ok((told, memory)) => match told.why_busy() {
                    Some(said) if self.is_left_over(&said, &memory).await? => {
                        return Ok(Watched::LeftOver { said });
                    }
                    Some(why) => (why, true),
                    None => {
                        let said = told.says().map(ToString::to_string).unwrap_or_default();
                        let Some(last) = &last else {
                            return Ok(Watched::Nothing { said });
                        };
                        busy = None;
                        quiet += 1;
                        if quiet >= LOOKS {
                            return Ok(Watched::OthersEnded { said });
                        }
                        self.pause_watching(stop, last).await?;
                        continue;
                    }
                },
                Err(error) if error.is_temporary() => (error.chain(), false),
                Err(error) => return Err(error),
            };
            quiet = 0;
            if last.as_ref() != Some(&why) {
                progress(&why);
            }
            // Nothing is known about a switch that does not answer.
            busy = match busy.filter(|(said, ..)| answers && *said == why) {
                Some((said, since, looks)) => Some((said, since, looks + 1)),
                None => Some((why.clone(), Instant::now(), 1)),
            };
            if let Some((said, since, looks)) = &busy
                && *looks >= LEAST_LOOKS
                && since.elapsed() >= self.timing().write_limit
            {
                return self.note_left_over(said.clone()).await;
            }
            self.pause_watching(stop, &why).await?;
            last = Some(why);
        }
    }

    /// Waits before the next look, unless it is time to stop.
    async fn pause_watching(&self, stop: &mut Stop<'_>, why: &str) -> Result<()> {
        tokio::select! {
            biased;
            () = stop.wait() => Err(self.busy(why.to_owned())),
            () = sleep(self.timing().write_poll) => Ok(()),
        }
    }

    /// Remembers that what the switch says means nothing.
    async fn note_left_over(&mut self, said: String) -> Result<Watched> {
        let mac = self.identity().await?.mac.ok_or(Error::MacUnknown)?;
        let now = moment(&self.system().await?).ok_or_else(|| self.busy(said.clone()))?;
        let record = SaidRecord::new(said.clone(), now);
        self.change_firmware_memory(mac, |memory| memory.left_over = Some(record))?;
        Ok(Watched::LeftOver { said })
    }

    pub(super) fn busy(&self, why: String) -> Error {
        Error::FirmwareBusy {
            switch: self.key().to_owned(),
            why,
        }
    }

    /// Reads both partitions again, and says what came of a write. `running` is the version that ran before.
    async fn conclude(
        &mut self,
        switch: &Identity,
        record: WriteRecord,
        end: End,
        running: Option<&str>,
        progress: &mut dyn FnMut(&str),
    ) -> Result<Installed> {
        if let End::Unknown(last) = &end {
            progress(&format!("there is no end to be seen: {last}"));
            return Err(self.still_writing(&record));
        }
        progress("reading the partitions again");
        let mut found = self.find_partitions().await;
        // That the other one changed is too bad to be taken from one look.
        for _ in 1..LOOKS {
            let changed = found
                .as_ref()
                .is_ok_and(|found| found.other_changed(&record).is_some());
            if changed {
                sleep(self.timing().write_poll).await;
                found = self.find_partitions().await;
            }
        }
        // What the switch says after a restart is about another one.
        let now = found.as_ref().ok().and_then(|found| found.when);
        let end = match (end, now) {
            (_, Some(now)) if record.event.is_over(now) => End::Restarted,
            (End::Finished, Some(now)) if !record.event.may_be_same_start(now) => {
                End::Unclear("the switch may have restarted since".to_owned())
            }
            (end, _) => end,
        };
        // Another version can run then.
        let running = running.filter(|_| !matches!(end, End::Restarted));
        let judged = match &found {
            Ok(found) => Ok(found.wrong(&record, running)),
            Err(error) => Err(error.chain()),
        };
        let write_end = match (end, &judged) {
            (End::Finished, Ok(wrong)) if wrong.is_empty() => WriteEnd::Good,
            (End::Finished, Ok(wrong)) => WriteEnd::NotAsExpected(wrong.join("; ")),
            (End::Finished, Err(why)) => {
                WriteEnd::Unclear(format!("the partitions could not be read again: {why}"))
            }
            (End::Failed(why) | End::Refused(why), _) => WriteEnd::Failed(why),
            (End::Unclear(why) | End::Unknown(why), _) => WriteEnd::Unclear(why),
            (End::Restarted, _) => WriteEnd::Restarted,
        };
        let changed = found
            .as_ref()
            .ok()
            .and_then(|found| found.other_changed(&record));
        // However it ended otherwise. After a restart, something did start.
        let write_end = match (write_end, &changed) {
            (end @ WriteEnd::Restarted, _) | (end, None) => end,
            (WriteEnd::Good, Some(changed)) => WriteEnd::OtherChanged(changed.clone()),
            (end, Some(changed)) => WriteEnd::OtherChanged(format!("{changed}; {end}")),
        };
        let remembered = self.forget_write(&record, write_end.clone());
        match (write_end, found) {
            (WriteEnd::Good, Ok(found)) => {
                let mut notes: Vec<_> = record.risk().into_iter().collect();
                if let Err(error) = remembered {
                    notes.push(error.chain());
                }
                Ok(Installed {
                    switch: switch.clone(),
                    version: record.version,
                    partition: record.partition,
                    written: true,
                    active_moved_to: found.moved_to(&record),
                    partitions: found.partitions,
                    notes,
                })
            }
            (write_end, found) => {
                let found = found.ok();
                let mut what = vec![format!("partition {}: {write_end}", record.partition)];
                if write_end == WriteEnd::Restarted {
                    what.extend(changed);
                }
                what.push(advice(self.key(), &record, &write_end, found.as_ref()));
                Err(Error::FirmwareWrite {
                    what: what.join(". "),
                })
            }
        }
    }

    /// Reads the partitions and the version that runs, also from a switch that is busy or just started.
    pub(super) async fn find_partitions(&mut self) -> Result<Found> {
        let deadline = Instant::now() + self.timing().patience;
        loop {
            let read = async {
                let partitions = self.partitions().await?;
                let system = self.system().await?;
                Ok(Found {
                    partitions,
                    when: moment(&system),
                    version: system.firmware,
                })
            };
            match read.await {
                Err(error) if is_temporary(&error) && Instant::now() < deadline => {
                    sleep(self.timing().write_poll).await;
                }
                result => return result,
            }
        }
    }

    /// Notes how a write ended.
    pub(super) fn forget_write(&self, record: &WriteRecord, end: WriteEnd) -> Result<()> {
        self.change_firmware_memory(record.mac, |memory| {
            memory.writing = None;
            memory.verified = None;
            // What did not start is not there any more, and neither is what did.
            for image in [&mut memory.failed, &mut memory.ran] {
                image.take_if(|image| image.partition == record.partition);
            }
            let mut written = record.clone();
            written.event.restarted |= end == WriteEnd::Restarted;
            written.end = Some(end);
            memory.written = Some(written);
        })
    }

    /// Refuses to do anything while firmware may be being written, as far as this tool remembers. Asks nothing.
    pub(crate) fn refuse_while_writing(&self) -> Result<()> {
        let Some(store) = self.store() else {
            return Ok(());
        };
        // A memory that does not tell which switch this is keeps everything from being changed elsewhere.
        let mac = match self.recognized_mac() {
            Some(mac) => Some(mac),
            None => self.known_mac().ok().flatten(),
        };
        let writing = match mac {
            Some(mac) => store.firmware_of(mac)?.writing,
            None => {
                let mut all = store.all_firmware()?.into_values();
                all.find_map(|memory| memory.writing)
            }
        };
        match writing {
            Some(record) => Err(self.still_writing(&record)),
            None => Ok(()),
        }
    }

    fn still_writing(&self, record: &WriteRecord) -> Error {
        Error::FirmwareWriting {
            switch: self.key().to_owned(),
            partition: record.partition,
            minutes: crate::unix_time().saturating_sub(record.event.when.unix_time) / 60,
        }
    }

    /// The right to look after a write, and the switch. Unlike [`Switch::begin_writing`], this does not insist on that there
    /// is none.
    pub(crate) async fn lock_and_recognize(&mut self) -> Result<(WriterLock, Identity)> {
        let mut lock = self.lock_writer()?;
        let switch = self.recognize().await?;
        if let Some(mac) = switch.mac {
            lock.hold_for(mac, self.route().address())?;
        }
        Ok((lock, switch))
    }
}

/// Whether asking again can help after a write.
fn is_temporary(error: &Error) -> bool {
    error.is_temporary() || matches!(error, Error::Api { .. } | Error::Unavailable { .. })
}

#[cfg(test)]
mod tests {
    use super::super::inspect::Checks;
    use super::super::made_up::{Firmware, sha1};
    use super::super::memory::VerificationRecord;
    use super::super::state::tests::{at, partition, ready, write_record};
    use super::*;

    fn file(firmware: &Firmware) -> Inspection {
        let data = firmware.package();
        let checks = Checks {
            sha1: Some(sha1(&data)),
            accepted: firmware.accepted(),
            ..Checks::for_tests()
        };
        Inspection::of("x.zip", &data, &checks)
    }

    fn plan(status: FirmwareStatus, options: &InstallOptions) -> InstallPlan {
        let file = file(&Firmware::default());
        InstallPlan::new(&file, status, options, Vec::new(), true)
    }

    #[test]
    fn a_plan_has_all_that_is_needed() {
        let plan = plan(ready(), &InstallOptions::default());
        assert!(
            plan.is_possible() && plan.problems.is_empty(),
            "{:?}",
            plan.problems
        );
        let job = plan.job().unwrap();
        assert_eq!(job.partition, PartitionId::Two);
        assert_eq!(job.version.to_string(), "1.00.17");
        assert_eq!(job.expected.version.as_deref(), Some("IMG-1.00.17"));
        // It would not write anything else, however the plan came about.
        let mut odd = plan.clone();
        odd.partition = Some(PartitionId::One);
        assert!(odd.job().is_err());
        odd.partition = None;
        assert!(odd.job().is_err());
        let file = file(&Firmware::default());
        let options = InstallOptions::default();
        let unremembered = InstallPlan::new(&file, ready(), &options, Vec::new(), false);
        assert!(!unremembered.is_possible());
        let others = vec![Problem::new(ProblemKind::TooEarly, "x")];
        assert!(!InstallPlan::new(&file, ready(), &options, others, true).is_possible());
    }

    #[test]
    fn whatever_is_wrong_is_in_the_plan() {
        let options = InstallOptions::default();
        // With the file, with where it is from, with the switch, and with the two together.
        let mut damaged = file(&Firmware::default());
        damaged
            .problems
            .push(Problem::new(ProblemKind::Damage, "x"));
        let possible = |file: &Inspection| {
            InstallPlan::new(file, ready(), &options, Vec::new(), true).is_possible()
        };
        assert!(!possible(&damaged));
        let data = Firmware::default().package();
        let checks = Checks {
            accepted: Firmware::default().accepted(),
            ..Checks::for_tests()
        };
        let unnamed = Inspection::of("x.zip", &data, &checks);
        assert!(!possible(&unnamed));
        let mut busy = ready();
        busy.upload = Told::DoesNotSay("x".to_owned());
        assert!(!plan(busy, &options).is_possible());
        let mut same = ready();
        same.version = Some("v1.00.17".to_owned());
        same.partitions.first = partition("1.00.17");
        same.partitions.second = partition("1.00.17");
        same.memory.trusted.as_mut().unwrap().contents = partition("1.00.17");
        assert!(!plan(same.clone(), &options).is_possible());
        let allow = |same, older| InstallOptions {
            allowed: AllowedVersions { same, older },
            ..InstallOptions::default()
        };
        assert!(!plan(same.clone(), &allow(false, true)).is_possible());
        assert!(plan(same, &allow(true, false)).is_possible());
        let mut newer = ready();
        newer.version = Some("v1.00.18".to_owned());
        newer.partitions.first = partition("1.00.18");
        newer.partitions.second = partition("1.00.18");
        newer.memory.trusted.as_mut().unwrap().contents = partition("1.00.18");
        for (allowed, possible) in [
            (allow(false, false), false),
            (allow(true, false), false),
            (allow(false, true), true),
        ] {
            let plan = plan(newer.clone(), &allowed);
            assert_eq!(plan.is_possible(), possible, "{:?}", plan.problems);
            // Whether it is allowed or not.
            assert!(plan.risks[0].contains("1.00.17 IS OLDER than the 1.00.18"));
            let last = plan.risks.last().unwrap();
            assert!(last.contains("what partition 2 has, too: IMG-1.00.18"));
        }
    }

    /// One that is newer than what runs can be older than what it overwrites, or than what saved the settings.
    #[test]
    fn what_is_overwritten_is_compared_as_well() {
        let compared = |second: &str, saved: &str, options: &InstallOptions| {
            let (running, first) = ("1.00.16", "1.00.16");
            let mut status = ready();
            status.flash.saved_firmware = Some(format!("v{saved}"));
            status.version = Some(format!("v{running}"));
            status.partitions.first = partition(first);
            status.partitions.second = partition(second);
            status.memory.trusted.as_mut().unwrap().contents = partition(first);
            status.memory.verified = Some(VerificationRecord {
                partition: PartitionId::One,
                version: Version::parse(running).unwrap(),
                when: at(status.unix_time, 4 * 86400),
                first_unix_time: status.unix_time,
                partitions: status.partitions.clone(),
            });
            plan(status, options)
        };
        let allow = |same, older| InstallOptions {
            allowed: AllowedVersions { same, older },
            ..InstallOptions::default()
        };
        let newer = allow(false, false);
        for (second, saved) in [
            ("1.00.16", "1.00.16"),
            ("1.00.14", "1.00.14"),
            ("1.00.17", ""),
        ] {
            let plan = compared(second, saved, &newer);
            assert!(
                plan.is_possible() && plan.risks.is_empty(),
                "{:?}",
                plan.problems
            );
        }
        for (second, saved, newest, count) in [
            ("1.00.18", "1.00.16", "1.00.18 in partition 2", 4),
            ("1.00.16", "1.00.18", "1.00.18 that saved the settings", 4),
            // What is lost is told as well.
            ("1.00.18", "1.00.19", "1.00.19 that saved the settings", 5),
        ] {
            for options in [newer.clone(), allow(true, false), allow(false, true)] {
                let plan = compared(second, saved, &options);
                let is_possible = options.allowed.older;
                assert_eq!(plan.is_possible(), is_possible, "{:?}", plan.problems);
                assert_eq!(plan.risks.len(), count, "{:?}", plan.risks);
                let text = format!("1.00.17 IS OLDER than the {newest}");
                assert!(plan.risks[0].contains(&text), "{:?}", plan.risks);
                assert!(is_possible || plan.problems[0].text.contains(newest));
                let is_lost = plan.risks[count - 1].contains("partition 2 has, too: IMG-1.00.18");
                assert_eq!(is_lost, count == 5);
            }
        }
    }

    #[test]
    fn switches_are_not_updated_at_the_same_time() {
        let now = ready().unix_time;
        let version = Version::parse("1.00.17");
        let close = |memory: &FirmwareMemory| too_close("switch2", memory, version, now);
        let written = |hours: u64| FirmwareMemory {
            written: Some(write_record(PartitionId::Two, now - hours * 3600)),
            ..FirmwareMemory::default()
        };
        // Written some hours ago, and found to be good some hours ago for the first time, with a version, and now. It is up
        // for some hours.
        let verified = |hours: u64, first: u64, version: &str, up: u64| FirmwareMemory {
            verified: Some(VerificationRecord {
                partition: PartitionId::Two,
                version: Version::parse(version).unwrap(),
                when: at(now - 60, up * 3600),
                first_unix_time: now - 60 - first * 3600,
                partitions: ready().partitions,
            }),
            ..written(hours)
        };
        assert_eq!(close(&FirmwareMemory::default()), None);
        assert_eq!(close(&verified(50, 48, "1.00.17", 49)), None);
        // Which one is older is of no interest: it got 1.00.17, and went back. What it got is not for others then.
        for (version, is_close) in [("1.00.17", true), ("1.00.16", false), ("1.00.18", false)] {
            let version = Version::parse(version);
            for runs in ["1.00.16", "1.00.18"] {
                let memory = verified(50, 48, runs, 49);
                let found = too_close("switch2", &memory, version, now);
                assert_eq!(found.is_some(), is_close, "{runs} {found:?}");
            }
        }
        for memory in [
            written(0),
            written(47),
            verified(47, 46, "1.00.17", 47),
            // Nobody looked since then, or it does not run what it got.
            written(48),
            verified(50, 48, "1.00.16", 49),
            // It was started long after it was written, or restarted since, or nobody looked when that was.
            verified(50, 0, "1.00.17", 0),
            verified(500, 48, "1.00.17", 47),
            verified(500, 47, "1.00.17", 49),
            FirmwareMemory {
                writing: Some(write_record(PartitionId::Two, 5)),
                ..FirmwareMemory::default()
            },
        ] {
            let problem = close(&memory).unwrap();
            assert_eq!(problem.kind, ProblemKind::TooEarly);
            assert!(problem.text.contains("switch2"), "{problem}");
        }
    }

    /// Also if the two are called the same, one after the other, or are called something else.
    #[test]
    fn what_was_done_to_another_switch_does_not_count() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::open(directory.path(), "switch2").unwrap();
        let mac = |number| Mac::new([2, 0, 0, 0, 0, number]);
        let (this, old, new) = (mac(0), mac(1), mac(2));
        for (mac, writing) in [(this, 3), (old, 5)] {
            let record = write_record(PartitionId::Two, writing);
            store
                .update_firmware(mac, |memory| memory.writing = Some(record))
                .unwrap();
        }
        let options = |mac| InstallOptions {
            others: vec![OtherSwitch {
                key: "switch2".to_owned(),
                store: store.clone(),
                mac,
            }],
            ..InstallOptions::default()
        };
        let close = |mac| others_too_close(&options(mac), Some(this), None).len();
        // It may be that one, but not this one.
        assert_eq!(close(None), 1);
        assert_eq!(others_too_close(&options(None), None, None).len(), 2);
        assert_eq!((close(Some(old)), close(Some(new))), (1, 0));
        assert_eq!(close(Some(this)), 0);
        store.update(|memory| memory.mac = Some(new)).unwrap();
        assert_eq!(close(None), 0);
        store.update(|memory| memory.mac = Some(old)).unwrap();
        assert_eq!(close(None), 1);
        // What is not known can be anything.
        std::fs::write(store.firmware_path(new), "").unwrap();
        let damaged = others_too_close(&options(Some(new)), Some(this), None);
        assert!(damaged[0].text.contains("switch2"), "{damaged:?}");
    }

    fn found(active: PartitionId, first: &str, second: &str) -> Found {
        Found {
            partitions: Partitions {
                active: Some(active),
                first: partition(first),
                second: partition(second),
            },
            version: Some("v1.00.16".to_owned()),
            when: None,
        }
    }

    #[test]
    fn what_the_switch_shows_after_a_write_is_judged() {
        let mut record = write_record(PartitionId::Two, 5);
        record.expected = partition("1.00.17");
        let running = Some("v1.00.16");
        let one = PartitionId::One;
        let good = found(one, "1.00.16", "1.00.17");
        assert!(good.wrong(&record, running).is_empty());
        assert_eq!(good.moved_to(&record), None);
        let moved = found(PartitionId::Two, "1.00.16", "1.00.17");
        assert!(moved.wrong(&record, running).is_empty());
        assert_eq!(moved.moved_to(&record), Some(PartitionId::Two));
        for (found, text) in [
            (found(one, "1.00.16", "1.00.16"), "as before"),
            (found(one, "1.00.16", "1.00.18"), "and not IMG-1.00.17"),
        ] {
            let wrong = found.wrong(&record, running);
            assert_eq!(wrong.len(), 1, "{wrong:?}");
            assert!(wrong[0].contains(text), "{wrong:?}");
            assert_eq!(found.other_changed(&record), None);
        }
        for change in [
            |found: &mut Found| found.partitions.second.size = Some(5),
            |found: &mut Found| found.partitions.second.created = None,
            |found: &mut Found| found.partitions.active = None,
            |found: &mut Found| found.version = Some("v1.00.17".to_owned()),
            |found: &mut Found| found.version = None,
        ] {
            let mut found = good.clone();
            change(&mut found);
            assert_eq!(found.wrong(&record, running).len(), 1, "{found:?}");
        }
        for change in [
            |found: &mut Found| found.partitions.first = partition("1.00.17"),
            |found: &mut Found| found.partitions.first.created = None,
            |found: &mut Found| found.partitions.first = Partition::default(),
        ] {
            let mut found = good.clone();
            change(&mut found);
            let changed = found.other_changed(&record).unwrap();
            assert!(changed.contains("PARTITION 1 CHANGED"), "{changed}");
        }
    }

    #[test]
    fn advice_is_about_the_next_start() {
        let record = write_record(PartitionId::Two, 5);
        let advice = |end: WriteEnd, found: Option<&Found>| advice("switch2", &record, &end, found);
        let unclear = || WriteEnd::Unclear(String::new());
        let moved = found(PartitionId::Two, "1.00.16", "1.00.17");
        let text = advice(unclear(), Some(&moved));
        assert!(
            text.contains("`firmware activate 1 --yes --i-know -s switch2`"),
            "{text}"
        );
        let stayed = found(PartitionId::One, "1.00.16", "1.00.17");
        let text = advice(unclear(), Some(&stayed));
        assert!(text.contains("next start is from partition 1"), "{text}");
        assert!(text.contains("`restart --yes -s switch2`"), "{text}");
        let text = advice(unclear(), None);
        assert!(text.contains("NOT KNOWN") && text.contains("Do not restart"));
        // Whichever one the next start is from.
        for found in [Some(&moved), Some(&stayed), None] {
            let text = advice(WriteEnd::OtherChanged(String::new()), found);
            assert!(text.starts_with("DO NOT RESTART"), "{text}");
            assert!(!text.contains("has to be restarted"), "{text}");
        }
    }
}
