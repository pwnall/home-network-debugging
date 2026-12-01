//! Installing firmware.
//!
//! 1. Everything is checked that can be checked by reading: the file, the switch, its settings, the way to it, and that
//!    the partition to be written is neither the one that runs nor the one for the next start.
//! 2. The flash and the settings are stored here.
//! 3. The file goes into the memory of the switch, which unpacks it and tells its version. Until here, nothing is written,
//!    and whatever goes wrong, the switch is told to forget about the file.
//! 4. What is about to happen is written down, and the switch is told to write, if it still holds the file, and if nobody
//!    said to stop. Nothing that could take long comes between these looks and that. From here on, nothing stops this.
//! 5. The switch is asked until it says how that ended. See [`super::follow`].
//! 6. Both partitions are read again.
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

use super::follow::{Began, End, LOOKS, Sending};
use super::inspect::Inspection;
use super::memory::{FirmwareMemory, Moment, WriteEnd, WriteRecord};
use super::partition::{Partition, PartitionId, Partitions};
use super::problem::{Problem, ProblemKind};
use super::state::{FirmwareStatus, command_for, moment};
use super::version::Version;
use crate::api::Request;
use crate::archive;
use crate::client::{Identity, Sent, Switch};
use crate::error::{Error, Result};
use crate::json::{Lenient, one_line};
use crate::mac::Mac;
use crate::settings::{Snapshot, Stop};
use crate::store::{Store, WriterLock};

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
    /// What this tool remembers about its firmware. If it is not known which switch it is, what it remembers about all that
    /// were called that. What was done to another one, that this one replaced, does not count.
    ///
    /// # Errors
    ///
    /// When the memory cannot be read.
    pub fn firmware(&self) -> Result<Vec<FirmwareMemory>> {
        let memory = self.store.load()?;
        Ok(match self.mac.or(memory.mac) {
            Some(mac) => vec![memory.firmware_of(mac)],
            None => memory.firmware.into_values().collect(),
        })
    }
}

/// How to install firmware.
#[derive(Debug, Clone, Default)]
pub struct InstallOptions {
    /// Also installs the version that the switch already runs.
    pub same_version: bool,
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
    uptime_s: u64,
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
        problems.extend(file.compare(
            status.version.as_deref(),
            status.hardware.as_deref(),
            options.same_version,
        ));
        problems.extend(status.obstacles());
        problems.extend(others);
        if !remembers {
            problems.push(Problem::new(
                ProblemKind::Way,
                "there is no memory, so a write could not be noted for other runs",
            ));
        }
        let partition = status.target();
        let mut notes = file.notes.clone();
        if let Some(partition) = partition {
            let old = status.partitions.get(partition);
            notes.push(format!("partition {partition} has {old}, which is lost"));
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
        notes.push(format!(
            "the switch is not restarted, and the partition is not chosen for the next start. See {}",
            status.command("firmware activate")
        ));
        Self {
            switch: status.switch.clone(),
            version: file.contents.version,
            sha256: file.imag_sha256.clone(),
            partition,
            expected: file.contents.kernel.as_ref().map(Partition::expected),
            upload_only: options.upload_only,
            problems,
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
            self.status.uptime_s,
        ) {
            // Also checked here, whatever was checked before.
            (Some(partition), Some(version), Some(sha256), Some(expected), Some(uptime_s))
                if self.status.partitions.active == Some(partition.other()) =>
            {
                Ok(Job {
                    partition,
                    version,
                    sha256: sha256.clone(),
                    expected: expected.clone(),
                    uptime_s,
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

/// What speaks against an installation because of other switches.
fn others_too_close(options: &InstallOptions, version: Option<Version>) -> Result<Vec<Problem>> {
    let now = crate::unix_time();
    let mut problems = Vec::new();
    for other in &options.others {
        let memories = other.firmware()?;
        let close = memories
            .iter()
            .filter_map(|memory| too_close(&other.key, memory, version, now));
        problems.extend(close);
    }
    Ok(problems)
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
    let hours = now.saturating_sub(written.when.unix_time) / 3600;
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
    since: Instant,
    /// What the switch showed about its uptime then.
    when: Moment,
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
        let others = others_too_close(options, file.contents.version)?;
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
            let note = self.clean_up(left).await;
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
        let close = others_too_close(options, Some(job.version));
        let close = close.and_then(|problems| match problems.is_empty() {
            true => Ok(()),
            false => Err(refused(&problems)),
        });
        if let Err(error) = close {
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
        self.check_still(plan.switch.mac).await?;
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
        let checked = Instant::now();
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
        self.check_still(plan.switch.mac).await?;
        self.expect_no_upgrade().await?;
        let system = self.system().await?;
        let restarted = system.uptime_s.is_none_or(|uptime| uptime < job.uptime_s);
        let Some(when) = moment(&system).filter(|_| !restarted) else {
            return Err(invalid("the switch restarted".to_owned()));
        };
        if system.firmware != plan.status.version {
            return Err(invalid("the switch restarted".to_owned()));
        }
        if self.partitions().await? != plan.status.partitions {
            return Err(invalid(
                "the partitions are not what they were, so somebody else is at it".to_owned(),
            ));
        }
        let held = Held {
            since: checked,
            when,
        };
        self.check_held(&held, stop).await?;
        Ok(held)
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

    /// Makes sure that the switch does not say anything about a write.
    async fn expect_no_upgrade(&mut self) -> Result<()> {
        let status = self.upgrade_status().await?;
        if status.is_idle() {
            Ok(())
        } else {
            Err(Error::Invalid {
                what: format!("the switch says that it is writing firmware: {status}"),
            })
        }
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
        Error::FirmwareNotWritten {
            why,
            left: self.clean_up(left).await,
        }
    }

    /// Has the switch forget the file. Returns what it says then.
    async fn clean_up(&mut self, left: Left) -> String {
        if left.requests.is_empty() {
            return "Nothing was sent to the switch that would have to be undone".to_owned();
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
                    return "The switch does not have the file any more, as far as it tells"
                        .to_owned();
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
        format!(
            "THE SWITCH MAY STILL HAVE THE FILE: {last}{failures}. That does no harm, and a restart clears it. Until then, \
             it may not take another one"
        )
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
            when: held.when,
            restarted: false,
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
        let mut noted = self.change_firmware_memory(mac, |memory| {
            memory.writing = Some(record.clone());
            memory.verified = None;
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
        let end = match noted {
            Ok(()) => {
                let began = Began {
                    before: Duration::ZERO,
                    since: Instant::now(),
                    uptime,
                };
                let sending: Sending<'_> = Some(Box::pin(self.send_ready(&request, &ready)));
                watcher.follow(sending, began, stop, progress).await
            }
            Err(error) => End::NotSent(error),
        };
        if let End::NotSent(error) = end {
            // It may be noted, but nothing was sent. If that cannot be noted, others have to look first, which does no harm.
            let earlier = plan.status.memory.clone();
            if let Err(error) = self.change_firmware_memory(mac, |memory| *memory = earlier) {
                progress(&error.chain());
            }
            return Err(self.give_up(left, &error, progress).await);
        }
        let left = match &end {
            End::Refused(_) => Some(self.clean_up(left).await),
            _ => None,
        };
        let running = plan.status.version.as_deref();
        let concluded = self
            .conclude(&plan.switch, record, end, running, progress)
            .await;
        match (concluded, left) {
            (Err(Error::FirmwareWrite { what }), Some(left)) => Err(Error::FirmwareWrite {
                what: format!("{what}. {left}"),
            }),
            (concluded, _) => concluded,
        }
    }

    /// Waits for the end of a write that another run began, and that is not known to have ended. Only reads.
    ///
    /// `None` if there is none.
    ///
    /// # Errors
    ///
    /// As for [`Switch::install`]. [`Error::Busy`] if that run is still at it.
    pub async fn watch_write(
        &mut self,
        stop: impl Future<Output = ()>,
        mut progress: impl FnMut(&str),
    ) -> Result<Option<Installed>> {
        let mut stop = Stop::new(stop);
        let (_lock, switch) = self.lock_and_recognize().await?;
        let Some(record) = self.write_of(switch.mac)? else {
            return Ok(None);
        };
        let now = moment(&self.system().await?);
        // Either clock may have jumped.
        let before = now.map_or(0, |now| now.least_since(record.when));
        progress(&format!(
            "watching the write of partition {}, which began {} minutes ago",
            record.partition,
            before / 60
        ));
        let began = Began {
            before: Duration::from_secs(before),
            since: Instant::now(),
            uptime: now.map(|now| now.uptime_s),
        };
        // Nothing is stopped, as this only looks. The next run can go on.
        let mut never = Stop::new(std::future::pending());
        let follow = async {
            match self.is_past(&record).await? {
                true => Ok::<_, Error>(End::Restarted),
                false => Ok(self.follow(None, began, &mut never, &mut progress).await),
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
        self.conclude(&switch, record, end?, None, &mut progress)
            .await
            .map(Some)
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
        let restarted = matches!(end, End::Restarted);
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
        // After a restart, another version can run.
        let running = running.filter(|_| !restarted);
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
            (End::Failed(why), _) => WriteEnd::Failed(why),
            (End::Refused(why), _) => WriteEnd::Refused(why),
            (End::Odd(why), _) => WriteEnd::Unclear(why),
            (End::Restarted, _) => WriteEnd::Restarted,
            (End::NotSent(error), _) => WriteEnd::Refused(error.chain()),
            (End::Unknown(why), _) => WriteEnd::Unclear(why),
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
                let mut notes = Vec::new();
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

    /// A write to a switch that another run began, and whose end is not known. `None` for any switch that was called this.
    fn write_of(&self, mac: Option<Mac>) -> Result<Option<WriteRecord>> {
        let Some(store) = self.store() else {
            return Ok(None);
        };
        let memory = store.load()?;
        Ok(match mac {
            Some(mac) => memory.firmware_of(mac).writing,
            None => memory
                .firmware
                .into_values()
                .find_map(|memory| memory.writing),
        })
    }

    /// Firmware that is being written, or may be, as far as this tool remembers.
    pub(crate) async fn writing(&mut self) -> Result<Option<WriteRecord>> {
        self.settle_write(None).await?;
        let mac = self.identity().await?.mac;
        self.write_of(mac)
    }

    /// Notes how a write ended.
    fn forget_write(&self, record: &WriteRecord, end: WriteEnd) -> Result<()> {
        self.change_firmware_memory(record.mac, |memory| {
            memory.writing = None;
            memory.verified = None;
            memory.written = Some(WriteRecord {
                restarted: end == WriteEnd::Restarted,
                end: Some(end),
                ..record.clone()
            });
        })
    }

    /// Whether the switch restarted since a write began, for certain, so that it cannot go on.
    async fn is_past(&mut self, record: &WriteRecord) -> Result<bool> {
        let system = self.system().await?;
        let restarted = moment(&system)
            .is_some_and(|now| now.shows_restart_since(record.when, system.clock_is_set()));
        // A restart also ends what the switch says about it.
        Ok(restarted
            && self
                .upgrade_status()
                .await
                .is_ok_and(|status| status.is_idle()))
    }

    /// Notes that a write is over if the switch restarted since then. Only reads. The caller has the lock, or nobody does.
    pub(crate) async fn settle_write(&mut self, lock: Option<&WriterLock>) -> Result<()> {
        let mac = self.identity().await?.mac;
        let Some(record) = self.write_of(mac)? else {
            return Ok(());
        };
        if !self.is_past(&record).await? {
            return Ok(());
        }
        // The lock goes away with the run that began it. If that is still there, it notices by itself.
        let own = match lock {
            Some(_) => None,
            None => match self.lock_writer() {
                Ok(lock) => Some(lock),
                Err(_) => return Ok(()),
            },
        };
        let forgotten = self.forget_write(&record, WriteEnd::Restarted);
        drop(own);
        forgotten
    }

    /// Refuses to do anything while firmware may be being written, as far as this tool remembers. Asks nothing.
    pub(crate) fn refuse_while_writing(&self) -> Result<()> {
        // A memory that cannot be read keeps everything from being changed elsewhere, and from nothing here.
        match self.write_of(self.recognized_mac()) {
            Ok(Some(record)) => Err(self.still_writing(&record)),
            _ => Ok(()),
        }
    }

    fn still_writing(&self, record: &WriteRecord) -> Error {
        Error::FirmwareWriting {
            switch: self.key().to_owned(),
            partition: record.partition,
            minutes: crate::unix_time().saturating_sub(record.when.unix_time) / 60,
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
        busy.upload = None;
        assert!(!plan(busy, &options).is_possible());
        let mut same = ready();
        same.version = Some("v1.00.17".to_owned());
        same.partitions.first = partition("1.00.17");
        same.partitions.second = partition("1.00.17");
        same.memory.trusted.as_mut().unwrap().contents = partition("1.00.17");
        assert!(!plan(same.clone(), &options).is_possible());
        let again = InstallOptions {
            same_version: true,
            ..InstallOptions::default()
        };
        assert!(plan(same, &again).is_possible());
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

    /// Also if the two are called the same, one after the other.
    #[test]
    fn what_was_done_to_another_switch_does_not_count() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::open(directory.path(), "switch2").unwrap();
        let (old, new) = (Mac::new([2, 0, 0, 0, 0, 1]), Mac::new([2, 0, 0, 0, 0, 2]));
        let writing = FirmwareMemory {
            writing: Some(write_record(PartitionId::Two, 5)),
            ..FirmwareMemory::default()
        };
        store
            .update(|memory| drop(memory.firmware.insert(old, writing)))
            .unwrap();
        let options = |mac| InstallOptions {
            others: vec![OtherSwitch {
                key: "switch2".to_owned(),
                store: store.clone(),
                mac,
            }],
            ..InstallOptions::default()
        };
        let close = |mac| others_too_close(&options(mac), None).unwrap().len();
        // It may be that one.
        assert_eq!(close(None), 1);
        assert_eq!((close(Some(old)), close(Some(new))), (1, 0));
        store.update(|memory| memory.mac = Some(new)).unwrap();
        assert_eq!(close(None), 0);
        store.update(|memory| memory.mac = Some(old)).unwrap();
        assert_eq!(close(None), 1);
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
