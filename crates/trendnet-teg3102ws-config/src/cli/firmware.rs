//! The commands about firmware.

use std::collections::BTreeSet;
use std::fs;
use std::future::Future;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Subcommand};
use serde_json::json;
use trendnet_teg3102ws_config::clock::utc;
use trendnet_teg3102ws_config::firmware::{
    Activated, ActivationPlan, AllowedVersions, Checks, FILE_LIMIT, FirmwareBackup, FirmwareMemory,
    FirmwareStatus, FirmwareVerification, Inspection, InstallOptions, InstallPlan, Installed,
    OtherSwitch, PartitionId, Problem, Told, TrustPlan, Watched, WriteRecord, older_risks,
};
use trendnet_teg3102ws_config::{Config, Identity, Mac, Store, Switch};

use super::commands::{create, known_switches, load_snapshot, stop_signal};
use super::{Session, print};

/// What every answer about a partition is worth.
const WORTH: &str = "What the switch shows for a partition is from its first 100 bytes, or from the file that was uploaded. \
                     Only a start from it tells whether the rest is good.";

/// The largest file that is read, in bytes.
const LARGEST: u64 = 2 * FILE_LIMIT as u64;

#[derive(Debug, Subcommand)]
pub enum FirmwareCommand {
    /// Looks at a file: whether it is damaged, what it is for, and what is in it. Needs no switch.
    Check {
        #[command(flatten)]
        file: FileArgs,
        /// Also compares it with what the switch runs, which is only read.
        #[arg(long)]
        with_switch: bool,
        /// Takes the version that the switch already runs for one that is wanted.
        #[arg(long, requires = "with_switch")]
        same_version: bool,
        /// Takes a version that is older than that for one that is wanted, or older than what would be written over, or than
        /// the one that saved the settings. Only for tests, and for going back. Only 1.00.14 was tried, see the README.
        #[arg(long, requires = "with_switch")]
        older_version: bool,
    },
    /// Shows what runs, what is in both partitions, what this tool did, and what that means for an installation.
    Status,
    /// Writes a file to the partition that does not run. Does not start it. Needs --yes and --i-know.
    Install {
        #[command(flatten)]
        file: FileArgs,
        /// Also writes the version that the switch already runs.
        #[arg(long)]
        same_version: bool,
        /// Also writes a version that is older than the one that the switch runs, than the one that is written over, or than
        /// the one that saved the settings. Only for tests, and for going back: it may start with the settings of the
        /// factory, or reset the saved ones. Only 1.00.14 was tried, see the README.
        #[arg(long)]
        older_version: bool,
        /// Stops before anything is written: uploads the file, has the switch check it, and has the switch forget it.
        #[arg(long)]
        upload_only: bool,
        /// The directory for a copy of the flash and the settings. It must not exist. Otherwise, one next to the
        /// configuration file.
        #[arg(long, value_name = "DIRECTORY")]
        backup: Option<PathBuf>,
        #[command(flatten)]
        consent: ConsentArgs,
    },
    /// Waits for the end of a write whose run was ended, as with SIGKILL, or of one by somebody else, as far as the switch
    /// tells. Only reads. Needs --switch-key.
    Watch,
    /// Chooses the partition for the next start. Does not restart. Needs --yes and --i-know.
    Activate {
        /// The partition: 1 or 2.
        partition: PartitionId,
        #[command(flatten)]
        consent: ConsentArgs,
    },
    /// Takes your word for it that the active partition starts, where this tool cannot know. Sends nothing. Needs --yes and
    /// --i-know.
    Trust {
        /// The partition: 1 or 2. It has to be the active one, and its version has to run.
        partition: PartitionId,
        #[command(flatten)]
        consent: ConsentArgs,
    },
    /// Looks whether all is good after a start: the version, the settings, and the health. Only reads. Needs --switch-key.
    Verify {
        /// A file with the settings as they should be. Otherwise, what this tool saved to flash last.
        #[arg(long, value_name = "FILE")]
        settings: Option<PathBuf>,
    },
}

#[derive(Debug, Args)]
pub struct FileArgs {
    /// TRENDnet's .zip file, or the .imag file in it.
    file: PathBuf,
    /// The SHA-1 that TRENDnet publishes for the .zip file.
    #[arg(long, value_name = "SHA-1")]
    sha1: Option<String>,
    /// The SHA-256 of a part of the file that is not as in version 1.00.16, and that somebody looked at. Can be given
    /// several times.
    #[arg(long, value_name = "SHA-256")]
    accept: Vec<String>,
}

#[derive(Debug, Args)]
pub struct ConsentArgs {
    /// Confirms the change. Without this, it is only shown.
    #[arg(long, conflicts_with = "dry_run")]
    yes: bool,
    /// Confirms that a switch that does not come back has to be fetched or sent in.
    #[arg(long)]
    i_know: bool,
    /// Shows the change without making it, and without calling that a failure.
    #[arg(long)]
    dry_run: bool,
}

impl FirmwareCommand {
    /// Whether the user confirmed a change.
    pub const fn is_confirmed(&self) -> bool {
        match self {
            Self::Install { consent, .. }
            | Self::Activate { consent, .. }
            | Self::Trust { consent, .. } => consent.is_confirmed(),
            Self::Check { .. } | Self::Status | Self::Watch | Self::Verify { .. } => false,
        }
    }

    /// Whether the switch has to be named. The first one is the default, and what it says could be taken for the other
    /// one's.
    pub const fn is_about_one(&self) -> bool {
        self.is_confirmed() || matches!(self, Self::Watch | Self::Verify { .. })
    }

    /// Whether no switch is needed.
    pub const fn is_offline(&self) -> bool {
        matches!(
            self,
            Self::Check {
                with_switch: false,
                ..
            }
        )
    }
}

impl ConsentArgs {
    const fn is_confirmed(&self) -> bool {
        self.yes && self.i_know
    }
}

impl FileArgs {
    /// Reads the file, but not more than it can have. What has no size may have no end.
    fn read(&self) -> Result<Vec<u8>> {
        let name = self.file.display();
        let cannot = || format!("cannot read {name}");
        let is_plain = fs::metadata(&self.file).with_context(cannot)?.is_file();
        ensure!(is_plain, "{name} is not a plain file");
        let file = fs::File::open(&self.file).with_context(cannot)?;
        let mut data = Vec::new();
        file.take(LARGEST + 1)
            .read_to_end(&mut data)
            .with_context(cannot)?;
        ensure!(
            data.len() as u64 <= LARGEST,
            "{name} is too large for firmware"
        );
        Ok(data)
    }

    /// Looks at the file. Those of tests are smaller than real ones.
    fn inspect(&self, fake: bool) -> Result<Inspection> {
        let data = self.read()?;
        let accepted: BTreeSet<_> = self
            .accept
            .iter()
            .map(|digest| digest.trim().to_ascii_lowercase())
            .collect();
        for digest in &accepted {
            ensure!(
                digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
                "{digest:?} is not a SHA-256"
            );
        }
        let usual = match fake {
            true => Checks::for_tests(),
            false => Checks::default(),
        };
        let checks = Checks {
            sha1: self.sha1.clone(),
            accepted,
            ..usual
        };
        let name = self.file.display().to_string();
        Ok(Inspection::of(&name, &data, &checks))
    }
}

/// Looks at a file without a switch.
pub fn check_offline(command: &FirmwareCommand, json: bool, fake: bool) -> Result<ExitCode> {
    let FirmwareCommand::Check { file, .. } = command else {
        bail!("this command needs a switch");
    };
    let inspection = file.inspect(fake)?;
    show_inspection(&inspection, &[], &[], json)?;
    Ok(code(inspection.is_good()))
}

fn code(good: bool) -> ExitCode {
    if good {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

pub async fn run(session: &mut Session, command: FirmwareCommand) -> Result<ExitCode> {
    let (json, fake) = (session.json, session.fake);
    let config = session.config.clone();
    let Some(switch) = session.switches.first_mut() else {
        bail!("no switch was chosen");
    };
    match command {
        FirmwareCommand::Check {
            file,
            same_version,
            older_version,
            ..
        } => {
            let inspection = file.inspect(fake)?;
            let status = switch.firmware_status().await?;
            let allowed = AllowedVersions {
                same: same_version,
                older: older_version,
            };
            let more = status.compare(&inspection, allowed);
            let risks = older_risks(inspection.contents.version, status.newest());
            show_inspection(&inspection, &more, &risks, json)?;
            Ok(code(inspection.is_good() && more.is_empty()))
        }
        FirmwareCommand::Status => {
            show_status(&switch.firmware_status().await?, json)?;
            Ok(ExitCode::SUCCESS)
        }
        FirmwareCommand::Install {
            file,
            same_version,
            older_version,
            upload_only,
            backup,
            consent,
        } => {
            let options = InstallOptions {
                allowed: AllowedVersions {
                    same: same_version,
                    older: older_version,
                },
                upload_only,
                others: others(&config, switch.key())?,
            };
            let file = file.inspect(fake)?;
            if !consent.is_confirmed() {
                let plan = switch.plan_install(&file, &options).await?;
                show_install_plan(&plan, json)?;
                return Ok(not_confirmed(&consent, plan.is_possible(), true));
            }
            let directory =
                backup.unwrap_or_else(|| default_backup(&session.config_path, switch.key()));
            install(switch, &file, &options, &directory, json).await
        }
        FirmwareCommand::Watch => {
            let stop = stop_signal()?;
            let seen = switch
                .watch_write(stop, |text| print::note!("{text}."))
                .await?;
            show_watched(switch, &seen, json).await
        }
        FirmwareCommand::Activate { partition, consent } => {
            activate(switch, partition, &consent, json).await
        }
        FirmwareCommand::Trust { partition, consent } => {
            trust(switch, partition, &consent, json).await
        }
        FirmwareCommand::Verify { settings } => {
            let saved = settings.as_deref().map(load_snapshot).transpose()?;
            let known = known_switches(&config);
            verify(switch, saved.as_ref(), &known, json).await
        }
    }
}

/// A switch of the configuration, as another one than this.
fn other(config: &Config, key: &str) -> Result<OtherSwitch> {
    let directory =
        Store::default_directory().context("there is no home directory to remember things in")?;
    Ok(OtherSwitch {
        key: key.to_owned(),
        store: Store::open(&directory, key)?,
        mac: config.switch(key)?.mac,
    })
}

/// The other switches of the configuration.
fn others(config: &Config, key: &str) -> Result<Vec<OtherSwitch>> {
    let mut keys = config.switches();
    keys.retain(|other| other != key);
    keys.iter().map(|key| other(config, key)).collect()
}

/// Refuses to restart a switch that nobody named, if another one waits for that, or may.
pub fn refuse_unnamed_restart(config: &Config, key: &str) -> Result<()> {
    let this = other(config, key).and_then(|this| Ok(this.known_mac()?));
    let mut keys = config.switches();
    keys.retain(|other| other != key);
    for name in keys {
        let waits = other(config, &name).and_then(|other| {
            let memories = other.firmware(*this.as_ref().unwrap_or(&None))?;
            Ok(memories.iter().any(FirmwareMemory::waits))
        });
        let why = match waits {
            Ok(false) => continue,
            Ok(true) => format!(
                "Firmware was written to {name} or chosen there, and it did not restart since, as far as this tool knows"
            ),
            // That one is not what is to be restarted, so it only has to be said.
            Err(error) => format!("It is not known whether {name} waits for that: {error:#}"),
        };
        bail!(
            "which switch is to be restarted? Nothing was done. {why}. Say it with --switch-key {name}, or {key}"
        );
    }
    Ok(())
}

fn not_confirmed(consent: &ConsentArgs, possible: bool, needed: bool) -> ExitCode {
    if possible && (consent.dry_run || !needed) {
        return ExitCode::SUCCESS;
    }
    if possible {
        print::note!("Nothing was changed. Confirm with --yes and --i-know.");
    } else {
        print::note!("Nothing was changed, and --yes and --i-know would not change that.");
    }
    ExitCode::FAILURE
}

async fn install(
    switch: &mut Switch,
    file: &Inspection,
    options: &InstallOptions,
    directory: &Path,
    json: bool,
) -> Result<ExitCode> {
    // From the start, so that a signal does not end the program in the middle.
    let stop = stop_signal()?;
    let keep = |backup: &FirmwareBackup| {
        keep(directory, backup).map_err(|error| format!("{error:#}"))?;
        print::note!(
            "Stored the flash and the settings in {}. They have the password.",
            directory.display()
        );
        Ok(())
    };
    let installed = guarded(switch, file, options, keep, stop).await?;
    show_installed(&installed, Some(directory), json)
}

async fn guarded(
    switch: &mut Switch,
    file: &Inspection,
    options: &InstallOptions,
    keep: impl FnOnce(&FirmwareBackup) -> Result<(), String>,
    stop: impl Future<Output = ()>,
) -> Result<Installed> {
    let progress = |text: &str| print::note!("{text}.");
    Ok(switch.install(file, options, keep, stop, progress).await?)
}

/// Where the flash and the settings are stored if nobody says where.
fn default_backup(config: &Path, key: &str) -> PathBuf {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let time = utc(now).replace(' ', "T").replace([':', '-'], "");
    let name: String = key
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let parent = config.parent().unwrap_or_else(|| Path::new(""));
    parent
        .join("firmware-backup")
        .join(format!("{name}-{time}Z"))
}

/// Stores the flash and the settings in a directory that does not exist yet.
fn keep(directory: &Path, backup: &FirmwareBackup) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    if let Some(parent) = directory
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        builder
            .recursive(true)
            .create(parent)
            .with_context(|| format!("cannot create {}", parent.display()))?;
    }
    builder
        .recursive(false)
        .create(directory)
        .with_context(|| format!("cannot create {}", directory.display()))?;
    let settings = serde_json::to_vec_pretty(&backup.settings)?;
    let status = serde_json::to_vec_pretty(&backup.status)?;
    for (name, contents) in [
        ("flash.bin", &backup.flash),
        ("settings.json", &settings),
        ("firmware.json", &status),
    ] {
        let path = directory.join(name);
        let mut file = create(&path)?;
        file.write_all(contents)
            .and_then(|()| file.sync_all())
            .with_context(|| format!("cannot write {}", path.display()))?;
        let read = fs::read(&path).with_context(|| format!("cannot read {}", path.display()))?;
        ensure!(
            read == *contents,
            "{} is not what was written",
            path.display()
        );
    }
    Ok(())
}

async fn activate(
    switch: &mut Switch,
    partition: PartitionId,
    consent: &ConsentArgs,
    json: bool,
) -> Result<ExitCode> {
    if !consent.is_confirmed() {
        let plan = switch.plan_activation(partition).await?;
        show_activation_plan(&plan, json)?;
        return Ok(not_confirmed(consent, plan.is_possible(), plan.needed));
    }
    // Signals are not looked at, as nobody would know which partition is chosen.
    let _signals = stop_signal()?;
    let done = switch
        .activate(partition, |text| print::note!("{text}."))
        .await?;
    show_activated(&done, json)?;
    Ok(ExitCode::SUCCESS)
}

async fn trust(
    switch: &mut Switch,
    partition: PartitionId,
    consent: &ConsentArgs,
    json: bool,
) -> Result<ExitCode> {
    let is_confirmed = consent.is_confirmed();
    let plan = match is_confirmed {
        true => switch.trust(partition).await?,
        false => switch.plan_trust(partition).await?,
    };
    show_trust(&plan, is_confirmed, json)?;
    match is_confirmed {
        true => Ok(ExitCode::SUCCESS),
        false => Ok(not_confirmed(consent, plan.is_possible(), true)),
    }
}

async fn verify(
    switch: &mut Switch,
    saved: Option<&trendnet_teg3102ws_config::Snapshot>,
    switches: &[Mac],
    json: bool,
) -> Result<ExitCode> {
    let found = switch.verify_firmware(saved, switches).await?;
    show_verification(&found, json)?;
    Ok(code(found.is_good()))
}

fn show_problems(title: &str, problems: &[impl std::fmt::Display]) {
    if problems.is_empty() {
        return;
    }
    print::out!("{title}");
    for problem in problems {
        print::out!("  {problem}");
    }
}

/// Shows what can go wrong with an older version.
fn show_risks(risks: &[String]) {
    for risk in risks {
        print::out!("WARNING: {risk}");
    }
}

fn show_inspection(
    inspection: &Inspection,
    more: &[Problem],
    risks: &[String],
    json: bool,
) -> Result<()> {
    if json {
        return print::json(&json!({
            "good": inspection.is_good() && more.is_empty(), "file": inspection, "with_switch": more, "risks": risks,
        }));
    }
    let unknown = || "unknown".to_owned();
    let text = |text: Option<&str>| text.map_or_else(unknown, str::to_owned);
    let contents = &inspection.contents;
    print::out!("file: {}, {} bytes", inspection.file, inspection.size);
    let right = match inspection.sha1_is_right {
        Some(true) => ", as given",
        Some(false) => ", NOT AS GIVEN",
        None => "",
    };
    print::out!("SHA-1: {}{right}", inspection.sha1);
    if inspection.is_zip {
        print::out!(
            "file for the switch: {}, {} bytes",
            text(inspection.imag.as_deref()),
            inspection.imag_size
        );
    }
    print::out!("SHA-256: {}", text(inspection.imag_sha256.as_deref()));
    print::out!(
        "version: {}",
        contents
            .version
            .map_or_else(unknown, |version| version.to_string())
    );
    if let Some(header) = &contents.header {
        print::out!("made: {} UTC, as {}", utc(header.unix_time), header.name);
    }
    if let Some(kernel) = &contents.kernel {
        print::out!(
            "the switch will show: {}, {} bytes, made {}",
            kernel.name,
            kernel.size,
            kernel.created
        );
    }
    if let Some(history) = &inspection.history {
        print::out!(
            "for: {}, hardware {}",
            history.models.join(", "),
            text(history.hardware.as_deref())
        );
        for note in &history.notes {
            print::out!("  {note}");
        }
    }
    let models: Vec<_> = contents
        .models
        .iter()
        .map(|model| model.name.as_str())
        .collect();
    print::out!("models in its list: {}", models.join(", "));
    print::out!(
        "boot loader that goes with it: {}",
        text(contents.boot_loader.as_deref())
    );
    print::out!("contents:");
    for member in &contents.members {
        let known = match member.known {
            Some(true) => ", as in 1.00.16",
            Some(false) => ", NOT AS IN 1.00.16",
            None => "",
        };
        print::out!("  {}, {} bytes{known}", member.name, member.size);
    }
    for note in &inspection.notes {
        print::out!("note: {note}");
    }
    show_risks(risks);
    let problems: Vec<_> = inspection.problems.iter().chain(more).collect();
    if problems.is_empty() {
        print::out!(
            "Nothing speaks against this file. Whether it is good only shows when it runs."
        );
    }
    show_problems("DO NOT INSTALL THIS FILE:", &problems);
    Ok(())
}

/// What this tool did, in one line.
fn write_line(record: &WriteRecord) -> String {
    let end = record
        .end
        .as_ref()
        .map_or_else(|| "THE END IS NOT KNOWN".to_owned(), ToString::to_string);
    format!(
        "{} UTC: wrote version {} to partition {}. {end}",
        utc(record.event.when.unix_time),
        record.version,
        record.partition
    )
}

fn show_status(status: &FirmwareStatus, json: bool) -> Result<()> {
    let obstacles = status.obstacles();
    let runs_from = status.runs_from();
    if json {
        return print::json(&json!({
            "firmware": status, "runs_from": runs_from.as_ref().ok(), "target": status.target(),
            "why_not_known": runs_from.as_ref().err(), "obstacles": obstacles, "danger": status.danger(),
        }));
    }
    show_switch(status);
    let memory = &status.memory;
    if !memory.is_empty() {
        print::out!("This tool:");
    }
    for record in memory.written.iter().chain(&memory.writing) {
        print::out!("  {}", write_line(record));
    }
    if let Some(record) = &memory.activated {
        let seen = if record.seen {
            ""
        } else {
            ", without seeing it"
        };
        print::out!(
            "  {} UTC: chose partition {} for the next start{seen}",
            utc(record.event.when.unix_time),
            record.partition
        );
    }
    if let Some(record) = &memory.foreign {
        let chosen = if record.chosen {
            ". A partition was chosen since"
        } else {
            ""
        };
        print::out!(
            "  {} UTC: saw that somebody else wrote firmware ({}){chosen}",
            utc(record.event.when.unix_time),
            record.said
        );
    }
    if let Some(record) = memory
        .started
        .as_ref()
        .filter(|record| !record.event.restarted)
    {
        print::out!(
            "  {} UTC: restarted the switch, and partition {} was active before and after that",
            utc(record.event.when.unix_time),
            record.partition
        );
    }
    if let Some(record) = &memory.verified {
        print::out!(
            "  {} UTC: found all to be good with version {} while partition {} was active",
            utc(record.when.unix_time),
            record.version,
            record.partition
        );
    }
    if let Some(image) = &memory.trusted {
        print::out!(
            "  takes partition {} for one that starts, with {}",
            image.partition,
            image.contents
        );
    }
    if let Some(image) = &memory.failed {
        print::out!(
            "  knows that partition {} did not start, or was not written well by somebody else, with {}",
            image.partition,
            image.contents
        );
    }
    if memory.writing.is_some() {
        print::out!(
            "{}",
            if status.run_is_there {
                "ANOTHER RUN IS WRITING FIRMWARE. Do not touch the switch.".to_owned()
            } else {
                format!(
                    "FIRMWARE MAY BE BEING WRITTEN, AND NOBODY SEES THE END. Do not touch the switch. {} waits for the \
                     end. Nothing else is done until then.",
                    command(&status.switch, "firmware watch")
                )
            }
        );
    }
    let danger = status.danger();
    match (&danger, &runs_from) {
        (Some(danger), _) => print::out!(
            "DO NOT RESTART THE SWITCH, AND DO NOT PULL ITS PLUG: {danger}. Nothing can be installed."
        ),
        (None, Ok(partition)) => print::out!("Partition {partition} runs, as far as can be told."),
        (None, Err(why)) => print::out!("It cannot be told which partition runs: {why}."),
    }
    for unread in &status.unread {
        print::out!("not read: {unread}");
    }
    match status.target() {
        Some(partition) if obstacles.is_empty() => {
            print::out!("An installation would write partition {partition}.");
        }
        _ if danger.is_some() => {}
        _ => show_problems("An installation is not possible now:", &obstacles),
    }
    print::out!("{WORTH}");
    Ok(())
}

/// What the switch says.
fn show_switch(status: &FirmwareStatus) {
    let unknown = || "unknown".to_owned();
    let text = |text: &Option<String>| text.clone().unwrap_or_else(unknown);
    let mac = status
        .switch
        .mac
        .map_or_else(String::new, |mac| format!(", {mac}"));
    print::out!("switch: {}{mac}", status.switch);
    print::out!(
        "runs: {} on {} {}, {}",
        text(&status.version),
        text(&status.switch.model),
        text(&status.hardware),
        status.uptime_s.map_or_else(
            || "up for an unknown time".to_owned(),
            |uptime| format!("up for {} h {} min", uptime / 3600, uptime / 60 % 60)
        )
    );
    for partition in PartitionId::ALL {
        let active = if status.partitions.active == Some(partition) {
            " (active, so probably for the next start)"
        } else {
            ""
        };
        print::out!(
            "partition {partition}: {}{active}",
            status.partitions.get(partition)
        );
    }
    show_told("writing", &status.upgrade);
    show_told("uploads", &status.upload);
}

fn show_told(what: &str, told: &Told<impl std::fmt::Display>) {
    match told {
        Told::Says(said) => print::out!("{what}: the switch says \"{said}\""),
        Told::DoesNotSay(why) => print::out!("{what}: the switch does not say: {why}"),
    }
}

fn show_install_plan(plan: &InstallPlan, json: bool) -> Result<()> {
    if json {
        return print::json(&json!({ "sent": false, "planned": plan }));
    }
    show_switch(&plan.status);
    let version = plan
        .version
        .map_or_else(|| "unknown".to_owned(), |version| version.to_string());
    print::out!("file: version {version}");
    match plan.partition {
        Some(partition) if plan.upload_only => {
            print::out!("This tries the upload. Nothing is written to partition {partition}.");
        }
        Some(partition) => {
            print::out!("This writes version {version} to partition {partition}.");
        }
        None => print::out!("There is no partition that could be written."),
    }
    show_risks(&plan.risks);
    for note in &plan.notes {
        print::out!("note: {note}");
    }
    show_problems("THIS IS NOT POSSIBLE:", &plan.problems);
    Ok(())
}

/// A command for a switch, as a person can give it. The first switch is the default, so it has to be named.
fn command(switch: &Identity, command: &str) -> String {
    format!("`{command} -s {}`", switch.key)
}

async fn show_watched(switch: &mut Switch, seen: &Watched, json: bool) -> Result<ExitCode> {
    let text = match seen {
        Watched::Ended(installed) => return show_installed(installed, None, json),
        Watched::Nothing { said } => format!(
            "This tool does not remember a write. Asked whether one goes on, the switch says \"{said}\"."
        ),
        Watched::OthersEnded { said } => format!(
            "The switch does not say any more that it writes firmware. It says \"{said}\". This tool did not begin that, so \
             what was written, and whether it is good, is not known."
        ),
        Watched::LeftOver { said } => format!(
            "The switch said the same for so long that nothing can be going on: {said}. This is remembered until it says \
             something else, or restarts, and does not keep it from being restarted any more."
        ),
    };
    let is_ended = matches!(seen, Watched::OthersEnded { .. });
    print::done(
        &switch.identity().await?,
        json,
        json!({ "watched": seen }),
        &text,
    )?;
    Ok(code(!is_ended))
}

fn show_installed(installed: &Installed, backup: Option<&Path>, json: bool) -> Result<ExitCode> {
    let moved = installed.active_moved_to;
    let command = |text: String| command(&installed.switch, &text);
    let partition = installed.partition;
    if json {
        print::json(&json!({ "installed": installed, "backup": backup }))?;
    } else {
        print::out!("switch: {}", installed.switch);
        if !installed.written {
            print::out!(
                "The switch took version {}, and was told to forget it. Nothing was written.",
                installed.version
            );
        } else {
            print::out!(
                "The switch says that it wrote version {} to partition {partition}. {WORTH}",
                installed.version
            );
        }
        for note in &installed.notes {
            print::out!("note: {note}.");
        }
    }
    if let Some(moved) = moved {
        print::note!(
            "THE SWITCH ALSO CHOSE PARTITION {moved} FOR THE NEXT START, which nobody asked for. So it starts version {} \
             after a power cut as well. If that is not wanted: {}.",
            installed.version,
            command(format!(
                "firmware activate {} --yes --i-know",
                moved.other()
            ))
        );
        return Ok(ExitCode::FAILURE);
    }
    if installed.written && !json {
        print::out!(
            "It is not for the next start. If it should be: {}, then {} when an outage of some minutes is no problem, \
             then {}.",
            command(format!("firmware activate {partition} --yes --i-know")),
            command("restart --yes".to_owned()),
            command("firmware verify".to_owned())
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn show_activation_plan(plan: &ActivationPlan, json: bool) -> Result<()> {
    if json {
        return print::json(&json!({ "sent": false, "planned": plan }));
    }
    show_switch(&plan.status);
    if plan.needed {
        print::out!(
            "This chooses partition {} for the next start.",
            plan.partition
        );
    } else {
        print::out!(
            "Partition {} is for the next start already.",
            plan.partition
        );
    }
    show_risks(&plan.risks);
    for note in &plan.notes {
        print::out!("note: {note}");
    }
    show_problems("THIS IS NOT POSSIBLE:", &plan.problems);
    Ok(())
}

fn show_activated(done: &Activated, json: bool) -> Result<()> {
    let partition = done.partition;
    let shown = done.partitions.get(partition);
    let command = |text: &str| command(&done.switch, text);
    let (already, back) = match done.sent {
        true => {
            let back = format!("firmware activate {} --yes --i-know", partition.other());
            let back = command(&back);
            let back =
                format!(" To go back, also if this was a mistake: {back}, and restart again.");
            ("", back)
        }
        false => (" already", String::new()),
    };
    let text = format!(
        "Partition {partition} is for the next start{already}: {shown}. Nothing restarted. {} does, and cuts off \
         everything at the ports for some minutes. Before that: {} should have nothing that is not saved, and somebody \
         should be able to walk to the switch. After that: {}. Save nothing to flash before that says that all is good.{back}",
        command("restart --yes"),
        command("flash status"),
        command("firmware verify")
    );
    let value = json!({ "activated": partition, "sent": done.sent, "partitions": done.partitions });
    print::done(&done.switch, json, value, &text)
}

fn show_trust(plan: &TrustPlan, is_done: bool, json: bool) -> Result<()> {
    if json {
        return print::json(&json!({ "trusted": is_done, "planned": plan }));
    }
    print::out!("switch: {}", plan.switch);
    let verb = if is_done { "took" } else { "takes" };
    print::out!(
        "This {verb} partition {} for one that starts: {}.",
        plan.partition,
        plan.contents
    );
    for note in &plan.notes {
        print::out!("note: {note}");
    }
    show_problems("THIS IS NOT POSSIBLE:", &plan.problems);
    Ok(())
}

/// What runs, if the versions tell that.
fn what_runs(found: &FirmwareVerification) -> Option<String> {
    let shown = found.shown?;
    let running = found.status.running_version()?;
    let certain = match found.is_certain {
        true => format!("so partition {shown} runs"),
        false => "as far as the switch tells".to_owned(),
    };
    let mut text = format!("Version {running} runs, which only partition {shown} has, {certain}.");
    if let Some(newer) = found.newer {
        let version = found.status.partitions.get(newer);
        text += &format!(" IT IS OLDER than what partition {newer} has: {version}.");
    }
    if found.saved_by_newer {
        text += " A newer one saved the settings, so save nothing to flash, and change nothing on the switch's web page, which \
                 saves by itself.";
    }
    Some(text)
}

fn show_verification(found: &FirmwareVerification, json: bool) -> Result<()> {
    if json {
        return print::json(&json!({ "good": found.is_good(), "verification": found }));
    }
    let command = |text: &str| command(&found.status.switch, text);
    show_switch(&found.status);
    if let Some(text) = what_runs(found) {
        print::out!("{text}");
    }
    for note in &found.notes {
        print::out!("note: {note}");
    }
    if let Some(differences) = &found.differences {
        for diff in &differences.settings {
            print::out!("setting: {diff}");
        }
        for (area, why) in &differences.only_first {
            print::out!("not compared: {area}, as it could not be read ({why})");
        }
    }
    show_problems("THIS IS WRONG:", &found.problems);
    let verify = command("firmware verify");
    let restart = command("restart --yes");
    let partitions = &found.status.partitions;
    let activate = |partition: PartitionId| {
        let activate = format!("firmware activate {partition} --yes --i-know");
        (command(&activate), partitions.get(partition))
    };
    if let Some(way_back) = found.way_back {
        let (activate, contents) = activate(way_back);
        match partitions.active == Some(way_back) {
            true => print::out!(
                "The way back: {restart}, then {verify}. Partition {way_back} is for the next start: {contents}."
            ),
            false => print::out!(
                "The way back: {activate}, then {restart}, then {verify}. Partition {way_back}: {contents}."
            ),
        }
    }
    if let Some(other) = found.older_one {
        let (activate, contents) = activate(other);
        let saved_by = found.status.saved_by();
        let saved_by = saved_by.map_or_else(|| "one".to_owned(), |version| version.to_string());
        print::out!(
            "Partition {other} has {contents}, which is older than the {saved_by} that saved the settings, and may not be \
             able to read them. Only if what runs is bad: {activate}, then {restart}, then {verify}."
        );
    }
    match found.runs_from {
        _ if !found.is_good() => {}
        Some(_) if found.saved_by_newer => print::out!(
            "All is good, and this is remembered. If this older version is only a test, go back now."
        ),
        Some(_) => print::out!(
            "All is good, and this is remembered. Let it run for some days before anything else is written, and look \
             again after two days, which counts for the other switch: {verify}"
        ),
        None => print::out!(
            "Nothing is wrong that can be seen, and this is remembered. WHICH PARTITION RUNS IS NOT KNOWN, so nothing can \
             be installed."
        ),
    }
    Ok(())
}
