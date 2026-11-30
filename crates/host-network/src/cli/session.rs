//! A command that changes something, in one or more steps.
//!
//! All steps have one wish to stop, one lock, one file to go back to, and one result.

use std::collections::BTreeSet;
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, bail};
use connection_check::{ConnectionCheck, Probe, WatchReport};
use host_network::effect::Expectation;
use host_network::guard::UndoReason;
use host_network::manager::{Applied, Device};
use host_network::profile::PropertyDiff;
use host_network::{Change, Guard, Guarded, Manager, Settings, Snapshot};
use serde::Serialize;
use tokio::sync::watch;

use super::commands::{connection_checks, no_pause, stop_signal, tcp_checks};
use super::output::Notes;
use super::{ChangeArgs, Context, print};

/// How many files with earlier profiles are kept, for each kind of command.
const KEPT: usize = 20;
/// The files of changes, which `profiles restore --last` goes back to.
pub const CHANGE: &str = "before-";
/// The files of `profiles restore` itself.
pub const RESTORE: &str = "restore-";

/// A change that is wanted.
pub struct Wanted {
    pub what: String,
    pub change: Change,
    pub diffs: Vec<PropertyDiff>,
    /// What it is meant to lead to, if that is more than the change says.
    pub expectation: Option<Expectation>,
}

impl Wanted {
    pub fn new(what: impl Into<String>, change: Change) -> Self {
        let diffs = match &change {
            Change::Update {
                profile, settings, ..
            }
            | Change::Store {
                profile, settings, ..
            } => profile.settings.diff(settings),
            Change::Add { settings, .. } => Settings::new().diff(settings),
            _ => Vec::new(),
        };
        Self {
            what: what.into(),
            change,
            diffs,
            expectation: None,
        }
    }
}

/// Whether a network has to offer an IPv4 address, if the settings say that it comes from there.
#[derive(Debug, PartialEq, Eq)]
enum Offer {
    Needed,
    /// Only if the adapter has one already.
    AsBefore,
    /// It is not known whether there was one before the change that is taken back.
    NotKnown,
}

impl Offer {
    fn of(wanted: &Wanted, restore: bool) -> Self {
        let stays = matches!(
            wanted.change,
            Change::Update {
                activate_on: None,
                ..
            } | Change::Reapply { .. }
        );
        let same = !wanted.diffs.iter().any(|diff| diff.name == "ipv4.method");
        match (restore, stays && same) {
            (true, _) => Self::NotKnown,
            (false, true) => Self::AsBefore,
            (false, false) => Self::Needed,
        }
    }
}

/// How a step ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Made {
    /// The change is made.
    Yes,
    /// It is not, and everything is as it was.
    No,
    /// Nothing else must be done.
    End,
}

#[derive(Serialize)]
struct Step {
    what: String,
    diffs: Vec<PropertyDiff>,
    /// What works, but cannot survive the change.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    not_watched: Vec<String>,
    #[serde(flatten)]
    outcome: Outcome,
}

/// What became of a change.
#[derive(Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum Outcome {
    /// It only was asked what it would be.
    Planned,
    /// It was made, without a guard.
    Made {
        #[serde(skip_serializing_if = "Option::is_none")]
        applied: Option<Applied>,
    },
    /// It was made, and the connection survived it.
    Kept {
        applied: Applied,
        report: WatchReport,
    },
    /// It had to be undone.
    Undone {
        reason: UndoReason,
        complete: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        problem: Option<String>,
        /// What cannot be compared.
        #[serde(skip_serializing_if = "Vec::is_empty")]
        notes: Vec<String>,
        report: WatchReport,
    },
    /// It was not attempted, or failed without a guard.
    Failed {
        problem: String,
        /// Whether something can be different from before.
        #[serde(skip)]
        changed: bool,
    },
}

impl Outcome {
    /// Whether it is as it was wanted.
    const fn is_good(&self) -> bool {
        matches!(self, Self::Planned | Self::Made { .. } | Self::Kept { .. })
    }

    /// Whether the next step can be made.
    fn leads_to(&self) -> Made {
        match self {
            Self::Planned | Self::Made { .. } | Self::Kept { .. } => Made::Yes,
            Self::Undone {
                complete: true,
                reason,
                ..
            } => match reason {
                // What does not work before this step does not work before the next one either.
                UndoReason::Stopped | UndoReason::NotReady(_) => Made::End,
                _ => Made::No,
            },
            // Without a guard, it can be made in part.
            Self::Undone { .. } | Self::Failed { changed: true, .. } => Made::End,
            Self::Failed { .. } => Made::No,
        }
    }

    /// Whether something can be different from before.
    const fn leaves_something(&self) -> bool {
        match self {
            Self::Made { .. } | Self::Kept { .. } => true,
            Self::Planned => false,
            Self::Undone { complete, .. } => !*complete,
            Self::Failed { changed, .. } => *changed,
        }
    }

    /// Adds what was gone after a change was undone.
    fn without(self, gone: &[String]) -> Self {
        match self {
            Self::Undone {
                reason,
                problem,
                notes,
                report,
                ..
            } if !gone.is_empty() => {
                let gone = format!(
                    "this is not so any more, and NetworkManager cannot put it back: {}",
                    gone.join(", ")
                );
                let problem = problem.into_iter().chain([gone]).collect::<Vec<_>>();
                Self::Undone {
                    reason,
                    complete: false,
                    problem: Some(problem.join("; ")),
                    notes,
                    report,
                }
            }
            other => other,
        }
    }
}

impl From<Guarded> for Outcome {
    fn from(guarded: Guarded) -> Self {
        match guarded {
            Guarded::Kept(done, report) => Self::Kept {
                applied: done.applied,
                report,
            },
            Guarded::Undone {
                reason,
                outcome,
                notes,
                report,
            } => Self::Undone {
                reason,
                complete: outcome.is_ok(),
                problem: outcome.err(),
                notes,
                report,
            },
            other => Self::Failed {
                problem: format!("it is not known what became of it: {other:?}"),
                changed: true,
            },
        }
    }
}

#[derive(Default, Serialize)]
struct Document<'a> {
    dry_run: bool,
    steps: &'a [Step],
    problems: &'a [String],
    notes: &'a [String],
}

/// Says what became of a command that could not even begin.
pub fn print_failure(error: &anyhow::Error, dry_run: bool) -> Result<()> {
    print::document(&Document {
        dry_run,
        problems: &[chain(error)],
        ..Document::default()
    })
}

/// The wish that a command stops. It stays.
struct Stop(watch::Receiver<bool>);

impl Stop {
    fn listen() -> Result<Self> {
        let signal = stop_signal()?;
        no_pause()?;
        let (sender, receiver) = watch::channel(false);
        tokio::spawn(async move {
            signal.await;
            sender.send_replace(true);
        });
        Ok(Self(receiver))
    }

    fn is_there(&self) -> bool {
        *self.0.borrow()
    }

    async fn wait(&self) {
        // An error means that nobody can wish it any more.
        if self.0.clone().wait_for(|stop| *stop).await.is_err() {
            std::future::pending().await
        }
    }
}

/// A command that changes something.
pub struct Session<'a> {
    pub context: &'a Context,
    pub manager: &'a Manager,
    pub args: &'a ChangeArgs,
    prefix: &'static str,
    /// Without a guard, signals just end the program.
    stop: Option<Stop>,
    lock: Option<File>,
    said: Notes,
    /// The names of the checks that worked before one of the steps, and should still do.
    worked: BTreeSet<String>,
    /// The file to go back to, and what is in it.
    stored: Option<(PathBuf, Snapshot)>,
    /// Whether something may be different from what is in the file.
    changed: bool,
    steps: Vec<Step>,
    problems: Vec<String>,
    notes: Vec<String>,
}

/// Runs a command that changes something, and says what became of it.
pub async fn in_session(
    context: &Context,
    manager: &Manager,
    args: &ChangeArgs,
    prefix: &'static str,
    work: impl AsyncFnOnce(&mut Session<'_>) -> Result<()>,
) -> Result<ExitCode> {
    let guarded = args.is_guarded();
    if guarded {
        // Mistakes should be known before anything is changed.
        chosen_checks(context, args)?;
    }
    let mut session = Session {
        context,
        manager,
        args,
        prefix,
        stop: guarded.then(Stop::listen).transpose()?,
        lock: guarded.then(lock).transpose()?,
        said: Notes::new(),
        worked: BTreeSet::new(),
        stored: None,
        changed: false,
        steps: Vec::new(),
        problems: Vec::new(),
        notes: Vec::new(),
    };
    let result = work(&mut session).await;
    session.finish(result)
}

impl Session<'_> {
    /// Something worth knowing.
    pub fn note(&mut self, text: impl Into<String>) {
        let text = text.into();
        if !self.context.json {
            self.said.flush();
            print::line(&text);
        }
        self.notes.push(text);
    }

    /// Something that could not be done.
    pub fn problem(&mut self, text: impl Into<String>) {
        let text = text.into();
        if !self.context.json {
            self.said.say(text.clone());
        }
        self.problems.push(text);
    }

    /// Keeps others from making a change that is watched. Fails if somebody does.
    pub fn lock(&mut self) -> Result<()> {
        self.lock = Some(lock()?);
        Ok(())
    }

    /// Stores all profiles, if that was not done yet, and whose secrets a change is about to replace.
    pub async fn remember(&mut self, change: Option<&Change>) -> Result<()> {
        let secrets_of = change.and_then(Change::replaces_secrets_of);
        let Some((file, snapshot)) = &mut self.stored else {
            let stored = remember(self.manager, self.prefix, secrets_of).await?;
            self.stored = Some(stored);
            return Ok(());
        };
        let known = snapshot.secrets_of.get_or_insert_default();
        if secrets_of.is_some_and(|uuid| known.insert(uuid.to_owned())) {
            write_private(file, snapshot)?;
        }
        Ok(())
    }

    /// Says what became of something that cannot be watched. `changed` is whether something can be different.
    pub fn add_unwatched(&mut self, what: &str, result: host_network::Result<()>, changed: bool) {
        let outcome = match result {
            Ok(()) => Outcome::Made { applied: None },
            Err(error) => Outcome::Failed {
                problem: error.chain(),
                changed,
            },
        };
        if let Outcome::Failed { .. } = outcome {
            self.print_outcome(&outcome);
        }
        self.changed |= changed;
        self.steps.push(Step {
            what: what.to_owned(),
            diffs: Vec::new(),
            not_watched: Vec::new(),
            outcome,
        });
    }

    fn print_outcome(&self, outcome: &Outcome) {
        if self.context.json {
            return;
        }
        match outcome {
            Outcome::Failed { problem, .. } => self.said.say(format!("Failed: {problem}.")),
            outcome => {
                self.said.flush();
                print::outcome(outcome);
            }
        }
    }

    /// Makes a change, or only says what it would be.
    pub async fn make(&mut self, wanted: Wanted) -> Result<Made> {
        if self.stop.as_ref().is_some_and(Stop::is_there) {
            self.problem(format!("Not done, as it was stopped: {}.", wanted.what));
            return Ok(Made::End);
        }
        if !self.context.json {
            print::plan(&wanted.what, &wanted.diffs, self.args.dry_run);
        }
        if self.args.dry_run {
            self.add_step(wanted, Vec::new(), Outcome::Planned);
            return Ok(Made::Yes);
        }
        self.remember(Some(&wanted.change)).await?;
        let (outcome, not_watched) = if self.args.no_guard {
            (self.make_unguarded(&wanted).await, Vec::new())
        } else {
            self.make_guarded(&wanted).await
        };
        self.print_outcome(&outcome);
        self.note_worked(&outcome, &not_watched);
        let made = outcome.leads_to();
        self.changed |= outcome.leaves_something();
        self.add_step(wanted, not_watched, outcome);
        Ok(made)
    }

    /// Remembers what has to work before the next step. What could not survive a step that was kept is not
    /// expected any more.
    fn note_worked(&mut self, outcome: &Outcome, not_watched: &[String]) {
        match outcome {
            Outcome::Kept { report, .. } => {
                self.worked.retain(|name| !not_watched.contains(name));
                self.worked.extend(report.watched.iter().cloned());
            }
            Outcome::Undone { report, .. } => self.worked.extend(report.watched.iter().cloned()),
            _ => {}
        }
    }

    fn add_step(&mut self, wanted: Wanted, not_watched: Vec<String>, outcome: Outcome) {
        self.steps.push(Step {
            what: wanted.what,
            diffs: wanted.diffs,
            not_watched,
            outcome,
        });
    }

    async fn make_unguarded(&self, wanted: &Wanted) -> Outcome {
        match self.manager.change(&wanted.change).await {
            Ok(done) => Outcome::Made {
                applied: Some(done.applied),
            },
            Err(failed) => Outcome::Failed {
                problem: failed.error.chain(),
                changed: failed.changed,
            },
        }
    }

    async fn make_guarded(&self, wanted: &Wanted) -> (Outcome, Vec<String>) {
        let mut not_watched = Vec::new();
        let outcome = self.try_guarded(wanted, &mut not_watched).await;
        let outcome = outcome.unwrap_or_else(|error| Outcome::Failed {
            problem: chain(&error),
            changed: false,
        });
        (outcome, not_watched)
    }

    async fn try_guarded(&self, wanted: &Wanted, not_watched: &mut Vec<String>) -> Result<Outcome> {
        let change = &wanted.change;
        let devices = self.manager.devices().await?;
        let expectation = self.expectation(wanted, &devices).await?;
        let checks = self
            .checks(change, &devices, expectation.as_ref(), not_watched)
            .await?;
        let say = |text: &str| self.said.say(format!("Guard: {text}."));
        for name in &*not_watched {
            say(&format!("{name} cannot survive this, so it is not watched"));
        }
        if checks.is_empty() {
            bail!("there is nothing to watch. Use --no-guard to do it nevertheless");
        }
        let effect = async || match &expectation {
            Some(expectation) => expectation.read_missing().await,
            None => Ok(Vec::new()),
        };
        let others = read_others(wanted).await;
        if let Some(expectation) = expectation.as_ref().filter(|_| !others.is_empty()) {
            say(&format!(
                "what others than NetworkManager set up on {} is removed, which cannot be put back",
                expectation.interface()
            ));
        }
        let guard = self.guard(checks);
        let guarded = self
            .manager
            .change_guarded(change, &guard, effect, self.stopped(), say)
            .await?;
        let now = read_others(wanted).await;
        let gone = others.into_iter().filter(|other| !now.contains(other));
        let gone: Vec<_> = gone.collect();
        Ok(Outcome::from(guarded).without(&gone))
    }

    fn guard(&self, checks: Vec<ConnectionCheck>) -> Guard {
        let names = checks.iter().map(|check| check.name.clone());
        Guard {
            hold: Duration::from_secs(self.args.hold),
            grace: Duration::from_secs(self.args.grace),
            settle: Duration::from_secs(self.args.settle),
            retry: Duration::from_secs(self.args.retry),
            required: names.filter(|name| self.worked.contains(name)).collect(),
            ..Guard::new(checks)
        }
    }

    /// Completes when somebody wants the command to stop.
    async fn stopped(&self) {
        match &self.stop {
            Some(stop) => stop.wait().await,
            None => std::future::pending().await,
        }
    }

    /// What a change has to lead to.
    async fn expectation(
        &self,
        wanted: &Wanted,
        devices: &[Device],
    ) -> Result<Option<Expectation>> {
        if let Some(expectation) = &wanted.expectation {
            return Ok(Some(expectation.clone()));
        }
        let Some(expectation) = Expectation::of(&wanted.change, devices) else {
            return Ok(None);
        };
        Ok(Some(match Offer::of(wanted, self.is_restore()) {
            Offer::Needed => expectation,
            Offer::AsBefore => expectation.unless_missing_already().await?,
            Offer::NotKnown => expectation.without_offered_address(),
        }))
    }

    /// Whether the command goes back to what there was.
    fn is_restore(&self) -> bool {
        self.prefix == RESTORE
    }

    /// What has to keep working. Without what cannot survive the change even if all goes well.
    async fn checks(
        &self,
        change: &Change,
        devices: &[Device],
        expectation: Option<&Expectation>,
        not_watched: &mut Vec<String>,
    ) -> Result<Vec<ConnectionCheck>> {
        let mut checks = chosen_checks(self.context, self.args)?;
        let changed = expectation.and_then(|expectation| {
            let settings = expectation.settings()?;
            Some((expectation.interface(), settings))
        });
        let before = match changed {
            Some((interface, _)) => self.present_settings(interface, devices).await?,
            None => None,
        };
        let effects = Effects {
            down: match change {
                Change::Disconnect { interface, .. } => Some(interface),
                _ => None,
            },
            joins: match network(change, devices) {
                Some((interface, settings)) => {
                    let present = self.present_settings(interface, devices).await?;
                    present.is_some_and(|present| joins_another(&present, settings))
                }
                None => false,
            },
            settings: changed
                .zip(before.as_ref())
                .map(|((interface, after), before)| (interface, before, after)),
            restore: self.is_restore(),
        };
        checks.retain(|check| {
            let survives = effects.leave(check);
            if !survives {
                not_watched.push(check.name.clone());
            }
            survives
        });
        Ok(checks)
    }

    /// The settings that an adapter has, which can differ from those of its profile. If they cannot be read, those
    /// of the profile.
    async fn present_settings(
        &self,
        interface: &str,
        devices: &[Device],
    ) -> Result<Option<Settings>> {
        let mut devices = devices.iter();
        let device = devices.find(|device| device.interface == interface);
        let Some(active) = device.and_then(|device| device.active.as_ref()) else {
            return Ok(None);
        };
        if let Ok((applied, _)) = self.manager.applied(interface).await {
            return Ok(Some(applied));
        }
        let mut profiles = self.manager.profiles().await?.into_iter();
        let profile = profiles.find(|profile| profile.uuid == active.uuid);
        Ok(profile.map(|profile| profile.settings))
    }

    /// Says what became of everything.
    fn finish(mut self, result: Result<()>) -> Result<ExitCode> {
        if let Some((file, _)) = self.stored.take()
            && !self.changed
        {
            // There is nothing to go back from. It does not matter much if it stays.
            let _ = fs::remove_file(file);
        }
        // Nobody else has to wait until this is read.
        drop(self.lock.take());
        self.said.flush();
        if let Err(error) = result {
            if !self.context.json {
                return Err(error);
            }
            self.problems.push(chain(&error));
        }
        if self.context.json {
            print::document(&Document {
                dry_run: self.args.dry_run,
                steps: &self.steps,
                problems: &self.problems,
                notes: &self.notes,
            })?;
        }
        let good = self.steps.iter().all(|step| step.outcome.is_good());
        Ok(match good && self.problems.is_empty() {
            true => ExitCode::SUCCESS,
            false => ExitCode::FAILURE,
        })
    }
}

/// An error's message and causes, without saying the same twice.
pub fn chain(error: &anyhow::Error) -> String {
    let mut text = String::new();
    for cause in error.chain() {
        let next = cause.to_string();
        if text.is_empty() {
            text = next;
        } else if !text.ends_with(&next) {
            text.push_str(": ");
            text.push_str(&next);
        }
    }
    text
}

/// What the guard watches, as far as the user has a say in it.
fn chosen_checks(context: &Context, args: &ChangeArgs) -> Result<Vec<ConnectionCheck>> {
    let mut checks = match &args.check[..] {
        [] => connection_checks(&context.layout),
        addresses => tcp_checks(addresses),
    };
    for name in &args.ignore {
        let known: Vec<_> = checks.iter().map(|check| check.name.clone()).collect();
        checks.retain(|check| !check.name.eq_ignore_ascii_case(name));
        if checks.len() == known.len() {
            bail!(
                "{name:?} is not watched anyway. These are: {}",
                known.join(", ")
            );
        }
    }
    Ok(checks)
}

/// What a change that goes well leads to, as far as checks can notice.
struct Effects<'a> {
    /// An adapter goes down.
    down: Option<&'a str>,
    /// WiFi joins another network.
    joins: bool,
    /// An adapter has other settings than before.
    settings: Option<(&'a str, &'a Settings, &'a Settings)>,
    /// It is a way back.
    restore: bool,
}

impl Effects<'_> {
    /// Whether something can still work.
    fn leave(&self, check: &ConnectionCheck) -> bool {
        // Another WiFi network has another router, and may not have IPv6.
        if self.joins && matches!(check.name.as_str(), "router" | "IPv6") {
            return false;
        }
        check.probes.iter().all(|probe| match probe {
            Probe::Tcp {
                address,
                interface: Some(via),
                ..
            } => self.down != Some(via) && !self.cuts_off(address.ip(), via),
            _ => true,
        })
    }

    /// Whether an adapter loses the address with which it reaches a device. The network may offer it another
    /// one. But it is not known if there was one before the change that is taken back.
    fn cuts_off(&self, device: IpAddr, via: &str) -> bool {
        let Some((_, before, after)) = self.settings.filter(|(name, ..)| *name == via) else {
            return false;
        };
        let reaches = |settings: &Settings| {
            let mut own = settings.addresses().into_iter();
            own.any(|own| own.contains(device))
        };
        let method = match device {
            IpAddr::V4(_) => "ipv4.method",
            IpAddr::V6(_) => "ipv6.method",
        };
        let offered = matches!(after.get(method), Ok(Some(method)) if method == "auto");
        reaches(before) && !reaches(after) && (self.restore || !offered)
    }
}

/// What others than NetworkManager set up on an adapter that is brought back to its profile.
async fn read_others(wanted: &Wanted) -> Vec<String> {
    match &wanted.expectation {
        // It only matters for what is said about it.
        Some(expectation) => expectation.read_others().await.unwrap_or_default(),
        None => Vec::new(),
    }
}

/// The adapter that can join another WiFi network, and its settings then.
fn network<'a>(change: &'a Change, devices: &'a [Device]) -> Option<(&'a str, &'a Settings)> {
    let user = |uuid: &str| {
        let mut devices = devices.iter();
        let device = devices.find(|device| {
            let active = device.active.as_ref();
            active.is_some_and(|active| active.uuid == uuid)
        });
        device.map(|device| device.interface.as_str())
    };
    let (interface, settings) = match change {
        Change::Update {
            profile,
            settings,
            activate_on,
            ..
        } => (
            activate_on.as_deref().or_else(|| user(&profile.uuid)),
            settings,
        ),
        Change::Add {
            settings,
            activate_on,
            ..
        } => (activate_on.as_deref(), settings),
        Change::Activate { profile, interface } => (Some(interface.as_str()), &profile.settings),
        Change::Store { .. } | Change::Reapply { .. } | Change::Disconnect { .. } => return None,
    };
    Some((interface?, settings))
}

/// Whether an adapter that is in a WiFi network leaves it for another one.
fn joins_another(before: &Settings, after: &Settings) -> bool {
    let present = before.ssid();
    present.is_some() && present != after.ssid()
}

/// Where the profiles are stored before each change.
pub fn state_directory() -> Result<PathBuf> {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute());
    let base = match base {
        Some(base) => base,
        None => {
            let home = std::env::var_os("HOME").context("HOME is not set")?;
            Path::new(&home).join(".local/state")
        }
    };
    Ok(base.join("host-network"))
}

fn make_state_directory() -> Result<PathBuf> {
    let directory = state_directory()?;
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&directory)
        .with_context(|| format!("cannot make {}", directory.display()))?;
    Ok(directory)
}

/// Only one change can be watched at a time. Two guards would notice the same failure, and undo each other's
/// changes.
fn lock() -> Result<File> {
    let path = make_state_directory()?.join("lock");
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("cannot open {}", path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => bail!("another change is being watched"),
        Err(TryLockError::Error(error)) => {
            Err(error).with_context(|| format!("cannot lock {}", path.display()))
        }
    }
}

/// Stores all profiles, so that there is a way back, and the one whose secrets are about to be replaced.
async fn remember(
    manager: &Manager,
    prefix: &str,
    secrets_of: Option<&str>,
) -> Result<(PathBuf, Snapshot)> {
    let directory = make_state_directory()?;
    let mut snapshot = Snapshot::take(manager).await?;
    snapshot.secrets_of = Some(secrets_of.into_iter().map(str::to_owned).collect());
    let time = SystemTime::now().duration_since(UNIX_EPOCH);
    let time = time.unwrap_or_default().as_millis();
    let file = directory.join(format!("{prefix}{time:013}.json"));
    write_private(&file, &snapshot)?;
    let files = stored_files(&directory, prefix)?;
    for old in files.iter().rev().skip(KEPT) {
        // It does not matter much if it stays.
        let _ = fs::remove_file(old);
    }
    Ok((file, snapshot))
}

/// The stored files, oldest first.
fn stored_files(directory: &Path, prefix: &str) -> Result<Vec<PathBuf>> {
    let entries = match fs::read_dir(directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        entries => entries.with_context(|| format!("cannot read {}", directory.display()))?,
    };
    let mut files = Vec::new();
    for entry in entries {
        let path = entry?.path();
        let name = path.file_name().and_then(|name| name.to_str());
        if name.is_some_and(|name| name.starts_with(prefix) && name.ends_with(".json")) {
            files.push(path);
        }
    }
    // Times have the same number of digits.
    files.sort();
    Ok(files)
}

/// The file that the last change stored.
pub fn newest_file(directory: &Path) -> Result<PathBuf> {
    let files = stored_files(directory, CHANGE)?;
    files.into_iter().last().context("no change was made yet")
}

pub fn write_private(path: &Path, snapshot: &Snapshot) -> Result<()> {
    let text = serde_json::to_string_pretty(snapshot)?;
    let partial = path.with_extension("partial");
    let write = || -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&partial)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        fs::rename(&partial, path)
    };
    write().with_context(|| format!("cannot write {}", path.display()))
}

pub fn read_snapshot(path: &Path) -> Result<Snapshot> {
    let text =
        fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("{} is not a snapshot", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    #[test]
    fn the_newest_stored_file_is_found() {
        let directory = tempfile::tempdir().unwrap();
        let missing = newest_file(&directory.path().join("missing")).unwrap_err();
        assert_eq!(missing.to_string(), "no change was made yet");
        assert!(newest_file(directory.path()).is_err());
        for name in [
            "before-1700000001000.json",
            "before-1700000002000.json",
            "restore-1700000003000.json",
            "other.json",
            "lock",
        ] {
            write_private(&directory.path().join(name), &Snapshot::default()).unwrap();
        }
        let newest = newest_file(directory.path()).unwrap();
        assert!(newest.ends_with("before-1700000002000.json"));
        assert_eq!(read_snapshot(&newest).unwrap(), Snapshot::default());
        assert_eq!(stored_files(directory.path(), CHANGE).unwrap().len(), 2);
        assert_eq!(stored_files(directory.path(), RESTORE).unwrap().len(), 1);
    }

    #[test]
    fn causes_are_said_once() {
        let error = std::io::Error::other("the reason");
        let error = anyhow::Error::new(error).context("it failed: the reason");
        assert_eq!(chain(&error), "it failed: the reason");
        let error = anyhow::Error::msg("the reason").context("it failed");
        assert_eq!(chain(&error), "it failed: the reason");
    }

    fn settings(assignments: &[(&str, &str)]) -> Settings {
        let mut settings = Settings::new();
        for (name, value) in assignments {
            settings.set(name, value).unwrap();
        }
        settings
    }

    const NOTHING: Effects<'_> = Effects {
        down: None,
        joins: false,
        settings: None,
        restore: false,
    };

    #[test]
    fn checks_that_cannot_survive_are_known() {
        let address: SocketAddr = "192.0.2.1:80".parse().unwrap();
        let via = |interface| ConnectionCheck::device("switch", address, interface);
        let down = Effects {
            down: Some("eth1"),
            ..NOTHING
        };
        assert!(!down.leave(&via(Some("eth1"))));
        assert!(down.leave(&via(Some("eth2"))));
        assert!(down.leave(&via(None)));
        let joins = Effects {
            joins: true,
            ..NOTHING
        };
        assert!(joins.leave(&via(Some("eth1"))));
        for (name, after) in [("router", false), ("IPv6", false), ("IPv4", true)] {
            let check = ConnectionCheck::device(name, address, None);
            assert_eq!(joins.leave(&check), after, "{name}");
            assert!(NOTHING.leave(&check), "{name}");
        }
    }

    #[test]
    fn devices_need_an_address_in_their_network() {
        let device = "192.0.2.1:80".parse().unwrap();
        let check = |interface| ConnectionCheck::device("switch", device, Some(interface));
        let own = settings(&[("ipv4.addresses", "192.0.2.2/24")]);
        let same = settings(&[("ipv4.addresses", "192.0.2.3/24")]);
        let other = settings(&[("ipv4.addresses", "198.51.100.2/24")]);
        let offered = settings(&[("ipv4.method", "auto")]);
        let none = settings(&[("ipv4.method", "disabled")]);
        for (before, after, restore, survives) in [
            (&own, &same, false, true),
            (&own, &other, false, false),
            (&own, &none, false, false),
            // It may be offered an address, which a guard should find out. Unless there was none before.
            (&own, &offered, false, true),
            (&own, &offered, true, false),
            // It is reached in another way.
            (&other, &offered, true, true),
            (&offered, &none, false, true),
        ] {
            let effects = Effects {
                settings: Some(("eth1", before, after)),
                restore,
                ..NOTHING
            };
            assert_eq!(effects.leave(&check("eth1")), survives, "{after:?}");
            assert!(effects.leave(&check("eth2")), "{after:?}");
        }
    }

    #[test]
    fn steps_depend_on_those_before_them() {
        let undone = |reason, complete| Outcome::Undone {
            reason,
            complete,
            problem: None,
            notes: Vec::new(),
            report: WatchReport::default(),
        };
        let failed = |changed| Outcome::Failed {
            problem: String::new(),
            changed,
        };
        let broken = UndoReason::ConnectionFailed(String::new());
        for (outcome, next, left) in [
            (Outcome::Planned, Made::Yes, false),
            (Outcome::Made { applied: None }, Made::Yes, true),
            (undone(broken.clone(), true), Made::No, false),
            (undone(broken.clone(), false), Made::End, true),
            (undone(UndoReason::Stopped, true), Made::End, false),
            (
                undone(UndoReason::NotReady(String::new()), true),
                Made::End,
                false,
            ),
            (failed(false), Made::No, false),
            (failed(true), Made::End, true),
        ] {
            assert_eq!(outcome.leads_to(), next);
            assert_eq!(outcome.leaves_something(), left);
        }
    }

    #[test]
    fn what_is_gone_is_part_of_the_outcome() {
        let undone = || Outcome::Undone {
            reason: UndoReason::Stopped,
            complete: true,
            problem: None,
            notes: Vec::new(),
            report: WatchReport::default(),
        };
        assert!(matches!(
            undone().without(&[]),
            Outcome::Undone { complete: true, .. }
        ));
        let gone = ["eth1 has a route to 198.51.100.0/24".to_owned()];
        let Outcome::Undone {
            complete: false,
            problem: Some(problem),
            ..
        } = undone().without(&gone)
        else {
            panic!("it is not complete");
        };
        assert!(problem.ends_with(&gone[0]), "{problem}");
        let planned = Outcome::Planned.without(&gone);
        assert!(matches!(planned, Outcome::Planned));
    }

    #[test]
    fn addresses_are_expected_where_they_were() {
        let reapply = || Change::Reapply {
            interface: "eth1".to_owned(),
            settings: Settings::new(),
            version: 0,
        };
        let add = || Change::Add {
            settings: Settings::new(),
            storage: host_network::manager::Storage::Disk,
            activate_on: Some("eth1".to_owned()),
        };
        for (change, name, restore, offer) in [
            (reapply(), "ipv4.route-metric", false, Offer::AsBefore),
            (reapply(), "ipv4.method", false, Offer::Needed),
            (add(), "ipv4.route-metric", false, Offer::Needed),
            (reapply(), "ipv4.method", true, Offer::NotKnown),
            (add(), "ipv4.method", true, Offer::NotKnown),
        ] {
            let mut wanted = Wanted::new("change it", change);
            wanted.diffs = vec![PropertyDiff {
                name: name.to_owned(),
                before: None,
                after: None,
            }];
            assert_eq!(Offer::of(&wanted, restore), offer, "{name}");
        }
    }
}
