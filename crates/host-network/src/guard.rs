//! Changes that are undone if they cut the connection.
//!
//! This computer's connection is also the one over which somebody works on it, be it a person or an AI agent
//! that runs elsewhere. A wrong change cuts them off, and nobody is left to undo it. A guarded change runs to
//! its end on this computer: it checks that the change has the effect that it is meant to have, watches the
//! connection for a while, and puts everything back if something fails or if it is told to stop.
//!
//! What it takes to keep that promise:
//!
//! * Requests to NetworkManager are never given up. One that was sent can still be carried out, after
//!   everything was put back. Only the waiting in between ends when the guard is told to stop.
//! * A request that was refused changed nothing, so nothing is put back for it. What is different then was done
//!   by somebody else.
//! * What has to be put back is found out by looking, and not by remembering what was done. Every look compares
//!   the profile, the adapters and their settings with what there was before. It ends with a look that finds
//!   nothing, and takes several of them if a request was not answered.
//! * The parts are put back independently. One that fails does not keep the others from being put back.
//! * What is undone must not come back later, when NetworkManager looks for another profile by itself. Nothing shows
//!   whether NetworkManager could use it by itself before, so that is said and not compared.
//! * Nothing is deleted on disk, as netplan would rewrite all of its files. A new profile that got there stays, and
//!   is not used by itself.

mod undo;

use std::fmt;
use std::future::{Future, ready};
use std::pin::{Pin, pin};
use std::time::Duration;

use connection_check::{ConnectionCheck, WatchReport, watch, working};
use serde::Serialize;
use tokio::time::{Instant, sleep};

use crate::error::{Error, Result};
use crate::manager::{Activation, Applied, BringUp, Manager, Profile, Storage};
use crate::profile::{PropertyDiff, Settings};
use undo::{Before, Undo};

const EFFECT_POLL: Duration = Duration::from_millis(500);
/// How long an effect can be missing when the connection was watched. WiFi adapters that change to another
/// access point have none for a moment.
const EFFECT_TOLERANCE: Duration = Duration::from_secs(5);
/// The pause between two looks at what has to work before a change.
const READY_POLL: Duration = Duration::from_secs(1);

/// Something to change.
#[derive(Debug, Clone, PartialEq)]
pub enum Change {
    /// Store other settings in a profile, and bring them to the adapter that uses it.
    Update {
        /// The profile, as it was read before.
        profile: Box<Profile>,
        /// Its new settings.
        settings: Settings,
        /// Where they are stored.
        storage: Storage,
        /// Use the profile on this adapter afterwards. Otherwise, a profile that no adapter uses is only
        /// stored.
        activate_on: Option<String>,
    },
    /// Store other settings in a profile, or the same ones elsewhere, and leave the adapter that uses it as it is.
    Store {
        /// The profile, as it was read before.
        profile: Box<Profile>,
        /// The settings that are stored.
        settings: Settings,
        /// Where they are stored.
        storage: Storage,
    },
    /// Store a new profile.
    Add {
        /// Its settings. If the change is guarded, they need a UUID that no other profile has.
        settings: Settings,
        /// Where it is stored.
        storage: Storage,
        /// Use the profile on this adapter. Otherwise, NetworkManager uses it when it can, if the settings say
        /// so.
        activate_on: Option<String>,
    },
    /// Use a stored profile, with its current settings.
    Activate {
        /// The profile.
        profile: Box<Profile>,
        /// The adapter.
        interface: String,
    },
    /// Give an adapter other settings, until its profile is used again. The profile stays as it is.
    Reapply {
        /// The adapter.
        interface: String,
        /// Its new settings.
        settings: Settings,
        /// The version of the old settings. See [`Manager::applied`].
        version: u64,
    },
    /// Take an adapter down, if it is not, and say whether it stays so.
    Disconnect {
        /// The adapter.
        interface: String,
        /// Whether NetworkManager may use profiles on it by itself afterwards.
        autoconnect: bool,
    },
}

/// What a change did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Done {
    /// The profile that was changed or is used now.
    pub profile: Option<String>,
    /// What changed in it.
    pub diffs: Vec<PropertyDiff>,
    /// How that reached the adapter.
    pub applied: Applied,
}

/// A change without a guard that failed. It is not undone.
#[derive(Debug, thiserror::Error)]
#[error("{error}")]
#[non_exhaustive]
pub struct Failed {
    /// Why.
    pub error: Error,
    /// Whether something can be different from before. Not if NetworkManager refused the change.
    pub changed: bool,
}

impl From<Failed> for Error {
    fn from(failed: Failed) -> Self {
        failed.error
    }
}

/// How a change is watched.
#[derive(Debug, Clone)]
pub struct Guard {
    /// How long the connection has to survive the change.
    pub hold: Duration,
    /// How long it can fail before the change is undone.
    pub grace: Duration,
    /// How long the change can take to have its effect.
    pub settle: Duration,
    /// The pause between attempts to undo the change.
    pub retry: Duration,
    /// How long it is tried to undo the change.
    pub give_up: Duration,
    /// What has to work, if it worked before.
    pub checks: Vec<ConnectionCheck>,
    /// The names of those checks that have to work before the change, because they did before an earlier one.
    /// The change is not made if they do not within `grace`.
    pub required: Vec<String>,
}

impl Guard {
    /// A guard with times that suit most changes.
    #[must_use]
    pub const fn new(checks: Vec<ConnectionCheck>) -> Self {
        Self {
            hold: Duration::from_secs(60),
            grace: Duration::from_secs(30),
            settle: Duration::from_secs(30),
            retry: Duration::from_secs(5),
            give_up: Duration::from_secs(15 * 60),
            checks,
            required: Vec::new(),
        }
    }
}

/// The result of a guarded change.
#[derive(Debug)]
#[non_exhaustive]
pub enum Guarded {
    /// The change was made, and the connection survived it.
    Kept(Done, WatchReport),
    /// The change had to be undone.
    Undone {
        /// Why.
        reason: UndoReason,
        /// Whether everything that can be compared is as it was. If not, what is in the way.
        outcome: Result<(), String>,
        /// What cannot be compared: what NetworkManager does not do by itself now, and may have done before.
        notes: Vec<String>,
        /// What was seen before.
        report: WatchReport,
    },
}

/// Why a guarded change was undone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
#[non_exhaustive]
pub enum UndoReason {
    /// The guard was told to stop.
    Stopped,
    /// Something did not work any more before the change, so it was not made.
    NotReady(String),
    /// Something that worked before the change did not work any more.
    ConnectionFailed(String),
    /// The change did not have the effect that it was meant to have.
    NoEffect(String),
    /// The change itself failed.
    ChangeFailed(String),
}

impl fmt::Display for UndoReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stopped => f.write_str("told to stop"),
            Self::NotReady(why)
            | Self::ConnectionFailed(why)
            | Self::NoEffect(why)
            | Self::ChangeFailed(why) => f.write_str(why),
        }
    }
}

impl From<Error> for UndoReason {
    fn from(error: Error) -> Self {
        Self::ChangeFailed(error.chain())
    }
}

impl Change {
    /// The settings that the change stores or gives to an adapter.
    #[must_use]
    pub const fn settings(&self) -> Option<&Settings> {
        match self {
            Self::Update { settings, .. }
            | Self::Store { settings, .. }
            | Self::Add { settings, .. }
            | Self::Reapply { settings, .. } => Some(settings),
            Self::Activate { .. } | Self::Disconnect { .. } => None,
        }
    }

    /// The UUID of the profile whose secrets the change replaces.
    #[must_use]
    pub fn replaces_secrets_of(&self) -> Option<&str> {
        match self {
            Self::Update {
                profile, settings, ..
            }
            | Self::Store {
                profile, settings, ..
            } => settings.has_secrets().then_some(&profile.uuid),
            _ => None,
        }
    }

    /// Whether a profile gets to disk that was not there. A guard does that at last, as it cannot be undone well:
    /// there can be another version of the profile on disk, and netplan rewrites all of its files if one profile
    /// is deleted there.
    const fn moves_to_disk(&self) -> bool {
        match self {
            Self::Update {
                profile, storage, ..
            }
            | Self::Store {
                profile, storage, ..
            } => matches!(storage, Storage::Disk) && profile.in_memory,
            Self::Add { storage, .. } => matches!(storage, Storage::Disk | Storage::Keep),
            _ => false,
        }
    }

    /// Where a profile is stored.
    const fn storage(&self) -> Storage {
        match self {
            Self::Update { storage, .. }
            | Self::Store { storage, .. }
            | Self::Add { storage, .. } => *storage,
            _ => Storage::Keep,
        }
    }

    /// Where a profile is stored until the change is kept.
    const fn storage_at_first(&self) -> Storage {
        match self {
            Self::Update { .. } | Self::Store { .. } if self.moves_to_disk() => Storage::Keep,
            Self::Add { .. } if self.moves_to_disk() => Storage::Memory,
            _ => self.storage(),
        }
    }
}

/// What a change stored.
#[derive(Debug, Default)]
struct Stored {
    profile: Option<Profile>,
    diffs: Vec<PropertyDiff>,
    /// Whether an adapter used the profile before.
    was_used: bool,
}

/// What was done, as far as undoing it has to know.
#[derive(Debug, Default)]
struct Record {
    /// Whether something was stored, or may have been. Not if NetworkManager refused that.
    stored: bool,
    /// The settings that were stored, if they could be read.
    settings: Option<Settings>,
    /// Whether an adapter got the change, or may have got it.
    brought_up: bool,
    /// Whether a request was not answered.
    unanswered: bool,
}

/// The wish that a guard stops. It stays.
struct Stop<'a, F> {
    wish: Pin<&'a mut F>,
    stopped: bool,
}

impl<F: Future<Output = ()>> Stop<'_, F> {
    async fn wait(&mut self) {
        if !self.stopped {
            self.wish.as_mut().await;
            self.stopped = true;
        }
    }

    /// Does something that can be given up.
    async fn unless_stopped<T>(
        &mut self,
        work: impl Future<Output = Result<T, UndoReason>>,
    ) -> Result<T, UndoReason> {
        tokio::select! {
            biased;
            () = self.wait() => Err(UndoReason::Stopped),
            result = work => result,
        }
    }

    async fn check(&mut self) -> Result<(), UndoReason> {
        self.unless_stopped(ready(Ok(()))).await
    }
}

/// A guarded change on its way.
struct Attempt<'a, E> {
    manager: &'a Manager,
    change: &'a Change,
    guard: &'a Guard,
    before: &'a Before,
    checks: &'a [ConnectionCheck],
    effect: E,
    record: Record,
}

impl Manager {
    /// Makes a change, without a guard.
    ///
    /// # Errors
    ///
    /// When the change fails, or when NetworkManager stores something else. It is not undone then. What was stored
    /// is where it should be, also if no adapter came up with it.
    pub async fn change(&self, change: &Change) -> Result<Done, Failed> {
        let mut record = Record::default();
        let made = self.make(change, &mut record).await;
        made.map_err(|error| Failed {
            error,
            changed: record.changed(),
        })
    }

    async fn make(&self, change: &Change, record: &mut Record) -> Result<Done> {
        check_secrets(change)?;
        let secrets = match change {
            Change::Update { profile, .. } | Change::Store { profile, .. } => {
                self.present_secrets(profile, change).await
            }
            _ => Ok(Settings::new()),
        };
        // Without a way back, other secrets are no reason not to change one.
        let secrets = secrets.unwrap_or_default();
        let stored = self
            .store(change, change.storage(), &secrets, record)
            .await?;
        let (applied, activation) = self.bring_up_change(change, &stored, record).await?;
        if let Some(activation) = activation {
            self.wait_for(&activation).await?;
        }
        Ok(stored.done(applied))
    }

    /// Stores what a change wants to have stored. Other secrets of the profile have to be sent together with
    /// new ones, or NetworkManager forgets them.
    async fn store(
        &self,
        change: &Change,
        storage: Storage,
        secrets: &Settings,
        record: &mut Record,
    ) -> Result<Stored> {
        match change {
            Change::Update {
                profile, settings, ..
            }
            | Change::Store {
                profile, settings, ..
            } => {
                let mut sent = settings.clone();
                if sent.has_secrets() {
                    sent.add_hidden(secrets);
                }
                // NetworkManager can use it by itself because it is stored.
                let was_used = self.is_used(profile).await;
                let updated = self.request_update(profile, &sent, storage, true).await;
                record.noting_stored(updated)?;
                // The object can be another one now.
                let updated = self.profile(&profile.uuid).await?;
                record.settings = Some(updated.settings.clone());
                verify_stored(&sent, &updated, &profile.settings)?;
                Ok(Stored {
                    diffs: profile.settings.diff(&updated.settings),
                    profile: Some(updated),
                    was_used,
                })
            }
            Change::Add {
                settings,
                activate_on,
                ..
            } => {
                let for_later = activate_on.is_none();
                let added = self.request_addition(settings, storage, for_later).await;
                let added = record.noting_stored(added)?;
                let added = self.added(added, settings).await?;
                verify_stored(settings, &added, &Settings::new())?;
                Ok(Stored {
                    diffs: Settings::new().diff(&added.settings),
                    profile: Some(added),
                    was_used: false,
                })
            }
            Change::Activate { profile, .. } => Ok(Stored {
                profile: Some(profile.as_ref().clone()),
                ..Stored::default()
            }),
            Change::Reapply { .. } | Change::Disconnect { .. } => Ok(Stored::default()),
        }
    }

    /// Asks NetworkManager to bring what was stored to the adapter, without waiting for it.
    async fn bring_up_change(
        &self,
        change: &Change,
        stored: &Stored,
        record: &mut Record,
    ) -> Result<(Applied, Option<Activation>)> {
        let gently = !change.settings().is_some_and(Settings::has_secrets);
        match (change, &stored.profile) {
            (
                Change::Update {
                    activate_on: None, ..
                },
                Some(profile),
            ) => {
                let way = self.bring_up(profile, gently).await;
                Ok(reached(record.noting_use(way)?))
            }
            (
                Change::Update {
                    activate_on: Some(interface),
                    ..
                }
                | Change::Add {
                    activate_on: Some(interface),
                    ..
                }
                | Change::Activate { interface, .. },
                Some(profile),
            ) => {
                let device = self.device(interface).await;
                let active = device.ok().and_then(|device| device.active);
                if active.is_some_and(|active| active.up && active.uuid == profile.uuid) {
                    let way = self.bring_up(profile, gently).await;
                    return Ok(reached(record.noting_use(way)?));
                }
                let activation = self.request_activation(profile, Some(interface)).await;
                let activation = record.noting_use(activation)?;
                Ok((Applied::Reactivated, Some(activation)))
            }
            (
                Change::Reapply {
                    interface,
                    settings,
                    version,
                },
                _,
            ) => {
                let (old, _) = self.applied(interface).await?;
                let reapplied = self.reapply_with(interface, settings, *version).await;
                record.noting_use(reapplied)?;
                let (now, _) = self.applied(interface).await?;
                let what = format!("what {interface} uses now");
                verify(what, settings, &now, &old, "")?;
                Ok((Applied::Reapplied, None))
            }
            (
                Change::Disconnect {
                    interface,
                    autoconnect,
                },
                _,
            ) => {
                let device = self.device(interface).await?;
                let down = device.active.is_some();
                if down {
                    let disconnected = self.disconnect(interface).await;
                    record.noting_use(disconnected)?;
                }
                // Going down means that it is not used by itself.
                if *autoconnect != (device.autoconnect && !down) {
                    let said = self.set_autoconnect(interface, *autoconnect).await;
                    record.noting_use(said)?;
                }
                Ok((Applied::Disconnected, None))
            }
            (Change::Store { .. }, _) if stored.was_used => Ok((Applied::LeftAlone, None)),
            (Change::Store { .. }, Some(profile)) if self.is_used(profile).await => {
                Ok((Applied::ByItself, None))
            }
            _ => Ok((Applied::NotActive, None)),
        }
    }

    /// Whether an adapter uses a profile. It only matters for what is said about it.
    async fn is_used(&self, profile: &Profile) -> bool {
        let devices = self.devices().await.unwrap_or_default();
        devices.iter().any(|device| {
            let active = device.active.as_ref();
            active.is_some_and(|active| active.uuid == profile.uuid)
        })
    }

    /// Does the part of a guarded change that comes last, if there is one.
    async fn move_to_disk(
        &self,
        change: &Change,
        stored: &mut Stored,
        record: &mut Record,
    ) -> Result<()> {
        if !change.moves_to_disk() {
            return Ok(());
        }
        let Some(profile) = &mut stored.profile else {
            return Ok(());
        };
        // It may have changed while it was watched.
        let now = self.profile(&profile.uuid).await?;
        let moved = self.update(&now, &now.settings, Storage::Disk).await;
        let moved = record.noting(moved)?;
        verify_stored(&now.settings, &moved, &now.settings)?;
        *profile = moved;
        Ok(())
    }

    /// Makes a change, and puts everything back if it does not have its effect or if the connection fails.
    ///
    /// `effect` says what is still missing. It is asked until nothing is missing, and again at the end.
    ///
    /// `stop` ends the watch early, and undoes the change. Before the change, it only ends the call. While
    /// things are put back, it has no effect.
    ///
    /// `progress` is told what is going on. It must not panic, as nothing would be undone then. Mind that
    /// `eprintln!` panics once the terminal is gone.
    ///
    /// The returned future has to be polled to its end. Dropping it, for example by a timeout around it, leaves
    /// the change in place, with nobody to undo it. Use `stop` instead.
    ///
    /// # Errors
    ///
    /// When the change was not attempted. A change that failed is not an error, but [`Guarded::Undone`].
    pub async fn change_guarded(
        &self,
        change: &Change,
        guard: &Guard,
        effect: impl AsyncFn() -> Result<Vec<String>>,
        stop: impl Future<Output = ()>,
        mut progress: impl FnMut(&str),
    ) -> Result<Guarded> {
        check_secrets(change)?;
        let wish = pin!(stop);
        let mut stop = Stop {
            wish,
            stopped: false,
        };
        let mut report = WatchReport::default();
        let ready = ready_to_start(guard, &mut progress);
        let prepare = async { Ok((ready.await?, self.before(change).await)) };
        let ((checks, broken), before) = match stop.unless_stopped(prepare).await {
            Ok((checks, before)) => (checks, before?),
            // Nothing was done yet.
            Err(reason) => {
                return Ok(Guarded::Undone {
                    reason,
                    outcome: Ok(()),
                    notes: Vec::new(),
                    report,
                });
            }
        };
        for check in broken {
            progress(&format!(
                "{} does not work, so it is not watched",
                check.name
            ));
        }
        if checks.is_empty() && !guard.checks.is_empty() {
            return Err(Error::Unsupported(
                "nothing works, so there is no connection to guard. A change that is meant to repair it has \
                 to be made without a guard (--no-guard)"
                    .to_owned(),
            ));
        }
        for text in before.warnings() {
            progress(&text);
        }
        report.watched = checks.iter().map(|check| check.name.clone()).collect();

        progress("making the change");
        let mut attempt = Attempt {
            manager: self,
            change,
            guard,
            before: &before,
            checks: &checks,
            effect,
            record: Record::default(),
        };
        let result = attempt.run(&mut stop, &mut report, &mut progress).await;
        let record = attempt.record;
        let reason = match result {
            Ok(done) => return Ok(Guarded::Kept(done, report)),
            Err(reason) => reason,
        };
        progress(&format!("undoing the change: {reason}"));
        let undo = Undo::new(self, &before, change, &record);
        let (outcome, notes) = undo.run(guard.retry, guard.give_up, &mut progress).await;
        Ok(Guarded::Undone {
            reason,
            outcome,
            notes,
            report,
        })
    }
}

impl<E> Attempt<'_, E>
where
    E: AsyncFn() -> Result<Vec<String>>,
{
    async fn run<S: Future<Output = ()>>(
        &mut self,
        stop: &mut Stop<'_, S>,
        report: &mut WatchReport,
        progress: &mut impl FnMut(&str),
    ) -> Result<Done, UndoReason> {
        let record = &mut self.record;
        let mut stored = self
            .manager
            .store(
                self.change,
                self.change.storage_at_first(),
                &self.before.secrets,
                record,
            )
            .await?;
        stop.check().await?;
        let brought_up = self
            .manager
            .bring_up_change(self.change, &stored, record)
            .await;
        let (mut applied, activation) = brought_up?;
        let settled = stop.unless_stopped(self.settle(activation)).await;
        match settled {
            Err(UndoReason::NoEffect(missing)) if self.can_insist(applied) => {
                progress(&format!("{missing}; taking the adapter down and up"));
                let activation = self.insist(&stored).await?;
                applied = Applied::Reactivated;
                stop.unless_stopped(self.settle(Some(activation))).await?;
            }
            settled => settled?,
        }
        progress(&format!(
            "changed; watching {} for {} s",
            report.watched.join(", "),
            self.guard.hold.as_secs()
        ));
        stop.unless_stopped(self.watch(report, progress)).await?;
        let manager = self.manager;
        manager
            .move_to_disk(self.change, &mut stored, &mut self.record)
            .await?;
        // NetworkManager can have used it by itself in the meantime.
        if applied == Applied::NotActive
            && let Some(profile) = &stored.profile
            && manager.is_used(profile).await
        {
            applied = Applied::ByItself;
        }
        Ok(stored.done(applied))
    }

    /// Waits until the change has its effect.
    async fn settle(&self, activation: Option<Activation>) -> Result<(), UndoReason> {
        if let Some(activation) = activation {
            self.manager.wait_for(&activation).await?;
        }
        wait_for(&self.effect, self.guard.settle).await
    }

    /// Whether the adapter can be taken down and up if a change while it was up has no effect. That is for
    /// those who want a profile to be used, and not for small changes of it.
    const fn can_insist(&self, applied: Applied) -> bool {
        matches!(self.change, Change::Activate { .. }) && matches!(applied, Applied::Reapplied)
    }

    async fn insist(&mut self, stored: &Stored) -> Result<Activation> {
        let (Change::Activate { interface, .. }, Some(profile)) = (self.change, &stored.profile)
        else {
            return Err(Error::unexpected("a change", "it does not use a profile"));
        };
        let activation = self
            .manager
            .request_activation(profile, Some(interface))
            .await;
        self.record.noting(activation)
    }

    async fn watch(
        &self,
        report: &mut WatchReport,
        progress: &mut impl FnMut(&str),
    ) -> Result<(), UndoReason> {
        let Guard { hold, grace, .. } = *self.guard;
        let failure = watch(self.checks, hold, grace, report, progress).await;
        if let Some(why) = failure {
            return Err(UndoReason::ConnectionFailed(why));
        }
        // What NetworkManager set up can be taken away again, for example when a lease ends.
        let tolerance = EFFECT_TOLERANCE.min(grace).min(self.guard.settle);
        wait_for(&self.effect, tolerance).await
    }
}

impl Record {
    /// Whether something can be different from before.
    const fn changed(&self) -> bool {
        self.stored || self.brought_up || self.unanswered
    }

    /// Remembers whether a request was not answered.
    fn noting<T>(&mut self, result: Result<T>) -> Result<T> {
        self.unanswered |= result.as_ref().is_err_and(Error::is_unanswered);
        result
    }

    /// The same for a request to store something.
    fn noting_stored<T>(&mut self, result: Result<T>) -> Result<T> {
        self.stored |= !result.as_ref().is_err_and(Error::is_refusal);
        self.noting(result)
    }

    /// The same for a request to change an adapter. Nobody was asked if there is no such adapter.
    fn noting_use<T>(&mut self, result: Result<T>) -> Result<T> {
        let nothing =
            |error: &Error| error.is_refusal() || matches!(error, Error::NoSuchAdapter(_));
        self.brought_up |= !result.as_ref().is_err_and(nothing);
        self.noting(result)
    }
}

impl Stored {
    fn done(self, applied: Applied) -> Done {
        Done {
            profile: self.profile.map(|profile| profile.id),
            diffs: self.diffs,
            applied,
        }
    }
}

fn reached(way: BringUp) -> (Applied, Option<Activation>) {
    match way {
        BringUp::Reapplied => (Applied::Reapplied, None),
        BringUp::NotActive => (Applied::NotActive, None),
        BringUp::Activating(activation) => (Applied::Reactivated, Some(activation)),
    }
}

/// NetworkManager ignores secrets when it changes an adapter that is up.
fn check_secrets(change: &Change) -> Result<()> {
    if matches!(change, Change::Reapply { settings, .. } if settings.has_secrets()) {
        return Err(Error::Unsupported(
            "a secret cannot be changed only for a while".to_owned(),
        ));
    }
    Ok(())
}

/// Checks that NetworkManager stored what it was given.
fn verify_stored(wanted: &Settings, stored: &Profile, old: &Settings) -> Result<()> {
    let what = format!("the stored profile {:?}", stored.id);
    let hint = if stored.in_memory {
        ""
    } else {
        ". On Ubuntu, netplan stores profiles, and does not know all settings"
    };
    verify(what, wanted, &stored.settings, old, hint)
}

/// Checks that what was sent came back, that what was removed stays away, and that NetworkManager only added
/// what it is known to add. The hint is for settings that did not come back.
fn verify(
    what: String,
    wanted: &Settings,
    stored: &Settings,
    old: &Settings,
    hint: &str,
) -> Result<()> {
    let without_secrets = |settings: &Settings| {
        let mut settings = settings.clone();
        settings.remove_secrets();
        settings
    };
    let (wanted, stored) = (without_secrets(wanted), without_secrets(stored));
    let old = old.list();
    let text = |value: &Option<String>| value.clone().unwrap_or_else(|| "nothing".to_owned());
    let mut lost = false;
    let mut wrong = Vec::new();
    for diff in wanted.diff(&stored) {
        let came_back = diff.after.as_ref() == old.get(&diff.name);
        if diff.before.is_none() && !came_back && is_usual_addition(&diff, &wanted) {
            continue;
        }
        lost |= diff.before.is_some();
        wrong.push(format!(
            "{} is {} and not {}",
            diff.name,
            text(&diff.after),
            text(&diff.before)
        ));
    }
    if wrong.is_empty() {
        return Ok(());
    }
    let hint = if lost { hint } else { "" };
    Err(Error::unexpected(
        what,
        format!("{}{hint}", wrong.join(", ")),
    ))
}

/// Whether NetworkManager or netplan adds a setting that is not there.
fn is_usual_addition(diff: &PropertyDiff, wanted: &Settings) -> bool {
    let security = wanted.get("wifi-security.key-mgmt").ok().flatten();
    match diff.name.as_str() {
        "ipv4.method" | "ipv6.method" | "802-11-wireless.mode" => true,
        "wifi-security.pmf" => {
            diff.after.as_deref() == Some("required")
                && matches!(security.as_deref(), Some("sae" | "owe"))
        }
        name => name.starts_with("connection."),
    }
}

/// Finds out which checks work and which do not. Waits for those that have to.
async fn ready_to_start(
    guard: &Guard,
    progress: &mut impl FnMut(&str),
) -> Result<(Vec<ConnectionCheck>, Vec<ConnectionCheck>), UndoReason> {
    let deadline = Instant::now().checked_add(guard.grace);
    loop {
        let (good, bad) = working(&guard.checks).await;
        let names = bad.iter().map(|check| &check.name);
        let missing: Vec<_> = names.filter(|name| guard.required.contains(name)).collect();
        if missing.is_empty() {
            return Ok((good, bad));
        }
        let missing = missing.iter().map(|name| name.as_str());
        let missing = missing.collect::<Vec<_>>().join(", ");
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(UndoReason::NotReady(format!(
                "{missing} worked before, and does not any more, so this was not tried"
            )));
        }
        progress(&format!("waiting until this works again: {missing}"));
        sleep(READY_POLL.min(guard.grace)).await;
    }
}

/// Waits until a change has its effect.
async fn wait_for(
    effect: &impl AsyncFn() -> Result<Vec<String>>,
    settle: Duration,
) -> Result<(), UndoReason> {
    // Without a deadline if it is too far away to be a time.
    let deadline = Instant::now().checked_add(settle);
    loop {
        let missing = match effect().await {
            Ok(missing) if missing.is_empty() => return Ok(()),
            Ok(missing) => missing.join(", "),
            Err(error) => error.chain(),
        };
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(UndoReason::NoEffect(missing));
        }
        sleep(EFFECT_POLL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(assignments: &[(&str, &str)]) -> Settings {
        let mut settings = Settings::new();
        for (name, value) in assignments {
            settings.set(name, value).unwrap();
        }
        settings
    }

    /// Old, wanted and stored settings, and what is wrong with them.
    type Case<'a> = (
        &'a [(&'a str, &'a str)],
        &'a [(&'a str, &'a str)],
        &'a [(&'a str, &'a str)],
        Option<&'a str>,
    );

    #[test]
    fn what_was_sent_has_to_come_back() {
        const METHOD: (&str, &str) = ("ipv4.method", "auto");
        const GATEWAY: (&str, &str) = ("ipv4.gateway", "192.0.2.1");
        const SAE: (&str, &str) = ("wifi-security.key-mgmt", "sae");
        const PSK: (&str, &str) = ("wifi-security.key-mgmt", "wpa-psk");
        const PMF: (&str, &str) = ("wifi-security.pmf", "required");
        const METERED: (&str, &str) = ("connection.metered", "yes");
        let cases: [Case<'_>; 13] = [
            (&[], &[METHOD], &[METHOD], None),
            (&[], &[], &[METHOD], None),
            (
                &[],
                &[METHOD],
                &[],
                Some("ipv4.method is nothing and not auto. Hint"),
            ),
            (
                &[],
                &[METHOD],
                &[("ipv4.method", "disabled")],
                Some("ipv4.method is disabled and not auto. Hint"),
            ),
            (
                &[],
                &[],
                &[GATEWAY],
                Some("ipv4.gateway is 192.0.2.1 and not nothing"),
            ),
            (&[GATEWAY], &[], &[], None),
            (
                &[GATEWAY],
                &[],
                &[GATEWAY],
                Some("ipv4.gateway is 192.0.2.1 and not nothing"),
            ),
            (&[], &[], &[METERED], None),
            (
                &[METERED],
                &[],
                &[METERED],
                Some("connection.metered is yes and not nothing"),
            ),
            (&[PSK], &[SAE], &[SAE, PMF], None),
            (
                &[PSK],
                &[PSK],
                &[PSK, PMF],
                Some("wifi-security.pmf is required and not nothing"),
            ),
            (
                &[PSK],
                &[PSK, PMF],
                &[PSK],
                Some("wifi-security.pmf is nothing and not required. Hint"),
            ),
            (&[PSK], &[PSK, ("wifi-security.psk", "new")], &[PSK], None),
        ];
        for (old, wanted, stored, wrong) in cases {
            let (wanted, stored) = (settings(wanted), settings(stored));
            let result = verify("it".to_owned(), &wanted, &stored, &settings(old), ". Hint");
            let found = result.err().map(|error| match error {
                Error::Unexpected { why, .. } => why,
                other => other.to_string(),
            });
            assert_eq!(found.as_deref(), wrong);
        }
    }

    #[tokio::test]
    async fn no_time_is_too_long_to_wait() {
        let nothing = async || Ok(Vec::new());
        assert_eq!(wait_for(&nothing, Duration::MAX).await, Ok(()));
    }

    #[tokio::test]
    async fn a_wish_to_stop_stays() {
        let mut wish = pin!(ready(()));
        let mut stop = Stop {
            wish: wish.as_mut(),
            stopped: false,
        };
        assert_eq!(stop.check().await, Err(UndoReason::Stopped));
        assert_eq!(stop.check().await, Err(UndoReason::Stopped));
    }
}
