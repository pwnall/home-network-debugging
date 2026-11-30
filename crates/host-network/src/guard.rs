//! Changes that are undone if they cut the connection.
//!
//! This computer's connection is also the one over which somebody works on it, be it a person or an AI agent
//! that runs elsewhere. A wrong change cuts them off, and nobody is left to undo it. A guarded change runs to
//! its end on this computer: it checks that the change has the effect that it is meant to have, watches the
//! connection for a while, and puts everything back if something fails or if it is told to stop.

use std::fmt;
use std::future::Future;
use std::pin::pin;
use std::time::Duration;

use connection_check::{ConnectionCheck, WatchReport, watch, working};
use serde::Serialize;
use tokio::time::{Instant, sleep};

use crate::error::{Error, Result};
use crate::manager::{Applied, Manager, Profile, Storage};
use crate::profile::{PropertyDiff, Settings};

const EFFECT_POLL: Duration = Duration::from_millis(500);
/// How long to keep trying to put things back.
const UNDO_LIMIT: Duration = Duration::from_secs(15 * 60);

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
    },
    /// Store a new profile and use it.
    Add {
        /// Its settings.
        settings: Settings,
        /// The adapter that is going to use it.
        interface: String,
        /// Where it is stored.
        storage: Storage,
    },
    /// Use a stored profile, with its current settings.
    Activate {
        /// The profile.
        profile: Box<Profile>,
        /// The adapter.
        interface: String,
    },
    /// Take an adapter down.
    Disconnect {
        /// The adapter.
        interface: String,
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
    /// What has to work, if it worked before.
    pub checks: Vec<ConnectionCheck>,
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
            checks,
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
        /// Whether everything is as it was. If not, what is in the way.
        outcome: Result<(), String>,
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
            Self::ConnectionFailed(why) | Self::NoEffect(why) | Self::ChangeFailed(why) => {
                f.write_str(why)
            }
        }
    }
}

/// What a change stored.
#[derive(Debug, Default)]
struct Stored {
    profile: Option<Profile>,
    diffs: Vec<PropertyDiff>,
}

/// What there was before a change.
#[derive(Debug)]
struct Before {
    /// The adapter that the change is about, if any uses the profile.
    interface: Option<String>,
    /// The profile that the adapter used.
    active: Option<String>,
    /// The changed profile.
    profile: Option<Profile>,
    /// The profile that the change adds.
    added: Option<String>,
}

impl Manager {
    /// Makes a change, without a guard.
    ///
    /// # Errors
    ///
    /// When the change fails, or when NetworkManager stores something else. It is not undone then.
    pub async fn change(&self, change: &Change) -> Result<Done> {
        let stored = self.store(change).await?;
        self.bring_up(change, stored).await
    }

    /// The part of a change that must not be interrupted: a request that was sent can still be carried out
    /// after it was given up, and after it was undone.
    async fn store(&self, change: &Change) -> Result<Stored> {
        match change {
            Change::Update {
                profile,
                settings,
                storage,
            } => {
                let updated = self.update(profile, settings, *storage).await?;
                verify_stored(settings, &updated)?;
                Ok(Stored {
                    diffs: profile.settings.diff(&updated.settings),
                    profile: Some(updated),
                })
            }
            Change::Add {
                settings, storage, ..
            } => {
                let added = self.add(settings, *storage).await?;
                verify_stored(settings, &added)?;
                Ok(Stored {
                    diffs: Settings::new().diff(&added.settings),
                    profile: Some(added),
                })
            }
            Change::Activate { profile, .. } => Ok(Stored {
                profile: Some(profile.as_ref().clone()),
                diffs: Vec::new(),
            }),
            Change::Disconnect { .. } => Ok(Stored::default()),
        }
    }

    async fn bring_up(&self, change: &Change, stored: Stored) -> Result<Done> {
        let applied = match (change, &stored.profile) {
            (Change::Update { .. }, Some(profile)) => self.apply(profile).await?,
            (Change::Add { interface, .. }, Some(profile)) => {
                self.activate(profile, Some(interface)).await?;
                Applied::Reactivated
            }
            (Change::Activate { interface, .. }, Some(profile)) => {
                let device = self.device(interface).await?;
                let active = device.active.as_ref();
                if active.is_some_and(|active| active.up && active.uuid == profile.uuid) {
                    self.apply(profile).await?
                } else {
                    self.activate(profile, Some(interface)).await?;
                    Applied::Reactivated
                }
            }
            (Change::Disconnect { interface }, _) => {
                self.disconnect(interface).await?;
                Applied::NotActive
            }
            (_, None) => Applied::NotActive,
        };
        Ok(Done {
            profile: stored.profile.map(|profile| profile.id),
            diffs: stored.diffs,
            applied,
        })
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
        let mut stop = pin!(stop);
        let mut report = WatchReport::default();
        let prepared = tokio::select! {
            biased;
            () = &mut stop => {
                return Ok(Guarded::Undone {
                    reason: UndoReason::Stopped,
                    outcome: Ok(()),
                    report,
                });
            }
            prepared = async { (working(&guard.checks).await, self.before(change).await) } => prepared,
        };
        let ((checks, broken), before) = prepared;
        let before = before?;
        for check in broken {
            progress(&format!(
                "{} does not work, so it is not watched",
                check.name
            ));
        }
        if checks.is_empty() && !guard.checks.is_empty() {
            return Err(Error::Unsupported(
                "nothing works, so there is no connection to guard".to_owned(),
            ));
        }
        report.watched = checks.iter().map(|check| check.name.clone()).collect();

        progress("making the change");
        let stored = self.store(change).await;
        let attempt = async {
            let failed = |error: Error| UndoReason::ChangeFailed(error.chain());
            let done = self.bring_up(change, stored.map_err(failed)?).await;
            let done = done.map_err(failed)?;
            wait_for(&effect, guard.settle).await?;
            progress(&format!(
                "changed; watching {} for {} s",
                report.watched.join(", "),
                guard.hold.as_secs()
            ));
            let failure = watch(&checks, guard.hold, guard.grace, &mut report, &mut progress).await;
            if let Some(why) = failure {
                return Err(UndoReason::ConnectionFailed(why));
            }
            // What NetworkManager set up can be taken away again, for example when a lease ends.
            wait_for(&effect, Duration::ZERO).await?;
            Ok(done)
        };
        let result = tokio::select! {
            biased;
            () = &mut stop => Err(UndoReason::Stopped),
            result = attempt => result,
        };
        let reason = match result {
            Ok(done) => return Ok(Guarded::Kept(done, report)),
            Err(reason) => reason,
        };
        progress(&format!("undoing the change: {reason}"));
        Ok(Guarded::Undone {
            reason,
            outcome: self.undo(&before, guard.retry, &mut progress).await,
            report,
        })
    }

    async fn before(&self, change: &Change) -> Result<Before> {
        let devices = self.devices().await?;
        let (interface, changed) = match change {
            Change::Update { profile, .. } => {
                let device = devices.iter().find(|device| {
                    let active = device.active.as_ref();
                    active.is_some_and(|active| active.uuid == profile.uuid)
                });
                (device.map(|device| device.interface.clone()), Some(profile))
            }
            Change::Add { interface, .. } | Change::Disconnect { interface } => {
                (Some(interface.clone()), None)
            }
            Change::Activate { interface, .. } => (Some(interface.clone()), None),
        };
        let profile = match changed {
            Some(profile) => Some(self.profile(&profile.uuid).await?),
            None => None,
        };
        if let (Some(read), Some(now)) = (changed, &profile)
            && read.version != now.version
        {
            return Err(Error::Unsupported(format!(
                "the profile {:?} was changed by somebody else in the meantime",
                read.id
            )));
        }
        let active = devices
            .into_iter()
            .find(|device| Some(&device.interface) == interface.as_ref())
            .and_then(|device| device.active);
        Ok(Before {
            interface,
            active: active.map(|active| active.uuid),
            profile,
            added: match change {
                Change::Add { settings, .. } => settings.uuid().map(str::to_owned),
                _ => None,
            },
        })
    }

    /// Puts things back, for as long as it takes.
    async fn undo(
        &self,
        before: &Before,
        retry: Duration,
        progress: &mut impl FnMut(&str),
    ) -> Result<(), String> {
        let deadline = Instant::now() + UNDO_LIMIT;
        loop {
            let problem = match self.put_back(before).await {
                // A request that was given up halfway can still be carried out. So look again.
                Ok(true) => None,
                Ok(false) => return Ok(()),
                Err(error) => Some(error.chain()),
            };
            if Instant::now() > deadline {
                return Err(problem.unwrap_or_else(|| "it does not stay as it was".to_owned()));
            }
            if let Some(problem) = problem {
                progress(&format!("cannot undo it yet: {problem}"));
            }
            sleep(retry).await;
        }
    }

    /// Returns whether there was something to put back.
    async fn put_back(&self, before: &Before) -> Result<bool> {
        let mut found = false;
        let mut settings_differ = false;
        if let Some(old) = &before.profile {
            let now = self.profile(&old.uuid).await?;
            settings_differ = !now.settings.diff(&old.settings).is_empty();
            if settings_differ || now.in_memory != old.in_memory {
                found = true;
                let now = self.update(&now, &old.settings, old.storage()).await?;
                verify_stored(&old.settings, &now)?;
            }
        }
        if let Some(interface) = &before.interface {
            let devices = self.devices().await?;
            let device = devices.iter().find(|device| device.interface == *interface);
            let active = device.and_then(|device| device.active.as_ref());
            match &before.active {
                Some(uuid) => {
                    let profile = self.profile(uuid).await?;
                    let in_use = active.is_some_and(|active| active.up && active.uuid == *uuid);
                    if !in_use {
                        found = true;
                        self.activate(&profile, Some(interface)).await?;
                    } else if settings_differ {
                        self.apply(&profile).await?;
                    }
                }
                // Deleting the profile also takes the adapter down, and lets NetworkManager use it again.
                None if active
                    .is_some_and(|active| Some(&active.uuid) != before.added.as_ref()) =>
                {
                    found = true;
                    self.disconnect(interface).await?;
                }
                None => {}
            }
        }
        // Only now, so that the adapter never is without any profile.
        if let Some(added) = &before.added {
            match self.profile(added).await {
                Ok(profile) => {
                    found = true;
                    self.delete(&profile).await?;
                }
                Err(Error::NoSuchProfile(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(found)
    }
}

/// Checks that NetworkManager stored what it was given.
fn verify_stored(wanted: &Settings, stored: &Profile) -> Result<()> {
    let mut wanted = wanted.clone();
    wanted.remove_secrets();
    // NetworkManager adds to what it knows about a profile.
    let missing: Vec<_> = wanted
        .diff(&stored.settings)
        .into_iter()
        .filter(|diff| diff.before.is_some() || !diff.name.starts_with("connection."))
        .map(|diff| {
            let text = |value: Option<String>| value.unwrap_or_else(|| "nothing".to_owned());
            format!(
                "{} is {} and not {}",
                diff.name,
                text(diff.after),
                text(diff.before)
            )
        })
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err(Error::unexpected(
        format!("the stored profile {:?}", stored.id),
        missing.join(", "),
    ))
}

/// Waits until a change has its effect.
async fn wait_for(
    effect: &impl AsyncFn() -> Result<Vec<String>>,
    settle: Duration,
) -> Result<(), UndoReason> {
    let deadline = Instant::now() + settle;
    loop {
        let missing = match effect().await {
            Ok(missing) if missing.is_empty() => return Ok(()),
            Ok(missing) => missing.join(", "),
            Err(error) => error.chain(),
        };
        if Instant::now() >= deadline {
            return Err(UndoReason::NoEffect(missing));
        }
        sleep(EFFECT_POLL).await;
    }
}
