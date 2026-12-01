//! Saving to the switch's flash.
//!
//! Changes are made to the running settings. They are gone after a restart or a power cycle, unless they are
//! saved to flash, which is a step of its own. That is the last resort when a change went wrong.
//!
//! The API cannot show the contents of the flash, so nobody can tell for sure what is saved. This library
//! remembers what it saved last, and what it changed since. Others can save as well: the switch's own web page
//! does so after each of its changes.

use serde::Serialize;

use crate::api::Request;
use crate::archive;
use crate::client::{Failure, Switch};
use crate::error::{Error, Result};
use crate::json::Lenient;
use crate::settings::{Differences, Snapshot};
use crate::store::{Memory, Unsaved};

/// How far, in seconds, the uptime can be off. The switch's clock is of no interest, so it can be wrong or jump.
const CLOCK_TOLERANCE: u64 = 60;

/// What is known about the flash.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FlashStatus {
    /// What a run is changing or guarding, or was when it ended in the middle.
    pub unfinished: Option<Unfinished>,
    /// What this tool changed and did not save.
    pub unsaved: Option<Unsaved>,
    /// When this tool had the switch save without learning whether it did, in seconds since 1970. What is listed as
    /// not saved may be in the flash then.
    pub save_in_doubt_unix_time: Option<u64>,
    /// When this tool saved last, in seconds since 1970.
    pub saved_unix_time: Option<u64>,
    /// How the settings differ from what this tool saved last. `None` if it never saved.
    pub since_saved: Option<Differences>,
}

/// What a run was changing or guarding.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Unfinished {
    /// The changes, with the old values. Not all of them need to have been made.
    #[serde(flatten)]
    pub changes: Unsaved,
    /// Whether the run is still at it.
    pub running: bool,
}

/// The result of saving.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Saved {
    /// What differed from what this tool saved last. `None` if it never saved.
    pub differences: Option<Differences>,
    /// Whether the contents of the flash are different now. `None` if that was not checked. The word of the switch
    /// is all that there is then.
    pub flash_changed: Option<bool>,
}

impl Switch {
    /// What this tool remembers, without what was lost in a restart.
    async fn memory(&mut self) -> Result<Memory> {
        let Some(store) = self.store().cloned() else {
            return Ok(Memory::default());
        };
        let memory = store.load()?;
        let times = [
            memory.unsaved.as_ref().map(|unsaved| unsaved.unix_time),
            memory.unfinished.as_ref().map(|changes| changes.unix_time),
            memory.save_in_doubt,
        ];
        if times.iter().all(Option::is_none) {
            return Ok(memory);
        }
        let uptime = self.system().await?.uptime_s;
        let gone = |then: Option<u64>| match (then, uptime) {
            (Some(then), Some(uptime)) => restarted_since(then, crate::unix_time(), uptime),
            _ => false,
        };
        let [unsaved, unfinished, doubt] = times.map(gone);
        if !(unsaved || unfinished || doubt) {
            return Ok(memory);
        }
        store.update(|memory| {
            if unsaved {
                memory.unsaved = None;
            }
            if unfinished {
                memory.unfinished = None;
            }
            if doubt {
                // What is running now is what is in the flash, whatever that is.
                memory.save_in_doubt = None;
            }
        })?;
        store.load()
    }

    /// What this tool changed and did not save, unless the switch restarted since then.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read, or the memory of this tool is damaged.
    pub async fn unsaved(&mut self) -> Result<Option<Unsaved>> {
        Ok(self.memory().await?.unsaved)
    }

    /// What a run is changing or guarding, or was when it was ended, as with SIGKILL.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read, or the memory of this tool is damaged.
    pub async fn unfinished(&mut self) -> Result<Option<Unfinished>> {
        let changes = self.memory().await?.unfinished;
        // Its lock goes away with the run.
        let running = matches!(self.lock_writer(), Err(Error::Busy));
        Ok(changes.map(|changes| Unfinished { changes, running }))
    }

    /// Refuses to go on if an earlier run ended in the middle of a change. The caller has the lock.
    pub(crate) async fn refuse_unfinished(&mut self) -> Result<()> {
        match self.memory().await?.unfinished {
            Some(changes) => Err(Error::Unfinished {
                changes: changes.list(),
            }),
            None => Ok(()),
        }
    }

    /// What is known about the flash. Only reads.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read, or the memory of this tool is damaged.
    pub async fn flash_status(&mut self) -> Result<FlashStatus> {
        let unfinished = self.unfinished().await?;
        let memory = self.memory().await?;
        let since_saved = match &memory.saved {
            Some(saved) => Some(saved.compare(&self.snapshot().await?)),
            None => None,
        };
        Ok(FlashStatus {
            unfinished,
            unsaved: memory.unsaved,
            save_in_doubt_unix_time: memory.save_in_doubt,
            saved_unix_time: memory.saved.map(|saved| saved.unix_time),
            since_saved,
        })
    }

    /// Saves the running settings to flash, also what others changed.
    ///
    /// The switch is known to say success about things that it ignores. With `compare`, the contents of the flash
    /// are downloaded before and after, to see whether they changed. They have the password, so they are only kept
    /// in memory.
    ///
    /// # Errors
    ///
    /// When this is another switch than before, when it refuses, or when a change is being guarded or was not
    /// finished. When the switch may have started with other firmware, and nobody looked whether all is good
    /// ([`Error::FirmwareUnverified`]). When the flash did not change although there was something to save.
    /// [`Error::NotChecked`] means that it may be saved.
    pub async fn save_to_flash(&mut self, compare: bool) -> Result<Saved> {
        self.save(compare, false).await
    }

    /// The same, also if nobody looked whether all is good after a start with other firmware. The settings may be what is
    /// left of the ones that were saved.
    ///
    /// # Errors
    ///
    /// As for [`Switch::save_to_flash`].
    pub async fn save_unverified_to_flash(&mut self, compare: bool) -> Result<Saved> {
        self.save(compare, true).await
    }

    async fn save(&mut self, compare: bool, unverified: bool) -> Result<Saved> {
        // A change that is being guarded must not become permanent.
        let _lock = self.begin_writing().await?;
        self.refuse_unfinished().await?;
        self.refuse_busy().await?;
        if !unverified {
            self.refuse_unverified().await?;
        }
        let memory = self.memory().await?;
        let snapshot = self.snapshot().await?;
        let differences = memory.saved.map(|saved| saved.compare(&snapshot));
        let before = match compare {
            true => Some(self.backup().await?),
            false => None,
        };
        match self.send(&Request::save_to_flash()).await {
            Ok(_) => {}
            // A refusal is certain. Anything else is not known to have kept the switch from saving.
            Err(Failure { error, sent })
                if !sent || matches!(error, Error::Api { .. } | Error::Forbidden { .. }) =>
            {
                return Err(error);
            }
            Err(Failure { error, .. }) => {
                self.doubt_save();
                return Err(Error::NotChecked {
                    what: "the settings may be saved to flash or not, as the answer of the switch got lost. Do not \
                           rely on a power cycle to undo anything. `flash save --yes` again makes sure that they are \
                           saved"
                        .to_owned(),
                    source: Box::new(error),
                });
            }
        }
        let flash_changed = match before {
            Some(before) => match self
                .backup()
                .await
                .and_then(|after| compare_flash(&before, &after))
            {
                Ok(changed) => Some(changed),
                Err(error) => {
                    self.remember_saved(snapshot);
                    return Err(Error::NotChecked {
                        what: "the switch says that it saved the settings, but the flash could not be compared"
                            .to_owned(),
                        source: Box::new(error),
                    });
                }
            },
            None => None,
        };
        // Unless an earlier save, whose answer got lost, was the one.
        let something =
            memory.unsaved.is_some() || differences.as_ref().is_some_and(|diff| !diff.is_empty());
        if flash_changed == Some(false) && something && memory.save_in_doubt.is_none() {
            return Err(Error::NotSaved);
        }
        self.remember_saved(snapshot);
        Ok(Saved {
            differences,
            flash_changed,
        })
    }

    /// It is saved, whether that can be remembered or not.
    fn remember_saved(&self, snapshot: Snapshot) {
        if let Some(store) = self.store() {
            store
                .update(|memory| {
                    memory.unsaved = None;
                    memory.save_in_doubt = None;
                    memory.saved = Some(Box::new(snapshot));
                })
                .ok();
        }
    }

    fn doubt_save(&self) {
        if let Some(store) = self.store() {
            store
                .update(|memory| memory.save_in_doubt = Some(crate::unix_time()))
                .ok();
        }
    }

    /// Downloads the contents of the flash, as the switch packs them. They have the password.
    ///
    /// The switch writes a file for it, so this is not just reading. Two backups of the same flash are not the same
    /// bytes, see [`Switch::same_backup`].
    ///
    /// # Errors
    ///
    /// When the switch refuses, or cannot be reached.
    pub async fn backup(&mut self) -> Result<Vec<u8>> {
        let request = Request::backup();
        let answer = self.send(&request).await?;
        let url = answer
            .get("configBackup")
            .and_then(|backup| backup.text("backupURL"))
            .ok_or_else(|| Error::Answer {
                what: request.what.clone(),
                why: "it does not name a file".to_owned(),
            })?;
        let contents = self.download(&url, &request.what).await?;
        // The switch's web server answers with its first page when a file is missing.
        if contents.is_empty() || contents.trim_ascii_start().starts_with(b"<") {
            return Err(Error::Answer {
                what: request.what,
                why: "the file that it names is not there".to_owned(),
            });
        }
        Ok(contents)
    }

    /// Whether two backups have the same settings. `None` if that cannot be told.
    #[must_use]
    pub fn same_backup(one: &[u8], other: &[u8]) -> Option<bool> {
        archive::differ(one, other).map(|differ| !differ)
    }
}

fn compare_flash(before: &[u8], after: &[u8]) -> Result<bool> {
    archive::differ(before, after).ok_or_else(|| Error::Answer {
        what: "comparing the flash".to_owned(),
        why: "the switch does not pack it as expected".to_owned(),
    })
}

/// Whether a switch that is up for `uptime` seconds restarted after `then`. Both times are this computer's.
pub(crate) fn restarted_since(then: u64, now: u64, uptime: u64) -> bool {
    now.saturating_sub(uptime) > then + CLOCK_TOLERANCE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restarts_are_noticed() {
        assert!(!restarted_since(1000, 2000, 5000));
        assert!(!restarted_since(1000, 2000, 1000));
        assert!(!restarted_since(1000, 2000, 950));
        assert!(restarted_since(1000, 2000, 900));
        assert!(restarted_since(1000, 2000, 0));
    }

    /// If the uptime goes along with a clock that was set, it is 26 years.
    #[test]
    fn a_clock_that_jumped_is_not_a_restart() {
        let (then, now) = (1_795_000_000, 1_795_000_100);
        let years = now - 946_684_800;
        assert!(!restarted_since(then, now, years));
        assert!(!restarted_since(then, now, u64::MAX));
        // A restart after that is one.
        assert!(restarted_since(then, now, 10));
    }
}
