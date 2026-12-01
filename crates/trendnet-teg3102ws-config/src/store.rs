//! What consecutive runs of the tool remember about a switch.
//!
//! * The Ethernet address of the switch, so that another switch at the same address is noticed.
//! * The fingerprint of a password that the switch rejected. Five wrong passwords lock all logins for five
//!   minutes, so a program that runs on a schedule must not keep trying one.
//! * What was changed and not saved to flash, as far as this tool knows, and what was saved last.
//! * What the switch's uptime has to do with the time since it started, if setting the clock changed that.
//! * What a run is changing right now, so that the next one can tell if it ended in the middle.
//! * What was done to the firmware, and whether some may still be being written. That has a file of its own for each
//!   Ethernet address, and stays when the rest is forgotten, or when the switch is called something else.
//! * A lock, so that only one program at a time changes a switch, and one for firmware, which only one switch gets at a
//!   time.
//!
//! Session tokens are not stored. They last for minutes only.
//!
//! The file is in the home directory of the user. Other users, and programs with another `XDG_STATE_HOME`, have
//! another one, and do not know the Ethernet address. `mac` in the configuration also protects these. The lock
//! is also held for the whole computer, under the Ethernet address, on Linux.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Error, Result};
use crate::firmware::FirmwareMemory;
use crate::mac::Mac;
use crate::settings::{Change, Diff, Snapshot, SnapshotDiff};

/// How far, in seconds, an uptime that went along with the clock can be from what is expected.
pub(crate) const UPTIME_TOLERANCE: u64 = 60;

/// Clocks drift apart by up to a second in so many.
const DRIFT: u64 = 10_000;

/// What the names of the files about firmware begin and end with. The Ethernet address is in between.
const FIRMWARE: &str = "firmware.";
const JSON: &str = ".json";

/// What is remembered about one switch.
#[derive(Debug, Clone)]
pub struct Store {
    path: PathBuf,
}

/// The contents of the file.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Memory {
    /// The switch's Ethernet address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<Mac>,
    /// The fingerprint of a password that the switch rejected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rejected: Option<String>,
    /// A password that the switch did not take, when it may not have been about the password.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doubted: Option<Doubted>,
    /// Until when logins are locked, in seconds since 1970.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked_until: Option<u64>,
    /// What a run is changing or guarding. If no run is, it ended in the middle.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unfinished: Option<Unsaved>,
    /// What this tool changed and did not save to flash.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unsaved: Option<Unsaved>,
    /// When this tool last had the switch save to flash without learning whether it did, in seconds since 1970.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub save_in_doubt: Option<u64>,
    /// What this tool saved to flash last.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved: Option<Box<Snapshot>>,
    /// The uptime, if it went along with the clock when this tool set it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uptime: Option<MovedUptime>,
}

/// An uptime that went along with the clock, and so is not the time since the last restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MovedUptime {
    /// When the switch started, in seconds since 1970, by this computer's clock.
    pub started: u64,
    /// By how many seconds the uptime went along since then. Negative if the clock was set back.
    pub moved: i64,
}

impl MovedUptime {
    /// What the switch shows at a time, if it did not restart.
    #[must_use]
    pub fn shown(&self, now: u64) -> u64 {
        // It does not get less than 0.
        now.saturating_sub(self.started)
            .saturating_add_signed(self.moved)
    }

    /// The seconds since the last restart, when the switch shows `shown`.
    ///
    /// `None` if this does not explain what it shows. It restarted then, or somebody else set the clock.
    #[must_use]
    pub fn real(&self, shown: u64, now: u64) -> Option<u64> {
        let real = now.saturating_sub(self.started);
        let expected = self.shown(now);
        let explains = shown.abs_diff(expected) <= UPTIME_TOLERANCE + real / DRIFT;
        explains.then(|| match expected {
            0 => real,
            // This computer's clock may jump as well.
            _ => shown.saturating_add_signed(self.moved.saturating_neg()),
        })
    }

    /// The same after the clock was set once more, so that it jumped by so many seconds.
    #[must_use]
    pub fn and_by(self, jump: i64) -> Self {
        Self {
            moved: self.moved.saturating_add(jump),
            ..self
        }
    }
}

/// A password that the switch did not take.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Doubted {
    /// The password's fingerprint.
    pub fingerprint: String,
    /// How often that happened.
    pub times: u32,
    /// When it can be tried again, in seconds since 1970.
    pub not_before: u64,
}

/// Changes that are not in the switch's flash, as far as this tool knows.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Unsaved {
    /// When the last change was made, in seconds since 1970.
    pub unix_time: u64,
    /// Settings, with what they were before and what they were set to.
    pub settings: BTreeMap<String, (Option<Value>, Option<Value>)>,
    /// What else was changed.
    pub others: BTreeSet<String>,
}

impl Unsaved {
    /// The number of changes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.settings.len() + self.others.len()
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The changes, in short.
    #[must_use]
    pub fn list(&self) -> Vec<String> {
        let show = |value: &Option<Value>| match value {
            Some(value) => value.to_string(),
            None => "(absent)".to_owned(),
        };
        let settings = self
            .settings
            .iter()
            .map(|(name, (old, new))| format!("{name}: {} -> {}", show(old), show(new)));
        settings.chain(self.others.iter().cloned()).collect()
    }

    fn name(diff: &Diff) -> String {
        format!("{}.{}", diff.area, diff.key)
    }

    /// What it takes to get the old values back, and what cannot be put back with its reason.
    #[must_use]
    pub fn undo(&self) -> (Vec<Change>, Vec<(String, &'static str)>) {
        let (mut changes, mut impossible) = (Vec::new(), Vec::new());
        for diff in self.back() {
            match diff.change() {
                Ok(change) => changes.push(change),
                Err(why) => impossible.push((format!("{}.{}", diff.area, diff.name), why)),
            }
        }
        (changes, impossible)
    }

    /// The settings with their values swapped, from what they were set to back to what they were.
    pub(crate) fn back(&self) -> Vec<SnapshotDiff> {
        self.settings
            .iter()
            .filter_map(|(name, (old, new))| {
                let (area, name) = name.split_once('.')?;
                Some(SnapshotDiff {
                    area: area.to_owned(),
                    name: name.to_owned(),
                    before: new.clone(),
                    after: old.clone(),
                })
            })
            .collect()
    }

    pub(crate) fn add(&mut self, diff: &Diff) {
        let name = Self::name(diff);
        // What is in the flash is what there was before the first change.
        let entry = self
            .settings
            .entry(name.clone())
            .or_insert_with(|| (diff.before.clone(), None));
        entry.1.clone_from(&diff.after);
        if entry.0 == entry.1 {
            self.settings.remove(&name);
        }
    }

    /// Notes another value of a setting, if it is there.
    pub(crate) fn settle(&mut self, diff: &Diff) {
        if self.settings.contains_key(&Self::name(diff)) {
            self.add(diff);
        }
    }

    /// Takes a change back, if it is there.
    pub(crate) fn take_back(&mut self, diff: &Diff) {
        self.settle(&Diff {
            after: diff.before.clone(),
            ..diff.clone()
        });
    }
}

/// The right to change a switch, until it is dropped.
#[derive(Debug, Default)]
pub struct WriterLock {
    /// Keeps other runs of this user out.
    file: Option<File>,
    /// Keeps the runs of all users out.
    #[cfg(target_os = "linux")]
    name: Option<std::os::unix::net::UnixListener>,
}

impl Store {
    /// The directory for all switches.
    ///
    /// `None` if this user has no home directory.
    #[must_use]
    pub fn default_directory() -> Option<PathBuf> {
        let var = |name| std::env::var_os(name).filter(|value| !value.is_empty());
        let base = match var("XDG_STATE_HOME") {
            Some(dir) => PathBuf::from(dir),
            None => PathBuf::from(var("HOME")?).join(".local").join("state"),
        };
        Some(base.join("trendnet-teg3102ws-config"))
    }

    /// Opens the memory of the switch called `key`.
    ///
    /// # Errors
    ///
    /// When the directory cannot be created.
    pub fn open(directory: &Path, key: &str) -> Result<Self> {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
            .create(directory)
            .map_err(|source| failed(directory, source))?;
        let name: String = key
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        Ok(Self {
            path: directory.join(format!("{name}.json")),
        })
    }

    /// Where it is stored.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reads the memory. A file that is missing counts as empty.
    ///
    /// # Errors
    ///
    /// When the file cannot be read, or does not make sense. Then it is not known which switch this has to be.
    pub fn load(&self) -> Result<Memory> {
        read(&self.path)?.ok_or_else(|| Error::Damaged {
            path: self.path.display().to_string(),
        })
    }

    /// Changes the memory. A file that is damaged stays as it is.
    ///
    /// # Errors
    ///
    /// When it cannot be read or written.
    pub fn update(&self, change: impl FnOnce(&mut Memory)) -> Result<()> {
        // Otherwise the changes of two programs could get lost.
        let _guard = lock_memory(&self.path)?;
        let mut memory = self.load()?;
        change(&mut memory);
        write(&self.path, &memory)
    }

    /// Where the memory of the firmware of a switch is stored, whatever the switch is called.
    #[must_use]
    pub fn firmware_path(&self, mac: Mac) -> PathBuf {
        // No switch is called this, as there is no dot in the names of their files.
        let digits = mac.to_string().replace(':', "");
        let name = format!("{FIRMWARE}{digits}{JSON}");
        self.path.with_file_name(name)
    }

    /// What was done to the firmware of a switch.
    ///
    /// # Errors
    ///
    /// When the file cannot be read, or does not make sense. Then it is not known what was done, and what may go on.
    pub fn firmware_of(&self, mac: Mac) -> Result<FirmwareMemory> {
        let path = self.firmware_path(mac);
        read(&path)?.ok_or_else(|| Error::FirmwareDamaged {
            path: path.display().to_string(),
        })
    }

    /// The same of all switches that this user has firmware memories of.
    pub(crate) fn all_firmware(&self) -> Result<BTreeMap<Mac, FirmwareMemory>> {
        let directory = self.path.parent().unwrap_or(Path::new(""));
        let files = fs::read_dir(directory).map_err(|source| failed(directory, source))?;
        let macs = files.flatten().filter_map(|file| {
            let name = file.file_name();
            mac_of_digits(name.to_str()?.strip_prefix(FIRMWARE)?.strip_suffix(JSON)?)
        });
        macs.map(|mac| Ok((mac, self.firmware_of(mac)?))).collect()
    }

    /// Changes what is remembered about the firmware of a switch. It is on the disk afterwards, whatever becomes of this
    /// computer. A file that is damaged stays as it is.
    ///
    /// # Errors
    ///
    /// When it cannot be read or written.
    pub fn update_firmware<T>(
        &self,
        mac: Mac,
        change: impl FnOnce(&mut FirmwareMemory) -> T,
    ) -> Result<T> {
        let path = self.firmware_path(mac);
        let _guard = lock_memory(&path)?;
        let mut memory = self.firmware_of(mac)?;
        let result = change(&mut memory);
        write(&path, &memory)?;
        Ok(result)
    }

    /// Forgets what is remembered about the firmware of a switch, also if the file is damaged.
    pub(crate) fn replace_firmware(&self, mac: Mac, memory: &FirmwareMemory) -> Result<()> {
        let path = self.firmware_path(mac);
        let _guard = lock_memory(&path)?;
        write(&path, memory)
    }

    /// Forgets about the switch, also if the file is damaged.
    ///
    /// # Errors
    ///
    /// When the file cannot be written.
    pub fn forget_switch(&self) -> Result<()> {
        let _guard = lock_memory(&self.path)?;
        let memory = self.load().unwrap_or_default();
        let kept = Memory {
            rejected: memory.rejected,
            doubted: memory.doubted,
            locked_until: memory.locked_until,
            // Everything else is about the other switch.
            ..Memory::default()
        };
        write(&self.path, &kept)
    }

    /// Gets the right to change the switch.
    ///
    /// # Errors
    ///
    /// When another program has it.
    pub fn lock_writer(&self) -> Result<WriterLock> {
        let file = open_private(&self.path.with_extension("lock"))?;
        match file.try_lock() {
            Ok(()) => Ok(WriterLock {
                file: Some(file),
                ..WriterLock::default()
            }),
            Err(TryLockError::WouldBlock) => Err(Error::Busy),
            Err(TryLockError::Error(source)) => Err(failed(&self.path, source)),
        }
    }

    /// Gets the right to install firmware, which only one switch gets at a time.
    ///
    /// # Errors
    ///
    /// When another program has it.
    pub(crate) fn lock_firmware(&self) -> Result<WriterLock> {
        // No switch has a file with that name.
        let path = self.path.with_file_name("firmware.installing");
        let file = open_private(&path)?;
        match file.try_lock() {
            Ok(()) => Ok(WriterLock {
                file: Some(file),
                ..WriterLock::default()
            }),
            Err(TryLockError::WouldBlock) => Err(Error::FirmwareRefused {
                problems: vec![
                    "another run of this tool installs firmware, perhaps into another switch. One gets it at a time"
                        .to_owned(),
                ],
            }),
            Err(TryLockError::Error(source)) => Err(failed(&path, source)),
        }
    }
}

/// The Ethernet address whose digits these are.
fn mac_of_digits(digits: &str) -> Option<Mac> {
    let digits: Vec<_> = digits.chars().collect();
    let pairs: Vec<String> = digits.chunks(2).map(|pair| pair.iter().collect()).collect();
    pairs.join(":").parse().ok()
}

/// Reads a file. A file that is missing counts as empty. `None` if it does not make sense.
fn read<T: DeserializeOwned + Default>(path: &Path) -> Result<Option<T>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(serde_json::from_str::<Value>(&text)
            .ok()
            .filter(Value::is_object)
            .and_then(|value| serde_json::from_value(value).ok())),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(Some(T::default())),
        Err(error) if error.kind() == ErrorKind::InvalidData => Ok(None),
        Err(source) => Err(failed(path, source)),
    }
}

/// Writes a file in two steps, so that it is always whole, also after a crash of this computer.
fn write<T: Serialize>(path: &Path, memory: &T) -> Result<()> {
    let text = serde_json::to_string_pretty(memory)
        .map_err(|error| failed(path, std::io::Error::other(error)))?;
    let temporary = path.with_extension("new");
    let written = private(OpenOptions::new().write(true).create(true).truncate(true))
        .open(&temporary)
        .and_then(|mut file| {
            file.write_all(text.as_bytes())?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&temporary, path));
    written.map_err(|source| failed(path, source))?;
    // So is its new name. Not all systems can do that with directories.
    if let Some(directory) = path.parent() {
        File::open(directory)
            .and_then(|directory| directory.sync_all())
            .ok();
    }
    Ok(())
}

/// Keeps other programs from changing a file until this is dropped.
fn lock_memory(path: &Path) -> Result<File> {
    let guard = open_private(&path.with_extension("memory-lock"))?;
    guard.lock().map_err(|source| failed(path, source))?;
    Ok(guard)
}

fn open_private(path: &Path) -> Result<File> {
    private(OpenOptions::new().write(true).create(true).truncate(false))
        .open(path)
        .map_err(|source| failed(path, source))
}

impl WriterLock {
    /// Also keeps other users and other memories out, now that it is known which switch this is.
    ///
    /// # Errors
    ///
    /// When another program has the lock.
    pub(crate) fn hold_for(&mut self, mac: Mac, address: SocketAddr) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt;
            use std::os::unix::net::{SocketAddr as UnixAddr, UnixListener};
            // This is not a file. It belongs to the network, it ends with the program, and all users see it.
            let name = format!("trendnet-teg3102ws-config/{mac}/{address}");
            let taken =
                UnixAddr::from_abstract_name(name).and_then(|at| UnixListener::bind_addr(&at));
            match taken {
                Ok(listener) => self.name = Some(listener),
                Err(error) if error.kind() == ErrorKind::AddrInUse => return Err(Error::Busy),
                // Some sandboxes do not have these. The file is left.
                Err(_) => {}
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (mac, address);
        Ok(())
    }

    /// Whether this is a lock at all.
    #[must_use]
    pub fn is_held(&self) -> bool {
        #[cfg(target_os = "linux")]
        if self.name.is_some() {
            return true;
        }
        self.file.is_some()
    }
}

/// Creates files that only their owner can read.
fn private(options: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(options, 0o600);
    options
}

fn failed(path: &Path, source: std::io::Error) -> Error {
    Error::Store {
        path: path.display().to_string(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firmware::{Image, Partition, PartitionId};

    fn store(directory: &tempfile::TempDir, key: &str) -> Store {
        Store::open(&directory.path().join("sub"), key).unwrap()
    }

    #[test]
    fn memory_survives() {
        let directory = tempfile::tempdir().unwrap();
        let first = store(&directory, "switch");
        assert_eq!(first.load().unwrap(), Memory::default());
        let mac = Some(Mac::new([2, 0, 0, 0, 0, 1]));
        first.update(|memory| memory.mac = mac).unwrap();
        first
            .update(|memory| memory.rejected = Some("abc".to_owned()))
            .unwrap();
        let memory = store(&directory, "switch").load().unwrap();
        assert_eq!((memory.mac, memory.rejected.as_deref()), (mac, Some("abc")));
        let other = store(&directory, "switch2").load().unwrap();
        assert_eq!(other, Memory::default());
    }

    /// Otherwise the next switch would be trusted.
    #[test]
    fn a_damaged_file_is_neither_empty_nor_overwritten() {
        let directory = tempfile::tempdir().unwrap();
        let store = store(&directory, "switch");
        for junk in [&b"{ not json"[..], b"", b"[]", b"\xff\xfe", b"{\"mac\": 5}"] {
            fs::write(store.path(), junk).unwrap();
            assert!(matches!(store.load(), Err(Error::Damaged { .. })));
            let update = store.update(|memory| memory.locked_until = Some(5));
            assert!(matches!(update, Err(Error::Damaged { .. })));
            assert_eq!(fs::read(store.path()).unwrap(), junk);
        }
        store.forget_switch().unwrap();
        assert_eq!(store.load().unwrap(), Memory::default());
    }

    #[test]
    fn forgetting_the_switch_does_not_forget_a_wrong_password() {
        let directory = tempfile::tempdir().unwrap();
        let store = store(&directory, "switch");
        store
            .update(|memory| {
                memory.mac = Some(Mac::new([2, 0, 0, 0, 0, 1]));
                memory.rejected = Some("abc".to_owned());
                memory.save_in_doubt = Some(1);
                memory.unfinished = Some(Unsaved::default());
                memory.uptime = Some(MovedUptime {
                    started: 1,
                    moved: 2,
                });
            })
            .unwrap();
        store.forget_switch().unwrap();
        let left = Memory {
            rejected: Some("abc".to_owned()),
            ..Memory::default()
        };
        assert_eq!(store.load().unwrap(), left);
    }

    /// It may be the same switch after all, under another name, or after the file about the name was damaged.
    #[test]
    fn what_was_done_to_firmware_belongs_to_the_switch() {
        let directory = tempfile::tempdir().unwrap();
        let store = store(&directory, "switch");
        let (one, other) = (Mac::new([2, 0, 0, 0, 0, 1]), Mac::new([2, 0, 0, 0, 0, 2]));
        let done = FirmwareMemory {
            trusted: Some(Image {
                partition: PartitionId::One,
                contents: Partition::default(),
            }),
            ..FirmwareMemory::default()
        };
        store
            .update_firmware(one, |memory| *memory = done.clone())
            .unwrap();
        fs::write(store.path(), "").unwrap();
        store.forget_switch().unwrap();
        for key in ["switch", "switch2", "firmware"] {
            let store = self::store(&directory, key);
            assert_eq!(store.firmware_of(one).unwrap(), done);
            assert!(store.firmware_of(other).unwrap().is_empty());
            assert_eq!(store.all_firmware().unwrap(), [(one, done.clone())].into());
            assert_ne!(store.path(), store.firmware_path(one));
        }
        let path = store.firmware_path(one);
        assert!(path.ends_with("sub/firmware.020000000001.json"), "{path:?}");
        // What is not known is not nothing.
        for junk in [&b"{"[..], b"", b"[]", b"{\"writing\": 5}"] {
            fs::write(&path, junk).unwrap();
            for error in [
                store.firmware_of(one).map(drop),
                store.update_firmware(one, |memory| *memory = FirmwareMemory::default()),
                store.all_firmware().map(drop),
            ] {
                assert!(matches!(error, Err(Error::FirmwareDamaged { .. })));
            }
            assert_eq!(fs::read(&path).unwrap(), junk);
        }
        assert!(store.firmware_of(other).unwrap().is_empty());
        store.replace_firmware(one, &done).unwrap();
        assert_eq!(store.firmware_of(one).unwrap(), done);
    }

    #[test]
    fn one_switch_gets_firmware_at_a_time() {
        let directory = tempfile::tempdir().unwrap();
        let (one, other) = (store(&directory, "switch"), store(&directory, "firmware"));
        let lock = one.lock_firmware().unwrap();
        let refused = other.lock_firmware();
        assert!(matches!(refused, Err(Error::FirmwareRefused { .. })));
        // It has nothing to do with other changes.
        other.lock_writer().unwrap();
        drop(lock);
        other.lock_firmware().unwrap();
    }

    #[test]
    fn changes_that_are_taken_back_are_forgotten() {
        let diff = |before: u64, after: u64| Diff {
            area: crate::area::Area::Stp,
            key: crate::settings::Key::new(None, "priority"),
            before: Some(before.into()),
            after: Some(after.into()),
        };
        let mut unsaved = Unsaved::default();
        unsaved.take_back(&diff(1, 2));
        assert!(unsaved.is_empty());
        unsaved.add(&diff(1, 2));
        unsaved.add(&diff(2, 3));
        assert_eq!(unsaved.list(), ["stp.priority: 1 -> 3"]);
        unsaved.take_back(&diff(2, 3));
        assert_eq!(unsaved.list(), ["stp.priority: 1 -> 2"]);
        unsaved.add(&diff(2, 1));
        assert!(unsaved.is_empty());
        unsaved.others.insert("the password".to_owned());
        assert_eq!(unsaved.list(), ["the password"]);
    }

    #[test]
    fn there_is_one_writer() {
        let directory = tempfile::tempdir().unwrap();
        let (one, other) = (store(&directory, "switch"), store(&directory, "switch2"));
        let lock = one.lock_writer().unwrap();
        assert!(matches!(one.lock_writer(), Err(Error::Busy)));
        other.lock_writer().unwrap();
        // Reading and remembering go on.
        one.update(|memory| memory.locked_until = Some(1)).unwrap();
        drop(lock);
        one.lock_writer().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn there_is_one_writer_whatever_the_directory() {
        let (one, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let mac = Mac::new([2, 0, 0, 0, 0, 1]);
        // Made up, so that no other test uses it.
        let address = SocketAddr::from(([192, 0, 2, 77], 80));
        let hold = |directory, address| {
            let mut lock = store(directory, "switch").lock_writer()?;
            lock.hold_for(mac, address)?;
            Ok(lock)
        };
        let lock: Result<WriterLock> = hold(&one, address);
        assert!(lock.as_ref().unwrap().is_held());
        assert!(matches!(hold(&other, address), Err(Error::Busy)));
        // The other switch is at another address, or has another Ethernet address.
        hold(&other, SocketAddr::from(([192, 0, 2, 78], 80))).unwrap();
        drop(lock);
        hold(&other, address).unwrap();
        assert!(!WriterLock::default().is_held());
    }

    #[test]
    fn old_values_can_be_put_back() {
        let mut changes = Unsaved::default();
        changes.add(&Diff {
            area: crate::area::Area::Eee,
            key: crate::settings::Key::new(Some(crate::port::PortId::Physical(3)), "enable"),
            before: Some(false.into()),
            after: Some(true.into()),
        });
        let back = changes.back();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].to_string(), "eee.3.enable: true -> false");
        let (undo, impossible) = changes.undo();
        assert_eq!(undo[0].value, "false");
        assert!(impossible.is_empty());
    }

    #[test]
    fn uptimes_that_went_along_with_the_clock_are_known() {
        let started = 1_700_000_000;
        let years = 848_315_200;
        // The seconds since the start, how the uptime went along, what it shows, and what is real.
        for (since, moved, shown, real) in [
            (1000, years, years as u64 + 1000, Some(1000)),
            // The switch's own clock counts.
            (1000, years, years as u64 + 1040, Some(1040)),
            // It restarted.
            (1000, years, 10, None),
            // Somebody else set the clock.
            (1000, years, years as u64 + 5000, None),
            (5000, -1800, 3200, Some(5000)),
            (5000, -1800, 10, None),
            // It is 0 until the clock is where it was.
            (1000, -3600, 0, Some(1000)),
            (3500, -3600, 0, Some(3500)),
            (3700, -3600, 100, Some(3700)),
            (3700, -3600, 3700, None),
            (3500, -3600, 300, None),
            // Clocks drift apart.
            (
                10_000_000,
                years,
                years as u64 + 10_001_000,
                Some(10_001_000),
            ),
            (10_000_000, years, years as u64 + 10_002_000, None),
            (0, 0, 0, Some(0)),
            (0, 0, u64::MAX, None),
            (0, i64::MIN, 0, Some(0)),
        ] {
            let uptime = MovedUptime { started, moved };
            assert_eq!(
                uptime.real(shown, started + since),
                real,
                "{since} {moved} {shown}"
            );
        }
        let uptime = MovedUptime { started, moved: 5 };
        assert_eq!(uptime.and_by(-7).moved, -2);
        assert_eq!(uptime.and_by(i64::MAX).moved, i64::MAX);
    }

    #[test]
    fn keys_cannot_escape_the_directory() {
        let directory = tempfile::tempdir().unwrap();
        let store = store(&directory, "../../etc/x");
        assert!(store.path().ends_with("sub/______etc_x.json"));
    }

    #[cfg(unix)]
    #[test]
    fn only_the_owner_can_read_it() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let store = store(&directory, "switch");
        store
            .update(|memory| memory.locked_until = Some(1))
            .unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(store.path()), 0o600);
        assert_eq!(mode(store.path().parent().unwrap()), 0o700);
    }
}
