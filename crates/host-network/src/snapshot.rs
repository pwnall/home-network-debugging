//! All profiles at one time, for comparing and restoring.
//!
//! This is about Ethernet and WiFi. NetworkManager also describes the loopback adapter and what other programs
//! set up, such as bridges and tunnels, and makes these profiles anew when it starts.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::guard::Change;
use crate::manager::{Device, DeviceState, Manager, Profile, Storage};
use crate::profile::{PropertyDiff, Settings};

/// All profiles, and which adapter uses which. Without secrets, such as WiFi passwords.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    /// When it was taken, in seconds since 1970.
    pub taken: u64,
    /// The profiles.
    pub profiles: Vec<SavedProfile>,
    /// The UUIDs of the profiles in use, by adapter.
    pub active: BTreeMap<String, String>,
    /// The adapters that could have been used, and were not. Older files do not say that.
    #[serde(default)]
    pub down: BTreeSet<String>,
    /// Those of them that NetworkManager may use by itself. `None` in older files.
    #[serde(default)]
    pub usable: Option<BTreeSet<String>>,
}

/// A profile in a snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SavedProfile {
    /// What identifies it.
    pub uuid: String,
    /// Its name.
    pub id: String,
    /// Whether it was only in memory.
    pub in_memory: bool,
    /// Whether NetworkManager made it by itself. Older files do not say that.
    #[serde(default)]
    pub generated: bool,
    /// Its settings.
    pub settings: Settings,
}

/// How two snapshots differ.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum SnapshotDiff {
    /// A profile that is only in the second one.
    Added {
        /// Its name.
        profile: String,
    },
    /// A profile that is only in the first one.
    Removed {
        /// Its name.
        profile: String,
    },
    /// A profile with other settings.
    Changed {
        /// Its name.
        profile: String,
        /// What differs.
        diffs: Vec<PropertyDiff>,
    },
    /// A profile that is stored elsewhere.
    Stored {
        /// Its name.
        profile: String,
        /// Whether it is only in memory in the second one, and not in the first one.
        in_memory: bool,
    },
    /// An adapter that is down, and that NetworkManager may use by itself in only one of them.
    Usable {
        /// The adapter.
        interface: String,
        /// Whether it may in the second one.
        usable: bool,
    },
    /// An adapter that uses another profile.
    Moved {
        /// The adapter.
        interface: String,
        /// The name of the profile that it used.
        before: Option<String>,
        /// The name of the profile that it uses.
        after: Option<String>,
    },
}

impl Snapshot {
    /// Reads all profiles. Without those that go away by themselves.
    pub async fn take(manager: &Manager) -> Result<Self> {
        let mut profiles = Vec::new();
        for profile in manager.profiles().await? {
            if profile.is_passing() {
                continue;
            }
            let mut settings = profile.settings;
            settings.remove_hidden();
            profiles.push(SavedProfile {
                uuid: profile.uuid,
                id: profile.id,
                in_memory: profile.in_memory,
                generated: profile.generated,
                settings,
            });
        }
        let mut snapshot = Self {
            taken: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            profiles,
            usable: Some(BTreeSet::new()),
            ..Self::default()
        };
        for device in manager.devices().await? {
            if !matches!(device.kind.as_str(), "ethernet" | "wifi") {
                continue;
            }
            match device.active {
                Some(active) if snapshot.profile(&active.uuid).is_some() => {
                    snapshot.active.insert(device.interface, active.uuid);
                }
                // Not those without a cable, or between two connections.
                None if device.state == DeviceState::Disconnected => {
                    if device.autoconnect {
                        let usable = snapshot.usable.get_or_insert_default();
                        usable.insert(device.interface.clone());
                    }
                    snapshot.down.insert(device.interface);
                }
                _ => {}
            }
        }
        Ok(snapshot)
    }

    fn profile(&self, uuid: &str) -> Option<&SavedProfile> {
        self.profiles.iter().find(|profile| profile.uuid == uuid)
    }

    /// The profiles that this is about.
    fn relevant(&self) -> impl Iterator<Item = &SavedProfile> {
        self.profiles.iter().filter(|profile| profile.is_relevant())
    }

    /// The profile that an adapter used, if this is about it.
    fn used(&self, interface: &str) -> Option<&SavedProfile> {
        self.profile(self.active.get(interface)?)
            .filter(|profile| profile.is_relevant())
    }

    /// Whether NetworkManager may use an adapter by itself that is down. `None` if that is not known.
    fn may_use(&self, interface: &str) -> Option<bool> {
        let usable = self.usable.as_ref()?;
        let down = self.down.contains(interface);
        down.then(|| usable.contains(interface))
    }

    /// What differs. When the snapshots were taken does not matter.
    #[must_use]
    pub fn diff(&self, after: &Self) -> Vec<SnapshotDiff> {
        let mut found = Vec::new();
        for old in self.relevant() {
            let Some(new) = after.profile(&old.uuid) else {
                found.push(SnapshotDiff::Removed {
                    profile: old.id.clone(),
                });
                continue;
            };
            let diffs = old.settings.diff(&new.settings);
            if !diffs.is_empty() {
                found.push(SnapshotDiff::Changed {
                    profile: old.id.clone(),
                    diffs,
                });
            }
            if old.in_memory != new.in_memory {
                found.push(SnapshotDiff::Stored {
                    profile: old.id.clone(),
                    in_memory: new.in_memory,
                });
            }
        }
        for new in after.relevant() {
            if self.profile(&new.uuid).is_none() {
                found.push(SnapshotDiff::Added {
                    profile: new.id.clone(),
                });
            }
        }
        let interfaces: BTreeSet<_> = self.active.keys().chain(after.active.keys()).collect();
        for interface in interfaces {
            let (before, now) = (self.used(interface), after.used(interface));
            if before.map(|profile| &profile.uuid) != now.map(|profile| &profile.uuid) {
                found.push(SnapshotDiff::Moved {
                    interface: interface.clone(),
                    before: before.map(|profile| profile.id.clone()),
                    after: now.map(|profile| profile.id.clone()),
                });
            }
        }
        for interface in &self.down {
            if let (Some(before), Some(usable)) =
                (self.may_use(interface), after.may_use(interface))
                && before != usable
            {
                found.push(SnapshotDiff::Usable {
                    interface: interface.clone(),
                    usable,
                });
            }
        }
        found
    }

    /// What has to be changed to get back to this snapshot, in this order. Profiles that came later are left
    /// alone, but not used. The texts are about what cannot be restored.
    ///
    /// The changes know the present state. So after one of them, the plan for the rest has to be made anew.
    pub async fn plan(&self, manager: &Manager) -> Result<(Vec<Change>, Vec<String>)> {
        let mut plan = Restoring {
            profiles: manager.profiles().await?,
            devices: manager.devices().await?,
            changes: Vec::new(),
            problems: Vec::new(),
        };
        for interface in self.active.keys() {
            if let Some(saved) = self.used(interface) {
                let differs = plan.differs_from_profile(manager, interface).await;
                plan.use_profile(interface, saved, differs);
            }
        }
        for interface in &self.down {
            plan.take_down(interface, self.may_use(interface) == Some(true));
        }
        // Profiles that were not in use come last, as nothing depends on them.
        let used: BTreeSet<_> = self.active.values().collect();
        for saved in self.relevant() {
            if !used.contains(&saved.uuid) {
                plan.store(saved);
            }
        }
        Ok((plan.changes, plan.problems))
    }
}

impl SavedProfile {
    fn is_relevant(&self) -> bool {
        matches!(
            self.settings.kind(),
            Some("802-3-ethernet" | "802-11-wireless")
        )
    }

    /// The settings that the profile should have. What a snapshot cannot hold stays as it is.
    fn wanted(&self, now: &Profile) -> Settings {
        let mut wanted = self.settings.clone();
        wanted.add_hidden(&now.settings);
        wanted
    }

    /// Where the profile should be stored.
    const fn storage(&self, now: &Profile) -> Storage {
        match (self.in_memory, now.in_memory) {
            // NetworkManager makes it anew after a restart.
            (true, false) if self.generated => Storage::MemoryOnly,
            (false, true) => Storage::Disk,
            _ => Storage::Keep,
        }
    }

    /// Whether the profile cannot go back to where it was. It may have hidden another version on disk.
    const fn stays_on_disk(&self, now: &Profile) -> bool {
        self.in_memory && !now.in_memory && !self.generated
    }

    /// What has to be changed in the profile. `None` if nothing has to.
    fn update(&self, now: &Profile, activate_on: Option<String>) -> Option<Change> {
        let settings = self.wanted(now);
        let storage = self.storage(now);
        let differs = !now.settings.diff(&settings).is_empty();
        (differs || storage != Storage::Keep).then(|| Change::Update {
            profile: Box::new(now.clone()),
            settings,
            storage,
            activate_on,
        })
    }
}

/// The way back to a snapshot.
struct Restoring {
    profiles: Vec<Profile>,
    devices: Vec<Device>,
    changes: Vec<Change>,
    problems: Vec<String>,
}

impl Restoring {
    fn device(&self, interface: &str) -> Option<&Device> {
        let mut devices = self.devices.iter();
        devices.find(|device| device.interface == interface)
    }

    fn profile(&self, uuid: &str) -> Option<&Profile> {
        self.profiles.iter().find(|profile| profile.uuid == uuid)
    }

    /// Whether an adapter that is up has other settings than its profile.
    async fn differs_from_profile(&self, manager: &Manager, interface: &str) -> bool {
        let active = self
            .device(interface)
            .and_then(|device| device.active.as_ref())
            .filter(|active| active.up);
        let Some(profile) = active.and_then(|active| self.profile(&active.uuid)) else {
            return false;
        };
        // An adapter that just went down is restored with the next plan.
        let applied = manager.applied(interface).await;
        applied.is_ok_and(|(applied, _)| !profile.settings.diff_applied(&applied).is_empty())
    }

    /// Why nothing can be used on an adapter.
    fn obstacle(&self, interface: &str) -> Option<String> {
        match self.device(interface) {
            None => Some(format!("there is no adapter {interface} any more")),
            Some(device) if device.state == DeviceState::Unavailable => {
                Some(format!("{interface} has no link"))
            }
            Some(device) if !device.managed => {
                Some(format!("NetworkManager does not manage {interface}"))
            }
            Some(_) => None,
        }
    }

    /// Plans what it takes so that an adapter uses a profile, with the settings that it had.
    fn use_profile(&mut self, interface: &str, saved: &SavedProfile, differs: bool) {
        let obstacle = self.obstacle(interface);
        let activate_on = obstacle.is_none().then(|| interface.to_owned());
        let Some(now) = self.profile(&saved.uuid) else {
            self.add(saved, obstacle, activate_on);
            return;
        };
        let device = self.device(interface);
        let active = device.and_then(|device| device.active.as_ref());
        let in_use = active.filter(|active| active.uuid == saved.uuid);
        let coming = device.is_some_and(|device| device.state == DeviceState::Connecting);
        let settled = in_use.is_some_and(|active| active.up || coming) && !differs;
        let in_use = in_use.is_some();
        let stays = saved.stays_on_disk(now);
        let update = saved.update(now, activate_on.clone().filter(|_| !in_use));
        let activate = activate_on.filter(|_| !settled);
        let activate = activate.map(|interface| Change::Activate {
            profile: Box::new(now.clone()),
            interface,
        });
        self.changes.extend(update.or(activate));
        if !in_use {
            let problem = |why| format!("{:?} is not used on {interface}: {why}", saved.id);
            self.problems.extend(obstacle.map(problem));
        }
        self.note_stays(saved, stays);
    }

    fn note_stays(&mut self, saved: &SavedProfile, stays: bool) {
        if stays {
            let problem = format!("{:?} was only in memory, and is on disk now", saved.id);
            self.problems.push(problem);
        }
    }

    fn add(&mut self, saved: &SavedProfile, obstacle: Option<String>, activate_on: Option<String>) {
        if saved.settings.needs_secrets() {
            let problem = format!("{:?} was deleted, and its password with it", saved.id);
            self.problems.push(problem);
            return;
        }
        if let Some(why) = obstacle {
            let problem = format!("{:?} was deleted, and {why}", saved.id);
            self.problems.push(problem);
            return;
        }
        self.changes.push(Change::Add {
            settings: saved.settings.clone(),
            storage: match saved.in_memory {
                true => Storage::Memory,
                false => Storage::Disk,
            },
            activate_on,
        });
    }

    /// Plans what it takes so that an adapter uses nothing, and that NetworkManager may use it if it could.
    fn take_down(&mut self, interface: &str, usable: bool) {
        let Some(device) = self.device(interface) else {
            return;
        };
        let differs = match &device.active {
            Some(active) => !self.profile(&active.uuid).is_some_and(Profile::is_passing),
            None => usable && !device.autoconnect,
        };
        if differs {
            self.changes.push(Change::Disconnect {
                interface: interface.to_owned(),
                autoconnect: usable,
            });
        }
    }

    /// Plans what it takes so that a profile has the settings that it had.
    fn store(&mut self, saved: &SavedProfile) {
        let Some(now) = self.profile(&saved.uuid) else {
            let problem = format!("{:?} was deleted, and was not in use", saved.id);
            self.problems.push(problem);
            return;
        };
        let stays = saved.stays_on_disk(now);
        let update = saved.update(now, None);
        self.changes.extend(update);
        self.note_stays(saved, stays);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value::Value;

    fn saved(uuid: &str, kind: &str, method: &str) -> SavedProfile {
        let mut settings = Settings::new();
        settings.set_raw("connection", "type", Value::Text(kind.to_owned()));
        settings.set("ipv4.method", method).unwrap();
        SavedProfile {
            uuid: uuid.to_owned(),
            id: format!("profile {uuid}"),
            in_memory: false,
            generated: false,
            settings,
        }
    }

    fn snapshot(profiles: &[(&str, &str)], active: &[(&str, &str)]) -> Snapshot {
        let profiles = profiles
            .iter()
            .map(|(uuid, method)| saved(uuid, "802-3-ethernet", method));
        let active = active.iter();
        Snapshot {
            taken: 0,
            profiles: profiles.collect(),
            active: active
                .map(|(interface, uuid)| ((*interface).to_owned(), (*uuid).to_owned()))
                .collect(),
            down: BTreeSet::new(),
            usable: None,
        }
    }

    #[test]
    fn differences_are_listed() {
        let before = snapshot(
            &[("a", "auto"), ("b", "auto"), ("c", "auto")],
            &[("eth1", "a"), ("eth2", "c")],
        );
        let after = snapshot(
            &[("a", "auto"), ("b", "disabled"), ("d", "auto")],
            &[("eth1", "d"), ("eth3", "b")],
        );
        let named = |name: &str| Some(format!("profile {name}"));
        let moved = |interface: &str, before, after| SnapshotDiff::Moved {
            interface: interface.to_owned(),
            before,
            after,
        };
        assert_eq!(
            before.diff(&after),
            [
                SnapshotDiff::Changed {
                    profile: "profile b".to_owned(),
                    diffs: vec![PropertyDiff {
                        name: "ipv4.method".to_owned(),
                        before: Some("auto".to_owned()),
                        after: Some("disabled".to_owned()),
                    }],
                },
                SnapshotDiff::Removed {
                    profile: "profile c".to_owned()
                },
                SnapshotDiff::Added {
                    profile: "profile d".to_owned()
                },
                moved("eth1", named("a"), named("d")),
                moved("eth2", named("c"), None),
                moved("eth3", None, named("b")),
            ]
        );
        assert_eq!(before.diff(&before), []);
    }

    #[test]
    fn where_profiles_are_and_what_may_be_used_is_compared() {
        let before = Snapshot {
            down: BTreeSet::from(["eth1".to_owned(), "eth2".to_owned()]),
            usable: Some(BTreeSet::from(["eth1".to_owned()])),
            ..snapshot(&[("a", "auto")], &[])
        };
        let mut after = before.clone();
        after.profiles[0].in_memory = true;
        after.usable = Some(BTreeSet::from(["eth2".to_owned()]));
        let usable = |interface: &str, usable| SnapshotDiff::Usable {
            interface: interface.to_owned(),
            usable,
        };
        assert_eq!(
            before.diff(&after),
            [
                SnapshotDiff::Stored {
                    profile: "profile a".to_owned(),
                    in_memory: true
                },
                usable("eth1", false),
                usable("eth2", true),
            ]
        );
        // Older files do not say that, and adapters that are in use do not matter.
        after.profiles[0].in_memory = false;
        after.down.remove("eth2");
        after.usable = Some(BTreeSet::from(["eth1".to_owned()]));
        assert_eq!(before.diff(&after), []);
        after.usable = None;
        assert_eq!(before.diff(&after), []);
    }

    #[test]
    fn profiles_that_others_make_are_not_compared() {
        let mut before = snapshot(&[("a", "auto")], &[("eth1", "a")]);
        let mut after = before.clone();
        for (snapshot, uuid) in [(&mut before, "x"), (&mut after, "y")] {
            snapshot.profiles.push(saved(uuid, "loopback", "manual"));
            snapshot.active.insert("lo".to_owned(), uuid.to_owned());
        }
        assert_eq!(before.diff(&after), []);
    }

    #[test]
    fn older_files_are_read() {
        let text = r#"{
            "taken": 1,
            "profiles": [{ "uuid": "a", "id": "a", "in_memory": true, "settings": {} }],
            "active": {}
        }"#;
        let snapshot: Snapshot = serde_json::from_str(text).unwrap();
        assert!(snapshot.down.is_empty() && !snapshot.profiles[0].generated);
        assert_eq!(snapshot.usable, None);
    }

    #[test]
    fn snapshots_survive_json() {
        let snapshot = snapshot(&[("a", "auto")], &[("eth1", "a")]);
        let text = serde_json::to_string(&snapshot).unwrap();
        assert_eq!(serde_json::from_str::<Snapshot>(&text).unwrap(), snapshot);
    }
}
