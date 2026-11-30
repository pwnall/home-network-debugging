//! All profiles at one time, for comparing and restoring.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::guard::Change;
use crate::manager::{Manager, Storage};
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
    /// Reads all profiles.
    pub async fn take(manager: &Manager) -> Result<Self> {
        let mut profiles = Vec::new();
        for profile in manager.profiles().await? {
            let mut settings = profile.settings;
            settings.remove_secrets();
            profiles.push(SavedProfile {
                uuid: profile.uuid,
                id: profile.id,
                in_memory: profile.in_memory,
                settings,
            });
        }
        let devices = manager.devices().await?;
        Ok(Self {
            taken: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            profiles,
            active: devices
                .into_iter()
                .filter_map(|device| Some((device.interface, device.active?.uuid)))
                .collect(),
        })
    }

    fn profile(&self, uuid: &str) -> Option<&SavedProfile> {
        self.profiles.iter().find(|profile| profile.uuid == uuid)
    }

    fn name(&self, uuid: &str) -> String {
        self.profile(uuid)
            .map_or_else(|| uuid.to_owned(), |profile| profile.id.clone())
    }

    /// What differs. When the snapshots were taken does not matter.
    #[must_use]
    pub fn diff(&self, after: &Self) -> Vec<SnapshotDiff> {
        let mut found = Vec::new();
        for old in &self.profiles {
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
        }
        for new in &after.profiles {
            if self.profile(&new.uuid).is_none() {
                found.push(SnapshotDiff::Added {
                    profile: new.id.clone(),
                });
            }
        }
        let mut interfaces: Vec<_> = self.active.keys().chain(after.active.keys()).collect();
        interfaces.sort();
        interfaces.dedup();
        for interface in interfaces {
            let (before, now) = (self.active.get(interface), after.active.get(interface));
            if before != now {
                found.push(SnapshotDiff::Moved {
                    interface: interface.clone(),
                    before: before.map(|uuid| self.name(uuid)),
                    after: now.map(|uuid| after.name(uuid)),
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
        let mut changes = Vec::new();
        let mut problems = Vec::new();
        let now = manager.profiles().await?;
        let devices = manager.devices().await?;
        for saved in &self.profiles {
            let Some(profile) = now.iter().find(|profile| profile.uuid == saved.uuid) else {
                let used_by = self.active.iter().find(|(_, uuid)| **uuid == saved.uuid);
                let interface = used_by.map(|(interface, _)| interface.as_str());
                let interface = interface.or(saved.settings.interface());
                match interface {
                    _ if saved.settings.needs_secrets() => problems.push(format!(
                        "{:?} was deleted, and its password with it",
                        saved.id
                    )),
                    Some(interface) if used_by.is_some() => changes.push(Change::Add {
                        settings: saved.settings.clone(),
                        interface: interface.to_owned(),
                        storage: storage(saved),
                    }),
                    _ => problems.push(format!("{:?} was deleted, and was not in use", saved.id)),
                }
                continue;
            };
            if !profile.settings.diff(&saved.settings).is_empty() {
                changes.push(Change::Update {
                    profile: Box::new(profile.clone()),
                    settings: saved.settings.clone(),
                    storage: storage(saved),
                });
            }
        }
        for (interface, uuid) in &self.active {
            let Some(device) = devices.iter().find(|device| device.interface == *interface) else {
                problems.push(format!("there is no adapter {interface:?} any more"));
                continue;
            };
            let active = device.active.as_ref();
            if active.is_some_and(|active| active.uuid == *uuid) {
                continue;
            }
            if let Some(profile) = now.iter().find(|profile| profile.uuid == *uuid) {
                changes.push(Change::Activate {
                    profile: Box::new(profile.clone()),
                    interface: interface.clone(),
                });
            }
        }
        for device in &devices {
            let ours = !self.active.contains_key(&device.interface);
            let matters = matches!(device.kind.as_str(), "ethernet" | "wifi");
            if ours && matters && device.active.is_some() {
                changes.push(Change::Disconnect {
                    interface: device.interface.clone(),
                });
            }
        }
        Ok((changes, problems))
    }
}

const fn storage(saved: &SavedProfile) -> Storage {
    if saved.in_memory {
        Storage::Memory
    } else {
        Storage::Disk
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(profiles: &[(&str, &str)], active: &[(&str, &str)]) -> Snapshot {
        let profiles = profiles.iter().map(|(uuid, method)| {
            let mut settings = Settings::new();
            settings.set("ipv4.method", method).unwrap();
            SavedProfile {
                uuid: (*uuid).to_owned(),
                id: format!("profile {uuid}"),
                in_memory: false,
                settings,
            }
        });
        let active = active.iter();
        Snapshot {
            taken: 0,
            profiles: profiles.collect(),
            active: active
                .map(|(interface, uuid)| ((*interface).to_owned(), (*uuid).to_owned()))
                .collect(),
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
    fn snapshots_survive_json() {
        let snapshot = snapshot(&[("a", "auto")], &[("eth1", "a")]);
        let text = serde_json::to_string(&snapshot).unwrap();
        assert_eq!(serde_json::from_str::<Snapshot>(&text).unwrap(), snapshot);
    }
}
