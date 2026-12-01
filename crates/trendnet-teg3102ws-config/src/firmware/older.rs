//! What to know about a version that is older than what a switch has, and about a start with another one.
//!
//! Both partitions use the same saved settings. They are a text of commands that is run at each start, as far as the
//! firmware tells. What an older version makes of one that a newer version saved is not known: no older one was tried.

use std::fmt;

use serde::Serialize;
use serde_json::Value;

use super::partition::{PartitionId, Partitions};
use super::version::{Version, is_older};
use crate::area::Area;
use crate::error::Error;
use crate::json::one_line;
use crate::settings::Snapshot;

/// Where a switch is that has the settings of the factory.
const FACTORY_ADDRESS: &str = "192.168.10.200";

/// What else is so with these. Both switches of this project have the same ones.
const FACTORY: &str = "address 192.168.10.200, which another switch may have as well, user admin, the default password, \
                       spanning tree off";

/// Where a switch has a version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Place {
    /// It runs.
    Runs,
    /// It ran when this tool saved the settings last, so it is the one that is known to be able to read them.
    Saved,
    /// It is in a partition.
    Partition(PartitionId),
}

/// The newest of some versions that a switch has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Newest {
    /// The version.
    pub version: Version,
    /// Where it is.
    pub place: Place,
}

impl Newest {
    /// The newest of some, and the first one of those that are the same. `None` if none is known.
    #[must_use]
    pub fn of(versions: impl IntoIterator<Item = (Place, Option<Version>)>) -> Option<Self> {
        let known = versions
            .into_iter()
            .filter_map(|(place, version)| version.map(|version| Self { version, place }));
        known.reduce(|best, next| match next.version > best.version {
            true => next,
            false => best,
        })
    }
}

impl fmt::Display for Newest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let version = self.version;
        match self.place {
            Place::Runs => write!(f, "{version} that runs"),
            Place::Saved => write!(f, "{version} that saved the settings"),
            Place::Partition(partition) => write!(f, "{version} in partition {partition}"),
        }
    }
}

/// What can go wrong with a version that is older than the newest one that counts. Nothing if it is not, or if that is not
/// known.
#[must_use]
pub fn older_risks(version: Option<Version>, newest: Option<Newest>) -> Vec<String> {
    let both = version.zip(newest);
    let Some((version, newest)) = both.filter(|(version, newest)| *version < newest.version) else {
        return Vec::new();
    };
    vec![
        format!(
            "VERSION {version} IS OLDER than the {newest}. That is only for tests, and for going back"
        ),
        format!(
            "both partitions use the same saved settings, and an older version may not be able to read those of a newer \
             one. It may start with the settings of the factory ({FACTORY}), or reset the saved ones for both partitions. \
             Have them in a file, and somebody at the switch"
        ),
        "it does not have what was fixed since, security problems included".to_owned(),
        "the boot loader chooses the partition at each start. So the older version can start although nobody chose it, as \
         when the other one does not start"
            .to_owned(),
    ]
}

/// Whether the settings were saved by a newer version than the one that runs.
pub(crate) fn is_saved_by_newer(saved: &Snapshot, running: Option<&str>) -> bool {
    let version = |text: Option<&str>| text.and_then(Version::parse);
    is_older(version(running), version(saved.firmware.as_deref()))
}

/// What the settings have that only those of the factory have, and that were not saved.
pub(super) fn factory_signs(
    saved: &Snapshot,
    now: &Snapshot,
    default_password: bool,
) -> Vec<String> {
    let value = |snapshot: &Snapshot, area: Area, name: &str| -> Value {
        let area = snapshot.areas.get(area.name());
        let value = area.and_then(|area| area.get(name));
        value.cloned().unwrap_or_default()
    };
    let became = |area, name, wanted: Value| {
        let before = value(saved, area, name);
        value(now, area, name) == wanted && before != wanted && !before.is_null()
    };
    let mut signs = Vec::new();
    if became(Area::Stp, "enable", Value::Bool(false)) {
        signs.push("spanning tree is off".to_owned());
    }
    if became(Area::Management, "IP", FACTORY_ADDRESS.into()) {
        signs.push(format!("the address is {FACTORY_ADDRESS}"));
    }
    if default_password {
        signs.push("the password is the one of a new switch".to_owned());
    }
    signs
}

/// A start with another version than the one that ran before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OtherStart {
    /// The partition.
    pub partition: PartitionId,
    /// The version in it, if it is known.
    pub version: Option<Version>,
    /// The version in the other one.
    pub other: Option<Version>,
}

impl OtherStart {
    /// The next start of a switch. `None` if it is with the version that runs, or if that is not known.
    pub(crate) fn next(running: Option<&str>, partitions: &Partitions) -> Option<Self> {
        let running = running.and_then(Version::parse)?;
        let partition = partitions.active?;
        let version = partitions.get(partition).parsed_version()?;
        (version != running).then_some(Self {
            partition,
            version: Some(version),
            other: partitions.get(partition.other()).parsed_version(),
        })
    }

    /// What was to start.
    fn what(&self) -> String {
        let version = self
            .version
            .map_or_else(String::new, |version| format!(", with version {version}"));
        format!("partition {}{version}", self.partition)
    }

    /// What may have become of a switch that cannot be looked at after that.
    pub(crate) fn absence(&self) -> String {
        format!(
            "the switch cannot be looked at, and was to start {}. It may still be starting, or have come up WITH THE SETTINGS \
             OF THE FACTORY ({FACTORY}), or be back with its own address and password, if it had these before. Save nothing. \
             \"It comes up with other settings\" in the README has the way back",
            self.what()
        )
    }

    /// What is so with a switch that answers after that, but not what it is asked. `running` is the version that runs, if it
    /// tells that.
    pub(crate) fn silence(&self, running: Option<&str>) -> String {
        let runs = running.map_or_else(String::new, |running| {
            format!(" runs {},", one_line(running))
        });
        // The one that is tried, and was left, is no way back.
        let back = match is_older(self.other, self.version) {
            true => String::new(),
            false => format!(
                ". To go back: the web page (Tools, Firmware, Dual Image) chooses partition {}, and restarts",
                self.partition.other()
            ),
        };
        format!(
            "the switch{runs} answers, and does not tell what has to be known. It was to start {}, which may not know the \
             question. This tool cannot choose a partition then. Save nothing, and change nothing on the web page, which \
             saves by itself{back}",
            self.what()
        )
    }

    /// Adds what may be so to an error which says that the switch cannot be reached, does not take the password, or does not
    /// know what it is asked.
    pub(crate) fn explain(&self, error: Error) -> Error {
        let is_absence = error.is_temporary()
            || error.is_about_login()
            || matches!(error, Error::TimedOut { .. });
        match error {
            error @ Error::Unavailable { .. } => self.explain_silence(error, None),
            error if is_absence => Error::NotChecked {
                what: self.absence(),
                source: Box::new(error),
            },
            error => error,
        }
    }

    /// Adds to an error that the switch answers, but not what it is asked.
    pub(crate) fn explain_silence(&self, error: Error, running: Option<&str>) -> Error {
        Error::NotChecked {
            what: self.silence(running),
            source: Box::new(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::state::tests::{partition, ready};
    use super::*;

    fn version(text: &str) -> Option<Version> {
        Version::parse(text)
    }

    fn runs(text: &str) -> Option<Newest> {
        Newest::of([(Place::Runs, version(text))])
    }

    #[test]
    fn the_newest_version_is_found() {
        let (one, two) = (
            Place::Partition(PartitionId::One),
            Place::Partition(PartitionId::Two),
        );
        let newest = |running: &str, saved: &str, first: &str| {
            let newest = Newest::of([
                (Place::Runs, version(running)),
                (one, version(first)),
                (Place::Saved, version(saved)),
                (two, None),
            ]);
            newest.map(|newest| newest.to_string())
        };
        for (running, saved, first, wanted) in [
            ("v1.00.14", "v1.00.14", "IMG-1.00.14", "1.00.14 that runs"),
            (
                "v1.00.14",
                "v1.00.16",
                "IMG-1.00.14",
                "1.00.16 that saved the settings",
            ),
            (
                "v1.00.14",
                "v1.00.16",
                "IMG-1.00.16",
                "1.00.16 in partition 1",
            ),
            (
                "v1.00.14",
                "v1.00.16",
                "IMG-1.00.100",
                "1.00.100 in partition 1",
            ),
            ("new", "v1.00.16", "", "1.00.16 that saved the settings"),
        ] {
            assert_eq!(newest(running, saved, first).as_deref(), Some(wanted));
        }
        assert_eq!(newest("", "", ""), None);
    }

    #[test]
    fn only_older_versions_have_risks() {
        let all = older_risks(version("IMG-1.00.14"), runs("v1.00.16")).join("; ");
        for text in [
            "VERSION 1.00.14 IS OLDER than the 1.00.16",
            "only for tests",
            "192.168.10.200",
            "spanning tree off",
            "reset the saved ones",
            "security",
            "boot loader chooses",
        ] {
            assert!(all.contains(text), "{text}: {all}");
        }
        for (file, running) in [
            ("1.00.16", "1.00.16"),
            ("1.00.17", "1.00.16"),
            ("1.00.100", "1.00.16"),
            ("", "1.00.16"),
            ("1.00.14", "new"),
        ] {
            assert!(older_risks(version(file), runs(running)).is_empty());
        }
    }

    fn snapshot(firmware: &str, areas: Value) -> Snapshot {
        Snapshot {
            firmware: Some(firmware.to_owned()),
            areas: serde_json::from_value(areas).unwrap(),
            ..Snapshot::default()
        }
    }

    #[test]
    fn settings_of_the_factory_have_signs() {
        let with = |enable: bool, ip: &str| {
            snapshot(
                "v1.00.16",
                json!({"stp": {"enable": enable}, "management": {"IP": ip}}),
            )
        };
        let saved = with(true, "192.0.2.1");
        for (now, default_password, count) in [
            (with(true, "192.0.2.1"), false, 0),
            (with(false, "192.0.2.1"), false, 1),
            (with(true, FACTORY_ADDRESS), false, 1),
            (with(true, "192.0.2.2"), false, 0),
            (with(false, FACTORY_ADDRESS), true, 3),
            (Snapshot::default(), false, 0),
        ] {
            let signs = factory_signs(&saved, &now, default_password);
            assert_eq!(signs.len(), count, "{signs:?}");
        }
        // What was saved is none, nor is what is not known.
        let factory = with(false, FACTORY_ADDRESS);
        assert!(factory_signs(&factory, &factory, false).is_empty());
        assert!(factory_signs(&Snapshot::default(), &factory, false).is_empty());
    }

    #[test]
    fn who_saved_the_settings_is_compared() {
        for (saved, running, newer) in [
            ("v1.00.16", Some("v1.00.14"), true),
            ("v1.00.16", Some("v1.00.16"), false),
            ("v1.00.14", Some("v1.00.16"), false),
            ("new", Some("v1.00.14"), false),
            ("v1.00.16", Some("new"), false),
            ("v1.00.16", None, false),
        ] {
            let saved = snapshot(saved, json!({}));
            assert_eq!(is_saved_by_newer(&saved, running), newer, "{running:?}");
        }
    }

    #[test]
    fn starts_with_another_version_are_known() {
        let mut partitions = ready().partitions;
        partitions.second = partition("1.00.14");
        let next = |partitions: &Partitions, running| OtherStart::next(running, partitions);
        assert_eq!(next(&partitions, Some("v1.00.16")), None);
        partitions.active = Some(PartitionId::Two);
        let start = next(&partitions, Some("v1.00.16")).unwrap();
        assert_eq!(start.version, version("1.00.14"));
        assert_eq!(start.other, version("1.00.16"));
        let text = start.absence();
        assert!(
            text.contains("partition 2, with version 1.00.14."),
            "{text}"
        );
        assert_eq!(next(&partitions, None), None);
        partitions.second.version = None;
        assert_eq!(next(&partitions, Some("v1.00.16")), None);
        // That helps only if the switch is not there, or does not take the password.
        let timeout = Error::TimedOut {
            what: "x".to_owned(),
            seconds: 5,
        };
        for error in [timeout, Error::PasswordRejected { earlier: true }] {
            let error = start.explain(error);
            assert!(matches!(error, Error::NotChecked { .. }), "{error}");
            assert!(error.to_string().contains("OF THE FACTORY"), "{error}");
        }
        assert!(matches!(start.explain(Error::Busy), Error::Busy));
        // One that answers is not somewhere else.
        let unavailable = || Error::Unavailable {
            area: Area::Status,
            code: 1,
        };
        let text = start.explain(unavailable()).to_string();
        for part in [
            "version 1.00.14",
            "Save nothing",
            "Dual Image) chooses partition 1",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
        assert!(start.silence(Some("v1.00.14")).contains("runs v1.00.14, "));
        // Nobody goes back to what was only tried.
        let back = OtherStart {
            partition: PartitionId::One,
            version: start.other,
            other: start.version,
        };
        let text = back.explain(unavailable()).to_string();
        assert!(!text.contains("chooses partition"), "{text}");
    }
}
