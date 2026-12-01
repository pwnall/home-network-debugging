//! Versions of the firmware.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// A version, such as 1.00.16.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Version {
    major: u8,
    minor: u8,
    patch: u8,
}

/// A text that is not a version.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is not a version such as 1.00.16")]
pub struct NotAVersion(String);

impl Version {
    /// Reads a version in one of the forms that were seen: `v1.00.16` in the status, `IMG-1.00.16` for a partition,
    /// `IMG-1.00.16-c1.9.71` in a file, and without anything around it.
    ///
    /// `None` for everything else. What is not understood must not be compared.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim_matches([' ', '\n', '\r']);
        let text = text
            .strip_prefix("IMG-")
            .or_else(|| text.strip_prefix('v'))
            .unwrap_or(text);
        let (numbers, build) = match text.split_once('-') {
            Some((numbers, build)) => (numbers, Some(build)),
            None => (text, None),
        };
        let plain = |c: char| c.is_ascii_alphanumeric() || c == '.';
        if build.is_some_and(|build| build.is_empty() || !build.chars().all(plain)) {
            return None;
        }
        let number = |part: &str| {
            let digits = (1..=3).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit());
            part.parse().ok().filter(|_| digits)
        };
        let parts: Option<Vec<u8>> = numbers.split('.').map(number).collect();
        let [major, minor, patch] = parts?.try_into().ok()?;
        Some(Self {
            major,
            minor,
            patch,
        })
    }

    /// Its three numbers, as a file's header has them.
    pub(crate) const fn numbers(self) -> [u8; 3] {
        [self.major, self.minor, self.patch]
    }
}

/// Whether a version is older than another one. Not if one of them is not known.
pub(crate) fn is_older(version: Option<Version>, than: Option<Version>) -> bool {
    version
        .zip(than)
        .is_some_and(|(version, than)| version < than)
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{:02}.{:02}", self.major, self.minor, self.patch)
    }
}

impl FromStr for Version {
    type Err = NotAVersion;

    fn from_str(text: &str) -> Result<Self, NotAVersion> {
        Self::parse(text).ok_or_else(|| NotAVersion(text.to_owned()))
    }
}

impl TryFrom<String> for Version {
    type Error = NotAVersion;

    fn try_from(text: String) -> Result<Self, NotAVersion> {
        text.parse()
    }
}

impl From<Version> for String {
    fn from(version: Version) -> Self {
        version.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_forms_are_the_same_version() {
        let wanted = Version::parse("1.00.16").unwrap();
        for text in [
            "v1.00.16",
            "IMG-1.00.16",
            "IMG-1.00.16 ",
            "IMG-1.00.16-c1.9.71",
            "1.0.16",
            " 1.00.16\n",
        ] {
            assert_eq!(Version::parse(text), Some(wanted), "{text:?}");
        }
        assert_eq!(wanted.to_string(), "1.00.16");
        let json = serde_json::to_string(&wanted).unwrap();
        assert_eq!(json, "\"1.00.16\"");
        assert_eq!(serde_json::from_str::<Version>(&json).unwrap(), wanted);
        assert!(serde_json::from_str::<Version>("\"new\"").is_err());
    }

    #[test]
    fn what_is_not_understood_is_not_a_version() {
        for text in [
            "",
            "v",
            "1.00",
            "1.00.16.1",
            "1..16",
            "1.00.x",
            "1.00.256",
            "1.00.0016",
            "+1.00.16",
            "1.00.16-",
            "1.00.16-a b",
            "vIMG-1.00.16",
            "Version 1.00.16",
            "IMG-1.00.16 broken",
            "1.00.16;reboot",
        ] {
            assert_eq!(Version::parse(text), None, "{text:?}");
        }
    }

    #[test]
    fn versions_are_compared_by_number() {
        let version = |text| Version::parse(text).unwrap();
        for (older, newer) in [
            ("1.00.09", "1.00.16"),
            ("1.00.16", "1.00.100"),
            ("1.00.16", "1.01.02"),
            ("1.99.99", "2.00.00"),
        ] {
            assert!(version(older) < version(newer), "{older} {newer}");
            let (older, newer) = (Version::parse(older), Version::parse(newer));
            assert!(is_older(older, newer) && !is_older(newer, older));
            assert!(!is_older(older, older));
            // One that is not known is not older.
            assert!(!is_older(None, newer) && !is_older(older, None));
        }
    }
}
