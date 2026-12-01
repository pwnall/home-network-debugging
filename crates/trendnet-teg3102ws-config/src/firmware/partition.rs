//! The two partitions with firmware.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::image::Kernel;
use super::version::Version;
use crate::json::{Lenient, one_line};

/// One of the two partitions. There is no other, as the switch takes 0 for both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub enum PartitionId {
    /// Partition 1.
    One,
    /// Partition 2.
    Two,
}

/// Something that is neither 1 nor 2.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is not a partition. There are 1 and 2")]
pub struct NotAPartition(String);

impl PartitionId {
    /// Both.
    pub const ALL: [Self; 2] = [Self::One, Self::Two];

    /// The number.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::One => 1,
            Self::Two => 2,
        }
    }

    /// The other one.
    #[must_use]
    pub const fn other(self) -> Self {
        match self {
            Self::One => Self::Two,
            Self::Two => Self::One,
        }
    }

    /// The one with a number.
    #[must_use]
    pub fn from_number(number: u64) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|partition| u64::from(partition.number()) == number)
    }
}

impl fmt::Display for PartitionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.number())
    }
}

impl FromStr for PartitionId {
    type Err = NotAPartition;

    fn from_str(text: &str) -> Result<Self, NotAPartition> {
        match text {
            "1" => Ok(Self::One),
            "2" => Ok(Self::Two),
            _ => Err(NotAPartition(text.to_owned())),
        }
    }
}

impl TryFrom<u8> for PartitionId {
    type Error = NotAPartition;

    fn try_from(number: u8) -> Result<Self, NotAPartition> {
        Self::from_number(number.into()).ok_or_else(|| NotAPartition(number.to_string()))
    }
}

impl From<PartitionId> for u8 {
    fn from(partition: PartitionId) -> Self {
        partition.number()
    }
}

/// What the switch shows about a partition. It is from the first 100 bytes, and after a write from the file that was
/// uploaded, until the next start. So it says nothing about the rest.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Partition {
    /// Such as `IMG-1.00.16`.
    pub version: Option<String>,
    /// The size of the image in it.
    pub size: Option<u64>,
    /// When the image was made, such as `2026/4/8_11:36`.
    pub created: Option<String>,
}

impl Partition {
    /// What the switch should show after a kernel was written.
    pub(crate) fn expected(kernel: &Kernel) -> Self {
        Self {
            version: Some(kernel.name.clone()),
            size: Some(kernel.size),
            created: Some(kernel.created.clone()),
        }
    }

    /// The version, if it is understood.
    #[must_use]
    pub fn parsed_version(&self) -> Option<Version> {
        Version::parse(self.version.as_deref()?)
    }

    /// Whether both are about the same image, also if two versions of the firmware say that in other words.
    pub(crate) fn is_same_image(&self, other: &Self) -> bool {
        let version = self.parsed_version();
        version.is_some() && version == other.parsed_version() && self.size == other.size
    }

    /// Whether everything about it is known.
    pub(crate) fn is_complete(&self) -> bool {
        self.parsed_version().is_some()
            && self.size.is_some_and(|size| size > 0)
            && self.created.is_some()
    }
}

impl fmt::Display for Partition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = |text: &Option<String>| {
            text.as_deref()
                .map_or_else(|| "unknown".to_owned(), one_line)
        };
        let size = self
            .size
            .map_or_else(|| "unknown".to_owned(), |size| size.to_string());
        write!(
            f,
            "{}, {size} bytes, made {}",
            text(&self.version),
            text(&self.created)
        )
    }
}

/// Both partitions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Partitions {
    /// The one that the switch calls active. Probably that is the one for the next start, which need not be the one that
    /// runs.
    pub active: Option<PartitionId>,
    /// Partition 1.
    pub first: Partition,
    /// Partition 2.
    pub second: Partition,
}

impl Partitions {
    /// Reads the `firmware` area.
    #[must_use]
    pub fn parse(value: &Value) -> Self {
        let partition = |number: u8| Partition {
            version: value.text(&format!("partition{number}Version")),
            size: value.number(&format!("Image{number}Size")),
            created: value.text(&format!("Image{number}CreatedTime")),
        };
        Self {
            active: value
                .number("activePartition")
                .and_then(PartitionId::from_number),
            first: partition(1),
            second: partition(2),
        }
    }

    /// One of them.
    #[must_use]
    pub const fn get(&self, partition: PartitionId) -> &Partition {
        match partition {
            PartitionId::One => &self.first,
            PartitionId::Two => &self.second,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn there_are_two_partitions() {
        for partition in PartitionId::ALL {
            assert_ne!(partition, partition.other());
            assert_eq!(partition, partition.other().other());
            let text = partition.to_string();
            assert_eq!(text.parse(), Ok(partition));
            assert_eq!(serde_json::to_string(&partition).unwrap(), text);
            assert_eq!(
                serde_json::from_str::<PartitionId>(&text).unwrap(),
                partition
            );
        }
        for text in ["", "0", "3", "01", " 1", "one", "-1"] {
            assert!(text.parse::<PartitionId>().is_err(), "{text}");
        }
        for number in [0, 3, 255, 257] {
            assert_eq!(PartitionId::from_number(number), None);
            assert!(serde_json::from_str::<PartitionId>(&number.to_string()).is_err());
        }
    }

    #[test]
    fn partitions_are_read() {
        let value = json!({
            "Image1CreatedTime": "2026/4/8_11:36", "Image1Size": 20_754_097, "Image2CreatedTime": "",
            "Image2Size": 0, "activePartition": 1, "partition1Version": "IMG-1.00.16", "partition2Version": "",
        });
        let partitions = Partitions::parse(&value);
        assert_eq!(partitions.active, Some(PartitionId::One));
        let first = partitions.get(PartitionId::One);
        assert_eq!(
            first.to_string(),
            "IMG-1.00.16, 20754097 bytes, made 2026/4/8_11:36"
        );
        assert!(first.is_complete());
        assert_eq!(first.parsed_version().unwrap().to_string(), "1.00.16");
        let second = partitions.get(PartitionId::Two);
        assert!(!second.is_complete());
        assert_eq!(second.to_string(), "unknown, 0 bytes, made unknown");
        assert_eq!(Partitions::parse(&json!(null)), Partitions::default());
        for active in [json!(0), json!(3), json!("x"), json!(null)] {
            let partitions = Partitions::parse(&json!({ "activePartition": active }));
            assert_eq!(partitions.active, None, "{active}");
        }
        let text = serde_json::to_string(&partitions).unwrap();
        assert_eq!(
            serde_json::from_str::<Partitions>(&text).unwrap(),
            partitions
        );
    }
}
