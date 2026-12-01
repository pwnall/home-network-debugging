//! What speaks against an installation.

use std::fmt;

use serde::Serialize;

/// What a problem is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ProblemKind {
    /// The file is damaged, or not firmware.
    Damage,
    /// The file is not the one with the given checksum, or nobody said which one it should be.
    Checksum,
    /// The file is for something else, or does not say what it is for.
    OtherModel,
    /// The file has a boot loader.
    BootLoader,
    /// The file has something in it that version 1.00.16 does not have.
    UnknownMember,
    /// Something in the file that should be the same in all versions is not.
    ChangedMember,
    /// Something is missing in the file.
    MissingMember,
    /// The file is too large.
    TooLarge,
    /// The file has an older version than the switch.
    Older,
    /// The file has the version that the switch has.
    Same,
    /// It cannot be told which versions there are.
    UnknownVersion,
    /// The switch is another one than this library is for.
    OtherSwitch,
    /// It cannot be told which partition may be written.
    Partitions,
    /// The switch is busy with other firmware, or may be.
    Busy,
    /// The switch restarted lately, or has not run its firmware for long enough.
    TooEarly,
    /// The switch has not enough memory.
    Memory,
    /// Settings are not saved to flash, or may not be.
    NotSaved,
    /// Something about the way to the switch.
    Way,
}

/// Something that speaks against an installation or an activation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Problem {
    /// What it is about.
    pub kind: ProblemKind,
    /// What it is.
    pub text: String,
}

impl Problem {
    pub(crate) fn new(kind: ProblemKind, text: impl Into<String>) -> Self {
        Self {
            kind,
            text: text.into(),
        }
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}
