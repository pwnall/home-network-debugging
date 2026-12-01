//! Firmware: what a file has, what is in the switch, and how one gets into the other.
//!
//! **It was tried on one real switch,** with version 1.00.16 in both partitions, which was written to partition 2, started,
//! and left again (December 2026). Not tried: a newer or an older version, writing partition 1, a write that fails, a power
//! cut. What is about these is from the code of the switch's web page, and from reading the firmware. A switch that does not
//! come back needs its owner to walk to it, or to send it in. So this library would rather refuse too often than take one
//! risky step.

mod activate;
mod crc;
mod follow;
mod image;
mod inspect;
mod install;
mod memory;
mod older;
mod partition;
mod problem;
mod state;
mod version;
mod zip;

#[cfg(test)]
#[path = "../../tests/support/made_up.rs"]
mod made_up;

pub use activate::{Activated, ActivationPlan, FirmwareVerification, TrustPlan};
pub(crate) use image::MAGIC;
pub use image::{Contents, FILE_LIMIT, Header, Kernel, Member, Model};
pub use inspect::{AllowedVersions, Checks, Inspection, ReleaseHistory};
pub use install::{FirmwareBackup, InstallOptions, InstallPlan, Installed, OtherSwitch, Watched};
pub use memory::{
    ActivationRecord, Event, FirmwareMemory, GoodStart, Image, Moment, SaidRecord, SeenStart,
    StartRecord, VerificationRecord, WriteEnd, WriteRecord,
};
pub use older::{Newest, Place, older_risks};
pub(crate) use older::{OtherStart, is_saved_by_newer};
pub use partition::{NotAPartition, Partition, PartitionId, Partitions};
pub use problem::{Problem, ProblemKind};
pub(crate) use state::command_for;
pub use state::{FirmwareStatus, Told, UpgradeStatus, UploadStatus};
pub use version::{NotAVersion, Version};
