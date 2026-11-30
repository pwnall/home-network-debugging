//! Watches what Nest WiFi Pro units send on Ethernet, and reads their status.
//!
//! Nothing here changes a device. Captures are passive, and the only request that units ever get is the one
//! for their status.
//!
//! * [`capture`] gets frames from a network interface of Linux, and [`capture_file`] reads and writes files.
//! * [`Frame::decode`] finds out what is in a frame, and [`Survey`] sums up what frames say.
//! * [`mod@unit`] reads the status of units, and [`monitor`] compares statuses over time.
//! * [`findings`] judges both.
//!
//! ```
//! use nest_wifi_pro_ethernet::findings::{Network, judge_report};
//! use nest_wifi_pro_ethernet::survey::{End, EndReason, Medium};
//! use nest_wifi_pro_ethernet::{CaptureFile, Survey};
//!
//! # fn example() -> nest_wifi_pro_ethernet::Result<()> {
//! let mut file = CaptureFile::open("capture.pcap".as_ref())?;
//! let mut survey = Survey::new(Medium::File);
//! while let Some(frame) = file.next_frame()? {
//!     survey.add(&frame);
//! }
//! let report = survey.finish(End::of_file(EndReason::Done, file.dropped()));
//! for finding in judge_report(&report, Network::Home { router: None }) {
//!     println!("{}", finding.text);
//! }
//! # Ok(())
//! # }
//! ```

#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod arp;
pub mod bpdu;
mod bytes;
#[cfg(target_os = "linux")]
pub mod capture;
pub mod capture_file;
pub mod dhcp;
pub mod dns;
pub mod error;
pub mod findings;
pub mod frame;
pub mod mac;
pub mod monitor;
pub mod router_ad;
#[cfg(target_os = "linux")]
mod socket;
pub mod ssdp;
pub mod survey;
pub mod unit;

#[cfg(target_os = "linux")]
pub use capture::{Capture, Interface};
pub use capture_file::{CaptureFile, CaptureWriter};
pub use error::{Error, Result};
pub use frame::{Frame, Message};
pub use mac::Mac;
pub use survey::{Report, Survey};
pub use unit::{Unit, UnitStatus};
