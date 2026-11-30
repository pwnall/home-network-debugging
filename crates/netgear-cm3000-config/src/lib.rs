//! Reads and configures the Netgear CM3000 cable modem through its web pages.
//!
//! **The modem is retired, so nothing here can be tested on hardware.** What is sent, and how pages are
//! read, follows `docs/modem-analysis.md` and the first version of this library, which was written while the
//! modem was in use. No record says which changes were ever made with it. The crate's README says what was
//! observed, what is only written down, and what is a guess.
//!
//! * [`Modem`] is a connection. It logs in by itself, once.
//! * [`Modem::dashboard`], [`Modem::docsis`] and [`Modem::event_log`] return typed views of pages.
//!   [`Modem::read`] returns any [`Page`] as it is.
//! * [`Modem::submit`] sends an [`Action`]. It cannot tell whether the modem carried it out, because no page
//!   is known to show that.
//!
//! ```no_run
//! use netgear_cm3000_config::{Credentials, Modem, Password};
//!
//! # async fn example() -> netgear_cm3000_config::Result<()> {
//! let credentials = Credentials::new("admin", Password::new("password"));
//! let mut modem = Modem::new("192.168.100.1", credentials)?;
//! println!("{:?}", modem.dashboard().await?.connection_status);
//! # Ok(())
//! # }
//! ```

mod action;
mod client;
mod error;
mod form;
mod page;
mod script;
mod status;

pub use action::{Action, Sent};
pub use client::{Credentials, Modem, Password, RawPage};
pub use error::{Error, Result};
pub use page::Page;
pub use status::{Dashboard, Docsis, Downstream, LogEntry, Upstream, event_log};
