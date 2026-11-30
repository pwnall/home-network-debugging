//! Monitors and configures the AT&T BGW320-500 fiber gateway.
//!
//! The gateway has no API. This library reads its web pages and submits its web forms, the way a
//! browser would. It was tested with the HUMAX unit on software version 6.40.4. Other versions can have
//! other pages, and AT&T updates the software by itself.
//!
//! * [`Gateway`] is a connection. It logs in by itself, and shares sessions between runs.
//! * [`Gateway::read`] returns any [`Page`] as a [`Document`]: headings, tables and forms.
//! * [`status`] has typed views of the pages worth monitoring. [`monitor`] compares them over time, and
//!   [`health`] judges them.
//! * [`Gateway::apply`] changes settings and verifies them. [`Gateway::apply_guarded`] also undoes
//!   changes that cut the connection. [`settings`] explains how the gateway's forms behave.
//! * [`actions`] runs tests, restarts and resets, and submits forms step by step.
//!
//! ```no_run
//! use att_bgw320_config::{AccessCode, Change, Gateway, Page};
//!
//! # async fn example() -> att_bgw320_config::Result<()> {
//! let mut gateway = Gateway::new("192.168.1.254", Some(AccessCode::new("code")))?;
//! println!("up: {}", gateway.broadband().await?.up);
//! let off = [Change::new("algsip", "off")];
//! gateway.apply(Page::FirewallAdvanced, &off).await?;
//! # Ok(())
//! # }
//! ```

pub mod actions;
pub mod client;
pub mod document;
pub mod error;
pub mod form;
pub mod guard;
pub mod health;
pub mod monitor;
pub mod page;
pub mod session;
pub mod settings;
pub mod status;

pub use client::{AccessCode, Gateway};
pub use document::Document;
pub use error::{Error, Result};
pub use guard::{Guard, Guarded};
pub use page::Page;
pub use session::SessionStore;
pub use settings::{Change, Snapshot};

use std::time::{SystemTime, UNIX_EPOCH};

/// Seconds since 1970.
pub(crate) fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) fn unix_time_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}
