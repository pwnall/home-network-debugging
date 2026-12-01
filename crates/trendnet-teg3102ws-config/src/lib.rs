//! Monitors and configures the TRENDnet TEG-3102WS switch.
//!
//! The switch has a web page that talks to it through an HTTP API, and this library uses the same API. It is not
//! documented. What is known about it is from the web page's own code and from the real switch, and the README
//! says which is which.
//!
//! * [`Switch`] is a connection. It logs in by itself, and keeps the session alive.
//! * [`Switch::read`] returns any [`Area`] as JSON. [`status`] has typed views of the areas worth monitoring.
//!   [`monitor`] compares them over time, and [`health`] judges them.
//! * [`Switch::plan`] finds out what a change takes, and [`Switch::apply`] makes it, verifies it, and puts the
//!   old settings back if something goes wrong. [`Switch::apply_guarded`] also undoes changes that do harm.
//!   [`settings`] explains how the switch takes changes.
//! * [`flash`] saves to the switch's flash, which is a step of its own.
//! * [`firmware`] looks at files with firmware, and installs them. The README has what was tried on a real switch.
//! * [`clock`] reads and sets the clock.
//! * [`actions`] restarts the switch, runs tests, and changes its password and address.
//!
//! ```no_run
//! use trendnet_teg3102ws_config::{Change, Consent, Login, Password, Route, Switch};
//!
//! # async fn example() -> trendnet_teg3102ws_config::Result<()> {
//! let login = Login { user: "admin".into(), password: Password::new("a password") };
//! let route = Route::new("192.168.10.200")?.via("eth1", None)?;
//! // Without `allow_changes`, it would only read.
//! let mut switch = Switch::new("switch", route, Some(login))?.allow_changes();
//! for port in switch.ports().await? {
//!     println!("port {}: {}", port.port, port.link_text());
//! }
//! let changes = Change::parse("system", &["systemContact=nobody"])?;
//! // Only reads.
//! let plan = switch.plan(&changes, Consent::default()).await?;
//! switch.apply(&plan, std::future::pending(), |text| println!("{text}")).await?;
//! # Ok(())
//! # }
//! ```

pub mod actions;
mod age;
mod api;
mod archive;
pub mod area;
pub mod client;
pub mod clock;
pub mod config;
pub mod error;
pub mod firmware;
pub mod flash;
pub mod guard;
pub mod health;
mod json;
pub mod mac;
pub mod monitor;
pub mod port;
pub mod route;
pub mod settings;
pub mod status;
pub mod store;
mod tar;

pub use area::{Area, Risk};
pub use client::{Identity, Login, Password, Switch, Timing};
pub use config::Config;
pub use error::{Aftermath, Error, Result};
pub use guard::{Guard, Guarded};
pub use mac::Mac;
pub use port::{PortId, parse_ports};
pub use route::Route;
pub use settings::{Applied, Change, Consent, Plan, Snapshot};
pub use store::Store;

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
