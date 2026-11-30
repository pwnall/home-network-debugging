//! Monitors and configures this Linux computer's Ethernet and WiFi connections.
//!
//! Nothing here runs other programs, and nothing needs root. The kernel tells about adapters, addresses and
//! routes over netlink, NetworkManager makes changes over D-Bus, and systemd-resolved and Avahi answer about
//! names.
//!
//! * [`kernel`] has adapters, addresses, routes and their changes. [`ethernet`] knows more about cables, and
//!   [`wifi`] about radios.
//! * [`Manager`] is NetworkManager. [`profile`] explains its settings.
//! * [`guard`] makes changes that are undone if they cut the connection, and [`effect`] says what they are
//!   meant to lead to. [`Snapshot`] keeps all profiles.
//! * [`Layout`] is how this computer should be connected, and [`health`] judges how it is.
//! * [`ping`] and [`trace`] measure. [`resolver`] looks up names.
//!
//! ```no_run
//! use host_network::Manager;
//!
//! # async fn example() -> host_network::Result<()> {
//! let manager = Manager::connect().await?;
//! let profile = manager.profile("a profile").await?;
//! let mut settings = profile.settings.clone();
//! settings.isolate("eth1", "192.0.2.2/24".parse()?)?;
//! let updated = manager.update(&profile, &settings, profile.storage()).await?;
//! manager.apply(&updated).await?;
//! # Ok(())
//! # }
//! ```

pub mod address;
pub mod effect;
pub mod error;
pub mod ethernet;
pub mod facts;
pub mod guard;
pub mod health;
pub mod kernel;
pub mod layout;
pub mod manager;
pub mod ping;
pub mod profile;
pub mod resolver;
pub mod snapshot;
pub mod trace;
pub mod value;
pub mod wifi;

pub use address::{Cidr, MacAddress};
pub use error::{Error, Result};
pub use guard::{Change, Guard, Guarded};
pub use layout::Layout;
pub use manager::Manager;
pub use profile::Settings;
pub use snapshot::Snapshot;
