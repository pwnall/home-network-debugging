//! A synthetic Google Meet call.
//!
//! A client and a server send each other UDP traffic shaped like a Meet call and measure what
//! arrives. Both ends generate the same packet schedule from the profile, so each receiver knows
//! what should have arrived, second by second, without trusting the sender.

pub mod collect;
pub mod net;
pub mod profile;
pub mod stats;
pub mod wifi;
pub mod wire;
