//! Errors of the library.

use std::io;

use crate::unit::NotAStatus;

/// A result whose error is the library's [`enum@Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// What can go wrong when capturing, reading files or talking to a unit.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// There is no such network interface.
    #[error("there is no network interface {name:?}")]
    NoSuchInterface {
        /// The interface.
        name: String,
    },

    /// The interface is not for Ethernet, so its frames look different.
    #[error("{name} is not an Ethernet interface (its type is {kind})")]
    NotEthernet {
        /// The interface.
        name: String,
        /// The kernel's number for the type.
        kind: u32,
    },

    /// The interface is off, or no cable is plugged in.
    #[error("{name} has no link. It is off, its cable is unplugged, or the other end is off")]
    NoLink {
        /// The interface.
        name: String,
    },

    /// This program is not allowed to capture.
    #[error(
        "capturing needs the capability CAP_NET_RAW. Use `just nest-check`, after `just \
         bless-dev-runner` once"
    )]
    NotPermitted,

    /// The capture could not be set up, or asked about.
    #[error("cannot {what}")]
    Socket {
        /// What was tried.
        what: &'static str,
        /// The system's error.
        #[source]
        source: io::Error,
    },

    /// The interface was turned off or unplugged during the capture.
    #[error("{name} went away")]
    InterfaceGone {
        /// The interface.
        name: String,
        /// The system's error.
        #[source]
        source: io::Error,
    },

    /// A file could not be read or written.
    #[error("cannot {what} {path}")]
    File {
        /// What was tried.
        what: &'static str,
        /// The file.
        path: String,
        /// The system's error.
        #[source]
        source: io::Error,
    },

    /// The file is not one that this library reads.
    #[error("{path} is not a capture that this tool can read: {what}")]
    NotACapture {
        /// The file.
        path: String,
        /// Why not.
        what: &'static str,
    },

    /// The file has frames that are not Ethernet frames.
    #[error("{path} has frames of link type {number}, and not of Ethernet (1)")]
    LinkType {
        /// The file.
        path: String,
        /// The number of the link type.
        number: u16,
    },

    /// The file ends in the middle of a frame.
    #[error("{path} ends in the middle of a record, after {frames} frames")]
    Truncated {
        /// The file.
        path: String,
        /// How many frames could be read.
        frames: u64,
    },

    /// The file cannot be read any further.
    #[error("{path} is damaged after {frames} frames: {what}")]
    Damaged {
        /// The file.
        path: String,
        /// How many frames could be read.
        frames: u64,
        /// What is wrong.
        what: &'static str,
    },

    /// Something that is not the name or address of a host.
    #[error("{host:?} is not the address of a host")]
    InvalidHost {
        /// What was given.
        host: String,
    },

    /// The HTTP exchange with a unit failed.
    #[error("cannot reach {host}")]
    Http {
        /// The unit.
        host: String,
        /// The HTTP client's error.
        #[source]
        source: reqwest::Error,
    },

    /// A unit answered with an HTTP status that this library does not expect.
    #[error("{host} answered with HTTP status {status}")]
    Status {
        /// The unit.
        host: String,
        /// The HTTP status code.
        status: u16,
    },

    /// The answer is not that of a Nest WiFi unit.
    #[error("{host} does not answer like a Nest WiFi unit")]
    NotAUnit {
        /// The host.
        host: String,
        /// What is wrong.
        #[source]
        source: NotAStatus,
    },
}

impl Error {
    /// The error and its causes, in one line.
    #[must_use]
    pub fn chain(&self) -> String {
        let mut text = self.to_string();
        let mut next = std::error::Error::source(self);
        while let Some(source) = next {
            text += &format!(": {source}");
            next = source.source();
        }
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chains_have_all_causes() {
        let error = Error::File {
            what: "read",
            path: "x.pcap".into(),
            source: io::Error::other("cause"),
        };
        assert_eq!(error.chain(), "cannot read x.pcap: cause");
    }
}
