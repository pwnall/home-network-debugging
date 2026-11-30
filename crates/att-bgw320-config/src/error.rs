//! Errors of the library.

use std::fmt;

use crate::page::Page;
use crate::settings::FieldDiff;

/// A result whose error is the library's [`enum@Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// What can go wrong when talking to the gateway.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The HTTP exchange failed.
    #[error("cannot reach the gateway ({what})")]
    Http {
        /// What was being requested.
        what: String,
        /// The HTTP client's error.
        #[source]
        source: reqwest::Error,
    },

    /// The gateway answered with an HTTP status that this library does not expect.
    #[error("the gateway answered {what} with HTTP status {status}")]
    Status {
        /// What was being requested.
        what: String,
        /// The HTTP status code.
        status: u16,
    },

    /// The gateway turned the access code down. Do not try again with the same code.
    #[error(
        "the gateway rejected the access code{}. Check `gateway.access-code`. Do not keep trying: it \
         is not known whether the gateway locks out repeated failures",
        detail(.message)
    )]
    AccessCodeRejected {
        /// The gateway's message, when it shows one.
        message: String,
    },

    /// A protected page was requested by a client that has no access code.
    #[error("{0} needs the access code, and this client has none")]
    AccessCodeNeeded(Page),

    /// All of the gateway's web sessions are in use.
    #[error(
        "all of the gateway's web sessions are in use. Wait about 10 minutes for old ones to expire, \
         or use the session that this tool saved earlier"
    )]
    SessionsFull,

    /// The gateway asked for a login after a form was submitted. The form was not applied.
    #[error("the gateway session ended before the form on {0} was submitted. Nothing was changed")]
    SessionEnded(Page),

    /// A page does not look the way this library expects.
    #[error("{page} does not look as expected: {what}")]
    Unexpected {
        /// The page.
        page: Page,
        /// What is missing or malformed.
        what: String,
    },

    /// A setting that the page does not have.
    #[error("{page} has no setting {name:?}. It has: {}", .known.join(", "))]
    NoSuchField {
        /// The page.
        page: Page,
        /// The unknown name.
        name: String,
        /// The names that exist.
        known: Vec<String>,
    },

    /// A button that the page does not have.
    #[error("{page} has no button {name:?}. It has: {}", .known.join(", "))]
    NoSuchButton {
        /// The page.
        page: Page,
        /// The unknown name.
        name: String,
        /// The names that exist.
        known: Vec<String>,
    },

    /// A value that the field cannot take.
    #[error("{value:?} is not valid for {name}: {why}")]
    InvalidValue {
        /// The field.
        name: String,
        /// The rejected value.
        value: String,
        /// The reason.
        why: String,
    },

    /// A field that the gateway does not let the user edit in the current state.
    #[error(
        "{name} cannot be edited right now. Another setting on {page} has to change first, such as the \
         pulldown that turns the feature on"
    )]
    FieldDisabled {
        /// The page.
        page: Page,
        /// The field.
        name: String,
    },

    /// The gateway refused a change.
    #[error("the gateway refused the change to {page}: {message}. {outcome}")]
    Rejected {
        /// The page.
        page: Page,
        /// The gateway's message.
        message: String,
        /// What the settings are now.
        outcome: Aftermath,
    },

    /// The gateway accepted a change, but reading the settings back shows something else.
    #[error("{page} did not keep the change: {}. {outcome}", list(.wrong))]
    NotApplied {
        /// The page.
        page: Page,
        /// Settings whose value is not the requested one.
        wrong: Vec<FieldDiff>,
        /// What the settings are now.
        outcome: Aftermath,
    },

    /// The gateway wants another button pressed before it applies a change.
    #[error(
        "{page} asks for a confirmation that this library does not know. Buttons: {}. Nothing was \
         confirmed", .buttons.join(", ")
    )]
    ConfirmationNeeded {
        /// The page.
        page: Page,
        /// The buttons on offer.
        buttons: Vec<String>,
    },

    /// An action that is not available in the page's current state.
    #[error("{page}: {what}")]
    Unavailable {
        /// The page.
        page: Page,
        /// Why not.
        what: String,
    },

    /// The gateway did not finish an action in time.
    #[error("{what} did not finish within {seconds} seconds")]
    TimedOut {
        /// The action.
        what: String,
        /// How long this library waited.
        seconds: u64,
    },

    /// The saved session file could not be used.
    #[error("cannot use the session file {path}")]
    SessionFile {
        /// The file.
        path: String,
        /// The I/O error.
        #[source]
        source: std::io::Error,
    },
}

/// What a failed change left behind.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Aftermath {
    /// The settings are what they were.
    Unchanged,
    /// The gateway kept part of the change, and this library put the old values back.
    RolledBack(Vec<FieldDiff>),
    /// The gateway kept part of the change, and it is still there.
    LeftChanged(Vec<FieldDiff>),
    /// The settings could not be read back.
    Unknown(String),
}

impl fmt::Display for Aftermath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unchanged => write!(f, "The settings are unchanged"),
            Self::RolledBack(diffs) => write!(
                f,
                "The gateway kept part of the change ({}), and it was rolled back",
                list(diffs)
            ),
            Self::LeftChanged(diffs) => {
                write!(f, "THE GATEWAY KEPT PART OF THE CHANGE: {}", list(diffs))
            }
            Self::Unknown(why) => write!(f, "THE SETTINGS ARE UNKNOWN: {why}"),
        }
    }
}

fn list(diffs: &[FieldDiff]) -> String {
    let parts: Vec<_> = diffs.iter().map(ToString::to_string).collect();
    parts.join("; ")
}

fn detail(message: &str) -> String {
    if message.is_empty() {
        String::new()
    } else {
        format!(" ({message})")
    }
}
