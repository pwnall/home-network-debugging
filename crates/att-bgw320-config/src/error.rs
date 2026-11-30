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
         is not known whether the gateway locks out repeated failures. A code is not tried again \
         until `--retry-code` (`Gateway::forget_rejection`) asks for it",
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

    /// A change was sent to the gateway, but it is not known what the gateway made of it.
    #[error("the change to {page} was interrupted. {outcome}")]
    Interrupted {
        /// The page.
        page: Page,
        /// What went wrong.
        #[source]
        source: Box<Error>,
        /// What the settings are now.
        outcome: Aftermath,
    },

    /// The gateway wants another button pressed before it applies a change.
    #[error(
        "{page} asks for a confirmation that this library does not know. Buttons: {}. Nothing was \
         confirmed. {outcome}", .buttons.join(", ")
    )]
    ConfirmationNeeded {
        /// The page.
        page: Page,
        /// The buttons on offer.
        buttons: Vec<String>,
        /// What the settings are now.
        outcome: Aftermath,
    },

    /// The access code was changed, or may have been, but the new one could not be tried.
    #[error(
        "the access code {}, but the new one could not be checked. Keep both codes until one is \
         known to work", if *.certain { "was changed" } else { "may have been changed" }
    )]
    CodeNotChecked {
        /// Whether the gateway confirmed the change.
        certain: bool,
        /// Why the new code could not be checked.
        #[source]
        source: Box<Error>,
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

impl Error {
    /// What a failed change left behind, if this is a failed change.
    #[must_use]
    pub fn aftermath(&self) -> Option<&Aftermath> {
        match self {
            Self::Rejected { outcome, .. }
            | Self::NotApplied { outcome, .. }
            | Self::Interrupted { outcome, .. }
            | Self::ConfirmationNeeded { outcome, .. } => Some(outcome),
            _ => None,
        }
    }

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

/// What a failed change left behind.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "state", content = "detail", rename_all = "snake_case")]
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

impl Aftermath {
    /// Whether the settings are known to be what they were.
    #[must_use]
    pub fn is_good(&self) -> bool {
        matches!(self, Self::Unchanged | Self::RolledBack(_))
    }
}

impl fmt::Display for Aftermath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unchanged => write!(f, "The settings are unchanged"),
            Self::RolledBack(diffs) => {
                write!(f, "What had changed was rolled back ({})", list(diffs))
            }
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
