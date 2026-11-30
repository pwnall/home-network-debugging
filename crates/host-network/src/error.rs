//! What can go wrong.

use std::fmt;

use zbus::DBusError as _;

/// The result of most functions in this library.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// What can go wrong.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A service of this computer cannot be reached or did not understand a request.
    #[error("{service}: {what}")]
    Service {
        /// The service, such as `NetworkManager`.
        service: &'static str,
        /// What was tried.
        what: String,
        /// Why it failed.
        source: Box<zbus::Error>,
    },

    /// A service refused a request that needs more rights than this user has.
    #[error("{service} does not let this user {what}")]
    Denied {
        /// The service.
        service: &'static str,
        /// What was tried.
        what: String,
    },

    /// The kernel refused a request.
    #[error("the kernel failed to {what}")]
    Kernel {
        /// What was tried.
        what: String,
        /// Why it failed.
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// A file or socket failed.
    #[error("cannot {what}")]
    Io {
        /// What was tried.
        what: String,
        /// Why it failed.
        source: std::io::Error,
    },

    /// This computer has no such network adapter.
    #[error("there is no network adapter {0:?}")]
    NoSuchAdapter(String),

    /// NetworkManager has no such profile.
    #[error("there is no profile {0:?}")]
    NoSuchProfile(String),

    /// Several profiles have the same name.
    #[error("there are several profiles {0:?}. Use the UUID")]
    AmbiguousProfile(String),

    /// A property that this library does not know how to set.
    #[error("there is no property {name:?}{}", similar(.known))]
    NoSuchProperty {
        /// The unknown name.
        name: String,
        /// Names that exist.
        known: Vec<String>,
    },

    /// A value that a property cannot take.
    #[error("{value:?} is not valid for {name}: {why}")]
    InvalidValue {
        /// The property.
        name: String,
        /// The rejected value.
        value: String,
        /// The reason.
        why: String,
    },

    /// A connection did not come up.
    #[error("{profile:?} did not come up on {interface}: {why}")]
    NotActivated {
        /// The profile.
        profile: String,
        /// The adapter.
        interface: String,
        /// The reason that NetworkManager gave.
        why: String,
    },

    /// Something has a form that this library does not expect.
    #[error("{what} does not look as expected: {why}")]
    Unexpected {
        /// The thing.
        what: String,
        /// What is missing or malformed.
        why: String,
    },

    /// This computer cannot do what was asked for.
    #[error("{0}")]
    Unsupported(String),

    /// The configuration file is wrong.
    #[error("{path}: {why}")]
    Config {
        /// The file.
        path: String,
        /// What is wrong.
        why: String,
    },
}

impl Error {
    /// A failed request to the kernel.
    pub(crate) fn kernel(
        what: impl Into<String>,
        source: impl Into<Box<dyn std::error::Error + Send + Sync>>,
    ) -> Self {
        Self::Kernel {
            what: what.into(),
            source: source.into(),
        }
    }

    /// A failed file or socket operation.
    pub(crate) fn io(what: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            what: what.into(),
            source,
        }
    }

    /// Something malformed.
    pub(crate) fn unexpected(what: impl Into<String>, why: impl fmt::Display) -> Self {
        Self::Unexpected {
            what: what.into(),
            why: why.to_string(),
        }
    }

    /// A failed request to a service.
    pub(crate) fn service(
        service: &'static str,
        what: impl Into<String>,
        source: zbus::Error,
    ) -> Self {
        let what = what.into();
        let denied = dbus_name(&source).is_some_and(|name| {
            [
                ".PermissionDenied",
                ".AccessDenied",
                ".InteractiveAuthorizationRequired",
            ]
            .iter()
            .any(|ending| name.ends_with(ending))
        });
        if denied {
            return Self::Denied { service, what };
        }
        Self::Service {
            service,
            what,
            source: Box::new(source),
        }
    }

    /// Whether a request may still be carried out, as nobody answered it.
    pub(crate) fn is_unanswered(&self) -> bool {
        let Self::Service { source, .. } = self else {
            return false;
        };
        match dbus_name(source) {
            Some(name) => ["NoReply", "Timeout", "TimedOut", "Disconnected"]
                .iter()
                .any(|ending| name == format!("org.freedesktop.DBus.Error.{ending}")),
            None => matches!(**source, zbus::Error::InputOutput(_)),
        }
    }

    /// Whether a service answered that it does not carry out a request.
    pub(crate) fn is_refusal(&self) -> bool {
        match self {
            Self::Denied { .. } => true,
            Self::Service { source, .. } => dbus_name(source).is_some() && !self.is_unanswered(),
            _ => false,
        }
    }

    /// Whether a service answered with one of these errors.
    pub(crate) fn has_dbus_name(&self, names: &[&str]) -> bool {
        let Self::Service { source, .. } = self else {
            return false;
        };
        dbus_name(source).is_some_and(|name| names.contains(&name.as_str()))
    }

    /// The message, followed by those of its causes.
    #[must_use]
    pub fn chain(&self) -> String {
        let mut text = self.to_string();
        let mut cause = std::error::Error::source(self);
        while let Some(error) = cause {
            let next = error.to_string();
            if !text.ends_with(&next) {
                text.push_str(": ");
                text.push_str(&next);
            }
            cause = error.source();
        }
        text
    }
}

fn similar(names: &[String]) -> String {
    if names.is_empty() {
        return String::new();
    }
    format!(". Similar ones: {}", names.join(", "))
}

/// The name of an error that a D-Bus service sent.
pub(crate) fn dbus_name(error: &zbus::Error) -> Option<String> {
    match error {
        zbus::Error::MethodError(name, ..) => Some(name.to_string()),
        zbus::Error::FDO(error) => Some(error.name().to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_are_recognized() {
        let refused = [
            zbus::fdo::Error::AccessDenied("no".to_owned()),
            zbus::fdo::Error::InteractiveAuthorizationRequired("no".to_owned()),
        ];
        for error in refused {
            let error = Error::service("a service", "do it", error.into());
            assert!(matches!(error, Error::Denied { .. }), "{error:?}");
        }
        let other = zbus::fdo::Error::UnknownObject("gone".to_owned());
        let other = Error::service("a service", "cannot do it", other.into());
        assert!(matches!(other, Error::Service { .. }));
        assert!(other.chain().contains("gone"), "{}", other.chain());
    }

    #[test]
    fn requests_without_an_answer_are_told_apart() {
        let timeout = std::io::Error::from(std::io::ErrorKind::TimedOut);
        for (error, unanswered, refused) in [
            (zbus::Error::from(timeout), true, false),
            (
                zbus::fdo::Error::NoReply("no".to_owned()).into(),
                true,
                false,
            ),
            (
                zbus::fdo::Error::Failed("no".to_owned()).into(),
                false,
                true,
            ),
            (
                zbus::fdo::Error::AccessDenied("no".to_owned()).into(),
                false,
                true,
            ),
            // The answer itself may be what cannot be read.
            (zbus::Error::InterfaceNotFound, false, false),
        ] {
            let error = Error::service("a service", "do it", error);
            assert_eq!(error.is_unanswered(), unanswered, "{error:?}");
            assert_eq!(error.is_refusal(), refused, "{error:?}");
        }
        let other = Error::NoSuchProfile("a name".to_owned());
        assert!(!other.is_unanswered() && !other.is_refusal());
    }

    #[test]
    fn causes_are_part_of_the_chain() {
        let error = Error::io("open it", std::io::Error::other("the reason"));
        assert_eq!(error.chain(), "cannot open it: the reason");
    }
}
