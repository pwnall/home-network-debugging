//! What the modem can be told to do.
//!
//! The endpoints and fields are from `docs/modem-analysis.md`. Their order and values are those of the first
//! version of this library. Nothing is added that was not sent by it, because nobody can try it.

use serde::Serialize;

use crate::client::Password;
use crate::error::{Error, Result};
use crate::page::Page;

/// Something that the modem can be told to do.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Action {
    /// Restarts the modem.
    Reboot,
    /// Erases all settings, and restarts the modem. The manual warns to not load another page for about a
    /// minute, as that can corrupt the firmware. [`Modem::submit`](crate::Modem::submit) requests nothing
    /// after it.
    FactoryReset,
    /// Sets where the modem starts to look for a channel. Only for values that the provider asks for.
    SetStartFrequency {
        /// The frequency, in Hz.
        hz: u32,
    },
    /// Changes the password of the user that this client logs in as. Also switches password recovery off.
    SetPassword {
        /// The new password.
        new: Password,
    },
    /// Switches Ethernet port aggregation (LACP) on LAN ports 1 and 2.
    SetLacp {
        /// Whether ports 1 and 2 form one link.
        on: bool,
    },
}

/// An action that the modem answered. This is no evidence that the modem carried it out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Sent {
    /// The HTTP status of the answer. After redirects, except for a reboot and a factory reset.
    pub http_status: u16,
}

/// The web interface sends the time in the browser. It is not known what the modem does with it, so this
/// stays what the first version of this library sent.
const TIMESTAMP: &str = "Mon May 25 2026 00:00:00 GMT-0700 (Pacific Daylight Time)";

impl Action {
    /// A short name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Reboot => "reboot",
            Self::FactoryReset => "factory-reset",
            Self::SetStartFrequency { .. } => "set-frequency",
            Self::SetPassword { .. } => "set-password",
            Self::SetLacp { .. } => "set-lacp",
        }
    }

    /// The page with the form.
    #[must_use]
    pub const fn page(&self) -> Page {
        match self {
            Self::Reboot | Self::FactoryReset => Page::RouterStatus,
            Self::SetStartFrequency { .. } => Page::DocsisStatus,
            Self::SetPassword { .. } => Page::SetPassword,
            Self::SetLacp { .. } => Page::PortTrunking,
        }
    }

    /// Where the form is submitted to.
    #[must_use]
    pub const fn endpoint(&self) -> &'static str {
        match self {
            Self::Reboot | Self::FactoryReset => "/goform/RouterStatus",
            Self::SetStartFrequency { .. } => "/goform/DocsisStatus",
            Self::SetPassword { .. } => "/goform/SetPassword",
            Self::SetLacp { .. } => "/goform/PortTrunkingSetting",
        }
    }

    /// Whether the modem restarts, so that nothing may be requested after this.
    pub(crate) const fn restarts(&self) -> bool {
        matches!(self, Self::Reboot | Self::FactoryReset)
    }

    /// Checks the values. [`Modem::submit`](crate::Modem::submit) does that as well.
    ///
    /// # Errors
    ///
    /// When a value cannot be right.
    pub fn check(&self) -> Result<()> {
        let invalid = |name, why| Err(Error::InvalidValue { name, why });
        match self {
            // The documents have no range. This only catches values in kHz and MHz.
            Self::SetStartFrequency { hz } if *hz < 1_000_000 => {
                invalid("the frequency", "it is in Hz, so it has at least 7 digits")
            }
            Self::SetPassword { new } => {
                let new = new.expose();
                // The manual only has the length. Anything else may be stored differently than it is typed, and
                // then only the reset button helps.
                if !new.bytes().all(|byte| matches!(byte, b' '..=b'~')) {
                    invalid(
                        "the new password",
                        "only letters, digits and signs of ASCII are safe",
                    )
                } else if new.trim() != new {
                    invalid("the new password", "it starts or ends with a space")
                } else if !(6..=32).contains(&new.len()) {
                    invalid("the new password", "it needs 6 to 32 characters")
                } else {
                    Ok(())
                }
            }
            _ => Ok(()),
        }
    }

    /// The form's fields. `current` is the password that this client logs in with.
    pub(crate) fn fields(&self, current: &Password) -> Vec<(&'static str, String)> {
        let fields: &[(&'static str, &str)] = match self {
            Self::Reboot => &[("buttonSelect", "2")],
            Self::FactoryReset => &[("buttonSelect", "3")],
            Self::SetStartFrequency { hz } => &[
                ("Startupfreq", &hz.to_string()),
                ("buttonHit", "Apply"),
                ("buttonValue", "Apply"),
            ],
            Self::SetPassword { new } => &[
                ("sysOldPasswd", current.expose()),
                ("sysNewPasswd", new.expose()),
                ("sysConfirmPasswd", new.expose()),
                ("strcheckPassRec", "off"),
                ("checkPassRec", "0"),
                ("buttonHit", "cfAlert_Apply"),
                ("buttonValue", "Apply"),
                ("timestamp_value", TIMESTAMP),
            ],
            Self::SetLacp { on } => {
                let (wanted, other) = if *on {
                    ("dynamic", "disable")
                } else {
                    ("disable", "dynamic")
                };
                &[
                    ("ptk_radio", wanted),
                    // The notes call this the previous state, which has to be sent too. The page's hidden
                    // field may only be a template that a script fills in, so it is not read.
                    ("pTrunking_nv", other),
                    ("buttonHit", "Apply"),
                    ("buttonValue", "Apply"),
                ]
            }
        };
        fields
            .iter()
            .map(|&(name, value)| (name, value.to_owned()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn password(text: &str) -> Action {
        Action::SetPassword {
            new: Password::new(text),
        }
    }

    #[test]
    fn values_are_checked() {
        assert!(Action::SetStartFrequency { hz: 999_999 }.check().is_err());
        assert!(Action::SetStartFrequency { hz: 1_000_000 }.check().is_ok());
        assert!(Action::SetStartFrequency { hz: u32::MAX }.check().is_ok());
        for bad in [
            "",
            "short",
            &"x".repeat(33),
            "first\nsecond",
            "a\0bcdef",
            "\u{feff}hunter22",
            "a\u{200b}bcdef",
            "\u{ad}abcdef",
            "\u{2028}abcde",
            "abcdefé",
            "hunter22 ",
            " hunter22",
            "      ",
        ] {
            let error = password(bad).check().unwrap_err().to_string();
            assert!(bad.is_empty() || !error.contains(bad), "{error}");
        }
        for good in ["sixsix", &"~".repeat(32), "with space"] {
            assert!(password(good).check().is_ok(), "{good}");
        }
        assert!(Action::FactoryReset.check().is_ok());
    }

    #[test]
    fn passwords_are_not_shown() {
        assert!(!format!("{:?}", password("made-up")).contains("made-up"));
    }
}
