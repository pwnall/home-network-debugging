//! The modem's pages.

use std::fmt;
use std::str::FromStr;

use crate::error::{Error, Result};

/// A page of the modem's web interface. Only these are ever requested.
///
/// `downloadDebugLog.htm` is left out on purpose. It starts something, and it is not known what.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Page {
    /// The login form.
    Login,
    /// The frame around the other pages.
    Index,
    /// The home page of the BASIC tab.
    DashBoard,
    /// Signal levels and channels. The menu calls it Cable Connection.
    DocsisStatus,
    /// Shown while the modem has no signal.
    DocsisOffline,
    /// The event log.
    EventLog,
    /// Ethernet port aggregation (LACP).
    PortTrunking,
    /// The home page of the ADVANCED tab, with the buttons for a reboot and a factory reset.
    RouterStatus,
    /// The form for changing the password.
    SetPassword,
    /// Forced HTTPS.
    WebServiceManagement,
}

impl Page {
    /// Every page.
    pub const ALL: &[Self] = &[
        Self::Login,
        Self::Index,
        Self::DashBoard,
        Self::DocsisStatus,
        Self::DocsisOffline,
        Self::EventLog,
        Self::PortTrunking,
        Self::RouterStatus,
        Self::SetPassword,
        Self::WebServiceManagement,
    ];

    /// The page's address on the modem.
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Self::Login => "/",
            Self::Index => "/index.htm",
            Self::DashBoard => "/DashBoard.htm",
            Self::DocsisStatus => "/DocsisStatus.htm",
            Self::DocsisOffline => "/DocsisOffline.htm",
            Self::EventLog => "/eventLog.htm",
            Self::PortTrunking => "/PortTrunking_setting.htm",
            Self::RouterStatus => "/RouterStatus.htm",
            Self::SetPassword => "/SetPassword.htm",
            Self::WebServiceManagement => "/WebServiceManagement.htm",
        }
    }

    /// The name in the page's address.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Login => "Login",
            _ => self.path().trim_start_matches('/').trim_end_matches(".htm"),
        }
    }
}

impl fmt::Display for Page {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.name())
    }
}

impl FromStr for Page {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|page| page.name().eq_ignore_ascii_case(text))
            .ok_or(Error::InvalidValue {
                name: "the page",
                why: "no page has that name",
            })
    }
}
