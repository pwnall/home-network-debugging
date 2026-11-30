//! Errors of the library.

use crate::Page;
use crate::form::has_login;

/// A result whose error is the library's [`enum@Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// What can go wrong when talking to the modem.
///
/// Only [`Error::Unclear`] can mean that something was changed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The HTTP exchange failed.
    #[error("cannot reach the modem ({what})")]
    Http {
        /// What was being requested.
        what: String,
        /// The HTTP client's error. Has no addresses.
        #[source]
        source: reqwest::Error,
    },

    /// The modem answered with an HTTP status that this library does not expect.
    #[error("the modem answered {what} with HTTP status {status}{}", login_hint(*.after_login))]
    Status {
        /// What was being requested.
        what: String,
        /// The HTTP status code.
        status: u16,
        /// Whether the login was before that. How the modem answers a wrong password is not known, so this
        /// may be the reason.
        after_login: bool,
    },

    /// The modem sends the browser to another server, or wants a form sent again. This is not followed.
    #[error("the modem redirects {what} to {to:?}, which is not followed{}", https_hint(.to))]
    Redirected {
        /// What was being requested.
        what: String,
        /// Where the modem sends the browser, without what could repeat the form.
        to: String,
    },

    /// The modem's answer is far longer than a page.
    #[error("the modem's answer to {what} is longer than {limit_bytes} bytes")]
    TooLong {
        /// What was being requested.
        what: String,
        /// How much is read at most.
        limit_bytes: usize,
    },

    /// An earlier login with this client did not get a proper answer.
    #[error(
        "the login failed before, and is not tried again, as the modem may count failed logins"
    )]
    LoginFailed,

    /// The modem shows its login form where something else was expected.
    #[error(
        "the modem shows its login form instead of {page}. Likely, the user name or the password is wrong, or \
         the modem refused or ended the session. The login was not tried again"
    )]
    NotLoggedIn {
        /// The page that was requested.
        page: Page,
    },

    /// A page does not have the documented form, or has several that cannot be told apart.
    #[error(
        "{page} does not have one form for {endpoint}, so nothing was sent. {}{}",
        why_no_form(*.page, .found), list(.found)
    )]
    NoForm {
        /// The page.
        page: Page,
        /// Where the documented form is submitted to.
        endpoint: &'static str,
        /// Where the page's forms are submitted to.
        found: Vec<String>,
    },

    /// A page does not look the way this library expects.
    #[error("{page} is not as documented, or the modem did not accept the login: {what}")]
    Unexpected {
        /// The page.
        page: Page,
        /// What is missing or malformed.
        what: String,
    },

    /// A value that cannot be used. The message does not have the value, which may be secret.
    #[error("{name} cannot be used: {why}")]
    InvalidValue {
        /// What the value is for.
        name: &'static str,
        /// The reason.
        why: &'static str,
    },

    /// The modem answered, but there is something in the answer that can mean that it did not accept the form.
    #[error(
        "the modem's answer {sign}. That can mean that it refused this, or that it ended the session before \
         or after doing it. It is not known what its answers look like"
    )]
    Doubtful {
        /// What the answer has.
        sign: &'static str,
    },

    /// An action was sent, but the modem did not answer as expected. It may have carried it out or not.
    #[error(
        "{action} was sent, but it is not known whether the modem did it. Check that before trying again"
    )]
    Unclear {
        /// The action.
        action: &'static str,
        /// What went wrong after the action was sent.
        #[source]
        source: Box<Error>,
    },
}

const fn login_hint(after_login: bool) -> &'static str {
    if after_login {
        ". It may not have accepted the login, or have ended the session"
    } else {
        ""
    }
}

fn https_hint(to: &str) -> &'static str {
    if to.starts_with("https:") {
        ". This tool only speaks HTTP, and cannot be used while the modem forces HTTPS"
    } else {
        ""
    }
}

fn why_no_form(page: Page, found: &[String]) -> &'static str {
    if page == Page::Login {
        "The page is not as documented. "
    } else if has_login(found) {
        "It has the login form, so likely the user name or the password is wrong, or the modem refused or \
         ended the session. The login was not tried again. "
    } else {
        "The page is not as documented, or the modem did not accept the login. "
    }
}

fn list(found: &[String]) -> String {
    if found.is_empty() {
        return "No forms were found".to_owned();
    }
    let shown: Vec<_> = found
        .iter()
        .take(10)
        .map(|action| format!("{:?}", action.chars().take(100).collect::<String>()))
        .collect();
    format!("Its forms are for {}", shown.join(", "))
}
