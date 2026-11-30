//! The HTTP client: logging in, reading pages and submitting forms.

use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use reqwest::header::{HeaderValue, LOCATION, REFERER};
use reqwest::redirect::{Attempt, Policy};
use reqwest::{RequestBuilder, StatusCode, Url};
use serde::Serialize;

use crate::action::{Action, Sent};
use crate::error::{Error, Result};
use crate::form;
use crate::page::Page;
use crate::status::{Dashboard, Docsis, LogEntry, event_log};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_REDIRECTS: usize = 10;
const MAX_BODY_BYTES: usize = 8 << 20;

/// A browser's. It is not known whether the modem looks at it.
const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) \
    Chrome/120.0.0.0 Safari/537.36";

/// A password. Not shown by `{:?}`.
#[derive(Clone, PartialEq, Eq)]
pub struct Password(String);

impl Password {
    /// Wraps a password.
    pub fn new(password: impl Into<String>) -> Self {
        Self(password.into())
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Password(hidden)")
    }
}

/// What the modem wants to know before it shows its pages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credentials {
    /// The user name. The modem only has `admin`.
    pub username: String,
    /// The password. The default one is printed on the modem.
    pub password: Password,
}

impl Credentials {
    /// A user name with its password.
    pub fn new(username: impl Into<String>, password: Password) -> Self {
        Self {
            username: username.into(),
            password,
        }
    }
}

/// A page as the modem sent it. Can have secrets, so `{:?}` does not show it.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct RawPage {
    /// The HTTP status.
    pub http_status: u16,
    /// The address that was shown in the end. The modem can send the browser to another page.
    pub path: String,
    /// Whether the page has the login form. The login then likely failed.
    pub has_login_form: bool,
    /// The page. What is not UTF-8 is replaced by `U+FFFD`.
    pub html: String,
}

impl fmt::Debug for RawPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawPage")
            .field("http_status", &self.http_status)
            .field("path", &self.path)
            .field("has_login_form", &self.has_login_form)
            .field("html_bytes", &self.html.len())
            .finish_non_exhaustive()
    }
}

/// A connection to the modem.
///
/// It logs in when it is first used, and never again. Requests are made one at a time, as a form has to be
/// submitted right after its page was loaded. For the same reason, other programs must not use the modem at the
/// same time.
#[derive(Debug)]
pub struct Modem {
    http: reqwest::Client,
    /// Such as `http://192.168.100.1`.
    origin: String,
    credentials: Credentials,
    timeout: Duration,
    login: Login,
    hops: Arc<Hops>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Login {
    NotSent,
    /// Sent, and not answered properly.
    Failed,
    /// Answered, which does not mean that it was accepted.
    Answered,
}

/// What the HTTP client may do, and did, about redirects. Shared with it.
#[derive(Debug, Default)]
struct Hops {
    allowed: AtomicBool,
    taken: AtomicBool,
}

struct Answer {
    status: StatusCode,
    /// Where the answer is from.
    path: String,
    /// Where the modem sends the browser, if that was not followed.
    next: Option<String>,
    body: String,
}

impl Modem {
    /// A client for the modem at an IPv4 address, which can have a port. Sends nothing yet.
    ///
    /// # Errors
    ///
    /// When `host` is not an address of a local network, when the credentials are empty, or when the HTTP client
    /// cannot be set up.
    pub fn new(host: &str, credentials: Credentials) -> Result<Self> {
        let invalid = |name, why| Error::InvalidValue { name, why };
        // Nothing is corrected, as another address is another device. The password is sent in clear text.
        let address = host
            .parse()
            .or_else(|_| host.parse::<Ipv4Addr>().map(|ip| SocketAddrV4::new(ip, 80)))
            .ok()
            .filter(|address| address.ip().is_private() || address.ip().is_loopback())
            .ok_or(invalid(
                "the modem's address",
                "it has to be an IPv4 address of a local network, such as 192.168.100.1",
            ))?;
        let url = Url::parse(&format!("http://{address}"))
            .map_err(|_| invalid("the modem's address", "it is not part of a URL"))?;
        if credentials.username.is_empty() || credentials.password.expose().is_empty() {
            return Err(invalid("the user name or the password", "it is empty"));
        }
        let hops = Arc::<Hops>::default();
        let http = reqwest::Client::builder()
            // The modem is on the local network, and a proxy must not see its password.
            .no_proxy()
            .redirect(redirects(url.clone(), Arc::clone(&hops)))
            .retry(reqwest::retry::never())
            // The modem has a cookie, and gives it new values.
            .cookie_store(true)
            .user_agent(USER_AGENT)
            .connect_timeout(CONNECT_TIMEOUT)
            .build()
            .map_err(|source| Error::Http {
                what: "setting up the HTTP client".to_owned(),
                source,
            })?;
        Ok(Self {
            http,
            origin: url.origin().ascii_serialization(),
            credentials,
            timeout: REQUEST_TIMEOUT,
            login: Login::NotSent,
            hops,
        })
    }

    /// Waits this long for each answer, instead of a minute.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Reads a page as it is, whatever its HTTP status. Does not log in for [`Page::Login`].
    ///
    /// # Errors
    ///
    /// When the modem cannot be reached, or the login fails.
    pub async fn read(&mut self, page: Page) -> Result<RawPage> {
        let answer = self.load(page).await?;
        Ok(RawPage {
            http_status: answer.status.as_u16(),
            path: answer.path,
            has_login_form: form::has_login(&form::actions(&answer.body)),
            html: answer.body,
        })
    }

    /// Reads the overview.
    ///
    /// # Errors
    ///
    /// When the page cannot be read, or is not as documented.
    pub async fn dashboard(&mut self) -> Result<Dashboard> {
        self.view(Page::DashBoard, Dashboard::parse).await
    }

    /// Reads the state of the connection to the provider.
    ///
    /// # Errors
    ///
    /// When the page cannot be read, or is not as documented.
    pub async fn docsis(&mut self) -> Result<Docsis> {
        self.view(Page::DocsisStatus, Docsis::parse).await
    }

    /// Reads the event log.
    ///
    /// # Errors
    ///
    /// When the page cannot be read, or is not as documented.
    pub async fn event_log(&mut self) -> Result<Vec<LogEntry>> {
        self.view(Page::EventLog, event_log).await
    }

    /// Has the modem do something. Sent at most once, and not at all if the page does not have the documented
    /// form. Calls `sending` right before that. A program that is stopped later has to assume that it was sent.
    ///
    /// Success means that the modem answered, and not that it did what it was told to do. That has to be
    /// checked in other ways.
    ///
    /// # Errors
    ///
    /// [`Error::Unclear`] when the action was sent, and the modem did not answer as expected. Other errors mean
    /// that it was not sent.
    pub async fn submit(&mut self, action: &Action, sending: impl FnOnce()) -> Result<Sent> {
        action.check()?;
        let page = action.page();
        let found = form::actions(&self.load(page).await?.of(page)?);
        // No other request in between, as the number changes whenever a page is loaded.
        let Some(id) = form::id(&found, action.endpoint()) else {
            return Err(Error::NoForm {
                page,
                endpoint: action.endpoint(),
                found,
            });
        };
        let request = self
            .http
            .post(format!("{}{}?id={id}", self.origin, action.endpoint()))
            .form(&action.fields(&self.credentials.password))
            .header(REFERER, format!("{}{}", self.origin, page.path()));
        sending();
        let error = match self.post(action.name(), request, !action.restarts()).await {
            Ok(answer) => match answer.doubt() {
                None => {
                    return Ok(Sent {
                        http_status: answer.status.as_u16(),
                    });
                }
                Some(sign) => Error::Doubtful { sign },
            },
            Err(error) => error,
        };
        if self.was_not_sent(&error) {
            return Err(error);
        }
        Err(Error::Unclear {
            action: action.name(),
            source: Box::new(error),
        })
    }

    /// Whether the last form, which failed in this way, cannot have reached the modem.
    fn was_not_sent(&self, error: &Error) -> bool {
        // After a redirect, the connection that failed may be the one for the next page.
        matches!(error, Error::Http { source, .. } if source.is_builder()
            || (source.is_connect() && !self.hops.taken.load(Ordering::Relaxed)))
    }

    async fn view<T>(&mut self, page: Page, parse: fn(&str) -> Result<T>) -> Result<T> {
        let html = self.load(page).await?.of(page)?;
        parse(&html).map_err(|error| {
            if form::has_login(&form::actions(&html)) {
                Error::NotLoggedIn { page }
            } else {
                error
            }
        })
    }

    /// Requests a page. Its HTTP status is not checked.
    async fn load(&mut self, page: Page) -> Result<Answer> {
        let mut request = self.http.get(format!("{}{}", self.origin, page.path()));
        if page != Page::Login {
            self.log_in().await?;
            request = request.header(REFERER, format!("{}/index.htm", self.origin));
        }
        self.send(&format!("the page {page}"), request, true).await
    }

    /// Logs in, unless that was tried before. Nothing is known about how the modem answers a wrong password,
    /// so the answer is not judged. The next page shows whether the login worked.
    async fn log_in(&mut self) -> Result<()> {
        match self.login {
            Login::NotSent => {}
            Login::Failed => return Err(Error::LoginFailed),
            Login::Answered => return Ok(()),
        }
        let page = Page::Login;
        let found = form::actions(&self.load_login().await?);
        let id = form::id(&found, form::LOGIN).ok_or(Error::NoForm {
            page,
            endpoint: form::LOGIN,
            found,
        })?;
        let request = self
            .http
            .post(format!("{}{}?id={id}", self.origin, form::LOGIN))
            .form(&[
                ("loginName", self.credentials.username.as_str()),
                ("loginPassword", self.credentials.password.expose()),
            ]);
        // Until there is an answer, in case that this is not waited for.
        self.login = Login::Failed;
        let result = self.post("the login", request, true).await;
        match &result {
            Ok(_) => self.login = Login::Answered,
            Err(error) if self.was_not_sent(error) => self.login = Login::NotSent,
            Err(_) => {}
        }
        result.map(drop)
    }

    /// The login page, if it is not an error.
    async fn load_login(&self) -> Result<String> {
        let what = "the login page";
        let request = self
            .http
            .get(format!("{}{}", self.origin, Page::Login.path()));
        let answer = self.send(what, request, true).await?;
        if answer.status.is_success() {
            return Ok(answer.body);
        }
        Err(self.status_error(what, answer.status))
    }

    async fn post(&self, what: &str, request: RequestBuilder, follow: bool) -> Result<Answer> {
        let answer = self.send(what, request, follow).await?;
        // The notes say that 302 often means success.
        if answer.status.is_success() || answer.status == StatusCode::FOUND || answer.next.is_some()
        {
            return Ok(answer);
        }
        Err(self.status_error(what, answer.status))
    }

    fn status_error(&self, what: &str, status: StatusCode) -> Error {
        Error::Status {
            what: what.to_owned(),
            status: status.as_u16(),
            after_login: self.login == Login::Answered,
        }
    }

    async fn send(&self, what: &str, request: RequestBuilder, follow: bool) -> Result<Answer> {
        // Addresses can have what was sent, as the modem chooses those of redirects.
        let failed = |source: reqwest::Error| Error::Http {
            what: what.to_owned(),
            source: source.without_url(),
        };
        self.hops.allowed.store(follow, Ordering::Relaxed);
        self.hops.taken.store(false, Ordering::Relaxed);
        let mut response = request.timeout(self.timeout).send().await.map_err(failed)?;
        let status = response.status();
        let mut next = None;
        // Before anything else, so that a redirect to another server does not pass for an answer.
        if status.is_redirection()
            && let Some(location) = response.headers().get(LOCATION)
        {
            let target = location_url(response.url(), location);
            let stays = target.as_ref().is_some_and(|target| {
                target.origin() == response.url().origin() && !sends_again(status)
            });
            if follow || !stays {
                return Err(Error::Redirected {
                    what: what.to_owned(),
                    to: target.map_or_else(|| "an address that is not valid".to_owned(), shown),
                });
            }
            next = target.map(|target| target.path().to_owned());
        }
        let path = response.url().path().to_owned();
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(failed)? {
            body.extend_from_slice(&chunk);
            if body.len() > MAX_BODY_BYTES {
                return Err(Error::TooLong {
                    what: what.to_owned(),
                    limit_bytes: MAX_BODY_BYTES,
                });
            }
        }
        Ok(Answer {
            status,
            path,
            next,
            body: String::from_utf8_lossy(&body).into_owned(),
        })
    }
}

impl Answer {
    /// The page, if it is the one that was requested.
    fn of(self, page: Page) -> Result<String> {
        if !self.status.is_success() {
            return Err(Error::Status {
                what: format!("the page {page}"),
                status: self.status.as_u16(),
                after_login: true,
            });
        }
        if self.path == page.path() {
            return Ok(self.body);
        }
        if form::has_login(&form::actions(&self.body)) {
            return Err(Error::NotLoggedIn { page });
        }
        Err(Error::Unexpected {
            page,
            what: format!("the modem shows {:?} instead", self.path),
        })
    }

    /// What in the answer to a form can mean that the modem did not accept it.
    fn doubt(&self) -> Option<&'static str> {
        if form::is_login_path(self.next.as_ref().unwrap_or(&self.path)) {
            return Some("leads to the login page");
        }
        form::doubt(&self.body)
    }
}

fn location_url(base: &Url, location: &HeaderValue) -> Option<Url> {
    let location = str::from_utf8(location.as_bytes()).ok()?;
    base.join(location).ok()
}

/// An address without the parts that could have what was sent.
fn shown(mut url: Url) -> String {
    if url.cannot_be_a_base() {
        return format!("{}:...", url.scheme());
    }
    url.set_query(None);
    url.set_fragment(None);
    // These only fail for addresses that have neither.
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.as_str().chars().take(200).collect()
}

/// Whether a redirect wants a form sent again.
fn sends_again(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::TEMPORARY_REDIRECT | StatusCode::PERMANENT_REDIRECT
    )
}

/// Follows redirects like a browser, but only on the modem itself, and without sending a form again. Other
/// answers are returned as they are.
fn redirects(modem: Url, hops: Arc<Hops>) -> Policy {
    Policy::custom(move |attempt: Attempt<'_>| {
        if !hops.allowed.load(Ordering::Relaxed)
            || sends_again(attempt.status())
            || attempt.url().origin() != modem.origin()
            || attempt.previous().len() > MAX_REDIRECTS
        {
            return attempt.stop();
        }
        hops.taken.store(true, Ordering::Relaxed);
        attempt.follow()
    })
}
