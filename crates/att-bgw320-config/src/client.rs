//! The HTTP client: sessions, logins, reading pages and submitting forms.

use std::fmt;
use std::time::Duration;

use md5::{Digest, Md5};
use reqwest::StatusCode;
use reqwest::header::{COOKIE, LOCATION, SET_COOKIE};
use reqwest::redirect::Policy;

use crate::document::{Document, State};
use crate::error::{Error, Result};
use crate::form::{NONCE, encode};
use crate::page::{Access, Page};
use crate::session::{Saved, SessionStore};

/// The name of the gateway's session cookie.
const SESSION_COOKIE: &str = "SessionID";

/// A cheap page, for leaving another page. See [`crate::settings`].
const NEUTRAL: Page = Page::SiteMap;

/// The slowest pages take about 4 seconds, and more while the gateway is busy.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How often a `GET` is tried. The gateway now and then drops a connection.
const GET_ATTEMPTS: u32 = 3;
const RETRY_DELAY: Duration = Duration::from_secs(1);

/// The gateway's access code. Not shown by `{:?}`.
#[derive(Clone, PartialEq, Eq)]
pub struct AccessCode(String);

impl AccessCode {
    /// Wraps a code.
    pub fn new(code: impl Into<String>) -> Self {
        Self(code.into())
    }

    /// What the login form sends instead of the code.
    pub(crate) fn hash(&self, nonce: &str) -> String {
        hex_md5(&format!("{}{nonce}", self.0))
    }

    /// What the login form puts in place of the typed code.
    pub(crate) fn mask(&self) -> String {
        "*".repeat(self.0.chars().count())
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }

    /// Recognizes a code that was rejected before.
    fn fingerprint(&self) -> String {
        hex_md5(&format!("rejected:{}", self.0))[..16].to_owned()
    }
}

impl fmt::Debug for AccessCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessCode(hidden)")
    }
}

fn hex_md5(text: &str) -> String {
    Md5::digest(text.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// A connection to the gateway.
///
/// Requests are made one at a time. The gateway is slow, and keeps state about the last page of a
/// session.
#[derive(Debug)]
pub struct Gateway {
    http: reqwest::Client,
    host: String,
    code: Option<AccessCode>,
    cookie: Option<String>,
    store: Option<SessionStore>,
    /// The fingerprint of an access code that the gateway rejected.
    rejected: Option<String>,
    /// The page that the session requested last. `None` if it is not known.
    last_page: Option<Page>,
}

/// The gateway's answer to a submitted form.
#[derive(Debug, Clone, PartialEq)]
pub struct Submitted {
    /// Where the gateway sends the browser next.
    pub location: Option<String>,
    /// The page that the browser shows next. `None` if that is not a page that this library reads.
    pub document: Option<Document>,
}

impl Submitted {
    /// The page that the browser shows next. `page` is the page with the form.
    ///
    /// # Errors
    ///
    /// When the gateway sends the browser elsewhere.
    pub fn page(self, page: Page) -> Result<Document> {
        self.document.ok_or_else(|| Error::Unexpected {
            page,
            what: format!(
                "submitting its form leads to {}",
                self.location.as_deref().unwrap_or("an empty page")
            ),
        })
    }
}

impl Gateway {
    /// A client for the gateway at `host`, which can include a port.
    ///
    /// # Errors
    ///
    /// When the HTTP client cannot be set up.
    pub fn new(host: &str, code: Option<AccessCode>) -> Result<Self> {
        let http = reqwest::Client::builder()
            // The gateway is on the local network.
            .no_proxy()
            // A redirect after a failed login must not be mistaken for a page.
            .redirect(Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|source| Error::Http {
                what: "setting up the HTTP client".to_owned(),
                source,
            })?;
        Ok(Self {
            http,
            host: host.to_owned(),
            code,
            cookie: None,
            store: None,
            rejected: None,
            last_page: None,
        })
    }

    /// Uses the session in `store`, and keeps it up to date.
    #[must_use]
    pub fn with_session(mut self, mut store: SessionStore) -> Self {
        self.cookie = store.load().cookie;
        self.rejected = store.rejected();
        self.store = Some(store);
        self
    }

    /// The gateway's address.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Reads a page, as it is now. Logs in if the page needs it.
    ///
    /// # Errors
    ///
    /// When the gateway cannot be reached, refuses the access code, or has no session left.
    pub async fn read(&mut self, page: Page) -> Result<Document> {
        // The session's view of a page is only refreshed by leaving it.
        if self.cookie.is_some() && self.last_page.is_none_or(|last| last == page) {
            self.get(NEUTRAL).await?;
        }
        self.open(page).await
    }

    /// Reads a page without leaving it first, so that staged changes are kept.
    pub(crate) async fn open(&mut self, page: Page) -> Result<Document> {
        let mut doc = self.get(page).await?;
        if doc.state == State::CookieNeeded {
            // The answer set the session cookie.
            doc = self.get(page).await?;
        }
        if doc.state == State::Login {
            // Only once, as a second login form means that something is wrong with the first login.
            self.log_in(page, &doc).await?;
            doc = self.get(page).await?;
        }
        match doc.state {
            State::Page => Ok(doc),
            State::SessionsFull => Err(Error::SessionsFull),
            State::CookieNeeded | State::Login => Err(Error::Unexpected {
                page,
                what: "the gateway keeps asking for a login".to_owned(),
            }),
        }
    }

    /// Submits a form, and reads the page that the gateway sends the browser to. Never submits twice.
    ///
    /// # Errors
    ///
    /// When the gateway cannot be reached, or asks for a login instead.
    pub async fn submit(
        &mut self,
        page: Page,
        action: &str,
        pairs: Vec<(String, String)>,
    ) -> Result<Submitted> {
        let response = self.post(page, action, &pairs).await?;
        if let Some(document) = response.document() {
            return match document.state {
                State::Login => Err(Error::SessionEnded(page)),
                State::SessionsFull => Err(Error::SessionsFull),
                _ => Ok(Submitted {
                    location: None,
                    document: Some(document),
                }),
            };
        }
        let next = response.next();
        if next == Some(Page::Login) {
            return Err(Error::SessionEnded(page));
        }
        let document = match next {
            Some(next) => Some(self.open(next).await?),
            None => None,
        };
        Ok(Submitted {
            location: response.location,
            document,
        })
    }

    /// Submits a form, and returns the gateway's answer as it is, which is a page or a redirect.
    pub(crate) async fn post(
        &mut self,
        page: Page,
        action: &str,
        pairs: &[(String, String)],
    ) -> Result<Response> {
        if !action.starts_with("/cgi-bin/") {
            return Err(Error::Unexpected {
                page,
                what: format!("its form is submitted to {action}"),
            });
        }
        let what = format!("a form on {page}");
        let response = self
            .send(&what, self.http.post(self.url(action)).body(encode(pairs)))
            .await?;
        self.last_page = Some(page);
        if response.status.is_success() || response.status.is_redirection() {
            return Ok(response);
        }
        Err(Error::Status {
            what,
            status: response.status.as_u16(),
        })
    }

    /// Fills in the login form on `doc`, which was shown instead of `page`.
    async fn log_in(&mut self, page: Page, doc: &Document) -> Result<()> {
        let Some(code) = self.code.clone() else {
            return Err(Error::AccessCodeNeeded(page));
        };
        // Programs that run on a schedule must not keep trying a wrong code.
        if self.rejected.as_deref() == Some(code.fingerprint().as_str()) {
            return Err(Error::AccessCodeRejected {
                message: "it was rejected earlier, so it was not tried again".to_owned(),
            });
        }
        let form = doc
            .form_with("hashpassword")
            .ok_or_else(|| Error::Unexpected {
                page: Page::Login,
                what: "the login form has no hashpassword field".to_owned(),
            })?;
        let nonce = form
            .field(NONCE)
            .and_then(|field| field.value.clone())
            .ok_or_else(|| Error::Unexpected {
                page: Page::Login,
                what: "the login form has no nonce".to_owned(),
            })?;
        let pairs = [
            (NONCE, nonce.clone()),
            ("password", code.mask()),
            ("hashpassword", code.hash(&nonce)),
            ("Continue", "Continue".to_owned()),
        ]
        .map(|(name, value)| (name.to_owned(), value));
        let answer = self.post(Page::Login, &form.action, &pairs).await;
        let refused = match &answer {
            Ok(response) if response.accepts_login() => return self.remember_rejection(None),
            Ok(response) => Some(response.status),
            // Such as a lockout. Other failures say nothing about the code.
            Err(Error::Status { status, .. }) if (400..500).contains(status) => None,
            Err(_) => return answer.map(drop),
        };
        // First of all, so that the code is not tried again whatever happens next.
        self.remember_rejection(Some(code.fingerprint()))?;
        let notice = match (refused, answer) {
            (Some(status), _) if status.is_redirection() => {
                self.get(Page::Login).await.ok().and_then(|doc| doc.notice)
            }
            (_, Ok(response)) => Document::parse(&response.body).notice,
            (_, Err(_)) => None,
        };
        Err(Error::AccessCodeRejected {
            message: notice.map(|notice| notice.text).unwrap_or_default(),
        })
    }

    /// Forgets that an access code was rejected, so that it is tried once more.
    ///
    /// # Errors
    ///
    /// When the session file cannot be written.
    pub fn forget_rejection(&mut self) -> Result<()> {
        self.remember_rejection(None)
    }

    fn remember_rejection(&mut self, fingerprint: Option<String>) -> Result<()> {
        self.rejected = fingerprint;
        match &self.store {
            Some(store) => store.set_rejected(self.rejected.as_deref()),
            None => Ok(()),
        }
    }

    /// Checks that the gateway accepts the access code, with a session of its own.
    ///
    /// # Errors
    ///
    /// When the code is rejected, or cannot be tried.
    pub async fn check_access_code(&mut self) -> Result<()> {
        let working = self.cookie.clone();
        self.forget_session();
        let result = self.read(Page::AccessCode).await.map(drop);
        // A full session table says nothing about the code, and the old session may still be good.
        if matches!(result, Err(Error::SessionsFull)) && working.is_some() {
            self.cookie = working;
            self.save()?;
        }
        result
    }

    /// Starts over without a session.
    pub(crate) fn forget_session(&mut self) {
        self.cookie = None;
        self.last_page = None;
    }

    /// Replaces the access code that this client logs in with.
    pub fn use_access_code(&mut self, code: AccessCode) {
        self.code = Some(code);
    }

    /// Reads a page, whatever the gateway answers with. Retries if the connection fails.
    pub(crate) async fn get(&mut self, page: Page) -> Result<Document> {
        self.get_path(&page.path(), Some(page)).await
    }

    pub(crate) async fn get_path(&mut self, path: &str, page: Option<Page>) -> Result<Document> {
        let what = page.map_or_else(|| path.to_owned(), |page| format!("the page {page}"));
        let mut attempt = 1;
        let response = loop {
            match self.send(&what, self.http.get(self.url(path))).await {
                Err(Error::Http { source, .. })
                    if attempt < GET_ATTEMPTS && !source.is_timeout() =>
                {
                    attempt += 1;
                    tokio::time::sleep(RETRY_DELAY).await;
                }
                result => break result?,
            }
        };
        self.last_page = page;
        if response.status != StatusCode::OK {
            return Err(Error::Status {
                what,
                status: response.status.as_u16(),
            });
        }
        Ok(Document::parse(&response.body))
    }

    /// Reads a page as HTML, for testing parsers. It contains secrets.
    ///
    /// # Errors
    ///
    /// In the same ways as [`Gateway::read`].
    pub async fn read_html(&mut self, page: Page) -> Result<String> {
        self.read(page).await?;
        let what = format!("the page {page}");
        Ok(self
            .send(&what, self.http.get(self.url(&page.path())))
            .await?
            .body)
    }

    async fn send(&mut self, what: &str, request: reqwest::RequestBuilder) -> Result<Response> {
        let failed = |source| Error::Http {
            what: what.to_owned(),
            source,
        };
        let mut request = request.header("Content-Type", "application/x-www-form-urlencoded");
        if let Some(cookie) = &self.cookie {
            request = request.header(COOKIE, format!("{SESSION_COOKIE}={cookie}"));
        }
        let response = request.send().await.map_err(failed)?;
        let status = response.status();
        let location = header_text(&response, &LOCATION).map(|location| self.local(&location));
        let cookie = response
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find_map(session_cookie);
        if cookie.is_some() && cookie != self.cookie {
            self.cookie = cookie;
            self.save()?;
        }
        let body = response.bytes().await.map_err(failed)?;
        Ok(Response {
            status,
            location,
            body: String::from_utf8_lossy(&body).into_owned(),
        })
    }

    fn save(&mut self) -> Result<()> {
        let saved = Saved {
            cookie: self.cookie.clone(),
        };
        match &mut self.store {
            Some(store) => store.save(&saved),
            None => Ok(()),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.host)
    }

    /// Removes the gateway's own address from a redirect.
    fn local(&self, location: &str) -> String {
        let own = self.host.strip_suffix(":80").unwrap_or(&self.host);
        location
            .strip_prefix("http://")
            .and_then(|rest| rest.strip_prefix(own))
            .map(|rest| rest.strip_prefix(":80").unwrap_or(rest))
            .unwrap_or(location)
            .to_owned()
    }

    /// The pages that can be read without the access code, by this client.
    #[must_use]
    pub fn can_read(&self, page: Page) -> bool {
        self.code.is_some() || page.access() == Access::Open
    }
}

#[derive(Debug)]
pub(crate) struct Response {
    status: StatusCode,
    location: Option<String>,
    body: String,
}

impl Response {
    /// The page, if the answer is one.
    pub(crate) fn document(&self) -> Option<Document> {
        self.status
            .is_success()
            .then(|| Document::parse(&self.body))
    }

    /// Where the browser is sent to.
    pub(crate) fn location(&self) -> Option<&str> {
        self.location.as_deref()
    }

    /// The page that the browser is sent to.
    pub(crate) fn next(&self) -> Option<Page> {
        self.location.as_deref().and_then(Page::from_path)
    }

    /// Whether this answer to a login form means that the code is right. The gateway then sends the
    /// browser to the page that it wanted, and otherwise back to the login form.
    pub(crate) fn accepts_login(&self) -> bool {
        self.status.is_redirection() && self.location.is_some() && self.next() != Some(Page::Login)
    }
}

fn header_text(response: &reqwest::Response, name: &reqwest::header::HeaderName) -> Option<String> {
    Some(response.headers().get(name)?.to_str().ok()?.to_owned())
}

/// The session in a `Set-Cookie` header.
fn session_cookie(header: &str) -> Option<String> {
    let (name, value) = header.split(';').next()?.split_once('=')?;
    let value = value.trim().trim_matches('"');
    (name.trim() == SESSION_COOKIE && !value.is_empty()).then(|| value.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_hashed_with_the_nonce_and_not_shown() {
        let code = AccessCode::new("ab");
        // printf abc | md5sum
        assert_eq!(code.hash("c"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(code.mask(), "**");
        assert!(!format!("{code:?}").contains("ab"));
        assert_ne!(code.fingerprint(), AccessCode::new("cd").fingerprint());
    }

    #[test]
    fn session_cookies_are_found() {
        let header = "SessionID=abc; Version=1; Discard; HttpOnly; Path=/";
        assert_eq!(session_cookie(header).as_deref(), Some("abc"));
        assert_eq!(session_cookie("SessionID=\"q\"").as_deref(), Some("q"));
        assert_eq!(session_cookie("SessionID=; Max-Age=0"), None);
        assert_eq!(session_cookie("Other=abc"), None);
        assert_eq!(session_cookie(""), None);
    }

    #[test]
    fn redirects_to_the_gateway_itself_are_local() {
        let gateway = Gateway::new("192.0.2.1", None).unwrap();
        let next = |location: &str| Page::from_path(&gateway.local(location));
        assert_eq!(next("http://192.0.2.1/cgi-bin/home.ha"), Some(Page::Home));
        assert_eq!(next("/cgi-bin/home.ha"), Some(Page::Home));
        assert_eq!(next("http://192.0.2.10/cgi-bin/home.ha"), None);
        assert_eq!(next("https://192.0.2.1/cgi-bin/home.ha"), None);
        let gateway = Gateway::new("192.0.2.1:80", None).unwrap();
        for location in [
            "http://192.0.2.1/cgi-bin/home.ha",
            "http://192.0.2.1:80/cgi-bin/home.ha",
        ] {
            assert_eq!(gateway.local(location), "/cgi-bin/home.ha");
        }
    }
}
