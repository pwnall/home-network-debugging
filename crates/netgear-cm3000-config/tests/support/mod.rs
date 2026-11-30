//! A fake modem, and what is left of the real one's pages.
//!
//! The fake does what `docs/modem-analysis.md` describes: a login form at `/`, a number in each form that
//! changes whenever a page is loaded, and a cookie that has to be sent back. What nobody wrote down is a knob,
//! such as the answer to a wrong password. None of the knobs' values is known to be what the modem does.

// Every test program has its own copy, and does not use all of it.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use netgear_cm3000_config::{Credentials, Modem, Page, Password};
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

pub const PASSWORD: &str = "made-up p&ss=1+";

// The following are very likely from pages of the real modem in May 2026, shortened. MAC addresses and form
// numbers are made up. Some values in `DOCSIS` are replaced by zeros. How the parts are arranged on the real
// pages, and what is between them, is not known.

/// From `DocsisStatus.htm`.
pub const VALUES: &str = r"function InitTagValue() { var tagValueList = '525000000|Locked|OK|Operational|OK|Operational|&nbsp;|&nbsp;|Enabled|BPI+|Sun May 24 23:16:45 2026|0|0|1|2 days 14:05:05|3|1|'; }";

/// From `DocsisStatus.htm`.
pub const DOCSIS: &str = r#"
function InitDsTableTagValue()
{
    var tagValueList = '2|1|Locked|QAM256|20|525000000 Hz|-14.5|35.4|19892254|10919496|2|Locked|QAM256|1|405000000 Hz|-14.9|35.4|13176176|21954696|';
    return tagValueList.split("|");
}
function InitUsTableTagValue()
{
    var tagValueList = '1|1|Locked|ATDMA|20|5120 Ksym/sec|35600000 Hz|58.5 dBmV|';
    return tagValueList.split("|");
}
function InitTagValue()
{
    var tagValueList = '0|0|0|0|0|0|0|0|0|0|Sun May 24 23:16:45 2026|0|0|0|2 days 14:05:05|';
    return tagValueList.split("|");
}
"#;

/// From `eventLog.htm`.
pub const LOG: &str = r#"var xmlFormat = "<docsDevEventTable><tr><docsDevEvTime>Sun May 24 23:16:59 2026<\/docsDevEvTime><docsDevEvLevel>Critical (3)<\/docsDevEvLevel><docsDevEvText>No Ranging Response received - T3 time-out;CM-MAC=02:00:00:00:00:01;CMTS-MAC=02:00:00:00:00:02;CM-QOS=1.1;CM-VER=3.1;<\/docsDevEvText><\/tr><\/docsDevEventTable>";"#;

/// From `SetPassword.htm`. `NUMBER` was a number such as 123456789.
const FORM: &str = r#"<form id="target" method="POST" action="/goform/SetPassword?id=NUMBER">"#;

/// Made up from the documentation, as no such page was kept.
pub fn dashboard() -> String {
    let mut values = vec!["x"; 40];
    values[1] = "Good";
    values[30] = "198.51.100.7";
    format!(
        "function InitTagValue() {{ var tagValueList = '{}|'; }}",
        values.join("|")
    )
}

/// The markup of a form.
pub fn form(name: &str) -> String {
    FORM.replace("SetPassword", name)
}

pub struct State {
    number: u32,
    logged_in: bool,
    cookie: String,
    pages: BTreeMap<&'static str, String>,

    // Knobs.
    pub password: String,
    /// The answer to a wrong password.
    pub wrong_password: ResponseTemplate,
    /// The answer to the right one.
    pub right_password: ResponseTemplate,
    /// The answer to requests for pages without a login. The login form, if there is none.
    pub no_session: Option<ResponseTemplate>,
    /// The answer to a submitted form.
    pub submitted: ResponseTemplate,
}

impl State {
    /// Replaces a page.
    pub fn set_page(&mut self, page: Page, html: impl Into<String>) {
        self.pages.insert(page.path(), html.into());
    }

    /// Ends the session, as might happen after a while.
    pub fn expire(&mut self) {
        self.logged_in = false;
    }

    fn page(&self, html: &str) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_string(html.replace("NUMBER", &self.number.to_string()))
    }
}

#[derive(Clone)]
struct Fake(Arc<Mutex<State>>);

pub struct FakeModem {
    pub server: MockServer,
    fake: Fake,
}

impl FakeModem {
    pub async fn start() -> Self {
        let pages = [
            (Page::Index, String::new()),
            (Page::DashBoard, dashboard()),
            (
                Page::DocsisStatus,
                format!("{}{DOCSIS}", form("DocsisStatus")),
            ),
            (Page::EventLog, format!("{}{LOG}", form("eventLog"))),
            (Page::PortTrunking, form("PortTrunkingSetting")),
            (Page::RouterStatus, form("RouterStatus")),
            (Page::SetPassword, form("SetPassword")),
        ];
        let fake = Fake(Arc::new(Mutex::new(State {
            number: 1000,
            logged_in: false,
            cookie: String::new(),
            pages: pages
                .into_iter()
                .map(|(page, html)| (page.path(), html))
                .collect(),
            password: PASSWORD.to_owned(),
            wrong_password: ResponseTemplate::new(200).set_body_string(form("Login")),
            right_password: redirect(302, "/index.htm"),
            no_session: None,
            submitted: ResponseTemplate::new(200),
        })));
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(fake.clone())
            .mount(&server)
            .await;
        Self { server, fake }
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        self.fake.0.lock().unwrap()
    }

    pub fn host(&self) -> String {
        self.server.address().to_string()
    }

    pub fn client(&self) -> Modem {
        client(&self.host())
    }

    pub async fn requests(&self) -> Vec<Request> {
        self.server.received_requests().await.unwrap()
    }

    /// Where forms were submitted to.
    pub async fn posts(&self) -> Vec<String> {
        self.requests()
            .await
            .iter()
            .filter(|request| request.method.as_str() == "POST")
            .map(|request| request.url.path().to_owned())
            .collect()
    }
}

pub fn client(host: &str) -> Modem {
    Modem::new(host, Credentials::new("admin", Password::new(PASSWORD))).unwrap()
}

pub fn redirect(status: u16, to: &str) -> ResponseTemplate {
    ResponseTemplate::new(status).insert_header("Location", to)
}

impl Respond for Fake {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let state = &mut *self.0.lock().unwrap();
        let path = request.url.path();
        let cookie = request
            .headers
            .get("cookie")
            .map(reqwest::header::HeaderValue::as_bytes);
        let has_cookie = cookie == Some(format!("XSRF_TOKEN={}", state.cookie).as_bytes());
        state.number += 1;
        let answer = match (request.method.as_str(), path) {
            ("GET", "/") => state.page(&form("Login")),
            ("POST", "/goform/Login") if has_cookie => {
                let password = url_decoded(&request.body, "loginPassword");
                state.logged_in = password.as_deref() == Some(state.password.as_str());
                if state.logged_in {
                    state.right_password.clone()
                } else {
                    state.wrong_password.clone()
                }
            }
            _ if !has_cookie || !state.logged_in => state
                .no_session
                .clone()
                .unwrap_or_else(|| state.page(&form("Login"))),
            ("GET", _) => match state.pages.get(path) {
                Some(html) => state.page(html),
                None => ResponseTemplate::new(404),
            },
            _ => state.submitted.clone(),
        };
        // The documentation says that the cookie has to stay fresh.
        state.cookie = format!("cookie-{}", state.number);
        answer.insert_header("Set-Cookie", format!("XSRF_TOKEN={}; path=/", state.cookie))
    }
}

/// The value of a field in a form.
fn url_decoded(body: &[u8], field: &str) -> Option<String> {
    let body = std::str::from_utf8(body).ok()?;
    let url = reqwest::Url::parse(&format!("http://form.example/?{body}")).ok()?;
    url.query_pairs()
        .find(|(name, _)| name == field)
        .map(|(_, value)| value.into_owned())
}
