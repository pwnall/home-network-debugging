//! The HTTP client: logins, sessions, reading, and sending requests.
//!
//! Every answer is a JSON object `{"restful_res": {..., "errCode": 0}}`. A refusal has another `errCode`, and
//! comes with an HTTP status that is not a success, as far as the switch's web page tells. So the body counts
//! first, and the status only if there is no such body. The web page judges 401 and 403 without looking at the
//! body. So reading also tries another session after a 401 whose body says something else.

use std::collections::BTreeMap;
use std::fmt;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};
use reqwest::redirect::Policy;
use reqwest::{Method, Url};
use serde::Serialize;
use serde_json::Value;
use tokio::time::{Instant, sleep};

use crate::age::Since;
use crate::api::{Effect, Job, MODEL_FILE, Request, Upload};
use crate::area::Area;
use crate::error::{Error, Result};
use crate::json::{Lenient, one_line};
use crate::mac::Mac;
use crate::port::PortId;
use crate::route::Route;
use crate::settings::{Presence, Stop};
use crate::store::{Doubted, Store};

/// The model that this library is for.
pub const MODEL: &str = "TEG-3102WS";

/// How often a `GET` is tried. Other requests are sent once.
const GET_ATTEMPTS: u32 = 3;

/// Larger answers are not read. The largest real ones are some 100 KB.
const LARGEST_ANSWER: usize = 16 * 1024 * 1024;

/// How often a password is sent that the switch does not take for a reason that may be another one. Five wrong ones
/// lock all logins.
const LOGIN_TRIES: u32 = 3;

/// How long logins stay locked after too many wrong passwords, in seconds.
const LOCKOUT: u64 = 5 * 60;

/// How long a session lasts when the switch does not say.
const USUAL_SESSION: Duration = Duration::from_secs(300);

/// A session is extended when this much is left of it, or half if that is less.
const REFRESH_BEFORE: Duration = Duration::from_secs(60);

/// The switch's password. Not shown by `{:?}`.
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

    /// Recognizes a password that was rejected before. Another version of Rust can give another fingerprint,
    /// which only means that the password is tried once more.
    fn fingerprint(&self, user: &str) -> String {
        let mut hasher = DefaultHasher::new();
        ("rejected", user, &self.0).hash(&mut hasher);
        format!("{:016x}", hasher.finish())
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Password(hidden)")
    }
}

/// A user of the switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Login {
    /// The user's name. `admin`, unless somebody added another.
    pub user: String,
    /// The password.
    pub password: Password,
}

/// How long to wait for what. Only tests need other values than the default.
#[derive(Debug, Clone)]
#[allow(missing_docs)]
#[non_exhaustive]
pub struct Timing {
    /// For a connection to the switch.
    pub connect: Duration,
    /// For an answer. The web page gives up after 20 seconds.
    pub answer: Duration,
    /// Before a failed `GET` is tried again.
    pub retry: Duration,
    /// Before a login is tried again that failed for an unclear reason. Longer for each further one.
    pub login_pause: Duration,
    /// Before the result of a job is asked for. An older result can be there before that.
    pub job_first: Duration,
    /// Between questions for the result of a job.
    pub job_poll: Duration,
    /// For the result of a job. The link of the port can be down for a while.
    pub job_limit: Duration,
    /// Between attempts to read back a change.
    pub read_back_poll: Duration,
    /// For a change to show.
    pub read_back_limit: Duration,
    /// For which old settings have to be seen after something went wrong, until they are believed.
    pub settle: Duration,
    /// For a change to show that the switch did not say that it finished.
    pub job_late: Duration,
    /// For the switch to answer again while a change is read back or undone.
    pub patience: Duration,
    /// Before a port is looked at after its link was reset.
    pub link_first: Duration,
    /// Between looks at a port.
    pub link_poll: Duration,
    /// For a port to come back.
    pub link_limit: Duration,
    /// For a device to be seen again at a port without Nest units. It may have nothing to say.
    pub link_quiet: Duration,
    /// Between questions whether the switch is back after a restart.
    pub restart_poll: Duration,
    /// For a restart.
    pub restart_limit: Duration,
    /// Between looks at the network while a change is guarded.
    pub guard_poll: Duration,
    /// For which everything has to be good without a break before a guarded change is kept.
    pub guard_settle: Duration,
    /// Between attempts to undo a guarded change.
    pub undo_poll: Duration,
    /// For undoing a guarded change.
    pub undo_limit: Duration,
    /// For a cable test.
    pub cable_test_limit: Duration,
    /// For the switch to answer at a new address.
    pub move_limit: Duration,
    /// For the upload of a file with firmware.
    pub upload_limit: Duration,
    /// For the switch to notice that an upload is over, and to forget about a file.
    pub cancel_limit: Duration,
    /// From when the switch checked a file until it is told to write it. It holds the file for 12 seconds only, as far as
    /// its scripts tell.
    pub hold_limit: Duration,
    /// For the connection with which it is told that. Together, they have to be less than these 12 seconds.
    pub hold_connect: Duration,
    /// Between looks at firmware that is being written.
    pub write_poll: Duration,
    /// The shortest time in which firmware can be written. The switch waits for 20 seconds after erasing.
    pub write_least: Duration,
    /// For firmware to be written.
    pub write_limit: Duration,
    /// For the answer to the request to write, after the switch says that it is done.
    pub write_late: Duration,
    /// For the first start with other firmware.
    pub first_start_limit: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        let seconds = Duration::from_secs;
        Self {
            connect: seconds(10),
            answer: seconds(30),
            retry: seconds(1),
            login_pause: seconds(30),
            job_first: seconds(5),
            job_poll: seconds(2),
            job_limit: seconds(40),
            read_back_poll: seconds(2),
            read_back_limit: seconds(30),
            settle: seconds(6),
            job_late: seconds(60),
            patience: seconds(90),
            link_first: seconds(5),
            link_poll: seconds(5),
            link_limit: seconds(90),
            link_quiet: seconds(30),
            restart_poll: seconds(5),
            restart_limit: seconds(300),
            guard_poll: seconds(10),
            guard_settle: seconds(60),
            undo_poll: seconds(10),
            undo_limit: seconds(15 * 60),
            cable_test_limit: seconds(120),
            move_limit: seconds(90),
            upload_limit: seconds(15 * 60),
            cancel_limit: seconds(30),
            hold_limit: seconds(8),
            hold_connect: seconds(3),
            write_poll: seconds(2),
            write_least: seconds(20),
            write_limit: seconds(45 * 60),
            write_late: seconds(60),
            first_start_limit: seconds(15 * 60),
        }
    }
}

impl Timing {
    /// The same order of events, but some hundred times faster. For fake switches.
    #[must_use]
    pub fn for_tests() -> Self {
        let millis = Duration::from_millis;
        Self {
            connect: millis(5000),
            answer: millis(2000),
            retry: millis(10),
            login_pause: millis(50),
            job_first: millis(20),
            job_poll: millis(10),
            job_limit: millis(2000),
            read_back_poll: millis(10),
            read_back_limit: millis(500),
            settle: millis(60),
            job_late: millis(300),
            patience: millis(2000),
            link_first: millis(10),
            link_poll: millis(10),
            link_limit: millis(2000),
            link_quiet: millis(200),
            restart_poll: millis(20),
            restart_limit: millis(3000),
            guard_poll: millis(20),
            guard_settle: millis(100),
            undo_poll: millis(20),
            undo_limit: millis(10_000),
            cable_test_limit: millis(2000),
            move_limit: millis(2000),
            upload_limit: millis(5000),
            cancel_limit: millis(500),
            hold_limit: millis(5000),
            hold_connect: millis(2000),
            write_poll: millis(10),
            write_least: millis(50),
            write_limit: millis(4000),
            write_late: millis(100),
            first_start_limit: millis(6000),
        }
    }
}

/// Which switch this is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Identity {
    /// What the configuration calls it.
    pub key: String,
    /// Its address, and the network adapter that leads to it.
    pub route: String,
    /// Its model.
    pub model: Option<String>,
    /// Its name.
    pub name: Option<String>,
    /// Its Ethernet address.
    pub mac: Option<Mac>,
    /// Its firmware version.
    pub firmware: Option<String>,
}

impl fmt::Display for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.key)?;
        if let Some(name) = &self.name {
            write!(f, " ({})", one_line(name))?;
        }
        write!(f, " at {}", self.route)
    }
}

/// Why a request that does something failed.
#[derive(Debug)]
pub(crate) struct Failure {
    pub error: Error,
    /// Whether the switch may have got the request, and so may have done it.
    pub sent: bool,
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self { error, sent: false }
    }
}

impl From<Failure> for Error {
    fn from(failure: Failure) -> Self {
        failure.error
    }
}

/// What came of a job.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum JobResult {
    /// The switch says that it is done.
    Done(Value),
    /// The switch did not say so in time, or there is nothing to ask. It may still do it.
    Open,
}

struct Token {
    value: String,
    issued: Since,
    /// `None` if it never expires.
    lifetime: Option<Duration>,
}

impl Token {
    fn left(&self) -> Option<Duration> {
        let lifetime = self.lifetime?;
        Some(lifetime.saturating_sub(self.issued.elapsed()))
    }

    fn needs_refresh(&self) -> bool {
        match (self.left(), self.lifetime) {
            (Some(left), Some(lifetime)) => left <= REFRESH_BEFORE.min(lifetime / 2),
            _ => false,
        }
    }
}

/// A connection to a switch.
///
/// It logs in by itself when that is needed, and keeps the session alive while it is used.
pub struct Switch {
    http: reqwest::Client,
    base: Url,
    route: Route,
    login: Option<Login>,
    key: String,
    timing: Timing,
    store: Option<Store>,
    token: Option<Token>,
    /// The fingerprint of a password that the switch rejected.
    rejected: Option<String>,
    /// Until when logins are locked, as far as this client knows.
    locked_until: Option<Instant>,
    /// How often the switch did not take the password, when it may not have been about the password.
    doubts: u32,
    /// When the next login is allowed after that.
    no_login_before: Option<Instant>,
    /// Whether the switch took this password before.
    proven: bool,
    expected_mac: Option<Mac>,
    /// The switch that this client recognized first.
    recognized: Option<Mac>,
    /// The number of logins when the switch was last recognized.
    recognized_at_login: Option<u32>,
    identity: Option<Identity>,
    any_model: bool,
    changes_allowed: bool,
    logins: u32,
    /// How often the password was sent.
    login_tries: u32,
    default_password: Option<bool>,
    /// What was at the ports before the current plan.
    pub(crate) presences: BTreeMap<PortId, Presence>,
    /// Whether the switch may still make a change that it did not say that it finished.
    pub(crate) job_open: bool,
    /// Why something that was seen could not be remembered.
    pub(crate) not_stored: Option<String>,
}

impl fmt::Debug for Switch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Switch")
            .field("key", &self.key)
            .field("route", &self.route)
            .field("logged_in", &self.token.is_some())
            .finish_non_exhaustive()
    }
}

/// What is needed to send a request at once.
pub(crate) struct Ready {
    /// Gives up early if there is no connection.
    http: reqwest::Client,
    token: String,
}

/// What became of a file that was sent.
#[derive(Debug)]
pub(crate) enum Sent {
    /// The switch took it.
    Taken,
    /// It was time to stop. The switch was told to forget about it.
    Stopped,
}

/// A request, as it goes out.
#[derive(Clone)]
struct Exchange<'a> {
    /// Another HTTP client than the usual one.
    http: Option<&'a reqwest::Client>,
    method: Method,
    path: &'a str,
    query: Option<&'a str>,
    body: Option<&'a Value>,
    upload: Option<&'a Upload>,
    token: Option<&'a str>,
    /// What it is, for messages.
    what: &'a str,
    /// How long the answer can take. `None` if that is the usual time.
    patience: Option<Duration>,
    /// What the answer's envelope is called.
    envelope: &'static str,
}

impl<'a> Exchange<'a> {
    fn get(path: &'a str, what: &'a str) -> Self {
        Self {
            http: None,
            method: Method::GET,
            path,
            query: None,
            body: None,
            upload: None,
            token: None,
            what,
            patience: None,
            envelope: "restful_res",
        }
    }

    fn of(request: &'a Request) -> Self {
        Self {
            method: request.method.clone(),
            query: request.query,
            body: request.body.as_ref(),
            upload: request.upload.as_ref(),
            patience: request.patience,
            envelope: if request.is_cgi() {
                "cgi_res"
            } else {
                "restful_res"
            },
            ..Self::get(&request.path, &request.what)
        }
    }

    fn with_token(self, token: &'a str) -> Self {
        Self {
            token: Some(token),
            ..self
        }
    }
}

/// An HTTP answer.
struct Reply {
    status: u16,
    body: Vec<u8>,
    /// What its envelope is called.
    envelope: &'static str,
}

impl Reply {
    fn success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// The contents of the answer's envelope, or why there are none.
    fn open(self, what: &str) -> Result<Value> {
        let what = what.to_owned();
        match (self.status, self.envelope(&what)) {
            // The body has no reason, so the status is all that there is.
            (401, Err(Error::Status { .. } | Error::Answer { .. })) => {
                Err(Error::SessionExpired { what })
            }
            (403, Err(Error::Status { .. } | Error::Answer { .. })) => {
                Err(Error::Forbidden { what })
            }
            (_, contents) => contents,
        }
    }

    /// The same without judging the session, for the login.
    fn envelope(&self, what: &str) -> Result<Value> {
        let status = || Error::Status {
            what: what.to_owned(),
            status: self.status,
        };
        let answer = |why: &str| Error::Answer {
            what: what.to_owned(),
            why: why.to_owned(),
        };
        let parsed = serde_json::from_slice::<Value>(&self.body).ok();
        let contents = parsed
            .and_then(|mut value| value.get_mut(self.envelope).map(Value::take))
            .filter(Value::is_object);
        let Some(contents) = contents else {
            return Err(if self.success() {
                answer("it is not the JSON that the API uses")
            } else {
                status()
            });
        };
        match contents.get("errCode").and_then(Value::as_i64) {
            Some(0) if self.success() => Ok(contents),
            Some(0) => Err(status()),
            Some(-2) => Err(Error::SessionExpired {
                what: what.to_owned(),
            }),
            Some(-3) => Err(Error::Forbidden {
                what: what.to_owned(),
            }),
            Some(code) => Err(Error::Api {
                what: what.to_owned(),
                code,
                message: contents.text("message").unwrap_or_default(),
            }),
            None => Err(answer("it has no error code")),
        }
    }
}

impl Switch {
    /// A client for the switch at `route`. `key` is what messages call it.
    ///
    /// # Errors
    ///
    /// When the HTTP client cannot be set up.
    pub fn new(key: impl Into<String>, route: Route, login: Option<Login>) -> Result<Self> {
        Self::with_timing(key, route, login, Timing::default())
    }

    /// The same, waiting for other times.
    ///
    /// # Errors
    ///
    /// When the HTTP client cannot be set up.
    pub fn with_timing(
        key: impl Into<String>,
        route: Route,
        login: Option<Login>,
        timing: Timing,
    ) -> Result<Self> {
        let http = http_client(&route, timing.connect, timing.answer)?;
        let base = Url::parse(&format!("http://{}/", route.address())).map_err(|error| {
            Error::Address {
                host: route.to_string(),
                why: error.to_string(),
            }
        })?;
        Ok(Self {
            http,
            base,
            route,
            login,
            key: key.into(),
            timing,
            store: None,
            token: None,
            rejected: None,
            locked_until: None,
            doubts: 0,
            no_login_before: None,
            proven: false,
            expected_mac: None,
            recognized: None,
            recognized_at_login: None,
            identity: None,
            any_model: false,
            changes_allowed: false,
            logins: 0,
            login_tries: 0,
            default_password: None,
            presences: BTreeMap::new(),
            job_open: false,
            not_stored: None,
        })
    }

    /// Remembers things about the switch between runs.
    #[must_use]
    pub fn with_store(mut self, store: Store) -> Self {
        // Without a usable memory, the switch can be read, but not changed.
        let memory = store.load().unwrap_or_default();
        self.rejected = memory.rejected;
        let fingerprint = self.fingerprint();
        if let Some(doubted) = memory
            .doubted
            .filter(|doubted| Some(&doubted.fingerprint) == fingerprint.as_ref())
        {
            self.doubts = doubted.times;
            let left = doubted.not_before.saturating_sub(crate::unix_time());
            self.no_login_before = Some(Instant::now() + Duration::from_secs(left));
        }
        self.store = Some(store);
        self
    }

    /// Recognizes the configured password.
    fn fingerprint(&self) -> Option<String> {
        let login = self.login.as_ref()?;
        Some(login.password.fingerprint(&login.user))
    }

    /// Refuses to change a switch with another Ethernet address.
    #[must_use]
    pub fn expecting(mut self, mac: Option<Mac>) -> Self {
        self.expected_mac = mac;
        self
    }

    /// Sends the password even if the device does not say which model it is.
    #[must_use]
    pub fn accept_any_model(mut self) -> Self {
        self.any_model = true;
        self
    }

    /// Allows requests that change something. Without this, a client refuses to send any.
    #[must_use]
    pub fn allow_changes(mut self) -> Self {
        self.changes_allowed = true;
        self
    }

    /// What messages call the switch.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// How the switch is reached.
    #[must_use]
    pub fn route(&self) -> &Route {
        &self.route
    }

    pub(crate) fn timing(&self) -> &Timing {
        &self.timing
    }

    pub(crate) fn store(&self) -> Option<&Store> {
        self.store.as_ref()
    }

    pub(crate) fn login(&self) -> Option<&Login> {
        self.login.as_ref()
    }

    /// Uses another password from now on.
    pub(crate) fn set_login(&mut self, login: Login) {
        self.login = Some(login);
        self.token = None;
        self.proven = false;
        self.doubts = 0;
        self.no_login_before = None;
    }

    /// Whether the password is the one of a new switch. `None` before the first login.
    #[must_use]
    pub fn has_default_password(&self) -> Option<bool> {
        self.default_password
    }

    /// Another client for the same switch, without a session.
    pub(crate) fn sibling(&self, route: Route, login: Option<Login>) -> Result<Self> {
        let mut other = Self::with_timing(self.key.clone(), route, login, self.timing.clone())?;
        other.any_model = self.any_model;
        other.changes_allowed = self.changes_allowed;
        other.expected_mac = self.known_mac()?;
        Ok(other)
    }

    /// The switch that this client recognized.
    pub(crate) fn recognized_mac(&self) -> Option<Mac> {
        self.recognized
    }

    /// The Ethernet address that the switch has to have, if one is known.
    pub(crate) fn known_mac(&self) -> Result<Option<Mac>> {
        // The memory counts even if the configuration has the last word, as a damaged one has more to tell.
        let remembered = match &self.store {
            Some(store) => store.load()?.mac,
            None => None,
        };
        Ok(self.expected_mac.or(remembered).or(self.recognized))
    }

    /// Which switch this is. Asks only once. See [`Switch::recognize`].
    ///
    /// # Errors
    ///
    /// When the switch cannot be reached, or refuses the password.
    pub async fn identity(&mut self) -> Result<Identity> {
        if let Some(identity) = &self.identity {
            return Ok(identity.clone());
        }
        let status = self.read_value(Area::Status).await?;
        let identity = Identity {
            key: self.key.clone(),
            route: self.route.to_string(),
            model: status.text("modelName"),
            name: status.text("deviceName"),
            mac: status.mac("macAddr"),
            firmware: status.text("firmwareVersion"),
        };
        self.identity = Some(identity.clone());
        Ok(identity)
    }

    /// The same, not from memory, as cables can be moved in the meantime.
    pub(crate) async fn identity_now(&mut self) -> Result<Identity> {
        self.identity = None;
        self.identity().await
    }

    /// Checks that this is the switch that it was before. Remembers it, if this is the first time.
    ///
    /// # Errors
    ///
    /// When it is another switch, or when that cannot be told. Nothing must be changed then.
    pub async fn recognize(&mut self) -> Result<Identity> {
        let identity = match self.identity_now().await {
            Err(error @ Error::Unavailable { .. }) => return Err(self.explain_absence(error)),
            identity => identity?,
        };
        let known = self.known_mac()?;
        let found = self.check_identity(&identity, known)?;
        if known.is_none()
            && let Some(store) = &self.store
        {
            store.update(|memory| memory.mac = Some(found))?;
        }
        self.recognized = Some(found);
        self.recognized_at_login = Some(self.logins);
        Ok(identity)
    }

    /// Makes sure that this still is the switch with an Ethernet address, not from memory.
    ///
    /// # Errors
    ///
    /// When it is another one, or when that cannot be told.
    pub(crate) async fn check_still(&mut self, expected: Option<Mac>) -> Result<()> {
        let expected = Some(expected.ok_or(Error::MacUnknown)?);
        let identity = self.identity_now().await?;
        self.check_identity(&identity, expected)?;
        self.recognized_at_login = Some(self.logins);
        Ok(())
    }

    /// Checks the model, and the Ethernet address if one is expected. Returns the one that there is.
    fn check_identity(&self, identity: &Identity, expected: Option<Mac>) -> Result<Mac> {
        if !self.any_model && !identity.model.as_deref().is_some_and(is_model) {
            return Err(Error::WrongModel {
                route: self.route.to_string(),
                found: identity.model.clone().unwrap_or_default(),
                before_login: false,
            });
        }
        let found = identity.mac.ok_or(Error::MacUnknown)?;
        match expected {
            Some(expected) if expected != found => Err(Error::WrongSwitch { expected, found }),
            _ => Ok(found),
        }
    }

    /// Forgets which switch this was, as after it was replaced.
    ///
    /// # Errors
    ///
    /// When the memory cannot be written.
    pub fn forget_mac(&mut self) -> Result<()> {
        self.recognized = None;
        self.recognized_at_login = None;
        match &self.store {
            Some(store) => store.forget_switch(),
            None => Ok(()),
        }
    }

    /// Forgets that a password was rejected, so that it is tried once more.
    ///
    /// # Errors
    ///
    /// When the memory cannot be written.
    pub fn forget_rejection(&mut self) -> Result<()> {
        self.rejected = None;
        self.locked_until = None;
        self.doubts = 0;
        self.no_login_before = None;
        match &self.store {
            Some(store) => store.update(|memory| {
                memory.rejected = None;
                memory.doubted = None;
                memory.locked_until = None;
            }),
            None => Ok(()),
        }
    }

    /// Reads an area, as the switch gives it. Secrets are replaced.
    ///
    /// # Errors
    ///
    /// When the switch cannot be reached, refuses the password, or does not have the area.
    pub async fn read(&mut self, area: Area) -> Result<Value> {
        let mut contents = self.read_contents(area).await?;
        let mut value = match contents.get_mut(area.key()) {
            Some(value) => value.take(),
            // Under another name than expected, so all of it.
            None => contents,
        };
        crate::area::hide_secrets(&mut value);
        Ok(value)
    }

    async fn read_contents(&mut self, area: Area) -> Result<Value> {
        let path = format!("/api{}", area.path());
        match self.get(&path, area.name()).await {
            Err(Error::Api { code, .. }) if means_unavailable(code) => {
                Err(Error::Unavailable { area, code })
            }
            other => other,
        }
    }

    /// Reads an area with its secrets.
    pub(crate) async fn read_value(&mut self, area: Area) -> Result<Value> {
        let mut contents = self.read_contents(area).await?;
        match contents.get_mut(area.key()) {
            Some(value) => Ok(value.take()),
            None => Err(Error::Answer {
                what: area.to_string(),
                why: format!("it has no {}", area.key()),
            }),
        }
    }

    /// What the switch tells about the module in a fiber port.
    pub(crate) async fn read_sfp(&mut self, port: u8) -> Result<Value> {
        let what = format!("the module in port {port}");
        // Yes, misspelled.
        let mut contents = self
            .get(&format!("/api/ports/sfpinfomation/{port}"), &what)
            .await?;
        match contents.get_mut("SFPInformation") {
            Some(value) => Ok(value.take()),
            // Not the same as no module.
            None => Err(Error::Answer {
                what,
                why: "it has no SFPInformation".to_owned(),
            }),
        }
    }

    /// Reads an area without judging it. Returns the HTTP status, and the whole answer without secrets. For
    /// tests of the parsers.
    ///
    /// # Errors
    ///
    /// When the switch cannot be reached, or refuses the password.
    pub async fn capture(&mut self, area: Area) -> Result<(u16, Value)> {
        let token = self.ready_token().await?;
        let path = format!("/api{}", area.path());
        let reply = self
            .exchange(Exchange::get(&path, area.name()).with_token(&token))
            .await?;
        let mut value = serde_json::from_slice(&reply.body).unwrap_or(Value::Null);
        crate::area::hide_secrets(&mut value);
        Ok((reply.status, value))
    }

    async fn get(&mut self, path: &str, what: &str) -> Result<Value> {
        self.ask(&Exchange::get(path, what)).await
    }

    /// Sends a request that only reads, but is not about an area.
    pub(crate) async fn ask_about(&mut self, request: &Request) -> Result<Value> {
        request.check()?;
        if request.effect != Effect::Look {
            return Err(Error::Forbidding {
                what: format!("{}, as if it would only read", request.what),
            });
        }
        self.ask(&Exchange::of(request)).await
    }

    /// Reads something. Tries again if the connection fails.
    async fn ask(&mut self, exchange: &Exchange<'_>) -> Result<Value> {
        let what = exchange.what;
        let mut attempt = 1;
        let mut logged_in_again = false;
        loop {
            let token = self.ready_token().await?;
            let reply = self.exchange(exchange.clone().with_token(&token)).await;
            // Reading once more does no harm, if this is how the switch says that the session ended.
            let unauthorized = reply.as_ref().is_ok_and(|reply| reply.status == 401);
            match reply.and_then(|reply| reply.open(what)) {
                Err(error)
                    if !logged_in_again
                        && (unauthorized || matches!(error, Error::SessionExpired { .. })) =>
                {
                    self.token = None;
                    logged_in_again = true;
                }
                Err(Error::Http { .. } | Error::Status { status: 500.., .. })
                    if attempt < GET_ATTEMPTS =>
                {
                    attempt += 1;
                    sleep(self.timing.retry).await;
                }
                result => return result,
            }
        }
    }

    /// Sends a request that does something. Never twice, except when the switch says that the session had ended and
    /// nothing else, as nothing was done then. What is worse when it is done twice is not sent again even then.
    pub(crate) async fn send(&mut self, request: &Request) -> Result<Value, Failure> {
        request.check()?;
        self.allow(request)?;
        let mut sent = false;
        loop {
            let token = match self.token_for(request).await {
                Ok(token) => token,
                Err(error) => return Err(Failure { error, sent }),
            };
            let again = sent || request.once;
            sent = true;
            let reply = self
                .exchange(Exchange::of(request).with_token(&token))
                .await;
            let result = reply.and_then(|reply| {
                if reply.status == 401 {
                    self.token = None;
                }
                reply.open(&request.what)
            });
            match result {
                Err(Error::SessionExpired { .. }) if !again => self.token = None,
                Err(error) => {
                    if matches!(error, Error::SessionExpired { .. }) {
                        self.token = None;
                    }
                    return Err(Failure { error, sent });
                }
                Ok(contents) => return Ok(contents),
            }
        }
    }

    /// Gets what is needed to send a request at once later. This can take long, and may log in.
    pub(crate) async fn get_ready(&mut self, request: &Request) -> Result<Ready> {
        request.check()?;
        self.allow(request)?;
        let http = http_client(
            &self.route,
            self.timing.hold_connect.min(self.timing.connect),
            self.timing.answer,
        )?;
        let token = self.token_for(request).await?;
        Ok(Ready { http, token })
    }

    /// Sends a request once, and does nothing before that.
    pub(crate) async fn send_ready(
        &mut self,
        request: &Request,
        ready: &Ready,
    ) -> Result<Value, Failure> {
        request.check()?;
        self.allow(request)?;
        let exchange = Exchange {
            http: Some(&ready.http),
            ..Exchange::of(request).with_token(&ready.token)
        };
        let reply = self.exchange(exchange).await;
        let result = reply.and_then(|reply| {
            if reply.status == 401 {
                self.token = None;
            }
            reply.open(&request.what)
        });
        result.map_err(|error| {
            if matches!(error, Error::SessionExpired { .. }) {
                self.token = None;
            }
            // Without a connection, nothing can have arrived.
            let sent = !matches!(&error, Error::Http { source, .. } if source.is_connect());
            Failure { error, sent }
        })
    }

    /// Refuses requests that this client may not send, or not now.
    fn allow(&self, request: &Request) -> Result<()> {
        if request.effect == Effect::Change && !self.changes_allowed {
            return Err(Error::ReadOnly {
                what: request.what.clone(),
            });
        }
        if request.installs {
            return Ok(());
        }
        // Whoever wants to send it. This is the last place where it can be noticed.
        self.refuse_while_writing()
    }

    /// Sends a file, until it is time to stop. The switch is told to forget about it then, before the connection ends: a
    /// program that does not receive anything any more may not look whether it should stop.
    pub(crate) async fn send_file(
        &mut self,
        request: &Request,
        cancel: &Request,
        stop: &mut Stop<'_>,
    ) -> Result<Sent> {
        request.check()?;
        cancel.check()?;
        self.allow(request)?;
        // It takes a while, so the session should last.
        self.refresh().await;
        let token = self.token_for(request).await?;
        let exchange = Exchange {
            patience: Some(self.timing.upload_limit),
            ..Exchange::of(request).with_token(&token)
        };
        let reply = {
            let mut sending = std::pin::pin!(self.exchange(exchange));
            let reply = tokio::select! {
                biased;
                () = stop.wait() => None,
                reply = &mut sending => Some(reply),
            };
            let Some(reply) = reply else {
                let cancelling = async {
                    let told = self.exchange(Exchange::of(cancel).with_token(&token));
                    // Whatever it says. The caller looks whether the file is gone.
                    told.await.ok();
                    sleep(self.timing.cancel_limit).await;
                };
                tokio::select! {
                    _ = &mut sending => {}
                    () = cancelling => {}
                }
                return Ok(Sent::Stopped);
            };
            reply
        };
        let answer = reply.and_then(|reply| reply.open(&request.what));
        if matches!(answer, Err(Error::SessionExpired { .. })) {
            self.token = None;
        }
        answer.map(|_| Sent::Taken)
    }

    /// Extends the session, so that the next request does not have to wait for that.
    pub(crate) async fn extend_session(&mut self) {
        self.refresh().await;
    }

    /// A token for a request. A change only gets one of a session in which the switch was recognized. One that does
    /// not know the session may be another switch.
    async fn token_for(&mut self, request: &Request) -> Result<String> {
        for _ in 0..GET_ATTEMPTS {
            let token = self.ready_token().await?;
            if request.effect != Effect::Change || self.recognized_at_login == Some(self.logins) {
                return Ok(token);
            }
            match self.recognized {
                Some(mac) => self.check_still(Some(mac)).await?,
                None => drop(self.recognize().await?),
            }
        }
        Err(Error::SessionExpired {
            what: request.what.clone(),
        })
    }

    /// Waits for the result of a job, whose file is named in the switch's answer.
    ///
    /// Whatever it says, the settings tell what came of it.
    pub(crate) async fn wait_for_job(
        &mut self,
        what: &str,
        answer: &Value,
        job: Job,
        limit: Duration,
    ) -> Result<JobResult> {
        let Some(path) = answer.text("fileURL") else {
            return Ok(JobResult::Open);
        };
        let path = file_path(&path, what)?;
        let deadline = Instant::now() + limit;
        sleep(self.timing.job_first).await;
        let mut failure = None;
        let mut logged_in_again = false;
        loop {
            match self.job_result(&path, what).await {
                Ok(result) => return Ok(JobResult::Done(result)),
                Err(error @ Error::Api { .. }) if job == Job::ErrorsAreFinal => return Err(error),
                Err(error @ Error::Api { .. }) => failure = Some(error),
                Err(error) if error.is_about_login() => return Err(error),
                // Once, as each login may end other sessions, and an end of logins would be worse than no result.
                Err(Error::SessionExpired { .. }) if !logged_in_again => {
                    self.token = None;
                    logged_in_again = true;
                }
                Err(Error::SessionExpired { .. }) => return Ok(JobResult::Open),
                // Not there yet, or the link of the port is down.
                Err(_) => {}
            }
            if Instant::now() + self.timing.job_poll >= deadline {
                return failure.map_or(Ok(JobResult::Open), Err);
            }
            sleep(self.timing.job_poll).await;
        }
    }

    async fn job_result(&mut self, path: &str, what: &str) -> Result<Value> {
        let token = self.ready_token().await?;
        self.exchange(Exchange::get(path, what).with_token(&token))
            .await?
            .open(what)
    }

    /// Downloads a file that the switch made.
    pub(crate) async fn download(&mut self, url: &str, what: &str) -> Result<Vec<u8>> {
        let path = file_path(url, what)?;
        let token = self.ready_token().await?;
        let reply = self
            .exchange(Exchange::get(&path, what).with_token(&token))
            .await?;
        if reply.success() {
            Ok(reply.body)
        } else {
            Err(Error::Status {
                what: what.to_owned(),
                status: reply.status,
            })
        }
    }

    /// A token that is still valid.
    async fn ready_token(&mut self) -> Result<String> {
        let expired = |token: &Token| token.left().is_some_and(|left| left.is_zero());
        if self.token.as_ref().is_some_and(expired) {
            self.token = None;
        }
        if self.token.as_ref().is_some_and(Token::needs_refresh) {
            self.refresh().await;
        }
        if let Some(token) = &self.token {
            return Ok(token.value.clone());
        }
        self.log_in().await?;
        match &self.token {
            Some(token) => Ok(token.value.clone()),
            None => Err(Error::SessionExpired {
                what: "the login".to_owned(),
            }),
        }
    }

    /// Extends the session. A failure is not an error, as the session goes on for a while.
    async fn refresh(&mut self) {
        let (Some(token), Some(login)) = (&self.token, &self.login) else {
            return;
        };
        let request = Request::refresh(&login.user);
        let reply = self
            .exchange(Exchange::of(&request).with_token(&token.value))
            .await;
        match reply.and_then(|reply| reply.open(&request.what)) {
            Ok(contents) => {
                if let Some(token) = new_token(&contents) {
                    self.token = Some(token);
                }
            }
            Err(Error::SessionExpired { .. } | Error::Forbidden { .. }) => self.token = None,
            Err(_) => {}
        }
    }

    /// Logs in, after making sure that the password goes to a switch.
    async fn log_in(&mut self) -> Result<()> {
        let login = self.login.clone().ok_or(Error::PasswordNeeded)?;
        let fingerprint = login.password.fingerprint(&login.user);
        // Programs that run on a schedule must not keep trying a wrong password, nor keep a lock going.
        if self.rejected.as_ref() == Some(&fingerprint) {
            return Err(Error::PasswordRejected { earlier: true });
        }
        let locked_until = self
            .store
            .as_ref()
            .and_then(|store| store.load().ok()?.locked_until);
        if locked_until.is_some_and(|until| crate::unix_time() < until)
            || self
                .locked_until
                .is_some_and(|until| Instant::now() < until)
        {
            return Err(Error::LockedOut);
        }
        if let Some(at) = self.no_login_before.filter(|at| Instant::now() < *at) {
            return Err(Error::LoginRefused {
                why: "it did not take the last one, either".to_owned(),
                seconds: at.duration_since(Instant::now()).as_secs() + 1,
            });
        }
        // Each time, as something else can have got the address since the last one.
        self.check_model().await?;
        let request = Request::login(&login.user, login.password.expose());
        request.check()?;
        self.login_tries += 1;
        let reply = self.exchange(Exchange::of(&request)).await?;
        let status = reply.status;
        let contents = match reply.envelope(&request.what) {
            Ok(contents) => contents,
            Err(Error::Api { code: 2606, .. }) => {
                self.locked_until = Some(Instant::now() + Duration::from_secs(LOCKOUT));
                if let Some(store) = &self.store {
                    let until = crate::unix_time() + LOCKOUT;
                    store.update(|memory| memory.locked_until = Some(until))?;
                }
                return Err(Error::LockedOut);
            }
            // This is about the password for certain. One that worked earlier in this run is still worth another
            // try, as an undo may depend on it.
            Err(Error::Api {
                code: code @ 2600..=2605,
                ..
            }) => {
                return if self.proven {
                    self.doubt(fingerprint, format!("code {code}"))
                } else {
                    self.reject(fingerprint)
                };
            }
            // This may be about the password. A switch that is starting, or that has too many sessions, can also
            // answer like this.
            Err(Error::Api { code: 2607, .. }) => {
                return self.doubt(fingerprint, "code 2607".to_owned());
            }
            Err(Error::Api { code, message, .. }) => {
                return Err(Error::LoginFailed { code, message });
            }
            Err(
                Error::SessionExpired { .. }
                | Error::Forbidden { .. }
                | Error::Status { .. }
                | Error::Answer { .. },
            ) if status == 401 || status == 403 => {
                return self.doubt(fingerprint, format!("HTTP status {status}"));
            }
            Err(error) => return Err(self.pause_logins(error)),
        };
        let Some(token) = new_token(&contents) else {
            return Err(self.pause_logins(Error::Answer {
                what: request.what,
                why: "it has no token".to_owned(),
            }));
        };
        self.logins += 1;
        self.token = Some(token);
        self.proven = true;
        self.default_password = contents.flag("forceChangePassword");
        if self.rejected.is_some() || locked_until.is_some() || self.doubts > 0 {
            self.forget_rejection()?;
        }
        Ok(())
    }

    /// Remembers that a password is wrong, first of all.
    fn reject(&mut self, fingerprint: String) -> Result<()> {
        self.rejected = Some(fingerprint.clone());
        if let Some(store) = &self.store {
            store.update(|memory| memory.rejected = Some(fingerprint))?;
        }
        Err(Error::PasswordRejected { earlier: false })
    }

    /// Has the next login wait after one whose answer says nothing about the password. Nobody knows whether the switch
    /// counts it as a wrong one.
    fn pause_logins(&mut self, error: Error) -> Error {
        self.no_login_before = Some(Instant::now() + self.timing.login_pause);
        error
    }

    /// Whether the password counts as wrong if the switch does not take it once more.
    pub(crate) fn is_last_try(&self) -> bool {
        self.doubts + 1 >= LOGIN_TRIES
    }

    /// Has a password tried again later that the switch did not take, but not often.
    fn doubt(&mut self, fingerprint: String, why: String) -> Result<()> {
        self.doubts += 1;
        if self.doubts >= LOGIN_TRIES {
            return self.reject(fingerprint);
        }
        let pause = self.timing.login_pause * self.doubts * self.doubts;
        self.no_login_before = Some(Instant::now() + pause);
        if let Some(store) = &self.store {
            let doubted = Doubted {
                fingerprint,
                times: self.doubts,
                not_before: crate::unix_time() + pause.as_secs(),
            };
            store.update(|memory| memory.doubted = Some(doubted))?;
        }
        Err(Error::LoginRefused {
            why,
            seconds: pause.as_secs(),
        })
    }

    /// Asks the device what it is, without a login. The password must not go to something else.
    async fn check_model(&self) -> Result<()> {
        if self.any_model {
            return Ok(());
        }
        let what = "the model";
        let mut attempt = 1;
        let reply = loop {
            match self.exchange(Exchange::get(MODEL_FILE, what)).await {
                Err(Error::Http { .. }) if attempt < GET_ATTEMPTS => {
                    attempt += 1;
                    sleep(self.timing.retry).await;
                }
                other => break other?,
            }
        };
        let unknown = |why: &str| Error::UnknownModel {
            route: self.route.to_string(),
            why: why.to_owned(),
        };
        if !reply.success() {
            return Err(unknown("it does not have the file that tells its model"));
        }
        // It is JSON, but with the wrong quotes.
        let text = String::from_utf8_lossy(&reply.body).replace('\'', "\"");
        let parsed: Value = serde_json::from_str(text.trim())
            .map_err(|_| unknown("the file that should tell its model has something else"))?;
        match parsed.text("modelName") {
            Some(model) if is_model(&model) => Ok(()),
            Some(found) => Err(Error::WrongModel {
                route: self.route.to_string(),
                found,
                before_login: true,
            }),
            None => Err(unknown("the file that should tell its model does not")),
        }
    }

    /// Whether the switch answers at all, without a login.
    pub(crate) async fn answers(&self) -> bool {
        let reply = self.exchange(Exchange::get(MODEL_FILE, "the model")).await;
        reply.is_ok_and(|reply| reply.success())
    }

    /// Logs in anew, and drops the session that there was.
    ///
    /// # Errors
    ///
    /// When the switch cannot be reached, or refuses the password.
    pub async fn check_login(&mut self) -> Result<()> {
        self.token = None;
        self.log_in().await
    }

    /// How often this client logged in. More than once means that a session ended early.
    #[must_use]
    pub fn logins(&self) -> u32 {
        self.logins
    }

    /// How often this client sent the password without getting a session for it.
    pub(crate) fn failed_logins(&self) -> u32 {
        self.login_tries - self.logins
    }

    /// Drops the session without telling the switch.
    pub(crate) fn drop_session(&mut self) {
        self.token = None;
    }

    /// Ends the session. It is not known whether this also ends other sessions of the user.
    ///
    /// # Errors
    ///
    /// When the switch cannot be reached. There being no session is not an error.
    pub async fn logout(&mut self) -> Result<()> {
        let Some(token) = self.token.take() else {
            return Ok(());
        };
        let request = Request::logout();
        let reply = self
            .exchange(Exchange::of(&request).with_token(&token.value))
            .await?;
        match reply.open(&request.what) {
            Ok(_) | Err(Error::SessionExpired { .. }) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// One request and its answer.
    async fn exchange(&self, exchange: Exchange<'_>) -> Result<Reply> {
        let Exchange {
            method, path, what, ..
        } = exchange;
        let failed = |source| http_error(what, &self.route, source);
        let mut url = self.base.clone();
        // Not by joining, as a path like //host would lead elsewhere.
        url.set_path(path);
        url.set_query(exchange.query);
        let mut request = exchange.http.unwrap_or(&self.http).request(method, url);
        if let Some(token) = exchange.token {
            request = request.header(AUTHORIZATION, format!("Bearer {token}"));
        }
        if let Some(body) = exchange.body {
            request = request
                .header(CONTENT_TYPE, "application/json")
                .body(body.to_string());
        }
        if let Some(upload) = exchange.upload {
            // As a whole, so that the length is known. A browser does not send chunks, either.
            request = request
                .header(CONTENT_TYPE, upload.content_type())
                .body(upload.body());
        }
        if let Some(patience) = exchange.patience {
            request = request.timeout(patience.max(self.timing.answer));
        }
        let mut response = request.send().await.map_err(failed)?;
        let status = response.status().as_u16();
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(failed)? {
            body.extend_from_slice(&chunk);
            if body.len() > LARGEST_ANSWER {
                return Err(Error::Answer {
                    what: what.to_owned(),
                    why: "it is too long".to_owned(),
                });
            }
        }
        Ok(Reply {
            status,
            body,
            envelope: exchange.envelope,
        })
    }
}

fn http_client(route: &Route, connect: Duration, answer: Duration) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        // The switch is on the local network.
        .no_proxy()
        // The API has no redirects, and a login would be repeated at the new address.
        .redirect(Policy::none())
        // The switch can close an idle connection at the same moment as a request goes out. It would not be
        // clear then whether the request arrived.
        .pool_max_idle_per_host(0)
        .connect_timeout(connect)
        .timeout(answer);
    #[cfg(target_os = "linux")]
    if let Some(interface) = route.interface() {
        builder = builder.interface(interface);
    }
    if let Some((ip, _)) = route.local() {
        builder = builder.local_address(std::net::IpAddr::from(ip));
    }
    let what = "setting up the HTTP client";
    builder
        .build()
        .map_err(|source| http_error(what, route, source))
}

/// Error codes of `GET`s which mean that there is nothing to read, as opposed to something being wrong.
fn means_unavailable(code: i64) -> bool {
    matches!(code, -1 | 1 | 2711..=2715 | 6000..=6004 | 6100)
}

fn is_model(model: &str) -> bool {
    model
        .trim()
        .get(..MODEL.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(MODEL))
}

fn new_token(contents: &Value) -> Option<Token> {
    // A header must not be broken by what the switch sends.
    let value = contents
        .text("token")
        .filter(|token| token.bytes().all(|byte| byte.is_ascii_graphic()))?;
    let lifetime = match contents.number("timeout") {
        Some(0) => None,
        Some(seconds) => Some(Duration::from_secs(seconds)),
        None => Some(USUAL_SESSION),
    };
    Some(Token {
        value,
        issued: Since::now(),
        lifetime,
    })
}

/// The path of a file that the switch made. The token is sent there, so it must not lead anywhere else.
fn file_path(url: &str, what: &str) -> Result<String> {
    // The switch's own page also puts a slash in front of a path that has one.
    let path = url.trim_start_matches('/');
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-".contains(c);
    let acts = ["api/", "cgi-bin/"]
        .iter()
        .any(|start| path.to_ascii_lowercase().starts_with(start));
    if path.is_empty() || path.contains("..") || acts || !path.chars().all(plain) {
        return Err(Error::Answer {
            what: what.to_owned(),
            why: "it names a file that cannot be one of the switch's".to_owned(),
        });
    }
    Ok(format!("/{path}"))
}

fn http_error(what: &str, route: &Route, source: reqwest::Error) -> Error {
    Error::Http {
        what: what.to_owned(),
        route: route.to_string(),
        hint: route.hint(),
        // The address is in the message already.
        source: source.without_url(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn reply(status: u16, body: &str) -> Reply {
        Reply {
            status,
            body: body.as_bytes().to_vec(),
            envelope: "restful_res",
        }
    }

    /// The switch holds a file for 12 seconds.
    #[test]
    fn what_is_written_is_still_held() {
        let timing = Timing::default();
        assert!(timing.hold_limit + timing.hold_connect < Duration::from_secs(12));
    }

    /// Whoever cannot be reached did not get anything. Whoever does not answer may have.
    #[tokio::test]
    async fn what_was_not_sent_is_known() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let route = Route::new(&address.to_string()).unwrap();
        let timing = Timing::for_tests();
        let ready = Ready {
            http: http_client(&route, timing.hold_connect, timing.answer).unwrap(),
            token: "made-up".to_owned(),
        };
        let mut switch = Switch::with_timing("switch", route, None, timing)
            .unwrap()
            .allow_changes();
        let request = Request::write_image(crate::firmware::PartitionId::Two);
        let hang_up = async {
            drop(listener.accept().await.unwrap());
        };
        let (answer, ()) = tokio::join!(switch.send_ready(&request, &ready), hang_up);
        assert!(answer.unwrap_err().sent);
        drop(listener);
        let failure = switch.send_ready(&request, &ready).await.unwrap_err();
        assert!(!failure.sent, "{failure:?}");
    }

    #[test]
    fn secrets_are_not_shown() {
        let login = Login {
            user: "admin".to_owned(),
            password: Password::new("made-up"),
        };
        let route = Route::new("192.0.2.1").unwrap();
        let mut switch = Switch::new("switch", route, Some(login.clone())).unwrap();
        switch.token = new_token(&json!({"token": "abc", "timeout": 300}));
        for text in [
            format!("{login:?}"),
            format!("{switch:?}"),
            format!("{switch:#?}"),
        ] {
            assert!(!text.contains("made-up") && !text.contains("abc"), "{text}");
        }
    }

    #[test]
    fn names_cannot_add_lines() {
        let identity = Identity {
            key: "switch".to_owned(),
            route: "192.0.2.1".to_owned(),
            model: None,
            name: Some("x\nNothing was changed".to_owned()),
            mac: None,
            firmware: None,
        };
        assert_eq!(
            identity.to_string(),
            "switch (x\\u000aNothing was changed) at 192.0.2.1"
        );
    }

    #[test]
    fn fingerprints_tell_passwords_and_users_apart() {
        let print = |user: &str, password: &str| Password::new(password).fingerprint(user);
        assert_eq!(print("a", "b"), print("a", "b"));
        assert_ne!(print("a", "b"), print("a", "c"));
        assert_ne!(print("a", "b"), print("c", "b"));
        assert!(!print("admin", "made-up").contains("made-up"));
    }

    #[test]
    fn answers_are_judged_by_their_body_first() {
        let good = reply(200, r#"{"restful_res": {"errCode": 0, "x": 1}}"#);
        assert_eq!(good.open("x").unwrap()["x"], 1);
        for status in [200, 400, 500] {
            let refused = reply(
                status,
                r#"{"restful_res": {"errCode": 7, "message": "no"}}"#,
            );
            assert!(
                matches!(refused.open("x"), Err(Error::Api { code: 7, .. })),
                "{status}"
            );
        }
        for (status, body) in [
            (200, ""),
            (200, "<html>"),
            (200, "{}"),
            (200, r#"{"restful_res": 1}"#),
            (200, r#"{"restful_res": {"x": 1}}"#),
            (200, r#"{"restful_res": {"errCode": "0"}}"#),
            (200, r#"{"restful_res": {"errCode": null}}"#),
            (200, r#"{"restful_res": {"errCode": 0.5}}"#),
        ] {
            let odd = reply(status, body).open("x");
            assert!(matches!(odd, Err(Error::Answer { .. })), "{body}");
        }
        for (status, body) in [
            (500, ""),
            (404, "<html>"),
            (302, ""),
            (500, r#"{"restful_res": {"errCode": 0}}"#),
        ] {
            let odd = reply(status, body).open("x");
            assert!(matches!(odd, Err(Error::Status { .. })), "{status} {body}");
        }
        for (status, body) in [
            (401, ""),
            (401, "<html>"),
            (401, r#"{"restful_res": {"x": 1}}"#),
            (401, r#"{"restful_res": {"errCode": 0}}"#),
            (401, r#"{"restful_res": {"errCode": -2}}"#),
            (200, r#"{"restful_res": {"errCode": -2}}"#),
        ] {
            let ended = reply(status, body).open("x");
            assert!(
                matches!(ended, Err(Error::SessionExpired { .. })),
                "{status} {body}"
            );
        }
        for (status, body) in [(403, ""), (400, r#"{"restful_res": {"errCode": -3}}"#)] {
            let forbidden = reply(status, body).open("x");
            assert!(
                matches!(forbidden, Err(Error::Forbidden { .. })),
                "{status} {body}"
            );
        }
        // A reason in the body is better than the status.
        for status in [401, 403] {
            let refused = reply(status, r#"{"restful_res": {"errCode": 2712}}"#).open("x");
            assert!(
                matches!(refused, Err(Error::Api { code: 2712, .. })),
                "{status}"
            );
        }
    }

    #[test]
    fn answers_about_files_have_another_envelope() {
        let open = |status, body: &str| {
            let reply = Reply {
                envelope: "cgi_res",
                ..reply(status, body)
            };
            reply.open("x")
        };
        let good = open(200, r#"{"cgi_res": {"errCode": 0, "message": "1.00.17"}}"#);
        assert_eq!(good.unwrap()["message"], "1.00.17");
        let refused = open(200, r#"{"cgi_res": {"errCode": 3, "message": "no"}}"#);
        assert!(matches!(refused, Err(Error::Api { code: 3, .. })));
        // The other envelope is not an answer to this.
        let other = open(200, r#"{"restful_res": {"errCode": 0}}"#);
        assert!(matches!(other, Err(Error::Answer { .. })));
        let error = open(500, r#"{"cgi_res": {"errCode": 0}}"#);
        assert!(matches!(error, Err(Error::Status { status: 500, .. })));
        assert!(matches!(open(401, ""), Err(Error::SessionExpired { .. })));
    }

    #[test]
    fn files_are_only_fetched_from_the_switch() {
        for (url, path) in [
            ("tmp/eee.json", "/tmp/eee.json"),
            ("/tmp/eee.json", "/tmp/eee.json"),
            ("//tmp/Config.conf", "/tmp/Config.conf"),
        ] {
            assert_eq!(file_path(url, "x").unwrap(), path);
        }
        for url in [
            "",
            "/",
            "http://192.0.2.9/x",
            "../x",
            "tmp/../api/system/save",
            "api/system/save",
            "/API/ports/cablediag_extended/1",
            "cgi-bin/data.cgi",
            "tmp/x?y=1",
            "tmp/x#y",
            "tmp/x y",
            "tmp\\x",
            "tmp/%2e%2e/x",
            "user@192.0.2.9/x",
        ] {
            assert!(file_path(url, "x").is_err(), "{url}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn sessions_are_extended_in_time() {
        let token = |timeout: Value| new_token(&json!({"token": "a", "timeout": timeout})).unwrap();
        let usual = token(json!(300));
        let short = token(json!(60));
        let endless = token(json!(0));
        let unknown = token(json!("soon"));
        assert!(!usual.needs_refresh() && !short.needs_refresh() && !endless.needs_refresh());
        sleep(Duration::from_secs(31)).await;
        assert!(short.needs_refresh() && !usual.needs_refresh());
        sleep(Duration::from_secs(210)).await;
        assert!(usual.needs_refresh() && unknown.needs_refresh() && !endless.needs_refresh());
        assert!(usual.left().unwrap() > Duration::ZERO);
        sleep(Duration::from_secs(100)).await;
        assert!(usual.left().unwrap().is_zero() && endless.left().is_none());
    }

    #[test]
    fn tokens_cannot_break_the_header() {
        for token in ["", "a b", "a\r\nX: y", "\u{e9}"] {
            assert!(new_token(&json!({ "token": token })).is_none(), "{token:?}");
        }
    }

    #[test]
    fn models_are_compared_loosely() {
        for model in ["TEG-3102WS", " teg-3102ws ", "TEG-3102WS (v1.0R)"] {
            assert!(is_model(model), "{model}");
        }
        for model in [
            "",
            "TEG",
            "TPE-3102WS",
            "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
        ] {
            assert!(!is_model(model), "{model}");
        }
    }
}
