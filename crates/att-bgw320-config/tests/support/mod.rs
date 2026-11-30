//! A gateway that behaves like the real one, as far as it was studied.
//!
//! See `docs/gateway-analysis.md` for how each behavior was observed. Only the parts of pages that the
//! library reads are here, and the texts are kept short on purpose.

#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

use att_bgw320_config::{AccessCode, Gateway};
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

pub const CODE: &str = "made-up-code-1";
pub const DEFAULT_CODE: &str = "made-up-def";
/// Must never show up in any output.
pub const WIFI_KEY: &str = "made-up-wifi-key";

const OPEN: &[&str] = &[
    "sitemap",
    "sysinfo",
    "broadbandstatistics",
    "fiberstat",
    "lanstatistics",
    "firewall",
    "devices",
    "logs",
    "diag",
    "etherdiag",
    "authdiag",
    "ipdiag",
    "dnsdiag",
    "home",
    "voice",
    "voicestat",
];
const PROTECTED: &[&str] = &[
    "syslog",
    "events",
    "services",
    "routerpasswd",
    "ippass",
    "dosprotect",
    "wconfig",
    "nattable",
    "speed",
    "reset",
    "restart",
    "broadbandconfig",
    "etherlan",
    "ip6lan",
    "wconfig_unified",
    "wmacauth",
    "dhcpserver",
    "ipalloc",
    "packetfilter",
    "apphosting",
    "pshosts",
    "remoteaccess",
    "voiceconfig",
    "update",
];

pub type Settings = BTreeMap<String, String>;

#[derive(Default)]
struct Session {
    logged_in: bool,
    /// The page that was requested last. Its view does not change until another page is requested.
    page: String,
    view: Settings,
    flash: Option<(bool, String)>,
    nonce: String,
    /// The page to show after the login.
    wanted: String,
}

pub struct State {
    sessions: HashMap<String, Session>,
    next_id: u32,
    pub code: String,
    pub settings: BTreeMap<String, Settings>,
    pub services: Vec<(u32, String)>,
    diag_polls_left: u32,
    diag_output: String,

    // Knobs.
    pub max_sessions: usize,
    /// Ignores saved changes, but claims to have saved them.
    pub lies: bool,
    /// Answers this many requests with an error.
    pub failing: u32,
    /// Asks a question instead of saving.
    pub asks: bool,
    /// Stores changes, and then sends the browser to this page instead.
    pub sends_to: Option<&'static str>,
    /// Answers this many requests with an error after storing a change.
    pub failing_after_save: u32,
    /// Ends all sessions after storing a change, and has no room for another.
    pub locks_out_after_save: bool,
    /// Refuses this many changes.
    pub refusing: u32,
    /// Answers requests for the login page with this status.
    pub login_page_status: Option<u16>,
    /// Answers a wrong code with this status.
    pub wrong_code_status: Option<u16>,
    /// Asks a question when a reset is pressed.
    pub reset_asks: bool,
    /// Restarts when asked to.
    pub restarts: bool,
    pub uptime: &'static str,

    // Records.
    pub requests: Vec<String>,
    pub login_attempts: u32,
    pub saves: u32,
}

impl State {
    pub fn get(&self, page: &str, name: &str) -> &str {
        &self.settings[page][name]
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Ends all sessions, as happens after a while.
    pub fn expire_sessions(&mut self) {
        self.sessions.clear();
    }

    pub fn posts(&self) -> usize {
        self.requests
            .iter()
            .filter(|r| r.starts_with("POST"))
            .count()
    }
}

#[derive(Clone)]
pub struct Fake {
    state: Arc<Mutex<State>>,
}

pub struct FakeGateway {
    pub server: MockServer,
    fake: Fake,
}

impl FakeGateway {
    pub async fn start() -> Self {
        let page = |pairs: &[(&str, &str)]| -> Settings {
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect()
        };
        let settings = [
            (
                "syslog",
                page(&[
                    ("syslog", "off"),
                    ("location", ""),
                    ("port", "514"),
                    ("level", "Error"),
                ]),
            ),
            ("events", page(&[("bbevent", "on")])),
            (
                "ippass",
                page(&[
                    ("allocmode", "passthrough"),
                    ("passmode", "dhcps-fcfs"),
                    ("passmac", ""),
                ]),
            ),
            (
                "dosprotect",
                page(&[("algsip", "off"), ("reflexive", "off")]),
            ),
            (
                "wconfig",
                page(&[("wl80211on", "off"), ("key11", WIFI_KEY)]),
            ),
        ];
        let fake = Fake {
            state: Arc::new(Mutex::new(State {
                sessions: HashMap::new(),
                next_id: 0,
                code: CODE.to_owned(),
                settings: settings
                    .into_iter()
                    .map(|(k, v)| (k.to_owned(), v))
                    .collect(),
                services: Vec::new(),
                diag_polls_left: 0,
                diag_output: String::new(),
                max_sessions: 16,
                lies: false,
                failing: 0,
                asks: false,
                sends_to: None,
                failing_after_save: 0,
                locks_out_after_save: false,
                refusing: 0,
                login_page_status: None,
                wrong_code_status: None,
                reset_asks: false,
                restarts: true,
                uptime: "2:00:00:00",
                requests: Vec::new(),
                login_attempts: 0,
                saves: 0,
            })),
        };
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(fake.clone())
            .mount(&server)
            .await;
        Self { server, fake }
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        self.fake.state.lock().unwrap()
    }

    pub fn host(&self) -> String {
        self.server.address().to_string()
    }

    pub fn client(&self) -> Gateway {
        Gateway::new(&self.host(), Some(AccessCode::new(CODE))).unwrap()
    }
}

impl Respond for Fake {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let mut state = self.state.lock().unwrap();
        let path = request.url.path().to_owned();
        let line = match request.url.query() {
            Some(query) => format!("{} {path}?{query}", request.method),
            None => format!("{} {path}", request.method),
        };
        state.requests.push(line);
        if state.failing > 0 {
            state.failing -= 1;
            return ResponseTemplate::new(503);
        }
        let Some(page) = path
            .strip_prefix("/cgi-bin/")
            .and_then(|p| p.strip_suffix(".ha"))
        else {
            return ResponseTemplate::new(404);
        };
        let cookie = request
            .headers
            .get("cookie")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("SessionID="))
            .map(str::to_owned)
            .filter(|id| state.sessions.contains_key(id));
        if request.method.as_str() == "POST" {
            let form: Settings = parse_body(&request.body);
            return state.post(page, cookie, &form);
        }
        let forgot = request.url.query() == Some("999");
        state.get_page(page, cookie, forgot)
    }
}

impl State {
    fn get_page(&mut self, page: &str, cookie: Option<String>, forgot: bool) -> ResponseTemplate {
        if let Some(status) = self.login_page_status.filter(|_| page == "login") {
            return ResponseTemplate::new(status);
        }
        // The restart happens here, and not when the button is pressed.
        if page == "restarting" {
            let logged_in = cookie.is_some_and(|id| self.sessions[&id].logged_in);
            if logged_in && self.restarts {
                self.uptime = "0:00:00:05";
                self.failing = 2;
                self.sessions.clear();
            }
            return html(
                r#"<title>Restarting</title><meta http-equiv="refresh"
                content="155; URL=/cgi-bin/home.ha"><h1>Restarting</h1>"#,
            );
        }
        let open = OPEN.contains(&page);
        if !open && !PROTECTED.contains(&page) && page != "login" {
            return ResponseTemplate::new(400);
        }
        // Any page starts a session, while there is room for one.
        let mut started = None;
        let id = match cookie {
            Some(id) => id,
            None if self.sessions.len() >= self.max_sessions => {
                if open {
                    return html(&self.render(page, None));
                }
                return html(
                    "<title>Login</title><p>You can not connect to the router's web pages as \
                             all web server sessions are in use. Restart the device.</p>",
                );
            }
            None => {
                self.next_id += 1;
                let id = format!("id{}", self.next_id);
                let session = Session {
                    wanted: page.to_owned(),
                    ..Session::default()
                };
                self.sessions.insert(id.clone(), session);
                let cookie = format!("SessionID={id}; Version=1; Discard; HttpOnly; Path=/");
                if !open {
                    return html(
                        "<h1>Access Code Required</h1><strong>Cookies must be enabled in your \
                                 browser to log in.</strong>",
                    )
                    .insert_header("Set-Cookie", cookie);
                }
                started = Some(cookie);
                id
            }
        };
        self.next_id += 1;
        let nonce = format!("nonce{}", self.next_id);
        let current = self.settings.get(page).cloned().unwrap_or_default();
        let session = self.sessions.get_mut(&id).unwrap();
        session.nonce.clone_from(&nonce);
        if !open && !session.logged_in {
            if page != "login" {
                page.clone_into(&mut session.wanted);
            }
            let notice = notice(session.flash.take());
            let (code, button) = if forgot {
                ("defpassword", "DefContinue")
            } else {
                ("password", "Continue")
            };
            return html(&format!(
                r#"<title>Login</title>{notice}<form method="post" action="/cgi-bin/login.ha">
                <input type="hidden" name="nonce" value="{nonce}">
                <input type="password" name="{code}" value="" maxlength="32">
                <input type="hidden" name="hash{code}">
                <input type="submit" name="{button}" value="Continue"></form>"#
            ));
        }
        if session.page != page {
            page.clone_into(&mut session.page);
            session.view = current;
        }
        let answer = html(&self.render(page, Some(&id)));
        match started {
            Some(cookie) => answer.insert_header("Set-Cookie", cookie),
            None => answer,
        }
    }

    fn post(&mut self, page: &str, cookie: Option<String>, form: &Settings) -> ResponseTemplate {
        let Some(id) = cookie else {
            return redirect("login");
        };
        let nonce = self.sessions[&id].nonce.clone();
        if form.get("nonce") != Some(&nonce) {
            return redirect("login");
        }
        if page == "login" {
            return self.log_in(&id, &nonce, form);
        }
        if !self.sessions[&id].logged_in && page != "diag" {
            return redirect("login");
        }
        match page {
            "diag" => {
                let host = form.get("WebAddress").cloned().unwrap_or_default();
                self.diag_polls_left = 1;
                self.diag_output = format!(
                    "PING {host}\n5 packets transmitted, 5 packets received, 0% packet loss\n\
                     round-trip min/avg/max = 1.0/2.0/3.0 ms\ntest done"
                );
                redirect("diag")
            }
            "services" => {
                let flash = if let Some(name) = form.keys().find_map(|k| k.strip_prefix("Remove_"))
                {
                    let id: u32 = name.parse().unwrap();
                    self.services.retain(|(service, _)| *service != id);
                    (false, "Changes saved")
                } else if form
                    .get("extMinPort")
                    .is_none_or(|port| port.parse::<u16>().is_err())
                {
                    (true, "Port must be 1-65535")
                } else {
                    self.services.push((self.next_id, form["Service"].clone()));
                    (false, "Changes saved")
                };
                self.flash(&id, flash);
                redirect("services")
            }
            "routerpasswd" => {
                let flash = if form.get("oldpassword") == Some(&self.code) {
                    self.code.clone_from(&form["newpassword"]);
                    (false, "Changes saved")
                } else {
                    (true, "The old access code is wrong")
                };
                self.flash(&id, flash);
                redirect("routerpasswd")
            }
            "reset" if self.reset_asks => redirect("restart"),
            "reset" if form.contains_key("Restart") => redirect("restarting"),
            "reset" => redirect("reset"),
            _ => self.post_settings(page, &id, form),
        }
    }

    fn post_settings(&mut self, page: &str, id: &str, form: &Settings) -> ResponseTemplate {
        if form.contains_key("Cancel") {
            return redirect("home");
        }
        let names: Vec<String> = self.settings[page].keys().cloned().collect();
        let mut submitted: Settings = names
            .iter()
            .filter_map(|name| Some((name.clone(), form.get(name)?.clone())))
            .collect();
        if page == "events" {
            let value = if form.contains_key("bbevent") {
                "on"
            } else {
                "off"
            };
            submitted.insert("bbevent".to_owned(), value.to_owned());
        }
        let session = self.sessions.get_mut(id).unwrap();
        if !form.contains_key("Save") {
            session.view.extend(submitted);
            return redirect(page);
        }
        self.saves += 1;
        if self.asks {
            return redirect("restart");
        }
        let refused = page == "syslog"
            && submitted["syslog"] == "on"
            && submitted.get("location").is_none_or(String::is_empty);
        if refused {
            // The gateway stores the pulldown anyway, but this session does not see it yet.
            session.flash = Some((true, "() is an invalid IP address.".to_owned()));
            let on = submitted["syslog"].clone();
            self.settings
                .get_mut(page)
                .unwrap()
                .insert("syslog".to_owned(), on);
            return redirect(page);
        }
        if self.refusing > 0 {
            self.refusing -= 1;
            session.flash = Some((true, "Please try again later.".to_owned()));
            return redirect(page);
        }
        if self.sends_to.is_none() {
            session.flash = Some((false, "Changes saved".to_owned()));
        }
        session.view.extend(submitted.clone());
        if !self.lies {
            self.settings.get_mut(page).unwrap().extend(submitted);
        }
        self.failing = self.failing_after_save;
        if self.locks_out_after_save {
            self.sessions.clear();
            self.max_sessions = 0;
        }
        redirect(self.sends_to.unwrap_or(page))
    }

    fn log_in(&mut self, id: &str, nonce: &str, form: &Settings) -> ResponseTemplate {
        self.login_attempts += 1;
        let matches =
            |code: &str, field: &str| form.get(field) == Some(&hex_md5(&format!("{code}{nonce}")));
        let good = if form.contains_key("DefContinue") {
            let good = matches(DEFAULT_CODE, "hashdefpassword");
            if good {
                DEFAULT_CODE.clone_into(&mut self.code);
                // The session that did this has to log in. Others were not studied.
                for session in self.sessions.values_mut() {
                    session.logged_in = false;
                }
                return redirect("routerpasswd");
            }
            good
        } else {
            matches(&self.code, "hashpassword")
        };
        let session = self.sessions.get_mut(id).unwrap();
        if good {
            session.logged_in = true;
            return redirect(&session.wanted.clone());
        }
        session.flash = Some((true, "The access code is not valid.".to_owned()));
        match self.wrong_code_status {
            Some(status) => ResponseTemplate::new(status),
            None => redirect("login"),
        }
    }

    fn flash(&mut self, id: &str, (error, text): (bool, &str)) {
        self.sessions.get_mut(id).unwrap().flash = Some((error, text.to_owned()));
    }

    fn render(&mut self, page: &str, id: Option<&str>) -> String {
        let (view, flash, nonce) = match id {
            Some(id) => {
                let session = self.sessions.get_mut(id).unwrap();
                (
                    session.view.clone(),
                    session.flash.take(),
                    session.nonce.clone(),
                )
            }
            None => (Settings::new(), None, String::new()),
        };
        let notice = notice(flash);
        let form = |inner: &str| {
            format!(
                r#"<form method="post" action="/cgi-bin/{page}.ha"><input type="hidden" name="nonce"
                value="{nonce}">{inner}</form>"#
            )
        };
        let save = r#"<input type="submit" name="Save" value="Save"><input type="submit" name="Cancel"
            value="Cancel">"#;
        let body = match page {
            "syslog" => {
                let on = view["syslog"] == "on";
                let disabled = if on { "" } else { r#"disabled="disabled""# };
                form(&format!(
                    r#"<select name="syslog" onchange="this.form.submit()">{}</select>
                    <input type="text" name="location" value="{}" maxlength="43" {disabled}>
                    <input type="text" name="port" value="{}" maxlength="5" {disabled}>
                    <select name="level" {disabled}>{}</select>{save}"#,
                    options(&["off", "on"], &view["syslog"]),
                    view["location"],
                    view["port"],
                    options(&["Error", "Notice"], &view["level"]),
                ))
            }
            "events" => {
                let checked = if view["bbevent"] == "on" {
                    r#"checked="checked""#
                } else {
                    ""
                };
                form(&format!(
                    r#"<input type="checkbox" name="bbevent" {checked}>{save}"#
                ))
            }
            "ippass" => form(&format!(
                r#"<select name="allocmode" onchange="this.form.submit()">{}</select>
                <select name="passmode" onchange="this.form.submit()" {}>{}</select>
                <input type="text" name="passmac" value="{}" maxlength="17" {}>{save}"#,
                options(&["normal", "passthrough"], &view["allocmode"]),
                if view["allocmode"] == "passthrough" {
                    ""
                } else {
                    "disabled"
                },
                options(&["dhcps-fcfs", "dhcps-fixed"], &view["passmode"]),
                view["passmac"],
                if view["passmode"] == "dhcps-fixed" {
                    ""
                } else {
                    "disabled"
                },
            )),
            "dosprotect" => form(&format!(
                r#"<select name="algsip">{}</select><select name="reflexive">{}</select>{save}"#,
                options(&["off", "on"], &view["algsip"]),
                options(&["off", "on"], &view["reflexive"]),
            )),
            "wconfig" => form(&format!(
                r#"<select name="wl80211on">{}</select><table><tr><th>Password Default: {WIFI_KEY}</th>
                <td><input type="text" name="key11" value="{}"></td></tr><tr><th>Guest password</th>
                <td><input type="text" name="unlisted" value="{WIFI_KEY}" disabled></td></tr></table>
                <div class="status-line"><div class="status-label">Password</div>
                <div class="status-value">{WIFI_KEY}</div></div>{save}"#,
                options(&["off", "on"], &view["wl80211on"]),
                view["key11"],
            )),
            "services" => {
                let mut rows = String::new();
                for (id, name) in &self.services {
                    rows += &format!(
                        r#"<tr><td>{name}</td><td>1 - 2</td><td><input type="submit" name="Remove_{id}"
                        value="Delete"></td></tr>"#
                    );
                }
                form(&format!(
                    r#"<h2>Service List</h2><table><tr><th>Name</th><th>Port</th><th>Delete</th></tr>
                    {rows}</table><h2>Service Entry</h2><input name="Service" maxlength="40">
                    <input name="extMinPort" maxlength="5"><input type="submit" name="Add" value="Add">"#
                ))
            }
            "routerpasswd" => form(
                r#"<input type="text" name="oldpassword" maxlength="32"><input type="text"
                name="newpassword" maxlength="32"><input type="submit" name="UseNew" value="Use">"#,
            ),
            "reset" => form(
                r#"<input type="submit" name="ResetConn" value="Reset Connection">
                <input type="submit" name="Restart" value="Restart">"#,
            ),
            "restart" => form(
                r#"<input type="submit" name="Continue" value="Continue">
                <input type="submit" name="Cancel" value="Cancel">"#,
            ),
            "diag" => {
                let refresh = if self.diag_polls_left > 0 {
                    self.diag_polls_left -= 1;
                    r#"<meta http-equiv="refresh" content="2; url=/cgi-bin/diag.ha">"#
                } else {
                    ""
                };
                let output = if refresh.is_empty() {
                    &self.diag_output
                } else {
                    ""
                };
                format!(
                    "{refresh}{}",
                    form(&format!(
                        r#"<input name="WebAddress" maxlength="63"><input type="radio" name="protopref"
                        value="IPv4" checked><input type="radio" name="protopref" value="IPv6">
                        <input type="submit" name="Ping" value="Ping"><textarea>{output}</textarea>"#
                    ))
                )
            }
            "sysinfo" => rows(&[
                ("Model Number", "BGW320-500"),
                ("Software Version", "6.40.4"),
                ("Time Since Last Reboot", self.uptime),
            ]),
            "broadbandstatistics" => format!(
                "<h2>Primary Broadband</h2>{}<h2>IPv4 Statistics</h2>{}",
                rows(&[
                    ("Broadband Connection", "Up"),
                    ("Broadband IPv4 Address", "192.0.2.7")
                ]),
                rows(&[("Receive Bytes", "1000"), ("Transmit Bytes", "2000")]),
            ),
            "lanstatistics" => format!(
                "<h1>Home Network Status</h1>{}<h2>LAN Ethernet Statistics</h2><table><tr><th></th>
                <th>Port 1</th></tr><tr><th>State</th><td>up</td></tr><tr><th>Transmit Speed</th>
                <td>100000000</td></tr></table>",
                rows(&[("DHCP Server", "On")]),
            ),
            "nattable" => rows(&[
                ("Total sessions available", "100"),
                ("Total sessions in use", "3"),
            ]),
            page if PROTECTED.contains(&page) => form(""),
            _ => String::new(),
        };
        format!("<title>{page}</title>{notice}<h1>{page}</h1>{body}<h2>Help</h2>")
    }
}

fn rows(rows: &[(&str, &str)]) -> String {
    let rows: String = rows
        .iter()
        .map(|(label, value)| format!("<tr><th>{label}</th><td>{value}\n</td></tr>"))
        .collect();
    format!("<table>{rows}</table>")
}

fn options(values: &[&str], selected: &str) -> String {
    values
        .iter()
        .map(|value| {
            let mark = if *value == selected {
                r#" selected="selected""#
            } else {
                ""
            };
            format!(r#"<option value="{value}"{mark}>{value}</option>"#)
        })
        .collect()
}

fn notice(flash: Option<(bool, String)>) -> String {
    match flash {
        None => String::new(),
        Some((error, text)) => {
            let icon = if error {
                r#"<img id="error-message-icon">"#
            } else {
                ""
            };
            format!(
                r#"<div id="error-message">{icon}<div id="error-message-text">{text}</div></div>"#
            )
        }
    }
}

fn html(body: &str) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_raw(body.to_owned(), "text/html")
}

fn redirect(page: &str) -> ResponseTemplate {
    ResponseTemplate::new(302)
        .insert_header("Location", format!("/cgi-bin/{page}.ha"))
        .set_body_raw("<html></html>", "text/html")
}

fn parse_body(body: &[u8]) -> Settings {
    form_urlencoded::parse(body)
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect()
}

fn hex_md5(text: &str) -> String {
    use md5::{Digest, Md5};
    Md5::digest(text.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
