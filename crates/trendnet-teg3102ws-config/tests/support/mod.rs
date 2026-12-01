//! A switch that behaves like the real one, as far as it is known.
//!
//! What it does by default is what was seen on the real switch, or what the code of its web page expects. What
//! is only a guess has a knob, and a comment that says so. `docs/switch-analysis.md` has the details.
//!
//! It is a small HTTP server of its own, so that it can also hang up, or not answer.

#![allow(dead_code)]

pub mod firmware;
pub mod made_up;
pub mod tool;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use firmware::{Firmware, parse_multipart};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest};
use tokio::net::{TcpListener, TcpStream};
use trendnet_teg3102ws_config::clock::{parse_time, utc};
use trendnet_teg3102ws_config::{Login, Password, Route, Store, Switch, Timing};

pub const USER: &str = "admin";
pub const PASSWORD: &str = "made-up-pass-1";
/// The one that the switch has with the settings of the factory.
pub const FACTORY_PASSWORD: &str = "made-up-factory-pass";
/// Must never show up in any output.
pub const SERIAL: &str = "MADEUPSERIAL01";
pub const CHECK_CODE: &str = "made-up-check-code";
pub const COMMUNITY: &str = "made-up-community";
pub const SWITCH_MAC: &str = "78:2d:7e:00:00:01";
pub const OTHER_SWITCH_MAC: &str = "78:2d:7e:00:00:02";

/// The address that the switch can move to.
pub const SECOND_ADDRESS: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

/// 1 January 2000, where a clock starts that nobody set.
pub const YEAR_2000: u64 = 946_684_800;

/// A clock that changes by more seconds than this jumps.
const JUMP: u64 = 300;

/// Where files are sent to.
const CGI: &str = "/cgi-bin/data.cgi?";

/// The path of the model file, which needs no login.
const MODEL_FILE: &str = "/static/js/module_name.js";

pub fn nest_mac(number: u8) -> String {
    format!("b8:7b:d4:00:00:{number:02x}")
}

/// A request, as it was received.
#[derive(Debug, Clone, PartialEq)]
pub struct Received {
    pub method: String,
    pub path: String,
    pub body: Value,
    /// The body of requests about files, with its type.
    pub raw: Option<(String, Vec<u8>)>,
    pub token: Option<String>,
}

impl Received {
    pub fn line(&self) -> String {
        format!("{} {}", self.method, self.path)
    }

    /// Whether this does something, other than beginning and ending sessions or looking at the network.
    pub fn changes(&self) -> bool {
        let harmless = [
            "/api/system/login",
            "/api/system/logout",
            "/api/token_refresh",
            "/api/diagnostic/ping",
            "/api/diagnostic/trace_route",
        ];
        let acts = ["cablediag", "config/backup"]
            .iter()
            .any(|word| self.path.contains(word));
        (self.method != "GET" && !harmless.contains(&self.path.as_str())) || acts
    }
}

/// What a request is answered with.
enum Reply {
    Json(u16, Value),
    Text(u16, String),
    Bytes(Vec<u8>),
    Redirect(String),
    /// The connection ends without an answer.
    HangUp,
    /// Nothing happens.
    Silence,
    /// The same, later.
    After(Duration, Box<Self>),
}

/// What a job does when it is done.
#[derive(Clone)]
enum Outcome {
    Eee { port: u64, enable: bool },
    Jumbo { size: Value },
    Cable,
}

#[derive(Clone)]
struct PendingJob {
    /// How often the result is asked for before it is there, after the job is done.
    polls_left: u32,
    outcome: Outcome,
    /// When the switch gets to it, whether somebody asks or not.
    due: Instant,
    done: bool,
}

#[derive(Clone)]
struct Link {
    /// As the API names it. `Disabled` is no link.
    speed: String,
    /// For how many looks at the ports the link is down.
    down_for: u32,
}

/// The settings, by the path that they are read at.
pub type Settings = BTreeMap<String, Value>;

pub struct State {
    pub running: Settings,
    pub saved: Settings,
    pub password: String,
    saved_password: String,
    links: BTreeMap<String, Link>,
    /// Address and port.
    pub macs: Vec<(String, String)>,
    counters: BTreeMap<u64, u64>,
    tokens: BTreeMap<String, Option<Instant>>,
    /// Whether a login is worth anything.
    sessions_last: bool,
    next_token: u32,
    wrong_tries: u32,
    pub locked: bool,
    jobs: BTreeMap<String, PendingJob>,
    started: Instant,
    /// Seconds that the switch was up when the test began.
    pub uptime_base: u64,
    /// What the clock showed, in seconds since 1970, and when that was.
    clock: (u64, Instant),
    /// What it showed when the settings were last saved. It goes back to that at each start.
    saved_clock: u64,
    /// The address that the switch has now.
    pub address: IpAddr,
    stale: BTreeMap<String, (Value, u32)>,
    /// Requests that are not answered because the switch restarts.
    down_looks: u32,

    /// The firmware, with its own knobs.
    pub firmware: Firmware,
    /// Something else in the log.
    pub log_message: Option<String>,

    // Knobs.
    pub mac: String,
    pub model: String,
    /// What is in the file that tells the model.
    pub model_file: Option<String>,
    /// What the login answers for the length of the session, in seconds.
    pub timeout: Value,
    pub default_password: bool,
    /// The HTTP status of refusals. The web page only looks at the error code if it is not a success.
    pub refusal_status: u16,
    /// How often the flash was packed. The real one is never packed into the same bytes twice.
    pub backups: u8,
    /// The flash is packed in an unknown way.
    pub strange_backups: bool,
    /// The same for wrong passwords. A guess.
    pub wrong_password_status: u16,
    /// Answers changes at these paths with success, and ignores them.
    pub lies: BTreeSet<String>,
    /// Refuses changes at these paths with an error code.
    pub refuses: BTreeMap<String, i64>,
    /// Answers requests at these paths with HTTP status 403, as for a user who may not do this.
    pub forbids: BTreeSet<String>,
    /// Makes this many changes and hangs up instead of answering.
    pub loses_answers: u32,
    /// Sends the browser elsewhere when it logs in.
    pub redirects_login: Option<String>,
    /// Answers this many `GET`s of the API with HTTP status 503.
    pub failing_reads: u32,
    /// Does not answer this many requests of the API.
    pub silent: u32,
    /// Does not answer at all.
    pub dead: bool,
    /// Changes another setting as well when one is changed, once. A path, a port or nothing, a name and a value.
    pub collateral: Option<(String, String, String, Value)>,
    /// How often the result of a job is asked for before it is there.
    pub job_polls: u32,
    /// How long the switch takes to do a job.
    pub job_time: Duration,
    /// The error code of jobs. They change nothing then.
    pub job_error: Option<i64>,
    /// The error code of jobs while they are running. The web page expects that for EEE.
    pub job_error_at_first: Option<i64>,
    /// Whether a missing file is answered with the web page, and success. A guess.
    pub missing_file_is_page: bool,
    /// Whether the answer to a job names no file.
    pub job_without_file: bool,
    /// Whether the results of jobs are refused like without a session. A guess.
    pub files_need_more: bool,
    /// For how many looks a port is down after its link was reset.
    pub reset_looks: u32,
    /// Ports that stay down once their link was reset.
    pub stays_down: BTreeSet<String>,
    /// Ports whose devices are gone after a reset, and are seen at another port. A Nest unit that uses its
    /// radio looks like this.
    pub moves_to: BTreeMap<String, String>,
    /// Keeps showing old settings for this many reads after a change.
    pub stale_reads: u32,
    /// Locks logins after a change.
    pub locks_after_change: bool,
    /// Ends all sessions after a change, as setting the clock may do. A guess.
    pub ends_sessions_after_change: bool,
    /// Ends all sessions when the clock jumps, as their tokens have a time at which they expire. A guess.
    pub ends_sessions_at_clock_jump: bool,
    /// No session lasts for longer than a login once the clock jumped. A guess.
    pub no_sessions_after_clock_jump: bool,
    /// Answers success to a new time, makes the settings that come with it, and leaves the clock alone. A guess.
    pub ignores_time: bool,
    /// Forgets the zone that comes with a new time. A guess.
    pub ignores_zone: bool,
    /// Whether a cable test makes the switch restart, like the real one did.
    pub cable_test_crashes: bool,
    /// Makes this many changes, ends all sessions, and answers as if there had not been one. A guess.
    pub unauthorized_changes: u32,
    /// What the next logins are answered with: an HTTP status, and an error code if there is one. A guess.
    pub login_answers: VecDeque<(u16, Option<i64>)>,
    /// Paths whose contents have another name than the web page expects.
    pub odd_names: BTreeSet<String>,
    /// Whether nothing is told about fiber modules.
    pub no_sfp: bool,
    /// A port that is down at two of three looks, and how often it was looked at.
    pub flaps: Option<(String, u32)>,
    /// Requests that are not answered after a restart.
    pub restart_looks: u32,
    /// Whether a restart happens at all.
    pub restarts: bool,
    /// Whether the change of the address is answered. It was seen not to be.
    pub answers_move: bool,
    /// Whether the address is taken.
    pub moves: bool,
    /// Whether a mask and a router are taken later than the answer says.
    pub moves_later: Option<(Instant, Value)>,
    /// How long that takes.
    pub move_time: Duration,
    /// The largest number of entries in a request. A guess.
    pub largest_array: usize,
    /// Frames with errors that are added at each look.
    pub errors_per_look: BTreeMap<u64, u64>,
    /// Whether the accounts can be changed, as opposed to being ignored.
    pub takes_password: bool,
    pub errors: BTreeMap<u64, u64>,

    // Records.
    pub received: Vec<Received>,
    pub logins: u32,
    pub saves: u32,
    /// Somebody asked for a factory reset.
    pub erased: bool,
}

#[derive(Clone)]
pub struct FakeSwitch {
    state: Arc<Mutex<State>>,
    port: u16,
}

fn port_names() -> Vec<String> {
    (1..=10)
        .map(|port| port.to_string())
        .chain((1..=8).map(|trunk| format!("t{trunk}")))
        .collect()
}

fn default_settings() -> Settings {
    let ports: Vec<_> = port_names()
        .iter()
        .map(|name| {
            let mut port = json!({
                "portID": name, "enable": true, "description": "", "linkSpeedConf": "Auto",
                "flowControl": false, "isolation": false, "pvid": 1, "802_1p": 0, "tagged_vlans": "",
                "untagged_vlans": "1", "acceptFrameType": "acceptAll", "ingressFilter": false, "mtu": 1522,
                "eapPassthrough": false,
            });
            if !name.starts_with('t') {
                port["portSecMaxCount"] = json!(0);
            }
            port
        })
        .collect();
    let eee: Vec<_> = (1..=8)
        .map(|port| json!({"portNo": port, "enable": false}))
        .collect();
    let storm: Vec<_> = (1..=10)
        .map(|port| {
            json!({"portNo": port, "broadcast": 0, "unknownMulticast": 0, "unknownUnicast": 0})
        })
        .collect();
    let spanning = |id: &str| -> Vec<Value> {
        port_names()
            .iter()
            .map(|name| {
                json!({ id: name, "priority": 128, "pathCost": 1, "edgePortConf": "Yes", "p2PMacConf": "Auto" })
            })
            .collect()
    };
    let lag: Vec<_> = (1..=8)
        .map(|id| json!({"lagID": id, "mode": 0, "memberPorts": "", "activePorts": ""}))
        .collect();
    let trust: Vec<_> = port_names()
        .iter()
        .map(|name| json!({"portID": name, "State": "trusted", "Action": "forward"}))
        .collect();
    let off = || json!({"enable": false});
    [
        (
            "/system/settings",
            json!({"deviceName": "fake-switch", "systemDescription": "TRENDnet TEG-3102WS",
                "systemLocation": "Default Location", "systemContact": "Default Contact"}),
        ),
        ("/ports", ports.into()),
        ("/ports/eee", eee.into()),
        (
            "/stp",
            json!({"enable": true, "protocol": "rstp", "globalStpSettings": {"priority": 4096,
                "forwardDelay": 15, "maximumAge": 20, "txHoldCount": 6, "helloTime": 2,
                "configurationName": "region", "configurationRev": 0}}),
        ),
        ("/stp/rstp", spanning("portID").into()),
        ("/stp/cist", spanning("portID").into()),
        ("/lbd", off()),
        (
            "/igmp",
            json!({"enable": false, "version": 2, "mode": "MAC", "reportSuppression": 5, "vlan": [
                {"vlanID": 1, "enable": false, "fastLeave": false, "querierState": false, "queryInterval": 125,
                    "querierStatus": "Non-Querier", "querierIP": "0", "routerDynamicList": "1,3",
                    "groupList": [{"groupIpAddr": "224.0.0.251", "groupMember": "1,3"}]}],
                "port": [{"portID": 1, "fastLeave": false}]}),
        ),
        ("/multicastfilter", off()),
        ("/ports/stormcontrol", storm.into()),
        ("/system/settings/dos", off()),
        (
            "/lldp",
            json!({"enable": false, "transmitInterval": 30, "holdtime": 4, "reinitDelay": 2,
                "transmitDelay": 2, "version": 2}),
        ),
        (
            "/system/settings/session/cli",
            json!({"timeout": 5, "telnetEnable": false, "sshEnable": false}),
        ),
        (
            "/system/settings/session/web",
            json!({"timeout": 5, "httpEnable": true, "httpsEnable": false}),
        ),
        ("/system/settings/jumboframe", json!({"frameSize": 1522})),
        ("/macaddr", json!({"agingTime": 300})),
        (
            "/system/settings/qos",
            json!({"enable": false, "scheduleMethod": "Strict Priority", "trustMode": "802.1p",
                "wrrWeight": []}),
        ),
        (
            "/system/settings/qos/cos",
            (0..8)
                .map(|cos| json!({"cosID": cos, "queueID": cos + 1}))
                .collect::<Vec<_>>()
                .into(),
        ),
        (
            "/system/settings/qos/dscp",
            (0..64)
                .map(|dscp| json!({"dscpID": dscp, "queueID": dscp / 8 + 1}))
                .collect::<Vec<_>>()
                .into(),
        ),
        (
            "/system/settings/qos/ports",
            (1..=10)
                .map(|port| json!({"portID": port, "cosValue": 0, "trustEnable": false}))
                .collect::<Vec<_>>()
                .into(),
        ),
        (
            "/ports/ratelimit",
            (1..=10)
                .map(|port| json!({"portNo": port, "txLimit_kbps": 0, "rxLimit_kbps": 0}))
                .collect::<Vec<_>>()
                .into(),
        ),
        (
            "/system/settings/route",
            json!([
                {"dstIP": "0.0.0.0", "submask": "0.0.0.0", "gatewayIP": "192.0.2.1", "vlanID": 1,
                    "protocol": "Static"},
                {"dstIP": "198.51.100.0", "submask": "255.255.255.0", "gatewayIP": "192.0.2.2", "vlanID": 1,
                    "protocol": "Connected"},
            ]),
        ),
        (
            "/mirroring",
            json!([{"id": 1, "destPort": 0, "ingressState": false, "sessionState": false, "srcRxPorts": "",
                "srcTxPorts": ""}]),
        ),
        (
            "/system/settings/dhcpsnp",
            json!({"enable": false, "macVerify": true, "vlan": [{"vlanID": 1, "enable": false}]}),
        ),
        ("/system/settings/dhcpsnp/trustports", trust.into()),
        (
            "/system/settings/mgmtinterface",
            json!({"vlanID": 1, "configuration": "static", "IP": "127.0.0.1", "submask": "255.0.0.0",
                "defaultGateway": "", "dns1IP": "0.0.0.0", "dns2IP": "0.0.0.0", "dnsSuffix": "",
                "uplinkPort": "0", "dhcpOption43": ""}),
        ),
        (
            "/system/settings/time",
            // Without the time, which is put in when it is read.
            json!({"daylightSavingEnable": false, "daylightSavingEndTime": "", "daylightSavingStartTime": "",
                "manualTime": "", "sntpEnable": false, "sntpPort": 0, "sntpPort2": 0, "sntpServer": "",
                "sntpServer2": "", "sntpTimeZone": "+00:00", "timezone_idx": 0, "timezone_state": 0}),
        ),
        (
            "/system/settings/log",
            json!({"enable": true, "ramLogParas": "INFO", "flashLogParas": "NOTICE", "remoteParas": []}),
        ),
        (
            "/system/settings/snmp",
            json!({"enable": false, "engineID": "00", "community": COMMUNITY}),
        ),
        ("/lag", json!({"systemPriority": 32768, "portTrunkings": lag, "portTimeout": []})),
        (
            "/customize_vlan",
            json!([{"vlanID": 1, "vlanName": "default", "tagged_ports": "", "untagged_ports": "1-10"}]),
        ),
        (
            "/system/settings/account",
            json!([{"userName": USER, "privilegeType": "Admin"}]),
        ),
    ]
    .into_iter()
    .map(|(path, value)| (path.to_owned(), value))
    .collect()
}

/// The settings of the factory, as far as they differ from those of the fake.
fn factory_settings() -> Settings {
    let mut settings = default_settings();
    settings.get_mut("/stp").unwrap()["enable"] = json!(false);
    settings.get_mut("/system/settings").unwrap()["deviceName"] = json!("TEG-3102WS");
    for (path, name, value) in [
        ("/ports/eee", "enable", json!(true)),
        ("/stp/rstp", "pathCost", json!(20_000)),
        ("/stp/rstp", "edgePortConf", json!("No")),
    ] {
        let entries = settings.get_mut(path).unwrap().as_array_mut().unwrap();
        for entry in entries {
            entry[name] = value.clone();
        }
    }
    settings
}

/// The name that contents have in an answer.
fn key_of(path: &str) -> &'static str {
    match path {
        "/system/settings" => "systemConfs",
        "/ports" => "portConfs",
        "/ports/eee" => "portEeeConfs",
        "/stp" => "stpConfs",
        "/stp/rstp" => "rstpPortConfs",
        "/stp/cist" => "cistPortConfs",
        "/lbd" => "lbdConfs",
        "/igmp" => "igmpConfs",
        "/multicastfilter" => "mcastFilterConfs",
        "/ports/stormcontrol" => "stormCtrlConfs",
        "/system/settings/dos" => "dosConfs",
        "/lldp" => "lldpGlobalConfs",
        "/system/settings/session/cli" | "/system/settings/session/web" => "webConfs",
        "/system/settings/jumboframe" => "jumboFrameConfs",
        "/macaddr" => "macaddrConfs",
        "/system/settings/qos" => "qosConfs",
        "/system/settings/dhcpsnp" => "dhcpsnpConfs",
        "/system/settings/dhcpsnp/trustports" => "portStatus",
        "/system/settings/mgmtinterface" => "mgmtInterface",
        "/system/settings/time" => "timeConfs",
        "/system/settings/log" => "LogSettings",
        "/system/settings/snmp" => "snmpGlobalConfs",
        "/lag" => "lagConfs",
        "/customize_vlan" => "vlanConfs",
        "/system/settings/account" => "accountConfs",
        "/system/settings/qos/cos" => "qosCoSConfs",
        "/system/settings/qos/dscp" => "qosDSCPConfs",
        "/system/settings/qos/ports" => "qosPortConfs",
        "/ports/ratelimit" => "portRateLimitConfs",
        "/system/settings/route" => "routeConfs",
        "/mirroring" => "mirrorConfs",
        _ => "unknown",
    }
}

impl State {
    fn new() -> Self {
        let settings = default_settings();
        let link = |speed: &str| Link {
            speed: speed.to_owned(),
            down_for: 0,
        };
        let links = port_names()
            .into_iter()
            .map(|name| {
                let speed = match name.as_str() {
                    "1" | "2" | "3" | "4" => "1G",
                    "8" => "2_5G",
                    "9" => "10G",
                    _ => "Disabled",
                };
                (name, link(speed))
            })
            .collect();
        let macs = (1..=4)
            .map(|number| (nest_mac(number), number.to_string()))
            .chain([
                // This computer, through the loopback interface.
                ("00:00:00:00:00:00".to_owned(), "8".to_owned()),
                (OTHER_SWITCH_MAC.to_owned(), "9".to_owned()),
            ])
            .collect();
        Self {
            running: settings.clone(),
            saved: settings,
            password: PASSWORD.to_owned(),
            saved_password: PASSWORD.to_owned(),
            links,
            macs,
            counters: BTreeMap::new(),
            tokens: BTreeMap::new(),
            sessions_last: true,
            next_token: 0,
            wrong_tries: 0,
            locked: false,
            jobs: BTreeMap::new(),
            started: Instant::now(),
            uptime_base: 100_000,
            clock: (YEAR_2000 + 100_000, Instant::now()),
            saved_clock: YEAR_2000 + 90_000,
            address: Ipv4Addr::LOCALHOST.into(),
            stale: BTreeMap::new(),
            down_looks: 0,
            firmware: Firmware::new(),
            log_message: None,
            mac: SWITCH_MAC.to_owned(),
            model: "TEG-3102WS".to_owned(),
            model_file: Some("{'modelName':'TEG-3102WS'}\n".to_owned()),
            timeout: json!(300),
            default_password: false,
            refusal_status: 400,
            backups: 0,
            strange_backups: false,
            wrong_password_status: 401,
            lies: BTreeSet::new(),
            refuses: BTreeMap::new(),
            forbids: BTreeSet::new(),
            loses_answers: 0,
            redirects_login: None,
            failing_reads: 0,
            silent: 0,
            dead: false,
            collateral: None,
            job_polls: 1,
            job_time: Duration::ZERO,
            job_error: None,
            job_error_at_first: None,
            missing_file_is_page: true,
            job_without_file: false,
            files_need_more: false,
            reset_looks: 2,
            stays_down: BTreeSet::new(),
            moves_to: BTreeMap::new(),
            stale_reads: 0,
            locks_after_change: false,
            ends_sessions_after_change: false,
            ends_sessions_at_clock_jump: false,
            no_sessions_after_clock_jump: false,
            ignores_time: false,
            ignores_zone: false,
            cable_test_crashes: false,
            unauthorized_changes: 0,
            login_answers: VecDeque::new(),
            odd_names: BTreeSet::new(),
            no_sfp: false,
            flaps: None,
            restart_looks: 3,
            restarts: true,
            answers_move: false,
            moves: true,
            moves_later: None,
            move_time: Duration::ZERO,
            largest_array: 8,
            errors_per_look: BTreeMap::new(),
            takes_password: true,
            errors: BTreeMap::new(),
            received: Vec::new(),
            logins: 0,
            saves: 0,
            erased: false,
        }
    }

    /// A value of a running setting. `port` is the entry of a list.
    pub fn get(&self, path: &str, port: &str, name: &str) -> Value {
        find(&self.running[path], port)
            .and_then(|entry| entry.get(name))
            .cloned()
            .unwrap_or_default()
    }

    /// Changes a running setting, as somebody else would.
    pub fn set(&mut self, path: &str, port: &str, name: &str, value: Value) {
        let entry = find_mut(self.running.get_mut(path).unwrap(), port).unwrap();
        entry[name] = value;
    }

    /// The requests that do something, other than beginning and ending sessions.
    pub fn changes(&self) -> Vec<Received> {
        self.received
            .iter()
            .filter(|received| received.changes())
            .cloned()
            .collect()
    }

    /// The same, as short texts.
    pub fn change_lines(&self) -> Vec<String> {
        self.changes()
            .iter()
            .map(|received| match &received.body {
                Value::Null => received.line(),
                body => format!("{} {body}", received.line()),
            })
            .collect()
    }

    /// Ends all sessions, as happens after a while.
    pub fn expire_sessions(&mut self) {
        self.tokens.clear();
    }

    /// Ends the link of a port.
    pub fn pull_cable(&mut self, port: &str) {
        self.links.get_mut(port).unwrap().speed = "Disabled".to_owned();
    }

    /// Somebody turns on a device at a port.
    pub fn plug_in(&mut self, port: &str, speed: &str) {
        self.links.get_mut(port).unwrap().speed = speed.to_owned();
    }

    /// Moves a device to another port, as when a Nest unit goes over to its radio.
    pub fn move_device(&mut self, mac: &str, port: &str) {
        for entry in &mut self.macs {
            if entry.0 == mac {
                entry.1 = port.to_owned();
            }
        }
    }

    /// The switch gets to its jobs.
    pub fn finish_jobs(&mut self) {
        for job in self.jobs.values_mut() {
            job.due = Instant::now();
        }
        self.job_time = Duration::ZERO;
        self.pass_time();
    }

    /// Does what the switch does by itself after a while.
    fn pass_time(&mut self) {
        if self.firmware.pass_time() {
            self.power_cycle();
            self.down_looks = self.restart_looks;
        }
        let now = Instant::now();
        let due: Vec<_> = self
            .jobs
            .iter()
            .filter(|(_, job)| !job.done && now >= job.due)
            .map(|(file, job)| (file.clone(), job.outcome.clone()))
            .collect();
        for (file, outcome) in due {
            self.jobs.get_mut(&file).unwrap().done = true;
            if self.job_error.is_none() {
                self.finish(&outcome);
            }
        }
        if self.moves_later.as_ref().is_some_and(|(at, _)| now >= *at) {
            let (_, body) = self.moves_later.take().unwrap();
            let interface = self
                .running
                .get_mut("/system/settings/mgmtinterface")
                .unwrap();
            merge(interface, body.as_object().unwrap());
        }
    }

    /// As if so many seconds passed, in which the switch went on running.
    pub fn let_pass(&mut self, seconds: u64) {
        self.uptime_base += seconds;
        self.clock.0 += seconds;
    }

    /// What was not saved is gone.
    pub fn power_cycle(&mut self) {
        self.running = self.saved.clone();
        self.password = self.saved_password.clone();
        self.tokens.clear();
        self.locked = false;
        self.wrong_tries = 0;
        self.started = Instant::now();
        self.uptime_base = 0;
        self.clock = (self.saved_clock, Instant::now());
        self.counters.clear();
        self.errors.clear();
        self.jobs.clear();
        self.firmware.start();
        self.use_settings();
    }

    /// What an older version makes of the settings that a newer one saved.
    fn use_settings(&mut self) {
        let older = self.firmware.older.clone();
        let is_lost = older.loses_settings && self.firmware.is_old();
        if older.moves {
            self.address = match is_lost {
                true => SECOND_ADDRESS.into(),
                false => Ipv4Addr::LOCALHOST.into(),
            };
        }
        if older.forgets_password {
            self.default_password = is_lost;
        }
        if !is_lost {
            return;
        }
        self.running = factory_settings();
        if older.forgets_password {
            self.password = FACTORY_PASSWORD.to_owned();
        }
        if older.moves {
            let ip = json!(SECOND_ADDRESS.to_string());
            self.set("/system/settings/mgmtinterface", "", "IP", ip);
        }
        if older.resets_saved {
            self.saved = self.running.clone();
        }
    }

    /// Somebody changes something on the web page, which then saves everything.
    pub fn web_page_saves(&mut self) {
        self.saved = self.running.clone();
        self.saved_password = self.password.clone();
        self.saved_clock = self.clock();
    }

    fn uptime(&self) -> u64 {
        self.uptime_base + self.started.elapsed().as_secs()
    }

    /// What the clock shows, in seconds since 1970.
    pub fn clock(&self) -> u64 {
        self.clock.0 + self.clock.1.elapsed().as_secs()
    }

    /// Sets the clock, as somebody else would.
    pub fn set_clock(&mut self, unix_time: u64) {
        let old = self.clock();
        self.clock = (unix_time, Instant::now());
        if unix_time.abs_diff(old) > JUMP {
            if self.ends_sessions_at_clock_jump || self.no_sessions_after_clock_jump {
                self.tokens.clear();
            }
            self.sessions_last &= !self.no_sessions_after_clock_jump;
        }
    }

    /// The clock in the zone that is set, as the area `time` shows it.
    fn time_text(&self) -> String {
        let zone = self.get("/system/settings/time", "", "sntpTimeZone");
        let zone = zone.as_str().unwrap();
        // The same time of day in UTC, less the zone that it is said to be in.
        let local = parse_time(&format!("1970-01-02T00:00:00{zone}")).unwrap();
        let local = self.clock() + 86400 - local;
        format!("{}{zone}", utc(local).replace(' ', "T"))
    }

    /// The clock as the status shows it.
    fn date_text(&self) -> String {
        let time = utc(self.clock());
        let (date, time) = time.split_once(' ').unwrap();
        let month = date[5..7].parse::<usize>().unwrap() - 1;
        let months = "JanFebMarAprMayJunJulAugSepOctNovDec";
        let days = "ThuFriSatSunMonTueWed";
        let day = (self.clock() / 86400 % 7) as usize;
        format!(
            "{} {} {} {} {time} (UTC +00:00 )",
            &days[day * 3..][..3],
            &months[month * 3..][..3],
            &date[8..],
            &date[..4]
        )
    }

    fn handle(&mut self, request: Received, local: IpAddr) -> Reply {
        if self.dead || local != self.address {
            return Reply::HangUp;
        }
        if self.down_looks > 0 {
            self.down_looks -= 1;
            return Reply::HangUp;
        }
        self.pass_time();
        self.received.push(request.clone());
        if request.path == MODEL_FILE {
            return match &self.model_file {
                Some(text) => Reply::Text(200, text.clone()),
                None => Reply::Text(404, "<html>not found</html>".to_owned()),
            };
        }
        if self.firmware.stalls && self.firmware.is_writing() {
            return Reply::HangUp;
        }
        if let Some(query) = request.path.strip_prefix(CGI) {
            return self.cgi(&request, query);
        }
        let Some(path) = request.path.strip_prefix("/api") else {
            return self.file(&request);
        };
        if self.silent > 0 {
            self.silent -= 1;
            return Reply::Silence;
        }
        if path == "/system/login" {
            if let Some(elsewhere) = &self.redirects_login {
                return Reply::Redirect(elsewhere.clone());
            }
            return self.login(&request);
        }
        if !self.knows(&request) {
            return Reply::Text(401, String::new());
        }
        if self.forbids.contains(path) {
            return Reply::Text(403, String::new());
        }
        if request.method == "GET" {
            if self.failing_reads > 0 {
                self.failing_reads -= 1;
                return Reply::Text(503, "busy".to_owned());
            }
            let delay = self.firmware.delay(path);
            let asks_about_writes = path == "/system/firmware/upgrade_status";
            let reply = match self.firmware.upgrade_status_fails {
                _ if asks_about_writes && self.firmware.upgrade_status_hangs_up => Reply::HangUp,
                Some(status) if asks_about_writes => Reply::Text(status, "busy".to_owned()),
                _ => self.read(path),
            };
            return match delay {
                Some(delay) => Reply::After(delay, Box::new(reply)),
                None => reply,
            };
        }
        self.write(&request, path)
    }

    /// Whether a request has a session.
    fn knows(&self, request: &Received) -> bool {
        request
            .token
            .as_ref()
            .and_then(|token| self.tokens.get(token))
            .is_some_and(|expires| expires.is_none_or(|at| Instant::now() < at))
    }

    /// Requests about files.
    fn cgi(&mut self, request: &Received, query: &str) -> Reply {
        if !self.knows(request) {
            return Reply::Text(401, String::new());
        }
        let contents = match (request.method.as_str(), query) {
            ("GET", "upload_status") if self.firmware.tells() => self.firmware.upload_status(),
            ("POST", "image_upload") => {
                if self.firmware.upload_unauthorized {
                    self.tokens.clear();
                    return Reply::Text(401, String::new());
                }
                let parts = request
                    .raw
                    .as_ref()
                    .and_then(|(kind, body)| parse_multipart(kind, body));
                if self.firmware.session_ends_in_upload {
                    self.tokens.clear();
                }
                self.firmware.upload(parts)
            }
            ("POST", "image_check") => self.firmware.check(),
            ("POST", "cancel_proc") => self.firmware.cancel_upload(),
            ("POST", "cancel_upgrade_prepare") => self.firmware.cancel_prepare(),
            (method, query) => {
                if (method, query) != ("GET", "upload_status") {
                    let what = format!("an unknown request: {}", request.line());
                    self.firmware.harm.push(what);
                }
                // Yes, as if it were a success.
                json!({"errCode": 0, "message": "Query not exist"})
            }
        };
        Reply::Json(200, json!({ "cgi_res": contents }))
    }

    fn refuse(&self, code: i64) -> Reply {
        let body = json!({"restful_res": {"errCode": code, "message": "refused by the fake"}});
        Reply::Json(self.refusal_status, body)
    }

    fn ok(contents: Value) -> Reply {
        let mut contents = contents;
        contents["errCode"] = json!(0);
        contents["message"] = json!("OK");
        Reply::Json(200, json!({ "restful_res": contents }))
    }

    fn login(&mut self, request: &Received) -> Reply {
        self.logins += 1;
        let wrong = |status: u16, code: i64| {
            let body = json!({"restful_res": {"errCode": code, "message": "no"}});
            Reply::Json(status, body)
        };
        if let Some((status, code)) = self.login_answers.pop_front() {
            return match code {
                Some(code) => wrong(status, code),
                None => Reply::Text(status, String::new()),
            };
        }
        if self.locked {
            return wrong(self.wrong_password_status, 2606);
        }
        let body = &request.body;
        if body["user"] != USER || body["password"] != self.password.as_str() {
            self.wrong_tries += 1;
            self.locked = self.wrong_tries >= 5;
            return wrong(self.wrong_password_status, 2603);
        }
        self.wrong_tries = 0;
        Self::ok(json!({
            "token": self.issue_token(), "utctimestamp": self.clock(), "timeout": self.timeout,
            "forceChangePassword": u8::from(self.default_password),
        }))
    }

    fn issue_token(&mut self) -> String {
        self.next_token += 1;
        let token = format!("made-up-token-{}", self.next_token);
        let lifetime = self.timeout.as_u64().filter(|seconds| *seconds > 0);
        let expires = lifetime.map(|seconds| Instant::now() + Duration::from_secs(seconds));
        if self.sessions_last {
            self.tokens.insert(token.clone(), expires);
        }
        token
    }

    /// Files that the switch made, and the web page for everything else.
    fn file(&mut self, request: &Received) -> Reply {
        let missing = if self.missing_file_is_page {
            Reply::Text(200, "<!doctype html><title>switch</title>".to_owned())
        } else {
            Reply::Text(404, String::new())
        };
        let valid = request
            .token
            .as_ref()
            .is_some_and(|token| self.tokens.contains_key(token));
        if !valid {
            return Reply::Text(401, String::new());
        }
        if request.path == "/tmp/Config.conf" {
            self.backups += 1;
            let saved = serde_json::to_string(&self.saved).unwrap();
            let password = self.saved_password.clone();
            return Reply::Bytes(match self.strange_backups {
                true => format!("{}{saved}{password}", self.backups).into_bytes(),
                false => pack(
                    self.backups,
                    &[("settings", &saved), ("password", &password)],
                ),
            });
        }
        if self.files_need_more {
            return Reply::Text(401, String::new());
        }
        let Some(job) = self.jobs.get_mut(&request.path) else {
            return missing;
        };
        if !job.done || job.polls_left > 0 {
            job.polls_left = job.polls_left.saturating_sub(1);
            return match self.job_error_at_first {
                Some(code) => Reply::Json(200, json!({"restful_res": {"errCode": code}})),
                None => missing,
            };
        }
        if let Some(code) = self.job_error {
            return Reply::Json(200, json!({"restful_res": {"errCode": code}}));
        }
        match job.outcome {
            Outcome::Cable => Self::ok(json!({"CableDiagResult": {
                "pairA": {"status": "OK", "length": 11}, "pairB": {"status": "OK", "length": 11},
                "pairC": {"status": "Open", "length": 4}, "pairD": {"status": "OK", "length": 11},
            }})),
            _ => Self::ok(json!({})),
        }
    }

    fn finish(&mut self, outcome: &Outcome) {
        match outcome {
            Outcome::Eee { port, enable } => {
                let name = port.to_string();
                let old = self.get("/ports/eee", &name, "enable");
                if old != json!(enable) {
                    self.set("/ports/eee", &name, "enable", json!(enable));
                    self.reset_link(&name);
                }
            }
            Outcome::Jumbo { size } => {
                self.running.get_mut("/system/settings/jumboframe").unwrap()["frameSize"] =
                    size.clone();
            }
            Outcome::Cable => {}
        }
    }

    fn reset_link(&mut self, port: &str) {
        let looks = self.reset_looks;
        let stays_down = self.stays_down.contains(port);
        if let Some(link) = self.links.get_mut(port) {
            if link.speed != "Disabled" {
                link.down_for = looks;
            }
            if stays_down {
                link.speed = "Disabled".to_owned();
            }
        }
        if let Some(to) = self.moves_to.get(port).cloned() {
            for entry in &mut self.macs {
                if entry.1 == port {
                    entry.1 = to.clone();
                }
            }
        }
    }

    fn read(&mut self, path: &str) -> Reply {
        if let Some((old, left)) = self.stale.get(path).cloned() {
            if left > 1 {
                self.stale.insert(path.to_owned(), (old.clone(), left - 1));
            } else {
                self.stale.remove(path);
            }
            return Self::ok(json!({ key_of(path): old }));
        }
        if self.odd_names.contains(path) {
            return Self::ok(json!({"otherName": [{"portNo": 1}]}));
        }
        if self.firmware.lacks(path) {
            return self.refuse(1);
        }
        let protocol = self.running["/stp"]["protocol"].clone();
        let spanning = self.running["/stp"]["enable"] == true;
        match path {
            "/system/status" => Self::ok(json!({"systemInfo": {
                "deviceName": self.running["/system/settings"]["deviceName"],
                "systemDateTime": self.date_text(), "upTime": self.uptime(),
                "macAddr": self.mac, "serialNo": SERIAL, "checkCode": CHECK_CODE, "modelName": self.model,
                "totalPorts": 10, "fiberPortCount": 2, "firmwareVersion": self.firmware.version, "fanStatus": "none",
                "temperature": 0, "hardwareVersion": self.firmware.hardware, "isFirstLogin": self.default_password,
            }})),
            "/system/utilization" => Self::ok(json!({"systemUtilization": {
                "cpuUtil": {"usr": 2.79, "sys": 1.49, "idle": 95.72},
                "memUtil": {"total": 491_036, "used": 231_864},
            }})),
            "/system/boardinfo" => Self::ok(json!({"boardInfo": {"sensorType": "NONE",
                "maxFrontPortNo": 10, "maxL2TableSize": 16384, "flashType": self.firmware.flash_type,
                "fwPartitionNo": self.firmware.partition_count}})),
            "/system/firmware" => Self::ok(json!({ "fwConfs": self.firmware.show() })),
            "/system/firmware/upgrade_status" if self.firmware.tells() => {
                Self::ok(json!({ "upgradeStatusConf": self.firmware.show_upgrade() }))
            }
            "/ports" => Self::ok(json!({"portConfs": self.ports()})),
            "/ports/statistics/" => Self::ok(json!({"portStats": self.statistics()})),
            "/macaddr" => {
                let mut contents = self.running["/macaddr"].clone();
                let entries: Vec<_> = self
                    .macs
                    .iter()
                    .map(|(mac, port)| json!({"vlanID": 1, "macAddr": mac, "portID": port, "mode": "Dynamic"}))
                    .collect();
                contents["macAddrTable"] = entries.into();
                Self::ok(json!({ "macaddrConfs": contents }))
            }
            "/stp" => {
                let mut contents = self.running["/stp"].clone();
                let priority = contents["globalStpSettings"]["priority"].clone();
                contents["rootBridge"] = json!({"cost": 0, "portNo": "0", "priority": priority,
                    "rootAddr": self.mac, "forwardDelay": 15, "helloTime": 2, "maximumAge": 20});
                let bpdus: Vec<_> = port_names()
                    .iter()
                    .map(|name| json!({"portID": name, "rxBPDU": 1, "txBPDU": 2, "invalidBPDU": 0}))
                    .collect();
                contents["stpPortCounter"] = bpdus.into();
                Self::ok(json!({ "stpConfs": contents }))
            }
            "/stp/rstp" | "/stp/cist" if !spanning => {
                self.refuse(if path == "/stp/rstp" { 2712 } else { 6003 })
            }
            "/stp/rstp" if protocol == "mstp" => self.refuse(2715),
            "/stp/cist" if protocol == "rstp" => self.refuse(6004),
            "/stp/mst" if protocol == "rstp" => self.refuse(6100),
            "/stp/rstp" | "/stp/cist" => Self::ok(json!({ key_of(path): self.spanning(path) })),
            "/lbd" if self.running.contains_key("/lbd") => {
                let mut contents = self.running["/lbd"].clone();
                let status: Vec<_> = (1..=10)
                    .map(|port| json!({"portNo": port, "portStatus": "Normal"}))
                    .collect();
                contents["status"] = status.into();
                Self::ok(json!({ "lbdConfs": contents }))
            }
            path if self.no_sfp && path.starts_with("/ports/sfpinfomation/") => Self::ok(json!({})),
            "/ports/sfpinfomation/9" => Self::ok(json!({"SFPInformation": {
                "SFP": {"Present": true, "VenderName": "ACME", "PartNum": "X1", "SerialNum": SERIAL,
                    "NominalBitRate": "10.3 Gbps", "DDMSupport": true},
                "DDM": {"Temperature": "39.48 C", "Voltage": "3.32 V", "TxPower": "-2.10 dBm",
                    "RxPower": "-3.00 dBm", "TxFaultState": false, "RxLOSState": false, "AlarmFlag": "",
                    "WarnFlag": ""},
            }})),
            "/ports/sfpinfomation/10" => {
                Self::ok(json!({"SFPInformation": {"SFP": {"Present": false}, "DDM": {}}}))
            }
            "/lldp/remote" => Self::ok(json!({"lldpRemoteInfo": [{"portNo": 9,
                "chassisID": OTHER_SWITCH_MAC, "sysName": "\u{1b}[2Jother", "remoteID": "9"}]})),
            "/system/settings/log/advanced/RAM" | "/system/settings/log/advanced/Flash" => {
                let message = self.log_message.as_deref().unwrap_or("Port 3 link up");
                Self::ok(json!({"syslogMsg": [
                    {"idx": 0, "time": 946_688_727, "category": "PORT", "severity": "notice",
                        "msg": message},
                    {"idx": 1, "time": 1_764_000_000, "category": "CLI", "severity": "info",
                        "msg": "Login as admin"},
                ]}))
            }
            "/system/settings/time" => {
                let mut contents = self.running[path].clone();
                contents["manualTime"] = self.time_text().into();
                Self::ok(json!({ "timeConfs": contents }))
            }
            "/system/config/backup" => {
                // With a slash in front, like the web page's own examples.
                Self::ok(
                    json!({"configBackup": {"backupURL": "/tmp/Config.conf", "fileName": "c.conf"}}),
                )
            }
            path if path.starts_with("/ports/cablediag_extended/") => {
                let answer = self.start_job("/tmp/cable.json", Outcome::Cable);
                if self.cable_test_crashes {
                    self.power_cycle();
                    self.down_looks = self.restart_looks;
                }
                answer
            }
            path if self.running.contains_key(path) => {
                Self::ok(json!({ key_of(path): self.running[path] }))
            }
            // Features of other models.
            _ => self.refuse(1),
        }
    }

    fn ports(&mut self) -> Value {
        let mut ports = self.running["/ports"].clone();
        for port in ports.as_array_mut().unwrap() {
            let name = port["portID"].as_str().unwrap().to_owned();
            let enabled = port["enable"] == true;
            let link = self.links.get_mut(&name).unwrap();
            let forced = port["linkSpeedConf"].as_str().unwrap().to_owned();
            let flap = match &mut self.flaps {
                Some((flapping, looks)) if *flapping == name => {
                    *looks += 1;
                    *looks % 3 != 0
                }
                _ => false,
            };
            let speed = if flap {
                "Disabled".to_owned()
            } else if link.down_for > 0 {
                link.down_for -= 1;
                "Disabled".to_owned()
            } else if !enabled || link.speed == "Disabled" {
                "Disabled".to_owned()
            } else if forced == "Auto" {
                link.speed.clone()
            } else {
                forced
            };
            port["linkSpeed"] = speed.into();
        }
        ports
    }

    fn statistics(&mut self) -> Value {
        let mut all = Vec::new();
        for port in (1..=10).chain(53..=60) {
            let up = self
                .links
                .get(&port.to_string())
                .is_some_and(|link| link.speed != "Disabled");
            let frames = self.counters.entry(port).or_insert(1000);
            if up {
                *frames += 10;
            }
            let frames = *frames;
            let errors = self.errors.entry(port).or_default();
            *errors += self.errors_per_look.get(&port).copied().unwrap_or_default();
            // The real ones have the lower 32 bits of the bytes as well.
            let (received, sent) = (frames * 100 + (5 << 32), frames * 200 + (3 << 32));
            let low = |octets: u64| (octets & u64::from(u32::MAX)).to_string();
            all.push(json!({
                "portNo": port, "rx_octets": low(received), "rx_64_octets": received.to_string(),
                "rx_unicast_frames": frames.to_string(), "rx_multicast_frames": "1",
                "rx_broadcast_frames": "1", "rx_discard_frames": "0", "rx_error_frames": errors.to_string(),
                "tx_octets": low(sent), "tx_64_octets": sent.to_string(), "tx_unicast_frames": frames.to_string(),
                "tx_multicast_frames": "1", "tx_broadcast_frames": "1", "tx_discard_frames": "0",
                "tx_error_frames": "0",
            }));
        }
        all.into()
    }

    fn spanning(&mut self, path: &str) -> Value {
        let mut ports = self.running[path].clone();
        for port in ports.as_array_mut().unwrap() {
            let name = port["portID"].as_str().unwrap().to_owned();
            let enabled = find(&self.running["/ports"], &name).unwrap()["enable"] == true;
            let link = &self.links[&name];
            let up = enabled && link.speed != "Disabled" && link.down_for == 0;
            let (role, state) = if up {
                ("Designated", "Forwarding")
            } else {
                ("Disabled", "Discarding")
            };
            port["portRole"] = role.into();
            port["portState"] = state.into();
            port["pathCostOper"] = port["pathCost"].clone();
            port["edgePortOper"] = "No".into();
            port["designatedRootBridgeMac"] = self.mac.clone().into();
        }
        ports
    }

    fn start_job(&mut self, file: &str, outcome: Outcome) -> Reply {
        let polls_left = self.job_polls;
        // The name of the file is used again, so that an old result can be there.
        self.jobs.insert(
            file.to_owned(),
            PendingJob {
                polls_left,
                outcome,
                due: Instant::now() + self.job_time,
                done: false,
            },
        );
        if self.job_without_file {
            return Self::ok(json!({}));
        }
        Self::ok(json!({ "fileURL": file.trim_start_matches('/') }))
    }

    fn write(&mut self, request: &Received, path: &str) -> Reply {
        let body = &request.body;
        match (request.method.as_str(), path) {
            ("PATCH", "/token_refresh") => {
                return Self::ok(json!({"token": self.issue_token(), "timeout": self.timeout}));
            }
            ("PATCH", "/system/logout") => {
                if let Some(token) = &request.token {
                    self.tokens.remove(token);
                }
                return Self::ok(json!({}));
            }
            ("POST", "/diagnostic/ping") => {
                let host = body["IPAddress"].as_str().unwrap_or_default();
                return Self::ok(json!({"ret": format!(
                    "ping {host} : ;;Reply Received From :{host}, TimeTaken : 10 msecs;; {host} Ping \
                     Statistics;4 Packets Transmitted, 4 Packets Received, 0% Packets Loss;")}));
            }
            ("POST", "/diagnostic/trace_route") => {
                return Self::ok(json!({"ret": "trace;1 192.0.2.1 1 ms;"}));
            }
            _ => {}
        }
        if self.firmware.is_writing() && !path.starts_with("/system/firmware") {
            self.firmware.harm.push(format!("{path} during a write"));
        }
        if let Some(code) = self.refuses.get(path).copied() {
            return self.refuse(code);
        }
        let before = self.running.clone();
        let old_time = self.time_text();
        let reply = if self.lies.contains(path) {
            Self::ok(json!({}))
        } else {
            self.change(request, path)
        };
        if let Some((path, port, name, value)) = self.collateral.take() {
            self.set(&path, &port, &name, value);
        }
        if self.stale_reads > 0 {
            for (path, mut old) in before {
                if self.running[&path] != old {
                    if path == "/system/settings/time" {
                        old["manualTime"] = old_time.clone().into();
                    }
                    self.stale.insert(path, (old, self.stale_reads));
                }
            }
        }
        if self.locks_after_change {
            self.locked = true;
        }
        if self.ends_sessions_after_change {
            self.ends_sessions_after_change = false;
            self.tokens.clear();
        }
        if self.unauthorized_changes > 0 {
            self.unauthorized_changes -= 1;
            self.tokens.clear();
            return Reply::Text(401, String::new());
        }
        if self.loses_answers > 0 {
            self.loses_answers -= 1;
            return Reply::HangUp;
        }
        reply
    }

    fn change(&mut self, request: &Received, path: &str) -> Reply {
        let body = &request.body;
        match (request.method.as_str(), path) {
            ("POST", "/system/save") => {
                self.saves += 1;
                self.web_page_saves();
                Self::ok(json!({}))
            }
            ("PATCH", "/system/firmware/advanced") => {
                let began = !self.firmware.is_writing();
                if let Err(code) = self.firmware.patch(body) {
                    return self.refuse(code);
                }
                let answer = Self::ok(json!({}));
                match began && self.firmware.is_writing() && self.firmware.answers_at_end {
                    true => Reply::After(self.firmware.write_time, Box::new(answer)),
                    false => answer,
                }
            }
            // Writes the active partition, and restarts.
            (_, path) if path.starts_with("/system/firmware") => {
                let what = format!("an unknown request: {}", request.line());
                self.firmware.harm.push(what);
                self.refuse(-1)
            }
            ("POST", "/system/reboot") => {
                match body.get("factoryReset") {
                    None => return self.refuse(700),
                    Some(Value::Bool(false)) => {}
                    Some(_) => {
                        self.erased = true;
                        return Self::ok(json!({}));
                    }
                }
                if self.restarts {
                    self.power_cycle();
                    self.down_looks = self.restart_looks;
                }
                Self::ok(json!({}))
            }
            ("POST", path) if path.starts_with("/ports/statistics/") => {
                let port = path.rsplit('/').next().and_then(|port| port.parse().ok());
                if let Some(port) = port {
                    self.counters.insert(port, 0);
                    self.errors.insert(port, 0);
                }
                Self::ok(json!({}))
            }
            ("PATCH", "/ports/eee_extended") => {
                let Some([entry]) = body.as_array().map(Vec::as_slice) else {
                    return Self::ok(json!({}));
                };
                let (Some(port), Some(enable)) =
                    (entry["portNo"].as_u64(), entry["enable"].as_bool())
                else {
                    return Self::ok(json!({}));
                };
                self.start_job("/tmp/eee.json", Outcome::Eee { port, enable })
            }
            ("PATCH", "/system/settings/jumboframe_extended") => {
                let size = body["frameSize"].clone();
                self.start_job("/tmp/jumbo.json", Outcome::Jumbo { size })
            }
            ("PATCH", "/ports" | "/stp/rstp" | "/ports/stormcontrol") => {
                self.change_entries(path, body)
            }
            ("PATCH", "/system/settings/account") => {
                // A bare list, as the web page sends it. Anything else is ignored.
                let entry = body.as_array().and_then(|list| list.first());
                if let Some(password) = entry.and_then(|entry| entry["password"].as_str())
                    && entry.is_some_and(|entry| entry["privilegeType"] == "Admin")
                    && self.takes_password
                {
                    self.password = password.to_owned();
                }
                Self::ok(json!({}))
            }
            ("PATCH", "/system/settings/mgmtinterface") => self.change_address(body),
            ("PATCH", "/system/settings/time") => self.change_time(body),
            ("PATCH", path) if self.running.contains_key(path) => {
                let Some(object) = body.as_object() else {
                    return Self::ok(json!({}));
                };
                let contents = self.running.get_mut(path).unwrap();
                merge(contents, object);
                Self::ok(json!({}))
            }
            _ => self.refuse(-1),
        }
    }

    /// Changes entries of a list, field by field. What comes before a refused field stays.
    fn change_entries(&mut self, path: &str, body: &Value) -> Reply {
        let Some(entries) = body.as_array() else {
            return Self::ok(json!({}));
        };
        if entries.len() > self.largest_array {
            return self.refuse(8);
        }
        for entry in entries {
            let id = entry.get("portID").or_else(|| entry.get("portNo"));
            let Some(id) = id.map(|id| id.as_str().map_or_else(|| id.to_string(), str::to_owned))
            else {
                return self.refuse(856);
            };
            if find(&self.running[path], &id).is_none() {
                return self.refuse(802);
            }
            if self.trunk_members().contains(&id) {
                return self.refuse(if path == "/stp/rstp" { 2718 } else { 803 });
            }
            for (name, value) in entry.as_object().unwrap() {
                if name == "portID" || name == "portNo" {
                    continue;
                }
                if name == "linkSpeedConf" && value == "10G" && id != "9" && id != "10" {
                    return self.refuse(814);
                }
                let old = self.get(path, &id, name);
                if old.is_null() {
                    continue;
                }
                self.set(path, &id, name, value.clone());
                if old != *value
                    && ["linkSpeedConf", "flowControl", "enable"].contains(&name.as_str())
                    && path == "/ports"
                {
                    self.reset_link(&id);
                }
            }
        }
        Self::ok(json!({}))
    }

    fn trunk_members(&self) -> Vec<String> {
        let trunks = self.running["/lag"]["portTrunkings"].as_array().unwrap();
        trunks
            .iter()
            .filter(|trunk| trunk["mode"] != 0)
            .flat_map(|trunk| trunk["memberPorts"].as_str().unwrap().split(','))
            .map(str::to_owned)
            .collect()
    }

    /// Takes what the web page sends: always a zone, and a time unless there are time servers.
    fn change_time(&mut self, body: &Value) -> Reply {
        let zone = body["sntpTimeZone"].as_str().unwrap_or_default();
        if parse_time(&format!("2000-01-01T00:00:00{zone}")).is_none() || zone.len() != 6 {
            return self.refuse(1839);
        }
        if !body["timezone_state"].is_u64() || !body["timezone_idx"].is_u64() {
            return self.refuse(1839);
        }
        let Some(sntp) = body["sntpEnable"].as_bool() else {
            return self.refuse(1838);
        };
        if !sntp {
            let time = body["manualTime"]
                .as_str()
                .filter(|time| time.ends_with(zone))
                .and_then(parse_time);
            let Some(time) = time else {
                return self.refuse(1842);
            };
            if !self.ignores_time {
                self.set_clock(time);
            }
        }
        let mut changes = body.as_object().unwrap().clone();
        changes.remove("manualTime");
        if self.ignores_zone {
            changes.remove("sntpTimeZone");
        }
        let contents = self.running.get_mut("/system/settings/time").unwrap();
        merge(contents, &changes);
        Self::ok(json!({}))
    }

    fn change_address(&mut self, body: &Value) -> Reply {
        let (Some(ip), Some(_)) = (body["IP"].as_str(), body["submask"].as_str()) else {
            return self.refuse(311);
        };
        if ip.ends_with(".66") {
            return self.refuse(325);
        }
        if !self.moves {
            return Self::ok(json!({}));
        }
        if !self.move_time.is_zero() {
            self.moves_later = Some((Instant::now() + self.move_time, body.clone()));
            return Self::ok(json!({}));
        }
        let ip: IpAddr = ip.parse().unwrap();
        let moved = ip != self.address;
        self.address = ip;
        let object = body.as_object().unwrap().clone();
        merge(
            self.running
                .get_mut("/system/settings/mgmtinterface")
                .unwrap(),
            &object,
        );
        if moved && !self.answers_move {
            return Reply::HangUp;
        }
        Self::ok(json!({}))
    }
}

/// The entry of a list, or the whole object if `port` is empty.
fn find<'a>(value: &'a Value, port: &str) -> Option<&'a Value> {
    if port.is_empty() {
        return Some(value);
    }
    value.as_array()?.iter().find(|entry| is_port(entry, port))
}

fn find_mut<'a>(value: &'a mut Value, port: &str) -> Option<&'a mut Value> {
    if port.is_empty() {
        return Some(value);
    }
    value
        .as_array_mut()?
        .iter_mut()
        .find(|entry| is_port(entry, port))
}

fn is_port(entry: &Value, port: &str) -> bool {
    entry["portID"] == port
        || entry["portNo"]
            .as_u64()
            .is_some_and(|id| id.to_string() == port)
}

/// Takes over what both have. Other names are ignored.
fn merge(contents: &mut Value, changes: &Map<String, Value>) {
    for (name, value) in changes {
        match (contents.get_mut(name), value) {
            (Some(old @ Value::Object(_)), Value::Object(changes)) => merge(old, changes),
            (Some(old), value) => *old = value.clone(),
            (None, _) => {}
        }
    }
}

impl FakeSwitch {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fake = Self {
            port: listener.local_addr().unwrap().port(),
            state: Arc::new(Mutex::new(State::new())),
        };
        listen(listener, Arc::clone(&fake.state));
        fake
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        let mut state = self.state.lock().unwrap();
        state.pass_time();
        state
    }

    pub fn host(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    pub fn address(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port))
    }

    pub fn route(&self) -> Route {
        Route::new(&self.host())
            .unwrap()
            .via("lo", Some((Ipv4Addr::LOCALHOST, 8)))
            .unwrap()
    }

    pub fn login() -> Login {
        Login {
            user: USER.to_owned(),
            password: Password::new(PASSWORD),
        }
    }

    /// A client that may only read.
    pub fn reader(&self) -> Switch {
        Switch::with_timing(
            "switch",
            self.route(),
            Some(Self::login()),
            Timing::for_tests(),
        )
        .unwrap()
    }

    /// A client that may change things.
    pub fn client(&self) -> Switch {
        self.reader().allow_changes()
    }

    /// A client that may change things, and remembers things in a directory.
    pub fn client_in(&self, directory: &std::path::Path) -> Switch {
        self.client()
            .with_store(Store::open(directory, "switch").unwrap())
    }

    /// Waits until a running setting has a value.
    pub async fn wait_until(&self, path: &str, port: &str, name: &str, value: &Value) {
        for _ in 0..3000 {
            if self.state().get(path, port, name) == *value {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("{path} {port} {name} did not become {value}");
    }
}

fn listen(listener: TcpListener, state: Arc<Mutex<State>>) {
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(serve(stream, Arc::clone(&state)));
        }
    });
}

/// Answers one request.
async fn serve(mut stream: TcpStream, state: Arc<Mutex<State>>) {
    let Ok(local) = stream.local_addr() else {
        return;
    };
    let Some(request) = read_request(&mut stream, &state).await else {
        return;
    };
    let (mut reply, moved_to) = {
        let mut state = state.lock().unwrap();
        let before = state.address;
        let reply = state.handle(request, local.ip());
        (reply, Some(state.address).filter(|now| *now != before))
    };
    if let Some(address) = moved_to {
        match TcpListener::bind((address, local.port())).await {
            Ok(listener) => listen(listener, state),
            // It was there before.
            Err(error) => assert_eq!(error.kind(), ErrorKind::AddrInUse, "{error}"),
        }
    }
    if let Reply::After(time, later) = reply {
        tokio::time::sleep(time).await;
        reply = *later;
    }
    let mut more = String::new();
    let (status, kind, body) = match reply {
        Reply::Redirect(location) => {
            more = format!("Location: {location}\r\n");
            (307, "text/html", Vec::new())
        }
        Reply::Json(status, value) => (status, "application/json", value.to_string().into_bytes()),
        Reply::Text(status, text) => (status, "text/html", text.into_bytes()),
        Reply::Bytes(bytes) => (200, "application/octet-stream", bytes),
        Reply::HangUp | Reply::After(..) => return,
        Reply::Silence => {
            // Until the client gives up.
            let mut rest = [0; 16];
            let _ = stream.read(&mut rest).await;
            return;
        }
    };
    let head = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n{more}Connection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(&body).await;
    let _ = stream.shutdown().await;
}

/// What becomes of the rest of a file that is being received.
async fn receive_file(
    stream: &mut TcpStream,
    body: &mut Vec<u8>,
    length: usize,
    state: &Mutex<State>,
) -> Option<()> {
    let (stops, hangs) = {
        let mut state = state.lock().unwrap();
        state.firmware.cancelled = false;
        let knobs = &state.firmware;
        (knobs.upload_stops_after, knobs.upload_hangs_after)
    };
    let mut chunk = [0; 4096];
    while body.len() < length {
        let limit = stops.or(hangs).filter(|limit| body.len() >= *limit);
        if limit.is_some() {
            state.lock().unwrap().firmware.uploading = Some(40);
            // Until somebody says that this should stop, or forever for a connection that is gone.
            if hangs.is_some() {
                while !state.lock().unwrap().firmware.cancelled {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                // Somebody who stops as they should waits for an answer, and for longer than this.
                tokio::time::sleep(Duration::from_millis(50)).await;
                let ready = stream.ready(Interest::READABLE);
                let ready = tokio::time::timeout(Duration::from_millis(5), ready).await;
                let ended =
                    ready.is_ok_and(|ready| ready.is_ok_and(|ready| ready.is_read_closed()));
                state.lock().unwrap().firmware.ended_uncancelled = ended;
            }
            return None;
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => {
                state.lock().unwrap().firmware.uploading = Some(40);
                return None;
            }
            Ok(read) => body.extend_from_slice(&chunk[..read]),
        }
    }
    Some(())
}

async fn read_request(stream: &mut TcpStream, state: &Mutex<State>) -> Option<Received> {
    let mut data = Vec::new();
    let mut chunk = [0; 4096];
    let head_end = loop {
        if let Some(end) = data.windows(4).position(|window| window == b"\r\n\r\n") {
            break end;
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(length) => data.extend_from_slice(&chunk[..length]),
        }
    };
    let head = String::from_utf8(data[..head_end].to_vec()).ok()?;
    let mut lines = head.lines();
    let mut first = lines.next()?.split(' ');
    let (method, path) = (first.next()?.to_owned(), first.next()?.to_owned());
    let headers: BTreeMap<_, _> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    let length: usize = headers
        .get("content-length")
        .and_then(|length| length.parse().ok())
        .unwrap_or_default();
    let mut body = data[head_end + 4..].to_vec();
    if path.ends_with("image_upload") {
        receive_file(stream, &mut body, length, state).await?;
    }
    while body.len() < length {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(read) => body.extend_from_slice(&chunk[..read]),
        }
    }
    let path_is_cgi = path.starts_with(CGI);
    Some(Received {
        method,
        path,
        body: serde_json::from_slice(&body).unwrap_or(Value::Null),
        raw: path_is_cgi.then(|| {
            let kind = headers.get("content-type").cloned();
            (kind.unwrap_or_default(), body)
        }),
        token: headers
            .get("authorization")
            .and_then(|value| value.strip_prefix("Bearer "))
            .map(str::to_owned),
    })
}

/// Packs files like the real switch: with a header that is never the same, and times that differ.
fn pack(stamp: u8, files: &[(&str, &str)]) -> Vec<u8> {
    let mut all = vec![stamp; 64];
    for (name, contents) in files {
        let mut entry = [0; 512];
        entry[..name.len()].copy_from_slice(name.as_bytes());
        entry[124..136].copy_from_slice(format!("{:011o}\0", contents.len()).as_bytes());
        entry[136..148].copy_from_slice(format!("{stamp:011o}\0").as_bytes());
        entry[148..156].fill(b' ');
        let sum: u32 = entry.iter().map(|&byte| u32::from(byte)).sum();
        entry[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        all.extend_from_slice(&entry);
        let mut contents = contents.as_bytes().to_vec();
        contents.resize(contents.len().next_multiple_of(512), 0);
        all.extend_from_slice(&contents);
    }
    all.resize(all.len() + 1024, 0);
    all
}
