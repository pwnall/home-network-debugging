//! Everything that this library sends to the switch other than plain reading, which is in [`crate::area`].
//!
//! Nothing else in this crate builds a request that does something. The requests are the ones that the switch's
//! own web page sends, unless a comment says otherwise. What the switch does with other requests is not known:
//! it was seen to answer success and do nothing.

use std::collections::BTreeMap;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use reqwest::Method;
use serde_json::{Map, Value, json};

use crate::area::{Area, Kind};
use crate::error::{Error, Result};
use crate::firmware::{FILE_LIMIT, MAGIC, PartitionId, Version};
use crate::port::PortId;
use crate::settings::AreaSettings;

/// What a restart does with the settings. `true` would ERASE the switch: its address, its password and the
/// spanning tree settings that keep the home network working. It is a constant so that nothing can make it
/// `true`, and [`Request::check`] would refuse to send it.
const FACTORY_RESET: bool = false;

/// A file that says which model this is. Needs no login. The login page reads it as well.
pub(crate) const MODEL_FILE: &str = "/static/js/module_name.js";

/// Where the web page sends files to, and asks about them. Not below `/api`.
const CGI: &str = "/cgi-bin/data.cgi";

/// Where firmware is written from and partitions are chosen. The one without `advanced` is another request, which writes
/// the partition that it calls active, and restarts. It must never be used.
const FIRMWARE: &str = "/system/firmware/advanced";

/// How the result of a job is judged. The web page does it like this, too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Job {
    /// An error can turn into success while the job is still running.
    ErrorsCanPass,
    /// An error is final.
    ErrorsAreFinal,
}

/// What a request does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Effect {
    /// Begins, extends or ends a session.
    Session,
    /// Only reads.
    Look,
    /// Has the switch look at the network.
    Diagnosis,
    /// Changes something.
    Change,
}

/// A request that does something.
// No Debug, as it can have passwords.
#[derive(Clone)]
pub(crate) struct Request {
    /// What it is, for messages. Never has secrets.
    pub what: String,
    pub effect: Effect,
    pub method: Method,
    /// With `/api`, unless it is a request about files.
    pub path: String,
    /// What comes after the path.
    pub query: Option<&'static str>,
    pub body: Option<Value>,
    /// A file in place of the body.
    pub upload: Option<Upload>,
    /// Whether the switch does it after its answer, and tells the result in a file.
    pub job: Option<Job>,
    /// How long the answer can take. `None` if that is the usual time.
    pub patience: Option<Duration>,
    /// Whether doing it twice is worse than not doing it. Then it is not even sent again after an answer that
    /// says that the session ended, as that could be because the switch did it.
    pub once: bool,
    /// Whether it is part of an installation. Everything else has to wait while firmware is written.
    pub installs: bool,
}

/// A file that is sent to the switch like a browser does.
#[derive(Clone)]
pub(crate) struct Upload {
    boundary: String,
    /// What is sent: the file, and what is around it.
    body: Arc<Vec<u8>>,
    /// Where the file is in it.
    file: std::ops::Range<usize>,
}

impl Upload {
    fn new(name: &str, contents: &[u8]) -> Self {
        let mut boundary = new_boundary();
        while has(contents, boundary.as_bytes()) {
            boundary = new_boundary();
        }
        let mut body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n\
             Content-Type: application/octet-stream\r\n\r\n"
        )
        .into_bytes();
        let start = body.len();
        body.extend_from_slice(contents);
        let file = start..body.len();
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        Self {
            boundary,
            body: Arc::new(body),
            file,
        }
    }

    /// The type of what is sent. Browsers do not put the boundary in quotation marks, and small programs like the one
    /// in the switch would take them for a part of it.
    pub fn content_type(&self) -> String {
        format!("multipart/form-data; boundary={}", self.boundary)
    }

    /// What is sent.
    pub fn body(&self) -> Vec<u8> {
        self.body.to_vec()
    }

    /// Whether the file is firmware. Only its beginning and its size are looked at here.
    fn is_firmware(&self) -> bool {
        let file = &self.body[self.file.clone()];
        file.starts_with(&MAGIC.to_be_bytes()) && file.len() < FILE_LIMIT
    }
}

/// A text that no file has in it.
fn new_boundary() -> String {
    // Not a secret. It only has to be another one each time.
    let number = RandomState::new().build_hasher().finish();
    format!("----WebKitFormBoundary{number:016x}")
}

fn has(contents: &[u8], text: &[u8]) -> bool {
    let first = text.first();
    contents
        .iter()
        .enumerate()
        .any(|(at, byte)| Some(byte) == first && contents[at..].starts_with(text))
}

impl Request {
    fn new(
        what: impl Into<String>,
        effect: Effect,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Self {
        Self {
            what: what.into(),
            effect,
            method,
            path: format!("/api{path}"),
            query: None,
            body,
            upload: None,
            job: None,
            patience: None,
            once: false,
            installs: false,
        }
    }

    /// A request about files.
    fn cgi(what: &str, effect: Effect, method: Method, query: &'static str) -> Self {
        Self {
            path: CGI.to_owned(),
            query: Some(query),
            installs: true,
            ..Self::new(what, effect, method, "", None)
        }
    }

    /// Whether it is a request about files. The answer looks different then.
    pub(crate) fn is_cgi(&self) -> bool {
        self.path == CGI
    }

    fn change(what: impl Into<String>, path: &str, body: Value) -> Self {
        Self::new(what, Effect::Change, Method::PATCH, path, Some(body))
    }

    fn with_job(mut self, job: Job) -> Self {
        self.job = Some(job);
        self
    }

    fn with_patience(mut self, seconds: u64) -> Self {
        self.patience = Some(Duration::from_secs(seconds));
        self
    }

    fn only_once(mut self) -> Self {
        self.once = true;
        self
    }

    /// Refuses what must never be sent.
    pub(crate) fn check(&self) -> Result<()> {
        let forbidden = [
            "factory",
            "flickreboot",
            "config/restore",
            "firmware",
            "cgi-bin",
            "tftp",
            "delete_account",
            // Saves by itself. Saving to flash is a step of its own.
            "autosave",
        ];
        if self.body.as_ref().is_some_and(erases) {
            return Err(Error::Forbidding {
                what: "a factory reset".to_owned(),
            });
        }
        if self.is_about_firmware() {
            return Ok(());
        }
        let path = self.path.to_ascii_lowercase();
        let odd = path.contains("..") || path.contains('?') || !path.starts_with("/api/");
        if forbidden.iter().any(|word| path.contains(word)) || odd {
            return Err(Error::Forbidding {
                what: self.path.clone(),
            });
        }
        if self.query.is_some() || self.upload.is_some() {
            return Err(Error::Forbidding {
                what: format!("a file or a query for {}", self.path),
            });
        }
        if let Some(name) = self.body.as_ref().and_then(about_firmware) {
            return Err(Error::Forbidding {
                what: format!("{name} for {}", self.path),
            });
        }
        Ok(())
    }

    /// Whether this is one of the few requests about firmware that this library sends, and nothing near it.
    fn is_about_firmware(&self) -> bool {
        let Some(path) = self.path.strip_prefix("/api") else {
            let known = match (self.method.as_str(), self.query) {
                ("GET", Some("upload_status"))
                | ("POST", Some("image_check" | "cancel_proc" | "cancel_upgrade_prepare")) => {
                    self.upload.is_none()
                }
                ("POST", Some("image_upload")) => {
                    self.upload.as_ref().is_some_and(Upload::is_firmware)
                }
                _ => false,
            };
            return known && self.path == CGI && self.body.is_none();
        };
        if self.query.is_some() || self.upload.is_some() {
            return false;
        }
        match (self.method.as_str(), path, &self.body) {
            ("GET", "/system/firmware/upgrade_status", None) => true,
            ("PATCH", FIRMWARE, Some(body)) => PartitionId::ALL.into_iter().any(|partition| {
                *body == written_to(partition) || *body == started_from(partition)
            }),
            _ => false,
        }
    }

    pub(crate) fn login(user: &str, password: &str) -> Self {
        let body = json!({ "user": user, "password": password });
        let method = Method::PATCH;
        Self::new(
            "the login",
            Effect::Session,
            method,
            "/system/login",
            Some(body),
        )
    }

    pub(crate) fn refresh(user: &str) -> Self {
        let body = json!({ "user": user });
        let what = "the extension of the session";
        Self::new(
            what,
            Effect::Session,
            Method::PATCH,
            "/token_refresh",
            Some(body),
        )
    }

    pub(crate) fn logout() -> Self {
        Self::new(
            "the logout",
            Effect::Session,
            Method::PATCH,
            "/system/logout",
            None,
        )
    }

    pub(crate) fn save_to_flash() -> Self {
        let what = "saving to flash";
        Self::new(what, Effect::Change, Method::POST, "/system/save", None).with_patience(60)
    }

    /// Has the switch write its configuration to a file, and tell where that is.
    pub(crate) fn backup() -> Self {
        let what = "the backup of the flash";
        Self::new(
            what,
            Effect::Change,
            Method::GET,
            "/system/config/backup",
            None,
        )
        .with_patience(60)
    }

    pub(crate) fn restart() -> Self {
        let body = json!({ "factoryReset": FACTORY_RESET });
        let path = "/system/reboot";
        Self::new(
            "the restart",
            Effect::Change,
            Method::POST,
            path,
            Some(body),
        )
        .only_once()
    }

    /// Whether a file is being uploaded, and how much of it is there.
    pub(crate) fn upload_status() -> Self {
        let what = "the status of uploads";
        Self::cgi(what, Effect::Look, Method::GET, "upload_status")
    }

    /// Whether firmware is being written.
    pub(crate) fn upgrade_status() -> Self {
        let what = "the status of firmware upgrades";
        let path = "/system/firmware/upgrade_status";
        Self {
            installs: true,
            ..Self::new(what, Effect::Look, Method::GET, path, None)
        }
    }

    /// Puts a file with firmware into the memory of the switch. Writes nothing.
    pub(crate) fn upload_image(version: Version, contents: &[u8]) -> Self {
        let name = format!("TEG-3102WS_fw_v{version}.imag");
        let what = "the upload of the firmware";
        Self {
            upload: Some(Upload::new(&name, contents)),
            ..Self::cgi(what, Effect::Change, Method::POST, "image_upload")
        }
        .only_once()
    }

    /// Has the switch unpack the file, and tell its version. Writes nothing.
    pub(crate) fn check_image() -> Self {
        let what = "the check of the firmware by the switch";
        Self::cgi(what, Effect::Change, Method::POST, "image_check").with_patience(180)
    }

    /// Ends an upload that is going on.
    pub(crate) fn cancel_upload() -> Self {
        let what = "the end of the upload";
        Self::cgi(what, Effect::Change, Method::POST, "cancel_proc")
    }

    /// Forgets about an upload that is complete.
    pub(crate) fn cancel_image() -> Self {
        let what = "the end of the preparations";
        Self::cgi(what, Effect::Change, Method::POST, "cancel_upgrade_prepare")
    }

    /// Writes the file that was uploaded and checked to a partition.
    ///
    /// A second time, it would erase what it just wrote. Nobody knows what the switch does when the connection ends in
    /// the middle, so there is no giving up, either.
    pub(crate) fn write_image(partition: PartitionId) -> Self {
        let what = format!("writing the firmware to partition {partition}");
        Self {
            installs: true,
            ..Self::change(what, FIRMWARE, written_to(partition))
        }
        .only_once()
    }

    /// Chooses the partition for the next start.
    pub(crate) fn start_from(partition: PartitionId) -> Self {
        let what = format!("choosing partition {partition} for the next start");
        Self::change(what, FIRMWARE, started_from(partition)).only_once()
    }

    pub(crate) fn clear_counters(port: PortId) -> Self {
        let what = format!("clearing the counters of port {port}");
        let path = format!("/ports/statistics/{}", port.number());
        Self::new(what, Effect::Change, Method::POST, &path, None)
    }

    /// A `GET` that acts. It must not be repeated.
    pub(crate) fn cable_test(port: u8) -> Self {
        let what = format!("the cable test of port {port}");
        let path = format!("/ports/cablediag_extended/{port}");
        Self::new(what, Effect::Change, Method::GET, &path, None)
            .with_job(Job::ErrorsAreFinal)
            .with_patience(100)
            .only_once()
    }

    pub(crate) fn ping(host: &str, count: u8, size: u16) -> Self {
        let body = json!({ "IPAddress": host, "count": count, "interval": 1, "size": size });
        let path = "/diagnostic/ping";
        Self::new(
            "the ping",
            Effect::Diagnosis,
            Method::POST,
            path,
            Some(body),
        )
        .with_patience(60)
    }

    pub(crate) fn trace(host: &str, hops: u8) -> Self {
        let body = json!({ "IPAddress": host, "maxHop": hops });
        let path = "/diagnostic/trace_route";
        Self::new(
            "the trace",
            Effect::Diagnosis,
            Method::POST,
            path,
            Some(body),
        )
        .with_patience(180)
    }

    /// The web page sends this for the first change of a new switch, and for later ones.
    pub(crate) fn password(user: &str, password: &str, role: &str) -> Self {
        let body = json!([{ "userName": user, "password": password, "privilegeType": role }]);
        Self::change(
            "the change of the password",
            "/system/settings/account",
            body,
        )
        .only_once()
    }

    /// The web page uses a variant that also saves to flash. This one does not, so that a power cycle undoes it.
    ///
    /// The web page only uses this one for DNS servers, with the same names. That it moves the switch is known from
    /// an earlier version of this tool, which sent the same and two more values.
    pub(crate) fn address(address: &NewAddress) -> Self {
        let body = json!({
            "vlanID": address.vlan,
            "configuration": "static",
            "IP": address.ip.to_string(),
            "submask": address.mask.to_string(),
            "defaultGateway": address.gateway.unwrap_or(Ipv4Addr::UNSPECIFIED).to_string(),
            "dns1IP": address.dns1,
            "dns2IP": address.dns2,
        });
        let what = "the change of the address";
        Self::change(what, "/system/settings/mgmtinterface", body)
            .with_patience(20)
            .only_once()
    }

    /// Sets the clock to a time in UTC, like `2026-11-30T12:00:00+00:00`. A second time, it would be late.
    ///
    /// The web page sends this for a time that is typed in, with a zone that is chosen by hours and minutes. It leaves
    /// out everything about time servers and daylight saving time.
    pub(crate) fn clock(time: &str) -> Self {
        let mut body = Map::new();
        body.extend(clock_settings().map(|(name, value)| (name.to_owned(), value)));
        body.insert("manualTime".to_owned(), time.into());
        Self::change("setting the clock", "/system/settings/time", body.into()).only_once()
    }

    /// A change of settings of one area, and of one port if it has ports.
    ///
    /// `wanted` are the values to change, and `now` is what the settings are. Some areas take the changed values
    /// by themselves. Others want all of them.
    pub(crate) fn settings(
        area: Area,
        port: Option<PortId>,
        wanted: &BTreeMap<String, Value>,
        now: &AreaSettings,
    ) -> Result<Self> {
        let value = |name: &str| -> Result<Value> {
            let value = wanted.get(name).or_else(|| now.get(port, name));
            value.cloned().ok_or_else(|| Error::Answer {
                what: area.to_string(),
                why: format!("it has no {name}, which is needed to change it"),
            })
        };
        let all = |names: &[&str]| -> Result<Map<String, Value>> {
            names
                .iter()
                .map(|name| Ok(((*name).to_owned(), as_sent(area, name, value(name)?))))
                .collect()
        };
        // Reading and sending back the rest could undo what somebody else changes at that moment. The web page also
        // sends only some of a port's values in two places. For spanning tree, it always sends seven. That the
        // switch takes fewer is only known from an earlier version of this tool.
        let only_changed = |id: &str| -> Result<Value> {
            let mut entry = Map::new();
            entry.insert(id.to_owned(), Value::from(text_id(area, port)?));
            entry.extend(
                wanted
                    .iter()
                    .map(|(name, value)| (name.clone(), as_sent(area, name, value.clone()))),
            );
            Ok(json!([entry]))
        };
        let what = match port {
            Some(port) => format!("the change of {area}.{port}"),
            None => format!("the change of {area}"),
        };
        Ok(match area {
            Area::System => {
                let body = all(&["deviceName", "systemLocation", "systemContact"])?;
                Self::change(what, "/system/settings", body.into())
            }
            Area::Ports => Self::change(what, "/ports", only_changed("portID")?),
            Area::Rstp => Self::change(what, "/stp/rstp", only_changed("portID")?),
            Area::Eee => {
                let body =
                    json!([{ "portNo": number_id(area, port)?, "enable": value("enable")? }]);
                Self::change(what, "/ports/eee_extended", body).with_job(Job::ErrorsCanPass)
            }
            Area::Storm => {
                let mut entry = all(&["broadcast", "unknownMulticast", "unknownUnicast"])?;
                entry.insert("portNo".to_owned(), number_id(area, port)?.into());
                Self::change(what, "/ports/stormcontrol", json!([entry]))
            }
            Area::Stp => {
                let mut globals = all(&[
                    "priority",
                    "forwardDelay",
                    "maximumAge",
                    "txHoldCount",
                    "helloTime",
                ])?;
                let protocol = value("protocol")?;
                if protocol == "mstp" {
                    globals.insert("configurationName".to_owned(), value("configurationName")?);
                    globals.insert(
                        "configurationRev".to_owned(),
                        as_number(value("configurationRev")?),
                    );
                }
                let body = json!({
                    "enable": value("enable")?,
                    "protocol": protocol,
                    "globalStpSettings": globals,
                });
                Self::change(what, "/stp", body)
            }
            Area::Loops => Self::change(what, "/lbd", all(&["enable"])?.into()),
            Area::Igmp => {
                let body = all(&["enable", "reportSuppression"])?;
                Self::change(what, "/igmp", body.into())
            }
            Area::MulticastFilter => {
                Self::change(what, "/multicastfilter", all(&["enable"])?.into())
            }
            Area::Dos => Self::change(what, "/system/settings/dos", all(&["enable"])?.into()),
            Area::Lldp => {
                let body = all(&[
                    "enable",
                    "transmitInterval",
                    "holdtime",
                    "reinitDelay",
                    "transmitDelay",
                ])?;
                Self::change(what, "/lldp", body.into())
            }
            Area::Cli => {
                let body = all(&["timeout", "telnetEnable", "sshEnable"])?;
                Self::change(what, "/system/settings/session/cli", body.into())
            }
            Area::Jumbo => {
                let path = "/system/settings/jumboframe_extended";
                Self::change(what, path, all(&["frameSize"])?.into()).with_job(Job::ErrorsAreFinal)
            }
            Area::Mac => Self::change(what, "/macaddr", all(&["agingTime"])?.into()),
            Area::Qos => {
                let mut body = all(&["enable", "scheduleMethod", "trustMode"])?;
                body.insert("wrrWeight".to_owned(), queue_weights(now));
                Self::change(what, "/system/settings/qos", body.into())
            }
            Area::DhcpSnooping => {
                let body = all(&["enable", "macVerify"])?;
                Self::change(what, "/system/settings/dhcpsnp", body.into())
            }
            _ => {
                return Err(Error::NotSettable {
                    area,
                    why: area.instead(),
                });
            }
        })
    }
}

/// What is sent along with a time: that no time server is asked, and that the zone is UTC. `timezone_state` 1 is a
/// zone that is chosen by hours and minutes, and 2 one that is chosen by country. Then, `timezone_idx` is which.
pub(crate) fn clock_settings() -> [(&'static str, Value); 4] {
    [
        ("sntpEnable", false.into()),
        ("sntpTimeZone", "+00:00".into()),
        ("timezone_state", 1.into()),
        ("timezone_idx", 0.into()),
    ]
}

/// What has firmware written. The page sends the same. The switch would take `factoryReset` as well, which is not sent at
/// all. Partition 0 would be both, and a restart is a step of its own.
fn written_to(partition: PartitionId) -> Value {
    json!({ "upgradePartition": partition.number(), "upgradeImageChecked": true, "reboot": false })
}

/// What chooses the partition for the next start.
fn started_from(partition: PartitionId) -> Value {
    json!({ "activePartition": partition.number() })
}

/// The name of something in a body that has to do with firmware, or with where it comes from.
fn about_firmware(value: &Value) -> Option<&str> {
    const NAMES: [&str; 7] = [
        "upgradepartition",
        "upgradeimagechecked",
        "upgradeurl",
        "activepartition",
        "reboot",
        "restoreurl",
        "tftpserver",
    ];
    match value {
        Value::Object(object) => object.iter().find_map(|(name, value)| {
            let known = NAMES.contains(&name.to_ascii_lowercase().as_str());
            known
                .then_some(name.as_str())
                .or_else(|| about_firmware(value))
        }),
        Value::Array(entries) => entries.iter().find_map(about_firmware),
        _ => None,
    }
}

/// A new address for the switch, with what is sent along.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NewAddress {
    pub vlan: u64,
    pub ip: Ipv4Addr,
    pub mask: Ipv4Addr,
    pub gateway: Option<Ipv4Addr>,
    pub dns1: String,
    pub dns2: String,
}

/// Whether something in a body would reset the switch to the factory's settings.
fn erases(value: &Value) -> bool {
    match value {
        Value::Object(object) => object.iter().any(|(name, value)| {
            (name.to_ascii_lowercase().contains("factory") && *value != Value::Bool(FACTORY_RESET))
                || erases(value)
        }),
        Value::Array(entries) => entries.iter().any(erases),
        _ => false,
    }
}

/// A value in the form that the setting is sent in. A text that only has digits must not become a number.
fn as_sent(area: Area, name: &str, value: Value) -> Value {
    match area.field(name).map(|field| field.kind) {
        Some(Kind::Number { .. }) => as_number(value),
        Some(Kind::Text { .. }) => match value {
            Value::Number(number) => number.to_string().into(),
            other => other,
        },
        _ => value,
    }
}

/// Some numbers are read as texts, and have to be sent as numbers.
fn as_number(value: Value) -> Value {
    match value.as_str().map(str::parse::<u64>) {
        Some(Ok(number)) => number.into(),
        _ => value,
    }
}

fn text_id(area: Area, port: Option<PortId>) -> Result<String> {
    let port = port.ok_or(Error::Ports { area, needed: true })?;
    Ok(port.to_string())
}

fn number_id(area: Area, port: Option<PortId>) -> Result<u64> {
    let port = port.ok_or(Error::Ports { area, needed: true })?;
    Ok(port.number())
}

/// The weights of the queues as they are. Empty unless they are in use.
fn queue_weights(now: &AreaSettings) -> Value {
    if now.get(None, "scheduleMethod").and_then(Value::as_str) != Some("WRR") {
        return json!([]);
    }
    let weights: Vec<_> = (1..=8)
        .filter_map(|queue| {
            let weight = now.get(None, &format!("wrrWeight.{queue}.queueWeight"))?;
            Some(json!({ "queueID": queue, "queueWeight": weight }))
        })
        .collect();
    weights.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(area: Area, raw: Value) -> AreaSettings {
        AreaSettings::new(area, &raw)
    }

    fn wanted(pairs: Value) -> BTreeMap<String, Value> {
        pairs
            .as_object()
            .unwrap()
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect()
    }

    /// What is sent for every area whose settings can be changed. This is what the web page sends, but for the ports
    /// of spanning tree: the page sends seven values in any case, and the earlier version of this tool only the
    /// ones that change.
    #[test]
    fn changes_are_sent_like_the_web_page_does() {
        let port = |text: &str| Some(text.parse::<PortId>().unwrap());
        let stp = |protocol: &str| {
            json!({"enable": true, "protocol": protocol, "rootBridge": {"cost": 0},
                "globalStpSettings": {"priority": 32768, "forwardDelay": 15, "maximumAge": 20,
                    "txHoldCount": 6, "helloTime": 2, "configurationName": "region", "configurationRev": 1}})
        };
        let table = [
            (
                Area::System,
                json!({"deviceName": "a", "systemDescription": "b", "systemLocation": "c",
                    "systemContact": "d"}),
                None,
                json!({"systemContact": "e"}),
                "/system/settings",
                json!({"deviceName": "a", "systemLocation": "c", "systemContact": "e"}),
            ),
            // Texts of digits stay texts, also the ones that do not change.
            (
                Area::System,
                json!({"deviceName": "1", "systemDescription": "b", "systemLocation": "007",
                    "systemContact": 5}),
                None,
                json!({"systemContact": "0201234567"}),
                "/system/settings",
                json!({"deviceName": "1", "systemLocation": "007", "systemContact": "0201234567"}),
            ),
            (
                Area::System,
                json!({"deviceName": 1, "systemLocation": 7, "systemContact": "a"}),
                None,
                json!({"systemContact": "b"}),
                "/system/settings",
                json!({"deviceName": "1", "systemLocation": "7", "systemContact": "b"}),
            ),
            (
                Area::Ports,
                json!([{"portID": "3", "enable": true, "description": "", "linkSpeed": "1G",
                    "linkSpeedConf": "Auto"}]),
                port("3"),
                json!({"description": "01"}),
                "/ports",
                json!([{"portID": "3", "description": "01"}]),
            ),
            (
                Area::Ports,
                json!([{"portID": "3", "enable": true, "description": "", "linkSpeed": "1G",
                    "linkSpeedConf": "Auto", "tagged_vlans": ""}]),
                port("3"),
                json!({"linkSpeedConf": "1G"}),
                "/ports",
                json!([{"portID": "3", "linkSpeedConf": "1G"}]),
            ),
            (
                Area::Eee,
                json!([{"portNo": 3, "enable": true}]),
                port("3"),
                json!({"enable": false}),
                "/ports/eee_extended",
                json!([{"portNo": 3, "enable": false}]),
            ),
            (
                Area::Stp,
                stp("rstp"),
                None,
                json!({"priority": 4096}),
                "/stp",
                json!({"enable": true, "protocol": "rstp", "globalStpSettings": {"priority": 4096,
                    "forwardDelay": 15, "maximumAge": 20, "txHoldCount": 6, "helloTime": 2}}),
            ),
            (
                Area::Stp,
                stp("mstp"),
                None,
                json!({"helloTime": 1}),
                "/stp",
                json!({"enable": true, "protocol": "mstp", "globalStpSettings": {"priority": 32768,
                    "forwardDelay": 15, "maximumAge": 20, "txHoldCount": 6, "helloTime": 1,
                    "configurationName": "region", "configurationRev": 1}}),
            ),
            (
                Area::Rstp,
                json!([{"portID": "t1", "pathCost": 20000, "pathCostOper": 20000, "edgePortConf": "No"}]),
                port("t1"),
                json!({"pathCost": 1, "edgePortConf": "Yes"}),
                "/stp/rstp",
                json!([{"portID": "t1", "pathCost": 1, "edgePortConf": "Yes"}]),
            ),
            // An old value that is put back, in the form in which it was read.
            (
                Area::Rstp,
                json!([{"portID": "1", "pathCost": 1, "edgePortConf": "No"}]),
                port("1"),
                json!({"pathCost": "20000"}),
                "/stp/rstp",
                json!([{"portID": "1", "pathCost": 20000}]),
            ),
            (
                Area::Loops,
                json!({"enable": true, "status": []}),
                None,
                json!({"enable": false}),
                "/lbd",
                json!({"enable": false}),
            ),
            (
                Area::Igmp,
                json!({"enable": true, "version": 2, "reportSuppression": 5, "vlan": []}),
                None,
                json!({"enable": false}),
                "/igmp",
                json!({"enable": false, "reportSuppression": 5}),
            ),
            (
                Area::MulticastFilter,
                json!({"enable": true}),
                None,
                json!({"enable": false}),
                "/multicastfilter",
                json!({"enable": false}),
            ),
            (
                Area::Storm,
                json!([{"portNo": 1, "broadcast": 16, "unknownMulticast": 32, "unknownUnicast": 48}]),
                port("1"),
                json!({"broadcast": 0}),
                "/ports/stormcontrol",
                json!([{"portNo": 1, "broadcast": 0, "unknownMulticast": 32, "unknownUnicast": 48}]),
            ),
            (
                Area::Dos,
                json!({"enable": true}),
                None,
                json!({"enable": false}),
                "/system/settings/dos",
                json!({"enable": false}),
            ),
            (
                Area::Lldp,
                json!({"enable": true, "transmitInterval": "30", "holdtime": 4, "reinitDelay": 2,
                    "transmitDelay": 2, "version": 2}),
                None,
                json!({"enable": false}),
                "/lldp",
                json!({"enable": false, "transmitInterval": 30, "holdtime": 4, "reinitDelay": 2,
                    "transmitDelay": 2}),
            ),
            (
                Area::Cli,
                json!({"timeout": 5, "telnetEnable": true, "sshEnable": true}),
                None,
                json!({"telnetEnable": false}),
                "/system/settings/session/cli",
                json!({"timeout": 5, "telnetEnable": false, "sshEnable": true}),
            ),
            (
                Area::Jumbo,
                json!({"frameSize": 1522}),
                None,
                json!({"frameSize": 9216}),
                "/system/settings/jumboframe_extended",
                json!({"frameSize": 9216}),
            ),
            (
                Area::Mac,
                json!({"agingTime": 300, "macAddrTable": []}),
                None,
                json!({"agingTime": 60}),
                "/macaddr",
                json!({"agingTime": 60}),
            ),
            (
                Area::Qos,
                json!({"enable": true, "scheduleMethod": "Strict Priority", "trustMode": "802.1p",
                    "wrrWeight": [{"queueID": 1, "queueWeight": 1}]}),
                None,
                json!({"enable": false}),
                "/system/settings/qos",
                json!({"enable": false, "scheduleMethod": "Strict Priority", "trustMode": "802.1p",
                    "wrrWeight": []}),
            ),
            (
                Area::Qos,
                json!({"enable": true, "scheduleMethod": "WRR", "trustMode": "802.1p",
                    "wrrWeight": [{"queueID": 1, "queueWeight": 1}, {"queueID": 2, "queueWeight": 4}]}),
                None,
                json!({"enable": false}),
                "/system/settings/qos",
                json!({"enable": false, "scheduleMethod": "WRR", "trustMode": "802.1p",
                    "wrrWeight": [{"queueID": 1, "queueWeight": 1}, {"queueID": 2, "queueWeight": 4}]}),
            ),
            (
                Area::DhcpSnooping,
                json!({"enable": true, "macVerify": true, "vlan": [{"vlanID": 1, "enable": true}]}),
                None,
                json!({"enable": false}),
                "/system/settings/dhcpsnp",
                json!({"enable": false, "macVerify": true}),
            ),
        ];
        for area in Area::ALL.iter().filter(|area| !area.fields().is_empty()) {
            assert!(
                table.iter().any(|row| row.0 == *area),
                "{area} is not tested"
            );
        }
        for (area, raw, port, changes, path, body) in table {
            let now = settings(area, raw);
            let request = Request::settings(area, port, &wanted(changes), &now).unwrap();
            assert_eq!(request.method, Method::PATCH, "{area}");
            assert_eq!(request.path, format!("/api{path}"), "{area}");
            assert_eq!(request.body, Some(body), "{area}");
            assert_eq!(request.job.is_some(), path.ends_with("_extended"), "{area}");
            assert_eq!(request.effect, Effect::Change);
            // It is set to the same value again if it has to be sent again.
            assert!(!request.once);
            request.check().unwrap();
        }
    }

    #[test]
    fn other_requests_are_sent_like_the_web_page_does() {
        let trunk = "t2".parse().unwrap();
        let address = NewAddress {
            vlan: 1,
            ip: Ipv4Addr::new(192, 0, 2, 9),
            mask: Ipv4Addr::new(255, 255, 255, 0),
            gateway: None,
            dns1: "0.0.0.0".to_owned(),
            dns2: "0.0.0.0".to_owned(),
        };
        let table = [
            (
                Request::login("admin", "made-up"),
                "PATCH /api/system/login",
                json!({"user": "admin", "password": "made-up"}),
            ),
            (
                Request::refresh("admin"),
                "PATCH /api/token_refresh",
                json!({"user": "admin"}),
            ),
            (Request::logout(), "PATCH /api/system/logout", json!(null)),
            (
                Request::save_to_flash(),
                "POST /api/system/save",
                json!(null),
            ),
            (
                Request::backup(),
                "GET /api/system/config/backup",
                json!(null),
            ),
            (
                Request::restart(),
                "POST /api/system/reboot",
                json!({"factoryReset": false}),
            ),
            (
                Request::clear_counters(trunk),
                "POST /api/ports/statistics/54",
                json!(null),
            ),
            (
                Request::cable_test(3),
                "GET /api/ports/cablediag_extended/3",
                json!(null),
            ),
            (
                Request::ping("192.0.2.1", 4, 56),
                "POST /api/diagnostic/ping",
                json!({"IPAddress": "192.0.2.1", "count": 4, "interval": 1, "size": 56}),
            ),
            (
                Request::trace("192.0.2.1", 15),
                "POST /api/diagnostic/trace_route",
                json!({"IPAddress": "192.0.2.1", "maxHop": 15}),
            ),
            (
                Request::password("admin", "made-up", "Admin"),
                "PATCH /api/system/settings/account",
                json!([{"userName": "admin", "password": "made-up", "privilegeType": "Admin"}]),
            ),
            (
                Request::address(&address),
                "PATCH /api/system/settings/mgmtinterface",
                json!({"vlanID": 1, "configuration": "static", "IP": "192.0.2.9", "submask": "255.255.255.0",
                    "defaultGateway": "0.0.0.0", "dns1IP": "0.0.0.0", "dns2IP": "0.0.0.0"}),
            ),
            (
                Request::clock("2026-11-30T12:00:00+00:00"),
                "PATCH /api/system/settings/time",
                json!({"sntpEnable": false, "sntpTimeZone": "+00:00", "timezone_state": 1, "timezone_idx": 0,
                    "manualTime": "2026-11-30T12:00:00+00:00"}),
            ),
        ];
        for (request, line, body) in table {
            request.check().unwrap();
            assert_eq!(format!("{} {}", request.method, request.path), line);
            assert_eq!(request.body.unwrap_or(Value::Null), body, "{line}");
            assert!(!request.what.contains("made-up"));
        }
    }

    /// `{"factoryReset": true}` erases the switch.
    #[test]
    fn a_factory_reset_cannot_be_sent() {
        const { assert!(!FACTORY_RESET) };
        assert_eq!(
            Request::restart().body.unwrap().to_string(),
            r#"{"factoryReset":false}"#
        );
        for body in [
            json!({"factoryReset": true}),
            json!({"factoryReset": "true"}),
            json!({"factoryReset": 1}),
            json!({"factoryReset": null}),
            json!({"FactoryReset": true}),
            json!([{"deep": {"factoryReset": true}}]),
        ] {
            let mut request = Request::restart();
            request.body = Some(body);
            assert!(matches!(request.check(), Err(Error::Forbidding { .. })));
        }
        for path in [
            "/api/system/flickreboot",
            "/api/system/config/restore",
            "/api/system/firmware",
            "/cgi-bin/data.cgi?cfg_upload",
            "/api/system/settings/mgmtinterface_autosave",
            "/api/x/../system/reboot",
        ] {
            let mut request = Request::restart();
            request.path = path.to_owned();
            assert!(request.check().is_err(), "{path}");
        }
        // Nor is there another place in the code that could.
        for (file, source) in [
            ("actions", include_str!("actions.rs")),
            ("area", include_str!("area.rs")),
            ("client", include_str!("client.rs")),
            ("clock", include_str!("clock.rs")),
            ("flash", include_str!("flash.rs")),
            ("guard", include_str!("guard.rs")),
            ("settings", include_str!("settings.rs")),
            ("activate", include_str!("firmware/activate.rs")),
            ("follow", include_str!("firmware/follow.rs")),
            ("install", include_str!("firmware/install.rs")),
            ("state", include_str!("firmware/state.rs")),
        ] {
            for word in [
                "factoryReset",
                "system/reboot",
                "firmware/advanced",
                "image_upload",
                "upgradePartition",
            ] {
                assert!(!source.contains(word), "{file}: {word}");
            }
        }
    }

    /// The beginning of a file with firmware.
    fn image() -> Vec<u8> {
        [&MAGIC.to_be_bytes()[..], b"made up\r\n--x"].concat()
    }

    fn version() -> Version {
        Version::parse("1.00.17").unwrap()
    }

    #[test]
    fn requests_about_firmware_are_sent_like_the_web_page_does() {
        let table = [
            (
                Request::upload_status(),
                "GET /cgi-bin/data.cgi?upload_status",
                json!(null),
            ),
            (
                Request::upgrade_status(),
                "GET /api/system/firmware/upgrade_status",
                json!(null),
            ),
            (
                Request::check_image(),
                "POST /cgi-bin/data.cgi?image_check",
                json!(null),
            ),
            (
                Request::cancel_upload(),
                "POST /cgi-bin/data.cgi?cancel_proc",
                json!(null),
            ),
            (
                Request::cancel_image(),
                "POST /cgi-bin/data.cgi?cancel_upgrade_prepare",
                json!(null),
            ),
            (
                Request::write_image(PartitionId::Two),
                "PATCH /api/system/firmware/advanced",
                json!({"upgradePartition": 2, "upgradeImageChecked": true, "reboot": false}),
            ),
            (
                Request::start_from(PartitionId::One),
                "PATCH /api/system/firmware/advanced",
                json!({"activePartition": 1}),
            ),
        ];
        for (request, line, body) in table {
            request.check().unwrap();
            let query = request
                .query
                .map_or_else(String::new, |query| format!("?{query}"));
            assert_eq!(format!("{} {}{query}", request.method, request.path), line);
            assert_eq!(request.body.clone().unwrap_or(Value::Null), body, "{line}");
            assert!(request.upload.is_none());
            assert_eq!(request.is_cgi(), line.contains("cgi-bin"));
            // Choosing a partition has to wait for a write like everything else.
            let chooses = line.contains("advanced") && body.get("activePartition").is_some();
            assert_eq!(request.installs, !chooses, "{line}");
            assert_eq!(
                request.effect == Effect::Look,
                request.method == Method::GET,
                "{line}"
            );
            assert_eq!(request.once, line.contains("advanced"), "{line}");
        }
    }

    #[test]
    fn files_are_sent_like_a_browser_does() {
        let file = image();
        let request = Request::upload_image(version(), &file);
        request.check().unwrap();
        assert!(request.once && request.installs && request.is_cgi());
        assert_eq!(
            (request.method.as_str(), request.query, &request.body),
            ("POST", Some("image_upload"), &None)
        );
        let upload = request.upload.unwrap();
        let kind = upload.content_type();
        let boundary = kind.strip_prefix("multipart/form-data; boundary=").unwrap();
        assert!(
            boundary
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-'),
            "{boundary}"
        );
        let wanted = [
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; \
                 filename=\"TEG-3102WS_fw_v1.00.17.imag\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            )
            .as_bytes(),
            &file,
            format!("\r\n--{boundary}--\r\n").as_bytes(),
        ]
        .concat();
        assert_eq!(upload.body(), wanted);
        let other = Request::upload_image(version(), &file).upload.unwrap();
        assert_ne!(other.content_type(), kind);
        assert!(has(b"abc", b"bc") && !has(b"abc", b"cb") && !has(b"", b"x"));
    }

    /// Exactly these requests, and nothing near them.
    #[test]
    fn nothing_near_the_requests_about_firmware_can_be_sent() {
        let refused = |request: &Request| matches!(request.check(), Err(Error::Forbidding { .. }));
        let good = json!({"upgradePartition": 2, "upgradeImageChecked": true, "reboot": false});
        for body in [
            // Both partitions.
            json!({"upgradePartition": 0, "upgradeImageChecked": true, "reboot": false}),
            json!({"upgradePartition": 3, "upgradeImageChecked": true, "reboot": false}),
            json!({"upgradePartition": -1, "upgradeImageChecked": true, "reboot": false}),
            json!({"upgradePartition": "2", "upgradeImageChecked": true, "reboot": false}),
            json!({"upgradePartition": 2.0, "upgradeImageChecked": true, "reboot": false}),
            json!({"upgradePartition": [1, 2], "upgradeImageChecked": true, "reboot": false}),
            json!({"upgradePartition": null, "upgradeImageChecked": true, "reboot": false}),
            json!({"upgradePartition": 2, "upgradeImageChecked": true, "reboot": true}),
            json!({"upgradePartition": 2, "upgradeImageChecked": true}),
            json!({"upgradePartition": 2, "upgradeImageChecked": false, "reboot": false}),
            json!({"upgradePartition": 2, "reboot": false}),
            json!({"upgradePartition": 2, "upgradeImageChecked": true, "reboot": false, "factoryReset": false}),
            json!({"upgradePartition": 2, "upgradeImageChecked": true, "reboot": false, "factoryReset": true}),
            json!({"upgradePartition": 2, "upgradeImageChecked": true, "reboot": false, "activePartition": 2}),
            json!({"upgradePartition": 2, "upgradeURL": "file://tmp/Firmware.img"}),
            json!({"upgradeURL": "http://192.0.2.1/x"}),
            json!({"activePartition": 0}),
            json!({"activePartition": 3}),
            json!({"activePartition": "1"}),
            json!({"activePartition": 1, "reboot": true}),
            json!({"activePartition": 1, "factoryReset": false}),
            json!([{"activePartition": 1}]),
            json!([good]),
            json!({"body": good}),
            json!({}),
            json!(null),
        ] {
            let mut request = Request::write_image(PartitionId::Two);
            request.body = Some(body.clone());
            assert!(refused(&request), "{body}");
        }
        let mut request = Request::write_image(PartitionId::Two);
        request.body = None;
        assert!(refused(&request));
        // Other methods and places for what can be sent.
        for (method, path) in [
            ("POST", "/api/system/firmware/advanced"),
            ("PUT", "/api/system/firmware/advanced"),
            ("GET", "/api/system/firmware/advanced"),
            // This erases and writes the partition that it calls active, and restarts.
            ("POST", "/api/system/firmware"),
            ("PATCH", "/api/system/firmware"),
            ("PATCH", "/api/system/firmware/advanced/"),
            ("PATCH", "/api/system/firmware/Advanced"),
            ("PATCH", "/api//system/firmware/advanced"),
            ("PATCH", "/system/firmware/advanced"),
            ("POST", "/api/system/firmware/upgrade_status"),
            ("POST", "/api/system/tftp_upload"),
            ("POST", "/api/system/reboot"),
            ("PATCH", "/api/system/settings"),
            ("PATCH", "/api/x/../system/firmware/advanced"),
        ] {
            let mut request = Request::write_image(PartitionId::Two);
            request.method = method.parse().unwrap();
            request.path = path.to_owned();
            assert!(refused(&request), "{method} {path}");
        }
        for (method, path, query) in [
            ("POST", "/cgi-bin/data.cgi", Some("cfg_upload")),
            ("POST", "/cgi-bin/data.cgi", Some("image_upload")),
            ("POST", "/cgi-bin/data.cgi", Some("upload_status")),
            ("POST", "/cgi-bin/data.cgi", Some("IMAGE_CHECK")),
            ("POST", "/cgi-bin/data.cgi", Some("")),
            ("POST", "/cgi-bin/data.cgi", None),
            ("GET", "/cgi-bin/data.cgi", Some("image_check")),
            ("GET", "/cgi-bin/data.cgi", Some("cancel_proc")),
            ("POST", "/cgi-bin/data.cgi?image_check", None),
            ("POST", "/cgi-bin/other.cgi", Some("image_check")),
            ("POST", "//cgi-bin/data.cgi", Some("image_check")),
            ("POST", "/api/cgi-bin/data.cgi", Some("image_check")),
            ("POST", "/api/system/save", Some("image_check")),
        ] {
            let mut request = Request::check_image();
            request.method = method.parse().unwrap();
            request.path = path.to_owned();
            request.query = query;
            assert!(refused(&request), "{method} {path} {query:?}");
        }
        // Files only go to one place, and have to be firmware.
        let upload = Request::upload_image(version(), &image()).upload;
        for mut request in [
            Request::check_image(),
            Request::cancel_upload(),
            Request::upload_status(),
            Request::upgrade_status(),
            Request::write_image(PartitionId::Two),
            Request::save_to_flash(),
            Request::restart(),
        ] {
            request.upload = upload.clone();
            assert!(refused(&request), "{}", request.what);
        }
        for file in [&b""[..], b"PK\x03\x04", b"\x09\x60\x00\x02", b"#!/bin/sh"] {
            assert!(refused(&Request::upload_image(version(), file)));
        }
        let mut large = image();
        large.resize(FILE_LIMIT, 0);
        assert!(refused(&Request::upload_image(version(), &large)));
        let mut both = Request::upload_image(version(), &image());
        both.body = Some(json!({}));
        assert!(refused(&both));
        // The values of these requests do not go anywhere else, either.
        for body in [
            good,
            json!({"activePartition": 1}),
            json!({"factoryReset": false, "reboot": false}),
            json!([{"deep": {"UpgradeURL": "x"}}]),
            json!({"restoreURL": "file://tmp/Config.conf"}),
            json!({"tftpServer": "192.0.2.1"}),
        ] {
            let mut request = Request::restart();
            request.body = Some(body.clone());
            assert!(refused(&request), "{body}");
        }
    }

    #[test]
    fn what_must_not_happen_twice_is_sent_once() {
        let address = NewAddress {
            vlan: 1,
            ip: Ipv4Addr::new(192, 0, 2, 9),
            mask: Ipv4Addr::new(255, 255, 255, 0),
            gateway: None,
            dns1: String::new(),
            dns2: String::new(),
        };
        for request in [
            Request::restart(),
            Request::cable_test(3),
            Request::password("admin", "made-up", "Admin"),
            Request::address(&address),
            Request::clock("2026-11-30T12:00:00+00:00"),
            Request::write_image(PartitionId::Two),
            Request::start_from(PartitionId::Two),
            Request::upload_image(version(), &image()),
        ] {
            assert!(request.once, "{}", request.what);
        }
        assert!(!Request::save_to_flash().once);
    }

    #[test]
    fn areas_without_settings_cannot_be_changed() {
        for &area in Area::ALL.iter().filter(|area| area.fields().is_empty()) {
            let request = Request::settings(
                area,
                None,
                &wanted(json!({"enable": true})),
                &settings(area, json!({})),
            );
            assert!(matches!(request, Err(Error::NotSettable { .. })), "{area}");
        }
    }

    #[test]
    fn values_that_are_needed_and_missing_are_errors() {
        let now = settings(Area::Cli, json!({"telnetEnable": true}));
        let request = Request::settings(Area::Cli, None, &wanted(json!({"sshEnable": true})), &now);
        let error = request.err().unwrap().to_string();
        assert!(error.contains("timeout"), "{error}");
        let now = settings(Area::Eee, json!([]));
        let request = Request::settings(Area::Eee, None, &wanted(json!({"enable": true})), &now);
        assert!(matches!(request, Err(Error::Ports { .. })));
    }
}
