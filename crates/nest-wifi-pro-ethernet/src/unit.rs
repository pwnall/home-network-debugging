//! Reading the status that Nest WiFi Pro units tell everybody in the home network.
//!
//! Google does not document this API. `docs/nest-wifi-analysis.md` has what is known about it, and which
//! values mean less than their names say.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::time::Duration;

use reqwest::redirect::Policy;
use serde::{Serialize, Serializer};
use serde_json::{Map, Value};

use crate::error::{Error, Result};

/// The only thing that is ever requested. Other paths of the API change the unit.
const PATH: &str = "/api/v1/status";

const TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Answers are about two kilobytes long.
const LONGEST_ANSWER: usize = 1024 * 1024;

/// Texts that are longer are cut. They are only shown.
const LONGEST_TEXT: usize = 200;

/// Why an answer is not the status of a unit. Does not quote the answer, which can be private.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum NotAStatus {
    /// It is longer than a status can be.
    #[error("the answer is too long")]
    TooLong,
    /// It is not a JSON object.
    #[error("the answer is not a JSON object")]
    NotAnObject,
    /// It has no value that this library knows. Other devices have JSON objects as well, and so may units
    /// after an update of their software.
    #[error("the answer has none of the values of a status")]
    NothingKnown,
}

/// A Nest WiFi Pro unit.
#[derive(Debug, Clone)]
pub struct Unit {
    http: reqwest::Client,
    host: String,
    url: reqwest::Url,
}

impl Unit {
    /// A client for the unit at `host`, which is an address or a name, and can include a port.
    ///
    /// # Errors
    ///
    /// When `host` is not a host, or the HTTP client cannot be set up.
    pub fn new(host: &str) -> Result<Self> {
        Self::with_timeout(host, TIMEOUT)
    }

    /// Like [`Unit::new`], with another limit for a whole request.
    ///
    /// # Errors
    ///
    /// When `host` is not a host, or the HTTP client cannot be set up.
    pub fn with_timeout(host: &str, timeout: Duration) -> Result<Self> {
        let url = status_url(host).ok_or_else(|| Error::InvalidHost {
            host: host.to_owned(),
        })?;
        let http = reqwest::Client::builder()
            // Units are on the local network.
            .no_proxy()
            // Whoever answers with a redirect is not a unit.
            .redirect(Policy::none())
            // A unit can close a connection while it is being used again, and would seem to be gone.
            .pool_max_idle_per_host(0)
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(timeout)
            .build()
            .map_err(|source| Error::Http {
                host: host.to_owned(),
                source,
            })?;
        Ok(Self {
            http,
            host: host.to_owned(),
            url,
        })
    }

    /// The unit's address.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Reads the unit's status.
    ///
    /// # Errors
    ///
    /// When the unit cannot be reached, or the host is not a unit.
    pub async fn status(&self) -> Result<UnitStatus> {
        let body = self.raw_status().await?;
        UnitStatus::parse(&body).map_err(|source| self.not_a_unit(source))
    }

    /// Reads the unit's status as it is, whether or not it is understood. It is private: it can identify the
    /// home.
    ///
    /// # Errors
    ///
    /// When the unit cannot be reached, or has no status.
    pub async fn raw_status(&self) -> Result<Vec<u8>> {
        let failed = |source: reqwest::Error| Error::Http {
            host: self.host.clone(),
            source: source.without_url(),
        };
        let mut response = self
            .http
            .get(self.url.clone())
            .send()
            .await
            .map_err(failed)?;
        let status = response.status();
        if status != reqwest::StatusCode::OK {
            return Err(Error::Status {
                host: self.host.clone(),
                status: status.as_u16(),
            });
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(failed)? {
            if body.len() + chunk.len() > LONGEST_ANSWER {
                return Err(self.not_a_unit(NotAStatus::TooLong));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    fn not_a_unit(&self, source: NotAStatus) -> Error {
        Error::NotAUnit {
            host: self.host.clone(),
            source,
        }
    }
}

/// The address of a host's status. `None` if `host` could lead anywhere else.
fn status_url(host: &str) -> Option<reqwest::Url> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || "-._:[]".contains(c);
    if host.is_empty() || !host.chars().all(allowed) {
        return None;
    }
    let host = match host.parse::<Ipv6Addr>() {
        Ok(address) => format!("[{address}]"),
        Err(_) => host.to_owned(),
    };
    let url = reqwest::Url::parse(&format!("http://{host}{PATH}")).ok()?;
    (url.path() == PATH && url.host().is_some()).then_some(url)
}

/// What a unit is in its network.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Role {
    /// The router.
    Root,
    /// Another unit.
    Leaf,
    /// Something else, in the unit's words.
    Other(String),
}

impl From<String> for Role {
    fn from(role: String) -> Self {
        if role.eq_ignore_ascii_case("root") {
            Self::Root
        } else if role.eq_ignore_ascii_case("leaf") {
            Self::Leaf
        } else {
            Self::Other(role)
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Root => "root",
            Self::Leaf => "leaf",
            Self::Other(role) => role,
        })
    }
}

impl Serialize for Role {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// A kind of address on the side of the Internet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum WanKind {
    /// An address that is valid in the Internet.
    Public,
    /// An address of a local network. Addresses are translated twice then.
    Private,
    /// An address that an Internet provider shares between customers.
    CarrierNat,
    /// No address.
    None,
}

impl WanKind {
    /// The kind of an address.
    #[must_use]
    pub const fn of(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(address) => {
                let [a, b, ..] = address.octets();
                if address.is_unspecified() {
                    Self::None
                } else if a == 100 && b & 0xc0 == 64 {
                    Self::CarrierNat
                } else if address.is_private() || address.is_link_local() || address.is_loopback() {
                    Self::Private
                } else {
                    Self::Public
                }
            }
            IpAddr::V6(address) => {
                if address.is_unspecified() {
                    Self::None
                } else if address.is_unique_local()
                    || address.is_unicast_link_local()
                    || address.is_loopback()
                {
                    Self::Private
                } else {
                    Self::Public
                }
            }
        }
    }
}

impl fmt::Display for WanKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Public => "public",
            Self::Private => "private",
            Self::CarrierNat => "carrier NAT",
            Self::None => "none",
        })
    }
}

/// The radio between units.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Mesh {
    /// The interface, such as `mesh-6000mhz`.
    pub interface: Option<String>,
    /// The channel.
    pub channel: Option<u64>,
}

/// What a unit says about its Ethernet links. **This is unreliable:** units that were cabled said that they
/// had no link. The switch's ports and its table of addresses show whether a unit is wired.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ReportedLinks {
    /// `system.lan0Link`.
    pub lan0: Option<bool>,
    /// `wan.ethernetLink`.
    pub wan: Option<bool>,
}

/// What a unit says about itself. Values that it does not have are `None`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct UnitStatus {
    /// What the unit is in its network.
    pub role: Option<Role>,
    /// The time since the unit started.
    pub uptime_seconds: Option<u64>,
    /// The software version.
    pub software: Option<String>,
    /// The address on the side of the Internet, as text if it is not an address. Only the root's means
    /// something.
    pub wan_address: Option<String>,
    /// The radio between units.
    pub mesh: Mesh,
    /// Not to be relied on.
    pub unreliable_links: ReportedLinks,
}

impl UnitStatus {
    /// Parses an answer.
    ///
    /// # Errors
    ///
    /// When it is not a status.
    pub fn parse(body: &[u8]) -> Result<Self, NotAStatus> {
        let Ok(Value::Object(json)) = serde_json::from_slice(body) else {
            return Err(NotAStatus::NotAnObject);
        };
        let part = |name: &str| json.get(name).and_then(Value::as_object);
        let system = part("system");
        let wan = part("wan");
        let mesh = part("meshInfo");
        let status = Self {
            role: text(system, "groupRole").map(Role::from),
            uptime_seconds: number(system, "uptime"),
            software: text(part("software"), "softwareVersion"),
            wan_address: text(wan, "localIpAddress"),
            mesh: Mesh {
                interface: text(mesh, "mesh-interface"),
                channel: number(mesh, "mesh-channel"),
            },
            unreliable_links: ReportedLinks {
                lan0: flag(system, "lan0Link"),
                wan: flag(wan, "ethernetLink"),
            },
        };
        if status == Self::default() {
            return Err(NotAStatus::NothingKnown);
        }
        Ok(status)
    }

    /// The kind of the address on the side of the Internet. `None` if it is not known.
    #[must_use]
    pub fn wan_kind(&self) -> Option<WanKind> {
        match self.wan_address.as_deref()?.trim() {
            "" => Some(WanKind::None),
            address => address.parse().ok().map(WanKind::of),
        }
    }
}

fn text(part: Option<&Map<String, Value>>, name: &str) -> Option<String> {
    let text = match part?.get(name)? {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        _ => return None,
    };
    Some(text.chars().take(LONGEST_TEXT).collect())
}

/// A number, which can be a text as well.
fn number(part: Option<&Map<String, Value>>, name: &str) -> Option<u64> {
    match part?.get(name)? {
        Value::Number(number) => number.as_u64().or_else(|| {
            let number = number.as_f64()?;
            // Larger numbers would lose digits, and mean nothing here.
            (0.0..9e15).contains(&number).then_some(number as u64)
        }),
        Value::String(text) => text.trim().parse().ok(),
        _ => None,
    }
}

fn flag(part: Option<&Map<String, Value>>, name: &str) -> Option<bool> {
    part?.get(name)?.as_bool()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_cannot_lead_elsewhere() {
        for (host, url) in [
            ("192.0.2.1", "http://192.0.2.1/api/v1/status"),
            ("127.0.0.1:8080", "http://127.0.0.1:8080/api/v1/status"),
            ("2001:db8::1", "http://[2001:db8::1]/api/v1/status"),
            ("[2001:db8::1]:80", "http://[2001:db8::1]/api/v1/status"),
            ("unit.home", "http://unit.home/api/v1/status"),
        ] {
            assert_eq!(status_url(host).unwrap().as_str(), url);
        }
        for host in [
            "",
            "192.0.2.1/reboot",
            "192.0.2.1?",
            "192.0.2.1#",
            "user@192.0.2.1",
            "192.0.2.1:99999",
            "a b",
            "a%2fb",
            "..\\x",
            ":80",
        ] {
            assert!(status_url(host).is_none(), "{host:?}");
            assert!(matches!(Unit::new(host), Err(Error::InvalidHost { .. })));
        }
    }

    #[test]
    fn statuses_are_read() {
        let body = br#"{
            "system": {"groupRole": "root", "uptime": 1234, "lan0Link": true, "other": [1]},
            "software": {"softwareVersion": "3.78.518349"},
            "wan": {"localIpAddress": "192.0.2.7", "ethernetLink": false},
            "meshInfo": {"mesh-interface": "mesh-6000mhz", "mesh-channel": 37},
            "more": null
        }"#;
        let status = UnitStatus::parse(body).unwrap();
        assert_eq!(
            status,
            UnitStatus {
                role: Some(Role::Root),
                uptime_seconds: Some(1234),
                software: Some("3.78.518349".into()),
                wan_address: Some("192.0.2.7".into()),
                mesh: Mesh {
                    interface: Some("mesh-6000mhz".into()),
                    channel: Some(37),
                },
                unreliable_links: ReportedLinks {
                    lan0: Some(true),
                    wan: Some(false),
                },
            }
        );
        assert_eq!(status.wan_kind(), Some(WanKind::Public));
    }

    #[test]
    fn values_can_be_missing_or_of_another_type() {
        let parse = |body: &str| UnitStatus::parse(body.as_bytes()).unwrap();
        for (role, parsed) in [("ROOT", Role::Root), ("Leaf", Role::Leaf)] {
            let body = format!(r#"{{"system": {{"groupRole": "{role}"}}}}"#);
            assert_eq!(parse(&body).role, Some(parsed));
        }
        let odd = parse(
            r#"{"system": {"groupRole": "none", "uptime": "77", "lan0Link": "yes"}, "wan": [],
                "software": {"softwareVersion": 3}, "meshInfo": {"mesh-channel": "37"}}"#,
        );
        assert_eq!(odd.role, Some(Role::Other("none".into())));
        assert_eq!(odd.uptime_seconds, Some(77));
        assert_eq!(odd.unreliable_links, ReportedLinks::default());
        assert_eq!(odd.software.as_deref(), Some("3"));
        assert_eq!(odd.mesh.channel, Some(37));
        assert_eq!(odd.wan_kind(), None);
        let uptime = |uptime: &str| {
            let body = format!(r#"{{"system": {{"groupRole": "leaf", "uptime": {uptime}}}}}"#);
            parse(&body).uptime_seconds
        };
        assert_eq!(uptime("12.9"), Some(12));
        for wrong in ["-1", "1e30", "true", r#""soon""#] {
            assert_eq!(uptime(wrong), None, "{wrong}");
        }
        let long = format!(
            r#"{{"software": {{"softwareVersion": "{}"}}}}"#,
            "1".repeat(900)
        );
        assert_eq!(parse(&long).software.unwrap().len(), LONGEST_TEXT);
    }

    #[test]
    fn other_answers_are_not_statuses() {
        for body in ["", "<html>", "[]", "1"] {
            let error = UnitStatus::parse(body.as_bytes()).unwrap_err();
            assert_eq!(error, NotAStatus::NotAnObject, "{body}");
        }
        for body in [
            "{}",
            r#"{"private": "x"}"#,
            r#"{"setupState": "x"}"#,
            r#"{"system": null}"#,
            // A smart plug.
            r#"{"system": {"get_sysinfo": {}}}"#,
            r#"{"system": {"groupRole": null, "uptime": -1}, "wan": {"localIpAddress": []}}"#,
        ] {
            let error = UnitStatus::parse(body.as_bytes()).unwrap_err();
            assert_eq!(error, NotAStatus::NothingKnown, "{body}");
        }
        // One value is enough.
        assert!(UnitStatus::parse(br#"{"wan": {"localIpAddress": ""}}"#).is_ok());
    }

    #[test]
    fn kinds_of_wan_addresses_are_told_apart() {
        let kind = |address: &str| {
            UnitStatus {
                wan_address: Some(address.into()),
                ..UnitStatus::default()
            }
            .wan_kind()
        };
        assert_eq!(kind("198.51.100.7"), Some(WanKind::Public));
        assert_eq!(kind("2001:db8::1"), Some(WanKind::Public));
        for private in [
            "192.168.1.65",
            "10.0.0.1",
            "172.31.0.1",
            "169.254.1.1",
            "fd00::1",
        ] {
            assert_eq!(kind(private), Some(WanKind::Private), "{private}");
        }
        for shared in ["100.64.0.1", "100.127.255.1"] {
            assert_eq!(kind(shared), Some(WanKind::CarrierNat), "{shared}");
        }
        for public in ["100.63.0.1", "100.128.0.1"] {
            assert_eq!(kind(public), Some(WanKind::Public), "{public}");
        }
        for none in ["", " ", "0.0.0.0", "::"] {
            assert_eq!(kind(none), Some(WanKind::None), "{none:?}");
        }
        assert_eq!(kind("soon"), None);
    }
}
