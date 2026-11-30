//! The settings of a NetworkManager profile.
//!
//! A profile is a set of settings that NetworkManager applies to a network adapter. [`Settings`] holds all of
//! them, including those that this library does not know. [`PROPERTIES`] lists those that it can read and
//! change by name. The names are the ones that `nmcli` uses.
//!
//! NetworkManager sends addresses, routes and DNS servers twice, in an old and a new form. When it gets both
//! back, it ignores the new one. So the old form is dropped right after reading.
//!
//! Secrets, such as WiFi passwords, are never part of the settings that NetworkManager sends. When settings
//! without secrets are stored, it keeps the ones it has.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use zbus::{OwnedVariant, Variant};

use crate::address::{Cidr, MacAddress};
use crate::error::{Error, Result};
use crate::value::Value;

/// Settings in the form that D-Bus has them in.
pub(crate) type Wire = HashMap<String, HashMap<String, OwnedVariant>>;

const ETHERNET: &str = "802-3-ethernet";
const WIFI: &str = "802-11-wireless";
const WIFI_SECURITY: &str = "802-11-wireless-security";

/// Old forms, and the ones that replace them.
const LEGACY: [(&str, &str); 3] = [
    ("addresses", "address-data"),
    ("routes", "route-data"),
    ("dns", "dns-data"),
];

/// Settings that NetworkManager keeps track of by itself.
const BOOKKEEPING: [(&str, &str); 2] = [("connection", "timestamp"), (WIFI, "seen-bssids")];

/// What properties are if they are not set. NetworkManager leaves out some that have these values.
const DEFAULTS: [(&str, &str); 26] = [
    ("connection.autoconnect", "yes"),
    ("connection.autoconnect-priority", "0"),
    ("connection.metered", "unknown"),
    ("connection.mdns", "default"),
    ("connection.llmnr", "default"),
    ("ethernet.mtu", "0"),
    ("ethernet.auto-negotiate", "no"),
    ("ethernet.speed", "0"),
    ("wifi.channel", "0"),
    ("wifi.powersave", "default"),
    ("wifi.hidden", "no"),
    ("wifi.mtu", "0"),
    ("wifi-security.pmf", "default"),
    ("ipv4.route-metric", "-1"),
    ("ipv4.route-table", "0"),
    ("ipv4.never-default", "no"),
    ("ipv4.ignore-auto-routes", "no"),
    ("ipv4.ignore-auto-dns", "no"),
    ("ipv4.dns-priority", "0"),
    ("ipv4.may-fail", "yes"),
    ("ipv6.route-metric", "-1"),
    ("ipv6.never-default", "no"),
    ("ipv6.ignore-auto-dns", "no"),
    ("ipv6.may-fail", "yes"),
    ("ipv6.addr-gen-mode", "default"),
    ("ipv6.ip6-privacy", "unknown"),
];

/// All settings of a profile, in sections.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Settings {
    sections: BTreeMap<String, BTreeMap<String, Value>>,
}

/// A property that differs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PropertyDiff {
    /// The property's name.
    pub name: String,
    /// The first value, as text. `None` if it is not set.
    pub before: Option<String>,
    /// The second value.
    pub after: Option<String>,
}

impl Settings {
    /// Settings without anything.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Settings of a new profile for an Ethernet adapter. It does not say yet what to do with it.
    pub fn ethernet(name: &str, interface: &str) -> Result<Self> {
        let mut settings = Self::of_kind(ETHERNET, name)?;
        settings.set("connection.interface-name", interface)?;
        Ok(settings)
    }

    /// Settings of a new profile for an adapter that only exists in software, and that NetworkManager makes.
    /// It is meant for tests.
    pub fn dummy(name: &str, interface: &str) -> Result<Self> {
        let mut settings = Self::of_kind("dummy", name)?;
        settings.set("connection.interface-name", interface)?;
        Ok(settings)
    }

    /// Settings of a new profile for a WiFi network with a password. Any adapter can use it.
    ///
    /// NetworkManager and the network agree on the best of WPA2 and WPA3.
    pub fn wifi(name: &str, ssid: &str, password: &str) -> Result<Self> {
        let mut settings = Self::of_kind(WIFI, name)?;
        settings.set("wifi.ssid", ssid)?;
        settings.set("wifi-security.key-mgmt", "wpa-psk")?;
        settings.set("wifi-security.psk", password)?;
        Ok(settings)
    }

    fn of_kind(kind: &str, name: &str) -> Result<Self> {
        let uuid = std::fs::read_to_string("/proc/sys/kernel/random/uuid")
            .map_err(|source| Error::io("make a UUID", source))?;
        let mut settings = Self::new();
        settings.set_raw("connection", "type", Value::Text(kind.to_owned()));
        settings.set_raw("connection", "uuid", Value::Text(uuid.trim().to_owned()));
        settings.set("connection.id", name)?;
        Ok(settings)
    }

    /// Makes this the profile of an adapter that only leads to one network: a static address, and nothing
    /// that could attract other traffic.
    ///
    /// NetworkManager's default is to take a default route, DNS servers and IPv6 prefixes from whatever is at
    /// the other end of the cable.
    pub fn isolate(&mut self, interface: &str, address: Cidr) -> Result<()> {
        for (name, value) in isolated(interface, address) {
            self.set(name, &value)?;
        }
        Ok(())
    }

    /// How these settings differ from what [`Settings::isolate`] would make them.
    pub fn isolation_diff(&self, interface: &str, address: Cidr) -> Result<Vec<PropertyDiff>> {
        let mut wanted = self.clone();
        wanted.isolate(interface, address)?;
        Ok(self.diff(&wanted))
    }

    /// A value by its D-Bus names.
    #[must_use]
    pub fn raw(&self, section: &str, key: &str) -> Option<&Value> {
        self.sections.get(section)?.get(key)
    }

    /// Sets a value by its D-Bus names.
    pub fn set_raw(&mut self, section: &str, key: &str, value: Value) {
        let section = self.sections.entry(section.to_owned()).or_default();
        section.insert(key.to_owned(), value);
    }

    fn text(&self, section: &str, key: &str) -> Option<&str> {
        self.raw(section, key)?.as_text()
    }

    /// The profile's name.
    #[must_use]
    pub fn id(&self) -> Option<&str> {
        self.text("connection", "id")
    }

    /// What identifies the profile, even if its name changes.
    #[must_use]
    pub fn uuid(&self) -> Option<&str> {
        self.text("connection", "uuid")
    }

    /// The kind of adapter that the profile is for, such as `802-3-ethernet`.
    #[must_use]
    pub fn kind(&self) -> Option<&str> {
        self.text("connection", "type")
    }

    /// The adapter that the profile is for, if it is limited to one.
    #[must_use]
    pub fn interface(&self) -> Option<&str> {
        self.text("connection", "interface-name")
            .filter(|name| !name.is_empty())
    }

    /// Whether NetworkManager uses the profile by itself.
    #[must_use]
    pub fn autoconnect(&self) -> bool {
        self.raw("connection", "autoconnect")
            .and_then(Value::as_bool)
            .unwrap_or(true)
    }

    /// The name of the WiFi network, if the profile is for one.
    #[must_use]
    pub fn ssid(&self) -> Option<Vec<u8>> {
        self.raw(WIFI, "ssid")?.as_bytes()
    }

    /// The static addresses.
    #[must_use]
    pub fn addresses(&self) -> Vec<Cidr> {
        ["ipv4", "ipv6"]
            .iter()
            .filter_map(|section| self.raw(section, "address-data")?.as_list())
            .flatten()
            .filter_map(read_address)
            .collect()
    }

    /// The value of a property as text. `None` if it is not set, so that NetworkManager's default applies.
    ///
    /// # Errors
    ///
    /// When there is no such property.
    pub fn get(&self, name: &str) -> Result<Option<String>> {
        let property = Property::find(name)?;
        Ok(self
            .raw(property.section, property.key)
            .filter(|value| !value.is_empty())
            .map(|value| property.kind.show(value)))
    }

    /// Sets a property from text. An empty text removes it.
    ///
    /// # Errors
    ///
    /// When there is no such property, or when it cannot have this value.
    pub fn set(&mut self, name: &str, text: &str) -> Result<()> {
        let property = Property::find(name)?;
        let text = text.trim();
        let value = if text.is_empty() {
            None
        } else {
            Some(property.parse(text)?)
        };
        let Some(value) = value else {
            if let Some(section) = self.sections.get_mut(property.section) {
                section.remove(property.key);
            }
            return Ok(());
        };
        if property.section == WIFI_SECURITY {
            // NetworkManager only looks at the security settings if this says so.
            self.set_raw(WIFI, "security", Value::Text(WIFI_SECURITY.to_owned()));
        }
        self.set_raw(property.section, property.key, value);
        Ok(())
    }

    /// All settings as text, with the names of [`PROPERTIES`] where there is one. Without those that are not
    /// set, and without secrets.
    #[must_use]
    pub fn list(&self) -> BTreeMap<String, String> {
        let mut list = BTreeMap::new();
        for (section, keys) in &self.sections {
            for (key, value) in keys {
                if value.is_empty() {
                    continue;
                }
                let known = Property::for_key(section, key);
                let name =
                    known.map_or_else(|| format!("{section}.{key}"), |known| known.name.to_owned());
                let text = match known {
                    Some(property) if property.kind == Kind::Secret => "(hidden)".to_owned(),
                    Some(property) => property.kind.show(value),
                    None if is_secret(key) => "(hidden)".to_owned(),
                    None => value.to_string(),
                };
                list.insert(name, text);
            }
        }
        list
    }

    /// What differs, apart from what NetworkManager keeps track of by itself. A property that is not set is the
    /// same as one that is set to its default.
    #[must_use]
    pub fn diff(&self, after: &Self) -> Vec<PropertyDiff> {
        let without = |settings: &Self| {
            let mut settings = settings.clone();
            for (section, key) in BOOKKEEPING {
                if let Some(section) = settings.sections.get_mut(section) {
                    section.remove(key);
                }
            }
            let mut list = settings.list();
            list.retain(|name, value| !DEFAULTS.contains(&(name.as_str(), value.as_str())));
            list
        };
        let (before, after) = (without(self), without(after));
        let mut names: Vec<_> = before.keys().chain(after.keys()).collect();
        names.sort();
        names.dedup();
        names
            .into_iter()
            .filter(|name| before.get(*name) != after.get(*name))
            .map(|name| PropertyDiff {
                name: name.clone(),
                before: before.get(name).cloned(),
                after: after.get(name).cloned(),
            })
            .collect()
    }

    /// Whether the profile is of no use without a secret.
    #[must_use]
    pub fn needs_secrets(&self) -> bool {
        let security = self.text(WIFI_SECURITY, "key-mgmt");
        security.is_some_and(|security| !matches!(security, "none" | "owe"))
    }

    /// Removes secrets, for settings that are stored elsewhere.
    pub fn remove_secrets(&mut self) {
        for keys in self.sections.values_mut() {
            keys.retain(|key, _| !is_secret(key));
        }
    }

    /// Reads what NetworkManager sent.
    pub(crate) fn from_wire(wire: &Wire) -> Result<Self> {
        let mut sections = BTreeMap::new();
        for (section, keys) in wire {
            let mut values = BTreeMap::new();
            for (key, value) in keys {
                values.insert(key.clone(), Value::from_variant(value)?);
            }
            for (old, new) in LEGACY {
                if values.contains_key(new) {
                    values.remove(old);
                }
            }
            sections.insert(section.clone(), values);
        }
        Ok(Self { sections })
    }

    /// The settings in the form that NetworkManager takes.
    pub(crate) fn to_wire(&self) -> Result<HashMap<&str, HashMap<&str, Variant<'static>>>> {
        self.sections
            .iter()
            .map(|(section, keys)| {
                let keys = keys
                    .iter()
                    .map(|(key, value)| Ok((key.as_str(), value.to_variant()?)))
                    .collect::<Result<_>>()?;
                Ok((section.as_str(), keys))
            })
            .collect()
    }
}

/// The properties that isolate an adapter.
fn isolated(interface: &str, address: Cidr) -> Vec<(&'static str, String)> {
    let (own, other) = match address.address {
        IpAddr::V4(_) => ("ipv4", "ipv6"),
        IpAddr::V6(_) => ("ipv6", "ipv4"),
    };
    let mut properties = vec![
        ("connection.interface-name", interface.to_owned()),
        // Nothing means NetworkManager's defaults: yes, and 0. Profiles that it makes by itself have -999.
        ("connection.autoconnect", String::new()),
        ("connection.autoconnect-priority", String::new()),
    ];
    for property in PROPERTIES {
        let value = match property.key {
            _ if property.section == other => match property.key {
                "method" => "disabled",
                "address-data" | "route-data" | "gateway" | "dns-data" | "dns-search" => "",
                _ => continue,
            },
            _ if property.section != own => continue,
            "method" => "manual",
            "address-data" => {
                properties.push((property.name, address.to_string()));
                continue;
            }
            "never-default" | "ignore-auto-dns" => "yes",
            "gateway" | "dns-data" | "dns-search" | "route-data" => "",
            _ => continue,
        };
        properties.push((property.name, value.to_owned()));
    }
    properties
}

fn is_secret(key: &str) -> bool {
    [
        "psk",
        "password",
        "private-key",
        "secret",
        "pin",
        "leap",
        "wep-key",
    ]
    .iter()
    .any(|part| key.contains(part))
        && !key.ends_with("-flags")
        && !key.ends_with("-type")
}

/// A setting that can be read and changed by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Property {
    /// The name, such as `ipv4.method`.
    pub name: &'static str,
    /// What it does.
    pub about: &'static str,
    section: &'static str,
    key: &'static str,
    kind: Kind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Bool,
    I32,
    I64,
    U32,
    Text,
    Secret,
    /// One of a few texts.
    Choice(&'static [&'static str]),
    /// One of a few numbers that have names.
    Named(&'static [(i32, &'static str)]),
    /// The same, stored without a sign.
    NamedU32(&'static [(u32, &'static str)]),
    /// Text stored as bytes.
    Bytes,
    Mac,
    Address,
    /// Texts, such as domains.
    Texts,
    /// IP addresses stored as texts.
    Servers,
    /// Addresses with prefixes.
    Cidrs,
    /// `NETWORK [via GATEWAY] [metric NUMBER]`
    Routes,
}

const SWITCH: Kind = Kind::Named(&[(-1, "default"), (0, "no"), (1, "resolve"), (2, "yes")]);

const fn property(
    name: &'static str,
    section: &'static str,
    key: &'static str,
    kind: Kind,
    about: &'static str,
) -> Property {
    Property {
        name,
        about,
        section,
        key,
        kind,
    }
}

/// The settings that can be read and changed by name.
#[rustfmt::skip]
pub const PROPERTIES: &[Property] = &[
    property("connection.id", "connection", "id", Kind::Text, "The profile's name"),
    property("connection.interface-name", "connection", "interface-name", Kind::Text, "The adapter that the profile is for"),
    property("connection.autoconnect", "connection", "autoconnect", Kind::Bool, "Whether NetworkManager uses the profile by itself"),
    property("connection.autoconnect-priority", "connection", "autoconnect-priority", Kind::I32, "Which profile wins if there are several. From -999 to 999"),
    property("connection.metered", "connection", "metered", Kind::Named(&[(0, "unknown"), (1, "yes"), (2, "no")]), "Whether programs should save data"),
    property("connection.mdns", "connection", "mdns", SWITCH, "Names that end in .local, by systemd-resolved"),
    property("connection.llmnr", "connection", "llmnr", SWITCH, "Link-local names, by systemd-resolved"),
    property("ethernet.mtu", ETHERNET, "mtu", Kind::U32, "The largest packet"),
    property("ethernet.auto-negotiate", ETHERNET, "auto-negotiate", Kind::Bool, "Whether speed and duplex are negotiated"),
    property("ethernet.speed", ETHERNET, "speed", Kind::U32, "The speed in Mbps, with ethernet.duplex"),
    property("ethernet.duplex", ETHERNET, "duplex", Kind::Choice(&["half", "full"]), "Whether both sides can send at once"),
    property("ethernet.cloned-mac-address", ETHERNET, "assigned-mac-address", Kind::Text, "The hardware address to use: one, or preserve, permanent, random, stable"),
    property("ethtool.eee-enabled", "ethtool", "eee-enabled", Kind::Bool, "Energy Efficient Ethernet"),
    property("ethtool.pause-autoneg", "ethtool", "pause-autoneg", Kind::Bool, "Whether flow control is negotiated"),
    property("ethtool.pause-rx", "ethtool", "pause-rx", Kind::Bool, "Whether the adapter obeys flow control"),
    property("ethtool.pause-tx", "ethtool", "pause-tx", Kind::Bool, "Whether the adapter uses flow control"),
    property("wifi.ssid", WIFI, "ssid", Kind::Bytes, "The network's name"),
    property("wifi.bssid", WIFI, "bssid", Kind::Mac, "The only access point to use. Also stops roaming"),
    property("wifi.band", WIFI, "band", Kind::Choice(&["a", "bg", "6GHz"]), "The only band to use: a is 5 GHz, bg is 2.4 GHz"),
    property("wifi.channel", WIFI, "channel", Kind::U32, "The only channel to use, with wifi.band"),
    property("wifi.powersave", WIFI, "powersave", Kind::NamedU32(&[(0, "default"), (1, "ignore"), (2, "disable"), (3, "enable")]), "Whether the adapter sleeps between packets"),
    property("wifi.hidden", WIFI, "hidden", Kind::Bool, "Whether the network hides its name"),
    property("wifi.mtu", WIFI, "mtu", Kind::U32, "The largest packet"),
    property("wifi.cloned-mac-address", WIFI, "assigned-mac-address", Kind::Text, "The hardware address to use: one, or preserve, permanent, random, stable, stable-ssid"),
    property("wifi-security.key-mgmt", WIFI_SECURITY, "key-mgmt", Kind::Choice(&["none", "owe", "wpa-psk", "sae", "wpa-eap"]), "How to join: wpa-psk is WPA2 or WPA3 with a password, sae only WPA3"),
    property("wifi-security.pmf", WIFI_SECURITY, "pmf", Kind::Named(&[(0, "default"), (1, "disable"), (2, "optional"), (3, "required")]), "Protected management frames"),
    property("wifi-security.psk", WIFI_SECURITY, "psk", Kind::Secret, "The password"),
    property("ipv4.method", "ipv4", "method", Kind::Choice(&["auto", "manual", "disabled", "link-local", "shared"]), "Where addresses come from"),
    property("ipv4.addresses", "ipv4", "address-data", Kind::Cidrs, "Static addresses, such as 192.0.2.2/24"),
    property("ipv4.gateway", "ipv4", "gateway", Kind::Address, "The static default route"),
    property("ipv4.routes", "ipv4", "route-data", Kind::Routes, "Static routes, such as 198.51.100.0/24 via 192.0.2.1 metric 50"),
    property("ipv4.route-metric", "ipv4", "route-metric", Kind::I64, "Which route wins if there are several. Lower is better"),
    property("ipv4.route-table", "ipv4", "route-table", Kind::U32, "The table for this adapter's routes"),
    property("ipv4.never-default", "ipv4", "never-default", Kind::Bool, "Whether a default route is out of the question"),
    property("ipv4.ignore-auto-routes", "ipv4", "ignore-auto-routes", Kind::Bool, "Whether routes that the network offers are ignored"),
    property("ipv4.ignore-auto-dns", "ipv4", "ignore-auto-dns", Kind::Bool, "Whether DNS servers that the network offers are ignored"),
    property("ipv4.dns", "ipv4", "dns-data", Kind::Servers, "DNS servers"),
    property("ipv4.dns-search", "ipv4", "dns-search", Kind::Texts, "Domains to try for short names. ~domain only chooses the servers"),
    property("ipv4.dns-priority", "ipv4", "dns-priority", Kind::I32, "Whose DNS servers are used. Lower is better, negative excludes others"),
    property("ipv4.may-fail", "ipv4", "may-fail", Kind::Bool, "Whether the profile counts as working without IPv4"),
    property("ipv4.dhcp-send-hostname", "ipv4", "dhcp-send-hostname", Kind::Bool, "Whether the network learns this computer's name"),
    property("ipv6.method", "ipv6", "method", Kind::Choice(&["auto", "dhcp", "manual", "link-local", "disabled", "ignore", "shared"]), "Where addresses come from"),
    property("ipv6.addresses", "ipv6", "address-data", Kind::Cidrs, "Static addresses, such as 2001:db8::2/64"),
    property("ipv6.gateway", "ipv6", "gateway", Kind::Address, "The static default route"),
    property("ipv6.routes", "ipv6", "route-data", Kind::Routes, "Static routes, such as 2001:db8:1::/64 via 2001:db8::1"),
    property("ipv6.route-metric", "ipv6", "route-metric", Kind::I64, "Which route wins if there are several. Lower is better"),
    property("ipv6.route-table", "ipv6", "route-table", Kind::U32, "The table for this adapter's routes"),
    property("ipv6.never-default", "ipv6", "never-default", Kind::Bool, "Whether a default route is out of the question"),
    property("ipv6.ignore-auto-routes", "ipv6", "ignore-auto-routes", Kind::Bool, "Whether routes that the network offers are ignored"),
    property("ipv6.ignore-auto-dns", "ipv6", "ignore-auto-dns", Kind::Bool, "Whether DNS servers that the network offers are ignored"),
    property("ipv6.dns", "ipv6", "dns-data", Kind::Servers, "DNS servers"),
    property("ipv6.dns-search", "ipv6", "dns-search", Kind::Texts, "Domains to try for short names. ~domain only chooses the servers"),
    property("ipv6.dns-priority", "ipv6", "dns-priority", Kind::I32, "Whose DNS servers are used. Lower is better, negative excludes others"),
    property("ipv6.may-fail", "ipv6", "may-fail", Kind::Bool, "Whether the profile counts as working without IPv6"),
    property("ipv6.addr-gen-mode", "ipv6", "addr-gen-mode", Kind::Named(&[(0, "eui64"), (1, "stable-privacy"), (2, "default-or-eui64"), (3, "default")]), "How the computer's part of an address is made"),
    property("ipv6.ip6-privacy", "ipv6", "ip6-privacy", Kind::Named(&[(-1, "unknown"), (0, "disabled"), (1, "prefer-public"), (2, "prefer-temporary")]), "Whether addresses change over time"),
];

impl Property {
    /// Finds a property by name.
    ///
    /// # Errors
    ///
    /// When there is none.
    pub fn find(name: &str) -> Result<&'static Self> {
        PROPERTIES
            .iter()
            .find(|property| property.name == name)
            .ok_or_else(|| Error::NoSuchProperty {
                name: name.to_owned(),
                known: similar(name),
            })
    }

    fn for_key(section: &str, key: &str) -> Option<&'static Self> {
        PROPERTIES
            .iter()
            .find(|property| property.section == section && property.key == key)
    }

    /// What values it takes.
    #[must_use]
    pub fn values(&self) -> String {
        match self.kind {
            Kind::Bool => "yes, no".to_owned(),
            Kind::I32 | Kind::I64 | Kind::U32 => "a number".to_owned(),
            Kind::Text | Kind::Bytes => "a text".to_owned(),
            Kind::Secret => "a secret text".to_owned(),
            Kind::Choice(choices) => choices.join(", "),
            Kind::Named(names) => names.iter().map(|(_, n)| *n).collect::<Vec<_>>().join(", "),
            Kind::NamedU32(names) => names.iter().map(|(_, n)| *n).collect::<Vec<_>>().join(", "),
            Kind::Mac => "a hardware address".to_owned(),
            Kind::Address => "an IP address".to_owned(),
            Kind::Texts => "texts with commas between them".to_owned(),
            Kind::Servers => "IP addresses with commas between them".to_owned(),
            Kind::Cidrs => "addresses with prefixes, and commas between them".to_owned(),
            Kind::Routes => "routes with commas between them".to_owned(),
        }
    }

    /// Whether the value must not be shown.
    #[must_use]
    pub fn is_secret(&self) -> bool {
        self.kind == Kind::Secret
    }

    fn parse(&self, text: &str) -> Result<Value> {
        let invalid = |why: String| Error::InvalidValue {
            name: self.name.to_owned(),
            value: if self.is_secret() {
                "(hidden)".to_owned()
            } else {
                text.to_owned()
            },
            why,
        };
        let expected = || invalid(format!("it takes {}", self.values()));
        let items = || {
            text.split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
        };
        let family = |address: IpAddr| match self.section {
            "ipv4" => address.is_ipv4(),
            "ipv6" => address.is_ipv6(),
            _ => true,
        };
        Ok(match self.kind {
            Kind::Bool => Value::Bool(match text {
                "yes" | "true" | "on" => true,
                "no" | "false" | "off" => false,
                _ => return Err(expected()),
            }),
            Kind::I32 => Value::I32(text.parse().map_err(|_| expected())?),
            Kind::I64 => Value::I64(text.parse().map_err(|_| expected())?),
            Kind::U32 => Value::U32(text.parse().map_err(|_| expected())?),
            Kind::Text | Kind::Secret => Value::Text(text.to_owned()),
            Kind::Choice(choices) if choices.contains(&text) => Value::Text(text.to_owned()),
            Kind::Choice(_) => return Err(expected()),
            Kind::Named(names) => {
                let found = names.iter().find(|(_, name)| *name == text);
                Value::I32(found.ok_or_else(expected)?.0)
            }
            Kind::NamedU32(names) => {
                let found = names.iter().find(|(_, name)| *name == text);
                Value::U32(found.ok_or_else(expected)?.0)
            }
            Kind::Bytes if text.len() > 32 => {
                return Err(invalid("it has at most 32 bytes".to_owned()));
            }
            Kind::Bytes => Value::bytes(text.as_bytes()),
            Kind::Mac => Value::bytes(&text.parse::<MacAddress>().map_err(|_| expected())?.0),
            Kind::Address => {
                let address: IpAddr = text.parse().map_err(|_| expected())?;
                if !family(address) {
                    return Err(expected());
                }
                Value::Text(address.to_string())
            }
            Kind::Texts => Value::texts(items()),
            Kind::Servers => Value::texts(
                items()
                    .map(|item| {
                        let address: IpAddr = item.parse().map_err(|_| expected())?;
                        if !family(address) {
                            return Err(expected());
                        }
                        Ok(address.to_string())
                    })
                    .collect::<Result<Vec<_>>>()?,
            ),
            Kind::Cidrs => Value::records(
                items()
                    .map(|item| {
                        let cidr: Cidr = item.parse().map_err(|_| expected())?;
                        if !family(cidr.address) {
                            return Err(expected());
                        }
                        Ok(vec![
                            ("address", Value::Text(cidr.address.to_string())),
                            ("prefix", Value::U32(cidr.prefix.into())),
                        ])
                    })
                    .collect::<Result<Vec<_>>>()?,
            ),
            Kind::Routes => Value::records(
                items()
                    .map(|item| parse_route(item).filter(|(to, _)| family(to.address)))
                    .map(|route| route.map(|(_, record)| record).ok_or_else(expected))
                    .collect::<Result<Vec<_>>>()?,
            ),
        })
    }
}

fn parse_route(text: &str) -> Option<(Cidr, Vec<(&'static str, Value)>)> {
    let mut words = text.split_whitespace();
    let to: Cidr = words.next()?.parse().ok()?;
    let mut record = vec![
        ("dest", Value::Text(to.address.to_string())),
        ("prefix", Value::U32(to.prefix.into())),
    ];
    while let Some(word) = words.next() {
        let value = words.next()?;
        record.push(match word {
            "via" => {
                let gateway: IpAddr = value.parse().ok()?;
                if gateway.is_ipv4() != to.address.is_ipv4() {
                    return None;
                }
                ("next-hop", Value::Text(gateway.to_string()))
            }
            "metric" => ("metric", Value::U32(value.parse().ok()?)),
            _ => return None,
        });
    }
    Some((to, record))
}

fn read_address(value: &Value) -> Option<Cidr> {
    let address = value.get("address")?.as_text()?.parse().ok()?;
    let prefix = value.get("prefix")?.as_integer()?.try_into().ok()?;
    Cidr::new(address, prefix)
}

impl Kind {
    fn show(self, value: &Value) -> String {
        let named = || -> Option<String> {
            Some(match self {
                Self::Named(names) => {
                    let number = value.as_integer()?;
                    let found = names
                        .iter()
                        .find(|(value, _)| i128::from(*value) == number)?;
                    found.1.to_owned()
                }
                Self::NamedU32(names) => {
                    let number = value.as_integer()?;
                    let found = names
                        .iter()
                        .find(|(value, _)| i128::from(*value) == number)?;
                    found.1.to_owned()
                }
                Self::Bytes => escape(&value.as_bytes()?),
                Self::Mac => MacAddress::from_bytes(&value.as_bytes()?)?.to_string(),
                Self::Cidrs => join(value, |item| Some(read_address(item)?.to_string()))?,
                Self::Routes => join(value, show_route)?,
                Self::Secret => "(hidden)".to_owned(),
                _ => return None,
            })
        };
        named().unwrap_or_else(|| value.to_string())
    }
}

fn join(value: &Value, show: impl Fn(&Value) -> Option<String>) -> Option<String> {
    let items: Option<Vec<_>> = value.as_list()?.iter().map(show).collect();
    Some(items?.join(", "))
}

fn show_route(value: &Value) -> Option<String> {
    let to = value.get("dest")?.as_text()?;
    let mut text = format!("{to}/{}", value.get("prefix")?);
    if let Some(gateway) = value.get("next-hop") {
        text.push_str(&format!(" via {gateway}"));
    }
    if let Some(metric) = value.get("metric") {
        text.push_str(&format!(" metric {metric}"));
    }
    Some(text)
}

/// Text from bytes that may have anything in them, such as the name of a WiFi network.
fn escape(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .flat_map(|c| {
            let escaped: Vec<char> = if c.is_control() {
                c.escape_default().collect()
            } else {
                vec![c]
            };
            escaped
        })
        .collect()
}

/// The names that look most like one that does not exist.
fn similar(name: &str) -> Vec<String> {
    let last = name.rsplit('.').next().unwrap_or(name);
    let first = name.split('.').next().unwrap_or(name);
    let names = |matches: &dyn Fn(&str) -> bool| -> Vec<String> {
        PROPERTIES
            .iter()
            .map(|property| property.name)
            .filter(|known| matches(known))
            .map(str::to_owned)
            .collect()
    };
    let close = names(&|known| !last.is_empty() && known.ends_with(&format!(".{last}")));
    if !close.is_empty() {
        return close;
    }
    names(&|known| known.starts_with(&format!("{first}.")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zbus::Signature;

    fn cidr(text: &str) -> Cidr {
        text.parse().unwrap()
    }

    /// The settings of an adapter that NetworkManager set up by itself.
    fn automatic() -> Settings {
        let mut settings = Settings::ethernet("Wired connection 2", "eth9").unwrap();
        settings.set_raw("connection", "uuid", Value::Text("the-uuid".to_owned()));
        settings.set_raw("connection", "timestamp", Value::U64(1));
        settings
            .set("connection.autoconnect-priority", "-999")
            .unwrap();
        for family in ["ipv4", "ipv6"] {
            settings.set(&format!("{family}.method"), "auto").unwrap();
            settings.set_raw(family, "address-data", Value::records(vec![]));
        }
        settings
    }

    #[test]
    fn property_names_and_keys_are_unique() {
        for (at, property) in PROPERTIES.iter().enumerate() {
            for other in &PROPERTIES[..at] {
                assert_ne!(property.name, other.name);
                assert_ne!((property.section, property.key), (other.section, other.key));
            }
        }
    }

    #[test]
    fn values_are_read_back_as_they_were_set() {
        for (name, text) in [
            ("connection.autoconnect", "no"),
            ("connection.autoconnect-priority", "-999"),
            ("connection.mdns", "resolve"),
            ("ethernet.mtu", "9000"),
            ("wifi.ssid", "a network"),
            ("wifi.bssid", "02:00:00:00:00:01"),
            ("wifi.powersave", "disable"),
            ("wifi-security.pmf", "required"),
            ("ipv4.method", "manual"),
            ("ipv4.addresses", "192.0.2.2/24, 192.0.2.3/24"),
            ("ipv4.gateway", "192.0.2.1"),
            (
                "ipv4.routes",
                "198.51.100.0/24 via 192.0.2.1 metric 50, 203.0.113.0/24",
            ),
            ("ipv4.route-metric", "-1"),
            ("ipv4.dns", "192.0.2.1, 192.0.2.4"),
            ("ipv4.dns-search", "example.com, ~example.net"),
            ("ipv6.addresses", "2001:db8::2/64"),
            ("ipv6.ip6-privacy", "unknown"),
            ("ethtool.eee-enabled", "no"),
        ] {
            let mut settings = Settings::new();
            settings.set(name, text).unwrap();
            assert_eq!(settings.get(name).unwrap().as_deref(), Some(text), "{name}");
            let text = serde_json::to_string(&settings).unwrap();
            assert_eq!(serde_json::from_str::<Settings>(&text).unwrap(), settings);
            settings.set(name, "").unwrap();
            assert_eq!(settings.get(name).unwrap(), None, "{name}");
        }
    }

    #[test]
    fn wrong_values_are_refused() {
        for (name, text) in [
            ("connection.autoconnect", "maybe"),
            ("connection.mdns", "1"),
            ("ethernet.mtu", "-1"),
            ("ethernet.duplex", "both"),
            ("wifi.ssid", "a name that is longer than thirty-two bytes"),
            ("wifi.bssid", "02:00:00"),
            ("ipv4.method", "static"),
            ("ipv4.addresses", "192.0.2.2"),
            ("ipv4.addresses", "2001:db8::2/64"),
            ("ipv6.addresses", "192.0.2.2/24"),
            ("ipv4.gateway", "2001:db8::1"),
            ("ipv4.dns", "192.0.2.1, name"),
            ("ipv4.routes", "198.51.100.0/24 via 2001:db8::1"),
            ("ipv4.routes", "198.51.100.0/24 via"),
            ("ipv4.routes", "198.51.100.0/24 dev eth9"),
        ] {
            let mut settings = Settings::new();
            let error = settings.set(name, text).unwrap_err();
            assert!(matches!(error, Error::InvalidValue { .. }), "{name} {text}");
            assert_eq!(settings, Settings::new(), "{name} {text}");
        }
    }

    #[test]
    fn unknown_names_come_with_similar_ones() {
        let known = |name: &str| {
            let Err(Error::NoSuchProperty { known, .. }) = Property::find(name) else {
                panic!("{name}");
            };
            known
        };
        assert_eq!(known("ip4.gateway"), ["ipv4.gateway", "ipv6.gateway"]);
        assert!(known("wifi.power").contains(&"wifi.powersave".to_owned()));
        assert_eq!(known("nonsense"), [""; 0]);
    }

    #[test]
    fn secrets_are_not_shown() {
        let settings = Settings::wifi("home", "network", "the password").unwrap();
        let shown = format!(
            "{:?} {:?}",
            settings.list(),
            settings.get("wifi-security.psk")
        );
        assert!(!shown.contains("the password"));
        assert!(settings.needs_secrets() && !automatic().needs_secrets());
        assert_eq!(settings.ssid().unwrap(), b"network");
        assert_eq!(settings.text(WIFI, "security"), Some(WIFI_SECURITY));
        let mut stored = settings;
        stored.remove_secrets();
        assert!(
            !serde_json::to_string(&stored)
                .unwrap()
                .contains("the password")
        );
        assert_eq!(
            stored.get("wifi-security.key-mgmt").unwrap().unwrap(),
            "wpa-psk"
        );
        let error = Settings::new().set("wifi-security.psk", "").err();
        assert!(error.is_none());
    }

    #[test]
    fn an_isolated_adapter_attracts_nothing() {
        let mut settings = automatic();
        settings.set("ipv4.gateway", "192.0.2.1").unwrap();
        settings.set("ipv4.dns", "192.0.2.1").unwrap();
        settings.set("ipv6.routes", "2001:db8::/64").unwrap();
        settings.isolate("eth9", cidr("192.0.2.2/24")).unwrap();
        let list = settings.list();
        let wanted = BTreeMap::from(
            [
                ("connection.id", "Wired connection 2"),
                ("connection.interface-name", "eth9"),
                ("connection.timestamp", "1"),
                ("connection.type", "802-3-ethernet"),
                ("connection.uuid", "the-uuid"),
                ("ipv4.addresses", "192.0.2.2/24"),
                ("ipv4.ignore-auto-dns", "yes"),
                ("ipv4.method", "manual"),
                ("ipv4.never-default", "yes"),
                ("ipv6.method", "disabled"),
            ]
            .map(|(name, value)| (name.to_owned(), value.to_owned())),
        );
        assert_eq!(list, wanted);
        assert_eq!(settings.addresses(), [cidr("192.0.2.2/24")]);
        assert_eq!(
            settings
                .isolation_diff("eth9", cidr("192.0.2.2/24"))
                .unwrap(),
            []
        );
    }

    #[test]
    fn isolation_works_for_ipv6_too() {
        let mut settings = automatic();
        settings.isolate("eth9", cidr("2001:db8::2/64")).unwrap();
        assert_eq!(settings.get("ipv4.method").unwrap().unwrap(), "disabled");
        assert_eq!(settings.get("ipv6.method").unwrap().unwrap(), "manual");
        assert_eq!(settings.addresses(), [cidr("2001:db8::2/64")]);
    }

    #[test]
    fn differences_are_named() {
        let before = automatic();
        let diffs = before.isolation_diff("eth9", cidr("192.0.2.2/24")).unwrap();
        let names: Vec<_> = diffs.iter().map(|diff| diff.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "connection.autoconnect-priority",
                "ipv4.addresses",
                "ipv4.ignore-auto-dns",
                "ipv4.method",
                "ipv4.never-default",
                "ipv6.method",
            ]
        );
        assert_eq!(diffs[3].before.as_deref(), Some("auto"));
        assert_eq!(diffs[3].after.as_deref(), Some("manual"));
        let mut later = before.clone();
        later.set_raw("connection", "timestamp", Value::U64(2));
        assert_eq!(before.diff(&later), []);
    }

    #[test]
    fn defaults_make_no_difference() {
        for (name, value) in DEFAULTS {
            let mut settings = Settings::new();
            settings.set(name, value).unwrap();
            assert_eq!(settings.get(name).unwrap().as_deref(), Some(value));
            let others = settings.diff(&Settings::new());
            assert!(others.iter().all(|diff| diff.name != name), "{name}");
        }
    }

    #[test]
    fn the_old_form_of_addresses_is_dropped() {
        let mut settings = automatic();
        settings.set("ipv4.addresses", "192.0.2.2/24").unwrap();
        settings.set_raw(
            "ipv4",
            "addresses",
            Value::List {
                of: "au".parse().unwrap(),
                items: vec![],
            },
        );
        settings.set_raw(
            "ipv4",
            "dns",
            Value::List {
                of: Signature::U32,
                items: vec![],
            },
        );
        let wire: Wire = settings
            .to_wire()
            .unwrap()
            .into_iter()
            .map(|(section, keys)| {
                let keys = keys
                    .into_iter()
                    .map(|(key, value)| (key.to_owned(), value.try_into_owned().unwrap()));
                (section.to_owned(), keys.collect())
            })
            .collect();
        let read = Settings::from_wire(&wire).unwrap();
        assert_eq!(read.raw("ipv4", "addresses"), None);
        assert_eq!(read.addresses(), [cidr("192.0.2.2/24")]);
        // There is no new form to replace this one.
        assert!(read.raw("ipv4", "dns").is_some());
    }
}
