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
//! without any secret are stored, it keeps the ones it has.

use std::collections::{BTreeMap, BTreeSet, HashMap};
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
const LEGACY: [(&str, &str); 6] = [
    ("addresses", "address-data"),
    ("routes", "route-data"),
    ("dns", "dns-data"),
    ("cloned-mac-address", "assigned-mac-address"),
    ("mac-address-randomization", "assigned-mac-address"),
    ("dhcp-send-hostname", "dhcp-send-hostname-v2"),
];

/// Settings that NetworkManager keeps track of by itself.
const BOOKKEEPING: [(&str, &str); 2] = [("connection", "timestamp"), (WIFI, "seen-bssids")];

/// Settings of an adapter that only change when a profile is used again. NetworkManager lets them differ when
/// it changes an adapter that is up, but ignores that.
const KEPT_WHILE_UP: [&str; 4] = ["id", "uuid", "stable-id", "autoconnect"];

/// Secrets, as libnm marks them. NetworkManager does not send them with other settings.
const SECRETS: [(&str, &[&str]); 9] = [
    (
        WIFI_SECURITY,
        &[
            "psk",
            "wep-key0",
            "wep-key1",
            "wep-key2",
            "wep-key3",
            "leap-password",
        ],
    ),
    (
        "802-1x",
        &[
            "ca-cert-password",
            "client-cert-password",
            "password",
            "password-raw",
            "phase2-ca-cert-password",
            "phase2-client-cert-password",
            "phase2-private-key-password",
            "pin",
            "private-key-password",
        ],
    ),
    ("adsl", &["password"]),
    ("cdma", &["password"]),
    ("gsm", &["initial-eps-bearer-password", "password", "pin"]),
    ("macsec", &["mka-cak"]),
    ("pppoe", &["password"]),
    ("vpn", &["secrets"]),
    ("wireguard", &["private-key"]),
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
    /// If the network has both WPA2 and WPA3, NetworkManager uses the better one. It does not use the profile
    /// for networks that only have WPA3.
    pub fn wifi(name: &str, ssid: &str, password: &str) -> Result<Self> {
        let mut settings = Self::of_kind(WIFI, name)?;
        settings.set_raw(WIFI, "mode", Value::Text("infrastructure".to_owned()));
        settings.set("ipv4.method", "auto")?;
        settings.set("ipv6.method", "auto")?;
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

    /// Sets a property from text. An empty text removes it. Spaces at the ends do not matter, except in the
    /// names of WiFi networks and in secrets.
    ///
    /// # Errors
    ///
    /// When there is no such property, or when it cannot have this value.
    pub fn set(&mut self, name: &str, text: &str) -> Result<()> {
        let property = Property::find(name)?;
        let text = match property.kind {
            Kind::Bytes | Kind::Secret => text,
            _ => text.trim(),
        };
        let value = match text {
            "" => None,
            text => Some(property.parse(text)?),
        };
        self.forget_old_forms(property);
        match (property.section, property.key) {
            (WIFI_SECURITY, "key-mgmt") => self.drop_required_protection(text),
            // NetworkManager drops it together with the method, also if it is not the default.
            (family @ ("ipv4" | "ipv6"), "method") if text == "disabled" => {
                self.remove_raw(family, "may-fail");
            }
            _ => {}
        }
        let Some(value) = value else {
            self.remove_raw(property.section, property.key);
            return Ok(());
        };
        if property.section == WIFI_SECURITY {
            // NetworkManager only looks at the security settings if this says so.
            self.set_raw(WIFI, "security", Value::Text(WIFI_SECURITY.to_owned()));
        }
        self.set_raw(property.section, property.key, value);
        Ok(())
    }

    fn remove_raw(&mut self, section: &str, key: &str) {
        if let Some(section) = self.sections.get_mut(section) {
            section.remove(key);
        }
    }

    /// The old form of a property would win.
    fn forget_old_forms(&mut self, property: &Property) {
        for (old, new) in LEGACY {
            if new == property.key {
                self.remove_raw(property.section, old);
            }
        }
    }

    /// Protected management frames are required by WPA3 and OWE. Netplan cannot express that for WPA2.
    fn drop_required_protection(&mut self, security: &str) {
        let required = self.raw(WIFI_SECURITY, "pmf") == Some(&Value::I32(3));
        let before = self.text(WIFI_SECURITY, "key-mgmt").unwrap_or_default();
        if required && needs_protection(before) && !needs_protection(security) {
            self.remove_raw(WIFI_SECURITY, "pmf");
        }
    }

    /// All settings as text, with the names of [`PROPERTIES`] where there is one. Without those that are not
    /// set, and without secrets.
    #[must_use]
    pub fn list(&self) -> BTreeMap<String, String> {
        let shown = self.shown(|_, _| true).into_iter();
        shown.map(|(name, shown)| (name, shown.text)).collect()
    }

    /// The settings that are set and that `matters` is true for, by name.
    fn shown(&self, matters: impl Fn(&str, &str) -> bool) -> BTreeMap<String, Shown<'_>> {
        let mut all = BTreeMap::new();
        for (section, keys) in &self.sections {
            for (key, value) in keys {
                if value.is_empty() || !matters(section, key) {
                    continue;
                }
                let known = Property::for_key(section, key);
                let name =
                    known.map_or_else(|| format!("{section}.{key}"), |known| known.name.to_owned());
                let hidden = is_hidden(section, key).then_some(value);
                let text = match (hidden, known) {
                    (Some(_), _) => "(hidden)".to_owned(),
                    (None, Some(property)) => property.kind.show(value),
                    (None, None) => value.to_string(),
                };
                all.insert(name, Shown { text, hidden });
            }
        }
        all
    }

    /// What differs, apart from what NetworkManager keeps track of by itself. A property that is not set is the
    /// same as one that is set to its default.
    #[must_use]
    pub fn diff(&self, after: &Self) -> Vec<PropertyDiff> {
        let matters = |section: &str, key: &str| !BOOKKEEPING.contains(&(section, key));
        Self::differences(self.shown(matters), after.shown(matters))
    }

    /// How the settings that an adapter has differ from these, which are those of its profile. Without secrets,
    /// and without what only changes when the profile is used again.
    #[must_use]
    pub fn diff_applied(&self, applied: &Self) -> Vec<PropertyDiff> {
        let matters = |section: &str, key: &str| {
            !BOOKKEEPING.contains(&(section, key))
                && !is_secret(section, key)
                && !(section == "connection" && KEPT_WHILE_UP.contains(&key))
        };
        Self::differences(self.shown(matters), applied.shown(matters))
    }

    fn differences<'a>(
        mut before: BTreeMap<String, Shown<'a>>,
        mut after: BTreeMap<String, Shown<'a>>,
    ) -> Vec<PropertyDiff> {
        for list in [&mut before, &mut after] {
            list.retain(|name, shown| !Property::is_default(name, &shown.text));
        }
        let names: BTreeSet<_> = before.keys().chain(after.keys()).cloned().collect();
        let text = |shown: Option<&Shown<'_>>| shown.map(|shown| shown.text.clone());
        names
            .into_iter()
            .filter(|name| before.get(name) != after.get(name))
            .map(|name| PropertyDiff {
                before: text(before.get(&name)),
                after: text(after.get(&name)),
                name,
            })
            .collect()
    }

    /// Whether the profile is of no use without a secret.
    #[must_use]
    pub fn needs_secrets(&self) -> bool {
        let security = self.text(WIFI_SECURITY, "key-mgmt");
        let others = ["802-1x", "vpn", "wireguard"];
        security.is_some_and(|security| !matches!(security, "none" | "owe"))
            || others
                .iter()
                .any(|section| self.sections.contains_key(*section))
    }

    /// Whether a secret is among these settings.
    #[must_use]
    pub fn has_secrets(&self) -> bool {
        !self.secrets().sections.is_empty()
    }

    /// Only the secrets.
    pub(crate) fn secrets(&self) -> Self {
        let mut secrets = self.clone();
        secrets.retain(is_secret);
        secrets.sections.retain(|_, keys| !keys.is_empty());
        secrets
    }

    pub(crate) fn has_section(&self, name: &str) -> bool {
        self.sections.contains_key(name)
    }

    /// The names of the sections that can have secrets.
    pub(crate) fn sections_for_secrets(&self) -> Vec<&str> {
        let names = self.sections.keys().map(String::as_str);
        names
            .filter(|section| SECRETS.iter().any(|(name, _)| name == section))
            .collect()
    }

    /// The names of the sections with secrets.
    pub(crate) fn secret_sections(&self) -> BTreeSet<String> {
        self.secrets().sections.into_keys().collect()
    }

    /// Removes secrets, for settings that are compared with what NetworkManager sends.
    pub fn remove_secrets(&mut self) {
        self.retain(|section, key| !is_secret(section, key));
    }

    /// Removes what must not be seen by others, for settings that are stored elsewhere. That is more than
    /// secrets: a private key is none for NetworkManager, as it can be the name of a file.
    pub fn remove_hidden(&mut self) {
        self.retain(|section, key| !is_hidden(section, key));
    }

    fn retain(&mut self, keep: impl Fn(&str, &str) -> bool) {
        for (section, keys) in &mut self.sections {
            keys.retain(|key, _| keep(section, key));
        }
    }

    /// Adds what is missing here.
    pub(crate) fn merge(&mut self, others: Self) {
        for (section, keys) in others.sections {
            let here = self.sections.entry(section).or_default();
            for (key, value) in keys {
                here.entry(key).or_insert(value);
            }
        }
    }

    /// Adds what must not be seen by others and is missing here. Sections that are missing stay so.
    pub(crate) fn add_hidden(&mut self, others: &Self) {
        for (section, keys) in &mut self.sections {
            for (key, value) in others.sections.get(section).into_iter().flatten() {
                if is_hidden(section, key) && !keys.contains_key(key) {
                    keys.insert(key.clone(), value.clone());
                }
            }
        }
    }

    /// What is not the same in other settings, by the D-Bus names. Without what NetworkManager keeps track of
    /// by itself.
    pub(crate) fn changed_keys(&self, others: &Self) -> BTreeSet<(String, String)> {
        let keys = |settings: &Self| -> BTreeSet<_> {
            let all = settings.sections.iter().flat_map(|(section, keys)| {
                keys.keys().map(move |key| (section.clone(), key.clone()))
            });
            all.collect()
        };
        let mut all = keys(self);
        all.extend(keys(others));
        all.retain(|(section, key)| {
            !BOOKKEEPING.contains(&(section, key))
                && self.raw(section, key) != others.raw(section, key)
        });
        all
    }

    /// Takes some values from other settings.
    pub(crate) fn revert(&mut self, keys: &BTreeSet<(String, String)>, old: &Self) {
        for (section, key) in keys {
            match old.raw(section, key) {
                Some(value) => self.set_raw(section, key, value.clone()),
                None => self.remove_raw(section, key),
            }
            let empty = self.sections.get(section).is_some_and(BTreeMap::is_empty);
            if empty && !old.sections.contains_key(section) {
                self.sections.remove(section);
            }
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

    /// The settings in the form that NetworkManager takes. Without what it keeps track of by itself, which it adds to
    /// what it answers, and would store with the profile if it got it back.
    pub(crate) fn to_wire(&self) -> Result<HashMap<&str, HashMap<&str, Variant<'static>>>> {
        self.sections
            .iter()
            .map(|(section, keys)| {
                let keys = keys
                    .iter()
                    .filter(|(key, _)| !BOOKKEEPING.contains(&(section.as_str(), key.as_str())))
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
                // NetworkManager drops this one together with the method.
                "may-fail" => "",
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

/// A value as text, and the value itself if the text does not say it.
#[derive(PartialEq)]
struct Shown<'a> {
    text: String,
    hidden: Option<&'a Value>,
}

fn is_secret(section: &str, key: &str) -> bool {
    SECRETS
        .iter()
        .any(|(name, keys)| *name == section && keys.contains(&key))
}

/// Whether a value must not be shown or stored elsewhere, judging by its name.
fn is_hidden(section: &str, key: &str) -> bool {
    const WORDS: [&str; 6] = ["psk", "password", "secret", "secrets", "pin", "cak"];
    let says_how = key.ends_with("-flags") || key.ends_with("-type");
    let secretive = key.split('-').any(|word| WORDS.contains(&word))
        || ["private-key", "wep-key"]
            .iter()
            .any(|part| key.contains(part));
    is_secret(section, key) || (secretive && !says_how)
}

/// Whether a kind of WiFi security needs protected management frames.
fn needs_protection(security: &str) -> bool {
    matches!(security, "sae" | "owe")
}

/// A setting that can be read and changed by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Property {
    /// The name, such as `ipv4.method`.
    pub name: &'static str,
    /// What it does.
    pub about: &'static str,
    /// What it is if it is not set. `None` if that depends on other things.
    pub default: Option<&'static str>,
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
    /// A hardware address stored as text, or one of a few texts.
    MacOr(&'static [&'static str]),
    Address,
    /// Texts, such as domains.
    Texts,
    /// IP addresses stored as texts.
    Servers,
    /// Addresses with prefixes.
    Cidrs,
    /// `NETWORK [via GATEWAY] [metric NUMBER] [table NUMBER]`
    Routes,
}

const SWITCH: Kind = Kind::Named(&[(-1, "default"), (0, "no"), (1, "resolve"), (2, "yes")]);

const fn property(
    name: &'static str,
    section: &'static str,
    key: &'static str,
    kind: Kind,
    default: Option<&'static str>,
    about: &'static str,
) -> Property {
    Property {
        name,
        about,
        default,
        section,
        key,
        kind,
    }
}

/// The settings that can be read and changed by name.
#[rustfmt::skip]
pub const PROPERTIES: &[Property] = &[
    property("connection.id", "connection", "id", Kind::Text, None, "The profile's name"),
    property("connection.interface-name", "connection", "interface-name", Kind::Text, None, "The adapter that the profile is for"),
    property("connection.autoconnect", "connection", "autoconnect", Kind::Bool, Some("yes"), "Whether NetworkManager uses the profile by itself"),
    property("connection.autoconnect-priority", "connection", "autoconnect-priority", Kind::I32, Some("0"), "Which profile wins if there are several. From -999 to 999"),
    property("connection.metered", "connection", "metered", Kind::Named(&[(0, "unknown"), (1, "yes"), (2, "no")]), Some("unknown"), "Whether programs should save data"),
    property("connection.mdns", "connection", "mdns", SWITCH, Some("default"), "Names that end in .local, by systemd-resolved"),
    property("connection.llmnr", "connection", "llmnr", SWITCH, Some("default"), "Link-local names, by systemd-resolved"),
    property("ethernet.mtu", ETHERNET, "mtu", Kind::U32, Some("0"), "The largest packet"),
    property("ethernet.auto-negotiate", ETHERNET, "auto-negotiate", Kind::Bool, Some("no"), "Whether speed and duplex are negotiated"),
    property("ethernet.speed", ETHERNET, "speed", Kind::U32, Some("0"), "The speed in Mbps, with ethernet.duplex"),
    property("ethernet.duplex", ETHERNET, "duplex", Kind::Choice(&["half", "full"]), None, "Whether both sides can send at once"),
    property("ethernet.cloned-mac-address", ETHERNET, "assigned-mac-address", Kind::MacOr(&["preserve", "permanent", "random", "stable"]), None, "The hardware address to use"),
    property("ethtool.eee-enabled", "ethtool", "eee-enabled", Kind::Bool, None, "Energy Efficient Ethernet"),
    property("ethtool.pause-autoneg", "ethtool", "pause-autoneg", Kind::Bool, None, "Whether flow control is negotiated"),
    property("ethtool.pause-rx", "ethtool", "pause-rx", Kind::Bool, None, "Whether the adapter obeys flow control"),
    property("ethtool.pause-tx", "ethtool", "pause-tx", Kind::Bool, None, "Whether the adapter uses flow control"),
    property("wifi.ssid", WIFI, "ssid", Kind::Bytes, None, "The network's name"),
    property("wifi.bssid", WIFI, "bssid", Kind::Mac, None, "The only access point to use. Also stops roaming"),
    property("wifi.band", WIFI, "band", Kind::Choice(&["a", "bg"]), None, "The only band to use: a is 5 GHz, bg is 2.4 GHz"),
    property("wifi.channel", WIFI, "channel", Kind::U32, Some("0"), "The only channel to use, with wifi.band"),
    property("wifi.powersave", WIFI, "powersave", Kind::NamedU32(&[(0, "default"), (1, "ignore"), (2, "disable"), (3, "enable")]), Some("default"), "Whether the adapter sleeps between packets"),
    property("wifi.hidden", WIFI, "hidden", Kind::Bool, Some("no"), "Whether the network hides its name"),
    property("wifi.mtu", WIFI, "mtu", Kind::U32, Some("0"), "The largest packet"),
    property("wifi.cloned-mac-address", WIFI, "assigned-mac-address", Kind::MacOr(&["preserve", "permanent", "random", "stable", "stable-ssid"]), None, "The hardware address to use"),
    property("wifi-security.key-mgmt", WIFI_SECURITY, "key-mgmt", Kind::Choice(&["none", "owe", "wpa-psk", "sae", "wpa-eap"]), None, "How to join: wpa-psk is WPA2 with a password, and WPA3 if the network has both. sae only is WPA3"),
    property("wifi-security.pmf", WIFI_SECURITY, "pmf", Kind::Named(&[(0, "default"), (1, "disable"), (2, "optional"), (3, "required")]), Some("default"), "Protected management frames"),
    property("wifi-security.psk", WIFI_SECURITY, "psk", Kind::Secret, None, "The password"),
    property("ipv4.method", "ipv4", "method", Kind::Choice(&["auto", "manual", "disabled", "link-local", "shared"]), None, "Where addresses come from"),
    property("ipv4.addresses", "ipv4", "address-data", Kind::Cidrs, None, "Static addresses, such as 192.0.2.2/24"),
    property("ipv4.gateway", "ipv4", "gateway", Kind::Address, None, "The static default route"),
    property("ipv4.routes", "ipv4", "route-data", Kind::Routes, None, "Static routes, such as 198.51.100.0/24 via 192.0.2.1 metric 50"),
    property("ipv4.route-metric", "ipv4", "route-metric", Kind::I64, Some("-1"), "Which route wins if there are several. Lower is better"),
    property("ipv4.route-table", "ipv4", "route-table", Kind::U32, Some("0"), "The table for this adapter's routes"),
    property("ipv4.never-default", "ipv4", "never-default", Kind::Bool, Some("no"), "Whether a default route is out of the question"),
    property("ipv4.ignore-auto-routes", "ipv4", "ignore-auto-routes", Kind::Bool, Some("no"), "Whether routes that the network offers are ignored"),
    property("ipv4.ignore-auto-dns", "ipv4", "ignore-auto-dns", Kind::Bool, Some("no"), "Whether DNS servers that the network offers are ignored"),
    property("ipv4.dns", "ipv4", "dns-data", Kind::Servers, None, "DNS servers"),
    property("ipv4.dns-search", "ipv4", "dns-search", Kind::Texts, None, "Domains to try for short names. ~domain only chooses the servers"),
    property("ipv4.dns-priority", "ipv4", "dns-priority", Kind::I32, Some("0"), "Whose DNS servers are used. Lower is better, negative excludes others"),
    property("ipv4.may-fail", "ipv4", "may-fail", Kind::Bool, Some("yes"), "Whether the profile counts as working without IPv4"),
    property("ipv4.dhcp-send-hostname", "ipv4", "dhcp-send-hostname-v2", Kind::Named(&[(-1, "default"), (0, "no"), (1, "yes")]), Some("default"), "Whether the network learns this computer's name"),
    property("ipv6.method", "ipv6", "method", Kind::Choice(&["auto", "dhcp", "manual", "link-local", "disabled", "ignore", "shared"]), None, "Where addresses come from"),
    property("ipv6.addresses", "ipv6", "address-data", Kind::Cidrs, None, "Static addresses, such as 2001:db8::2/64"),
    property("ipv6.gateway", "ipv6", "gateway", Kind::Address, None, "The static default route"),
    property("ipv6.routes", "ipv6", "route-data", Kind::Routes, None, "Static routes, such as 2001:db8:1::/64 via 2001:db8::1"),
    property("ipv6.route-metric", "ipv6", "route-metric", Kind::I64, Some("-1"), "Which route wins if there are several. Lower is better"),
    property("ipv6.route-table", "ipv6", "route-table", Kind::U32, Some("0"), "The table for this adapter's routes"),
    property("ipv6.never-default", "ipv6", "never-default", Kind::Bool, Some("no"), "Whether a default route is out of the question"),
    property("ipv6.ignore-auto-routes", "ipv6", "ignore-auto-routes", Kind::Bool, Some("no"), "Whether routes that the network offers are ignored"),
    property("ipv6.ignore-auto-dns", "ipv6", "ignore-auto-dns", Kind::Bool, Some("no"), "Whether DNS servers that the network offers are ignored"),
    property("ipv6.dns", "ipv6", "dns-data", Kind::Servers, None, "DNS servers"),
    property("ipv6.dns-search", "ipv6", "dns-search", Kind::Texts, None, "Domains to try for short names. ~domain only chooses the servers"),
    property("ipv6.dns-priority", "ipv6", "dns-priority", Kind::I32, Some("0"), "Whose DNS servers are used. Lower is better, negative excludes others"),
    property("ipv6.may-fail", "ipv6", "may-fail", Kind::Bool, Some("yes"), "Whether the profile counts as working without IPv6"),
    property("ipv6.addr-gen-mode", "ipv6", "addr-gen-mode", Kind::Named(&[(0, "eui64"), (1, "stable-privacy"), (2, "default-or-eui64"), (3, "default")]), Some("default"), "How the computer's part of an address is made"),
    property("ipv6.ip6-privacy", "ipv6", "ip6-privacy", Kind::Named(&[(-1, "unknown"), (0, "disabled"), (1, "prefer-public"), (2, "prefer-temporary")]), Some("unknown"), "Whether addresses change over time"),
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

    /// Whether a property is the same as if it were not set.
    fn is_default(name: &str, text: &str) -> bool {
        PROPERTIES
            .iter()
            .any(|property| property.name == name && property.default == Some(text))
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
            Kind::MacOr(choices) => format!("a hardware address, {}", choices.join(", ")),
            Kind::Address => "an IP address".to_owned(),
            Kind::Texts => "texts with commas between them".to_owned(),
            Kind::Servers => "IP addresses with commas between them".to_owned(),
            Kind::Cidrs => "addresses with prefixes, and commas between them".to_owned(),
            Kind::Routes => {
                "routes like 198.51.100.0/24 via 192.0.2.1 metric 50 table 100, with commas between them"
                    .to_owned()
            }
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
            Kind::MacOr(choices) if choices.contains(&text) => Value::Text(text.to_owned()),
            Kind::MacOr(_) => Value::Text(upper_case_mac(text).ok_or_else(expected)?),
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
            "table" => ("table", Value::U32(value.parse().ok()?)),
            _ => return None,
        });
    }
    Some((to, record))
}

/// Hardware addresses as NetworkManager stores them in texts.
fn upper_case_mac(text: &str) -> Option<String> {
    let mac: MacAddress = text.parse().ok()?;
    Some(mac.to_string().to_uppercase())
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
                Self::MacOr(_) => upper_case_mac(value.as_text()?)?,
                Self::Cidrs => join(value, show_address)?,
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

fn show_address(value: &Value) -> Option<String> {
    let address = read_address(value)?;
    Some(format!(
        "{address}{}",
        attributes(value, &["address", "prefix"])
    ))
}

fn show_route(value: &Value) -> Option<String> {
    let to = value.get("dest")?.as_text()?;
    let mut text = format!("{to}/{}", value.get("prefix")?);
    for (word, name) in [
        ("via", "next-hop"),
        ("metric", "metric"),
        ("table", "table"),
    ] {
        if let Some(value) = value.get(name) {
            text.push_str(&format!(" {word} {value}"));
        }
    }
    text.push_str(&attributes(
        value,
        &["dest", "prefix", "next-hop", "metric", "table"],
    ));
    Some(text)
}

/// The other attributes of an address or a route, in a fixed order.
fn attributes(value: &Value, known: &[&str]) -> String {
    let Value::Dict { entries, .. } = value else {
        return String::new();
    };
    let others: BTreeMap<_, _> = entries
        .iter()
        .map(|(name, value)| (name.to_string(), value))
        .filter(|(name, _)| !known.contains(&name.as_str()))
        .collect();
    let texts = others
        .iter()
        .map(|(name, value)| format!(" {name}={value}"));
    texts.collect()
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
            ("wifi.ssid", " spaces matter "),
            ("wifi.bssid", "02:00:00:00:00:01"),
            ("wifi.powersave", "disable"),
            ("wifi.cloned-mac-address", "02:00:00:00:00:0A"),
            ("wifi.cloned-mac-address", "stable-ssid"),
            ("ethernet.cloned-mac-address", "permanent"),
            ("wifi-security.pmf", "required"),
            ("ipv4.method", "manual"),
            ("ipv4.addresses", "192.0.2.2/24, 192.0.2.3/24"),
            ("ipv4.gateway", "192.0.2.1"),
            (
                "ipv4.routes",
                "198.51.100.0/24 via 192.0.2.1 metric 50, 203.0.113.0/24",
            ),
            (
                "ipv4.routes",
                "198.51.100.0/24 via 192.0.2.1 metric 50 table 100",
            ),
            ("ipv4.dhcp-send-hostname", "no"),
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
            ("wifi.band", "6GHz"),
            ("ethernet.cloned-mac-address", "02:00:00"),
            ("ethernet.cloned-mac-address", "stable-ssid"),
            ("ipv4.method", "static"),
            ("ipv4.addresses", "192.0.2.2"),
            ("ipv4.addresses", "2001:db8::2/64"),
            ("ipv6.addresses", "192.0.2.2/24"),
            ("ipv4.gateway", "2001:db8::1"),
            ("ipv4.dns", "192.0.2.1, name"),
            ("ipv4.routes", "198.51.100.0/24 via 2001:db8::1"),
            ("ipv4.routes", "198.51.100.0/24 via"),
            ("ipv4.routes", "198.51.100.0/24 dev eth9"),
            ("ipv4.routes", "198.51.100.0/24 table main"),
            ("ipv4.routes", "198.51.100.0/24 onlink=yes"),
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
        assert!(settings.has_secrets() && !automatic().has_secrets());
        let mut stored = settings;
        stored.remove_secrets();
        assert!(!stored.has_secrets());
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
    fn what_networkmanager_keeps_track_of_is_not_sent_back() {
        let mut settings = automatic();
        let bssids = Value::texts(["02:00:00:00:00:01"]);
        settings.set_raw(WIFI, "seen-bssids", bssids);
        settings.set("wifi.ssid", "network").unwrap();
        let sent = settings.to_wire().unwrap();
        assert!(!sent["connection"].contains_key("timestamp"));
        assert!(sent["connection"].contains_key("uuid"));
        let wifi: Vec<_> = sent[WIFI].keys().copied().collect();
        assert_eq!(wifi, ["ssid"]);
    }

    #[test]
    fn an_isolated_adapter_attracts_nothing() {
        let mut settings = automatic();
        settings.set("ipv4.gateway", "192.0.2.1").unwrap();
        settings.set("ipv4.dns", "192.0.2.1").unwrap();
        settings.set("ipv6.routes", "2001:db8::/64").unwrap();
        settings.set("ipv6.may-fail", "no").unwrap();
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
        for property in PROPERTIES {
            let Some(default) = property.default else {
                continue;
            };
            let name = property.name;
            let mut settings = Settings::new();
            settings.set(name, default).unwrap();
            assert_eq!(settings.get(name).unwrap().as_deref(), Some(default));
            let others = settings.diff(&Settings::new());
            assert!(others.iter().all(|diff| diff.name != name), "{name}");
        }
    }

    /// NetworkManager leaves out what has its default. Whoever adds a property has to find out whether it
    /// does that, or it cannot be set back.
    #[test]
    fn every_property_that_can_have_a_default_has_one() {
        // These are either there or not. `false` is stored.
        let others = [
            "ethtool.eee-enabled",
            "ethtool.pause-autoneg",
            "ethtool.pause-rx",
            "ethtool.pause-tx",
        ];
        for property in PROPERTIES {
            let name = property.name;
            let can = matches!(
                property.kind,
                Kind::Bool | Kind::I32 | Kind::I64 | Kind::U32 | Kind::Named(_) | Kind::NamedU32(_)
            );
            let wanted = can && !others.contains(&name);
            assert_eq!(property.default.is_some(), wanted, "{name}");
            let twin = name.replace("ipv4.", "ipv6.");
            if let Ok(twin) = Property::find(&twin) {
                assert_eq!(property.default, twin.default, "{name}");
            }
        }
    }

    #[test]
    fn only_secrets_are_taken_for_secrets() {
        for (section, key, secret, hidden) in [
            (WIFI_SECURITY, "psk", true, true),
            (WIFI_SECURITY, "wep-key0", true, true),
            (WIFI_SECURITY, "leap-password", true, true),
            (WIFI_SECURITY, "leap-username", false, false),
            (WIFI_SECURITY, "psk-flags", false, false),
            (WIFI_SECURITY, "wep-key-type", false, false),
            ("802-1x", "password", true, true),
            ("802-1x", "private-key", false, true),
            ("802-1x", "phase2-private-key", false, true),
            ("802-1x", "identity", false, false),
            ("802-1x", "ca-cert", false, false),
            (ETHERNET, "wake-on-lan-password", false, true),
            ("connection", "gateway-ping-timeout", false, false),
            ("connection", "ip-ping-addresses", false, false),
            ("bridge", "multicast-snooping", false, false),
            ("bridge-port", "hairpin-mode", false, false),
            ("wireguard", "private-key", true, true),
            ("macsec", "mka-cak", true, true),
        ] {
            assert_eq!(is_secret(section, key), secret, "{section}.{key}");
            assert_eq!(is_hidden(section, key), hidden, "{section}.{key}");
        }
    }

    #[test]
    fn hidden_values_are_compared_but_not_shown() {
        let key = |text: &str| {
            let mut settings = automatic();
            settings.set_raw("802-1x", "private-key", Value::bytes(text.as_bytes()));
            settings
        };
        let diffs = key("one key").diff(&key("another"));
        let [diff] = &diffs[..] else {
            panic!("{diffs:?}");
        };
        assert_eq!(diff.before.as_deref(), Some("(hidden)"));
        assert_eq!(diff.after.as_deref(), Some("(hidden)"));
        let mut stored = key("one key");
        stored.remove_hidden();
        assert_eq!(stored.raw("802-1x", "private-key"), None);
        stored.add_hidden(&key("one key"));
        assert_eq!(stored.diff(&key("one key")), []);
        // Nothing is added to what a profile does not have at all.
        let mut other = automatic();
        other.add_hidden(&key("one key"));
        assert_eq!(other.diff(&automatic()), []);
    }

    #[test]
    fn attributes_of_addresses_and_routes_make_a_difference() {
        let route = |attribute: Option<(&'static str, Value)>| {
            let mut record = vec![
                ("prefix", Value::U32(24)),
                ("dest", Value::Text("198.51.100.0".to_owned())),
            ];
            record.extend(attribute);
            let mut settings = Settings::new();
            settings.set_raw("ipv4", "route-data", Value::records(vec![record]));
            settings
        };
        let plain = route(None);
        for (attribute, shown) in [
            (("table", Value::U32(100)), "198.51.100.0/24 table 100"),
            (("table", Value::U32(200)), "198.51.100.0/24 table 200"),
            (("onlink", Value::Bool(true)), "198.51.100.0/24 onlink=yes"),
        ] {
            let other = route(Some(attribute));
            assert_eq!(other.get("ipv4.routes").unwrap().unwrap(), shown);
            assert_eq!(plain.diff(&other).len(), 1, "{shown}");
        }
        // The order of the attributes does not matter.
        let record = vec![
            ("dest", Value::Text("198.51.100.0".to_owned())),
            ("prefix", Value::U32(24)),
        ];
        let mut same = Settings::new();
        same.set_raw("ipv4", "route-data", Value::records(vec![record]));
        assert_eq!(plain.diff(&same), []);

        let mut settings = Settings::new();
        settings.set("ipv4.addresses", "192.0.2.2/24").unwrap();
        let mut labeled = settings.clone();
        let record = vec![
            ("address", Value::Text("192.0.2.2".to_owned())),
            ("prefix", Value::U32(24)),
            ("label", Value::Text("eth9:1".to_owned())),
        ];
        labeled.set_raw("ipv4", "address-data", Value::records(vec![record]));
        assert_eq!(
            settings.diff(&labeled)[0].after.as_deref(),
            Some("192.0.2.2/24 label=eth9:1")
        );
    }

    #[test]
    fn what_stays_until_a_profile_is_used_again_is_no_difference() {
        let stored = automatic();
        let mut applied = stored.clone();
        for (name, value) in [
            ("connection.id", "another name"),
            ("connection.autoconnect", "no"),
        ] {
            applied.set(name, value).unwrap();
        }
        applied.set_raw("connection", "stable-id", Value::Text("x".to_owned()));
        assert_eq!(stored.diff_applied(&applied), []);
        applied.set("connection.autoconnect-priority", "5").unwrap();
        applied.set("ipv6.method", "link-local").unwrap();
        let names: Vec<_> = stored
            .diff_applied(&applied)
            .into_iter()
            .map(|diff| diff.name)
            .collect();
        assert_eq!(names, ["connection.autoconnect-priority", "ipv6.method"]);
    }

    #[test]
    fn only_some_keys_are_reverted() {
        let old = automatic();
        let mut changed = old.clone();
        changed.set("ipv4.method", "link-local").unwrap();
        changed.set("ethernet.mtu", "1400").unwrap();
        changed.set("wifi-security.psk", "a password").unwrap();
        changed.set_raw("connection", "timestamp", Value::U64(2));
        let keys = old.changed_keys(&changed);
        let mut now = changed.clone();
        now.set("ipv6.method", "disabled").unwrap();
        now.revert(&keys, &old);
        let mut wanted = old.clone();
        wanted.set("ipv6.method", "disabled").unwrap();
        wanted.set_raw("connection", "timestamp", Value::U64(2));
        assert_eq!(now, wanted);
    }

    #[test]
    fn protection_that_only_wpa3_has_goes_with_it() {
        let mut settings = Settings::wifi("home", "network", "the password").unwrap();
        settings.set("wifi-security.key-mgmt", "sae").unwrap();
        settings.set("wifi-security.pmf", "required").unwrap();
        settings.set("wifi-security.key-mgmt", "wpa-psk").unwrap();
        assert_eq!(settings.get("wifi-security.pmf").unwrap(), None);
        settings.set("wifi-security.pmf", "required").unwrap();
        settings.set("wifi-security.key-mgmt", "wpa-psk").unwrap();
        let pmf = settings.get("wifi-security.pmf").unwrap();
        assert_eq!(pmf.as_deref(), Some("required"));
    }

    #[test]
    fn names_and_passwords_keep_their_spaces() {
        let settings = Settings::wifi("home", " net ", " pass word ").unwrap();
        assert_eq!(settings.ssid().unwrap(), b" net ");
        assert_eq!(settings.text(WIFI_SECURITY, "psk"), Some(" pass word "));
    }

    #[test]
    fn old_forms_do_not_win_over_what_is_set() {
        for name in ["ethernet.cloned-mac-address", "wifi.cloned-mac-address"] {
            let section = Property::find(name).unwrap().section;
            for text in ["02:00:00:00:00:0a", ""] {
                let mut settings = Settings::new();
                settings.set_raw(section, "cloned-mac-address", Value::bytes(&[2; 6]));
                settings.set(name, text).unwrap();
                assert_eq!(settings.raw(section, "cloned-mac-address"), None);
                let wanted = (!text.is_empty()).then(|| text.to_uppercase());
                assert_eq!(settings.get(name).unwrap(), wanted);
            }
        }
        let mut settings = Settings::new();
        settings.set_raw("ipv4", "dhcp-send-hostname", Value::Bool(false));
        settings.set("ipv4.dhcp-send-hostname", "yes").unwrap();
        assert_eq!(settings.list().len(), 1, "{:?}", settings.list());
    }

    #[test]
    fn old_forms_are_dropped() {
        let mut settings = automatic();
        settings
            .set("ethernet.cloned-mac-address", "02:00:00:00:00:0a")
            .unwrap();
        settings.set_raw(ETHERNET, "cloned-mac-address", Value::bytes(&[2; 6]));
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
        assert_eq!(read.raw(ETHERNET, "cloned-mac-address"), None);
        assert_eq!(read.addresses(), [cidr("192.0.2.2/24")]);
        // There is no new form to replace this one.
        assert!(read.raw("ipv4", "dns").is_some());
    }
}
