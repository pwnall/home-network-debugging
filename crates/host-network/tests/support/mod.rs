//! A fake NetworkManager on a private socket, with the behaviors of the real one that matter.

#![allow(dead_code, reason = "not every test file uses everything")]

use std::collections::{BTreeMap, HashMap};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use futures_util::StreamExt;
use host_network::profile::Settings;
use host_network::value::Value;
use host_network::{Cidr, Manager};
use zbus::message::{Header, Type};
use zbus::{Connection, Guid, Message, ObjectPath, OwnedVariant, Signature, Variant};

type Wire = HashMap<String, HashMap<String, OwnedVariant>>;
type Failure = (&'static str, String);
type Reply = Result<Vec<Variant<'static>>, Failure>;

const ROOT: &str = "/org/freedesktop/NetworkManager";
const SETTINGS: &str = "/org/freedesktop/NetworkManager/Settings";
const DEFAULTS: [(&str, &str, Value); 2] = [
    ("connection", "autoconnect", Value::Bool(true)),
    ("connection", "autoconnect-priority", Value::I32(0)),
];

#[derive(Debug, Clone)]
pub struct FakeProfile {
    pub number: u32,
    pub settings: Settings,
    pub version: u64,
    pub in_memory: bool,
}

#[derive(Debug, Clone)]
pub struct FakeDevice {
    pub number: u32,
    pub interface: String,
    pub kind: u32,
    /// The UUID of the active profile.
    pub active: Option<String>,
    /// The number of the active connection.
    pub activation: u32,
    /// How often its state is asked for until it is up.
    pub polls_left: u32,
    pub reason: u32,
    pub applied: Settings,
}

#[derive(Debug, Default)]
pub struct State {
    pub profiles: Vec<FakeProfile>,
    pub devices: Vec<FakeDevice>,
    next: u32,
    /// The methods that were called and change something.
    pub calls: Vec<String>,
    /// Methods that fail, and how often they still do.
    pub failing: BTreeMap<&'static str, u32>,
    /// Methods that this user may not call.
    pub denied: Vec<&'static str>,
    /// Adapters that do not come up with a profile of this name.
    pub unusable: Vec<String>,
    /// Settings that are lost when a profile is stored.
    pub forgotten: Vec<(&'static str, &'static str)>,
}

#[derive(Debug, Clone)]
pub struct Fake(Arc<Mutex<State>>);

impl Fake {
    /// Two Ethernet adapters, of which `eth1` uses a profile that NetworkManager made, and WiFi.
    pub fn new() -> Self {
        let mut state = State {
            next: 10,
            ..State::default()
        };
        for (interface, kind) in [("eth1", 1), ("eth2", 1), ("wlan0", 2)] {
            let number = state.number();
            state.devices.push(FakeDevice {
                number,
                interface: interface.to_owned(),
                kind,
                active: None,
                activation: 0,
                polls_left: 0,
                reason: 0,
                applied: Settings::new(),
            });
        }
        let fake = Self(Arc::new(Mutex::new(state)));
        fake.store(automatic("Wired connection 1", "eth1"));
        fake.activate("Wired connection 1", "eth1");
        let mut wifi = Settings::wifi("home", "network", "the password").unwrap();
        wifi.set("connection.interface-name", "wlan0").unwrap();
        fake.store(wifi);
        fake.activate("home", "wlan0");
        fake
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }

    pub fn store(&self, settings: Settings) {
        let mut state = self.state();
        let number = state.number();
        state.profiles.push(FakeProfile {
            number,
            settings,
            version: 1,
            in_memory: false,
        });
    }

    pub fn activate(&self, id: &str, interface: &str) {
        let mut state = self.state();
        let profile = state.profiles.iter().find(|p| p.settings.id() == Some(id));
        let settings = profile.unwrap().settings.clone();
        let device = state.device(interface);
        device.active = settings.uuid().map(str::to_owned);
        device.applied = settings;
        device.activation = device.number + 1000;
    }

    /// The settings of a profile.
    pub fn settings(&self, id: &str) -> Option<Settings> {
        let state = self.state();
        let profile = state.profiles.iter().find(|p| p.settings.id() == Some(id));
        profile.map(|profile| profile.settings.clone())
    }

    /// The name of the profile that an adapter uses.
    pub fn active(&self, interface: &str) -> Option<String> {
        let mut state = self.state();
        let uuid = state.device(interface).active.clone()?;
        let profile = state
            .profiles
            .iter()
            .find(|p| p.settings.uuid() == Some(&uuid));
        Some(profile?.settings.id()?.to_owned())
    }

    pub fn applied(&self, interface: &str) -> Settings {
        self.state().device(interface).applied.clone()
    }

    pub fn calls(&self) -> Vec<String> {
        self.state().calls.clone()
    }

    /// A client of this fake.
    pub async fn manager(&self) -> Manager {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let fake = self.clone();
        tokio::spawn(async move { fake.serve(ours).await });
        let connection = zbus::connection::Builder::unix_stream(theirs).p2p().build();
        Manager::from_connection(connection.await.unwrap())
    }

    /// Serves clients that take the socket for the system's D-Bus.
    pub fn listen(&self, path: &Path) {
        let listener = tokio::net::UnixListener::bind(path).unwrap();
        let fake = self.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let fake = fake.clone();
                let stream = stream.into_std().unwrap();
                tokio::spawn(async move { fake.serve(stream).await });
            }
        });
    }

    async fn serve(&self, stream: UnixStream) {
        let builder = zbus::connection::Builder::unix_stream(stream).p2p();
        let builder = builder.server(Guid::generate());
        let Ok(mut calls) = builder.build_message_stream().await else {
            return;
        };
        let connection = Connection::from(&calls);
        while let Some(Ok(call)) = calls.next().await {
            if call.message_type() == Type::MethodCall {
                self.answer(&connection, &call).await;
            }
        }
    }

    async fn answer(&self, connection: &Connection, call: &Message) {
        let header = call.header();
        let result = self.handle(&header, call);
        let sent = match result {
            Ok(values) if values.is_empty() => connection.reply(&header, &()).await,
            Ok(values) => {
                let mut body = zbus::Structure::builder();
                for value in values {
                    body.push_value(value);
                }
                connection.reply(&header, &body.build().unwrap()).await
            }
            Err((name, text)) => connection.reply_error(&header, name, &text).await,
        };
        // The client may be gone.
        let _ = sent;
    }

    fn handle(&self, header: &Header<'_>, call: &Message) -> Reply {
        let path = header.path().unwrap().as_str();
        let method = header.member().unwrap().as_str();
        let mut state = self.state();
        if state.denied.contains(&method) {
            let name = "org.freedesktop.NetworkManager.Settings.PermissionDenied";
            return Err((name, "Insufficient privileges".to_owned()));
        }
        if let Some(left) = state.failing.get_mut(method)
            && *left > 0
        {
            *left -= 1;
            return Err((
                "org.freedesktop.NetworkManager.Failed",
                "it failed".to_owned(),
            ));
        }
        match method {
            "Hello" => Ok(vec![Variant::from(":1.1")]),
            "AddMatch" | "RemoveMatch" => Ok(vec![]),
            "GetAll" => {
                let (interface,): (String,) = call.body().deserialize().unwrap();
                state.properties(path, &interface).map(|p| vec![dict(p)])
            }
            "GetPermissions" => Ok(vec![Variant::from(HashMap::from([(
                "org.freedesktop.NetworkManager.network-control",
                "yes",
            )]))]),
            "GetDevices" => Ok(vec![paths(
                state.devices.iter().map(|d| device_path(d.number)),
            )]),
            "ListConnections" => Ok(vec![paths(
                state.profiles.iter().map(|p| profile_path(p.number)),
            )]),
            "GetSettings" => {
                let profile = state.profile(path)?;
                let mut settings = profile.settings.clone();
                settings.remove_secrets();
                Ok(vec![wire(&settings)])
            }
            "AddConnection2" => {
                let (sent, flags, _): (Wire, u32, HashMap<String, OwnedVariant>) =
                    call.body().deserialize().unwrap();
                let settings = state.normalize(&sent, None)?;
                let number = state.number();
                state
                    .calls
                    .push(format!("add {}", settings.id().unwrap_or_default()));
                state.profiles.push(FakeProfile {
                    number,
                    settings,
                    version: 1,
                    in_memory: flags & 0x2 != 0,
                });
                let nothing: HashMap<String, OwnedVariant> = HashMap::new();
                Ok(vec![object(&profile_path(number)), Variant::from(nothing)])
            }
            "Update2" => {
                let (sent, flags, options): (Wire, u32, HashMap<String, OwnedVariant>) =
                    call.body().deserialize().unwrap();
                let old = state.profile(path)?.clone();
                if let Some(version) = options.get("version-id")
                    && u64::try_from(version).ok() != Some(old.version)
                {
                    let name =
                        "org.freedesktop.NetworkManager.Settings.Connection.VersionIdMismatch";
                    return Err((name, "somebody else changed it".to_owned()));
                }
                let settings = state.normalize(&sent, Some(&old.settings))?;
                state
                    .calls
                    .push(format!("update {}", old.settings.id().unwrap_or_default()));
                let profile = state.profile(path)?;
                profile.settings = settings;
                profile.version += 1;
                profile.in_memory = flags & 0x2 != 0;
                let nothing: HashMap<String, OwnedVariant> = HashMap::new();
                Ok(vec![Variant::from(nothing)])
            }
            "Delete" => {
                let profile = state.profile(path)?.clone();
                state.calls.push(format!(
                    "delete {}",
                    profile.settings.id().unwrap_or_default()
                ));
                state.profiles.retain(|p| p.number != profile.number);
                for device in &mut state.devices {
                    if device.active.as_deref() == profile.settings.uuid() {
                        device.active = None;
                        device.applied = Settings::new();
                        device.reason = 38;
                    }
                }
                Ok(vec![])
            }
            "ActivateConnection" => state.activate(call),
            "Disconnect" => {
                let device = state.device_at(path)?;
                device.active = None;
                device.applied = Settings::new();
                device.reason = 39;
                let text = format!("disconnect {}", device.interface);
                state.calls.push(text);
                Ok(vec![])
            }
            "GetAppliedConnection" => {
                let device = state.device_at(path)?;
                Ok(vec![wire(&device.applied), Variant::U64(1)])
            }
            "Reapply" => {
                let (sent, _, _): (Wire, u64, u32) = call.body().deserialize().unwrap();
                state.reapply(path, &sent)
            }
            other => Err((
                "org.freedesktop.DBus.Error.UnknownMethod",
                format!("no method {other}"),
            )),
        }
    }
}

impl State {
    fn number(&mut self) -> u32 {
        self.next += 1;
        self.next
    }

    pub fn device(&mut self, interface: &str) -> &mut FakeDevice {
        let device = self.devices.iter_mut().find(|d| d.interface == interface);
        device.unwrap()
    }

    fn device_at(&mut self, path: &str) -> Result<&mut FakeDevice, Failure> {
        let device = self
            .devices
            .iter_mut()
            .find(|d| device_path(d.number) == path);
        device.ok_or_else(unknown)
    }

    fn profile(&mut self, path: &str) -> Result<&mut FakeProfile, Failure> {
        let profile = self
            .profiles
            .iter_mut()
            .find(|p| profile_path(p.number) == path);
        profile.ok_or_else(unknown)
    }

    /// What NetworkManager stores when it is sent settings.
    fn normalize(&self, sent: &Wire, old: Option<&Settings>) -> Result<Settings, Failure> {
        let mut settings = Settings::new();
        for (section, keys) in sent {
            for (key, value) in keys {
                let value = Value::from_variant(value).unwrap();
                let default = DEFAULTS
                    .iter()
                    .any(|default| (default.0, default.1, &default.2) == (section, key, &value));
                let forgotten = self.forgotten.iter().any(|names| *names == (section, key));
                if default || forgotten {
                    continue;
                }
                settings.set_raw(section, key, value);
            }
            // The old form of addresses wins, if it is there.
            if let Some(old) = keys.get("addresses")
                && Value::from_variant(old).unwrap().is_empty()
            {
                settings.set_raw(section, "address-data", Value::records(vec![]));
            }
        }
        let invalid = |text: &str| {
            let name = "org.freedesktop.NetworkManager.Settings.Connection.InvalidProperty";
            Err((name, text.to_owned()))
        };
        if settings.uuid().is_none() || settings.id().is_none() {
            return invalid("connection.uuid or connection.id is missing");
        }
        let manual = settings.get("ipv4.method").unwrap().as_deref() == Some("manual");
        if manual && settings.addresses().is_empty() {
            return invalid("ipv4.addresses: this property cannot be empty for 'method=manual'");
        }
        // Secrets that are not sent are kept.
        let secret = ("802-11-wireless-security", "psk");
        if let Some(kept) = old.and_then(|old| old.raw(secret.0, secret.1))
            && settings.raw(secret.0, secret.1).is_none()
        {
            settings.set_raw(secret.0, secret.1, kept.clone());
        }
        Ok(settings)
    }

    fn activate(&mut self, call: &Message) -> Reply {
        let (profile, device, _): (
            zbus::OwnedObjectPath,
            zbus::OwnedObjectPath,
            zbus::OwnedObjectPath,
        ) = call.body().deserialize().unwrap();
        let settings = self.profile(&profile)?.settings.clone();
        let id = settings.id().unwrap_or_default().to_owned();
        let unusable = self.unusable.contains(&id);
        let activation = self.number();
        let device = if device.as_str() == "/" {
            let interface = settings.interface().unwrap_or_default().to_owned();
            self.devices
                .iter_mut()
                .find(|d| d.interface == interface)
                .ok_or_else(unknown)?
        } else {
            self.device_at(&device)?
        };
        device.activation = activation;
        device.polls_left = 2;
        device.active = settings.uuid().map(str::to_owned);
        device.applied = settings;
        device.reason = 0;
        if unusable {
            device.active = None;
            device.reason = 5;
        }
        let text = format!("activate {id} on {}", device.interface);
        self.calls.push(text);
        Ok(vec![object(&active_path(activation))])
    }

    fn reapply(&mut self, path: &str, sent: &Wire) -> Reply {
        let device = self.device_at(path)?.clone();
        let settings = if sent.is_empty() {
            let stored = self
                .profiles
                .iter()
                .find(|p| p.settings.uuid() == device.active.as_deref());
            stored.ok_or_else(unknown)?.settings.clone()
        } else {
            self.normalize(sent, Some(&device.applied))?
        };
        let refused = device
            .applied
            .diff(&settings)
            .into_iter()
            .find(|diff| !diff.name.starts_with("ip") && !diff.name.starts_with("connection."));
        if let Some(diff) = refused {
            return Err((
                "org.freedesktop.NetworkManager.Device.IncompatibleConnection",
                format!("Can't reapply changes to '{}' setting", diff.name),
            ));
        }
        self.calls.push(format!("reapply {}", device.interface));
        self.device_at(path)?.applied = settings;
        Ok(vec![])
    }

    fn properties(
        &mut self,
        path: &str,
        interface: &str,
    ) -> Result<Vec<(&'static str, Variant<'static>)>, Failure> {
        let text = |text: &str| Variant::Str(text.to_owned().into());
        if path == ROOT {
            return Ok(vec![
                ("Version", text("1.54.3")),
                ("State", Variant::U32(70)),
                ("Connectivity", Variant::U32(4)),
                ("NetworkingEnabled", Variant::Bool(true)),
                ("WirelessEnabled", Variant::Bool(true)),
                ("WirelessHardwareEnabled", Variant::Bool(true)),
            ]);
        }
        if path.starts_with(SETTINGS) {
            let profile = self.profile(path)?;
            return Ok(vec![
                ("Filename", text("/run/a file")),
                ("Flags", Variant::U32(0)),
                ("Unsaved", Variant::Bool(profile.in_memory)),
                ("VersionId", Variant::U64(profile.version)),
            ]);
        }
        if interface.ends_with("Active") {
            let profiles = self.profiles.clone();
            let device = self
                .devices
                .iter_mut()
                .find(|d| active_path(d.activation) == path);
            let device = device.ok_or_else(unknown)?;
            let profile = profiles
                .iter()
                .find(|p| p.settings.uuid() == device.active.as_deref());
            let Some(profile) = profile else {
                return Err(unknown());
            };
            let state = if device.polls_left == 0 { 2 } else { 1 };
            device.polls_left = device.polls_left.saturating_sub(1);
            return Ok(vec![
                ("Id", text(profile.settings.id().unwrap_or_default())),
                ("Uuid", text(profile.settings.uuid().unwrap_or_default())),
                ("State", Variant::U32(state)),
                ("Default", Variant::Bool(device.kind == 2)),
                ("Default6", Variant::Bool(false)),
                ("Devices", paths([device_path(device.number)])),
            ]);
        }
        let device = self.device_at(path)?;
        if interface.ends_with("Wireless") {
            return Ok(vec![("Bitrate", Variant::U32(1_201_000))]);
        }
        let reason = Variant::from((
            if device.active.is_some() { 100_u32 } else { 30 },
            device.reason,
        ));
        Ok(vec![
            ("Interface", text(&device.interface)),
            ("DeviceType", Variant::U32(device.kind)),
            (
                "State",
                Variant::U32(if device.active.is_some() { 100 } else { 30 }),
            ),
            ("StateReason", reason),
            ("Managed", Variant::Bool(true)),
            ("Autoconnect", Variant::Bool(true)),
            ("Driver", text("fake")),
            ("FirmwareVersion", text("")),
            ("HwAddress", text("02:00:00:00:00:01")),
            ("Ip4Connectivity", Variant::U32(4)),
            ("Ip6Connectivity", Variant::U32(1)),
            (
                "ActiveConnection",
                object(&match device.active {
                    Some(_) => active_path(device.activation),
                    None => "/".to_owned(),
                }),
            ),
            ("Dhcp4Config", object("/")),
        ])
    }
}

/// The settings that NetworkManager gives to an adapter by itself.
pub fn automatic(id: &str, interface: &str) -> Settings {
    let mut settings = Settings::ethernet(id, interface).unwrap();
    for (name, value) in [
        ("connection.autoconnect-priority", "-999"),
        ("ipv4.method", "auto"),
        ("ipv6.method", "auto"),
    ] {
        settings.set(name, value).unwrap();
    }
    settings
}

pub fn cidr(text: &str) -> Cidr {
    text.parse().unwrap()
}

fn unknown() -> Failure {
    (
        "org.freedesktop.DBus.Error.UnknownObject",
        "no such object".to_owned(),
    )
}

fn device_path(number: u32) -> String {
    format!("{ROOT}/Devices/{number}")
}

fn profile_path(number: u32) -> String {
    format!("{SETTINGS}/{number}")
}

fn active_path(number: u32) -> String {
    format!("{ROOT}/ActiveConnection/{number}")
}

fn object(path: &str) -> Variant<'static> {
    Variant::ObjectPath(ObjectPath::try_from(path.to_owned()).unwrap())
}

fn paths(list: impl IntoIterator<Item = String>) -> Variant<'static> {
    let mut array = zbus::Array::new(&Signature::ObjectPath);
    for path in list {
        array.append(object(&path)).unwrap();
    }
    Variant::Array(array)
}

fn dict(entries: Vec<(&'static str, Variant<'static>)>) -> Variant<'static> {
    let mut dict = zbus::Dict::new(&Signature::Str, &Signature::Variant);
    for (key, value) in entries {
        let value = Variant::Variant(Box::new(value));
        dict.append(Variant::from(key), value).unwrap();
    }
    Variant::Dict(dict)
}

/// Settings in the form that NetworkManager sends, with addresses in both forms.
fn wire(settings: &Settings) -> Variant<'static> {
    let inner = Signature::dict(Signature::Str, Signature::Variant);
    let mut sections = zbus::Dict::new(&Signature::Str, &inner);
    let json = serde_json::to_value(settings).unwrap();
    for (section, keys) in json.as_object().unwrap() {
        let mut dict = zbus::Dict::new(&Signature::Str, &Signature::Variant);
        for (key, value) in keys.as_object().unwrap() {
            let value: Value = serde_json::from_value(value.clone()).unwrap();
            let value = Variant::Variant(Box::new(value.to_variant().unwrap()));
            dict.append(Variant::Str(key.clone().into()), value)
                .unwrap();
            if key == "address-data" {
                let old: Signature = "au".parse().unwrap();
                let old = Variant::Array(zbus::Array::new(&old));
                let old = Variant::Variant(Box::new(old));
                dict.append(Variant::from("addresses"), old).unwrap();
            }
        }
        sections
            .append(Variant::Str(section.clone().into()), Variant::Dict(dict))
            .unwrap();
    }
    Variant::Dict(sections)
}
