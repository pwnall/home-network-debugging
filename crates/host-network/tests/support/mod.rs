//! A fake NetworkManager on a private socket, with the behaviors of the real one that matter.

#![allow(dead_code, reason = "not every test file uses everything")]

pub mod rig;

use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher, RandomState};
use std::net::Ipv4Addr;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use futures_util::StreamExt;
use host_network::profile::Settings;
use host_network::value::Value;
use host_network::{Cidr, Manager};
use tokio::net::TcpListener;
use zbus::message::{Header, Type};
use zbus::{Connection, Guid, Message, ObjectPath, OwnedVariant, Signature, Variant};

type Wire = HashMap<String, HashMap<String, OwnedVariant>>;
type Failure = (&'static str, String);
type Reply = Result<Vec<Variant<'static>>, Failure>;
type Hook = Box<dyn FnMut(&str) + Send>;
type Meanwhile = Box<dyn FnMut(&str, &mut State) + Send>;

const ROOT: &str = "/org/freedesktop/NetworkManager";
const SETTINGS: &str = "/org/freedesktop/NetworkManager/Settings";
const ETHERNET: &str = "802-3-ethernet";
const WIFI: &str = "802-11-wireless";
const WIFI_SECURITY: &str = "802-11-wireless-security";
const ENTERPRISE: &str = "802-1x";

/// What NetworkManager does not send.
const SECRETS: [(&str, &str); 3] = [
    (WIFI_SECURITY, "psk"),
    (WIFI_SECURITY, "leap-password"),
    (ENTERPRISE, "password"),
];
/// What NetworkManager leaves out, as libnm 1.54 does.
const DEFAULTS: [(&str, &str, Value); 28] = [
    ("connection", "autoconnect", Value::Bool(true)),
    ("connection", "autoconnect-priority", Value::I32(0)),
    ("connection", "metered", Value::I32(0)),
    ("connection", "mdns", Value::I32(-1)),
    ("connection", "llmnr", Value::I32(-1)),
    (ETHERNET, "mtu", Value::U32(0)),
    (ETHERNET, "speed", Value::U32(0)),
    (WIFI, "channel", Value::U32(0)),
    (WIFI, "powersave", Value::U32(0)),
    (WIFI, "hidden", Value::Bool(false)),
    (WIFI, "mtu", Value::U32(0)),
    (WIFI_SECURITY, "pmf", Value::I32(0)),
    ("ipv4", "route-metric", Value::I64(-1)),
    ("ipv4", "route-table", Value::U32(0)),
    ("ipv4", "never-default", Value::Bool(false)),
    ("ipv4", "ignore-auto-routes", Value::Bool(false)),
    ("ipv4", "ignore-auto-dns", Value::Bool(false)),
    ("ipv4", "dns-priority", Value::I32(0)),
    ("ipv4", "may-fail", Value::Bool(true)),
    ("ipv4", "dhcp-send-hostname-v2", Value::I32(-1)),
    ("ipv6", "route-metric", Value::I64(-1)),
    ("ipv6", "route-table", Value::U32(0)),
    ("ipv6", "never-default", Value::Bool(false)),
    ("ipv6", "ignore-auto-routes", Value::Bool(false)),
    ("ipv6", "ignore-auto-dns", Value::Bool(false)),
    ("ipv6", "dns-priority", Value::I32(0)),
    ("ipv6", "addr-gen-mode", Value::I32(3)),
    ("ipv6", "ip6-privacy", Value::I32(-1)),
];
/// Settings of `connection` that can be reapplied.
const REAPPLIED: [&str; 9] = [
    "connection.id",
    "connection.uuid",
    "connection.stable-id",
    "connection.autoconnect",
    "connection.autoconnect-priority",
    "connection.metered",
    "connection.mdns",
    "connection.llmnr",
    "connection.zone",
];
/// And those that stay as they are nevertheless.
const KEPT: [&str; 4] = ["id", "uuid", "stable-id", "autoconnect"];

const NOT_ACTIVE: &str = "org.freedesktop.NetworkManager.Device.NotActive";
const DENIED: &str = "org.freedesktop.NetworkManager.Settings.PermissionDenied";

#[derive(Debug, Clone)]
pub struct FakeProfile {
    pub number: u32,
    pub settings: Settings,
    pub version: u64,
    pub in_memory: bool,
    /// What is on disk, and used after a restart.
    pub disk: Option<Settings>,
    /// Made by NetworkManager.
    pub generated: bool,
    /// Made by NetworkManager for what others configured. Deleted when it is not used any more.
    pub external: bool,
    /// Whether NetworkManager uses it by itself. It gives up on some profiles, until they are changed.
    pub eligible: bool,
    /// Not used by itself until it is used on purpose. Other than `eligible`, a change does not end that.
    pub blocked: bool,
    /// Whether this user may not read it.
    pub unreadable: bool,
}

impl FakeProfile {
    /// Whether NetworkManager would use it by itself, if its settings say so.
    pub fn is_considered(&self) -> bool {
        self.eligible && !self.blocked
    }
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
    /// The version of the applied settings.
    pub version: u64,
    /// Whether profiles are used by themselves.
    pub autoconnect: bool,
    /// Whether there is a cable.
    pub carrier: bool,
    pub managed: bool,
    /// How often it is read until it is down.
    pub going_down: u32,
}

#[derive(Default)]
pub struct State {
    pub profiles: Vec<FakeProfile>,
    pub devices: Vec<FakeDevice>,
    next: u32,
    /// The methods that were called and change something.
    pub calls: Vec<String>,
    /// How often netplan rewrote all of its files, as it does when a profile on disk is deleted.
    pub netplan_rewrites: u32,
    /// Methods that fail, and how often they still do.
    pub failing: BTreeMap<&'static str, u32>,
    /// Methods that this user may not call.
    pub denied: Vec<&'static str>,
    /// Adapters that do not come up with a profile of this name.
    pub unusable: Vec<String>,
    /// How often an adapter that was told to go down is read until it is.
    pub lingering: u32,
    /// Settings that are lost when a profile is stored.
    pub forgotten: Vec<(&'static str, &'static str)>,
    /// Methods that are answered later.
    pub slow: BTreeMap<&'static str, Duration>,
    /// Methods that are not answered, and carried out when the adapters were listed so often after that.
    pub silent: BTreeMap<&'static str, u32>,
    late: Vec<(u32, Message)>,
    /// Is told about every call before it is carried out.
    pub hook: Option<Hook>,
    /// The same, for what others do at that time.
    pub meanwhile: Option<Meanwhile>,
}

#[derive(Clone)]
pub struct Fake(Arc<Mutex<State>>);

impl Fake {
    /// Two Ethernet adapters, of which `eth1` uses a profile, and WiFi.
    pub fn new() -> Self {
        Self::with_ethernet(["eth1", "eth2"])
    }

    /// The same, with other names for the Ethernet adapters.
    pub fn with_ethernet([first, second]: [&str; 2]) -> Self {
        let mut state = State {
            next: 10,
            ..State::default()
        };
        for (interface, kind) in [(first, 1), (second, 1), ("wlan0", 2)] {
            state.add_device(interface, kind);
        }
        let fake = Self(Arc::new(Mutex::new(state)));
        fake.store(automatic("Wired connection 1", first));
        fake.activate("Wired connection 1", first);
        let mut wifi = Settings::wifi("home", "network", "the password").unwrap();
        wifi.set("connection.interface-name", "wlan0").unwrap();
        fake.store(wifi);
        fake.activate("home", "wlan0");
        fake
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }

    /// Stores a profile on disk. NetworkManager has given up on using it by itself.
    pub fn store(&self, settings: Settings) {
        let mut state = self.state();
        let settings = state.stored(settings);
        state.add_profile(settings, false);
    }

    /// A profile that NetworkManager made by itself, and that only is in memory.
    pub fn store_generated(&self, settings: Settings) {
        let mut state = self.state();
        let settings = state.stored(settings);
        state.add_profile(settings, true).generated = true;
    }

    /// Makes a profile one that NetworkManager made by itself.
    pub fn make_generated(&self, id: &str) {
        let mut state = self.state();
        let profile = state.named(id);
        (profile.generated, profile.in_memory, profile.disk) = (true, true, None);
    }

    /// An adapter that something else configured, such as the loopback adapter.
    pub fn add_external(&self, interface: &str, kind: u32, settings: Settings) {
        let id = settings.id().unwrap().to_owned();
        {
            let mut state = self.state();
            if !state.devices.iter().any(|d| d.interface == interface) {
                state.add_device(interface, kind);
            }
            let profile = state.add_profile(settings, true);
            (profile.generated, profile.external) = (true, true);
        }
        self.activate(&id, interface);
    }

    pub fn activate(&self, id: &str, interface: &str) {
        let mut state = self.state();
        let settings = state.named(id).settings.clone();
        let device = state.device(interface);
        device.active = settings.uuid().map(str::to_owned);
        device.applied = without_secrets(&settings);
        device.activation = device.number + 1000;
    }

    /// The settings of a profile.
    pub fn settings(&self, id: &str) -> Option<Settings> {
        let state = self.state();
        let profile = state.profiles.iter().find(|p| p.settings.id() == Some(id));
        profile.map(|profile| profile.settings.clone())
    }

    /// The password of a profile.
    pub fn password(&self, id: &str) -> Option<String> {
        let settings = self.settings(id)?;
        let psk = settings.raw(WIFI_SECURITY, "psk")?;
        psk.as_text().map(str::to_owned)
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
        self.client(None).await
    }

    /// A client of this fake that does not wait longer than this for answers.
    pub async fn impatient_manager(&self, timeout: Duration) -> Manager {
        self.client(Some(timeout)).await
    }

    async fn client(&self, timeout: Option<Duration>) -> Manager {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let fake = self.clone();
        tokio::spawn(async move { fake.serve(ours).await });
        let mut builder = zbus::connection::Builder::unix_stream(theirs).p2p();
        if let Some(timeout) = timeout {
            builder = builder.method_timeout(timeout);
        }
        Manager::from_connection(builder.build().await.unwrap())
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
            if call.message_type() != Type::MethodCall {
                continue;
            }
            let Some(delay) = self.receive(&call) else {
                continue;
            };
            let (fake, connection) = (self.clone(), connection.clone());
            let answer = async move {
                tokio::time::sleep(delay).await;
                fake.answer(&connection, &call).await;
            };
            // Like polkit, this only holds up one call. Others can overtake it.
            if delay.is_zero() {
                answer.await;
            } else {
                tokio::spawn(answer);
            }
        }
    }

    /// How long a call takes. `None` if it is not going to be answered.
    fn receive(&self, call: &Message) -> Option<Duration> {
        let method = call.header().member().unwrap().to_string();
        let mut state = self.state();
        if let Some(mut hook) = state.hook.take() {
            hook(&method);
            state.hook = Some(hook);
        }
        if let Some(mut meanwhile) = state.meanwhile.take() {
            meanwhile(&method, &mut state);
            state.meanwhile = Some(meanwhile);
        }
        if let Some(looks) = state.silent.remove(method.as_str()) {
            state.late.push((looks, call.clone()));
            return None;
        }
        Some(state.slow.get(method.as_str()).copied().unwrap_or_default())
    }

    async fn answer(&self, connection: &Connection, call: &Message) {
        let header = call.header();
        let result = self.state().handle(call);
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
}

impl State {
    fn handle(&mut self, call: &Message) -> Reply {
        let header = call.header();
        let method = header.member().unwrap().as_str();
        if self.denied.contains(&method) {
            return Err((DENIED, "Insufficient privileges".to_owned()));
        }
        if let Some(left) = self.failing.get_mut(method)
            && *left > 0
        {
            *left -= 1;
            return Err((
                "org.freedesktop.NetworkManager.Failed",
                "it failed".to_owned(),
            ));
        }
        if method == "GetDevices" {
            self.catch_up();
        }
        self.carry_out(&header, call)
    }

    /// Carries out calls that were not answered.
    fn catch_up(&mut self) {
        for (looks, call) in std::mem::take(&mut self.late) {
            if looks > 0 {
                self.late.push((looks - 1, call));
                continue;
            }
            let _ = self.carry_out(&call.header(), &call);
        }
    }

    fn carry_out(&mut self, header: &Header<'_>, call: &Message) -> Reply {
        let path = header.path().unwrap().as_str();
        match header.member().unwrap().as_str() {
            "Hello" => Ok(vec![Variant::from(":1.1")]),
            "AddMatch" | "RemoveMatch" => Ok(vec![]),
            "GetAll" => {
                let (interface,): (String,) = call.body().deserialize().unwrap();
                self.properties(path, &interface).map(|p| vec![dict(p)])
            }
            "Set" => self.set_property(path, call),
            "GetPermissions" => Ok(vec![Variant::from(HashMap::from([(
                "org.freedesktop.NetworkManager.network-control",
                "yes",
            )]))]),
            "GetDevices" => Ok(vec![paths(
                self.devices.iter().map(|d| device_path(d.number)),
            )]),
            "ListConnections" => Ok(vec![paths(
                self.profiles.iter().map(|p| profile_path(p.number)),
            )]),
            "GetSettings" => {
                let profile = self.profile(path)?;
                if profile.unreadable {
                    return Err((DENIED, "uid 1000 has no permission".to_owned()));
                }
                Ok(vec![wire(&without_secrets(&profile.settings))])
            }
            "GetSecrets" => self.get_secrets(path, call),
            "ClearSecrets" => self.clear_secrets(path),
            "AddConnection2" => self.add_connection(call),
            "Update2" => self.update(path, call),
            "Delete" => self.delete(path),
            "ActivateConnection" => self.activate_connection(call),
            "Disconnect" => self.disconnect(path),
            "DeactivateConnection" => self.deactivate_connection(call),
            "GetAppliedConnection" => {
                let device = self.device_at(path)?;
                if device.active.is_none() {
                    return Err((NOT_ACTIVE, "Device is not activated".to_owned()));
                }
                let version = Variant::U64(device.version);
                Ok(vec![wire(&device.applied), version])
            }
            "Reapply" => {
                let (sent, version, _): (Wire, u64, u32) = call.body().deserialize().unwrap();
                self.reapply(path, &sent, version)
            }
            other => Err((
                "org.freedesktop.DBus.Error.UnknownMethod",
                format!("no method {other}"),
            )),
        }
    }

    fn number(&mut self) -> u32 {
        self.next += 1;
        self.next
    }

    pub fn add_device(&mut self, interface: &str, kind: u32) {
        let number = self.number();
        self.devices.push(FakeDevice {
            number,
            interface: interface.to_owned(),
            kind,
            active: None,
            activation: 0,
            polls_left: 0,
            reason: 0,
            applied: Settings::new(),
            version: 1,
            autoconnect: true,
            carrier: true,
            managed: true,
            going_down: 0,
        });
    }

    fn add_profile(&mut self, settings: Settings, in_memory: bool) -> &mut FakeProfile {
        let number = self.number();
        self.profiles.push(FakeProfile {
            number,
            disk: (!in_memory).then(|| settings.clone()),
            settings,
            version: 1,
            in_memory,
            generated: false,
            external: false,
            eligible: false,
            blocked: false,
            unreadable: false,
        });
        self.profiles.last_mut().unwrap()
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

    /// A profile by its name.
    pub fn named(&mut self, id: &str) -> &mut FakeProfile {
        let mut profiles = self.profiles.iter_mut();
        profiles.find(|p| p.settings.id() == Some(id)).unwrap()
    }

    /// Settings as they are after NetworkManager stored them on disk.
    fn stored(&self, settings: Settings) -> Settings {
        let sent = settings
            .sections()
            .into_iter()
            .map(|(section, keys)| {
                let keys = keys.iter().map(|(key, value)| {
                    let value = value.to_variant().unwrap().try_into_owned().unwrap();
                    (key.clone(), value)
                });
                (section.to_owned(), keys.collect())
            })
            .collect();
        self.normalize(&sent, None, true).unwrap()
    }

    /// What NetworkManager makes of settings that it is sent, and netplan if it stores them.
    fn normalize(
        &self,
        sent: &Wire,
        old: Option<&Settings>,
        on_disk: bool,
    ) -> Result<Settings, Failure> {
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
        add_what_is_missing(&mut settings);
        normalize_hardware_addresses(&mut settings);
        for family in ["ipv4", "ipv6"] {
            let method = settings.raw(family, "method").and_then(Value::as_text);
            if method == Some("disabled") {
                settings = without(&settings, family, "may-fail");
            }
        }
        if on_disk {
            through_netplan(&mut settings);
        }
        // If no secret is sent, those that are stored are kept. If one is, the others are forgotten.
        if without_secrets(&settings) == settings {
            for section in [WIFI_SECURITY, ENTERPRISE] {
                if has_section(&settings, section) {
                    copy_secrets(old, &mut settings, section);
                }
            }
        }
        Ok(settings)
    }

    fn get_secrets(&mut self, path: &str, call: &Message) -> Reply {
        let (section,): (String,) = call.body().deserialize().unwrap();
        let settings = &self.profile(path)?.settings;
        if !has_section(settings, &section) {
            let name = "org.freedesktop.NetworkManager.Settings.Connection.InvalidSetting";
            return Err((name, "no such setting".to_owned()));
        }
        let mut secrets = Settings::new();
        copy_secrets(Some(settings), &mut secrets, &section);
        let security = settings.raw(WIFI_SECURITY, "key-mgmt");
        let needed = security.and_then(Value::as_text) == Some("wpa-psk");
        if section == WIFI_SECURITY && needed && !secrets.has_secrets() {
            let name = "org.freedesktop.NetworkManager.AgentManager.NoSecrets";
            return Err((name, "No agents were available for this request".to_owned()));
        }
        Ok(vec![wire(&secrets)])
    }

    fn clear_secrets(&mut self, path: &str) -> Reply {
        let profile = self.profile(path)?;
        profile.settings = without_secrets(&profile.settings);
        profile.disk = profile.disk.as_ref().map(without_secrets);
        profile.version += 1;
        let id = profile.settings.id().unwrap_or_default().to_owned();
        self.calls.push(format!("clear secrets of {id}"));
        Ok(vec![])
    }

    fn add_connection(&mut self, call: &Message) -> Reply {
        let (sent, flags, _): (Wire, u32, HashMap<String, OwnedVariant>) =
            call.body().deserialize().unwrap();
        if !matches!(flags & 0x3, 0x1 | 0x2) {
            let name = "org.freedesktop.NetworkManager.Settings.InvalidArguments";
            return Err((name, "to-disk or in-memory".to_owned()));
        }
        let in_memory = flags & 0x2 != 0;
        let settings = self.normalize(&sent, None, !in_memory)?;
        let mut profiles = self.profiles.iter();
        if profiles.any(|profile| profile.settings.uuid() == settings.uuid()) {
            let name = "org.freedesktop.NetworkManager.Settings.UuidExists";
            return Err((
                name,
                "A connection with this UUID already exists.".to_owned(),
            ));
        }
        self.calls
            .push(format!("add {}", settings.id().unwrap_or_default()));
        let profile = self.add_profile(settings, in_memory);
        (profile.eligible, profile.blocked) = (true, flags & 0x20 != 0);
        let path = object(&profile_path(profile.number));
        self.use_by_itself();
        let nothing: HashMap<String, OwnedVariant> = HashMap::new();
        Ok(vec![path, Variant::from(nothing)])
    }

    fn update(&mut self, path: &str, call: &Message) -> Reply {
        let (sent, flags, options): (Wire, u32, HashMap<String, OwnedVariant>) =
            call.body().deserialize().unwrap();
        let old = self.profile(path)?.clone();
        if let Some(version) = options.get("version-id")
            && u64::try_from(version).ok() != Some(old.version)
        {
            let name = "org.freedesktop.NetworkManager.Settings.Connection.VersionIdMismatch";
            return Err((name, "somebody else changed it".to_owned()));
        }
        let in_memory = match flags & 0xf {
            0x0 => old.in_memory,
            0x1 => false,
            _ => true,
        };
        assert_eq!(flags & 0xc, 0, "this deletes what is on disk");
        let settings = self.normalize(&sent, Some(&old.settings), !in_memory)?;
        self.calls
            .push(format!("update {}", old.settings.id().unwrap_or_default()));
        let profile = self.profile(path)?;
        profile.version += 1;
        profile.in_memory = in_memory;
        (profile.generated, profile.external) = (false, false);
        // Otherwise, it shadows what is on disk.
        if !in_memory {
            profile.disk = Some(settings.clone());
        }
        profile.settings = settings;
        profile.eligible = true;
        profile.blocked |= flags & 0x20 != 0;
        self.use_by_itself();
        let nothing: HashMap<String, OwnedVariant> = HashMap::new();
        Ok(vec![Variant::from(nothing)])
    }

    fn delete(&mut self, path: &str) -> Reply {
        let profile = self.profile(path)?.clone();
        let id = profile.settings.id().unwrap_or_default();
        self.calls.push(format!("delete {id}"));
        self.netplan_rewrites += u32::from(profile.disk.is_some());
        self.profiles.retain(|p| p.number != profile.number);
        for device in &mut self.devices {
            if device.active.as_deref() == profile.settings.uuid() {
                device.release(38);
            }
        }
        self.use_by_itself();
        Ok(vec![])
    }

    /// NetworkManager uses profiles on idle adapters.
    pub fn use_by_itself(&mut self) {
        for at in 0..self.devices.len() {
            let device = &self.devices[at];
            if device.active.is_some() || !device.autoconnect || !device.carrier || !device.managed
            {
                continue;
            }
            let kind = match device.kind {
                1 => ETHERNET,
                2 => WIFI,
                _ => continue,
            };
            let used = |uuid| self.devices.iter().any(|d| d.active.as_deref() == uuid);
            let profile = self.profiles.iter().position(|profile| {
                let settings = &profile.settings;
                profile.is_considered()
                    && settings.autoconnect()
                    && settings.kind() == Some(kind)
                    && settings
                        .interface()
                        .is_none_or(|interface| interface == device.interface)
                    && !used(settings.uuid())
            });
            let Some(profile) = profile else {
                continue;
            };
            let settings = self.profiles[profile].settings.clone();
            let id = settings.id().unwrap_or_default().to_owned();
            self.calls
                .push(format!("(use {id} on {})", self.devices[at].interface));
            self.bring_up(at, &settings);
        }
    }

    fn bring_up(&mut self, at: usize, settings: &Settings) -> u32 {
        let activation = self.number();
        let uuid = settings.uuid().map(str::to_owned);
        // A profile is used by one adapter only.
        for (other, device) in self.devices.iter_mut().enumerate() {
            if other != at && device.active == uuid {
                device.release(60);
            }
        }
        let device = &mut self.devices[at];
        let old = device.active.take();
        device.activation = activation;
        device.polls_left = 2;
        device.active = uuid;
        device.applied = without_secrets(settings);
        device.version = 1;
        device.reason = 0;
        device.autoconnect = true;
        device.going_down = 0;
        let now = device.active.clone();
        self.drop_external(old.filter(|old| Some(old) != now.as_ref()));
        activation
    }

    /// Deletes the profile that something else made, once it is not used any more.
    fn drop_external(&mut self, uuid: Option<String>) {
        self.profiles.retain(|profile| {
            !profile.external
                || uuid
                    .as_deref()
                    .is_none_or(|uuid| profile.settings.uuid() != Some(uuid))
        });
    }

    fn activate_connection(&mut self, call: &Message) -> Reply {
        let (profile, device, _): (
            zbus::OwnedObjectPath,
            zbus::OwnedObjectPath,
            zbus::OwnedObjectPath,
        ) = call.body().deserialize().unwrap();
        let profile = self.profile(&profile)?.clone();
        let settings = profile.settings.clone();
        let id = settings.id().unwrap_or_default().to_owned();
        let interface = settings.interface().unwrap_or_default().to_owned();
        let at = self.devices.iter().position(|d| match device.as_str() {
            "/" => d.interface == interface,
            path => device_path(d.number) == path,
        });
        let at = at.ok_or_else(unknown)?;
        if !self.devices[at].carrier {
            let name = "org.freedesktop.NetworkManager.UnknownDevice";
            return Err((name, "device has no carrier".to_owned()));
        }
        self.calls
            .push(format!("activate {id} on {}", self.devices[at].interface));
        // Not if it is refused.
        let used = self.profile(&profile_path(profile.number))?;
        (used.eligible, used.blocked) = (true, false);
        let activation = self.bring_up(at, &settings);
        if self.unusable.contains(&id) {
            // NetworkManager gives up on it, and uses another one by itself.
            self.devices[at].release(5);
            self.named(&id).eligible = false;
            self.use_by_itself();
        }
        Ok(vec![object(&active_path(activation))])
    }

    fn disconnect(&mut self, path: &str) -> Reply {
        let lingering = self.lingering;
        let device = self.device_at(path)?;
        if device.active.is_none() {
            return Err((NOT_ACTIVE, "Device is not active".to_owned()));
        }
        let uuid = device.active.clone();
        device.autoconnect = false;
        device.going_down = lingering;
        if lingering == 0 {
            device.release(39);
        }
        let text = format!("disconnect {}", device.interface);
        self.calls.push(text);
        for profile in &mut self.profiles {
            if profile.settings.uuid() == uuid.as_deref() {
                profile.blocked = true;
            }
        }
        self.drop_external(uuid);
        self.use_by_itself();
        Ok(vec![])
    }

    /// Other than `Disconnect`, it names what it ends, and lets NetworkManager use the adapter by itself if it could.
    fn deactivate_connection(&mut self, call: &Message) -> Reply {
        let (path,): (zbus::OwnedObjectPath,) = call.body().deserialize().unwrap();
        let lingering = self.lingering;
        let mut devices = self.devices.iter_mut();
        let device =
            devices.find(|d| d.active.is_some() && active_path(d.activation) == path.as_str());
        let Some(device) = device else {
            let name = "org.freedesktop.NetworkManager.ConnectionNotActive";
            return Err((name, "The connection was not active.".to_owned()));
        };
        let uuid = device.active.clone();
        device.going_down = lingering;
        if lingering == 0 {
            device.release(39);
        }
        let interface = device.interface.clone();
        let mut id = String::new();
        for profile in &mut self.profiles {
            if profile.settings.uuid() == uuid.as_deref() {
                profile.blocked = true;
                profile
                    .settings
                    .id()
                    .unwrap_or_default()
                    .clone_into(&mut id);
            }
        }
        self.calls.push(format!("stop using {id} on {interface}"));
        self.drop_external(uuid);
        self.use_by_itself();
        Ok(vec![])
    }

    fn set_property(&mut self, path: &str, call: &Message) -> Reply {
        let (_, name, value): (String, String, OwnedVariant) = call.body().deserialize().unwrap();
        let on = bool::try_from(&*value).unwrap();
        if name == "Autoconnect" {
            let device = self.device_at(path)?;
            device.autoconnect = on;
            let text = format!("autoconnect {} {on}", device.interface);
            self.calls.push(text);
            self.use_by_itself();
        }
        Ok(vec![])
    }

    fn reapply(&mut self, path: &str, sent: &Wire, version: u64) -> Reply {
        let device = self.device_at(path)?.clone();
        if device.active.is_none() {
            return Err((NOT_ACTIVE, "Device is not activated".to_owned()));
        }
        let settings = if sent.is_empty() {
            let stored = self
                .profiles
                .iter()
                .find(|p| p.settings.uuid() == device.active.as_deref());
            stored.ok_or_else(unknown)?.settings.clone()
        } else {
            self.normalize(sent, None, false)?
        };
        let mut settings = without_secrets(&settings);
        let refused = device.applied.diff(&settings).into_iter().find(|diff| {
            let name = diff.name.as_str();
            !name.starts_with("ip") && name != "ethernet.mtu" && !REAPPLIED.contains(&name)
        });
        if let Some(diff) = refused {
            return Err((
                "org.freedesktop.NetworkManager.Device.IncompatibleConnection",
                format!("Can't reapply changes to '{}' setting", diff.name),
            ));
        }
        if version != 0 && version != device.version {
            return Err((
                "org.freedesktop.NetworkManager.Device.VersionIdMismatch",
                "the device changed in the meantime".to_owned(),
            ));
        }
        for key in KEPT {
            settings = match device.applied.raw("connection", key) {
                Some(value) => {
                    settings.set_raw("connection", key, value.clone());
                    settings
                }
                None => without(&settings, "connection", key),
            };
        }
        self.calls.push(format!("reapply {}", device.interface));
        let device = self.device_at(path)?;
        device.version += 1;
        device.applied = settings;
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
            let flags = u32::from(profile.in_memory)
                + 2 * u32::from(profile.generated)
                + 12 * u32::from(profile.external);
            let directory = "/run/NetworkManager/system-connections";
            let kind = if profile.in_memory { "" } else { "netplan-NM-" };
            let file = format!("{directory}/{kind}{}.nmconnection", profile.number);
            return Ok(vec![
                ("Filename", text(&file)),
                ("Flags", Variant::U32(flags)),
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
            let state = match device {
                FakeDevice {
                    going_down: 1.., ..
                } => 3,
                FakeDevice { polls_left: 0, .. } => 2,
                _ => 1,
            };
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
        if device.going_down > 0 {
            device.going_down -= 1;
            if device.going_down == 0 {
                device.release(39);
            }
        }
        let state = match device {
            FakeDevice {
                going_down: 1.., ..
            } => 110_u32,
            FakeDevice { managed: false, .. } => 10,
            FakeDevice { carrier: false, .. } => 20,
            FakeDevice { active: None, .. } => 30,
            FakeDevice { polls_left: 0, .. } => 100,
            _ => 70,
        };
        let reason = Variant::from((state, device.reason));
        Ok(vec![
            ("Interface", text(&device.interface)),
            ("DeviceType", Variant::U32(device.kind)),
            ("State", Variant::U32(state)),
            ("StateReason", reason),
            ("Managed", Variant::Bool(device.managed)),
            ("Autoconnect", Variant::Bool(device.autoconnect)),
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

impl FakeDevice {
    fn release(&mut self, reason: u32) {
        self.active = None;
        self.applied = Settings::new();
        self.reason = reason;
    }
}

/// NetworkManager adds these to settings that do not have them.
fn add_what_is_missing(settings: &mut Settings) {
    let nobody = Value::texts::<String>([]);
    let mut missing = vec![("connection", "permissions", nobody)];
    let method = match settings.kind() {
        Some("dummy") => "disabled",
        _ => "auto",
    };
    for family in ["ipv4", "ipv6"] {
        missing.push((family, "method", Value::Text(method.to_owned())));
    }
    if settings.kind() == Some(ETHERNET) {
        missing.push((ETHERNET, "auto-negotiate", Value::Bool(false)));
    }
    for (section, key, value) in missing {
        if settings.raw(section, key).is_none() {
            settings.set_raw(section, key, value);
        }
    }
}

/// Hardware addresses are sent in an old form too, which counts if it is alone.
fn normalize_hardware_addresses(settings: &mut Settings) {
    for section in [ETHERNET, WIFI] {
        let old = settings.raw(section, "cloned-mac-address").cloned();
        *settings = without(settings, section, "cloned-mac-address");
        *settings = without(settings, section, "mac-address-randomization");
        let new = settings.raw(section, "assigned-mac-address").cloned();
        let text = match (new, old.and_then(|old| old.as_bytes())) {
            (Some(new), _) => new.as_text().unwrap().to_owned(),
            (None, Some(old)) => {
                let parts: Vec<_> = old.iter().map(|byte| format!("{byte:02x}")).collect();
                parts.join(":")
            }
            (None, None) => continue,
        };
        let text = match text.contains(':') {
            true => text.to_uppercase(),
            false => text,
        };
        settings.set_raw(section, "assigned-mac-address", Value::Text(text));
    }
}

/// On Ubuntu, netplan stores profiles.
fn through_netplan(settings: &mut Settings) {
    if settings.kind() != Some(WIFI) {
        return;
    }
    if settings.raw(WIFI, "mode").is_none() {
        settings.set_raw(WIFI, "mode", Value::Text("infrastructure".to_owned()));
    }
    let security = settings.raw(WIFI_SECURITY, "key-mgmt");
    match security.and_then(Value::as_text) {
        Some("sae") => settings.set_raw(WIFI_SECURITY, "pmf", Value::I32(3)),
        Some("wpa-psk") if settings.raw(WIFI_SECURITY, "pmf") == Some(&Value::I32(3)) => {
            *settings = without(settings, WIFI_SECURITY, "pmf");
        }
        _ => {}
    }
}

/// Settings without one of them.
pub fn without(settings: &Settings, section: &str, key: &str) -> Settings {
    let mut json = serde_json::to_value(settings).unwrap();
    if let Some(keys) = json.get_mut(section) {
        keys.as_object_mut().unwrap().remove(key);
    }
    serde_json::from_value(json).unwrap()
}

/// What NetworkManager sends. It knows better than this library what is a secret.
fn without_secrets(settings: &Settings) -> Settings {
    let remove =
        |settings: Settings, (section, key): &(&str, &str)| without(&settings, section, key);
    SECRETS.iter().fold(settings.clone(), remove)
}

fn copy_secrets(from: Option<&Settings>, to: &mut Settings, only: &str) {
    for (section, key) in SECRETS.iter().filter(|(section, _)| *section == only) {
        if let Some(value) = from.and_then(|from| from.raw(section, key)) {
            to.set_raw(section, key, value.clone());
        }
    }
}

fn has_section(settings: &Settings, name: &str) -> bool {
    let mut sections = settings.sections().into_iter();
    sections.any(|(section, _)| section == name)
}

/// Settings as sections, for tests.
trait Sections {
    fn sections(&self) -> Vec<(String, Vec<(String, Value)>)>;
}

impl Sections for Settings {
    fn sections(&self) -> Vec<(String, Vec<(String, Value)>)> {
        let json = serde_json::to_value(self).unwrap();
        let read = |(key, value): (&String, &serde_json::Value)| {
            (key.clone(), serde_json::from_value(value.clone()).unwrap())
        };
        json.as_object()
            .unwrap()
            .iter()
            .map(|(section, keys)| {
                let keys = keys.as_object().unwrap().iter().map(read);
                (section.clone(), keys.collect())
            })
            .collect()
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

/// The settings that NetworkManager makes up for what something else configured.
pub fn external(id: &str, interface: &str, kind: &str) -> Settings {
    let mut settings = automatic(id, interface);
    settings.set_raw("connection", "type", Value::Text(kind.to_owned()));
    settings
}

/// Listens at an address whose port nobody else uses, not even when it is closed later. Other tests have other
/// addresses, and this computer does not connect from it.
pub async fn listener() -> TcpListener {
    let [a, b, c, ..] = RandomState::new().hash_one(0).to_be_bytes();
    let address = Ipv4Addr::new(127, a.clamp(1, 254), b, c.clamp(1, 254));
    TcpListener::bind((address, 0)).await.unwrap()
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
    for (section, keys) in settings.sections() {
        let mut dict = zbus::Dict::new(&Signature::Str, &Signature::Variant);
        for (key, value) in keys.into_iter().flat_map(with_old_form) {
            let value = Variant::Variant(Box::new(value.to_variant().unwrap()));
            dict.append(Variant::Str(key.into()), value).unwrap();
        }
        sections
            .append(Variant::Str(section.into()), Variant::Dict(dict))
            .unwrap();
    }
    Variant::Dict(sections)
}

fn with_old_form((key, value): (String, Value)) -> Vec<(String, Value)> {
    let old = match (key.as_str(), value.as_text()) {
        ("address-data", _) => Some((
            "addresses",
            Value::List {
                of: "au".parse().unwrap(),
                items: vec![],
            },
        )),
        ("assigned-mac-address", Some("permanent")) => {
            Some(("mac-address-randomization", Value::U32(1)))
        }
        ("assigned-mac-address", Some("random")) => {
            Some(("mac-address-randomization", Value::U32(2)))
        }
        ("assigned-mac-address", Some(mac)) if mac.contains(':') => {
            let bytes = mac.split(':').map(|part| u8::from_str_radix(part, 16));
            let bytes: Vec<_> = bytes.map(Result::unwrap).collect();
            Some(("cloned-mac-address", Value::bytes(&bytes)))
        }
        _ => None,
    };
    let old = old.map(|(key, value)| (key.to_owned(), value));
    [(key, value)].into_iter().chain(old).collect()
}
