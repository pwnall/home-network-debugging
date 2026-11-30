//! NetworkManager, which configures this computer's adapters.
//!
//! NetworkManager is a service that applies profiles to adapters. This module talks to it over D-Bus, like
//! `nmcli`. No root is needed: NetworkManager lets users who are logged in at the computer change connections.
//!
//! * A **profile** holds settings. It is kept on disk, or only in memory.
//! * An **adapter** (device) has at most one active profile. Changing a profile does not change the adapter.
//!   [`Manager::reapply`] does that without interrupting it, but not for all settings. [`Manager::activate`]
//!   always does.
//! * But if the adapter is idle, NetworkManager can use a profile by itself right after it was changed.
//! * On Ubuntu, profiles on disk end up in `/etc/netplan`, even those made here.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use serde::Serialize;
use tokio::time::{Instant, sleep};
use zbus::connection::Builder;
use zbus::names::{InterfaceName, MemberName};
use zbus::{Connection, DynamicType, Message, ObjectPath, OwnedObjectPath, OwnedVariant, Variant};

use crate::address::MacAddress;
use crate::error::{Error, Result, dbus_name};
use crate::profile::{Settings, Wire};
use crate::value::Value;

const SERVICE: &str = "NetworkManager";
const NAME: &str = "org.freedesktop.NetworkManager";
const ROOT: &str = "/org/freedesktop/NetworkManager";
const SETTINGS: &str = "/org/freedesktop/NetworkManager/Settings";
const SETTINGS_INTERFACE: &str = "org.freedesktop.NetworkManager.Settings";
const PROFILE_INTERFACE: &str = "org.freedesktop.NetworkManager.Settings.Connection";
const DEVICE_INTERFACE: &str = "org.freedesktop.NetworkManager.Device";
const WIFI_INTERFACE: &str = "org.freedesktop.NetworkManager.Device.Wireless";
const ACTIVE_INTERFACE: &str = "org.freedesktop.NetworkManager.Connection.Active";
const DHCP4_INTERFACE: &str = "org.freedesktop.NetworkManager.DHCP4Config";

/// How long NetworkManager can take to answer.
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// How long an adapter can take to come up.
const ACTIVATION_TIMEOUT: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(100);

const TO_DISK: u32 = 0x1;
const IN_MEMORY: u32 = 0x2;
const BLOCK_AUTOCONNECT: u32 = 0x20;

const UNSAVED: u32 = 0x1;
const GENERATED: u32 = 0x2;
const VOLATILE: u32 = 0x4;
const EXTERNAL: u32 = 0x8;

/// How NetworkManager refuses to change an adapter while it is up, although it could be taken down and up.
const NOT_WHILE_UP: [&str; 2] = [
    "org.freedesktop.NetworkManager.Device.IncompatibleConnection",
    "org.freedesktop.NetworkManager.Device.NotActive",
];
/// How NetworkManager says that it has no secrets.
const NO_SECRETS: &str = "org.freedesktop.NetworkManager.AgentManager.NoSecrets";
/// How NetworkManager says that a use of a profile is over.
const NOT_IN_USE: &str = "org.freedesktop.NetworkManager.ConnectionNotActive";

/// A connection to NetworkManager.
#[derive(Debug, Clone)]
pub struct Manager {
    connection: Connection,
}

/// What NetworkManager says about itself and this computer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Overview {
    /// The version of NetworkManager.
    pub version: String,
    /// The overall state, such as `connected`.
    pub state: &'static str,
    /// Whether the Internet can be reached, as far as NetworkManager checked: `full`, `limited`, `portal`,
    /// `none` or `unknown`.
    pub connectivity: &'static str,
    /// Whether NetworkManager uses the network at all.
    pub networking_enabled: bool,
    /// Whether WiFi is on.
    pub wifi_enabled: bool,
    /// Whether WiFi is not turned off by a switch.
    pub wifi_hardware_enabled: bool,
    /// What this user may do: `yes`, `no`, or `auth` (after entering a password).
    pub permissions: BTreeMap<String, String>,
}

/// A network adapter, as NetworkManager sees it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Device {
    /// The name, such as `eth0`.
    pub interface: String,
    /// What it is, such as `ethernet`.
    pub kind: String,
    /// What it is doing.
    pub state: DeviceState,
    /// Why, such as `the cable was unplugged`.
    pub reason: String,
    /// Whether NetworkManager configures it.
    pub managed: bool,
    /// Whether NetworkManager may use profiles on it by itself.
    pub autoconnect: bool,
    /// The active profile.
    pub active: Option<ActiveProfile>,
    /// The hardware address.
    pub mac: Option<MacAddress>,
    /// The driver.
    pub driver: String,
    /// The version of the adapter's own software.
    pub firmware: String,
    /// Whether this adapter's IPv4 reaches the Internet.
    pub connectivity4: &'static str,
    /// Whether this adapter's IPv6 reaches the Internet.
    pub connectivity6: &'static str,
    /// What the DHCP server sent.
    pub dhcp4: BTreeMap<String, String>,
    /// The current speed of WiFi in Mbps.
    pub wifi_mbps: Option<f64>,
    #[serde(skip)]
    path: OwnedObjectPath,
}

/// What an adapter is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DeviceState {
    /// NetworkManager does not say.
    Unknown,
    /// NetworkManager leaves it alone.
    Unmanaged,
    /// It cannot be used, for example because there is no cable.
    Unavailable,
    /// It could be used, but is not.
    Disconnected,
    /// It is coming up.
    Connecting,
    /// It waits for a password.
    NeedsPassword,
    /// It is up.
    Connected,
    /// It is going down.
    Disconnecting,
    /// It could not come up.
    Failed,
}

/// The profile that an adapter uses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ActiveProfile {
    /// The profile's name.
    pub id: String,
    /// What identifies it.
    pub uuid: String,
    /// Whether NetworkManager is done with it. If the profile says that IPv4 or IPv6 may fail, one of them can
    /// still be on its way.
    pub up: bool,
    /// Whether it has the preferred IPv4 default route.
    pub default4: bool,
    /// Whether it has the preferred IPv6 default route.
    pub default6: bool,
    /// This use of the profile. If it is used again, that is another one.
    #[serde(skip)]
    path: OwnedObjectPath,
}

/// A stored profile.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Profile {
    /// The profile's name. Several profiles can have the same one.
    pub id: String,
    /// What identifies it.
    pub uuid: String,
    /// Where it is stored.
    pub file: Option<String>,
    /// Whether it, or its last changes, are lost when the computer restarts.
    pub in_memory: bool,
    /// Whether NetworkManager made it by itself, for an adapter that had none. `Wired connection 1` is one.
    pub generated: bool,
    /// Whether NetworkManager deletes it when no adapter uses it any more.
    pub volatile: bool,
    /// Whether it only describes what something else than NetworkManager set up, such as the loopback adapter.
    pub external: bool,
    /// Counts the changes to it.
    pub version: Option<u64>,
    /// All settings but the secrets.
    pub settings: Settings,
    #[serde(skip)]
    path: OwnedObjectPath,
}

/// Where a profile is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Storage {
    /// Where it is. A new profile is stored on disk.
    Keep,
    /// On disk, so that it outlives a restart.
    Disk,
    /// Only in memory, until the computer restarts or the profile is deleted. What is on disk stays there, and
    /// is used again after a restart.
    Memory,
}

/// How a changed profile reached its adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Applied {
    /// While it was up.
    Reapplied,
    /// By taking it down and up again.
    Reactivated,
    /// It was not active, and still is not.
    NotActive,
    /// It was not active, and NetworkManager used it by itself.
    ByItself,
    /// It was not to reach the adapter, which keeps the settings that it has.
    LeftAlone,
    /// The adapter was taken down.
    Disconnected,
}

/// An activation that NetworkManager was asked for. [`Manager::wait_for`] waits for it.
#[derive(Debug, Clone)]
pub struct Activation {
    profile: String,
    interface: String,
    active: OwnedObjectPath,
    device: Option<OwnedObjectPath>,
}

/// A profile that was added, and not read yet.
#[derive(Debug)]
pub(crate) struct Added(OwnedObjectPath);

/// How the current settings of a profile get to its adapter.
#[derive(Debug)]
pub(crate) enum BringUp {
    Reapplied,
    Activating(Activation),
    NotActive,
}

/// The properties of a D-Bus object.
struct Properties(HashMap<String, OwnedVariant>);

impl Properties {
    fn get<'a, T>(&'a self, name: &str) -> Option<T>
    where
        T: TryFrom<&'a Variant<'a>>,
    {
        let value: &Variant<'_> = self.0.get(name)?;
        T::try_from(value).ok()
    }

    fn text(&self, name: &str) -> String {
        self.get::<&str>(name).unwrap_or_default().to_owned()
    }

    fn flag(&self, name: &str) -> bool {
        self.get(name).unwrap_or(false)
    }

    fn number(&self, name: &str) -> u32 {
        self.get(name).unwrap_or_default()
    }

    /// An object, if the property names one.
    fn object(&self, name: &str) -> Option<OwnedObjectPath> {
        let path: &ObjectPath<'_> = self.get(name)?;
        (path.as_str() != "/").then(|| path.to_owned().into())
    }
}

impl Manager {
    /// Connects to this computer's NetworkManager.
    pub async fn connect() -> Result<Self> {
        let connection = Builder::system().method_timeout(CALL_TIMEOUT).build();
        let connection = connection
            .await
            .map_err(|error| Error::service(SERVICE, "cannot use the system's D-Bus", error))?;
        Ok(Self { connection })
    }

    /// Uses a D-Bus connection that exists already. Calls never time out if it has no timeout.
    #[must_use]
    pub const fn from_connection(connection: Connection) -> Self {
        Self { connection }
    }

    async fn call<B>(
        &self,
        path: &str,
        interface: &str,
        method: &str,
        what: impl Into<String>,
        body: &B,
    ) -> Result<Message>
    where
        B: Serialize + DynamicType + Sync,
    {
        let interface = InterfaceName::try_from(interface.to_owned());
        let method = MemberName::try_from(method.to_owned());
        let reply = async {
            self.connection
                .call_method(Some(NAME), path, Some(interface?), method?, body)
                .await
        };
        reply
            .await
            .map_err(|error: zbus::Error| Error::service(SERVICE, what, error))
    }

    async fn properties(&self, path: &str, interface: &str) -> Result<Properties> {
        let what = || format!("read the properties of {path}");
        let reply = self
            .call(
                path,
                "org.freedesktop.DBus.Properties",
                "GetAll",
                what(),
                &(interface,),
            )
            .await?;
        let properties = reply.body().deserialize();
        properties
            .map(Properties)
            .map_err(|error| Error::service(SERVICE, what(), error))
    }

    /// Like [`Manager::properties`], for objects that may just have disappeared.
    async fn current_properties(&self, path: &str, interface: &str) -> Result<Option<Properties>> {
        match self.properties(path, interface).await {
            Ok(properties) => Ok(Some(properties)),
            Err(error) if is_gone(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }

    async fn paths(
        &self,
        path: &str,
        interface: &str,
        method: &str,
    ) -> Result<Vec<OwnedObjectPath>> {
        let what = || format!("list with {method}");
        let reply = self.call(path, interface, method, what(), &()).await?;
        let paths = reply.body().deserialize();
        paths.map_err(|error| Error::service(SERVICE, what(), error))
    }

    /// Reads the overall state, and what this user may do.
    pub async fn overview(&self) -> Result<Overview> {
        let properties = self.properties(ROOT, NAME).await?;
        let what = "read the permissions";
        let reply = self.call(ROOT, NAME, "GetPermissions", what, &()).await?;
        let permissions: HashMap<String, String> = reply
            .body()
            .deserialize()
            .map_err(|error| Error::service(SERVICE, what, error))?;
        Ok(Overview {
            version: properties.text("Version"),
            state: match properties.number("State") {
                10 => "asleep",
                20 => "disconnected",
                30 => "disconnecting",
                40 => "connecting",
                50 => "connected to local networks",
                60 => "connected to a site",
                70 => "connected",
                _ => "unknown",
            },
            connectivity: connectivity(properties.number("Connectivity")),
            networking_enabled: properties.flag("NetworkingEnabled"),
            wifi_enabled: properties.flag("WirelessEnabled"),
            wifi_hardware_enabled: properties.flag("WirelessHardwareEnabled"),
            permissions: permissions
                .into_iter()
                .map(|(name, value)| {
                    let short = name.strip_prefix("org.freedesktop.NetworkManager.");
                    (short.unwrap_or(&name).to_owned(), value)
                })
                .collect(),
        })
    }

    /// Lists the adapters, by name.
    pub async fn devices(&self) -> Result<Vec<Device>> {
        let mut devices = Vec::new();
        for path in self.paths(ROOT, NAME, "GetDevices").await? {
            if let Some(device) = self.read_device(path).await? {
                devices.push(device);
            }
        }
        devices.sort_by(|a, b| a.interface.cmp(&b.interface));
        Ok(devices)
    }

    /// Finds an adapter by name.
    ///
    /// # Errors
    ///
    /// When NetworkManager does not know it.
    pub async fn device(&self, interface: &str) -> Result<Device> {
        let devices = self.devices().await?;
        devices
            .into_iter()
            .find(|device| device.interface == interface)
            .ok_or_else(|| Error::NoSuchAdapter(interface.to_owned()))
    }

    async fn read_device(&self, path: OwnedObjectPath) -> Result<Option<Device>> {
        let Some(properties) = self.current_properties(&path, DEVICE_INTERFACE).await? else {
            return Ok(None);
        };
        let kind = properties.number("DeviceType");
        let state = properties.number("State");
        let reason = properties
            .get::<&zbus::Structure<'_>>("StateReason")
            .and_then(|reason| match reason.fields() {
                [_, Variant::U32(reason)] => Some(*reason),
                _ => None,
            })
            .unwrap_or_default();
        let active = match properties.object("ActiveConnection") {
            Some(active) => self.read_active(&active).await?,
            None => None,
        };
        let dhcp4 = match properties.object("Dhcp4Config") {
            Some(path) => self.read_dhcp(&path).await?,
            None => BTreeMap::new(),
        };
        let wifi_mbps = if kind == 2 {
            let wifi = self.current_properties(&path, WIFI_INTERFACE).await?;
            wifi.map(|wifi| f64::from(wifi.number("Bitrate")) / 1000.0)
                .filter(|mbps| *mbps > 0.0)
        } else {
            None
        };
        Ok(Some(Device {
            interface: properties.text("Interface"),
            kind: device_kind(kind),
            state: DeviceState::from_number(state),
            reason: state_reason(reason),
            managed: properties.flag("Managed"),
            autoconnect: properties.flag("Autoconnect"),
            active,
            mac: properties.text("HwAddress").parse().ok(),
            driver: properties.text("Driver"),
            firmware: properties.text("FirmwareVersion"),
            connectivity4: connectivity(properties.number("Ip4Connectivity")),
            connectivity6: connectivity(properties.number("Ip6Connectivity")),
            dhcp4,
            wifi_mbps,
            path,
        }))
    }

    async fn read_active(&self, path: &OwnedObjectPath) -> Result<Option<ActiveProfile>> {
        let properties = self.current_properties(path, ACTIVE_INTERFACE).await?;
        Ok(properties.map(|properties| ActiveProfile {
            id: properties.text("Id"),
            uuid: properties.text("Uuid"),
            up: properties.number("State") == 2,
            default4: properties.flag("Default"),
            default6: properties.flag("Default6"),
            path: path.clone(),
        }))
    }

    async fn read_dhcp(&self, path: &str) -> Result<BTreeMap<String, String>> {
        let Some(properties) = self.current_properties(path, DHCP4_INTERFACE).await? else {
            return Ok(BTreeMap::new());
        };
        let Some(options) = properties.0.get("Options") else {
            return Ok(BTreeMap::new());
        };
        let Value::Dict { entries, .. } = Value::from_variant(options)? else {
            return Ok(BTreeMap::new());
        };
        Ok(entries
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            // These only say what was asked for.
            .filter(|(name, _)| !name.starts_with("requested_"))
            .collect())
    }

    /// Lists the profiles, by name. Without those that this user may not read.
    ///
    /// # Errors
    ///
    /// When there are profiles, but this user may not read any of them, among others.
    pub async fn profiles(&self) -> Result<Vec<Profile>> {
        Ok(self.readable_profiles().await?.0)
    }

    /// Counts the profiles that this user may not read, such as those that belong to another user.
    ///
    /// # Errors
    ///
    /// As for [`Manager::profiles`].
    pub async fn unreadable_profiles(&self) -> Result<usize> {
        Ok(self.readable_profiles().await?.1)
    }

    /// The profiles that this user may read, and how many others there are.
    pub(crate) async fn readable_profiles(&self) -> Result<(Vec<Profile>, usize)> {
        let mut profiles = Vec::new();
        let mut denied = Vec::new();
        for path in self
            .paths(SETTINGS, SETTINGS_INTERFACE, "ListConnections")
            .await?
        {
            match self.read_profile(path).await {
                Ok(profile) => profiles.extend(profile),
                Err(error @ Error::Denied { .. }) => denied.push(error),
                Err(error) => return Err(error),
            }
        }
        profiles.sort_by(|a, b| (&a.id, &a.uuid).cmp(&(&b.id, &b.uuid)));
        let count = denied.len();
        match denied.pop() {
            Some(error) if profiles.is_empty() => Err(error),
            _ => Ok((profiles, count)),
        }
    }

    /// Finds a profile by UUID or name.
    ///
    /// # Errors
    ///
    /// When there is none, or when several have this name.
    pub async fn profile(&self, name: &str) -> Result<Profile> {
        find_profile(self.profiles().await?, name)
    }

    async fn read_profile(&self, path: OwnedObjectPath) -> Result<Option<Profile>> {
        let Some(properties) = self.current_properties(&path, PROFILE_INTERFACE).await? else {
            return Ok(None);
        };
        let what = || format!("read the settings of {path}");
        let reply = self
            .call(&path, PROFILE_INTERFACE, "GetSettings", what(), &())
            .await;
        let reply = match reply {
            Err(error) if is_gone(&error) => return Ok(None),
            reply => reply?,
        };
        let settings = read_settings(&reply, what)?;
        let file = properties.text("Filename");
        let flags = properties.number("Flags");
        Ok(Some(Profile {
            id: settings.id().unwrap_or_default().to_owned(),
            uuid: settings.uuid().unwrap_or_default().to_owned(),
            in_memory: properties.flag("Unsaved") || flags & UNSAVED != 0,
            generated: flags & GENERATED != 0,
            volatile: flags & VOLATILE != 0,
            external: flags & EXTERNAL != 0,
            version: properties.get("VersionId"),
            file: (!file.is_empty()).then_some(file),
            settings,
            path,
        }))
    }

    /// Reads all secrets that NetworkManager has for a profile.
    ///
    /// # Errors
    ///
    /// When this user may not read them, among others.
    pub(crate) async fn secrets(&self, profile: &Profile) -> Result<Settings> {
        let what = || format!("read the secrets of {:?}", profile.id);
        let mut secrets = Settings::new();
        for section in profile.settings.sections_for_secrets() {
            let reply = self
                .call(
                    &profile.path,
                    PROFILE_INTERFACE,
                    "GetSecrets",
                    what(),
                    &(section,),
                )
                .await;
            let reply = match reply {
                Err(error) if error.has_dbus_name(&[NO_SECRETS]) => continue,
                reply => reply?,
            };
            secrets.merge(read_settings(&reply, what)?.secrets());
        }
        Ok(secrets)
    }

    /// Makes NetworkManager forget all secrets of a profile.
    pub(crate) async fn clear_secrets(&self, profile: &Profile) -> Result<()> {
        let what = format!("remove the secrets of {:?}", profile.id);
        self.call(&profile.path, PROFILE_INTERFACE, "ClearSecrets", what, &())
            .await?;
        Ok(())
    }

    /// Stores a new profile, without using it. NetworkManager does not use it by itself either, until it was
    /// used once.
    pub async fn add(&self, settings: &Settings, storage: Storage) -> Result<Profile> {
        let added = self.request_addition(settings, storage, false).await?;
        self.added(added, settings).await
    }

    /// Asks NetworkManager to store a new profile. [`Manager::added`] reads it.
    pub(crate) async fn request_addition(
        &self,
        settings: &Settings,
        storage: Storage,
        for_later: bool,
    ) -> Result<Added> {
        let what = || format!("store the profile {:?}", settings.id().unwrap_or_default());
        let flags = match storage {
            Storage::Keep | Storage::Disk => TO_DISK,
            Storage::Memory => IN_MEMORY,
        } | match for_later {
            // NetworkManager uses it by itself if its settings say so.
            true => 0,
            false => BLOCK_AUTOCONNECT,
        };
        let options: HashMap<&str, Variant<'_>> = HashMap::new();
        let body = (settings.to_wire()?, flags, options);
        let reply = self
            .call(
                SETTINGS,
                SETTINGS_INTERFACE,
                "AddConnection2",
                what(),
                &body,
            )
            .await?;
        let (path, _): (OwnedObjectPath, HashMap<String, OwnedVariant>) = reply
            .body()
            .deserialize()
            .map_err(|error| Error::service(SERVICE, what(), error))?;
        Ok(Added(path))
    }

    pub(crate) async fn added(&self, added: Added, settings: &Settings) -> Result<Profile> {
        self.read_profile(added.0)
            .await?
            .ok_or_else(|| Error::NoSuchProfile(settings.id().unwrap_or_default().to_owned()))
    }

    /// Replaces the settings of a profile. Adapters that use it are not changed. But if no adapter uses it,
    /// NetworkManager can start to do so by itself.
    ///
    /// Without any secret among the settings, the profile keeps the ones that it has.
    ///
    /// # Errors
    ///
    /// When somebody else changed the profile since it was read, among others.
    pub async fn update(
        &self,
        profile: &Profile,
        settings: &Settings,
        storage: Storage,
    ) -> Result<Profile> {
        self.request_update(profile, settings, storage, true)
            .await?;
        // The object can be another one now.
        self.profile(&profile.uuid).await
    }

    /// Like [`Manager::update`], without reading what was stored.
    ///
    /// `by_itself` is whether NetworkManager may use the profile by itself afterwards, if its settings say so.
    /// Otherwise, it does not until it was told to.
    pub(crate) async fn request_update(
        &self,
        profile: &Profile,
        settings: &Settings,
        storage: Storage,
        by_itself: bool,
    ) -> Result<()> {
        let what = || format!("change the profile {:?}", profile.id);
        let flags = storage.flags()
            | match by_itself {
                true => 0,
                false => BLOCK_AUTOCONNECT,
            };
        let mut options: HashMap<&str, Variant<'_>> = HashMap::new();
        if let Some(version) = profile.version {
            options.insert("version-id", Variant::U64(version));
        }
        let body = (settings.to_wire()?, flags, options);
        self.call(&profile.path, PROFILE_INTERFACE, "Update2", what(), &body)
            .await?;
        Ok(())
    }

    /// Deletes a profile. Adapters that use it go down.
    ///
    /// On Ubuntu, netplan rewrites all of its files then, if the profile was on disk ([`Profile::uses_netplan`]), or
    /// hid another version there ([`Profile::can_hide_another`]).
    pub async fn delete(&self, profile: &Profile) -> Result<()> {
        let what = format!("delete the profile {:?}", profile.id);
        self.call(&profile.path, PROFILE_INTERFACE, "Delete", what, &())
            .await?;
        Ok(())
    }

    /// Uses a profile, and waits until the adapter is up. Without an adapter, NetworkManager chooses one.
    ///
    /// # Errors
    ///
    /// When the adapter does not come up, among others.
    pub async fn activate(&self, profile: &Profile, interface: Option<&str>) -> Result<Device> {
        let activation = self.request_activation(profile, interface).await?;
        self.wait_for(&activation).await
    }

    /// Asks NetworkManager to use a profile. Without an adapter, NetworkManager chooses one.
    ///
    /// # Errors
    ///
    /// When NetworkManager refuses that. It does so if the adapter has no link, among others.
    pub async fn request_activation(
        &self,
        profile: &Profile,
        interface: Option<&str>,
    ) -> Result<Activation> {
        let nothing =
            ObjectPath::try_from("/").map_err(|error| Error::unexpected("a path", error))?;
        let interface = interface.or(profile.settings.interface());
        let device = match interface {
            Some(interface) if !is_software(&profile.settings) => {
                Some(self.device(interface).await?.path)
            }
            _ => None,
        };
        let what = || format!("use the profile {:?}", profile.id);
        let path = device
            .clone()
            .map_or_else(|| nothing.clone(), OwnedObjectPath::into_inner);
        let body = (&profile.path, path, nothing);
        let reply = self
            .call(ROOT, NAME, "ActivateConnection", what(), &body)
            .await?;
        let active: OwnedObjectPath = reply
            .body()
            .deserialize()
            .map_err(|error| Error::service(SERVICE, what(), error))?;
        Ok(Activation {
            profile: profile.id.clone(),
            interface: interface.unwrap_or_default().to_owned(),
            active,
            device,
        })
    }

    /// Waits until an adapter is up.
    ///
    /// # Errors
    ///
    /// When it does not come up, among others.
    pub async fn wait_for(&self, activation: &Activation) -> Result<Device> {
        let failed = |interface: String, why: String| Error::NotActivated {
            profile: activation.profile.clone(),
            interface,
            why,
        };
        let deadline = Instant::now() + ACTIVATION_TIMEOUT;
        let mut interface = activation.interface.clone();
        // The activation disappears at once if the adapter does not come up.
        let mut device_path = activation.device.clone();
        loop {
            let properties = self
                .current_properties(&activation.active, ACTIVE_INTERFACE)
                .await?;
            let device = properties.as_ref().and_then(|properties| {
                let devices: Vec<OwnedObjectPath> = properties
                    .0
                    .get("Devices")
                    .and_then(|value| value.try_clone().ok()?.try_into().ok())?;
                devices.into_iter().next()
            });
            device_path = device.or(device_path);
            // 1 is activating, 2 activated, 3 deactivating, 4 deactivated.
            let state = properties.map_or(4, |properties| properties.number("State"));
            let device = match &device_path {
                Some(path) => self.read_device(path.clone()).await?,
                None => None,
            };
            if let Some(device) = &device {
                interface.clone_from(&device.interface);
            }
            match (state, device) {
                (2, Some(device)) => return Ok(device),
                (3.., device) => {
                    let why = device
                        .map(|device| device.reason)
                        .filter(|why| !why.is_empty());
                    let why = why.unwrap_or_else(|| "NetworkManager gives no reason".to_owned());
                    return Err(failed(interface, why));
                }
                _ if Instant::now() > deadline => {
                    return Err(failed(interface, "it takes too long".to_owned()));
                }
                _ => sleep(POLL).await,
            }
        }
    }

    /// Takes an adapter down. NetworkManager does not bring it up by itself then.
    ///
    /// That is for whatever the adapter uses by the time that NetworkManager does so.
    pub async fn disconnect(&self, interface: &str) -> Result<()> {
        let device = self.device(interface).await?;
        let what = format!("disconnect {interface}");
        self.call(&device.path, DEVICE_INTERFACE, "Disconnect", what, &())
            .await?;
        Ok(())
    }

    /// Takes an adapter down, unless it does not use its profile any more, or uses it anew, since it was read. Returns
    /// whether it does. NetworkManager does not bring it up by itself then, and does not use the profile by itself.
    /// Whether it may use the adapter by itself has to be put back later, also after errors.
    pub(crate) async fn stop_using(&self, device: &Device) -> Result<bool> {
        let Device {
            interface, active, ..
        } = device;
        let Some(active) = active else {
            return Ok(false);
        };
        // It would use another profile at once.
        if device.autoconnect {
            self.set_autoconnect(interface, false).await?;
        }
        let what = format!("stop using the profile {:?} on {interface}", active.id);
        let stopped = self
            .call(ROOT, NAME, "DeactivateConnection", what, &active.path)
            .await;
        match stopped {
            Err(error) if error.has_dbus_name(&[NOT_IN_USE]) => Ok(false),
            stopped => stopped.map(|_| true),
        }
    }

    /// Says whether NetworkManager may use profiles on an adapter by itself.
    pub async fn set_autoconnect(&self, interface: &str, on: bool) -> Result<()> {
        let device = self.device(interface).await?;
        let what = format!("let NetworkManager use {interface} by itself");
        let body = (DEVICE_INTERFACE, "Autoconnect", Variant::Bool(on));
        let properties = "org.freedesktop.DBus.Properties";
        self.call(&device.path, properties, "Set", what, &body)
            .await?;
        Ok(())
    }

    /// The settings that an adapter has right now, which can differ from those in its profile. The number is
    /// their version.
    pub async fn applied(&self, interface: &str) -> Result<(Settings, u64)> {
        let device = self.device(interface).await?;
        let what = || format!("read the settings of {interface}");
        let reply = self
            .call(
                &device.path,
                DEVICE_INTERFACE,
                "GetAppliedConnection",
                what(),
                &(0_u32,),
            )
            .await?;
        let (wire, version): (Wire, u64) = reply
            .body()
            .deserialize()
            .map_err(|error| Error::service(SERVICE, what(), error))?;
        Ok((Settings::from_wire(&wire)?, version))
    }

    /// Gives an adapter other settings without changing its profile, and without taking it down. They are
    /// gone when the profile is used again.
    ///
    /// # Errors
    ///
    /// When some of the settings cannot be changed while the adapter is up. Nothing is changed then.
    pub async fn reapply_with(
        &self,
        interface: &str,
        settings: &Settings,
        version: u64,
    ) -> Result<()> {
        let device = self.device(interface).await?;
        let what = format!("change the settings of {interface} while it is up");
        let body = (settings.to_wire()?, version, 0_u32);
        self.call(&device.path, DEVICE_INTERFACE, "Reapply", what, &body)
            .await?;
        Ok(())
    }

    /// Gives an adapter the current settings of its profile, without taking it down.
    ///
    /// # Errors
    ///
    /// As for [`Manager::reapply_with`].
    pub async fn reapply(&self, interface: &str) -> Result<()> {
        self.reapply_with(interface, &Settings::new(), 0).await
    }

    /// Brings the current settings of a profile to the adapter that uses it, in the gentlest way.
    pub async fn apply(&self, profile: &Profile) -> Result<Applied> {
        match self.bring_up(profile, true).await? {
            BringUp::Reapplied => Ok(Applied::Reapplied),
            BringUp::NotActive => Ok(Applied::NotActive),
            BringUp::Activating(activation) => {
                self.wait_for(&activation).await?;
                Ok(Applied::Reactivated)
            }
        }
    }

    /// Like [`Manager::apply`], but without waiting. NetworkManager never looks at secrets if the adapter is to
    /// stay up, which is what `gently` is about.
    ///
    /// # Errors
    ///
    /// When NetworkManager cannot be asked, among others. The adapter is not taken down then.
    pub(crate) async fn bring_up(&self, profile: &Profile, gently: bool) -> Result<BringUp> {
        let devices = self.devices().await?;
        let device = devices.into_iter().find(|device| {
            let active = device.active.as_ref();
            active.is_some_and(|active| active.uuid == profile.uuid)
        });
        let Some(device) = device else {
            return Ok(BringUp::NotActive);
        };
        // A profile that moved to another adapter has to leave the old one.
        let wanted = profile.settings.interface().unwrap_or(&device.interface);
        if gently && wanted == device.interface {
            match self.reapply(wanted).await {
                Ok(()) => return Ok(BringUp::Reapplied),
                Err(error) if error.has_dbus_name(&NOT_WHILE_UP) => {}
                Err(error) => return Err(error),
            }
        }
        let activation = self.request_activation(profile, Some(wanted)).await?;
        Ok(BringUp::Activating(activation))
    }

    /// Turns WiFi on or off.
    pub async fn set_wifi_enabled(&self, on: bool) -> Result<()> {
        let what = format!("turn WiFi {}", if on { "on" } else { "off" });
        let body = (NAME, "WirelessEnabled", Variant::Bool(on));
        self.call(ROOT, "org.freedesktop.DBus.Properties", "Set", what, &body)
            .await?;
        Ok(())
    }

    /// Looks for WiFi networks, and waits until that is done. Interrupts WiFi for moments.
    pub async fn scan(&self, interface: &str) -> Result<()> {
        let device = self.device(interface).await?;
        if device.kind != "wifi" {
            return Err(Error::Unsupported(format!("{interface} has no WiFi")));
        }
        let last = async || -> Result<i64> {
            let properties = self.properties(&device.path, WIFI_INTERFACE).await?;
            Ok(properties.get("LastScan").unwrap_or(-1))
        };
        let before = last().await?;
        let options: HashMap<&str, Variant<'_>> = HashMap::new();
        let what = format!("look for networks with {interface}");
        self.call(
            &device.path,
            WIFI_INTERFACE,
            "RequestScan",
            what,
            &(options,),
        )
        .await?;
        let deadline = Instant::now() + CALL_TIMEOUT;
        while last().await? == before {
            if Instant::now() > deadline {
                return Err(Error::Unsupported(format!(
                    "{interface} did not finish looking for networks"
                )));
            }
            sleep(POLL).await;
        }
        Ok(())
    }
}

impl Storage {
    /// The flags for a profile that exists.
    const fn flags(self) -> u32 {
        match self {
            Self::Keep => 0,
            Self::Disk => TO_DISK,
            Self::Memory => IN_MEMORY,
        }
    }
}

impl Profile {
    /// Whether the profile is stored in a file of netplan. If it is deleted there, netplan reads all of its files
    /// and writes them again: without comments, without files that define nothing that others do not define
    /// too, and with their contents in these others.
    #[must_use]
    pub fn uses_netplan(&self) -> bool {
        let file = self.file.as_deref().unwrap_or_default();
        let name = file.rsplit('/').next().unwrap_or_default();
        !self.in_memory && name.starts_with("netplan-")
    }

    /// Whether the profile can hide another version of itself on disk, which is deleted with it. NetworkManager does
    /// not say whether there is one. It marks the profiles that it made by itself, which hide nothing.
    #[must_use]
    pub const fn can_hide_another(&self) -> bool {
        self.in_memory && !self.generated
    }

    /// Where the profile should be stored when it is changed on purpose: on disk, as the change would be lost at
    /// a restart otherwise.
    #[must_use]
    pub const fn storage(&self) -> Storage {
        if self.in_memory || self.generated {
            Storage::Disk
        } else {
            Storage::Keep
        }
    }

    /// Whether the profile is lost when the computer restarts, although it does not go away by itself before.
    #[must_use]
    pub const fn is_not_stored(&self) -> bool {
        matches!(self.storage(), Storage::Disk) && !self.is_passing()
    }

    /// How much NetworkManager prefers the profile to others that it could use: its priority, and when it was
    /// used last.
    #[must_use]
    pub fn preference(&self) -> (i128, i128) {
        let number = |key| {
            let value = self.settings.raw("connection", key);
            value.and_then(Value::as_integer).unwrap_or(0)
        };
        (number("autoconnect-priority"), number("timestamp"))
    }

    /// Whether the profile goes away by itself, so that nothing can lead back to it.
    #[must_use]
    pub const fn is_passing(&self) -> bool {
        self.volatile || self.external
    }
}

impl DeviceState {
    const fn from_number(number: u32) -> Self {
        match number {
            10 => Self::Unmanaged,
            20 => Self::Unavailable,
            30 => Self::Disconnected,
            40 | 50 | 70 | 80 | 90 => Self::Connecting,
            60 => Self::NeedsPassword,
            100 => Self::Connected,
            110 => Self::Disconnecting,
            120 => Self::Failed,
            _ => Self::Unknown,
        }
    }

    /// In words.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Unmanaged => "not managed",
            Self::Unavailable => "unavailable",
            Self::Disconnected => "disconnected",
            Self::Connecting => "connecting",
            Self::NeedsPassword => "needs a password",
            Self::Connected => "connected",
            Self::Disconnecting => "disconnecting",
            Self::Failed => "failed",
        }
    }
}

/// Finds a profile by UUID or name.
pub(crate) fn find_profile(profiles: Vec<Profile>, name: &str) -> Result<Profile> {
    let mut found: Vec<_> = profiles
        .into_iter()
        .filter(|profile| profile.uuid == name || profile.id == name)
        .collect();
    if let Some(at) = found.iter().position(|profile| profile.uuid == name) {
        return Ok(found.swap_remove(at));
    }
    match found.len() {
        0 => Err(Error::NoSuchProfile(name.to_owned())),
        1 => Ok(found.swap_remove(0)),
        _ => Err(Error::AmbiguousProfile(name.to_owned())),
    }
}

/// Whether NetworkManager makes the adapter by itself, so that it does not exist before.
pub(crate) fn is_software(settings: &Settings) -> bool {
    !matches!(
        settings.kind(),
        Some("802-3-ethernet" | "802-11-wireless") | None
    )
}

fn read_settings(reply: &Message, what: impl FnOnce() -> String) -> Result<Settings> {
    let wire: Wire = reply
        .body()
        .deserialize()
        .map_err(|error| Error::service(SERVICE, what(), error))?;
    Settings::from_wire(&wire)
}

fn is_gone(error: &Error) -> bool {
    let Error::Service { source, .. } = error else {
        return false;
    };
    dbus_name(source).is_some_and(|name| {
        [
            "org.freedesktop.DBus.Error.UnknownObject",
            "org.freedesktop.DBus.Error.UnknownMethod",
            "org.freedesktop.DBus.Error.UnknownInterface",
        ]
        .contains(&name.as_str())
    })
}

const fn connectivity(number: u32) -> &'static str {
    match number {
        1 => "none",
        2 => "portal",
        3 => "limited",
        4 => "full",
        _ => "unknown",
    }
}

fn device_kind(number: u32) -> String {
    match number {
        1 => "ethernet",
        2 => "wifi",
        5 => "bluetooth",
        10 => "bond",
        11 => "vlan",
        13 => "bridge",
        14 => "generic",
        16 => "tun",
        17 => "tunnel",
        18 => "macvlan",
        20 => "veth",
        22 => "dummy",
        29 => "wireguard",
        30 => "wifi-p2p",
        32 => "loopback",
        _ => return format!("type {number}"),
    }
    .to_owned()
}

fn state_reason(number: u32) -> String {
    match number {
        0 => "",
        2 => "it is managed now",
        3 => "it is not managed any more",
        4 => "it could not be configured",
        5 => "no address could be had",
        6 => "the address expired",
        7 => "a password is missing",
        8 => "the WiFi connection was lost",
        9 => "WiFi could not be configured",
        10 => "joining the WiFi network failed",
        11 => "joining the WiFi network took too long",
        15 => "DHCP could not be started",
        16 => "DHCP did not work",
        17 => "the DHCP server did not answer",
        35 => "its firmware is missing",
        36 => "it was removed",
        37 => "the computer slept",
        38 => "its profile was deleted",
        39 => "somebody asked for it",
        40 => "the cable was plugged in or unplugged",
        41 => "it was taken over as it was",
        42 => "WiFi became available",
        53 => "the WiFi network was not found",
        60 => "another profile is used",
        64 => "its address is used by another device",
        _ => return format!("reason {number}"),
    }
    .to_owned()
}
